"""Mini-Zkae: executable reference model of the Zkae extension.

Zkae is an *evidence interface*, not an attestation architecture. It exposes
what the entropy source is and what it reports about itself; binding that
binding claims to an identity and signing them is the platform Attesting
Environment's job, one layer up; it may use a DICE-derived key.
Nothing in this model signs anything from inside the entropy subsystem.

Three instructions, all pure register read-outs -- no memory access, so no
alignment, fault or ordering semantics to define:

    zkae.rnd  rd, rs1, rs2    entropy sample; rs1 = flags, rs2 = context
    zkae.est  rd, rs1         entropy quality metrics, read by index
    zkae.info rd, rs1         implementation identity and versions, by index

The binding accumulator is what makes the evidence mean anything: it folds
every *delivered* sample together with the caller's context, so a consumer can
prove the metrics describe the bits it actually consumed, and a challenger can
inject a nonce into the entropy path without any signature in the ISA.

Two properties of that accumulator are not independent, and the pairing is the
answer to "should it be per-hart, per-process or per-VM?": it is readable but
**not software-writable**, and therefore it cannot be saved and restored across
a context switch. See the note above ZkaeDevice.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass, replace

# ---------------------------------------------------------------- encoding

OPCODE_CUSTOM0 = 0x0B
F3_RND, F3_EST, F3_INFO = 0x0, 0x1, 0x2
FUNCT7 = 0x00

# zkae.rnd flags, in rs1
RND_BLOCKING = 1 << 0   # return only on ES16 or DEAD
RND_RESTART = 1 << 1    # clear the binding accumulator before this sample

# OPST field, bits [31:30] of rd. Mirrors Zkr, so a Zkr driver promotes with
# a one-line change.
OPST_BIST, OPST_WAIT, OPST_ES16, OPST_DEAD = 0b00, 0b01, 0b10, 0b11
OPST_NAME = {OPST_BIST: "BIST", OPST_WAIT: "WAIT", OPST_ES16: "ES16", OPST_DEAD: "DEAD"}

# zkae.est indices
EST_QUALITY, EST_PHYSICAL, EST_BINDING_LO, EST_BINDING_HI, EST_FRESHNESS = range(5)
EST_INDICES = 5

# zkae.info indices
INFO_VERSION, INFO_PROFILE, INFO_EPOCH = range(3)
INFO_INDICES = 3

# ------------------------------- what the architecture fixes, and what it does not
#
# The ISA should fix the read-out *mechanism*, not today's list of metrics. So:
#
#   architectural   the indexed read-out itself, the index counts advertised by
#                   INFO_VERSION, and the indices below that carry security
#                   semantics. A consumer may rely on these without knowing
#                   anything about the source.
#   profile-defined everything numeric. Its meaning, scale and even its
#                   presence are given by the profile named in INFO_PROFILE,
#                   and a later profile may reallocate it without an ISA change.
#
# The split costs no encoding space: it is a statement about which fields a
# future profile is allowed to move.
EST_ARCHITECTURAL = (EST_BINDING_LO, EST_BINDING_HI, EST_FRESHNESS)
EST_PROFILE_DEFINED = (EST_QUALITY, EST_PHYSICAL)

# One exception, inside an otherwise profile-defined word. Bits [31:16] of EST
# index 0 are architecturally reserved as a health summary, so a consumer that
# does not recognise the profile can still fail closed rather than guess.
HEALTH_SUMMARY_SHIFT = 16
HEALTH_SUMMARY_MASK = 0xFFFF

EVIDENCE_FORMAT_VERSION = 0x0001
IMPL_VERSION = 0x0100

# The canonical evidence snapshot: every readable index, big-endian, in order.
EVIDENCE_LEN = (EST_INDICES + INFO_INDICES) * 8   # 64 B

ACC_LEN = 16   # 128-bit binding accumulator

# health_flags bits
HEALTH_OK = 0x0000
HEALTH_RCT_FAIL = 0x0001   # SP 800-90B Repetition Count Test
HEALTH_APT_FAIL = 0x0002   # SP 800-90B Adaptive Proportion Test
HEALTH_BIST_FAIL = 0x0004
HEALTH_STARTUP_INCOMPLETE = 0x0008

SOURCE_TYPE_UNKNOWN, SOURCE_TYPE_RO_TRNG, SOURCE_TYPE_QRNG = 0, 1, 2

# ------------------------------------------- entropy-subsystem topology
#
# Zkae is defined over the entropy subsystem, which may be a bare entropy
# source or a full RBG construction (AIS-31 PTG.3, SP 800-90A/B/C). The
# topology says where zkae.rnd taps, and therefore whether the EST
# measurements describe the same interval as the delivered bits.
#
# The invariant that holds across all five: EST_QUALITY and EST_PHYSICAL
# describe the *physical entropy source*, never the DRBG. Only topology 4
# separates the measured interval from the delivered one.
TOPOLOGY_ES_RAW = 0           # entropy source, no post-processing
TOPOLOGY_ES_ALGORITHMIC = 1   # non-cryptographic post-processing
TOPOLOGY_ES_CONDITIONED = 2   # cryptographic conditioning
TOPOLOGY_RBG_ES_TAP = 3       # full RBG; zkae.rnd delivers the source output
TOPOLOGY_RBG_DRBG_TAP = 4     # full RBG; zkae.rnd delivers DRBG expansion

TOPOLOGIES = (TOPOLOGY_ES_RAW, TOPOLOGY_ES_ALGORITHMIC, TOPOLOGY_ES_CONDITIONED,
              TOPOLOGY_RBG_ES_TAP, TOPOLOGY_RBG_DRBG_TAP)

# Reseed state is meaningful only where delivery is DRBG expansion. Every
# other topology reports it as zero and a verifier rejects anything else.
TOPOLOGY_REPORTS_RESEED = (TOPOLOGY_RBG_DRBG_TAP,)

# ------------------------------------------------- minimum-bar claims
#
# The eligibility bitmap of INFO_ASSURANCE. These are claims, like everything
# else in the evidence: the extension cannot verify them and does not try. What
# it does is force a subsystem that clears none of this bar to say so, instead
# of implementing four instructions and arriving downstream looking like a
# monitored, calibrated source. A relying party turns the bitmap into policy.
ELIG_ONLINE_TESTS_TUNED = 0x0001   # online tests tuned to this noise source
ELIG_TOTAL_FAILURE_TEST = 0x0002   # total-failure test on the raw source
ELIG_LOCAL_MONITORING = 0x0004     # per-instance sensors, not design constants
ELIG_CALIBRATED_H_MIN = 0x0008     # min-entropy calibrated on this design
ELIG_VERIFIED_H_MIN = 0x0010       # ...and verified by a third party
ELIG_RESEED_ON_ALARM = 0x0020      # RBG reseeds or blocks on a source alarm

# What a source has to claim before its evidence is worth appraising at all.
# Third-party verification of h_min is deliberately outside the floor: it is
# desirable, not universal, and a relying party can require it separately.
ELIGIBILITY_FLOOR = (ELIG_ONLINE_TESTS_TUNED | ELIG_TOTAL_FAILURE_TEST
                     | ELIG_LOCAL_MONITORING | ELIG_CALIBRATED_H_MIN)

# Certification scheme referenced by INFO_ASSURANCE. Still a self-reported
# claim: a relying party has to resolve the reference against the scheme's own
# registry, and the registry is what says whether it is real and current.
CERT_NONE = 0
CERT_SP800_90B = 1        # cert_reference is an ESV validation number
CERT_AIS31_PTG2 = 2       # cert_reference is a certificate number
CERT_AIS31_PTG3 = 3       # cert_reference is a certificate number
CERT_COMMON_CRITERIA = 4  # cert_reference is a certificate number


def status_word(opst: int, sample16: int = 0) -> int:
    return ((opst & 0x3) << 30) | (sample16 & 0xFFFF)


def opst_of(status: int) -> int:
    return (status >> 30) & 0x3


def sample_of(status: int) -> int:
    return status & 0xFFFF


def _pack(*fields: tuple[int, int]) -> int:
    """Pack (width_bits, value) fields into one 64-bit word, first field high."""
    word = 0
    for width, value in fields:
        word = (word << width) | (value & ((1 << width) - 1))
    return word & 0xFFFF_FFFF_FFFF_FFFF


def _u16_signed(value: int) -> int:
    return value - 0x10000 if value >= 0x8000 else value


# ------------------------------------------------------- Entropy source state

@dataclass(frozen=True)
class SourceState:
    """What the silicon reports about itself. Reported, never proven."""

    h_min_q8_8: int = 0xF0            # 0.9375 bits/bit
    confidence_q8_8: int = 0xFD       # 0.988
    health_flags: int = HEALTH_OK
    alarm_ctr: int = 0
    temp_c_q8_8: int = 42 * 256
    vdd_mv: int = 1800
    osc_ppm: int = 12
    es_profile_id: int = 0x51D5_0001
    config_digest: int = 0xA71C_3F02
    source_type: int = SOURCE_TYPE_RO_TRNG
    boot_id: int = 1
    # Reported eligibility and certification. Carried in the architecture
    # profile's INFO_ASSURANCE word; the 64-byte baseline predates it.
    topology: int = TOPOLOGY_ES_CONDITIONED
    eligibility: int = ELIGIBILITY_FLOOR
    cert_scheme: int = CERT_NONE
    cert_reference: int = 0

    @property
    def h_min(self) -> float:
        return self.h_min_q8_8 / 256.0

    @property
    def confidence(self) -> float:
        return self.confidence_q8_8 / 256.0

    @property
    def temp_c(self) -> float:
        return _u16_signed(self.temp_c_q8_8 & 0xFFFF) / 256.0

    def describe(self) -> str:
        flags = "ok" if self.health_flags == HEALTH_OK else f"0x{self.health_flags:04x}"
        return (f"H_min={self.h_min:.3f} b/b  conf={self.confidence:.3f}  "
                f"health={flags}  T={self.temp_c:.1f}C  Vdd={self.vdd_mv}mV  "
                f"osc={self.osc_ppm:+d}ppm  alarms={self.alarm_ctr}")


class EntropySource:
    """Physical source with injectable faults.

    `deliver()` is what software receives. `report()` is what the sensors and
    health engine say. Keeping them separate is the whole point: the gap
    between them is the residual trust assumption.
    """

    def __init__(self, seed: bytes, *, nominal: SourceState | None = None):
        self._seed = seed
        self._draw = 0
        self.nominal = nominal or SourceState()

        self.frequency_injection = False   # sensors see this one
        self.trojan_key: bytes | None = None   # sensors see nothing
        self.honest_sensors = True

        # A genuine reading, taken at an earlier moment and still being served.
        # Distinct from honest_sensors=False: nothing here fabricates a value,
        # the reporting path is simply not re-measuring. This is the limit of
        # what a nonce can freshen -- see scenario 11.
        self.stale_report: SourceState | None = None

    def deliver(self) -> bytes:
        """16-byte conditioned block; software sees its top 16 bits."""
        self._draw += 1
        if self.trojan_key is not None:
            return trojan_stream(self.trojan_key, self._draw)
        if self.frequency_injection:
            return bytes([(self._draw * 0x11) & 0xFF]) * 16
        return hashlib.shake_256(self._seed + self._draw.to_bytes(8, "big")).digest(16)

    def report(self) -> SourceState:
        if self.stale_report is not None:
            return self.stale_report
        if self.frequency_injection and self.honest_sensors:
            return replace(
                self.nominal,
                h_min_q8_8=0x18,          # 0.094 b/b
                confidence_q8_8=0x80,
                health_flags=HEALTH_RCT_FAIL | HEALTH_APT_FAIL,
                osc_ppm=24_000,
                alarm_ctr=self.nominal.alarm_ctr + 7,
            )
        return self.nominal


def trojan_stream(key: bytes, draw: int) -> bytes:
    """Attacker-derived 'entropy'. Reproducible off-device from the draw index."""
    return hmac.new(key, draw.to_bytes(8, "big"), hashlib.sha256).digest()[:16]


# ------------------------------------------------------------------ the hart

# The accumulator is per-hart and not software-writable, and those two facts are
# the same fact: a register software can write is a register software can forge
# (scenario 10), so it cannot be saved and restored across a context switch.
#
# The consequence is a design statement, not a limitation to apologise for: the
# accumulator is a TRANSACTION register, not a session register. Restart it,
# draw, read it back. A second context drawing in between makes the first
# consumer's own recomputation fail -- fail-closed and self-detecting rather
# than exploitable (scenario 8), because the consumer is checking a digest it
# computed itself.
#
# Where fail-closed is not enough -- a hypervisor that must not let one VM
# invalidate another's attestation -- the escalation is more accumulators, one
# per security domain, selected by hardware and still never software-writable
# (scenario 9). That spends silicon, not architectural surface, and it keeps
# migration honest: an accumulator cannot travel with a VM, because the entropy
# it refers to did not.
DEFAULT_DOMAIN = 0


class ZkaeDevice:
    """A hart implementing Zkae. Holds no keys and signs nothing."""

    def __init__(self, device_id: str, seed: bytes, *, domains: int = 1):
        self.device_id = device_id
        self.es = EntropySource(seed)
        self._acc = [bytes(ACC_LEN) for _ in range(domains)]
        self._domain = DEFAULT_DOMAIN
        self._freshness = 0
        self.n_rnd = self.n_est = self.n_info = 0

    # -- accumulator scope ----------------------------------------------
    @property
    def domains(self) -> int:
        return len(self._acc)

    @property
    def domain(self) -> int:
        return self._domain

    def enter_domain(self, domain: int) -> None:
        """Platform operation: not an instruction the entropy consumer has.

        Models a monitor or hypervisor switching security domain. It *selects*
        which accumulator zkae.rnd folds into and zkae.est reads back; it can
        neither read nor write the contents of any of them.
        """
        if not 0 <= domain < self.domains:
            raise ValueError(f"domain {domain} outside 0..{self.domains - 1}")
        self._domain = domain

    def _unsafe_write_accumulator(self, value: bytes) -> None:
        """NOT part of the proposal. Present only to demonstrate why.

        This is the other answer to "should the accumulator be per-process?":
        make it context-switchable, which means giving software a write path so
        an OS can save and restore it. Scenario 10 runs the forgery that becomes
        available the moment this method exists.
        """
        if len(value) != ACC_LEN:
            raise ValueError(f"accumulator is {ACC_LEN} B")
        self._acc[self._domain] = bytes(value)

    # -- zkae.rnd  rd, rs1, rs2 -----------------------------------------
    def zkae_rnd(self, flags: int = 0, context: int = 0) -> int:
        """rs1 = flags, rs2 = optional context folded into the binding."""
        self.n_rnd += 1
        if flags & RND_RESTART:
            self._acc[self._domain] = bytes(ACC_LEN)

        state = self.es.report()
        if state.health_flags & HEALTH_BIST_FAIL:
            return status_word(OPST_BIST)

        block = self.es.deliver()
        sample16 = int.from_bytes(block[:2], "big")
        self._freshness += 1

        # Fold what was DELIVERED, not the internal block, so a consumer can
        # recompute this from the samples it received.
        self._acc[self._domain] = hashlib.sha256(
            self._acc[self._domain]
            + (context & 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "big")
            + sample16.to_bytes(2, "big")
        ).digest()[:ACC_LEN]

        return status_word(OPST_ES16, sample16)

    # -- zkae.est  rd, rs1 ----------------------------------------------
    def zkae_est(self, index: int) -> int:
        """Entropy quality metrics. Unsupported index reads as zero."""
        self.n_est += 1
        s = self.es.report()
        if index == EST_QUALITY:
            return _pack((16, s.h_min_q8_8), (16, s.confidence_q8_8),
                         (16, s.health_flags), (16, s.alarm_ctr))
        if index == EST_PHYSICAL:
            return _pack((16, s.temp_c_q8_8), (16, s.vdd_mv),
                         (16, s.osc_ppm), (16, 0))
        if index == EST_BINDING_LO:
            return int.from_bytes(self._acc[self._domain][8:16], "big")
        if index == EST_BINDING_HI:
            return int.from_bytes(self._acc[self._domain][0:8], "big")
        if index == EST_FRESHNESS:
            return self._freshness
        return 0

    # -- zkae.info  rd, rs1 ---------------------------------------------
    def zkae_info(self, index: int) -> int:
        """Implementation identity and versions. Unsupported index reads zero."""
        self.n_info += 1
        s = self.es.report()
        if index == INFO_VERSION:
            return _pack((16, EVIDENCE_FORMAT_VERSION), (16, IMPL_VERSION),
                         (8, EST_INDICES), (8, INFO_INDICES),
                         (8, s.source_type), (8, 0))
        if index == INFO_PROFILE:
            return _pack((32, s.es_profile_id), (32, s.config_digest))
        if index == INFO_EPOCH:
            return _pack((32, s.boot_id), (32, 0))
        return 0

    # -- convenience -----------------------------------------------------
    def evidence(self) -> bytes:
        """Canonical snapshot: every readable index, big-endian, in order.

        This is the blob DICE measures and signs. Producing it costs eight
        register reads and no cryptography on the entropy subsystem's side.
        """
        words = [self.zkae_est(i) for i in range(EST_INDICES)]
        words += [self.zkae_info(i) for i in range(INFO_INDICES)]
        return b"".join(w.to_bytes(8, "big") for w in words)


# ---------------------------------------------------------- evidence decoding

@dataclass(frozen=True)
class Evidence:
    """Decoded view of the 64-byte snapshot."""

    state: SourceState
    binding: bytes
    freshness: int
    evidence_format_version: int
    impl_version: int
    est_indices: int
    info_indices: int

    @classmethod
    def unpack(cls, raw: bytes) -> "Evidence":
        if len(raw) != EVIDENCE_LEN:
            raise ValueError(f"evidence must be {EVIDENCE_LEN} B, got {len(raw)}")
        w = list(struct.unpack(">8Q", raw))

        quality, physical = w[EST_QUALITY], w[EST_PHYSICAL]
        version, profile, epoch = w[EST_INDICES + INFO_VERSION], \
            w[EST_INDICES + INFO_PROFILE], w[EST_INDICES + INFO_EPOCH]

        state = SourceState(
            h_min_q8_8=(quality >> 48) & 0xFFFF,
            confidence_q8_8=(quality >> 32) & 0xFFFF,
            health_flags=(quality >> 16) & 0xFFFF,
            alarm_ctr=quality & 0xFFFF,
            temp_c_q8_8=(physical >> 48) & 0xFFFF,
            vdd_mv=(physical >> 32) & 0xFFFF,
            osc_ppm=_u16_signed((physical >> 16) & 0xFFFF),
            es_profile_id=(profile >> 32) & 0xFFFF_FFFF,
            config_digest=profile & 0xFFFF_FFFF,
            source_type=(version >> 8) & 0xFF,
            boot_id=(epoch >> 32) & 0xFFFF_FFFF,
        )
        return cls(
            state=state,
            binding=w[EST_BINDING_HI].to_bytes(8, "big")
            + w[EST_BINDING_LO].to_bytes(8, "big"),
            freshness=w[EST_FRESHNESS],
            evidence_format_version=(version >> 48) & 0xFFFF,
            impl_version=(version >> 32) & 0xFFFF,
            est_indices=(version >> 24) & 0xFF,
            info_indices=(version >> 16) & 0xFF,
        )


def health_summary(est_quality_word: int) -> int:
    """The one quality field a profile-ignorant consumer is allowed to read."""
    return (est_quality_word >> HEALTH_SUMMARY_SHIFT) & HEALTH_SUMMARY_MASK


@dataclass(frozen=True)
class GenericView:
    """What a consumer can use knowing nothing about the entropy source.

    This is the executable form of the architectural/profile-defined split: a
    relying party that does not recognise `es_profile_id` still gets a binding
    to check, an epoch to order on, and enough to fail closed. It gets no
    numbers, because the numbers belong to a profile it has never seen.
    """

    evidence_format_version: int
    es_profile_id: int
    config_digest: int
    boot_id: int
    est_indices: int
    info_indices: int
    binding: bytes
    freshness: int
    health_ok: bool

    def describe(self) -> str:
        return (f"format=0x{self.evidence_format_version:04x} "
                f"profile=0x{self.es_profile_id:08x} "
                f"indices={self.est_indices}+{self.info_indices} "
                f"epoch=({self.boot_id},{self.freshness}) "
                f"health={'ok' if self.health_ok else 'FAILING'}")


def generic_view(raw: bytes) -> GenericView:
    """Decode only the architecturally-fixed fields of a snapshot."""
    if len(raw) < EVIDENCE_LEN:
        raise ValueError(f"snapshot shorter than {EVIDENCE_LEN} B")
    w = list(struct.unpack(">8Q", raw[:EVIDENCE_LEN]))
    version = w[EST_INDICES + INFO_VERSION]
    profile = w[EST_INDICES + INFO_PROFILE]
    epoch = w[EST_INDICES + INFO_EPOCH]
    return GenericView(
        evidence_format_version=(version >> 48) & 0xFFFF,
        es_profile_id=(profile >> 32) & 0xFFFF_FFFF,
        config_digest=profile & 0xFFFF_FFFF,
        boot_id=(epoch >> 32) & 0xFFFF_FFFF,
        est_indices=(version >> 24) & 0xFF,
        info_indices=(version >> 16) & 0xFF,
        binding=w[EST_BINDING_HI].to_bytes(8, "big")
        + w[EST_BINDING_LO].to_bytes(8, "big"),
        freshness=w[EST_FRESHNESS],
        health_ok=health_summary(w[EST_QUALITY]) == HEALTH_OK,
    )


def expected_binding(samples: list[int], contexts: list[int]) -> bytes:
    """What a consumer computes from the samples it received.

    If this matches EST_BINDING, the evidence describes the source that
    produced exactly these bits -- which is the difference between "some
    entropy was healthy" and "my entropy came from a healthy source".
    """
    acc = bytes(ACC_LEN)
    for sample, context in zip(samples, contexts):
        acc = hashlib.sha256(
            acc + (context & 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "big")
            + (sample & 0xFFFF).to_bytes(2, "big")
        ).digest()[:ACC_LEN]
    return acc
