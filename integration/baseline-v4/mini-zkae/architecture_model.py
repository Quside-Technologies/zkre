"""Executable model of the reviewed Zkae security architecture.

The original ``zkae_model`` remains the executable baseline profile.  This
module models the next profile: a fourth control instruction, transaction
initialisation with a full challenge, immutable coherent captures, transaction
interval summaries, source-wide continuous state, and domain generations.

No operation writes accumulator contents.  Domain selection and destruction
are trusted-platform operations rather than guest-visible Zkae instructions.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field, replace

from zkae_model import (
    ACC_LEN,
    HEALTH_BIST_FAIL,
    HEALTH_OK,
    OPST_BIST,
    OPST_DEAD,
    OPST_ES16,
    TOPOLOGY_REPORTS_RESEED,
    EntropySource,
    SourceState,
    _u16_signed,
    sample_of,
    status_word,
)


# Fourth instruction: zkae.ctrl rd, rs1, rs2.  rs1 selects one operation and
# rs2 supplies its operand.  The instruction controls only the current
# hardware-selected domain and never accepts accumulator contents or a domain
# identifier from software.
CTRL_TXN_BEGIN = 0
CTRL_CTX_ABSORB = 1
CTRL_TXN_SEAL = 2
CTRL_CAPTURE_TXN = 3
CTRL_CAPTURE_SOURCE = 4
CTRL_CAPTURE_RELEASE = 5

CTRL_OK = 0
CTRL_BAD_STATE = 1
CTRL_BAD_LENGTH = 2
CTRL_NO_CAPTURE = 3
CTRL_COUNTER_EXHAUSTED = 4
CTRL_CAPTURE_BUSY = 5

CAPTURE_NONE = 0
CAPTURE_TRANSACTION = 1
CAPTURE_SOURCE = 2

# Format version 4 adds the reseed and seed-snapshot words EST[18..21] and
# INFO[4] ASSURANCE to the version-3 bank. The descriptor advertises the new
# counts, which is the discoverability mechanism the architecture claims,
# exercised for real.
ARCH_FORMAT_VERSION = 0x0004
ARCH_IMPL_VERSION = 0x0200
ARCH_EST_WORDS = 22
ARCH_INFO_WORDS = 5
ARCH_WORDS = ARCH_EST_WORDS + ARCH_INFO_WORDS
ARCH_EVIDENCE_LEN = ARCH_WORDS * 8

MAX_U32 = 0xFFFF_FFFF
MAX_U64 = 0xFFFF_FFFF_FFFF_FFFF
MAX_CAPTURE_GENERATION = 0x0FFF_FFFF_FFFF_FFFF

TXN_INIT_TAG = b"ZKAE-TXN-v1\x00"
SAMPLE_TAG = b"ZKAE-SAMPLE-v1\x00"

# Modelling-only tags. The DRBG of a topology-4 subsystem is not part of the
# Zkae interface; it is modelled here so that "delivered bits derive from a
# seed" is executable rather than asserted.
DRBG_SEED_TAG = b"MODEL-DRBG-SEED-v1\x00"
DRBG_EXPAND_TAG = b"MODEL-DRBG-EXPAND-v1\x00"


def ctrl_result(status: int, generation: int = 0) -> int:
    return ((status & 0xF) << 60) | (generation & 0x0FFF_FFFF_FFFF_FFFF)


def ctrl_status(word: int) -> int:
    return (word >> 60) & 0xF


def ctrl_generation(word: int) -> int:
    return word & 0x0FFF_FFFF_FFFF_FFFF


def canonical_transaction_context(nonce: bytes, operation_id: bytes) -> bytes:
    """Length-delimited full transaction context absorbed by zkae.ctrl."""
    if len(nonce) > 0xFFFF or len(operation_id) > 0xFFFF:
        raise ValueError("nonce and operation id are limited to 65535 bytes")
    return (len(nonce).to_bytes(2, "big") + nonce
            + len(operation_id).to_bytes(2, "big") + operation_id)


def initial_binding(domain: int, domain_generation: int,
                    transaction_context: bytes) -> bytes:
    return hashlib.sha256(
        TXN_INIT_TAG
        + domain.to_bytes(4, "big")
        + domain_generation.to_bytes(8, "big")
        + transaction_context
    ).digest()[:ACC_LEN]


def fold_sample(accumulator: bytes, context: int, sample: int) -> bytes:
    return hashlib.sha256(
        SAMPLE_TAG
        + accumulator
        + (context & 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "big")
        + (sample & 0xFFFF).to_bytes(2, "big")
    ).digest()[:ACC_LEN]


def expected_transaction_binding(samples: list[int], contexts: list[int], *,
                                 nonce: bytes, operation_id: bytes,
                                 domain: int,
                                 domain_generation: int) -> bytes:
    if len(samples) != len(contexts):
        raise ValueError("samples and contexts must have equal length")
    acc = initial_binding(
        domain, domain_generation,
        canonical_transaction_context(nonce, operation_id),
    )
    for sample, context in zip(samples, contexts):
        acc = fold_sample(acc, context, sample)
    return acc


@dataclass
class IntervalSummary:
    """Sticky extrema over a transaction or source-monitoring interval."""

    sample_count: int = 0
    sticky_health: int = HEALTH_OK
    alarm_total: int = 0
    worst_h_min_q8_8: int = 0xFFFF
    worst_confidence_q8_8: int = 0xFFFF
    min_temp_q8_8: int = 0x7FFF
    max_temp_q8_8: int = -0x8000
    min_vdd_mv: int = 0xFFFF
    max_vdd_mv: int = 0
    min_osc_ppm: int = 0x7FFF
    max_osc_ppm: int = -0x8000
    config_changes: int = 0
    _last_config: int | None = field(default=None, repr=False)

    def observe(self, state: SourceState, *, delivered: bool) -> None:
        if delivered:
            self.sample_count += 1
        self.sticky_health |= state.health_flags
        self.alarm_total = max(self.alarm_total, state.alarm_ctr)
        self.worst_h_min_q8_8 = min(self.worst_h_min_q8_8,
                                   state.h_min_q8_8)
        self.worst_confidence_q8_8 = min(self.worst_confidence_q8_8,
                                        state.confidence_q8_8)
        temp = _u16_signed(state.temp_c_q8_8 & 0xFFFF)
        self.min_temp_q8_8 = min(self.min_temp_q8_8, temp)
        self.max_temp_q8_8 = max(self.max_temp_q8_8, temp)
        self.min_vdd_mv = min(self.min_vdd_mv, state.vdd_mv)
        self.max_vdd_mv = max(self.max_vdd_mv, state.vdd_mv)
        self.min_osc_ppm = min(self.min_osc_ppm, state.osc_ppm)
        self.max_osc_ppm = max(self.max_osc_ppm, state.osc_ppm)
        if self._last_config is not None and state.config_digest != self._last_config:
            self.config_changes += 1
        self._last_config = state.config_digest

    def clone(self) -> "IntervalSummary":
        return replace(self)


@dataclass
class DomainState:
    generation: int = 1
    accumulator: bytes = bytes(ACC_LEN)
    context_expected: int = 0
    context_bytes: bytearray = field(default_factory=bytearray)
    sealed: bool = False
    active: bool = False
    first_freshness: int = 0
    last_freshness: int = 0
    interval: IntervalSummary = field(default_factory=IntervalSummary)

    def erase(self) -> None:
        if self.generation == MAX_U32:
            raise OverflowError("domain generation exhausted")
        self.generation += 1
        self.accumulator = bytes(ACC_LEN)
        self.context_expected = 0
        self.context_bytes.clear()
        self.sealed = False
        self.active = False
        self.first_freshness = 0
        self.last_freshness = 0
        self.interval = IntervalSummary()


@dataclass(frozen=True)
class CapturedEvidence:
    lifecycle: int
    capture_generation: int
    domain: int
    domain_generation: int
    boot_id: int
    measurement_generation: int
    checkpoint_sequence: int
    source_sample_sequence: int
    first_freshness: int
    last_freshness: int
    binding: bytes
    state: SourceState
    transaction_interval: IntervalSummary
    continuous_interval: IntervalSummary
    reseed_generation: int = 0
    samples_since_reseed: int = 0
    # The source report frozen when the current seed was drawn. None for a
    # topology that does not expand, and the only measurement that describes
    # the entropy topology-4 output is actually derived from.
    seed_state: SourceState | None = None
    seed_measurement_generation: int = 0

    @staticmethod
    def _summary_words(summary: IntervalSummary) -> list[int]:
        def u16(value: int) -> int:
            return value & 0xFFFF

        return [
            summary.sample_count & 0xFFFF_FFFF_FFFF_FFFF,
            ((summary.sticky_health & 0xFFFF) << 48)
            | ((summary.alarm_total & 0xFFFF) << 32)
            | ((summary.worst_h_min_q8_8 & 0xFFFF) << 16)
            | (summary.worst_confidence_q8_8 & 0xFFFF),
            (u16(summary.min_temp_q8_8) << 48)
            | (u16(summary.max_temp_q8_8) << 32)
            | ((summary.min_vdd_mv & 0xFFFF) << 16)
            | (summary.max_vdd_mv & 0xFFFF),
            (u16(summary.min_osc_ppm) << 48)
            | (u16(summary.max_osc_ppm) << 32)
            | (summary.config_changes & 0xFFFF_FFFF),
        ]

    def words(self) -> list[int]:
        state = self.state
        quality = ((state.h_min_q8_8 & 0xFFFF) << 48) \
            | ((state.confidence_q8_8 & 0xFFFF) << 32) \
            | ((state.health_flags & 0xFFFF) << 16) \
            | (state.alarm_ctr & 0xFFFF)
        physical = ((state.temp_c_q8_8 & 0xFFFF) << 48) \
            | ((state.vdd_mv & 0xFFFF) << 32) \
            | ((state.osc_ppm & 0xFFFF) << 16)
        version = ((ARCH_FORMAT_VERSION & 0xFFFF) << 48) \
            | ((ARCH_IMPL_VERSION & 0xFFFF) << 32) \
            | ((ARCH_EST_WORDS & 0xFF) << 24) \
            | ((ARCH_INFO_WORDS & 0xFF) << 16) \
            | ((self.lifecycle & 0xFF) << 8) \
            | (state.source_type & 0xFF)
        profile = ((state.es_profile_id & 0xFFFF_FFFF) << 32) \
            | (state.config_digest & 0xFFFF_FFFF)
        domain = ((self.domain & 0xFFFF_FFFF) << 32) \
            | (self.domain_generation & 0xFFFF_FFFF)
        # How far the delivered bits are from the physics the EST words
        # describe. Zero throughout for a topology that does not expand.
        reseed = ((self.reseed_generation & 0xFFFF_FFFF) << 32) \
            | (self.samples_since_reseed & 0xFFFF_FFFF)
        if self.seed_state is None:
            seed_quality = seed_physical = seed_generation = 0
        else:
            seed = self.seed_state
            seed_quality = ((seed.h_min_q8_8 & 0xFFFF) << 48) \
                | ((seed.confidence_q8_8 & 0xFFFF) << 32) \
                | ((seed.health_flags & 0xFFFF) << 16) \
                | (seed.alarm_ctr & 0xFFFF)
            seed_physical = ((seed.temp_c_q8_8 & 0xFFFF) << 48) \
                | ((seed.vdd_mv & 0xFFFF) << 32) \
                | ((seed.osc_ppm & 0xFFFF) << 16)
            seed_generation = self.seed_measurement_generation
        assurance = ((state.topology & 0xFF) << 56) \
            | ((state.eligibility & 0xFFFF) << 40) \
            | ((state.cert_scheme & 0xFF) << 32) \
            | (state.cert_reference & 0xFFFF_FFFF)
        # EST indices first, then INFO indices, matching the architectural
        # indexed read-out and the canonical evidence ordering.
        words = [
            quality,
            physical,
            int.from_bytes(self.binding[8:], "big"),
            int.from_bytes(self.binding[:8], "big"),
            self.first_freshness,
            self.last_freshness,
            self.capture_generation,
            self.measurement_generation,
            self.checkpoint_sequence,
            self.source_sample_sequence,
        ]
        words.extend(self._summary_words(self.transaction_interval))
        words.extend(self._summary_words(self.continuous_interval))
        # EST[18] reseed state, EST[19..21] the frozen seed snapshot.
        words.extend([reseed, seed_quality, seed_physical, seed_generation])
        words.extend([version, profile, self.boot_id, domain, assurance])
        assert len(words) == ARCH_WORDS
        return words

    def pack(self) -> bytes:
        return struct.pack(f">{ARCH_WORDS}Q", *self.words())


class ZkaeArchitectureDevice:
    """A hart implementing zkae.rnd/est/info/ctrl for the reviewed profile."""

    def __init__(self, device_id: str, seed: bytes, *, domains: int = 1,
                 boot_id: int = 1, nominal: SourceState | None = None):
        if domains < 1:
            raise ValueError("at least one security domain is required")
        if not 1 <= boot_id <= MAX_U64:
            raise ValueError("boot_id must be a non-zero 64-bit monotonic epoch")
        self.device_id = device_id
        self._seed = seed
        self.es = EntropySource(
            seed, nominal=replace(nominal or SourceState(), boot_id=boot_id))
        self._domains = [DomainState() for _ in range(domains)]
        self._domain = 0
        self._freshness = 0
        self._capture_generation = 0
        self._measurement_generation = 0
        self._last_report: SourceState | None = None
        self._checkpoint_sequence = 0
        self._source_sample_sequence = 0
        self._continuous = IntervalSummary()
        self._captured: CapturedEvidence | None = None
        # A DRBG-tap subsystem is seeded once before it can expand, so its
        # first reseed generation is one. Every other topology reports zero.
        self._expands = self.es.nominal.topology in TOPOLOGY_REPORTS_RESEED
        self._reseed_generation = 1 if self._expands else 0
        self._samples_since_reseed = 0
        self._drbg: bytes | None = None
        self._seed_state: SourceState | None = None
        self._seed_measurement_generation = 0
        self.n_rnd = self.n_est = self.n_info = self.n_ctrl = 0
        if self._expands:
            self._draw_seed()

    @property
    def domain(self) -> int:
        return self._domain

    @property
    def domain_generation(self) -> int:
        return self._domains[self._domain].generation

    def domain_generation_for(self, domain: int) -> int:
        """Trusted-monitor discovery; not a guest-visible Zkae operation."""
        if not 0 <= domain < len(self._domains):
            raise ValueError(f"domain {domain} outside 0..{len(self._domains)-1}")
        return self._domains[domain].generation

    def enter_domain(self, domain: int) -> None:
        """Trusted-monitor operation; not guest-visible architectural state."""
        if not 0 <= domain < len(self._domains):
            raise ValueError(f"domain {domain} outside 0..{len(self._domains)-1}")
        self._domain = domain

    def destroy_domain(self, domain: int) -> None:
        """Trusted destruction/reassignment: erase and advance generation."""
        if not 0 <= domain < len(self._domains):
            raise ValueError(f"domain {domain} outside 0..{len(self._domains)-1}")
        self._domains[domain].erase()
        if (self._captured is not None
                and self._captured.lifecycle == CAPTURE_TRANSACTION
                and self._captured.domain == domain):
            self._captured = None

    def abort_transaction(self, domain: int | None = None) -> None:
        """Trusted abort path: erase transaction state without evidence."""
        selected = self._domain if domain is None else domain
        if not 0 <= selected < len(self._domains):
            raise ValueError("domain outside implemented range")
        generation = self._domains[selected].generation
        self._domains[selected] = DomainState(generation=generation)
        if (self._captured is not None
                and self._captured.lifecycle == CAPTURE_TRANSACTION
                and self._captured.domain == selected):
            self._captured = None

    def platform_reset(self, new_boot_id: int) -> None:
        """Model warm/cold reset under a new rollback-protected boot epoch."""
        current = self.es.nominal.boot_id
        if not current < new_boot_id <= MAX_U64:
            raise ValueError("reset boot_id must strictly advance")
        domain_count = len(self._domains)
        self.es = EntropySource(
            self._seed, nominal=replace(self.es.nominal, boot_id=new_boot_id))
        self._domains = [DomainState() for _ in range(domain_count)]
        self._domain = 0
        self._freshness = 0
        self._capture_generation = 0
        self._measurement_generation = 0
        self._last_report = None
        self._checkpoint_sequence = 0
        self._source_sample_sequence = 0
        self._continuous = IntervalSummary()
        self._captured = None
        self._reseed_generation = 1 if self._expands else 0
        self._samples_since_reseed = 0
        self._drbg = None
        self._seed_state = None
        self._seed_measurement_generation = 0
        if self._expands:
            self._draw_seed()

    def _draw_seed(self) -> None:
        """Seed the modelled DRBG from the physical entropy source.

        The source report at this instant is frozen with the seed. It is the
        only measurement that describes the entropy the delivered bits are
        derived from, and without it a topology-4 capture would pair a
        healthy current reading with output grown from a bad seed.

        The draw is observed but not counted as delivered: a seed does not
        reach software, so it does not belong in a delivered-sample count,
        while the source state it was taken under does belong in the
        continuous interval.
        """
        state = self.es.report()
        self._observe(state, delivered=False, transaction=False)
        self._drbg = hashlib.sha256(DRBG_SEED_TAG + self.es.deliver()).digest()
        self._seed_state = state
        self._seed_measurement_generation = self._measurement_generation
        self._samples_since_reseed = 0

    def reseed(self) -> None:
        """The RBG reseeds its DRBG from the physical source.

        A trusted-platform event rather than a Zkae instruction: software
        cannot ask for it and cannot suppress the counter that records it.
        Only a DRBG-tap subsystem has anything to reseed.
        """
        if not self._expands:
            raise RuntimeError("topology does not expand a DRBG")
        if self._reseed_generation == MAX_U32:
            raise OverflowError("reseed generation exhausted")
        self._reseed_generation += 1
        self._draw_seed()

    def _observe(self, state: SourceState, *, delivered: bool,
                 transaction: bool) -> None:
        if self._last_report is None or state != self._last_report:
            if self._measurement_generation == MAX_U64:
                raise OverflowError("measurement generation exhausted")
            self._measurement_generation += 1
            self._last_report = state
        self._continuous.observe(state, delivered=delivered)
        if transaction:
            self._domains[self._domain].interval.observe(state,
                                                         delivered=delivered)

    def zkae_ctrl(self, operation: int, operand: int = 0) -> int:
        self.n_ctrl += 1
        domain = self._domains[self._domain]

        if operation == CTRL_TXN_BEGIN:
            if operand < 0 or operand > 0xFFFF:
                return ctrl_result(CTRL_BAD_LENGTH)
            domain.accumulator = bytes(ACC_LEN)
            domain.context_expected = operand
            domain.context_bytes.clear()
            domain.sealed = False
            domain.active = False
            domain.first_freshness = 0
            domain.last_freshness = 0
            domain.interval = IntervalSummary()
            return ctrl_result(CTRL_OK)

        if operation == CTRL_CTX_ABSORB:
            if domain.sealed or len(domain.context_bytes) >= domain.context_expected:
                return ctrl_result(CTRL_BAD_STATE)
            remaining = domain.context_expected - len(domain.context_bytes)
            domain.context_bytes.extend(
                operand.to_bytes(8, "big")[:min(8, remaining)])
            return ctrl_result(CTRL_OK)

        if operation == CTRL_TXN_SEAL:
            if domain.sealed or len(domain.context_bytes) != domain.context_expected:
                return ctrl_result(CTRL_BAD_LENGTH)
            domain.accumulator = initial_binding(
                self._domain, domain.generation, bytes(domain.context_bytes))
            domain.sealed = True
            domain.active = True
            return ctrl_result(CTRL_OK)

        if operation == CTRL_CAPTURE_TXN:
            if not domain.active or domain.interval.sample_count == 0:
                return ctrl_result(CTRL_BAD_STATE)
            return self._capture(CAPTURE_TRANSACTION)

        if operation == CTRL_CAPTURE_SOURCE:
            return self._capture(CAPTURE_SOURCE)

        if operation == CTRL_CAPTURE_RELEASE:
            if self._captured is None:
                return ctrl_result(CTRL_NO_CAPTURE)
            self._captured = None
            return ctrl_result(CTRL_OK)

        return ctrl_result(CTRL_BAD_STATE)

    def begin_transaction(self, nonce: bytes, operation_id: bytes) -> None:
        """Software helper emitting BEGIN, ABSORB* and SEAL control operations."""
        context = canonical_transaction_context(nonce, operation_id)
        if ctrl_status(self.zkae_ctrl(CTRL_TXN_BEGIN, len(context))) != CTRL_OK:
            raise RuntimeError("transaction begin failed")
        for offset in range(0, len(context), 8):
            chunk = context[offset:offset + 8].ljust(8, b"\x00")
            if ctrl_status(self.zkae_ctrl(
                    CTRL_CTX_ABSORB, int.from_bytes(chunk, "big"))) != CTRL_OK:
                raise RuntimeError("transaction context absorption failed")
        if ctrl_status(self.zkae_ctrl(CTRL_TXN_SEAL)) != CTRL_OK:
            raise RuntimeError("transaction seal failed")

    def zkae_rnd(self, flags: int = 0, context: int = 0) -> int:
        del flags  # blocking behavior is outside this functional model
        domain = self._domains[self._domain]
        state = self.es.report()
        if state.health_flags & HEALTH_BIST_FAIL:
            self._observe(state, delivered=False, transaction=domain.active)
            return status_word(OPST_BIST)
        if not domain.active or not domain.sealed:
            return status_word(OPST_BIST)
        if (self._freshness == MAX_U64
                or self._source_sample_sequence == MAX_U64
                or ((self._last_report is None or state != self._last_report)
                    and self._measurement_generation == MAX_U64)):
            return status_word(OPST_DEAD)
        # A reseed distance that can no longer be reported is a reseed
        # distance the relying party would have to guess at. Refuse to
        # deliver rather than under-report how far this is from the physics.
        if self._expands and self._samples_since_reseed == MAX_U32:
            return status_word(OPST_DEAD)

        if self._expands:
            # Delivery is DRBG expansion. The physical source is not on this
            # path; it is on the path that produced the seed, which is why
            # the seed snapshot of EST[19..21] exists.
            self._drbg = hashlib.sha256(DRBG_EXPAND_TAG + self._drbg).digest()
            block = self._drbg
        else:
            block = self.es.deliver()
        sample = sample_of(status_word(OPST_ES16,
                                       int.from_bytes(block[:2], "big")))
        self._freshness += 1
        self._source_sample_sequence += 1
        if self._expands:
            self._samples_since_reseed += 1
        if domain.first_freshness == 0:
            domain.first_freshness = self._freshness
        domain.last_freshness = self._freshness
        domain.accumulator = fold_sample(domain.accumulator, context, sample)
        self._observe(state, delivered=True, transaction=True)
        return status_word(OPST_ES16, sample)

    def _capture(self, lifecycle: int) -> int:
        # A hart has one immutable read-out latch. Never replace evidence while
        # a trusted collector may still be reading it.
        if self._captured is not None:
            return ctrl_result(CTRL_CAPTURE_BUSY)
        state = self.es.report()
        domain = self._domains[self._domain]
        if (self._capture_generation == MAX_CAPTURE_GENERATION
                or (lifecycle == CAPTURE_SOURCE
                    and self._checkpoint_sequence == MAX_U64)
                or ((self._last_report is None or state != self._last_report)
                    and self._measurement_generation == MAX_U64)):
            return ctrl_result(CTRL_COUNTER_EXHAUSTED)
        self._observe(state, delivered=False,
                      transaction=lifecycle == CAPTURE_TRANSACTION)
        self._capture_generation += 1
        if lifecycle == CAPTURE_SOURCE:
            self._checkpoint_sequence += 1
        self._captured = CapturedEvidence(
            lifecycle=lifecycle,
            capture_generation=self._capture_generation,
            domain=self._domain if lifecycle == CAPTURE_TRANSACTION else 0,
            domain_generation=(domain.generation
                               if lifecycle == CAPTURE_TRANSACTION else 0),
            boot_id=state.boot_id,
            measurement_generation=self._measurement_generation,
            checkpoint_sequence=self._checkpoint_sequence,
            source_sample_sequence=self._source_sample_sequence,
            first_freshness=(domain.first_freshness
                             if lifecycle == CAPTURE_TRANSACTION else 0),
            last_freshness=(domain.last_freshness
                            if lifecycle == CAPTURE_TRANSACTION else 0),
            binding=(domain.accumulator if lifecycle == CAPTURE_TRANSACTION
                     else bytes(ACC_LEN)),
            state=state,
            transaction_interval=(domain.interval.clone()
                                  if lifecycle == CAPTURE_TRANSACTION
                                  else IntervalSummary()),
            continuous_interval=self._continuous.clone(),
            reseed_generation=self._reseed_generation,
            samples_since_reseed=self._samples_since_reseed,
            seed_state=self._seed_state,
            seed_measurement_generation=self._seed_measurement_generation,
        )
        # A transaction capture is terminal. Further entropy delivery requires
        # a new BEGIN/ABSORB/SEAL sequence, so evidence cannot accidentally be
        # extended after the operation it appraises has closed.
        if lifecycle == CAPTURE_TRANSACTION:
            domain.active = False
            domain.sealed = False
        else:
            # Source checkpoints describe discrete intervals. A suppressed
            # checkpoint still advances its sequence before this reset, so the
            # relying party detects the resulting gap rather than losing it.
            self._continuous = IntervalSummary()
        return ctrl_result(CTRL_OK, self._capture_generation)

    def _captured_words(self) -> list[int]:
        if self._captured is None:
            raise RuntimeError("no captured evidence; execute zkae.ctrl capture")
        return self._captured.words()

    def zkae_est(self, index: int) -> int:
        self.n_est += 1
        words = self._captured_words()
        return words[index] if 0 <= index < ARCH_EST_WORDS else 0

    def zkae_info(self, index: int) -> int:
        self.n_info += 1
        words = self._captured_words()
        return (words[ARCH_EST_WORDS + index]
                if 0 <= index < ARCH_INFO_WORDS else 0)

    def evidence(self) -> bytes:
        words = [self.zkae_est(i) for i in range(ARCH_EST_WORDS)]
        words += [self.zkae_info(i) for i in range(ARCH_INFO_WORDS)]
        return struct.pack(f">{ARCH_WORDS}Q", *words)

    @property
    def captured(self) -> CapturedEvidence:
        if self._captured is None:
            raise RuntimeError("no captured evidence")
        return self._captured
