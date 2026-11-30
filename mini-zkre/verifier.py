"""Off-target verifier: runs on the relying party, never on the device.

Checks, in order, and noting which layer each check actually comes from:

  1. origin      -- signature under the enrolled platform key      [DICE]
  2. freshness   -- the quote answers this challenge                [DICE]
  3. anti-replay -- (boot_id, freshness) strictly increases         [ZKee + DICE]
  4. binding     -- the evidence covers the bits the consumer used  [ZKee]
  5. policy      -- reported quality is acceptable                  [ZKee]

Only 4 and 5 are properties ZKee contributes. 1 and 2 would hold for any DICE
evidence package. Nothing here checks the *quality* of the delivered bits;
there is no such check to write.

`verify()` takes the raw 64-byte snapshot; `verify_eat()` takes the same
snapshot inside a COSE_Sign1 EAT. They share every check after the signature,
and that is the point of having both: the evidence object is a wire format, not
a second trust model.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import nacl.exceptions
from nacl.signing import VerifyKey

from dice import Quote
from evidence_object import (
    COSE_ALG_EDDSA,
    EAT_NONCE,
    LIFECYCLE_TRANSACTION,
    LIFECYCLES,
    ZKAE_CLAIM,
    EvidenceObject,
    claims_equal,
    cose_sign1_decode,
    lifecycle_is_consistent,
    zkae_claims,
)
from zkre_model import (
    EVIDENCE_FORMAT_VERSION,
    HEALTH_OK,
    Evidence,
    SourceState,
)


@dataclass
class Verdict:
    accepted: bool
    reason: str
    source: str = ""     # which layer produced the verdict

    def __bool__(self) -> bool:
        return self.accepted


@dataclass
class EntropyPolicy:
    """What the relying party is willing to accept. Lives off-device."""

    allowed_profiles: frozenset[int] = frozenset({0x51D5_0001})
    expected_config_digest: int | None = 0xA71C_3F02
    min_h_min: float = 0.85          # bits per bit
    min_confidence: float = 0.95
    temp_range_c: tuple[float, float] = (-40.0, 105.0)
    vdd_range_mv: tuple[int, int] = (1620, 1980)
    max_abs_osc_ppm: int = 5_000
    max_alarms: int = 0

    # Which evidence lifecycles this party will act on. A relying party issuing
    # a certificate wants transaction-bound evidence and should refuse a
    # boot-time reading; a fleet monitor wants exactly the opposite. Naming the
    # three lifecycles is what makes that a policy line rather than a comment.
    allowed_lifecycles: frozenset[str] = field(
        default_factory=lambda: frozenset(LIFECYCLES))

    def check(self, s: SourceState) -> str | None:
        if s.es_profile_id not in self.allowed_profiles:
            return f"unknown ES profile 0x{s.es_profile_id:08x}"
        if (self.expected_config_digest is not None
                and s.config_digest != self.expected_config_digest):
            return f"ES config digest mismatch (0x{s.config_digest:08x})"
        if s.health_flags != HEALTH_OK:
            return f"health tests failing (flags=0x{s.health_flags:04x})"
        if s.h_min < self.min_h_min:
            return f"reported H_min {s.h_min:.3f} < {self.min_h_min:.3f} b/b"
        if s.confidence < self.min_confidence:
            return f"estimator confidence {s.confidence:.3f} too low"
        lo, hi = self.temp_range_c
        if not lo <= s.temp_c <= hi:
            return f"temperature {s.temp_c:.1f} C out of band"
        lo_v, hi_v = self.vdd_range_mv
        if not lo_v <= s.vdd_mv <= hi_v:
            return f"supply {s.vdd_mv} mV out of band"
        if abs(s.osc_ppm) > self.max_abs_osc_ppm:
            return f"source frequency deviation {s.osc_ppm:+d} ppm out of band"
        if s.alarm_ctr > self.max_alarms:
            return f"{s.alarm_ctr} health alarms since reset"
        return None


class RelyingParty:
    def __init__(self, policy: EntropyPolicy | None = None):
        self.policy = policy or EntropyPolicy()
        self._keys: dict[str, bytes] = {}
        self._high_water: dict[str, tuple[int, int]] = {}

    def enrol(self, device_id: str, platform_pubkey: bytes) -> None:
        """Provisioning: bind a device identity to its DICE attestation key."""
        self._keys[device_id] = platform_pubkey

    def verify(self, device_id: str, quote: Quote, expected_nonce: bytes,
               consumer_binding: bytes | None = None) -> Verdict:
        if device_id not in self._keys:
            return Verdict(False, f"device '{device_id}' not enrolled", "DICE")

        try:
            VerifyKey(self._keys[device_id]).verify(
                quote.signed_region(), quote.signature)
        except nacl.exceptions.BadSignatureError:
            return Verdict(False, "bad signature: not the enrolled device", "DICE")

        if quote.nonce != expected_nonce:
            return Verdict(False, "nonce mismatch: not an answer to our challenge",
                           "DICE")

        # The raw path models transaction evidence. Without the consumer's own
        # recomputation there is no C3 claim to verify.
        return self._check_evidence(device_id, quote.evidence, consumer_binding,
                                    require_binding=True)

    def verify_eat(self, device_id: str, blob: bytes, expected_nonce: bytes,
                   consumer_binding: bytes | None = None) -> Verdict:
        """Same device, same evidence, COSE_Sign1 EAT on the wire.

        Every check after the signature is the shared one. What the envelope
        adds is a lifecycle label to police and a claim set that a verifier
        which has never heard of ZKee can still parse down to `core`.
        """
        if device_id not in self._keys:
            return Verdict(False, f"device '{device_id}' not enrolled", "DICE")

        try:
            msg = cose_sign1_decode(blob)
        except Exception as exc:   # broad: cbor2 raises its own decode errors
            return Verdict(False, f"malformed evidence object: {exc}", "DICE")

        if msg.alg != COSE_ALG_EDDSA:
            return Verdict(False, f"unexpected COSE algorithm {msg.alg}", "DICE")

        try:
            VerifyKey(self._keys[device_id]).verify(
                msg.signed_region(), msg.signature)
        except nacl.exceptions.BadSignatureError:
            return Verdict(False, "bad signature: not the enrolled device", "DICE")

        claims = msg.claims()
        if claims.get(EAT_NONCE) != expected_nonce:
            return Verdict(False, "nonce mismatch: not an answer to our challenge",
                           "DICE")

        zk = claims.get(ZKAE_CLAIM)
        if not isinstance(zk, dict) or not isinstance(zk.get("raw"), bytes):
            return Verdict(False, "evidence object carries no ZKee snapshot", "ZKee")

        raw, lifecycle = zk["raw"], zk.get("lifecycle")
        if lifecycle not in self.policy.allowed_lifecycles:
            return Verdict(False,
                           f"policy: lifecycle '{lifecycle}' not accepted for this "
                           f"decision", "ZKee")

        try:
            ev = Evidence.unpack(raw)
        except ValueError as exc:
            return Verdict(False, f"undecodable snapshot: {exc}", "ZKee")

        why = lifecycle_is_consistent(ev, lifecycle)
        if why is not None:
            return Verdict(False, f"lifecycle: {why}", "ZKee")

        # The serialised core claims must agree with the register words they
        # were derived from. Catches an attester that misdescribes its own
        # input; deliberately does not touch `profile`, which is not this
        # verifier's business unless it recognises the profile id.
        rebuilt = zkae_claims(EvidenceObject(raw=raw, lifecycle=lifecycle,
                                             nonce=expected_nonce))
        if not claims_equal(zk.get("core"), rebuilt["core"]):
            return Verdict(False,
                           "core claims disagree with the snapshot they describe",
                           "ZKee")

        return self._check_evidence(
            device_id, raw, consumer_binding,
            require_binding=lifecycle == LIFECYCLE_TRANSACTION)

    # -- everything the two paths share ----------------------------------
    def _check_evidence(self, device_id: str, raw: bytes,
                        consumer_binding: bytes | None, *,
                        require_binding: bool) -> Verdict:
        ev = Evidence.unpack(raw)
        if ev.evidence_format_version != EVIDENCE_FORMAT_VERSION:
            return Verdict(False,
                           f"unsupported evidence format 0x{ev.evidence_format_version:04x}",
                           "ZKee")

        epoch = (ev.state.boot_id, ev.freshness)
        seen = self._high_water.get(device_id)
        if seen is not None and epoch <= seen:
            return Verdict(False,
                           f"replay: (boot_id, freshness)={epoch} not ahead of {seen}",
                           "ZKee + DICE")

        if require_binding and consumer_binding is None:
            return Verdict(False,
                           "binding required: transaction evidence has no "
                           "consumer-computed binding", "ZKee")

        if consumer_binding is not None and ev.binding != consumer_binding:
            return Verdict(False,
                           "binding mismatch: this evidence is not about the bits "
                           "the consumer received", "ZKee")

        why = self.policy.check(ev.state)
        if why is not None:
            return Verdict(False, f"policy: {why}", "ZKee")

        self._high_water[device_id] = epoch
        return Verdict(True, "quote accepted", "ZKee + DICE")
