"""Relying-party appraisal for the coherent-capture architecture profile."""

from __future__ import annotations

import struct
from dataclasses import dataclass

import nacl.exceptions
from nacl.signing import VerifyKey

from architecture_model import (
    ARCH_EVIDENCE_LEN,
    ARCH_EST_WORDS,
    ARCH_FORMAT_VERSION,
    ARCH_INFO_WORDS,
    ARCH_WORDS,
    CAPTURE_SOURCE,
    CAPTURE_TRANSACTION,
)
from dice import Quote


EMPTY_SUMMARY_WORDS = (
    0x0000_0000_0000_0000,
    0x0000_0000_FFFF_FFFF,
    0x7FFF_8000_FFFF_0000,
    0x7FFF_8000_0000_0000,
)


@dataclass(frozen=True)
class ArchitectureEvidence:
    lifecycle: int
    boot_id: int
    capture_generation: int
    domain: int
    domain_generation: int
    measurement_generation: int
    checkpoint_sequence: int
    source_sample_sequence: int
    first_freshness: int
    last_freshness: int
    binding: bytes
    current_health: int
    transaction_sticky_health: int
    transaction_samples: int
    continuous_sticky_health: int
    continuous_samples: int

    @classmethod
    def unpack(cls, raw: bytes) -> "ArchitectureEvidence":
        if len(raw) != ARCH_EVIDENCE_LEN:
            raise ValueError(
                f"architecture evidence must be {ARCH_EVIDENCE_LEN} B")
        words = struct.unpack(f">{ARCH_WORDS}Q", raw)
        version = (words[20] >> 48) & 0xFFFF
        n_est = (words[20] >> 24) & 0xFF
        n_info = (words[20] >> 16) & 0xFF
        if (version != ARCH_FORMAT_VERSION
                or n_est != ARCH_EST_WORDS
                or n_info != ARCH_INFO_WORDS):
            raise ValueError("unsupported architecture evidence format")
        lifecycle = (words[20] >> 8) & 0xFF
        if words[1] & 0xFFFF or words[18] != 0 or words[19] != 0:
            raise ValueError("non-zero reserved evidence word")
        if words[6] >> 60:
            raise ValueError("capture generation exceeds architectural width")
        domain = (words[23] >> 32) & 0xFFFF_FFFF
        domain_generation = words[23] & 0xFFFF_FFFF
        evidence = cls(
            lifecycle=lifecycle,
            boot_id=words[22],
            capture_generation=words[6],
            domain=domain,
            domain_generation=domain_generation,
            measurement_generation=words[7],
            checkpoint_sequence=words[8],
            source_sample_sequence=words[9],
            first_freshness=words[4],
            last_freshness=words[5],
            binding=words[3].to_bytes(8, "big")
            + words[2].to_bytes(8, "big"),
            current_health=(words[0] >> 16) & 0xFFFF,
            transaction_samples=words[10],
            transaction_sticky_health=(words[11] >> 48) & 0xFFFF,
            continuous_samples=words[14],
            continuous_sticky_health=(words[15] >> 48) & 0xFFFF,
        )
        if lifecycle == CAPTURE_SOURCE:
            if (evidence.domain != 0 or evidence.domain_generation != 0
                    or evidence.first_freshness != 0
                    or evidence.last_freshness != 0
                    or evidence.binding != bytes(16)
                    or evidence.transaction_samples != 0
                    or evidence.transaction_sticky_health != 0
                    or tuple(words[10:14]) != EMPTY_SUMMARY_WORDS):
                raise ValueError("source capture carries transaction-only state")
        elif lifecycle == CAPTURE_TRANSACTION:
            if (evidence.domain_generation == 0
                    or evidence.transaction_samples == 0):
                raise ValueError("transaction capture lacks domain state")
        else:
            raise ValueError("unknown hardware capture lifecycle")
        return evidence


@dataclass(frozen=True)
class ArchitectureVerdict:
    accepted: bool
    reason: str

    def __bool__(self) -> bool:
        return self.accepted


class ArchitectureRelyingParty:
    """Checks identity, challenge, generations, binding and interval health."""

    def __init__(self, *, max_checkpoint_gap: int = 1,
                 require_first_checkpoint: bool = True):
        if max_checkpoint_gap < 1:
            raise ValueError("max_checkpoint_gap must be positive")
        self._keys: dict[str, bytes] = {}
        self._transaction_high_water: dict[tuple[str, int], tuple[int, int, int]] = {}
        self._source_high_water: dict[str, tuple[int, int, int]] = {}
        self.max_checkpoint_gap = max_checkpoint_gap
        self.require_first_checkpoint = require_first_checkpoint

    def enrol(self, device_id: str, platform_public_key: bytes) -> None:
        self._keys[device_id] = platform_public_key

    def verify(self, device_id: str, quote: Quote, expected_nonce: bytes, *,
               expected_lifecycle: int,
               consumer_binding: bytes | None = None,
               expected_subject: bytes | None = None) -> ArchitectureVerdict:
        key = self._keys.get(device_id)
        if key is None:
            return ArchitectureVerdict(False, "device is not enrolled")
        try:
            VerifyKey(key).verify(quote.signed_region(), quote.signature)
        except nacl.exceptions.BadSignatureError:
            return ArchitectureVerdict(False, "bad platform signature")
        if quote.nonce != expected_nonce:
            return ArchitectureVerdict(False, "nonce mismatch")
        if expected_subject is not None and quote.subject_id != expected_subject:
            return ArchitectureVerdict(False, "attested subject mismatch")
        try:
            ev = ArchitectureEvidence.unpack(quote.evidence)
        except ValueError as exc:
            return ArchitectureVerdict(False, str(exc))
        if ev.lifecycle != expected_lifecycle:
            return ArchitectureVerdict(False, "hardware capture lifecycle mismatch")
        if (ev.boot_id == 0 or ev.capture_generation == 0
                or ev.measurement_generation == 0):
            return ArchitectureVerdict(False, "zero capture or measurement generation")

        if ev.lifecycle == CAPTURE_TRANSACTION:
            if consumer_binding is None:
                return ArchitectureVerdict(False, "consumer binding is required")
            if ev.binding != consumer_binding:
                return ArchitectureVerdict(False, "consumer binding mismatch")
            # The global source counter may include draws made by other
            # hardware-isolated domains between this domain's first and last
            # draw.  Require a non-empty, ordered range, but do not require it
            # to be dense.
            if (ev.first_freshness == 0
                    or ev.last_freshness < ev.first_freshness
                    or ev.transaction_samples == 0
                    or ev.transaction_samples
                    > ev.last_freshness - ev.first_freshness + 1):
                return ArchitectureVerdict(False, "invalid transaction freshness range")
            if ev.transaction_sticky_health != 0:
                return ArchitectureVerdict(False, "transaction interval reported failure")
            mark = (ev.boot_id, ev.domain_generation, ev.capture_generation)
            key2 = (device_id, ev.domain)
            if key2 in self._transaction_high_water \
                    and mark <= self._transaction_high_water[key2]:
                return ArchitectureVerdict(False, "transaction replay or rollback")
            self._transaction_high_water[key2] = mark
            return ArchitectureVerdict(True, "transaction evidence accepted")

        if ev.lifecycle == CAPTURE_SOURCE:
            if consumer_binding is not None or ev.binding != bytes(16):
                return ArchitectureVerdict(False, "source checkpoint carries transaction binding")
            if ev.continuous_sticky_health != 0:
                return ArchitectureVerdict(False, "continuous interval reported failure")
            if ev.checkpoint_sequence == 0:
                return ArchitectureVerdict(False, "zero checkpoint sequence")
            mark = (ev.boot_id, ev.checkpoint_sequence, ev.capture_generation)
            previous = self._source_high_water.get(device_id)
            if previous is None:
                if self.require_first_checkpoint and ev.checkpoint_sequence != 1:
                    return ArchitectureVerdict(False, "checkpoint history starts with a gap")
            else:
                previous_boot, previous_checkpoint, previous_capture = previous
                if ev.boot_id < previous_boot:
                    return ArchitectureVerdict(False, "boot epoch rollback")
                if ev.boot_id == previous_boot:
                    if (ev.checkpoint_sequence <= previous_checkpoint
                            or ev.capture_generation <= previous_capture):
                        return ArchitectureVerdict(False, "checkpoint replay or rollback")
                    if (ev.checkpoint_sequence - previous_checkpoint
                            > self.max_checkpoint_gap):
                        return ArchitectureVerdict(False, "continuous checkpoint gap")
                elif (self.require_first_checkpoint
                      and ev.checkpoint_sequence != 1):
                    return ArchitectureVerdict(False, "new boot does not start at checkpoint one")
            self._source_high_water[device_id] = mark
            return ArchitectureVerdict(True, "source checkpoint accepted")

        return ArchitectureVerdict(False, "unknown capture lifecycle")
