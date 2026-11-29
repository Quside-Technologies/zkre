"""Trusted collection path between ZKee and the platform identity.

The caller supplies a challenge and requests a hardware capture class.  It
never supplies evidence bytes or a lifecycle label to the signing operation.
The collector is part of the platform-attestation TCB: it executes capture,
reads the immutable bank, validates its framing and generation, signs exactly
those bytes, and releases the bank.
"""

from __future__ import annotations

import struct
import sys
from dataclasses import dataclass
from collections.abc import Callable

from architecture_model import (
    ARCH_EST_WORDS,
    ARCH_EVIDENCE_LEN,
    ARCH_INFO_WORDS,
    ARCH_WORDS,
    CAPTURE_SOURCE,
    CAPTURE_TRANSACTION,
    CTRL_CAPTURE_RELEASE,
    CTRL_CAPTURE_SOURCE,
    CTRL_CAPTURE_TXN,
    CTRL_OK,
    ZkaeArchitectureDevice,
    ctrl_generation,
    ctrl_status,
)
from architecture_verifier import ArchitectureEvidence
from dice import DiceLayer, Quote


class CollectionError(RuntimeError):
    """The hardware capture could not be collected without ambiguity."""


@dataclass(frozen=True)
class CollectedQuote:
    quote: Quote
    lifecycle: int
    capture_generation: int


class TrustedCollector:
    """Minimal firmware/security-monitor component allowed to invoke DICE."""

    def __init__(self, device: ZkaeArchitectureDevice, attester: DiceLayer,
                 subject_provider: Callable[[int], bytes] | None = None):
        self._device = device
        self._attester = attester
        self._subject_provider = subject_provider or (lambda _lifecycle: b"")

    def collect_transaction(self, nonce: bytes) -> CollectedQuote:
        return self._collect(nonce, CAPTURE_TRANSACTION, CTRL_CAPTURE_TXN)

    def collect_source(self, nonce: bytes) -> CollectedQuote:
        return self._collect(nonce, CAPTURE_SOURCE, CTRL_CAPTURE_SOURCE)

    def _collect(self, nonce: bytes, lifecycle: int,
                 capture_operation: int) -> CollectedQuote:
        result = self._device.zkae_ctrl(capture_operation)
        if ctrl_status(result) != CTRL_OK:
            raise CollectionError(
                f"hardware capture failed with status {ctrl_status(result)}")
        generation = ctrl_generation(result)
        try:
            # Read the canonical bank directly from the hardware interface.
            # No caller-owned buffer participates before the signature exists.
            descriptor = self._device.zkae_info(0)
            n_est = (descriptor >> 24) & 0xFF
            n_info = (descriptor >> 16) & 0xFF
            if n_est != ARCH_EST_WORDS or n_info != ARCH_INFO_WORDS:
                raise CollectionError("captured bank advertises unsupported counts")
            words = [self._device.zkae_est(i) for i in range(n_est)]
            words += [descriptor]
            words += [self._device.zkae_info(i) for i in range(1, n_info)]
            raw = struct.pack(f">{ARCH_WORDS}Q", *words)
            if len(raw) != ARCH_EVIDENCE_LEN:
                raise CollectionError("captured bank has the wrong length")
            evidence = ArchitectureEvidence.unpack(raw)
            if evidence.lifecycle != lifecycle:
                raise CollectionError("hardware lifecycle does not match request")
            if evidence.capture_generation != generation:
                raise CollectionError("capture generation changed during collection")
            if evidence.boot_id == 0 or evidence.measurement_generation == 0:
                raise CollectionError("capture has invalid provenance counters")
            subject_id = self._subject_provider(lifecycle)
            quote = self._attester._sign_trusted_capture(
                raw, nonce, subject_id)
            return CollectedQuote(quote, lifecycle, generation)
        finally:
            released = self._device.zkae_ctrl(CTRL_CAPTURE_RELEASE)
            # Only surface a release failure when nothing else went wrong;
            # raising here unconditionally would discard the real cause.
            if ctrl_status(released) != CTRL_OK and sys.exc_info()[0] is None:
                raise CollectionError("captured bank could not be released")
