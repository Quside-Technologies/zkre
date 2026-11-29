"""The layer above: a platform Attester binds ZKee claims to an identity.

ZKee holds no keys. Everything in this file is deliberately *not* part of the
ISA proposal -- it is modelled only to close the loop, and to make visible
which properties come from the extension and which come from the platform.

A DICE deployment may derive this key through its layer hierarchy. The runtime
collector and ZKee evidence profile are platform integration, not DICE APIs.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from nacl.signing import SigningKey

from evidence_object import EvidenceObject, cose_sign1, eat_claims
from zkre_model import EVIDENCE_LEN, ZkaeDevice

NONCE_LEN = 16


@dataclass(frozen=True)
class Quote:
    """What the relying party receives. ZKee contributes only `evidence`."""

    evidence: bytes      # 64 B, straight from the ZKee read-out
    nonce: bytes         # 16 B, the relying party's challenge
    signature: bytes     # 64 B, Ed25519 by the platform identity
    subject_id: bytes = b""  # TCB-derived workload/TVM identity

    def signed_region(self) -> bytes:
        if len(self.subject_id) > 0xFFFF:
            raise ValueError("subject identity is too long")
        return (self.evidence + self.nonce + len(self.subject_id).to_bytes(2, "big")
                + self.subject_id)


class DiceLayer:
    """Models the platform attester that already exists on the device."""

    def __init__(self, device: ZkaeDevice | None, identity_seed: bytes):
        self.device = device
        self._sk = SigningKey(hashlib.sha256(b"dice/" + identity_seed).digest())

    @property
    def public_key(self) -> bytes:
        """Provisioned at manufacture, distributed in a device certificate."""
        return bytes(self._sk.verify_key)

    @property
    def kid(self) -> bytes:
        """COSE key identifier: what a header carries in place of the key."""
        return hashlib.sha256(self.public_key).digest()[:8]

    @property
    def ueid(self) -> bytes:
        """EAT Universal Entity ID; type byte 0x01 (RAND) and 16 bytes.

        Derived from the platform key here because this is a model. On real
        silicon it is a provisioned device identifier -- and it is DICE's to
        assert, never ZKee's. Device identity left the extension when the
        signing engine did.
        """
        return b"\x01" + hashlib.sha256(b"ueid/" + self.public_key).digest()[:16]

    def quote_evidence(self, evidence: bytes, nonce: bytes) -> Quote:
        """Off-target test-harness helper: sign an externally supplied snapshot.

        The Spike harness uses this: the snapshot comes out of the simulator,
        and DICE is modelled here because it is not part of the extension. A
        deployed attester MUST NOT expose this as a signing oracle; use the
        trusted collector, which obtains bytes directly from the captured bank.
        """
        return self._sign(evidence, nonce)

    def _sign_trusted_capture(self, evidence: bytes, nonce: bytes,
                              subject_id: bytes = b"") -> Quote:
        """TCB-only entry used after direct coherent-bank collection."""
        return self._sign(evidence, nonce, subject_id)

    def _sign(self, evidence: bytes, nonce: bytes,
              subject_id: bytes = b"") -> Quote:
        if len(nonce) != NONCE_LEN:
            raise ValueError(f"nonce must be {NONCE_LEN} B")
        # Evidence length belongs to the advertised ZKee profile.  The baseline
        # profile is 64 B; the reviewed coherent-capture profile is longer.
        # DICE authenticates the bytes and deliberately does not interpret the
        # profile, but rejects inputs that cannot be an indexed XLEN snapshot.
        if not evidence or len(evidence) % 8:
            raise ValueError("evidence must be a non-empty sequence of XLEN words")
        unsigned = Quote(evidence, nonce, b"", subject_id)
        return Quote(evidence, nonce,
                     self._sk.sign(unsigned.signed_region()).signature,
                     subject_id)

    def quote(self, nonce: bytes) -> Quote:
        if self.device is None:
            raise RuntimeError("no device attached; use quote_evidence()")
        return self.quote_evidence(self.device.evidence(), nonce)

    # -- the same evidence, serialised the way the rest of the world reads it --

    def quote_eat_evidence(self, evidence: bytes, nonce: bytes, lifecycle: str,
                           *, issuer: str | None = None) -> bytes:
        """Emit the snapshot as a COSE_Sign1 EAT instead of a raw blob.

        The serialisation happens *here*, in the platform attester, which is the
        whole point: the extension produced a fixed bank of register words and knows
        nothing about CBOR. Same key, same signature primitive, same nonce --
        only the envelope changes, so this is a wire format decision rather than
        a trust model decision.
        """
        if len(nonce) != NONCE_LEN:
            raise ValueError(f"nonce must be {NONCE_LEN} B")
        obj = EvidenceObject(raw=evidence, lifecycle=lifecycle, nonce=nonce)
        claims = eat_claims(obj, ueid=self.ueid, issuer=issuer)
        return cose_sign1(claims, lambda msg: self._sk.sign(msg).signature,
                          self.kid)

    def quote_eat(self, nonce: bytes, lifecycle: str,
                  *, issuer: str | None = None) -> bytes:
        if self.device is None:
            raise RuntimeError("no device attached; use quote_eat_evidence()")
        return self.quote_eat_evidence(self.device.evidence(), nonce, lifecycle,
                                       issuer=issuer)
