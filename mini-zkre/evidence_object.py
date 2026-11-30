"""The evidence object: the same read-outs, in a form the rest of the world
already parses.

There is an answer to "do not freeze today's evidence model into the ISA" that
costs nothing in encoding space, and it is a line drawn between two files:

    zkre_model.py       the MECHANISM. Indexed register read-out, discoverable
                        index counts, and the handful of indices that carry
                        security semantics. Fixed by the architecture.
    evidence_object.py  the SCHEMA. Claim names, CBOR encoding, COSE signing,
                        alignment with RATS/EAT. Fixed by a profile document,
                        outside the extension entirely.

Nothing below this line exists in hardware. **No silicon ever emits CBOR.** The
snapshot crosses the boundary as eight register words; the platform attester --
the same DICE layer that already signs measurements -- serialises it. Keeping
the encoder here is what lets the schema track TCG, SPDM, CoVE and the RATS
working group on their own timeline without reopening an ISA specification.

The evidence lifecycle lands on this side of the line too, and that is the
sharpest argument for drawing it here:

    boot          read once as the platform comes up, folded into what DICE
                  measures into its layer certificate. The accumulator is empty:
                  this evidence is about a source, not about any bits.
    transaction   restart the accumulator, draw, read it back. Scoped to one key
                  generation or one session. This is the accumulator's purpose.
    continuous    repeated source-scoped checkpoints within a boot epoch.
                  The next evidence layout carries sticky, monotonic and
                  interval state that transaction restarts do not erase.

Hardware cannot know which of the three a given read is, because the difference
is the caller's intent, not a property of the source. So the collector labels
it, and the ISA does not grow a field for it. `lifecycle_is_consistent()` is the
little a verifier can check the label against -- deliberately little, because a
label is a claim like any other.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

import cbor2

from zkre_model import (
    ACC_LEN,
    EST_PROFILE_DEFINED,
    EVIDENCE_LEN,
    Evidence,
    generic_view,
)

# ------------------------------------------------------------------ lifecycle

LIFECYCLE_BOOT = "boot"
LIFECYCLE_TRANSACTION = "transaction"
LIFECYCLE_CONTINUOUS = "continuous"
LIFECYCLES = (LIFECYCLE_BOOT, LIFECYCLE_TRANSACTION, LIFECYCLE_CONTINUOUS)

EMPTY_BINDING = bytes(ACC_LEN)


def lifecycle_is_consistent(ev: Evidence, lifecycle: str) -> str | None:
    """Cross-check a claimed lifecycle against the snapshot. Returns why not.

    This catches mislabelling, not lying: the accumulator state is the only
    thing in the evidence that correlates with how it was collected, so boot
    evidence is checkable and the other two are not distinguishable from each
    other. Worth having anyway -- it stops a boot-time reading being presented
    as though it covered a transaction.
    """
    if lifecycle not in LIFECYCLES:
        return f"unknown lifecycle '{lifecycle}'"
    if lifecycle == LIFECYCLE_BOOT and ev.binding != EMPTY_BINDING:
        return "labelled boot evidence, but the accumulator is not empty"
    if lifecycle == LIFECYCLE_TRANSACTION and ev.binding == EMPTY_BINDING:
        return "labelled transaction evidence, but nothing was bound"
    return None


# -------------------------------------------------------------- COSE constants
# RFC 9052. Nothing exotic: a single-signer COSE_Sign1 with an Ed25519 key.

COSE_SIGN1_TAG = 18
COSE_HDR_ALG = 1
COSE_HDR_KID = 4
COSE_ALG_EDDSA = -8
COSE_SIGN1_CONTEXT = "Signature1"

# ---------------------------------------------------------------- EAT claims
# RFC 8392 for the CWT claims, RFC 9711 for the EAT ones.

CWT_ISS = 1
CWT_IAT = 6
EAT_NONCE = 10
EAT_UEID = 256

# ZKee's own claims live under a *string* key, deliberately. An IANA-registered
# integer claim key belongs to the joint artefact with TCG and the RATS working
# group; minting one here would be pretending that work is already done. A
# string key is unambiguous, obviously provisional, and costs one byte.
ZKAE_CLAIM = "zkae"


@dataclass(frozen=True)
class EvidenceObject:
    """A snapshot plus everything about it that is not in the snapshot."""

    raw: bytes            # the 64 B of register read-out, verbatim
    lifecycle: str
    nonce: bytes | None = None

    def __post_init__(self) -> None:
        if len(self.raw) != EVIDENCE_LEN:
            raise ValueError(f"snapshot must be {EVIDENCE_LEN} B")
        if self.lifecycle not in LIFECYCLES:
            raise ValueError(f"lifecycle must be one of {LIFECYCLES}")

    @property
    def evidence(self) -> Evidence:
        return Evidence.unpack(self.raw)


def zkae_claims(obj: EvidenceObject) -> dict:
    """Build the ZKee claim map, split the same way the ISA is.

    `core` is what the architecture guarantees and any relying party may read.
    `profile` is what the profile named in `es-profile-id` defines, and what a
    future profile is free to reallocate. A verifier that does not recognise
    the profile id skips the whole `profile` map and still has a usable claim
    set -- which is the property the split exists to provide.
    """
    ev = obj.evidence
    view = generic_view(obj.raw)
    return {
        "lifecycle": obj.lifecycle,
        "core": {
            "format": view.evidence_format_version,
            "es-profile-id": view.es_profile_id,
            "config-digest": view.config_digest,
            "boot-id": view.boot_id,
            "freshness": view.freshness,
            "binding": view.binding,
            "health-ok": view.health_ok,
            "indices": [view.est_indices, view.info_indices],
        },
        "profile": {
            "h-min-q8-8": ev.state.h_min_q8_8,
            "confidence-q8-8": ev.state.confidence_q8_8,
            "health-flags": ev.state.health_flags,
            "alarms": ev.state.alarm_ctr,
            "temp-c-q8-8": ev.state.temp_c_q8_8,
            "vdd-mv": ev.state.vdd_mv,
            "osc-ppm": ev.state.osc_ppm,
            "source-type": ev.state.source_type,
            "defined-by-indices": list(EST_PROFILE_DEFINED),
        },
        # The register words as read, so a verifier can re-derive everything
        # above, and so DICE measures exactly what the hardware produced rather
        # than this file's interpretation of it.
        "raw": obj.raw,
    }


def eat_claims(obj: EvidenceObject, *, ueid: bytes, issuer: str | None = None,
               iat: int | None = None) -> dict:
    """Wrap the ZKee claims in an EAT claim set.

    `iat` is a parameter rather than a clock read so the model stays
    reproducible -- every figure in the write-up has to be re-derivable, and a
    timestamp inside a signed payload would make that impossible.
    """
    claims: dict = {EAT_UEID: ueid, ZKAE_CLAIM: zkae_claims(obj)}
    if obj.nonce is not None:
        claims[EAT_NONCE] = obj.nonce
    if issuer is not None:
        claims[CWT_ISS] = issuer
    if iat is not None:
        claims[CWT_IAT] = iat
    return claims


# ------------------------------------------------------------ COSE_Sign1 codec

def _sig_structure(protected: bytes, payload: bytes) -> bytes:
    """RFC 9052 §4.4. External AAD is empty: the nonce is inside the payload."""
    return cbor2.dumps([COSE_SIGN1_CONTEXT, protected, b"", payload],
                       canonical=True)


def cose_sign1(claims: dict, sign: callable, kid: bytes) -> bytes:
    """Serialise and sign a claim set. `sign` takes bytes and returns 64 B."""
    protected = cbor2.dumps({COSE_HDR_ALG: COSE_ALG_EDDSA, COSE_HDR_KID: kid},
                            canonical=True)
    payload = cbor2.dumps(claims, canonical=True)
    signature = sign(_sig_structure(protected, payload))
    return cbor2.dumps(
        cbor2.CBORTag(COSE_SIGN1_TAG, [protected, {}, payload, signature]),
        canonical=True)


@dataclass(frozen=True)
class CoseSign1:
    """A decoded COSE_Sign1, before its signature has been checked."""

    protected: dict
    payload: bytes
    signature: bytes
    _protected_raw: bytes

    @property
    def kid(self) -> bytes | None:
        return self.protected.get(COSE_HDR_KID)

    @property
    def alg(self) -> int | None:
        return self.protected.get(COSE_HDR_ALG)

    def claims(self) -> dict:
        return cbor2.loads(self.payload)

    def signed_region(self) -> bytes:
        return _sig_structure(self._protected_raw, self.payload)


def cose_sign1_decode(blob: bytes) -> CoseSign1:
    """Parse without verifying. Raises ValueError on anything malformed."""
    outer = cbor2.loads(blob)
    if not isinstance(outer, cbor2.CBORTag) or outer.tag != COSE_SIGN1_TAG:
        raise ValueError("not a tagged COSE_Sign1")
    # cbor2 decodes arrays as tuples and maps as frozendict, so accept the
    # immutable analogues of what was encoded rather than the exact types.
    if not isinstance(outer.value, Sequence) or len(outer.value) != 4:
        raise ValueError("COSE_Sign1 must be a 4-element array")
    protected_raw, _unprotected, payload, signature = outer.value
    if not isinstance(payload, bytes):
        raise ValueError("detached payloads are not supported here")
    if not isinstance(signature, bytes):
        raise ValueError("signature is not a byte string")
    protected = cbor2.loads(protected_raw) if protected_raw else {}
    if not isinstance(protected, Mapping):
        raise ValueError("protected header is not a map")
    return CoseSign1(dict(protected), payload, signature, protected_raw)


def claims_equal(a: object, b: object) -> bool:
    """Compare two claim structures through their canonical CBOR encoding.

    Decoding yields immutable analogues of what encoding took -- tuples for
    arrays, frozendict for maps -- so a structural `==` is unreliable across the
    round trip. Comparing the encodings is both simpler and closer to what a
    real verifier does with a payload it has just parsed.
    """
    return cbor2.dumps(a, canonical=True) == cbor2.dumps(b, canonical=True)
