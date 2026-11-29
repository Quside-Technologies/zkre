"""Small, strict lab COSE_Sign1 profile (Ed25519, canonical CBOR).

Cryptographic COSE framing is real. Claims are a private laboratory profile,
not an interoperable implementation of the full CoVE EAT/DICE certificate ABI.
"""
import io

import cbor2
from nacl.signing import SigningKey, VerifyKey

PROFILE = "urn:quside:zkae:spike-integration:1"
MAX_WIRE = 16384


def encode(value):
    return cbor2.dumps(value, canonical=True)


def decode(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_WIRE:
        raise ValueError("invalid CBOR length")
    stream = io.BytesIO(raw)
    value = cbor2.CBORDecoder(stream).decode()
    if stream.read(1) or encode(value) != raw:
        raise ValueError("non-canonical, duplicate-key or trailing CBOR")
    return value


def sign(claims, key: SigningKey):
    protected = encode({1: -8})  # alg = EdDSA
    payload = encode(claims)
    signature = key.sign(encode(["Signature1", protected, b"", payload])).signature
    return encode(cbor2.CBORTag(18, [protected, {}, payload, signature]))


def verify(raw, key: bytes):
    token = decode(raw)
    if not isinstance(token, cbor2.CBORTag) or token.tag != 18:
        raise ValueError("COSE_Sign1 tag required")
    if not isinstance(token.value, (list, tuple)) or len(token.value) != 4:
        raise ValueError("invalid COSE shape")
    protected, unprotected, payload, signature = token.value
    if protected != encode({1: -8}) or unprotected != {}:
        raise ValueError("unsupported COSE headers")
    if not isinstance(payload, bytes) or not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("invalid COSE payload or signature")
    VerifyKey(key).verify(encode(["Signature1", protected, b"", payload]), signature)
    claims = decode(payload)
    if not isinstance(claims, dict) or claims.get("profile") != PROFILE:
        raise ValueError("unknown claim profile")
    return claims
