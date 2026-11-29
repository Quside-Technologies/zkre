"""Narrow lab certificate verifier: enrolled CDI key, not a production PKIX path.

Never enroll a key from the evidence being appraised. The runner enrolls from a
separate trusted local reference boot; that is a test fixture, not endorsement.
"""
from dataclasses import dataclass
import struct
from nacl.signing import VerifyKey
from bank import Bank, binding, ClaimHistory


def tlvs(data):
    """Bounded, canonical definite-length DER splitting, retaining signed bytes."""
    result = []
    at = 0
    while at < len(data):
        start = at
        if at + 2 > len(data): raise ValueError('truncated DER')
        tag, size = data[at:at+2]
        at += 2
        if tag & 31 == 31: raise ValueError('unsupported DER tag')
        if size & 128:
            n = size & 127
            if not 1 <= n <= 3 or at+n > len(data) or data[at] == 0:
                raise ValueError('invalid DER length')
            size = int.from_bytes(data[at:at+n], 'big')
            at += n
            if size < 128: raise ValueError('noncanonical DER length')
        if at + size > len(data): raise ValueError('truncated DER value')
        result.append((tag, data[at:at+size], data[start:at+size]))
        at += size
    return result


def sequence(raw):
    nodes = tlvs(raw)
    if len(nodes) != 1 or nodes[0][0] != 0x30: raise ValueError('expected one DER sequence')
    return tlvs(nodes[0][1])


def payload_from_certificate(cert, issuer):
    if not isinstance(cert, bytes) or not 1 <= len(cert) <= 4096:
        raise ValueError('certificate size')
    outer = sequence(cert)
    if len(outer) != 3 or [x[0] for x in outer] != [0x30, 0x30, 3]:
        raise ValueError('certificate structure')
    if outer[1][2] != bytes.fromhex('300506032b6570'):
        raise ValueError('expected Ed25519 without parameters')
    if len(outer[2][1]) != 65 or outer[2][1][0] != 0:
        raise ValueError('invalid signature encoding')
    VerifyKey(issuer).verify(outer[0][2], outer[2][1][1:])
    tbs = tlvs(outer[0][1])
    if len(tbs) != 8 or tbs[0][2] != bytes.fromhex('a003020102') or tbs[2][2] != outer[1][2]:
        raise ValueError('unsupported laboratory certificate structure')
    if tbs[-1][0] != 0xa3: raise ValueError('missing extensions')
    found = []
    seen = set()
    for item in sequence(tbs[-1][1]):
        fields = sequence(item[2])
        if len(fields) not in (2, 3) or fields[0][0] != 6 or fields[-1][0] != 4:
            raise ValueError('bad extension')
        oid = fields[0][1]
        if oid in seen: raise ValueError('duplicate extension')
        seen.add(oid)
        if oid == bytes.fromhex('6781050504'): # TCG DICE TCB-info
            found.extend(x[1] for x in sequence(fields[-1][1]) if x[0] == 0x88)
    if len(found) != 1: raise ValueError('missing/duplicate ZKee vendorInfo')
    return found[0]


@dataclass
class DiagnosticVerifier:
    issuer: bytes
    subject: int
    seen: set = None
    history: ClaimHistory = None
    endorsements: dict = None

    def __post_init__(self):
        self.seen = set()
        if self.history is None: self.history = ClaimHistory()

    def verify(self, cert, nonce):
        payload = payload_from_certificate(cert, self.issuer)
        formats = {b'ZKAESL01': (320, 216, 4), b'ZKEESL02': (328, 224, 5)}
        if payload[:8] not in formats:
            raise ValueError('unsupported diagnostic payload')
        size, bank_size, version = formats[payload[:8]]
        sample_at = 80 + bank_size
        if len(payload) != size or any(payload[sample_at+16:]):
            raise ValueError('unsupported diagnostic payload')
        if len(nonce) != 64 or payload[8:72] != nonce: raise ValueError('challenge mismatch')
        subject = int.from_bytes(payload[72:80], 'big')
        if subject != self.subject: raise ValueError('subject mismatch')
        bank = Bank.parse(payload[80:sample_at])
        if bank.version != version: raise ValueError("payload/bank version mismatch")
        samples = struct.unpack('>8H', payload[sample_at:sample_at+16])
        if bank.lifecycle != 1 or bank.samples != 8 or bank.domain != 0 or bank.domain_generation != 1:
            raise ValueError('unexpected diagnostic capture scope')
        expected = binding(samples, nonce, subject.to_bytes(8, 'big'), 0, 1)
        if bank.digest != expected: raise ValueError('binding mismatch')
        if nonce in self.seen: raise ValueError('replayed challenge')
        # The caller supplies an outstanding nonce; each verifier instance is a
        # single-device lab session. This is not persistent multi-hart history.
        self.history.observe(self.issuer, bank)
        self.seen.add(nonce)
        return {'accepted': bank.policy_failure() is None,
                'reason': bank.policy_failure() or 'signature, request and binding verified',
                'declaration': bank.declaration(self.endorsements),
                'subject': subject, 'bank': bank.raw.hex(), 'samples': list(samples)}
