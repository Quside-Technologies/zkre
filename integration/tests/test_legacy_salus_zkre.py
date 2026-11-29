import struct
import pytest
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey
from bank import binding
from legacy_salus_zkre.verify import DiagnosticVerifier, tlvs, payload_from_certificate


def der(tag, data):
    size = len(data)
    length = bytes([size]) if size < 128 else b'\x82' + size.to_bytes(2, 'big') if size > 255 else b'\x81' + bytes([size])
    return bytes([tag]) + length + data


def fixture(health=0):
    nonce, subject, samples = b'Z'*64, 2, list(range(8))
    words = [0]*27
    digest = binding(samples, nonce, subject.to_bytes(8,'big'), 0, 1)
    words[2], words[3] = int.from_bytes(digest[8:],'big'), int.from_bytes(digest[:8],'big')
    words[4:8] = [1,8,1,1]
    words[9:12] = [8,8,health << 48]
    words[14] = 8
    words[22] = (4<<48)|(22<<24)|(5<<16)|(1<<8)
    words[24:27] = [1,1,2<<56]
    payload = b'ZKAESL01'+nonce+subject.to_bytes(8,'big')+struct.pack('>27Q',*words)+struct.pack('>8H',*samples)+bytes(8)
    return nonce, payload


def certificate(payload):
    key = SigningKey(bytes(range(32))) # public test key only
    alg = bytes.fromhex('300506032b6570')
    extension = der(0x30, der(6,bytes.fromhex('6781050504'))+der(4,der(0x30,der(0x88,payload))))
    tbs = der(0x30, bytes.fromhex('a003020102')+der(2,b'\x01')+alg+
              der(0x30,b'')*4+der(0xa3,der(0x30,extension)))
    cert = der(0x30,tbs+alg+der(3,b'\0'+key.sign(tbs).signature))
    return cert, bytes(key.verify_key)


def test_salus_certificate_signature_binding_and_replay():
    nonce, payload = fixture()
    cert, issuer = certificate(payload)
    verifier = DiagnosticVerifier(issuer,2)
    assert verifier.verify(cert,nonce)['accepted']
    with pytest.raises(ValueError,match='replayed'): verifier.verify(cert,nonce)


def test_salus_health_is_external_appraisal_not_signature_failure():
    nonce,payload = fixture(3)
    cert,issuer = certificate(payload)
    assert not DiagnosticVerifier(issuer,2).verify(cert,nonce)['accepted']


@pytest.mark.parametrize('offset',[0,8,72,100,296,312])
def test_salus_authenticated_malformed_or_misbound_payload(offset):
    nonce,payload = fixture()
    changed = bytearray(payload); changed[offset] ^= 1
    cert,issuer = certificate(bytes(changed))
    with pytest.raises(ValueError): DiagnosticVerifier(issuer,2).verify(cert,nonce)


@pytest.mark.parametrize('mode',['signature','key','nonce','subject','trailing'])
def test_salus_remote_negative_controls(mode):
    nonce,payload = fixture(); cert,issuer = certificate(payload)
    subject = 2
    if mode == 'signature': cert = cert[:-1]+bytes([cert[-1]^1])
    if mode == 'key': issuer = bytes(SigningKey(bytes(32)).verify_key)
    if mode == 'nonce': nonce = bytes(64)
    if mode == 'subject': subject = 3
    if mode == 'trailing': cert += b'\0'
    with pytest.raises((ValueError,BadSignatureError)):
        DiagnosticVerifier(issuer,subject).verify(cert,nonce)


@pytest.mark.parametrize('raw',[b'\x30',b'\x30\x80',b'\x30\x81\x01\0',b'\x30\x82\0\x80',b'\x30\x03\0'])
def test_salus_rejects_noncanonical_or_truncated_der(raw):
    with pytest.raises(ValueError): tlvs(raw)
