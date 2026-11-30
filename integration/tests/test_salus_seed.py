import struct
import pytest
from nacl.exceptions import BadSignatureError
from test_legacy_salus_zkre import certificate
from salus_zkre.verify import DiagnosticVerifier,binding


def payload(alarm=0):
    nonce=b'Z'*64; subject=2; samples=list(range(8))
    digest=binding(samples,nonce,subject)
    words=[0x5a4b524500000002,16,1,0,1,1,8,8,alarm,alarm,*struct.unpack('>4Q',digest),int(not alarm),0]
    return b'ZKRESL01'+nonce+struct.pack('>Q',subject)+struct.pack('>16Q',*words)+struct.pack('>8H',*samples)+bytes(8)


def test_signed_seed_and_replay():
    cert,key=certificate(payload()); verifier=DiagnosticVerifier(key,2)
    assert verifier.verify(cert,b'Z'*64)['accepted']
    with pytest.raises(ValueError,match='replayed'): verifier.verify(cert,b'Z'*64)


def test_bist_recovery_remains_rejected():
    cert,key=certificate(payload(1))
    assert not DiagnosticVerifier(key,2).verify(cert,b'Z'*64)['accepted']


@pytest.mark.parametrize('offset',[0,8,71,72,80,88,96,112,120,128,144,160,191,200,208,224])
def test_authenticated_malformed_capture(offset):
    p=bytearray(payload());p[offset]^=1
    cert,key=certificate(bytes(p))
    with pytest.raises(ValueError): DiagnosticVerifier(key,2).verify(cert,b'Z'*64)


def test_entire_nonce_and_subject_bound():
    a=binding(range(8),b'Z'*64,2)
    assert a!=binding(range(8),b'Z'*63+b'Y',2)
    assert a!=binding(range(8),b'Z'*64,3)
    assert a!=binding(range(8),b'Z'*64,2,1)
    assert a!=binding(range(8),b'Z'*64,2,0,2)
