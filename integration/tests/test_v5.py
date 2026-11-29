"""v5 format, authenticated state history, and real Spike source profiles."""
import struct
from dataclasses import replace
import pytest
from bank import Bank, ClaimHistory, EMPTY
from spike_backend import SpikeBackend
from legacy_salus_zkre.verify import DiagnosticVerifier
from test_legacy_salus_zkre import fixture, certificate


def v5(caps=3, health=0):
    nonce, old = fixture(health)
    words = list(struct.unpack(">27Q", old[80:296]))
    words[22] = (5 << 48) | (22 << 24) | (6 << 16) | (1 << 8)
    words.append((0xf3 << 48) | (caps << 40) | (1 if caps & 1 else 0))
    return nonce, words


def bank(words): return Bank.parse(struct.pack(">28Q", *words))

def payload(nonce, words):
    return b"ZKEESL02" + nonce + (2).to_bytes(8,"big") + struct.pack(">28Q", *words) + struct.pack(">8H", *range(8)) + bytes(8)


@pytest.mark.parametrize("caps", range(4))
def test_v5_synthetic_profiles_and_signed_salus_payload(caps):
    nonce, w = v5(caps)
    cert, issuer = certificate(payload(nonce,w))
    result = DiagnosticVerifier(issuer,2).verify(cert,nonce)
    assert result["accepted"] and result["declaration"]["caps"] == caps
    assert not result["declaration"]["endorsed"]
    assert bank(w).declaration({0:w[27]})["endorsed"]
    assert bank(w).declaration({0:w[27]^1})["endorsement_status"] == "mismatch"


@pytest.mark.parametrize("index,bit", [(0,48),(0,32),(11,16),(11,0),(15,16),(15,0),(19,48),
    (1,48),(12,32),(13,48),(16,0),(17,32),(20,16)])
def test_s2_rejects_every_undeclared_live_copy(index,bit):
    _, w = v5(0)
    if index in (19,20):
        w[26] = 4 << 56; w[18] = (1<<32)|8; w[21] = 1
    w[index] |= 1<<bit
    with pytest.raises(ValueError,match="S2"): bank(w)


@pytest.mark.parametrize("bit", [16,39,42,47,0])
def test_reserved_claim_and_estimator_without_capability(bit):
    _,w=v5(0); w[27] |= 1<<bit
    with pytest.raises(ValueError): bank(w)


def test_s1_scope_boot_and_ungated_configuration():
    _,w=v5(); history=ClaimHistory(); history.observe(b"source-A",bank(w))
    w[23] ^= 1; history.observe(b"source-A",bank(w)) # INFO[1] remains live
    w[27] ^= 1<<48
    with pytest.raises(ValueError,match="S1"): history.observe(b"source-A",bank(w))
    history.observe(b"source-B",bank(w))
    w[24]+=1; history.observe(b"source-A",bank(w))


def test_authenticated_salus_s1_shared_across_requests():
    nonce,w=v5(); cert,issuer=certificate(payload(nonce,w)); history=ClaimHistory()
    DiagnosticVerifier(issuer,2,history=history).verify(cert,nonce)
    w[27] ^= 1<<48; cert,_=certificate(payload(nonce,w))
    with pytest.raises(ValueError,match="S1"):
        DiagnosticVerifier(issuer,2,history=history).verify(cert,nonce)


def test_empty_source_sentinels_and_ungated_health():
    _,w=v5(0,3)
    w[22] = (5<<48)|(22<<24)|(6<<16)|(2<<8)
    w[2:6]=[0]*4; w[8]=1; w[25]=0; w[10:14]=EMPTY
    assert bank(w).lifecycle == 2
    w[15] = 3<<48
    assert "health" in bank(w).policy_failure()
    w[14:18]=EMPTY
    assert bank(w).samples == 0
    w[12]=0
    with pytest.raises(ValueError,match="source lifecycle"): bank(w)


@pytest.mark.parametrize("caps", range(4))
@pytest.mark.parametrize("topology", [2,4])
def test_spike_v5_gating_and_oracle(caps,topology):
    from pathlib import Path
    import sys
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"build/baseline/mini-zkre"))
    from architecture_model import ZkaeArchitectureDevice, CTRL_CAPTURE_TXN
    nonce=b"n"*32; op=b"test"
    with SpikeBackend(faults={"ZKAE_CAPS":str(caps),"ZKAE_TOPOLOGY":str(topology)},domain=0) as backend:
        backend.command(f"BEGIN {nonce.hex()} {op.hex()}")
        samples=[int(s,16) for s in backend.command("DRAW 8").split()[1:]]
        parsed=Bank.parse(bytes.fromhex(backend.command("CAPTURE").split()[1]))
    assert parsed.version == 5 and parsed.caps == caps
    assert parsed.policy_failure() is None
    # Independent oracle comparison for physical delivery. The DRBG model uses
    # a different synthetic generator; its seed/health path is tested separately.
    if topology == 2:
        model=ZkaeArchitectureDevice("oracle",b"test-stimulus")
        model.begin_transaction(nonce,op)
        delivered=iter(samples)
        model.es.deliver=lambda:next(delivered).to_bytes(2,"big")+bytes(14)
        for i in range(8): model.zkae_rnd(context=0xcafe0000+i)
        model.zkae_ctrl(CTRL_CAPTURE_TXN)
        assert replace(model.captured,entropy_claim=parsed.entropy_claim).pack() == parsed.raw


def test_no_live_capabilities_cannot_hide_bad_seed():
    with SpikeBackend(faults={"ZKAE_CAPS":"0","ZKAE_TOPOLOGY":"4","ZKAE_INJECT":"1","ZKAE_RECOVER_AFTER":"1"}) as backend:
        backend.command(f"BEGIN {(b'n'*32).hex()} 74657374")
        backend.command("DRAW 8")
        parsed=Bank.parse(bytes.fromhex(backend.command("CAPTURE").split()[1]))
    assert "seed" in parsed.policy_failure()
    assert parsed.words[19] >> 32 == 0 and (parsed.words[19]>>16)&65535


@pytest.mark.parametrize("caps", range(4))
def test_zero_delivery_source_checkpoint_has_observations(caps):
    with SpikeBackend(faults={"ZKAE_CAPS":str(caps)}) as backend:
        parsed=Bank.parse(bytes.fromhex(backend.command("SOURCE").split()[1]))
    assert parsed.lifecycle == 2 and parsed.words[14] == 0
    assert parsed.words[10:14] == EMPTY
    assert parsed.policy_failure() is None
    if not caps & 1: assert parsed.words[15] & 0xffffffff == 0
    if not caps & 2: assert parsed.words[16] == 0 and parsed.words[17] >> 32 == 0
