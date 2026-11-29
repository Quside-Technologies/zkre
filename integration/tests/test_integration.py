import hashlib
import struct
import sys
from pathlib import Path

import cbor2
import pytest
from nacl.public import SealedBox

from attester import ModelDiceChain, ModelTSM
from bank import Bank, binding
from spike_backend import SpikeBackend
from verifier import Verifier, release_secret
from wire import decode, encode, verify


@pytest.fixture(scope="module")
def chain(): return ModelDiceChain()


def transaction(chain, request, *, faults=None, mode="transcript", boot=1, subject=b"tvm/alice", count=32):
    with SpikeBackend(faults=faults, boot=boot) as backend:
        tsm = ModelTSM(backend, chain, subject)
        tsm.begin(request.nonce, request.operation)
        tsm.consume(count)
        return tsm.finish(request.nonce, mode=mode)


def leaf(raw, chain):
    return verify(decode(raw)["workload"], bytes(chain.tsm.verify_key))


def test_spike_binding_matches_independent_python_oracle(chain):
    verifier = Verifier(chain.root_public, chain.refs)
    request = verifier.issue()
    raw, _ = transaction(chain, request, count=8)
    c = leaf(raw, chain); bank = Bank.parse(c["bank"])
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "build/baseline/mini-zkre"))
    from architecture_model import expected_transaction_binding, ZkaeArchitectureDevice, CTRL_CAPTURE_TXN
    expected = expected_transaction_binding(c["samples"], [0xcafe0000 + i for i in range(8)],
        nonce=request.nonce, operation_id=request.operation, domain=7, domain_generation=1)
    assert expected == bank.digest == binding(c["samples"], request.nonce, request.operation, 7, 1)
    # Match the delivered stimulus, not the two models' different synthetic
    # entropy generators; compare every captured byte, not just the digest.
    model = ZkaeArchitectureDevice("oracle", b"test-stimulus", domains=8)
    model.enter_domain(7)
    model.begin_transaction(request.nonce, request.operation)
    delivered = iter(c["samples"])
    model.es.deliver = lambda: next(delivered).to_bytes(2, "big") + bytes(14)
    for i in range(8):
        model.zkae_rnd(context=0xcafe0000 + i)
    model.zkae_ctrl(CTRL_CAPTURE_TXN)
    assert model.captured.pack() == c["bank"]
    assert verifier.verify(raw, request).accepted


def test_private_keygen_encrypted_secret_release(chain):
    verifier = Verifier(chain.root_public, chain.refs)
    request = verifier.issue()
    raw, key = transaction(chain, request, mode="local-keygen")
    c = leaf(raw, chain)
    assert "samples" not in c and "seed" not in c
    result = verifier.verify(raw, request)
    assert result.accepted
    box = release_secret(result, b"application secret")
    assert SealedBox(key.to_curve25519_private_key()).decrypt(box) == b"application secret"
    replay = verifier.verify(raw, request)
    assert not replay.accepted
    with pytest.raises(PermissionError): release_secret(replay, b"secret")


@pytest.mark.parametrize("faults,accepted,reason", [
    ({"ZKAE_INJECT": "1"}, False, "health"),
    ({"ZKAE_INJECT": "1", "ZKAE_RECOVER_AFTER": "2"}, False, "health"),
    ({"ZKAE_TOPOLOGY": "4", "ZKAE_INJECT": "1", "ZKAE_RECOVER_AFTER": "1"}, False, "seed"),
    ({"ZKAE_TOPOLOGY": "4", "ZKAE_INJECT": "1", "ZKAE_RECOVER_AFTER": "1", "ZKAE_RESEED_INTERVAL": "4"}, False, "spans reseed"),
    ({"ZKAE_ELIGIBILITY": "0"}, True, "accepted"),
    ({"ZKAE_TROJAN": "1"}, True, "accepted"),
    ({"ZKAE_LIE": "1", "ZKAE_INJECT": "1"}, True, "accepted"),
])
def test_faults_and_explicit_limits(chain, faults, accepted, reason):
    verifier = Verifier(chain.root_public, chain.refs)
    request = verifier.issue()
    raw, _ = transaction(chain, request, faults=faults)
    result = verifier.verify(raw, request)
    assert result.accepted == accepted and reason in result.reason
    if reason == "seed":
        bank = Bank.parse(leaf(raw, chain)["bank"])
        assert ((bank.words[0] >> 16) & 65535) == 0  # genuinely healthy at capture
        assert ((bank.words[19] >> 16) & 65535) != 0


def test_external_policy_can_require_metadata_without_isa_floor(chain):
    verifier = Verifier(chain.root_public, chain.refs, require_eligibility=15)
    request = verifier.issue()
    raw, _ = transaction(chain, request, faults={"ZKAE_ELIGIBILITY": "0"})
    result = verifier.verify(raw, request)
    assert not result.accepted and "external eligibility" in result.reason


def test_wrong_finish_nonce_does_not_sign_and_cleans_up(chain):
    with SpikeBackend() as backend:
        tsm = ModelTSM(backend, chain)
        tsm.begin(b"a" * 32, b"keygen"); tsm.consume(8)
        with pytest.raises(ValueError, match="continuity"): tsm.finish(b"b" * 32)
        tsm.begin(b"c" * 32, b"keygen"); tsm.consume(8)
        raw, _ = tsm.finish(b"c" * 32)
        assert leaf(raw, chain)["nonce"] == b"c" * 32


def test_consecutive_transactions_on_one_spike_instance(chain):
    """Keep simulator console polling out of the collector command channel."""
    verifier = Verifier(chain.root_public, chain.refs)
    with SpikeBackend() as backend:
        tsm = ModelTSM(backend, chain)
        for _ in range(12):
            request = verifier.issue()
            tsm.begin(request.nonce, request.operation)
            tsm.consume(8)
            raw, _ = tsm.finish(request.nonce)
            assert verifier.verify(raw, request).accepted


def test_second_begin_busy_and_capture_terminal(chain):
    with SpikeBackend() as backend:
        tsm = ModelTSM(backend, chain)
        tsm.begin(b"a" * 32, b"keygen")
        with pytest.raises(ValueError, match="busy"): tsm.begin(b"b" * 32, b"keygen")
        tsm.consume(8); tsm.finish(b"a" * 32)
        with pytest.raises(ValueError): backend.command("DRAW 1")
        with pytest.raises(ValueError): backend.command("CAPTURE")
        with pytest.raises(ValueError): backend.command("SIGN deadbeef")
        with pytest.raises(ValueError): backend.command("DOMAIN 9")


def test_local_transcript_substitution_rejected_before_signature(chain):
    with SpikeBackend() as backend:
        tsm = ModelTSM(backend, chain)
        tsm.begin(b"a" * 32, b"keygen"); tsm.consume(8)
        tsm.samples[0] ^= 1
        with pytest.raises(ValueError, match="binding"): tsm.finish(b"a" * 32)


def test_cross_subject_rejected(chain):
    verifier = Verifier(chain.root_public, chain.refs)
    request = verifier.issue(subject=b"tvm/bob")
    raw, _ = transaction(chain, request)
    assert "subject" in verifier.verify(raw, request).reason


def test_wrong_root_and_reference_values(chain):
    verifier = Verifier(chain.root_public, chain.refs)
    request = verifier.issue()
    foreign = ModelDiceChain(uds=b"another laboratory platform")
    raw, _ = transaction(foreign, request)
    assert not verifier.verify(raw, request).accepted
    bad_refs = dict(chain.refs, tsm=b"x" * 32)
    other = ModelDiceChain(refs=bad_refs)
    raw, _ = transaction(other, request)
    assert "reference" in verifier.verify(raw, request).reason


@pytest.mark.parametrize("mutation", ["signature", "descriptor", "reserved", "binding", "context", "proof", "parent", "source_profile"])
def test_tampering_and_validly_signed_bad_claims(chain, mutation):
    verifier = Verifier(chain.root_public, chain.refs)
    request = verifier.issue()
    raw, _ = transaction(chain, request, mode="local-keygen" if mutation == "proof" else "transcript")
    c = leaf(raw, chain)
    if mutation == "signature":
        envelope = decode(raw)
        envelope["workload"] = envelope["workload"][:-1] + bytes([envelope["workload"][-1] ^ 1])
        raw = encode(envelope)
    elif mutation == "parent":
        envelope = decode(raw)
        from wire import sign
        c["parent"] = b"x" * 32
        envelope["workload"] = sign(c, chain.tsm)
        raw = encode(envelope)
    else:
        if mutation == "source_profile":
            words = list(struct.unpack(">28Q", c["bank"]))
            words[23] ^= 1 << 32
            c["bank"] = struct.pack(">28Q", *words)
        elif mutation in ("descriptor", "reserved"):
            words = list(struct.unpack(">28Q", c["bank"]))
            words[22 if mutation == "descriptor" else 20] ^= 1 << (24 if mutation == "descriptor" else 0)
            c["bank"] = struct.pack(">28Q", *words)
        elif mutation == "binding": c["samples"][0] ^= 1
        elif mutation == "context": c["context"] = b"x" * 32
        elif mutation == "proof": c["proof"] = bytes(64)
        raw = chain.evidence(c)  # malicious but authenticated fixture; not a service API
    assert not verifier.verify(raw, request).accepted


def test_continuous_health_recovery_gap_and_timeout(chain):
    now = [100.0]
    verifier = Verifier(chain.root_public, chain.refs, clock=lambda: now[0])
    with SpikeBackend(faults={"ZKAE_INJECT": "1", "ZKAE_RECOVER_AFTER": "2"}) as backend:
        tsm = ModelTSM(backend, chain)
        tsm.begin(b"a" * 32, b"monitor"); tsm.consume(8); tsm.abort()
        for expected in (False, True):
            r = verifier.issue(b"platform/source", b"source/checkpoint", 2)
            result = verifier.verify(tsm.checkpoint(r.nonce), r)
            assert result.accepted == expected
        assert verifier.source_status().accepted
        tsm.checkpoint(b"s" * 32)
        r = verifier.issue(b"platform/source", b"source/checkpoint", 2)
        result = verifier.verify(tsm.checkpoint(r.nonce), r)
        assert not result.accepted and "gap" in result.reason
        now[0] += 61
        assert "overdue" in verifier.source_status().reason


def test_boot_rollback_is_checked_across_lifecycles(chain):
    verifier = Verifier(chain.root_public, chain.refs)
    request = verifier.issue()
    raw, _ = transaction(chain, request, boot=2)
    assert verifier.verify(raw, request).accepted
    with SpikeBackend(boot=1) as backend:
        tsm = ModelTSM(backend, chain)
        request = verifier.issue(b"platform/source", b"source/checkpoint", 2)
        result = verifier.verify(tsm.checkpoint(request.nonce), request)
        assert not result.accepted and "rollback" in result.reason


def test_expired_challenge(chain):
    now = [100.0]
    verifier = Verifier(chain.root_public, chain.refs, clock=lambda: now[0])
    request = verifier.issue(ttl=1)
    raw, _ = transaction(chain, request)
    now[0] += 2
    assert "expired" in verifier.verify(raw, request).reason


@pytest.mark.parametrize("raw", [b"", b"x" * 20000, b"\xa2\x61a\x01\x61a\x02", encode({"a": 1}) + b"\x00"])
def test_malformed_or_duplicate_cbor_fails_closed(chain, raw):
    verifier = Verifier(chain.root_public, chain.refs)
    assert not verifier.verify(raw, verifier.issue()).accepted
