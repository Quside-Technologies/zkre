"""Security properties of the ZKee-to-platform trusted collection path."""

import inspect

import pytest

from architecture_model import (
    CAPTURE_SOURCE,
    CAPTURE_TRANSACTION,
    OPST_ES16,
    ZkaeArchitectureDevice,
    expected_transaction_binding,
    sample_of,
)
from architecture_verifier import ArchitectureRelyingParty
from dice import DiceLayer
from trusted_collector import CollectionError, TrustedCollector

DEVICE_ID = "collector-device"
DEVICE_SEED = b"collector-device-seed"
NONCE = bytes.fromhex("00112233445566778899aabbccddeeff")
OPERATION = b"key-generation"


def setup():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    attester = DiceLayer(None, DEVICE_SEED)
    return device, attester, TrustedCollector(device, attester)


def test_untrusted_api_accepts_request_but_never_evidence_bytes_or_label():
    _, _, collector = setup()
    assert list(inspect.signature(collector.collect_transaction).parameters) == ["nonce"]
    assert list(inspect.signature(collector.collect_source).parameters) == ["nonce"]


def test_transaction_capture_is_collected_signed_released_and_appraised():
    device, attester, collector = setup()
    device.begin_transaction(NONCE, OPERATION)
    contexts = [0x101, 0x102, 0x103]
    samples = []
    for context in contexts:
        word = device.zkae_rnd(context=context)
        assert (word >> 30) & 0x3 == OPST_ES16
        samples.append(sample_of(word))
    collected = collector.collect_transaction(NONCE)
    binding = expected_transaction_binding(
        samples, contexts, nonce=NONCE, operation_id=OPERATION,
        domain=0, domain_generation=1)
    rp = ArchitectureRelyingParty()
    rp.enrol(DEVICE_ID, attester.public_key)
    assert collected.lifecycle == CAPTURE_TRANSACTION
    assert rp.verify(
        DEVICE_ID, collected.quote, NONCE,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=binding)
    with pytest.raises(RuntimeError, match="no captured evidence"):
        device.evidence()


def test_source_lifecycle_comes_from_hardware_not_caller_metadata():
    device, attester, collector = setup()
    collected = collector.collect_source(NONCE)
    rp = ArchitectureRelyingParty()
    rp.enrol(DEVICE_ID, attester.public_key)
    assert collected.lifecycle == CAPTURE_SOURCE
    assert rp.verify(
        DEVICE_ID, collected.quote, NONCE,
        expected_lifecycle=CAPTURE_SOURCE)


def test_collector_rejects_capture_generation_substitution_and_releases():
    device, _, collector = setup()
    device.begin_transaction(NONCE, OPERATION)
    device.zkae_rnd(context=1)
    original = device.zkae_est

    def substituted(index: int) -> int:
        word = original(index)
        return word + 1 if index == 6 else word

    device.zkae_est = substituted  # model a corrupted collection transport
    with pytest.raises(CollectionError, match="generation changed"):
        collector.collect_transaction(NONCE)
    with pytest.raises(RuntimeError, match="no captured evidence"):
        device.evidence()


def test_collector_refuses_transaction_capture_without_delivered_samples():
    device, _, collector = setup()
    device.begin_transaction(NONCE, OPERATION)
    with pytest.raises(CollectionError, match="hardware capture failed"):
        collector.collect_transaction(NONCE)
