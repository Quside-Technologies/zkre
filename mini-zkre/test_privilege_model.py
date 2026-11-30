"""Privilege and hardware domain-selection security properties."""

import pytest

from architecture_model import (
    CAPTURE_SOURCE,
    CAPTURE_TRANSACTION,
    CTRL_CAPTURE_SOURCE,
    CTRL_OK,
    CTRL_TXN_BEGIN,
    ZkaeArchitectureDevice,
    ctrl_status,
    expected_transaction_binding,
)
from privilege_model import CTRL_DENIED, PlatformDomainManager
from trusted_collector import TrustedCollector
from dice import DiceLayer, Quote
from architecture_verifier import ArchitectureRelyingParty
from zkre_model import sample_of


def setup(slots: int = 2):
    device = ZkaeArchitectureDevice("privilege-device", b"privilege-seed",
                                    domains=slots)
    return device, PlatformDomainManager(device, slots)


def test_guest_has_no_domain_selector_and_source_capture_is_denied():
    device, manager = setup()
    handle = manager.allocate("tvm-a")
    manager.enter(handle)
    assert ctrl_status(manager.guest_ctrl(CTRL_TXN_BEGIN, 0)) == CTRL_OK
    assert ctrl_status(manager.guest_ctrl(CTRL_CAPTURE_SOURCE)) == CTRL_DENIED
    assert device.domain == handle.slot


def test_trusted_manager_can_capture_source_scope():
    device, manager = setup()
    handle = manager.allocate("tvm-a")
    manager.enter(handle)
    assert ctrl_status(manager.trusted_source_capture()) == CTRL_OK
    assert device.captured.lifecycle == CAPTURE_SOURCE
    assert device.captured.domain == device.captured.domain_generation == 0


def test_stale_handle_cannot_select_reassigned_domain():
    device, manager = setup(1)
    old = manager.allocate("tvm-a")
    manager.enter(old)
    manager.destroy(old)
    new = manager.allocate("tvm-b")
    assert new.slot == old.slot and new.generation == old.generation + 1
    with pytest.raises(PermissionError, match="stale or foreign"):
        manager.enter(old)
    manager.enter(new)
    assert manager.active_owner == "tvm-b"
    assert device.domain_generation == new.generation


def test_unallocated_context_cannot_issue_transaction_control():
    _, manager = setup()
    assert ctrl_status(manager.guest_ctrl(CTRL_TXN_BEGIN, 1)) != CTRL_OK


def test_domain_capacity_fails_closed_instead_of_sharing_state():
    _, manager = setup(1)
    manager.allocate("tvm-a")
    with pytest.raises(RuntimeError, match="no isolated"):
        manager.allocate("tvm-b")


def test_platform_quote_binds_domain_to_tcb_derived_subject():
    device, manager = setup()
    handle = manager.allocate("tvm-a")
    manager.enter(handle)
    nonce = bytes(16)
    operation = b"keygen"
    device.begin_transaction(nonce, operation)
    word = device.zkae_rnd(context=7)
    attester = DiceLayer(None, b"privilege-seed")
    collector = TrustedCollector(device, attester, manager.attested_subject)
    collected = collector.collect_transaction(nonce)
    assert collected.quote.subject_id == b"tvm-a"
    rp = ArchitectureRelyingParty()
    rp.enrol("privilege-device", attester.public_key)
    binding = expected_transaction_binding(
        [sample_of(word)], [7], nonce=nonce, operation_id=operation,
        domain=handle.slot, domain_generation=handle.generation)
    assert rp.verify(
        "privilege-device", collected.quote, nonce,
        expected_lifecycle=CAPTURE_TRANSACTION, consumer_binding=binding,
        expected_subject=b"tvm-a")
    assert not rp.verify(
        "privilege-device", collected.quote, nonce,
        expected_lifecycle=CAPTURE_TRANSACTION, consumer_binding=binding,
        expected_subject=b"tvm-b")

    tampered = Quote(collected.quote.evidence, collected.quote.nonce,
                     collected.quote.signature, b"tvm-b")
    tamper_rp = ArchitectureRelyingParty()
    tamper_rp.enrol("privilege-device", attester.public_key)
    verdict = tamper_rp.verify(
        "privilege-device", tampered, nonce,
        expected_lifecycle=CAPTURE_TRANSACTION, consumer_binding=binding,
        expected_subject=b"tvm-b")
    assert not verdict and verdict.reason == "bad platform signature"
