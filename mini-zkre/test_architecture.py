"""Security-architecture tests for the zkae.ctrl profile."""

from __future__ import annotations

import struct

import pytest

from architecture_verifier import ArchitectureEvidence, ArchitectureRelyingParty
from architecture_model import (
    ARCH_EVIDENCE_LEN,
    ARCH_EST_WORDS,
    ARCH_FORMAT_VERSION,
    ARCH_INFO_WORDS,
    ARCH_WORDS,
    CAPTURE_SOURCE,
    CAPTURE_TRANSACTION,
    CTRL_BAD_LENGTH,
    CTRL_BAD_STATE,
    CTRL_CAPTURE_BUSY,
    CTRL_CAPTURE_RELEASE,
    CTRL_CAPTURE_SOURCE,
    CTRL_CAPTURE_TXN,
    CTRL_COUNTER_EXHAUSTED,
    CTRL_CTX_ABSORB,
    CTRL_NO_CAPTURE,
    CTRL_OK,
    CTRL_TXN_BEGIN,
    CTRL_TXN_SEAL,
    MAX_CAPTURE_GENERATION,
    MAX_U32,
    MAX_U64,
    ZkaeArchitectureDevice,
    ctrl_generation,
    ctrl_status,
    expected_transaction_binding,
)
from attacks import DEVICE_ID, DEVICE_SEED, NONCE_A, NONCE_B
from dice import DiceLayer, Quote
from zkre_model import (
    HEALTH_RCT_FAIL,
    OPST_BIST,
    OPST_DEAD,
    SourceState,
    opst_of,
    sample_of,
)


OPERATION = b"keygen/tls-ephemeral"


def _transaction(device: ZkaeArchitectureDevice, nonce: bytes = NONCE_A,
                 count: int = 4):
    device.begin_transaction(nonce, OPERATION)
    samples, contexts = [], []
    for index in range(count):
        context = 0xCAFE_0000 + index
        samples.append(sample_of(device.zkae_rnd(context=context)))
        contexts.append(context)
    result = device.zkae_ctrl(CTRL_CAPTURE_TXN)
    assert ctrl_status(result) == CTRL_OK
    return samples, contexts, device.captured


def test_fourth_instruction_absorbs_the_full_nonce_and_operation_id():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    samples, contexts, captured = _transaction(device)
    expected = expected_transaction_binding(
        samples, contexts, nonce=NONCE_A, operation_id=OPERATION,
        domain=0, domain_generation=1)
    assert captured.binding == expected
    assert captured.first_freshness == 1
    assert captured.last_freshness == len(samples)


def test_changing_the_second_half_of_a_nonce_changes_the_binding():
    first = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    second = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    _, _, a = _transaction(first, NONCE_A)
    changed_tail = NONCE_A[:8] + bytes(x ^ 0xFF for x in NONCE_A[8:])
    _, _, b = _transaction(second, changed_tail)
    assert a.binding != b.binding


def test_context_must_be_complete_before_transaction_is_sealed():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    assert ctrl_status(device.zkae_ctrl(CTRL_TXN_BEGIN, 16)) == CTRL_OK
    assert ctrl_status(device.zkae_ctrl(CTRL_CTX_ABSORB, 0x1234)) == CTRL_OK
    assert ctrl_status(device.zkae_ctrl(CTRL_TXN_SEAL)) == CTRL_BAD_LENGTH
    assert ctrl_status(device.zkae_ctrl(CTRL_CAPTURE_TXN)) == CTRL_BAD_STATE


def test_capture_is_immutable_while_live_state_changes():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    _transaction(device)
    frozen = device.evidence()
    frozen_generation = device.captured.capture_generation

    # A new transaction and changed source state cannot tear the captured bank.
    device.es.frequency_injection = True
    device.begin_transaction(NONCE_B, b"later")
    device.zkae_rnd(context=99)
    assert device.evidence() == frozen
    assert device.captured.capture_generation == frozen_generation


def test_capture_generation_advances_and_is_returned_by_ctrl():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    _, _, first = _transaction(device)
    device.zkae_ctrl(CTRL_CAPTURE_RELEASE)
    _, _, second = _transaction(device, NONCE_B)
    assert second.capture_generation == first.capture_generation + 1


def test_unreleased_capture_cannot_be_overwritten_by_another_domain():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED, domains=2)
    _, _, first = _transaction(device)
    frozen = device.evidence()
    device.enter_domain(1)
    device.begin_transaction(NONCE_B, b"other-domain")
    device.zkae_rnd(context=1)
    result = device.zkae_ctrl(CTRL_CAPTURE_TXN)
    assert ctrl_status(result) == CTRL_CAPTURE_BUSY
    assert device.evidence() == frozen
    assert device.captured.domain == first.domain == 0


def test_reset_aborts_transactions_erases_capture_and_advances_boot_epoch():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED, boot_id=20)
    _transaction(device)
    device.platform_reset(21)
    with pytest.raises(RuntimeError, match="no captured evidence"):
        device.evidence()
    assert ctrl_status(device.zkae_ctrl(CTRL_CAPTURE_TXN)) == CTRL_BAD_STATE
    assert ctrl_status(device.zkae_ctrl(CTRL_CAPTURE_SOURCE)) == CTRL_OK
    assert device.captured.boot_id == 21
    with pytest.raises(ValueError, match="strictly advance"):
        device.platform_reset(21)


def test_read_without_capture_and_double_release_fail_closed():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    with pytest.raises(RuntimeError, match="no captured evidence"):
        device.evidence()
    assert ctrl_status(device.zkae_ctrl(CTRL_CAPTURE_RELEASE)) == CTRL_NO_CAPTURE


def test_transaction_interval_retains_the_worst_conditions():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    device.begin_transaction(NONCE_A, OPERATION)
    device.zkae_rnd(context=1)
    device.es.frequency_injection = True
    device.zkae_rnd(context=2)
    device.es.frequency_injection = False
    device.zkae_rnd(context=3)
    assert ctrl_status(device.zkae_ctrl(CTRL_CAPTURE_TXN)) == CTRL_OK
    captured = device.captured
    assert captured.state.health_flags == 0  # healthy at final capture
    assert captured.transaction_interval.sticky_health & HEALTH_RCT_FAIL
    assert captured.transaction_interval.worst_h_min_q8_8 == 0x18
    assert captured.transaction_interval.max_osc_ppm == 24_000


def test_source_continuous_state_survives_transaction_restarts():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    _transaction(device, NONCE_A, 2)
    device.zkae_ctrl(CTRL_CAPTURE_RELEASE)
    _transaction(device, NONCE_B, 3)
    device.zkae_ctrl(CTRL_CAPTURE_RELEASE)
    result = device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    assert ctrl_status(result) == CTRL_OK
    captured = device.captured
    assert captured.lifecycle == CAPTURE_SOURCE
    assert captured.binding == bytes(16)
    assert captured.continuous_interval.sample_count == 5
    assert captured.checkpoint_sequence == 1


def test_continuous_checkpoint_sequence_is_monotonic():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    a = device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    first = device.captured.checkpoint_sequence
    device.zkae_ctrl(CTRL_CAPTURE_RELEASE)
    b = device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    assert ctrl_generation(b) == ctrl_generation(a) + 1
    assert device.captured.checkpoint_sequence == first + 1


def test_source_checkpoints_cover_discrete_continuous_intervals():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    _transaction(device, NONCE_A, 2)
    device.zkae_ctrl(CTRL_CAPTURE_RELEASE)
    device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    assert device.captured.continuous_interval.sample_count == 2
    device.zkae_ctrl(CTRL_CAPTURE_RELEASE)
    _transaction(device, NONCE_B, 3)
    device.zkae_ctrl(CTRL_CAPTURE_RELEASE)
    device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    assert device.captured.continuous_interval.sample_count == 3


def test_domains_bind_independently_and_carry_their_identity():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED, domains=2)
    a_samples, a_contexts, a = _transaction(device, NONCE_A, 2)
    device.zkae_ctrl(CTRL_CAPTURE_RELEASE)
    device.enter_domain(1)
    _, _, b = _transaction(device, NONCE_B, 3)
    assert a.domain == 0 and b.domain == 1
    assert a.binding == expected_transaction_binding(
        a_samples, a_contexts, nonce=NONCE_A, operation_id=OPERATION,
        domain=0, domain_generation=1)


def test_domain_reassignment_erases_state_and_advances_generation():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED, domains=2)
    device.enter_domain(1)
    _, _, before = _transaction(device)
    device.destroy_domain(1)
    assert device.domain_generation == before.domain_generation + 1
    with pytest.raises(RuntimeError, match="no captured evidence"):
        _ = device.captured
    _, _, after = _transaction(device)
    assert after.domain_generation == before.domain_generation + 1
    assert after.binding != before.binding


def test_source_capture_cannot_be_mislabelled_as_transaction_capture():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    assert device.captured.lifecycle == CAPTURE_SOURCE
    assert device.captured.lifecycle != CAPTURE_TRANSACTION
    assert device.captured.first_freshness == 0


def test_architecture_evidence_is_complete_and_fixed_width():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    _transaction(device)
    assert len(device.evidence()) == ARCH_EVIDENCE_LEN
    assert ARCH_EVIDENCE_LEN == 192


def test_layout_descriptor_advertises_est_and_info_counts_separately():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    _transaction(device)
    descriptor = device.captured.words()[20]
    assert (descriptor >> 48) & 0xFFFF == ARCH_FORMAT_VERSION
    assert (descriptor >> 24) & 0xFF == ARCH_EST_WORDS
    assert (descriptor >> 16) & 0xFF == ARCH_INFO_WORDS
    assert (descriptor >> 8) & 0xFF == CAPTURE_TRANSACTION
    assert ARCH_EST_WORDS + ARCH_INFO_WORDS == ARCH_WORDS


def test_source_layout_zeroes_all_transaction_only_fields():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    ev = ArchitectureEvidence.unpack(device.evidence())
    assert ev.domain == ev.domain_generation == 0
    assert ev.first_freshness == ev.last_freshness == 0
    assert ev.binding == bytes(16)
    assert ev.transaction_samples == 0


def test_layout_rejects_nonzero_reserved_words_and_wrong_index_counts():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    _transaction(device)
    words = list(struct.unpack(f">{ARCH_WORDS}Q", device.evidence()))
    words[18] = 1
    with pytest.raises(ValueError, match="reserved"):
        ArchitectureEvidence.unpack(struct.pack(f">{ARCH_WORDS}Q", *words))
    words[18] = 0
    words[20] ^= 1 << 24
    with pytest.raises(ValueError, match="unsupported"):
        ArchitectureEvidence.unpack(struct.pack(f">{ARCH_WORDS}Q", *words))


def test_layout_rejects_reserved_physical_bits_and_wide_capture_generation():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    _transaction(device)
    words = list(struct.unpack(f">{ARCH_WORDS}Q", device.evidence()))
    words[1] |= 1
    with pytest.raises(ValueError, match="reserved"):
        ArchitectureEvidence.unpack(struct.pack(f">{ARCH_WORDS}Q", *words))
    words[1] &= ~1
    words[6] |= 1 << 63
    with pytest.raises(ValueError, match="width"):
        ArchitectureEvidence.unpack(struct.pack(f">{ARCH_WORDS}Q", *words))


def test_source_layout_requires_exact_empty_transaction_summary_sentinels():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    words = list(struct.unpack(f">{ARCH_WORDS}Q", device.evidence()))
    words[12] ^= 1
    with pytest.raises(ValueError, match="transaction-only"):
        ArchitectureEvidence.unpack(struct.pack(f">{ARCH_WORDS}Q", *words))


def test_no_public_accumulator_write_or_guest_domain_selector_exists():
    public = {name for name in dir(ZkaeArchitectureDevice)
              if not name.startswith("_")}
    assert "write_accumulator" not in public
    assert "restore_accumulator" not in public
    # enter_domain exists only as the explicitly modelled trusted-monitor API;
    # zkae.ctrl itself has no domain operand.
    assert ctrl_status(ZkaeArchitectureDevice(
        DEVICE_ID, DEVICE_SEED).zkae_ctrl(99, 0)) == CTRL_BAD_STATE


def test_failed_bist_draw_is_recorded_but_not_bound_as_a_sample():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    device.begin_transaction(NONCE_A, OPERATION)
    device.es.nominal = SourceState(health_flags=0x0004)
    device.zkae_rnd(context=1)
    assert ctrl_status(device.zkae_ctrl(CTRL_CAPTURE_TXN)) == CTRL_BAD_STATE


def test_relying_party_requires_signature_nonce_lifecycle_and_binding():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    dice = DiceLayer(device, DEVICE_SEED)
    relying_party = ArchitectureRelyingParty()
    relying_party.enrol(DEVICE_ID, dice.public_key)
    samples, contexts, captured = _transaction(device)
    binding = expected_transaction_binding(
        samples, contexts, nonce=NONCE_A, operation_id=OPERATION,
        domain=0, domain_generation=1)
    quote = dice.quote(NONCE_A)
    assert relying_party.verify(
        DEVICE_ID, quote, NONCE_A,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=binding)

    fresh_rp = ArchitectureRelyingParty()
    fresh_rp.enrol(DEVICE_ID, dice.public_key)
    assert not fresh_rp.verify(
        DEVICE_ID, quote, NONCE_B,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=binding)
    assert not fresh_rp.verify(
        DEVICE_ID, quote, NONCE_A,
        expected_lifecycle=CAPTURE_SOURCE,
        consumer_binding=binding)


def test_relying_party_rejects_replay_and_wrong_binding():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    dice = DiceLayer(device, DEVICE_SEED)
    samples, contexts, _ = _transaction(device)
    binding = expected_transaction_binding(
        samples, contexts, nonce=NONCE_A, operation_id=OPERATION,
        domain=0, domain_generation=1)
    quote = dice.quote(NONCE_A)
    rp = ArchitectureRelyingParty()
    rp.enrol(DEVICE_ID, dice.public_key)
    assert not rp.verify(
        DEVICE_ID, quote, NONCE_A,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=bytes(16))
    assert rp.verify(
        DEVICE_ID, quote, NONCE_A,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=binding)
    assert not rp.verify(
        DEVICE_ID, quote, NONCE_A,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=binding)


def test_relying_party_rejects_finally_healthy_but_degraded_interval():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    dice = DiceLayer(device, DEVICE_SEED)
    rp = ArchitectureRelyingParty()
    rp.enrol(DEVICE_ID, dice.public_key)
    device.begin_transaction(NONCE_A, OPERATION)
    samples = [sample_of(device.zkae_rnd(context=1))]
    contexts = [1]
    device.es.frequency_injection = True
    samples.append(sample_of(device.zkae_rnd(context=2)))
    contexts.append(2)
    device.es.frequency_injection = False
    samples.append(sample_of(device.zkae_rnd(context=3)))
    contexts.append(3)
    device.zkae_ctrl(CTRL_CAPTURE_TXN)
    binding = expected_transaction_binding(
        samples, contexts, nonce=NONCE_A, operation_id=OPERATION,
        domain=0, domain_generation=1)
    verdict = rp.verify(
        DEVICE_ID, dice.quote(NONCE_A), NONCE_A,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=binding)
    assert not verdict and "interval" in verdict.reason


# ------------------------------------------------ architecture hardening pass

def test_transaction_capture_closes_the_live_transaction():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    _transaction(device)
    assert opst_of(device.zkae_rnd(context=99)) == OPST_BIST
    assert ctrl_status(device.zkae_ctrl(CTRL_CAPTURE_TXN)) == CTRL_BAD_STATE


def test_relying_party_accepts_a_strictly_newer_boot_epoch():
    first = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED, boot_id=41)
    first_dice = DiceLayer(first, DEVICE_SEED)
    rp = ArchitectureRelyingParty()
    rp.enrol(DEVICE_ID, first_dice.public_key)
    first.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    assert rp.verify(
        DEVICE_ID, first_dice.quote(NONCE_A), NONCE_A,
        expected_lifecycle=CAPTURE_SOURCE)

    rebooted = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED, boot_id=42)
    rebooted_dice = DiceLayer(rebooted, DEVICE_SEED)
    rebooted.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    assert rp.verify(
        DEVICE_ID, rebooted_dice.quote(NONCE_B), NONCE_B,
        expected_lifecycle=CAPTURE_SOURCE)


def test_relying_party_rejects_boot_epoch_rollback():
    newer = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED, boot_id=9)
    newer_dice = DiceLayer(newer, DEVICE_SEED)
    rp = ArchitectureRelyingParty()
    rp.enrol(DEVICE_ID, newer_dice.public_key)
    newer.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    assert rp.verify(
        DEVICE_ID, newer_dice.quote(NONCE_A), NONCE_A,
        expected_lifecycle=CAPTURE_SOURCE)

    rolled_back = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED, boot_id=8)
    rolled_back_dice = DiceLayer(rolled_back, DEVICE_SEED)
    rolled_back.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    verdict = rp.verify(
        DEVICE_ID, rolled_back_dice.quote(NONCE_B), NONCE_B,
        expected_lifecycle=CAPTURE_SOURCE)
    assert not verdict and "boot epoch rollback" in verdict.reason


def test_relying_party_detects_suppressed_continuous_checkpoint():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    dice = DiceLayer(device, DEVICE_SEED)
    rp = ArchitectureRelyingParty(max_checkpoint_gap=1)
    rp.enrol(DEVICE_ID, dice.public_key)

    device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    assert rp.verify(
        DEVICE_ID, dice.quote(NONCE_A), NONCE_A,
        expected_lifecycle=CAPTURE_SOURCE)
    device.zkae_ctrl(CTRL_CAPTURE_RELEASE)
    device.zkae_ctrl(CTRL_CAPTURE_SOURCE)  # checkpoint 2 is suppressed
    device.zkae_ctrl(CTRL_CAPTURE_RELEASE)
    device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    verdict = rp.verify(
        DEVICE_ID, dice.quote(NONCE_B), NONCE_B,
        expected_lifecycle=CAPTURE_SOURCE)
    assert not verdict and "checkpoint gap" in verdict.reason


def test_multidomain_interleaving_has_a_sparse_valid_freshness_range():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED, domains=2)
    dice = DiceLayer(device, DEVICE_SEED)
    rp = ArchitectureRelyingParty()
    rp.enrol(DEVICE_ID, dice.public_key)

    device.enter_domain(0)
    device.begin_transaction(NONCE_A, OPERATION)
    a_samples = [sample_of(device.zkae_rnd(context=1))]
    a_contexts = [1]

    device.enter_domain(1)
    _transaction(device, NONCE_B, 3)
    device.zkae_ctrl(CTRL_CAPTURE_RELEASE)

    device.enter_domain(0)
    a_samples.append(sample_of(device.zkae_rnd(context=2)))
    a_contexts.append(2)
    device.zkae_ctrl(CTRL_CAPTURE_TXN)
    binding = expected_transaction_binding(
        a_samples, a_contexts, nonce=NONCE_A, operation_id=OPERATION,
        domain=0, domain_generation=1)
    assert device.captured.last_freshness - device.captured.first_freshness + 1 > 2
    assert rp.verify(
        DEVICE_ID, dice.quote(NONCE_A), NONCE_A,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=binding)


def test_live_migration_starts_a_new_boot_and_domain_generation():
    source = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED, boot_id=100)
    source_dice = DiceLayer(source, DEVICE_SEED)
    rp = ArchitectureRelyingParty()
    rp.enrol(DEVICE_ID, source_dice.public_key)
    samples, contexts, _ = _transaction(source, NONCE_A, 2)
    source_binding = expected_transaction_binding(
        samples, contexts, nonce=NONCE_A, operation_id=OPERATION,
        domain=0, domain_generation=1)
    assert rp.verify(
        DEVICE_ID, source_dice.quote(NONCE_A), NONCE_A,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=source_binding)

    destination = ZkaeArchitectureDevice(
        DEVICE_ID, DEVICE_SEED, boot_id=101)
    destination.destroy_domain(0)  # allocate a fresh destination generation
    destination_dice = DiceLayer(destination, DEVICE_SEED)
    samples, contexts, captured = _transaction(destination, NONCE_B, 2)
    destination_binding = expected_transaction_binding(
        samples, contexts, nonce=NONCE_B, operation_id=OPERATION,
        domain=0, domain_generation=2)
    assert captured.boot_id == 101 and captured.domain_generation == 2
    assert rp.verify(
        DEVICE_ID, destination_dice.quote(NONCE_B), NONCE_B,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=destination_binding)


def test_snapshot_restore_cannot_replay_an_old_domain_generation():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    dice = DiceLayer(device, DEVICE_SEED)
    rp = ArchitectureRelyingParty()
    rp.enrol(DEVICE_ID, dice.public_key)
    samples, contexts, _ = _transaction(device, NONCE_A, 2)
    old_binding = expected_transaction_binding(
        samples, contexts, nonce=NONCE_A, operation_id=OPERATION,
        domain=0, domain_generation=1)
    old_quote = dice.quote(NONCE_A)
    assert rp.verify(
        DEVICE_ID, old_quote, NONCE_A,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=old_binding)

    device.destroy_domain(0)
    samples, contexts, _ = _transaction(device, NONCE_B, 2)
    new_binding = expected_transaction_binding(
        samples, contexts, nonce=NONCE_B, operation_id=OPERATION,
        domain=0, domain_generation=2)
    new_quote = dice.quote(NONCE_B)
    assert rp.verify(
        DEVICE_ID, new_quote, NONCE_B,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=new_binding)
    verdict = rp.verify(
        DEVICE_ID, old_quote, NONCE_A,
        expected_lifecycle=CAPTURE_TRANSACTION,
        consumer_binding=old_binding)
    assert not verdict and "replay or rollback" in verdict.reason


def test_signature_covers_every_architecture_evidence_word():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    dice = DiceLayer(device, DEVICE_SEED)
    samples, contexts, _ = _transaction(device)
    binding = expected_transaction_binding(
        samples, contexts, nonce=NONCE_A, operation_id=OPERATION,
        domain=0, domain_generation=1)
    quote = dice.quote(NONCE_A)

    for word in range(ARCH_EVIDENCE_LEN // 8):
        tampered = bytearray(quote.evidence)
        tampered[word * 8] ^= 0x01
        bad = Quote(bytes(tampered), quote.nonce, quote.signature)
        rp = ArchitectureRelyingParty()
        rp.enrol(DEVICE_ID, dice.public_key)
        verdict = rp.verify(
            DEVICE_ID, bad, NONCE_A,
            expected_lifecycle=CAPTURE_TRANSACTION,
            consumer_binding=binding)
        assert not verdict and "signature" in verdict.reason


def test_counter_exhaustion_fails_closed_without_wrapping():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    device._capture_generation = MAX_CAPTURE_GENERATION
    result = device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    assert ctrl_status(result) == CTRL_COUNTER_EXHAUSTED
    with pytest.raises(RuntimeError, match="no captured evidence"):
        _ = device.captured

    device.begin_transaction(NONCE_A, OPERATION)
    device._freshness = MAX_U64
    assert opst_of(device.zkae_rnd(context=1)) == OPST_DEAD


def test_domain_generation_exhaustion_prevents_reassignment():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    device._domains[0].generation = MAX_U32
    with pytest.raises(OverflowError, match="domain generation exhausted"):
        device.destroy_domain(0)


def test_domain_destruction_does_not_erase_source_scoped_capture():
    device = ZkaeArchitectureDevice(DEVICE_ID, DEVICE_SEED)
    device.zkae_ctrl(CTRL_CAPTURE_SOURCE)
    source_evidence = device.evidence()
    device.destroy_domain(0)
    assert device.evidence() == source_evidence
