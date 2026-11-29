"""Tests for the Mini-ZKee model.

Run with `pytest` or directly with `python test_zkre.py`.
"""

from __future__ import annotations

import pytest

from attacks import (
    CAT_ADVERSARY,
    DEVICE_ID,
    DEVICE_SEED,
    NONCE_A,
    NONCE_B,
    run_all,
    run_session,
)
from dice import DiceLayer
from evidence_object import (
    LIFECYCLE_BOOT,
    LIFECYCLE_CONTINUOUS,
    LIFECYCLE_TRANSACTION,
    ZKAE_CLAIM,
    EvidenceObject,
    cose_sign1_decode,
    lifecycle_is_consistent,
)
from verifier import EntropyPolicy, RelyingParty
from zkre_model import (
    ACC_LEN,
    EST_ARCHITECTURAL,
    EST_BINDING_HI,
    EST_BINDING_LO,
    EST_FRESHNESS,
    EST_INDICES,
    EST_PROFILE_DEFINED,
    EST_QUALITY,
    EVIDENCE_FORMAT_VERSION,
    EVIDENCE_LEN,
    HEALTH_RCT_FAIL,
    INFO_INDICES,
    INFO_VERSION,
    OPST_ES16,
    RND_BLOCKING,
    RND_RESTART,
    Evidence,
    SourceState,
    ZkaeDevice,
    expected_binding,
    generic_view,
    health_summary,
    opst_of,
    sample_of,
    status_word,
)


def _bench(domains: int = 1):
    device = ZkaeDevice(DEVICE_ID, DEVICE_SEED, domains=domains)
    dice = DiceLayer(device, DEVICE_SEED)
    rp = RelyingParty(EntropyPolicy())
    rp.enrol(DEVICE_ID, dice.public_key)
    return device, dice, rp


# ------------------------------------------------------------ the read-outs

def test_status_word_still_mirrors_zkr():
    st = status_word(OPST_ES16, 0xBEEF)
    assert opst_of(st) == OPST_ES16 and sample_of(st) == 0xBEEF
    assert ((st >> 30) & 0x3) == 0x2


def test_evidence_snapshot_is_64_bytes_and_round_trips():
    device, _, _ = _bench()
    device.zkae_rnd(RND_BLOCKING | RND_RESTART, 0xC0FFEE)
    raw = device.evidence()
    assert len(raw) == EVIDENCE_LEN == 64
    ev = Evidence.unpack(raw)
    assert ev.evidence_format_version == EVIDENCE_FORMAT_VERSION
    assert ev.est_indices == EST_INDICES and ev.info_indices == INFO_INDICES
    assert ev.state == SourceState()


def test_unsupported_indices_read_as_zero():
    device, _, _ = _bench()
    assert device.zkae_est(EST_INDICES) == 0
    assert device.zkae_info(INFO_INDICES) == 0
    assert device.zkae_est(99) == 0


def test_info_version_advertises_how_many_indices_exist():
    """Forward compatibility: software discovers the evidence layout."""
    device, _, _ = _bench()
    word = device.zkae_info(INFO_VERSION)
    assert (word >> 24) & 0xFF == EST_INDICES
    assert (word >> 16) & 0xFF == INFO_INDICES


def test_nothing_in_the_isa_signs_anything():
    device, _, _ = _bench()
    assert not hasattr(device, "public_key")
    assert not any("sign" in name for name in dir(device))


# ------------------------------------------------------------ the binding

def test_consumer_can_recompute_the_binding_from_delivered_samples():
    device, dice, _ = _bench()
    s = run_session(device, dice, NONCE_A)
    assert s.evidence.binding == expected_binding(s.samples, s.contexts)


def test_binding_is_readable_without_disturbing_it():
    device, _, _ = _bench()
    device.zkae_rnd(RND_BLOCKING | RND_RESTART, 1)
    first = (device.zkae_est(EST_BINDING_HI), device.zkae_est(EST_BINDING_LO))
    assert (device.zkae_est(EST_BINDING_HI), device.zkae_est(EST_BINDING_LO)) == first


def test_restart_flag_clears_the_accumulator():
    device, _, _ = _bench()
    device.zkae_rnd(RND_BLOCKING, 1)
    device.zkae_rnd(RND_BLOCKING, 2)
    mid = device.zkae_est(EST_BINDING_HI)
    device.zkae_rnd(RND_BLOCKING | RND_RESTART, 1)
    assert device.zkae_est(EST_BINDING_HI) != mid


def test_different_challenge_gives_a_different_binding():
    """The dynamic form: the verifier's nonce reaches the entropy path."""
    a = run_session(*_bench()[:2], NONCE_A)
    b = run_session(*_bench()[:2], NONCE_B)
    assert a.evidence.binding != b.evidence.binding


def test_context_x0_still_accumulates_but_deterministically():
    device, _, _ = _bench()
    device.zkae_rnd(RND_BLOCKING | RND_RESTART, 0)
    assert device.zkae_est(EST_FRESHNESS) == 1


# ------------------------------------------------------------ the verifier

def test_mismatched_binding_is_rejected():
    device, dice, rp = _bench()
    s = run_session(device, dice, NONCE_A)
    wrong = bytes(16)
    assert not rp.verify(DEVICE_ID, s.quote, NONCE_A, wrong)


def test_raw_transaction_without_consumer_binding_is_rejected():
    device, dice, rp = _bench()
    s = run_session(device, dice, NONCE_A)
    verdict = rp.verify(DEVICE_ID, s.quote, NONCE_A)
    assert not verdict and "binding required" in verdict.reason


def test_tampering_with_any_evidence_word_breaks_the_quote():
    from dice import Quote
    device, dice, rp = _bench()
    s = run_session(device, dice, NONCE_A)
    for offset in (0, 8, 16, 32, 56):
        raw = bytearray(s.quote.evidence)
        raw[offset] ^= 0xFF
        bad = Quote(bytes(raw), s.quote.nonce, s.quote.signature)
        assert not rp.verify(DEVICE_ID, bad, NONCE_A), f"offset {offset} undetected"


def test_unenrolled_device_is_rejected():
    device, dice, _ = _bench()
    rp = RelyingParty()
    s = run_session(device, dice, NONCE_A)
    assert not rp.verify("stranger", s.quote, NONCE_A, s.binding)


def test_policy_rejects_low_reported_min_entropy():
    p = EntropyPolicy()
    assert p.check(SourceState()) is None
    assert p.check(SourceState(h_min_q8_8=0x40)) is not None
    assert p.check(SourceState(confidence_q8_8=0x40)) is not None


# ------------------------------------------------------------ the scenarios

def test_all_scenarios_behave_as_documented():
    for r in run_all():
        assert r.as_expected, f"scenario {r.ident} ({r.title}): {r.verdict.reason}"


def test_only_one_rejection_is_actually_zkaes():
    """If this changes, the claims in CLAIMS.md are wrong.

    Counted over the adversary set only. Scenario 8 also ends in a ZKee
    rejection, but failing closed on benign interference is not the same
    achievement as detecting an attacker, and folding it in here would inflate
    the claim the write-up makes.
    """
    adversarial = [r for r in run_all()
                   if r.category in (CAT_ADVERSARY, "baseline")]
    rejected = [r for r in adversarial if not r.verdict]
    by_zkae = [r for r in rejected if r.verdict.source == "ZKee"]
    assert len(rejected) == 3
    assert len(by_zkae) == 1 and by_zkae[0].ident == "2"


def test_published_figures_still_reproduce():
    """The pair printed in the pre-read and shown on the deck.

    One source run twice: frequency injection with honest sensors, and the
    identical injection with a subverted reporting path. If these drift, the
    figures we have sent out no longer match the model that produced them.
    """
    import struct

    published = {True:  ("0018008000030007", "2a0007085dc00000"),
                 False: ("00f000fd00000000", "2a000708000c0000")}

    snapshots = {}
    for honest, expected in published.items():
        device, dice, _ = _bench()
        device.es.frequency_injection = True
        device.es.honest_sensors = honest
        s = run_session(device, dice, NONCE_A)
        w = struct.unpack(">8Q", s.quote.evidence)
        assert (f"{w[0]:016x}", f"{w[1]:016x}") == expected
        snapshots[honest] = (s.samples, w[2])

    # The point of the pair: same entropy, same binding, opposite verdicts.
    assert snapshots[True][0] == snapshots[False][0]
    assert snapshots[True][1] == snapshots[False][1] == 0xDF78ABED6184F1CF


def test_substituted_ip_and_lying_sensors_remain_undetectable():
    results = {r.ident: r for r in run_all()}
    for ident in ("5", "6", "7"):
        assert results[ident].verdict.accepted, (
            f"scenario {ident} should not be detectable by this interface")


# -------------------------------------------------- scope of the accumulator

def test_the_accumulator_has_no_public_write_path():
    """The property that makes the binding worth checking.

    `_unsafe_write_accumulator` exists to run the forgery in scenario 10 and is
    underscore-prefixed for that reason. Nothing without an underscore may set
    accumulator state.
    """
    device, _, _ = _bench()
    public = [n for n in dir(device) if not n.startswith("_")]
    assert not any("acc" in n or "bind" in n for n in public)


def test_domains_have_independent_accumulators():
    device, _, _ = _bench(domains=2)
    device.enter_domain(0)
    device.zkae_rnd(RND_BLOCKING | RND_RESTART, 0xAA)
    a = (device.zkae_est(EST_BINDING_HI), device.zkae_est(EST_BINDING_LO))

    device.enter_domain(1)
    device.zkae_rnd(RND_BLOCKING | RND_RESTART, 0xBB)
    b = (device.zkae_est(EST_BINDING_HI), device.zkae_est(EST_BINDING_LO))
    assert a != b

    device.enter_domain(0)
    assert (device.zkae_est(EST_BINDING_HI), device.zkae_est(EST_BINDING_LO)) == a


def test_freshness_stays_per_hart_across_domains():
    """One counter per hart. Anti-replay orders on it, so it must not fork."""
    device, _, _ = _bench(domains=2)
    device.enter_domain(0)
    device.zkae_rnd(RND_BLOCKING | RND_RESTART, 1)
    device.enter_domain(1)
    device.zkae_rnd(RND_BLOCKING | RND_RESTART, 2)
    assert device.zkae_est(EST_FRESHNESS) == 2


def test_entering_a_domain_that_does_not_exist_is_an_error():
    device, _, _ = _bench(domains=2)
    with pytest.raises(ValueError):
        device.enter_domain(2)


def test_a_second_context_makes_the_first_binding_stop_matching():
    """Fail-closed, which is scenario 8 reduced to its mechanism."""
    device, _, _ = _bench()
    mine, ctxs = [], []
    for i in range(3):
        ctx = 0x1000 + i
        flags = RND_BLOCKING | (RND_RESTART if i == 0 else 0)
        mine.append(sample_of(device.zkae_rnd(flags, ctx)))
        ctxs.append(ctx)
        if i == 0:
            device.zkae_rnd(RND_BLOCKING, 0xDEAD)     # somebody else's draw

    on_device = (device.zkae_est(EST_BINDING_HI).to_bytes(8, "big")
                 + device.zkae_est(EST_BINDING_LO).to_bytes(8, "big"))
    assert on_device != expected_binding(mine, ctxs)


def test_a_write_path_would_let_software_forge_a_binding():
    """Documents why `_unsafe_write_accumulator` is not in the proposal."""
    device, _, _ = _bench()
    forged = expected_binding([0x1234, 0x5678], [1, 2])
    device._unsafe_write_accumulator(forged)
    on_device = (device.zkae_est(EST_BINDING_HI).to_bytes(8, "big")
                 + device.zkae_est(EST_BINDING_LO).to_bytes(8, "big"))
    assert on_device == forged, "the forgery must succeed, or scenario 10 is wrong"

    with pytest.raises(ValueError):
        device._unsafe_write_accumulator(bytes(ACC_LEN + 1))


# ------------------------------------- architectural vs profile-defined fields

def test_a_consumer_can_read_a_snapshot_from_an_unknown_profile():
    """The point of the split: no profile knowledge, still a usable claim set."""
    device, dice, _ = _bench()
    device.es.nominal = SourceState(es_profile_id=0xDEAD_BEEF,
                                    config_digest=0x0BAD_F00D)
    s = run_session(device, dice, NONCE_A)

    view = generic_view(s.quote.evidence)
    assert view.es_profile_id == 0xDEAD_BEEF
    assert view.binding == s.binding
    assert view.evidence_format_version == EVIDENCE_FORMAT_VERSION
    assert view.freshness > 0 and view.health_ok


def test_the_health_summary_is_readable_without_the_profile():
    device, _, _ = _bench()
    device.es.nominal = SourceState(health_flags=HEALTH_RCT_FAIL)
    assert health_summary(device.zkae_est(EST_QUALITY)) == HEALTH_RCT_FAIL
    assert not generic_view(device.evidence()).health_ok


def test_the_two_index_groups_partition_the_est_space():
    assert set(EST_ARCHITECTURAL) | set(EST_PROFILE_DEFINED) == set(range(EST_INDICES))
    assert not set(EST_ARCHITECTURAL) & set(EST_PROFILE_DEFINED)


# ---------------------------------------------------- the evidence object

def test_no_cbor_anywhere_near_the_hardware_model():
    """Architectural, not stylistic: silicon does not serialise claim sets.

    If this ever fails, the schema has leaked back into the ISA model and the
    Fast-Track argument about memory and encoding semantics goes with it.
    """
    import pathlib

    import architecture_model
    import privilege_model
    import zkre_model

    # Every module on the hardware side of the boundary, not only the baseline:
    # the reviewed profile is the model this proposal actually puts forward.
    for module in (zkre_model, architecture_model, privilege_model):
        source = pathlib.Path(module.__file__).read_text()
        assert "cbor" not in source.lower(), f"schema leaked into {module.__name__}"


def test_the_eat_carries_the_snapshot_verbatim():
    device, dice, _ = _bench()
    s = run_session(device, dice, NONCE_A)
    blob = dice.quote_eat_evidence(s.quote.evidence, NONCE_A,
                                  LIFECYCLE_TRANSACTION)
    claims = cose_sign1_decode(blob).claims()
    assert claims[ZKAE_CLAIM]["raw"] == s.quote.evidence
    assert Evidence.unpack(claims[ZKAE_CLAIM]["raw"]).binding == s.binding


def test_both_wire_formats_reach_the_same_verdict():
    """The result worth having: the envelope is not a second trust model."""
    device, dice, rp_raw = _bench()
    rp_eat = RelyingParty(EntropyPolicy())
    rp_eat.enrol(DEVICE_ID, dice.public_key)

    s = run_session(device, dice, NONCE_A)
    blob = dice.quote_eat_evidence(s.quote.evidence, NONCE_A,
                                   LIFECYCLE_TRANSACTION)

    raw_verdict = rp_raw.verify(DEVICE_ID, s.quote, NONCE_A, s.binding)
    eat_verdict = rp_eat.verify_eat(DEVICE_ID, blob, NONCE_A, s.binding)
    assert raw_verdict.accepted and eat_verdict.accepted
    assert raw_verdict.source == eat_verdict.source


def test_a_mismatched_binding_is_caught_through_the_eat_path_too():
    device, dice, rp = _bench()
    s = run_session(device, dice, NONCE_A)
    blob = dice.quote_eat_evidence(s.quote.evidence, NONCE_A,
                                   LIFECYCLE_TRANSACTION)
    assert not rp.verify_eat(DEVICE_ID, blob, NONCE_A, bytes(ACC_LEN))


def test_transaction_eat_without_consumer_binding_is_rejected():
    device, dice, rp = _bench()
    s = run_session(device, dice, NONCE_A)
    blob = dice.quote_eat_evidence(s.quote.evidence, NONCE_A,
                                   LIFECYCLE_TRANSACTION)
    verdict = rp.verify_eat(DEVICE_ID, blob, NONCE_A)
    assert not verdict and "binding required" in verdict.reason


def test_tampering_with_the_evidence_object_breaks_it():
    device, dice, rp = _bench()
    s = run_session(device, dice, NONCE_A)
    blob = dice.quote_eat_evidence(s.quote.evidence, NONCE_A,
                                   LIFECYCLE_TRANSACTION)
    for offset in range(0, len(blob), 37):
        bad = bytearray(blob)
        bad[offset] ^= 0xFF
        assert not rp.verify_eat(DEVICE_ID, bytes(bad), NONCE_A, s.binding), \
            f"offset {offset} undetected"


def test_a_foreign_nonce_is_rejected_through_the_eat_path():
    device, dice, rp = _bench()
    s = run_session(device, dice, NONCE_A)
    blob = dice.quote_eat_evidence(s.quote.evidence, NONCE_A,
                                   LIFECYCLE_TRANSACTION)
    assert not rp.verify_eat(DEVICE_ID, blob, NONCE_B, s.binding)


# ---------------------------------------------------------- the lifecycles

def test_boot_evidence_has_an_empty_accumulator():
    device, dice, _ = _bench()
    boot = dice.quote_eat(NONCE_A, LIFECYCLE_BOOT)
    claims = cose_sign1_decode(boot).claims()
    ev = Evidence.unpack(claims[ZKAE_CLAIM]["raw"])
    assert ev.binding == bytes(ACC_LEN)
    assert lifecycle_is_consistent(ev, LIFECYCLE_BOOT) is None


def test_a_mislabelled_lifecycle_is_caught():
    device, dice, _ = _bench()
    s = run_session(device, dice, NONCE_A)

    bound = Evidence.unpack(s.quote.evidence)
    assert lifecycle_is_consistent(bound, LIFECYCLE_BOOT) is not None
    assert lifecycle_is_consistent(bound, LIFECYCLE_TRANSACTION) is None
    assert lifecycle_is_consistent(bound, LIFECYCLE_CONTINUOUS) is None

    empty = Evidence.unpack(ZkaeDevice(DEVICE_ID, DEVICE_SEED).evidence())
    assert lifecycle_is_consistent(empty, LIFECYCLE_TRANSACTION) is not None


def test_policy_can_refuse_a_lifecycle_it_does_not_want():
    """A party issuing a certificate should not accept a boot-time reading."""
    device, dice, _ = _bench()
    strict = RelyingParty(EntropyPolicy(
        allowed_lifecycles=frozenset({LIFECYCLE_TRANSACTION})))
    strict.enrol(DEVICE_ID, dice.public_key)

    boot = dice.quote_eat(NONCE_A, LIFECYCLE_BOOT)
    assert not strict.verify_eat(DEVICE_ID, boot, NONCE_A)

    s = run_session(device, dice, NONCE_A)
    txn = dice.quote_eat_evidence(s.quote.evidence, NONCE_A,
                                  LIFECYCLE_TRANSACTION)
    assert strict.verify_eat(DEVICE_ID, txn, NONCE_A, s.binding)


def test_an_unknown_lifecycle_label_is_refused():
    device, dice, _ = _bench()
    with pytest.raises(ValueError):
        EvidenceObject(raw=device.evidence(), lifecycle="whenever")


def test_core_claims_must_agree_with_the_snapshot_they_describe():
    """Catches an attester that misdescribes its own input."""
    import cbor2

    from evidence_object import cose_sign1

    device, dice, rp = _bench()
    s = run_session(device, dice, NONCE_A)
    obj = EvidenceObject(raw=s.quote.evidence, lifecycle=LIFECYCLE_TRANSACTION,
                         nonce=NONCE_A)

    from evidence_object import EAT_NONCE, EAT_UEID, zkae_claims
    claims = zkae_claims(obj)
    claims["core"]["health-ok"] = not claims["core"]["health-ok"]   # the lie
    blob = cose_sign1({EAT_UEID: dice.ueid, EAT_NONCE: NONCE_A,
                       ZKAE_CLAIM: claims},
                      lambda m: dice._sk.sign(m).signature, dice.kid)

    verdict = rp.verify_eat(DEVICE_ID, blob, NONCE_A, s.binding)
    assert not verdict and "core claims" in verdict.reason
    assert cbor2.loads(cose_sign1_decode(blob).payload)   # blob was well-formed


if __name__ == "__main__":
    import sys

    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"  ok    {name}")
            except AssertionError as exc:
                failed += 1
                print(f"  FAIL  {name}: {exc}")
    print(f"\n  {failed} failure(s)")
    sys.exit(1 if failed else 0)
