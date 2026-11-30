"""Eleven scenarios, in two groups.

Scenarios 1-7 are the adversary set. Three are caught, and only one of those
three by ZKee. That ratio is the honest picture of an evidence interface: ZKee
reports, DICE identifies, the relying party decides, and anything that subverts
what the source says about itself is outside all three.

Scenarios 8-11 are about the *scope* of the binding accumulator -- what happens
across a context switch, what a write path would cost, and what a nonce does and
does not freshen. They exist because "per-hart, per-process, per-VM or per
security domain?" is not answerable in prose: each answer has a scenario, and
two of them end in an accepted forgery.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from dice import DiceLayer
from verifier import EntropyPolicy, RelyingParty, Verdict
from zkre_model import (
    RND_BLOCKING,
    RND_RESTART,
    Evidence,
    ZkaeDevice,
    expected_binding,
    sample_of,
    trojan_stream,
)

# Scenario categories, so the counting in the write-up stays honest. A
# fail-closed rejection of benign interference is not the same achievement as
# detecting an adversary, and lumping them together would inflate the claim.
CAT_BASELINE = "baseline"
CAT_ADVERSARY = "adversary"
CAT_SCOPE = "scope"

NONCE_A = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
NONCE_B = bytes.fromhex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf")

DEVICE_ID = "dut-0001"
DEVICE_SEED = b"example-es-instance-0001"
FOREIGN_SEED = b"cloned-part-from-a-broker"
SUBSTITUTED_SEED = b"substituted-trng-ip-block"
TROJAN_KEY = b"adversary-master-key"

DRAWS = 8


@dataclass
class ScenarioResult:
    ident: str
    title: str
    verdict: Verdict
    expected_accept: bool
    lesson: str
    notes: list[str] = field(default_factory=list)
    category: str = CAT_ADVERSARY

    @property
    def as_expected(self) -> bool:
        return bool(self.verdict) == self.expected_accept


@dataclass
class Session:
    """One consumer run: draw entropy, then have DICE quote the evidence."""

    samples: list[int]
    contexts: list[int]
    binding: bytes
    quote: object
    evidence: Evidence


def run_session(device: ZkaeDevice, dice: DiceLayer, nonce: bytes,
                draws: int = DRAWS) -> Session:
    """The challenge is folded into the entropy path through rs2.

    This is the dynamic form of attestation: the accumulator the device
    reports afterwards depends on a value the verifier chose, without any
    signature inside the entropy subsystem.
    """
    challenge = int.from_bytes(nonce[:8], "big")
    samples, contexts = [], []
    for i in range(draws):
        ctx = challenge ^ i
        flags = RND_BLOCKING | (RND_RESTART if i == 0 else 0)
        samples.append(sample_of(device.zkae_rnd(flags, ctx)))
        contexts.append(ctx)

    quote = dice.quote(nonce)
    return Session(samples, contexts, expected_binding(samples, contexts),
                   quote, Evidence.unpack(quote.evidence))


def _bench(seed: bytes = DEVICE_SEED, identity: bytes = DEVICE_SEED,
           domains: int = 1):
    device = ZkaeDevice(DEVICE_ID, seed, domains=domains)
    dice = DiceLayer(device, identity)
    rp = RelyingParty(EntropyPolicy())
    rp.enrol(DEVICE_ID, dice.public_key)
    return device, dice, rp


# ------------------------------------------------------------------ 1

def sc_healthy() -> ScenarioResult:
    device, dice, rp = _bench()
    s = run_session(device, dice, NONCE_A)
    return ScenarioResult(
        "1", "Healthy source, fresh challenge",
        rp.verify(DEVICE_ID, s.quote, NONCE_A, s.binding),
        expected_accept=True,
        lesson="Baseline. The consumer's own binding digest matches the one the "
               "device reports, so the metrics describe the bits it consumed.",
        notes=[f"reported: {s.evidence.state.describe()}",
               f"binding:  device {s.evidence.binding.hex()[:24]}… "
               f"consumer {s.binding.hex()[:24]}…"],
        category=CAT_BASELINE,
    )


# ------------------------------------------------------------------ 2

def sc_frequency_injection() -> ScenarioResult:
    device, dice, rp = _bench()
    device.es.frequency_injection = True
    s = run_session(device, dice, NONCE_A)
    return ScenarioResult(
        "2", "Active frequency injection, sensors honest",
        rp.verify(DEVICE_ID, s.quote, NONCE_A, s.binding),
        expected_accept=False,
        lesson="The only rejection ZKee itself earns. Zkr would have returned "
               "ES16 with nothing for the consumer to act on.",
        notes=[f"reported: {s.evidence.state.describe()}"],
    )


# ------------------------------------------------------------------ 3

def sc_replay() -> ScenarioResult:
    device, dice, rp = _bench()
    s = run_session(device, dice, NONCE_A)
    first = rp.verify(DEVICE_ID, s.quote, NONCE_A, s.binding)
    assert first, "baseline must verify before we replay it"
    again = rp.verify(DEVICE_ID, s.quote, NONCE_A, s.binding)
    stale = rp.verify(DEVICE_ID, s.quote, NONCE_B, s.binding)
    return ScenarioResult(
        "3", "Replay of an accepted quote",
        again,
        expected_accept=False,
        lesson="Freshness counter plus boot epoch. The nonce alone would not "
               "close it against a verifier that reuses challenges.",
        notes=[f"same challenge:  {again.reason}",
               f"fresh challenge: {stale.reason}"],
    )


# ------------------------------------------------------------------ 4

def sc_cloned_device() -> ScenarioResult:
    device, dice, rp = _bench()
    impostor = ZkaeDevice(DEVICE_ID, FOREIGN_SEED)
    impostor_dice = DiceLayer(impostor, FOREIGN_SEED)
    s = run_session(impostor, impostor_dice, NONCE_A)
    return ScenarioResult(
        "4", "Cloned device presenting its own identity",
        rp.verify(DEVICE_ID, s.quote, NONCE_A, s.binding),
        expected_accept=False,
        lesson="Caught by DICE, not by ZKee. Device identity was never ZKee's "
               "job, and this is what delegating it buys.",
        notes=[f"enrolled key: {dice.public_key.hex()[:24]}…",
               f"presented key: {impostor_dice.public_key.hex()[:24]}…"],
    )


# ------------------------------------------------------------------ 5

def sc_substituted_ip() -> ScenarioResult:
    """A different TRNG block inside a genuine, correctly-identified chip."""
    device, dice, rp = _bench(seed=SUBSTITUTED_SEED, identity=DEVICE_SEED)
    s = run_session(device, dice, NONCE_A)

    genuine, genuine_dice, _ = _bench()
    ref = run_session(genuine, genuine_dice, NONCE_A)
    same_metrics = s.evidence.state == ref.evidence.state

    return ScenarioResult(
        "5", "TRNG IP substituted inside a genuine device",
        rp.verify(DEVICE_ID, s.quote, NONCE_A, s.binding),
        expected_accept=True,
        lesson="ACCEPTED. The platform identity is genuine, so DICE is happy, "
               "and the profile id and config digest are values the substituted "
               "block reports about itself. Supply-chain substitution is on the "
               "list of things this interface cannot detect.",
        notes=[f"metrics identical to a genuine part: {same_metrics}",
               f"delivered bits differ:  {s.samples[:4]} vs {ref.samples[:4]}"],
    )


# ------------------------------------------------------------------ 6

def sc_post_source_trojan() -> ScenarioResult:
    device, dice, rp = _bench()
    device.es.trojan_key = TROJAN_KEY
    s = run_session(device, dice, NONCE_A)

    predicted = [int.from_bytes(trojan_stream(TROJAN_KEY, i + 1)[:2], "big")
                 for i in range(DRAWS)]
    return ScenarioResult(
        "6", "Post-conditioner Trojan",
        rp.verify(DEVICE_ID, s.quote, NONCE_A, s.binding),
        expected_accept=True,
        lesson="ACCEPTED, and the binding digest is correct: the evidence really "
               "does describe these bits. It just says nothing about whether "
               "anyone else already knows them.",
        notes=[f"delivered: {' '.join(f'{x:04x}' for x in s.samples)}",
               f"predicted: {' '.join(f'{x:04x}' for x in predicted)}",
               f"all {DRAWS} predicted off-device: {predicted == s.samples}"],
    )


# ------------------------------------------------------------------ 7

def sc_lying_sensors() -> ScenarioResult:
    device, dice, rp = _bench()
    device.es.frequency_injection = True
    device.es.honest_sensors = False
    s = run_session(device, dice, NONCE_A)

    honest, honest_dice, _ = _bench()
    honest.es.frequency_injection = True
    ref = run_session(honest, honest_dice, NONCE_A)

    return ScenarioResult(
        "7", "Same injection, but the reporting path lies",
        rp.verify(DEVICE_ID, s.quote, NONCE_A, s.binding),
        expected_accept=True,
        lesson="ACCEPTED. Identical entropy to scenario 2, opposite verdict. "
               "ZKee reports implementation-provided evidence; it does not "
               "independently establish physical trust.",
        notes=[f"delivered bits identical to scenario 2: {s.samples == ref.samples}",
               f"reported: {s.evidence.state.describe()}"],
    )


# ============================================================ scope of the
# accumulator: scenarios 8-11
#
# The question is "per-hart, per-process, per-VM, or per security domain?" and
# these four are the answer. 8 and 9 are the two designs that keep the register
# unwritable; 10 is the design that does not; 11 is the honest limit of what
# folding a nonce through rs2 achieves.

def _draw(device: ZkaeDevice, nonce: bytes, count: int, *, restart: bool,
          offset: int = 0) -> tuple[list[int], list[int]]:
    """Draw `count` samples, folding the challenge through rs2 as usual."""
    challenge = int.from_bytes(nonce[:8], "big")
    samples, contexts = [], []
    for i in range(offset, offset + count):
        ctx = challenge ^ i
        flags = RND_BLOCKING | (RND_RESTART if restart and i == offset else 0)
        samples.append(sample_of(device.zkae_rnd(flags, ctx)))
        contexts.append(ctx)
    return samples, contexts


# ------------------------------------------------------------------ 8

def sc_context_collision() -> ScenarioResult:
    """One accumulator, two contexts. The first consumer's proof stops closing."""
    device, dice, rp = _bench()

    a_s, a_c = _draw(device, NONCE_A, 2, restart=True)
    _draw(device, NONCE_B, 1, restart=False, offset=99)   # the context switch
    more_s, more_c = _draw(device, NONCE_A, 2, restart=False, offset=2)
    a_s += more_s
    a_c += more_c

    quote = dice.quote(NONCE_A)
    device_binding = Evidence.unpack(quote.evidence).binding
    return ScenarioResult(
        "8", "Two contexts sharing one accumulator",
        rp.verify(DEVICE_ID, quote, NONCE_A, expected_binding(a_s, a_c)),
        expected_accept=False,
        lesson="REJECTED, and this is the design working. The interloper's draw "
               "is folded in too, so A's own recomputation no longer matches and "
               "A declines to use bits it cannot account for. Fail-closed, "
               "self-detected, and not forgeable — A is checking a digest it "
               "computed itself.",
        notes=[f"A drew {len(a_s)} samples; the accumulator covers 5",
               f"device   {device_binding.hex()[:24]}…",
               f"consumer {expected_binding(a_s, a_c).hex()[:24]}…"],
        category=CAT_SCOPE,
    )


# ------------------------------------------------------------------ 9

def sc_separate_domains() -> ScenarioResult:
    """The escalation: one accumulator per security domain, still unwritable."""
    device, dice, rp = _bench(domains=2)

    device.enter_domain(0)
    a_s, a_c = _draw(device, NONCE_A, 2, restart=True)
    device.enter_domain(1)
    b_s, b_c = _draw(device, NONCE_B, 3, restart=True)
    b_binding = Evidence.unpack(dice.quote(NONCE_B).evidence).binding
    device.enter_domain(0)
    more_s, more_c = _draw(device, NONCE_A, 2, restart=False, offset=2)
    a_s += more_s
    a_c += more_c

    quote = dice.quote(NONCE_A)
    return ScenarioResult(
        "9", "Same interleaving, two security domains",
        rp.verify(DEVICE_ID, quote, NONCE_A, expected_binding(a_s, a_c)),
        expected_accept=True,
        lesson="ACCEPTED. Domain 1's draws do not disturb domain 0's proof, so a "
               "hypervisor can stop one guest invalidating another's "
               "attestation. The cost is silicon — an accumulator per domain — "
               "not architectural surface, and no write path appears.",
        notes=[f"domain 0 binding matches A's {len(a_s)} samples: "
               f"{Evidence.unpack(quote.evidence).binding == expected_binding(a_s, a_c)}",
               f"domain 1 binding matches B's {len(b_s)} samples: "
               f"{b_binding == expected_binding(b_s, b_c)}",
               "freshness stays per-hart and monotonic across both domains"],
        category=CAT_SCOPE,
    )


# ------------------------------------------------------------------ 10

def sc_writable_accumulator() -> ScenarioResult:
    """The design where software may save and restore it. This is the price."""
    device, dice, rp = _bench()

    # Phase 1: draw under active injection. Every health test is failing.
    device.es.frequency_injection = True
    samples, contexts = _draw(device, NONCE_A, DRAWS, restart=True)
    injected_state = device.es.report()

    # Phase 2: conditions recover, and software restores the accumulator it
    # "saved" across a context switch. Nothing else is tampered with.
    device.es.frequency_injection = False
    device._unsafe_write_accumulator(expected_binding(samples, contexts))

    quote = dice.quote(NONCE_A)
    return ScenarioResult(
        "10", "Software-writable accumulator, restored across a switch",
        rp.verify(DEVICE_ID, quote, NONCE_A, expected_binding(samples, contexts)),
        expected_accept=True,
        lesson="ACCEPTED — a forgery. The bits came from a source failing every "
               "health test; the metrics are a genuine reading from after it "
               "recovered; the binding matches because software supplied it. "
               "This is why the accumulator has no write path, and therefore why "
               "it cannot be context-switched. The two properties are one "
               "property.",
        notes=[f"bits drawn while: {injected_state.describe()}",
               f"evidence reports: {Evidence.unpack(quote.evidence).state.describe()}",
               "binding verifies against the injected samples: True"],
        category=CAT_SCOPE,
    )


# ------------------------------------------------------------------ 11

def sc_stale_metrics() -> ScenarioResult:
    """A fresh nonce, a fresh binding, and metrics from an earlier moment."""
    device, dice, rp = _bench()

    device.es.stale_report = device.es.report()   # genuine, healthy, taken now
    device.es.frequency_injection = True          # and now conditions change
    s = run_session(device, dice, NONCE_A)

    return ScenarioResult(
        "11", "Nonce-fresh evidence, stale measurement",
        rp.verify(DEVICE_ID, s.quote, NONCE_A, s.binding),
        expected_accept=True,
        lesson="ACCEPTED. The nonce did reach the entropy path and the binding is "
               "genuinely fresh — it covers bits drawn after the challenge was "
               "issued. The metrics are still a real reading from before the "
               "source degraded. A nonce freshens the BINDING, not the "
               "MEASUREMENT; only the source's own re-measurement does that, and "
               "that is a C5 report like any other.",
        notes=[f"binding is fresh and correct: {s.evidence.binding == s.binding}",
               f"reported: {s.evidence.state.describe()}",
               "delivered bits were drawn under active injection"],
        category=CAT_SCOPE,
    )


SCENARIOS = [
    sc_healthy,
    sc_frequency_injection,
    sc_replay,
    sc_cloned_device,
    sc_substituted_ip,
    sc_post_source_trojan,
    sc_lying_sensors,
    sc_context_collision,
    sc_separate_domains,
    sc_writable_accumulator,
    sc_stale_metrics,
]


def run_all() -> list[ScenarioResult]:
    return [fn() for fn in SCENARIOS]
