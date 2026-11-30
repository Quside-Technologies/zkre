#!/usr/bin/env python3
"""Mini-ZKee demo: what does the entropy evidence actually establish?

    python demo.py            # the scenario table
    python demo.py -v         # + reported state and delivered bits
    python demo.py --evidence # + the 64-byte evidence snapshot, decoded
    python demo.py --eat      # + the same snapshot as a COSE_Sign1 EAT
    python demo.py --cost     # + instruction counts; nothing here signs
"""

from __future__ import annotations

import argparse
import sys

from attacks import (
    CAT_ADVERSARY,
    CAT_SCOPE,
    DEVICE_ID,
    DEVICE_SEED,
    NONCE_A,
    run_all,
    run_session,
)
from dice import DiceLayer
from evidence_object import (
    LIFECYCLE_BOOT,
    LIFECYCLE_TRANSACTION,
    ZKAE_CLAIM,
    cose_sign1_decode,
)
from verifier import EntropyPolicy, RelyingParty
from zkre_model import (
    EST_ARCHITECTURAL,
    EST_BINDING_HI,
    EST_BINDING_LO,
    EST_FRESHNESS,
    EST_PHYSICAL,
    EST_QUALITY,
    INFO_EPOCH,
    INFO_PROFILE,
    INFO_VERSION,
    RND_BLOCKING,
    ZkaeDevice,
    generic_view,
)

_TTY = sys.stdout.isatty()
BOLD, DIM, RESET = ("\033[1m", "\033[2m", "\033[0m") if _TTY else ("", "", "")
GREEN, RED, YELLOW = ("\033[32m", "\033[31m", "\033[33m") if _TTY else ("", "", "")


def _c(text: str, colour: str) -> str:
    return f"{colour}{text}{RESET}" if _TTY else text


def rule(char: str = "-", width: int = 78) -> str:
    return char * width


GROUPS = [
    (CAT_ADVERSARY, "The adversary set",
     "Three caught; only one of those by ZKee."),
    (CAT_SCOPE, "Scope of the binding accumulator",
     "Per-hart, per-process, per-VM or per domain — each answer, executed."),
]


def scenario_table(verbose: bool) -> int:
    results = run_all()
    print()
    print(_c("  Mini-ZKee -- entropy evidence, and what it establishes", BOLD))
    print(_c(f"  {len(results)} scenarios. Every row is the model, not a claim "
             f"about it.", DIM))

    failures = 0
    for category, heading, blurb in GROUPS:
        rows = [r for r in results
                if r.category == category or (category == CAT_ADVERSARY
                                              and r.category == "baseline")]
        print()
        print(f"  {BOLD}{heading}{RESET}  {DIM}{blurb}{RESET}")
        print(f"  {DIM}{rule('.', 74)}{RESET}")
        print()
        for r in rows:
            badge = (_c("ACCEPT", GREEN if r.ident == "1" else YELLOW) if r.verdict
                     else _c("REJECT", GREEN))
            layer = f"  {DIM}[{r.verdict.source}]{RESET}" if r.verdict.source else ""
            print(f"  {BOLD}{r.ident}. {r.title}{RESET}")
            print(f"     verdict : {badge}{layer}  {DIM}{r.verdict.reason}{RESET}")
            if verbose:
                for note in r.notes:
                    print(f"     {DIM}|{RESET} {note}")
            print(f"     {r.lesson}")
            if not r.as_expected:
                failures += 1
                print(_c("     !! model disagrees with the documented expectation",
                         RED))
            print()

    print(rule())
    print(f"  {BOLD}ZKee catches{RESET}  : a source that reports its own degradation")
    print(f"  {BOLD}DICE catches{RESET}  : a device that is not the enrolled one")
    print(f"  {BOLD}Nobody catches{RESET}: substituted IP, post-source bias, a lying")
    print(f"                  reporting path, a stale measurement")
    print(rule())
    print(f"  {BOLD}The accumulator{RESET} is per-hart, transaction-scoped, and has no")
    print(f"                  write path. Scenario 10 is what a write path costs.")
    print(rule())
    print(f"  {DIM}ZKee provides visibility, not trust. Policy decides what to do{RESET}")
    print(f"  {DIM}with the visibility. See CLAIMS.md.{RESET}")
    print()
    return failures


def show_evidence() -> None:
    device = ZkaeDevice(DEVICE_ID, DEVICE_SEED)
    dice = DiceLayer(device, DEVICE_SEED)
    s = run_session(device, dice, NONCE_A)

    names = [
        ("est", EST_QUALITY, "EST_QUALITY", "h_min | confidence | health | alarms"),
        ("est", EST_PHYSICAL, "EST_PHYSICAL", "temp | vdd | osc_ppm | -"),
        ("est", EST_BINDING_LO, "EST_BINDING_LO", "accumulator[63:0]"),
        ("est", EST_BINDING_HI, "EST_BINDING_HI", "accumulator[127:64]"),
        ("est", EST_FRESHNESS, "EST_FRESHNESS", "samples since epoch"),
        ("info", INFO_VERSION, "INFO_VERSION", "formats | impl | index counts | type"),
        ("info", INFO_PROFILE, "INFO_PROFILE", "es_profile_id | config_digest"),
        ("info", INFO_EPOCH, "INFO_EPOCH", "boot_id | -"),
    ]
    print(rule())
    print(f"  {BOLD}Evidence snapshot{RESET}  8 register reads, 64 bytes, no signing")
    print(f"  {DIM}[A] architecturally fixed   [P] defined by the ES profile{RESET}")
    print()
    for kind, idx, label, meaning in names:
        word = device.zkae_est(idx) if kind == "est" else device.zkae_info(idx)
        if kind == "est":
            tag = "A" if idx in EST_ARCHITECTURAL else "P"
        else:
            tag = "A"
        print(f"  zkae.{kind:<4} rd, {idx} [{tag}] 0x{word:016x}   {label:<15} "
              f"{DIM}{meaning}{RESET}")
    print()
    print(f"  {DIM}A future profile may reallocate every [P] word without an ISA{RESET}")
    print(f"  {DIM}change. Health flags at bits [31:16] of index 0 are reserved so{RESET}")
    print(f"  {DIM}a consumer that does not know the profile can still fail closed:{RESET}")
    print(f"  {DIM}  {generic_view(s.quote.evidence).describe()}{RESET}")
    print()
    print(f"  {DIM}The platform signs this blob plus the challenge nonce with a{RESET}")
    print(f"  {DIM}protected attestation key. The entropy subsystem holds no key.{RESET}")
    print(f"  {DIM}subsystem holds no key and performs no cryptography.{RESET}")
    print()


def show_eat() -> None:
    """The same snapshot in the envelope the rest of the world already parses."""
    device = ZkaeDevice(DEVICE_ID, DEVICE_SEED)
    dice = DiceLayer(device, DEVICE_SEED)
    rp = RelyingParty(EntropyPolicy())
    rp.enrol(DEVICE_ID, dice.public_key)

    boot = dice.quote_eat(NONCE_A, LIFECYCLE_BOOT, issuer="dice-layer-1")
    s = run_session(device, dice, NONCE_A)
    txn = dice.quote_eat_evidence(s.quote.evidence, NONCE_A, LIFECYCLE_TRANSACTION,
                                  issuer="dice-layer-1")

    print(rule())
    print(f"  {BOLD}Evidence object{RESET}  COSE_Sign1 / EAT, produced in software")
    print()
    for label, blob in (("boot", boot), ("transaction", txn)):
        msg = cose_sign1_decode(blob)
        print(f"  {BOLD}{label:<12}{RESET} {len(blob):>4} B   "
              f"alg={msg.alg} (EdDSA)  kid={msg.kid.hex()}")
    print()

    claims = cose_sign1_decode(txn).claims()
    zk = claims[ZKAE_CLAIM]
    print(f"  {DIM}claim set, transaction-bound:{RESET}")
    print(f"    lifecycle : {zk['lifecycle']}")
    print(f"    core      : {', '.join(sorted(zk['core']))}")
    print(f"    profile   : {len(zk['profile'])} fields, meaning given by "
          f"es-profile-id 0x{zk['core']['es-profile-id']:08x}")
    print(f"    raw       : {len(zk['raw'])} B, the register words verbatim")
    print()

    verdict = rp.verify_eat(DEVICE_ID, txn, NONCE_A, s.binding)
    strict = RelyingParty(EntropyPolicy(
        allowed_lifecycles=frozenset({LIFECYCLE_TRANSACTION})))
    strict.enrol(DEVICE_ID, dice.public_key)
    refused = strict.verify_eat(DEVICE_ID, boot, NONCE_A)

    print(f"  {BOLD}transaction evidence{RESET} : "
          f"{_c('ACCEPT', GREEN) if verdict else _c('REJECT', RED)}  "
          f"{DIM}{verdict.reason}{RESET}")
    print(f"  {BOLD}boot evidence, strict{RESET}: "
          f"{_c('ACCEPT', RED) if refused else _c('REJECT', GREEN)}  "
          f"{DIM}{refused.reason}{RESET}")
    print()
    print(f"  {DIM}Same key, same nonce, same checks after the signature. Only the{RESET}")
    print(f"  {DIM}envelope changed — a schema decision, not a trust decision, and{RESET}")
    print(f"  {DIM}no silicon anywhere in this path emitted CBOR.{RESET}")
    print()


def show_cost() -> None:
    device = ZkaeDevice(DEVICE_ID, DEVICE_SEED)
    dice = DiceLayer(device, DEVICE_SEED)
    for _ in range(10_000):
        device.zkae_rnd(RND_BLOCKING, 0)
    dice.quote(NONCE_A)

    print(rule())
    print(f"  {BOLD}Instruction mix{RESET}")
    print(f"    zkae.rnd            : {device.n_rnd:>6}")
    print(f"    zkae.est / zkae.info: {device.n_est + device.n_info:>6}   "
          f"one evidence snapshot")
    print()
    print(f"  {DIM}No signing engine, no memory writes, no new architectural{RESET}")
    print(f"  {DIM}state beyond the 128-bit binding accumulator.{RESET}")
    print()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--evidence", action="store_true")
    ap.add_argument("--eat", action="store_true")
    ap.add_argument("--cost", action="store_true")
    args = ap.parse_args()

    failures = scenario_table(args.verbose)
    if args.evidence:
        show_evidence()
    if args.eat:
        show_eat()
    if args.cost:
        show_cost()
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
