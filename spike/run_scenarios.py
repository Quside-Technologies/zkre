#!/usr/bin/env python3
"""Compiled RISC-V -> Spike coherent capture -> DICE -> appraisal."""
from __future__ import annotations
import argparse, hashlib, hmac, os, shutil, subprocess, sys
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mini-zkre"))
from architecture_model import (ARCH_EVIDENCE_LEN, CAPTURE_SOURCE,
    CAPTURE_TRANSACTION, expected_transaction_binding)  # noqa: E402
from architecture_verifier import ArchitectureEvidence, ArchitectureRelyingParty  # noqa: E402
from dice import DiceLayer  # noqa: E402

PK = Path(os.environ.get("PK") or shutil.which("pk") or
          "/opt/homebrew/Cellar/riscv-pk/main/riscv64-unknown-elf/bin/pk")
DEVICE_ID, IDENTITY_SEED = "spike-dut", b"example-es-instance-0001"
TROJAN_KEY = b"adversary-master-key"
NONCE = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
OPERATION, DRAWS = b"keygen/tls-ephemeral", 8

@dataclass
class Run:
    evidence: bytes
    samples: list[int] = field(default_factory=list)
    post_capture_opst: int | None = None
    capture_generation: int = 0

def spike_run(env_extra: dict[str, str], *program_args: str) -> Run:
    if not (HERE / "libzkre_legacy.so").exists() or not (HERE / "zkre_demo").exists():
        sys.exit("build first: make -C spike")
    proc = subprocess.run(
        [os.environ.get("SPIKE", "spike"), "--extlib=./libzkre_legacy.so", "--isa=rv64gc_xzkae", str(PK),
         "zkre_demo", *program_args], cwd=HERE,
        env=dict(os.environ, **env_extra), capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit(f"spike failed ({proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
    run = Run(evidence=b"")
    for line in proc.stdout.splitlines():
        head, _, rest = line.partition(" ")
        if head == "EVIDENCE": run.evidence = bytes.fromhex(rest.strip())
        elif head == "SAMPLES": run.samples = [int(x, 16) for x in rest.split()]
        elif head == "POST_CAPTURE_OPST": run.post_capture_opst = int(rest)
        elif head == "CAPTURE":
            fields = dict(item.split("=") for item in rest.split())
            run.capture_generation = int(fields["generation"])
    if len(run.evidence) != ARCH_EVIDENCE_LEN:
        sys.exit(f"could not parse 192-byte Spike evidence:\n{proc.stdout}\n{proc.stderr}")
    return run

def binding_for(run: Run, env: dict[str, str]) -> bytes:
    return expected_transaction_binding(
        run.samples, [0xCAFE0000 + i for i in range(len(run.samples))],
        nonce=NONCE, operation_id=OPERATION,
        domain=int(env.get("ZKAE_DOMAIN_ID", "0"), 0),
        domain_generation=int(env.get("ZKAE_DOMAIN_GENERATION", "1"), 0))

def trojan_predict(draw: int) -> int:
    block = hmac.new(TROJAN_KEY, draw.to_bytes(8, "big"), hashlib.sha256).digest()
    return int.from_bytes(block[:2], "big")

SCENARIOS = [
 ("1", "Healthy transaction", {}, None, True, "Frozen capture binds full context and samples."),
 ("2", "Active frequency injection", {"ZKAE_INJECT":"1"}, None, False, "Transaction interval records failure."),
 ("3", "Cloned device", {}, b"a-different-chip", False, "The platform signature rejects identity; this remains outside ZKee."),
 ("4", "Substituted TRNG IP", {"ZKAE_SWAP":"1"}, None, True, "Source identity remains self-reported."),
 ("5", "Post-conditioner Trojan", {"ZKAE_TROJAN":"1"}, None, True, "Binding does not prove unpredictability."),
 ("6", "Injection plus lying sensors", {"ZKAE_INJECT":"1","ZKAE_LIE":"1"}, None, True, "Capture cannot repair a subverted reporter."),
 ("7", "Failure followed by recovery", {"ZKAE_INJECT":"1","ZKAE_RECOVER_AFTER":"2"}, None, False, "Sticky interval preserves earlier degradation."),
]

def main() -> int:
    ap = argparse.ArgumentParser(); ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(); failures = 0
    print("\n  Spike zkae.ctrl profile -> DICE -> architecture verifier")
    print("  " + "-" * 72)
    genuine = DiceLayer(None, IDENTITY_SEED)
    for ident, title, env, foreign_identity, expected, note in SCENARIOS:
        run = spike_run(env)
        signer = DiceLayer(None, foreign_identity) if foreign_identity else genuine
        quote = signer.quote_evidence(run.evidence, NONCE)
        rp = ArchitectureRelyingParty(); rp.enrol(DEVICE_ID, genuine.public_key)
        binding = binding_for(run, env)
        verdict = rp.verify(DEVICE_ID, quote, NONCE,
            expected_lifecycle=CAPTURE_TRANSACTION, consumer_binding=binding)
        ev = ArchitectureEvidence.unpack(run.evidence)
        invariant = (len(run.samples) == DRAWS and run.post_capture_opst == 0
            and ev.transaction_samples == DRAWS
            and ev.capture_generation == run.capture_generation)
        ok = bool(verdict) == expected and invariant
        failures += not ok
        print(f"\n  {ident}. {title}")
        print(f"     verdict : {'ACCEPT' if verdict else 'REJECT'}{'  <-- UNEXPECTED' if not ok else ''}   {verdict.reason}")
        print(f"     capture : generation={ev.capture_generation}, samples={ev.transaction_samples}, health=0x{ev.transaction_sticky_health:04x}, frozen={invariant}")
        print(f"     binding : device {ev.binding.hex()[:24]}... consumer {binding.hex()[:24]}...")
        if args.verbose: print(f"     evidence: {run.evidence.hex()}")
        print(f"     {note}")
        if env.get("ZKAE_TROJAN"):
            predictable = [trojan_predict(i+1) for i in range(len(run.samples))] == run.samples
            print(f"     all {len(run.samples)} samples predicted off-device: {predictable}")
            failures += not predictable

    run = spike_run({}); quote = genuine.quote_evidence(run.evidence, NONCE)
    rp = ArchitectureRelyingParty(); rp.enrol(DEVICE_ID, genuine.public_key)
    binding = binding_for(run, {})
    rp.verify(DEVICE_ID, quote, NONCE, expected_lifecycle=CAPTURE_TRANSACTION, consumer_binding=binding)
    replay = rp.verify(DEVICE_ID, quote, NONCE, expected_lifecycle=CAPTURE_TRANSACTION, consumer_binding=binding)
    print("\n  8. Replay of an accepted transaction capture")
    print(f"     verdict : {'ACCEPT' if replay else 'REJECT'}   {replay.reason}")
    failures += bool(replay)

    current = spike_run({"ZKAE_BOOT_ID":"2"}, "source")
    rolled_back = spike_run({"ZKAE_BOOT_ID":"1"}, "source")
    rp = ArchitectureRelyingParty(); rp.enrol(DEVICE_ID, genuine.public_key)
    first = rp.verify(DEVICE_ID, genuine.quote_evidence(current.evidence, NONCE), NONCE, expected_lifecycle=CAPTURE_SOURCE)
    second = rp.verify(DEVICE_ID, genuine.quote_evidence(rolled_back.evidence, NONCE), NONCE, expected_lifecycle=CAPTURE_SOURCE)
    source_ev = ArchitectureEvidence.unpack(current.evidence)
    print("\n  9. Continuous source checkpoint and boot rollback")
    print(f"     current : {'ACCEPT' if first else 'REJECT'}; checkpoint={source_ev.checkpoint_sequence}, interval-samples={source_ev.continuous_samples}")
    print(f"     rollback: {'ACCEPT' if second else 'REJECT'}   {second.reason}")
    failures += not first or bool(second) or source_ev.continuous_samples != 3
    print("\n  " + "-" * 72)
    print("  Coherent capture closes torn-read, partial-context, post-capture extension,")
    print("  and recovered-current-state gaps. Source honesty remains an explicit limit.\n")
    return 1 if failures else 0

if __name__ == "__main__": raise SystemExit(main())
