#!/usr/bin/env python3
"""Executable end-to-end use cases; every verdict is asserted."""
import hashlib
import json
from pathlib import Path

from nacl.public import SealedBox

from attester import ModelDiceChain, ModelTSM
from spike_backend import SpikeBackend
from verifier import Verifier, release_secret

HERE = Path(__file__).resolve().parent


def main():
    chain = ModelDiceChain()
    results = []

    def record(name, result, expected):
        ok = result.accepted == expected
        results.append({"case": name, "accepted": result.accepted,
                        "expected": expected, "passed": ok, "reason": result.reason})
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {'ACCEPT' if result.accepted else 'REJECT'} — {result.reason}")
        if not ok: raise AssertionError(name)

    print("ZKee Spike → model TSM → model DICE/real COSE → Verifier → Relying Party")
    print("Lab only: deterministic entropy; public test root; no real CoVE isolation.\n")
    cases = [
        ("healthy disclosed transaction", {}, True),
        ("degradation then recovery retained in interval", {"ZKAE_INJECT": "1", "ZKAE_RECOVER_AFTER": "2"}, False),
        ("bad seed / healthy capture", {"ZKAE_TOPOLOGY": "4", "ZKAE_INJECT": "1", "ZKAE_RECOVER_AFTER": "1"}, False),
        ("reseed inside transaction loses earlier seed snapshot", {"ZKAE_TOPOLOGY": "4", "ZKAE_INJECT": "1", "ZKAE_RECOVER_AFTER": "1", "ZKAE_RESEED_INTERVAL": "4"}, False),
        ("eligibility zero, no ISA minimum floor", {"ZKAE_ELIGIBILITY": "0"}, True),
        ("known limit: post-conditioner Trojan", {"ZKAE_TROJAN": "1"}, True),
        ("known limit: dishonest health reporter", {"ZKAE_INJECT": "1", "ZKAE_LIE": "1"}, True),
    ]
    for name, faults, expected in cases:
        verifier = Verifier(chain.root_public, chain.refs)
        request = verifier.issue()
        with SpikeBackend(faults=faults) as backend:
            tsm = ModelTSM(backend, chain)
            tsm.begin(request.nonce, request.operation); tsm.consume(8)
            evidence, _ = tsm.finish(request.nonce)
        record(name, verifier.verify(evidence, request), expected)

    verifier = Verifier(chain.root_public, chain.refs)
    request = verifier.issue()
    with SpikeBackend() as backend:
        tsm = ModelTSM(backend, chain)
        tsm.begin(request.nonce, request.operation); tsm.consume(32)
        evidence, key = tsm.finish(request.nonce, mode="local-keygen")
    result = verifier.verify(evidence, request)
    record("measured local keygen and binding check", result, True)
    secret = b"quside demonstration workload secret"
    ciphertext = release_secret(result, secret)
    assert SealedBox(key.to_curve25519_private_key()).decrypt(ciphertext) == secret
    print("PASS  Relying Party encrypted its secret to the attested key; only that key decrypts it")
    (HERE / "build" / "keygen-evidence.cbor").write_bytes(evidence)
    (HERE / "build" / "sealed-secret.bin").write_bytes(ciphertext)
    record("replay of accepted evidence", verifier.verify(evidence, request), False)

    now = [100.0]
    verifier = Verifier(chain.root_public, chain.refs, clock=lambda: now[0])
    with SpikeBackend(faults={"ZKAE_INJECT": "1", "ZKAE_RECOVER_AFTER": "2"}) as backend:
        tsm = ModelTSM(backend, chain)
        tsm.begin(b"m" * 32, b"monitor"); tsm.consume(8); tsm.abort()
        for title, expected in [("source checkpoint preserves degradation", False),
                                ("next interval reports recovery", True)]:
            request = verifier.issue(b"platform/source", b"source/checkpoint", 2)
            record(title, verifier.verify(tsm.checkpoint(request.nonce), request), expected)
        tsm.checkpoint(b"s" * 32)  # Suppress a real hardware checkpoint.
        request = verifier.issue(b"platform/source", b"source/checkpoint", 2)
        record("suppressed source checkpoint", verifier.verify(tsm.checkpoint(request.nonce), request), False)
        now[0] += 61
        record("checkpoint delivery deadline", verifier.source_status(), False)

    report = {"profile": "v5 / 224 bytes", "root_public_key": chain.root_public.hex(),
              "reference_measurements": {k: v.hex() for k, v in chain.refs.items()},
              "keygen_evidence_sha256": hashlib.sha256(evidence).hexdigest(), "results": results}
    (HERE / "build" / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"\n{len(results)} verdicts matched; secret-release round trip passed.")
    print("Artifacts: integration/build/results.json, keygen-evidence.cbor, sealed-secret.bin")


if __name__ == "__main__": main()
