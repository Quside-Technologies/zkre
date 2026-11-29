# ZKee — Entropy Evidence: existing work and selected use cases

## Inventory before the v5 update

Local starting point: `94ed4f4`, existing `joseramasa/zkae` repository.
Two working documentation edits in the specification and run guide were retained.
Remote freshness could not be established: both connected GitHub and local Git
returned Repository not found on 29 September 2026. No visibility change occurred. On 30 September, authenticated Quside access
confirmed the same private repository and `main` at `94ed4f4`; the earlier
404 was an account-access issue.

| Existing artifact | Existing coverage | Use in this update |
|---|---|---|
| `mini-zkre/`, `CLAIMS.md`, `layout.md` | Original eleven scenarios, legacy 64-byte profile, coherent capture and domain/lifecycle models; 88 reference tests | Retained as historical, independently testable models |
| `spike/` | Four instructions, compiled RV64 consumer, fault injection | Existing pinned v4 implementation extended by a versioned v5 patch for integration |
| `integration/demo.py`, `attester.py`, `verifier.py` | Public transcript; private local keygen/proof/encrypted release; continuous checkpoints; seed-health and replay controls | Same executable paths and policy ownership |
| `integration/legacy_salus_zkre/` | Real Salus guest/SBI, HS collector, QEMU instructions, Salus signing, independent host verifier | Upgraded in place to the v5 bank and private payload version 2 |
| `docs/integration_specification.md` §3.2 | Key/secret release, continuous supervision, DRBG provenance, public-sample test, platform admission, device without CoVE | Source of the selection below; all other use cases remain documented |
| `main.tex`, `followup.tex`, `preread.tex`, `pdf/` | Earlier proposal and review history | Naming updated; historical layout claims labelled by their original scope |
| `deck/` | Call deck and two-slide outreach deck/builders | Existing call deck refreshed for current use cases and implementation |
| Jordi Prieto, Fixed Entropy Claim, Live Entropy Assessment | v4→v5 proposal; S1/S2; full word layout | Authoritative v5 source, format v5 (original attachment filename ended in v3) |

Proposal source SHA-256: `55f99a16348fcd4aa8f21ec205fc43ef2e6534233ccdaf6417396948af46d08e`.
The original attachment is retained at [Jordi’s proposal](references/legacy-entropy-evidence-structure-v5.pdf); the PDF contents are unchanged. Its original attachment filename was
`Zkae_structure_proposal_v3.pdf`; the repository filename identifies format v5. The referenced conversation supplied the naming
and task scope; it is not execution evidence.

## Demo 1 — Key generation and secret release

The existing Spike/host-model consumer checks entropy binding, creates an
ephemeral key and proves possession. The verifier appraises the evidence and
the relying party encrypts a secret to the accepted key. The consumer decrypts
it. The same runner includes interval/seed failure and checkpoint controls.

Entry folder: [`demos/1-key-secret-release/`](../demos/1-key-secret-release/).
After prerequisite setup, run `make build` then `make run` from that folder.
Expected: thirteen matching verdicts and a successful secret-release round trip.
This is a host-model application flow, not private key generation in a real TVM.

## Demo 2 — Public-sample diagnostics in Salus

A confidential test guest requests evidence for its manager-derived VM identity.
Salus copies the challenge, collects a coherent bank and disclosed test samples,
and signs them through its existing certificate path. The guest cannot submit
a replacement bank or select another subject. An independent host verifier
checks the signature, challenge, subject, sample binding and source/seed policy.

Entry folder: [`demos/2-salus-evidence/`](../demos/2-salus-evidence/).
After the documented Salus/QEMU setup, run `make build` then `make run` there.
Expected: seven scenario verdicts and QEMU/Spike byte equality. Healthy and
static-only accept; failure/recovery and bad-seed cases reject. Dishonest reporting
and Trojan output deliberately accept as known limits. Tampering and replay
controls reject, ordinary attestation still works, and direct guest opcodes trap.

The challenge and entropy are synthetic regression data. Signing-key trust comes
from a separately enrolled local reference boot, not production DICE-chain
verification. Private guest entropy delivery, key generation and secret-return
transport remain engineering work.

## Shared evidence flow and broader use cases

Request, collect, sign and appraise are stages supporting these applications,
not two additional demo names. The verifier owns deployment policy; no implicit
entropy floor is added. Static claims are not substituted for absent live estimates.

The broader use-case inventory remains in section 3.2 of the
[integration specification](integration_specification.md): continuous supervision,
DRBG provenance, platform admission and devices without CoVE. Host-model checks
cover portions of these cases; deployed monitoring and admission services remain
unimplemented. The two named demo folders launch the existing implementation
without copying it or introducing another evidence framework.

The [v6 review revision](references/legacy-entropy-evidence-structure-v6.pdf) incorporates the feedback on Jordi’s proposal. It is a document revision for review, not a format-6 bank or a claim of author approval; the implemented bank remains format 5 (224 bytes).
