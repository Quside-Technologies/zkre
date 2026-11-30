# Companion-paper coverage map

Checked against the repository materials on 29 November 2026. This is an
editorial traceability map, not a new security audit or a claim that historical
features are implemented by the current seed port. Section titles identify
paper coverage without depending on changing page numbers.

## Current entry points

- External-facing paper: [PDF](../pdf/zkre_entropy_evidence.pdf), [LaTeX](zkre_entropy_evidence.tex).
- Engineering contract: [integration specification](integration_specification.md), opening **Executable ZKre seed integration** section.
- Reproduction and recorded results: [Linux guide](linux_demo.md).
- Applications and demo boundaries: [use-case guide](use_cases.md).
- Current implementation: [Spike seed binding](../zkre/README.md) and [Salus seed demo](../demos/2-salus-evidence/README.md).
- Slides: [current deck](../deck/zkre-concept.pptx) ([PDF](../deck/zkre-concept.pdf)) follows the paper: seed contract, editable ecosystem diagrams, five use cases, signed Salus flow, Linux commands and implementation limits. The legacy decks remain historical. Concept-slide references in the table below refer to the historical deck.

## Content retained and mapped

| Repository material | Substantive content | Paper destination / treatment |
|---|---|---|
| Root README; concept slides 1–3 | Runtime context, static claims versus live observations; TRNG/QRNG applicability | Motivation; What the evidence contains |
| Root README; concept slide 4 | ISA rationale and CSR/MMIO alternatives | Relationship between Zkr and Zkre: Why an ISA interface? |
| Root README; concept slides 2, 6, 9, 11 | Source/collector/signer/verifier/relying-party roles and external SPDM path | End-to-end figure; How Zkre fits RATS, DICE and CoVE |
| `docs/use_cases.md`; integration §3.2; concept slides 7–8 | Key/secret release, diagnostics, continuous supervision, DRBG provenance, admission | Use cases and evidence-to-decision flow |
| Integration §1.1 and §3.3 | Who checks quality; unavailable evidence; policy and authenticated results | Who checks, and who acts?; Software integration responsibilities |
| Integration current opening section; `zkre/` | Zkr seed semantics, full context, indexed digest, coherent capture | Relationship between Zkr and Zkre; Implementation status and validation |
| `security_architecture.md`; `mini-zkre/CLAIMS.md` | Boot/transaction/continuous lifecycles; independent source history | Source history, continuous supervision and DRBGs; historical implementation scope remains explicit |
| Jordi's historical v5 proposal and v6 review document; concept slide 10 | Static capabilities, live estimator identity, optional measurements, ungated health, profile-local interpretation | What the evidence contains; Architecture, profile and transport. Historical 224-byte fields are not represented as current 128-byte fields |
| `attestation_interface.md`; integration collection contracts | Trusted subject derivation, no caller-bank signing oracle, coherent validation and release | Capture; Software integration responsibilities; current release-before-signing contract takes precedence over older sequencing |
| `privilege_domain.md` | Trusted domain ownership, no untrusted selector, isolation and generation requirements | Ownership and context; Concurrency and lifecycle. Detailed historical domain APIs remain in repository |
| `concurrency_lifecycle.md` | Interrupts, competing consumers, reset, suspend, rollback, migration | Concurrency and lifecycle; prototype limits in validation section |
| `security_review.md`; `mini-zkre/CLAIMS.md`; concept slide 12 | Lying reporter, substituted source, predictable output, stale measurement, DoS | Threat model; claim-boundary table; source history; confidentiality; known-limit tests |
| Integration §5.3 and §6.4 | Recovered health does not repair bad seed; reseed crossings and checkpoint gaps | DRBG provenance; source history; supervision and software integration |
| Integration §7.0.1–§7.0.3; root `main.tex` integration section | Work across firmware, simulator, TSM, consumer, signer, verifier, RP and monitoring service | Software integration responsibilities. Proposed kernel/library APIs are identified as optional integration work, not existing standards |
| `mini-zkre/layout.md`; integration wire formats | Versioning, descriptor counts, reserved fields, lifecycle validation, no CBOR in hardware | Architecture, profile and transport; current capture/payload sizes in implementation section. Exact historical offset tables remain in repository |
| `demos/1-key-secret-release/`; integration host model | Key possession and encrypted secret-release round trip | Key-generation use case; explicitly historical host-model implementation |
| `demos/2-salus-evidence/`; `integration/salus_zkre/` | Actual Salus collector/signer, independent appraisal, access denial and known limits | Public-sample use case; implementation and Linux results |
| `docs/linux_demo.md`; simulator and Python tests | Setup, pinned dependencies, commands and execution evidence | Validation summary and reproducibility links. Full commands remain in Linux guide |
| `toolchain/opcode_review.md`; root `main.tex` standardisation section | Experimental versus allocated encodings; separate architecture/profile deliverables | Specification and reproducibility artifacts. Historical candidate rows, timelines and Fast-Track arguments are not current allocation/process guarantees |
| `main.tex`, `followup.tex`, `preread.tex`; historical PDFs/outreach | Earlier motivation, claim argument and scope discussions | Relevant principles carried into sections above; superseded counts, mnemonics and claims retained only as historical records |

## Deliberately retained outside the paper

Exact file-by-file patch instructions, build recipes, binary offsets, full test
inventories, historical review correspondence and standards-outreach schedules
remain in the repository. They have not been deleted or promoted into claims of
current implementation. The paper links the current engineering and reproduction
entry points rather than reproducing every historical artifact.
