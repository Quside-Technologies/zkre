# ZKre — runtime evidence for Zkr entropy

ZKre is the project's provisional name for an evidence extension **around the
existing Zkr `seed` CSR**. Zkr delivers the entropy; ZKre binds successful
deliveries and captures evidence. Neither name nor encodings are a new RISC-V
allocation, and the synthetic demos do not establish entropy-source conformance.

**Start here:** [Companion paper](pdf/zkre_entropy_evidence.pdf) ·
[LaTeX source](docs/zkre_entropy_evidence.tex) ·
[Seed-binding implementation](zkre/README.md) ·
[Linux build instructions](docs/linux_demo.md) ·
[Integration specification and migration status](docs/integration_specification.md)

## Latest materials

| Need | Current material |
|---|---|
| External-facing overview and diagrams | [Companion paper](pdf/zkre_entropy_evidence.pdf) |
| Engineering interface and Salus implementation | [Integration specification](docs/integration_specification.md), opening **Executable ZKre seed integration** section |
| Linux setup, demos and recorded results | [Linux guide](docs/linux_demo.md) |
| Use cases and implementation boundaries | [Use-case guide](docs/use_cases.md) |
| Coverage of earlier work in the paper | [Paper coverage map](docs/paper_coverage.md) |
| Presentation slides | [Current PowerPoint](deck/zkre-concept.pptx) · [PDF](deck/zkre-concept.pdf) · [Guide](deck/README.md) |

The new `zkre/` experiment executes real `seed` CSR instructions in Spike and
checks its SHA-256 transcript with an independent oracle. It covers waits,
failures, recovery and coherent terminal capture. It is a single-hart M-mode
diagnostic with public test samples. The new
[`integration/salus_zkre/`](integration/salus_zkre/) port extends that contract to
a real Salus collector and signer under QEMU; see [Linux reproduction](docs/linux_demo.md#3-salusqemu-signed-seed-flow).

```sh
make -C zkre test
```

## End-to-end evidence flow

```mermaid
flowchart LR
    H["Source + Zkre<br/>Zkr seed delivery<br/>Binding and coherent capture"]
    C["COLLECT AND SIGN<br/>Trusted firmware or CoVE/Salus TSM<br/>Invokes the platform signer"]
    V["VERIFY AND APPRAISE<br/>Verifier<br/>Identity, freshness, binding and policy"]
    R["DECIDE AND ACT<br/>Relying Party<br/>Release, admit, deny or alert"]
    H -->|Captured source report| C
    C -->|Signed Evidence| V
    V -->|Authenticated Attestation Result| R
    V -.->|Fresh challenge and request via workload| C
```

The platform signer may use a DICE-derived identity. The Verifier applies trusted
reference data and appraisal policy; the Relying Party applies application policy.
Zkre itself neither signs evidence nor authorizes an application action. Without
CoVE, protected firmware performs collection. Arrows abstract the workload's
request and forwarding steps. The current Salus demo exercises signed public-sample
diagnostics, not private guest key generation or continuous checkpoint export.
See the [paper](pdf/zkre_entropy_evidence.pdf) for use cases and the diagram.

The historical signed Spike and real Salus/QEMU pipelines below remain
separately versioned regressions. **They still use `zkae.rnd`, not `seed`.**
Their historical instruction names, hash tags and format IDs deliberately remain
unchanged. Source files and directories use `zkre`; the historical Salus overlay
lives in `integration/legacy_salus_zkre/`. Renaming these paths does not migrate
the producer, collector, signed payload or verifier to the seed-binding contract.

## Historical ZKee architecture and signed demonstrations

The design discussion below preserves the pre-seed profile. Its four-instruction
interface and 224-byte bank are historical; use the links above for the current
seed-based prototype and its Linux instructions.

**Make the entropy behind a cryptographic operation visible to the party that must trust it.**

Keys, confidential workloads and secure services depend on entropy. Getting random-looking bits is not enough to tell a remote verifier **which source produced them, what that source reported during use, or whether the evidence belongs to the operation being approved**.

ZKee provides the on-chip part of a broader entropy-evidence architecture. **SPDM provides a complementary route for external platform devices; ZKee acquires evidence from processor-integrated sources.** Both routes can feed existing attestation and verifier frameworks. The approach applies to conventional TRNGs and quantum entropy sources (QRNGs); source-specific claims and measurements belong in an evidence profile.

[Concept slides](deck/legacy-concept.pptx) · [Architecture](docs/integration_specification.md) · [Run the demos](integration/README.md) · [Structure proposal v6](docs/references/legacy-entropy-evidence-structure-v6.pdf)

## The problem: bits arrive, their context usually does not

An application can receive entropy without receiving enough information to answer:

- **Source:** Which source, implementation and configuration supplied it?
- **State:** Were health tests reporting failures? Was a live estimator present, or is the quoted entropy figure a static claim?
- **Time:** Does the report cover this sampling interval, including failures followed by recovery?
- **Binding:** Does this evidence describe the samples used for this key or operation?
- **Trust:** Who authenticated the report, and what independent information supports its claims?

A manufacturing certificate or entropy-source validation establishes useful static context. It does not by itself report the state of a particular runtime operation. Conversely, a signed runtime report does not replace source validation or prove that the bits are unpredictable. We need both static context and runtime evidence, with their roles kept explicit.

## One evidence story, two acquisition paths

```mermaid
flowchart TB
    EXT["External platform entropy device<br/>TRNG or QRNG"] --> SPDM["SPDM<br/>Device authentication and evidence retrieval"]
    CHIP["On-chip entropy source<br/>TRNG or QRNG"] --> ZKEE["ZKee<br/>Sample binding and coherent evidence capture"]
    ZKEE --> PLATFORM["Trusted platform collector<br/>Existing attestation identity and signing"]
    SPDM --> EVIDENCE["Entropy evidence<br/>Identity · static claims · live state · freshness · binding"]
    PLATFORM --> EVIDENCE
    EVIDENCE --> VERIFY["RATS-style verifier appraisal<br/>Trusted endorsements and reference values + policy"]
    VERIFY --> ACTION["Relying-party decision<br/>Release a secret · admit a workload · alert or reject"]
```

| Source placement | Acquisition route | What must be supplied by the integration |
|---|---|---|
| External platform device | SPDM authentication and measurement/evidence retrieval | An entropy-evidence profile, device measurements and any required operation/sample binding. SPDM alone does not define these entropy semantics. |
| Processor/SoC-integrated source | ZKee architectural interface and trusted platform collection | Source reporting, protected capture and domain state, and binding to the relevant entropy-consuming operation. |
| Either route | Existing evidence envelope and verifier | Authenticated identity, freshness checks, trusted reference information and acceptance policy. |

These paths cover complementary source placements. They are the **overall architecture**, not a claim that this repository already implements a production SPDM entropy device or an interoperable cross-vendor profile. A platform may use both paths.

## How it fits RATS, DICE and CoVE

ZKee contributes **evidence about the entropy source and its use**. It does not introduce a new attestation identity or a replacement attestation framework.

- **RATS** separates Evidence, Endorsements, Reference Values, verifier appraisal and Attestation Results. Entropy claims fit into that existing model.
- **DICE** can supply the platform identity/key hierarchy. A trusted collector binds the captured bank and operation context into signed evidence using the platform’s attestation path; ZKee itself holds no signing key.
- **CoVE / Salus / TSM** supplies the confidential-computing context in the current prototype: a guest requests evidence, trusted platform code collects it, and the verifier appraises the signed response.
- **EAT / COSE and TCG Concise Evidence** provide reference structures for carrying claims. An entropy-specific profile must define the mapping; the current private prototype encoding is not a registered interoperable standard.

Think of this as two layers: **the source reports its state; platform attestation authenticates the provenance and binding of that report**. A second layer of authentication does not turn a reported entropy estimate into proof of entropy quality.

## What the evidence contains

| Question | Evidence |
|---|---|
| What source is this? | Profile, implementation, source type, boot and domain identity |
| What does it claim statically? | Static entropy claim, declared capabilities and certification reference |
| What does it measure live? | Profile-defined estimate/confidence, conditions, health and alarms; unavailable measurements remain distinguishable from zero |
| What happened during use? | Transaction and continuous summaries, configuration changes and seed/reseed history |
| Which operation does it describe? | Challenge and operation context, delivered-sample accumulator, capture generations and sequence counters |

The current implementation uses **bank format 5: 224 bytes**. It separates the static claim from declared live measurements. The [v6 document revision](docs/references/legacy-entropy-evidence-structure-v6.pdf) incorporates review feedback without changing that wire format. A verifier compares these reports with trusted profile information and applies its own policy; there is no implicit ISA-level entropy floor.

## Why an ISA interface? Why not a register or CSR?

**The requirement is a protected architectural contract, not merely a place to store measurements.** ZKee must couple entropy delivery with operation binding, capture a consistent report, and keep the state isolated across domains. A read of unrelated live registers can mix different moments; writable binding state can let software substitute a history.

The proposed four register-only operations make that contract explicit:

| Operation | Purpose |
|---|---|
| Sample | Deliver an entropy sample and update protected binding state for the active operation |
| Inspect measurements | Read indexed words from a coherently captured evidence bank |
| Inspect identity | Read the descriptor and source/profile information |
| Control/capture | Establish challenge and operation context, then freeze a coherent evidence generation |

This design avoids a software-provided evidence buffer inside the instruction interface and keeps signing and serialization in the platform layer. It gives software a common contract across implementations, including privilege, domain ownership and lifecycle behavior.

**A CSR or MMIO design could implement equivalent semantics.** CSRs are themselves part of the architectural interface; they are not inherently less secure. Such a design would still need defined atomic capture, protected binding updates, access control, ordering, reset and virtualization behavior. A device-specific register map alone does not provide a portable contract. The present prototype explores four custom instructions as one concrete design choice; it does not establish that instructions are the only possible solution or that they have a measured performance advantage.

The existing RISC-V **Zkr `seed` CSR** supplies entropy and operational status. ZKee’s proposed addition is the richer evidence and operation-binding contract; it does not claim that Zkr has no health/status mechanism. See the [ratified scalar-cryptography specification](https://docs.riscv.org/reference/isa/unpriv/scalar-crypto.html) and the [current integration contract](docs/integration_specification.md).

<details>
<summary>Current prototype instruction spellings</summary>

The implementation retains historical aliases for reproducibility:

```text
zkae.rnd  rd, rs1, rs2    deliver sample and update binding
zkae.est  rd, rs1         read captured measurement word by index
zkae.info rd, rs1         read identity/descriptor word by index
zkae.ctrl rd, rs1, rs2    establish transaction context and capture evidence
```

No signing key, signature engine or memory access is added by these instructions. Trusted platform collection and signing remain separate.

</details>

## Use cases and demonstrations

| Use case | Decision enabled | Current coverage |
|---|---|---|
| **Demo 1: key generation and secret release** | Release an encrypted secret to a key whose bound evidence satisfies policy | Host/Spike-model application round trip |
| **Demo 2: public-sample diagnostics in Salus** | Authenticate a source report and recompute binding over disclosed diagnostic samples | Real Salus guest/SBI collection and signing with QEMU-modeled entropy |
| Continuous health supervision | Respond to failures or gaps even if the source later recovers | Host-model checkpoint coverage |
| DRBG seed provenance | Check reported seed health and reseed history | Seed-policy checks tested |
| Platform admission | Admit or quarantine according to entropy policy | Application use case; admission service remains future work |

After completing the [first-time setup](integration/README.md), run each demo from its folder:

```sh
# Demo 1 - from the repository root
cd demos/1-key-secret-release
make build
make run
```

```sh
# Demo 2 - from the repository root
cd demos/2-salus-evidence
make build
make run
```

The historical preparation used Apple Silicon. For current setup, use the
[Linux guide](docs/linux_demo.md); Demo 2 now launches the seed-based Salus port.
Both demonstrations use modeled entropy. Salus demonstrates signed diagnostics with disclosed test samples; private guest key generation and secret-return transport remain future work. The local reference-key checks are not a production manufacturer-rooted DICE-chain validator.

## What authenticated evidence can and cannot establish

The implementation checks signatures, context, freshness, sample binding and reported health/history against policy. It also demonstrates limits: dishonest reporting, a post-conditioner Trojan, substituted source IP, or stale measurements can evade checks under the modeled trust assumptions. A fresh challenge does not itself make a physical measurement fresh.

The benefit is explicit, appraisable source reports tied to entropy use, rather than silent assumptions. It is **not proof of unpredictability, certification, protected entropy transport, or complete compromise detection**. See the [security review](security_review.md) and [use-case inventory](docs/use_cases.md).

## Standards context

The architecture draws on [IETF RATS (RFC 9334)](https://www.rfc-editor.org/rfc/rfc9334.html), [EAT (RFC 9711)](https://www.rfc-editor.org/rfc/rfc9711.html), [DMTF SPDM](https://www.dmtf.org/standards/spdm), [TCG DICE Concise Evidence Binding for SPDM](https://trustedcomputinggroup.org/resource/dice-concise-evidence-binding-for-spdm/) and [NIST entropy-source validation](https://csrc.nist.gov/projects/cryptographic-module-validation-program/entropy-validations). These supply complementary roles; citing them does not imply this prototype is standardized or certified.

## Documents

**For RISC-V review, start with the [companion paper](pdf/zkre_entropy_evidence.pdf),
[current integration contract](docs/integration_specification.md) and
[Linux demo guide](docs/linux_demo.md).** The `legacy-*.pptx` decks in `deck/` and the earlier
`main.pdf`, `followup.pdf` and `preread.pdf` preserve historical designs. The
current seed diagnostic uses a 128-byte capture and a 232-byte signed payload;
the historical integration bank is 224 bytes.

| | |
|---|---|
| [`pdf/main.pdf`](pdf/main.pdf) | The earlier architecture proposal: claim set, trust boundary, accumulator scope, standardisation path |
| [`pdf/followup.pdf`](pdf/followup.pdf) | Two pages answering the four questions raised on review: scope, freshness, versioned evidence object, lifecycle |
| [`pdf/preread.pdf`](pdf/preread.pdf) | The earlier two-pager. Superseded in part — its limits list undercounts by one |
| [`security_architecture.md`](security_architecture.md) | Normative lifecycle, coherent capture, continuous-monitoring and virtualization architecture |
| [`privilege_domain.md`](privilege_domain.md) | Privilege, effective-domain selection, reassignment and CoVE placement rules |
| [`attestation_interface.md`](attestation_interface.md) | Trusted DICE/CoVE collection and subject-binding contract |
| [`concurrency_lifecycle.md`](concurrency_lifecycle.md) | Multi-hart, interrupt, reset, suspend, rollback and migration rules |
| [`security_review.md`](security_review.md) | Final findings, closed issues, residual limits and validation gate |
| [`mini-zkre/layout.md`](mini-zkre/layout.md) | Reviewed 192-byte layout, lifecycle invariants and strict validation rules |
| [`docs/integration_specification.md`](docs/integration_specification.md) | Engineering integration specification: RATS/DICE/CoVE roles, Spike end-to-end lab, real Salus/QEMU signed diagnostic path, and remaining production gates |

Sources are `main.tex`, `followup.tex`, `preread.tex`; build with `latexmk -pdf main`.

## Code

```sh
uv venv .venv && source .venv/bin/activate
uv pip install pynacl cbor2 pytest

cd mini-zkre
python demo.py -v          # eleven scenarios, with the reported state and the delivered bits
python demo.py --evidence  # the 64-byte snapshot, decoded per index
python demo.py --eat       # the same snapshot as a COSE_Sign1 EAT
python -m pytest -q        # 88 baseline, architecture, privilege, layout and collector tests
```

| Directory | What it is |
|---|---|
| [`mini-zkre/`](mini-zkre/) | Executable reference models: baseline, coherent capture, privilege/domain rules, reviewed layout and trusted collection path, with 88 tests. Start with [`CLAIMS.md`](mini-zkre/CLAIMS.md) |
| [`spike/`](spike/) | The reviewed four-instruction profile as a Spike custom extension: `zkae.ctrl`, 192-byte coherent capture, interval evidence and off-target appraisal |
| [`integration/`](integration/) | Spike/model end-to-end lab plus a separate real Salus/QEMU diagnostic integration using the v5/224-byte model derived from the pinned v4 baseline. See the run guide; `make -C integration test` runs lab unit/Spike tests, while the Salus runner boots real guests. |
| [`deck/`](deck/) | Current 23-slide paper-aligned deck, PDF and preserved historical presentations; see `deck/README.md` |
| [`toolchain/`](toolchain/) | Binutils and official-registry encoding checks; see [`opcode_review.md`](toolchain/opcode_review.md) |

The Spike prototype needs `spike`, `riscv-pk`, `dtc` and `libsodium` from
Homebrew; see [`spike/README.md`](spike/README.md), which also records why the
extension must be linked with `-undefined dynamic_lookup`.

## Project status and naming

**ZKre — Entropy Evidence for Zkr** is a research proposal and software prototype, not a ratified RISC-V extension or a production entropy-attestation product. It originated in the Càtedra Chip UPC RISC-V programme. Views are the authors’ own; nothing here has been proposed to RISC-V International.

This public repository starts from a single snapshot of the private development repository's `main` (`6a18237`, 29 November 2026). Commit identifiers and CI run numbers cited in the documentation refer to that private development repository and are kept as provenance. Tracked source paths now use `zkre` or explicit `legacy-` names. Historical `zkae.*` instruction mnemonics, APIs, cryptographic labels and paths inside the vendored v4 baseline remain unchanged for reproducibility. The earlier Zkae/ZKee protocols are historical revisions of this project. Original reference attachments and historical PDFs retain their provenance.

## License

Copyright 2026 Quside Technologies S.L.

- Source code, scripts, build files, workflows and patches: [Apache License 2.0](LICENSE).
- Files compiled into QEMU (`zkre/engine.h`, `zkre/source.h`, the `qemu_*` files and `prepare.py` in `integration/salus_zkre/` and `integration/legacy_salus_zkre/`): Apache License 2.0 **or** GNU GPL v2.0 or later, at your option (SPDX `Apache-2.0 OR GPL-2.0-or-later`), so they can be combined with QEMU.
- Prose documentation (Markdown and LaTeX sources), the papers in `pdf/` and `docs/references/`, and the slide decks in `deck/`: [Creative Commons Attribution 4.0 International](LICENSE-docs).

Pinned upstream projects (Spike, Salus, QEMU and their submodules) are fetched at build time and keep their own licenses.
