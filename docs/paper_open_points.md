# Companion paper: open points for RISC-V readiness

These points come from a review of the companion paper [`zkre_entropy_evidence.tex`](zkre_entropy_evidence.tex) ([PDF](../pdf/zkre_entropy_evidence.pdf)) on 29 November 2026. The review checked the paper against the ratified Zkr specification (RISC-V Unprivileged ISA snapshot 20260120, chapter 31) and against the prototype code in this repository. Line numbers refer to the `.tex` source at commit `096b8cc`.

**Summary.** The paper is consistent with Zkr and explicit about what it does not claim, so it can serve as a discussion paper for SIG-Crypto and the Security HC. It is not yet an RVI-ready extension proposal. The main gaps are the privileged-architecture behaviour, the encoding, the cost of the binding hash, a normative summary, discovery and the software ABI, and related work.

**Already correct (checked):**

- the `seed` CSR address `0x015`, the OPST encodings and the 16-bit sample;
- Zicsr `rd=x0` semantics for the six CSR forms;
- the Zkr requirement that a BIST alarm is latched until it has been polled at least once;
- the `[zkr]` section numbers 31.1.4 and 31.1.7;
- the SHA-256 collision bounds;
- the context, payload and bank sizes, which match the code.

Severity: **Major** means an RVI reviewer is likely to block on it. **Minor** means it should be fixed before external circulation. **Editorial** means wording only. Every point starts as **Open**.

| # | Severity | Topic | Status |
|---|---|---|---|
| R1 | Major | Evidence domain and privilege behaviour | Open |
| R2 | Major | Encoding: CSRs with indirect access vs custom opcodes | Open |
| R3 | Major | Extension naming and privileged/unprivileged split | Open |
| R4 | Major | Hypervisor (H) behaviour and `mseccfg` bits | Open |
| R5 | Major | Debug Mode reads during a transaction | Open |
| R6 | Major | Counter-exhaustion exception | Open |
| R7 | Major | Hardware cost of the per-sample binding hash | Open |
| R8 | Major | Normative summary appendix | Open |
| R9 | Major | Related work | Open |
| R10 | Major | Discovery and software ABI | Open |
| R11 | Minor | Missing references | Open |
| R12 | Minor | Exact domain-separation tags and context layout | Open |
| R13 | Minor | Validation baseline commit and CI link | Open |
| R14 | Minor | Inconsistent name for one accepted limit | Open |
| R15 | Minor | Test-mode separation not anchored in Zkr | Open |
| R16 | Editorial | Running header | Open |
| R17 | Editorial | Unreferenced tables | Open |
| R18 | Editorial | `seed` bit-field precision | Open |

## Major

### R1. Evidence domain and privilege behaviour

- **Where:** §Ownership and context, l.389-402; §Relationship between Zkr and Zkre, l.366-370.
- **Issue:** The paper says "a trusted manager assigns an effective evidence domain", but no architectural mechanism does this. The prototype makes a real choice that the paper does not state. While a transaction is active, `seed` reads from outside M-mode trap with illegal-instruction ([`zkre/spike_ext.cc`](../zkre/spike_ext.cc) l.22-23). Zkr-conformant S/U software running with `mseccfg.SSEED/USEED=1` can observe this.
- **Proposal:** Define the initial profile concretely:
  - control and readout are M-mode only;
  - there is one domain per hart;
  - S/U `seed` reads during an active M-mode transaction trap (or are excluded), and the paper says this is a deliberate compatibility exception.

  Name RISC-V supervisor-domain work (Smmtt) as the candidate for multi-domain identity, as future work.

### R2. Encoding: CSRs with indirect access vs custom opcodes

- **Where:** §Why an ISA interface?, l.372-387; §Decisions before freezing the proposal, l.755-756.
- **Issue:** The paper leaves the encoding fully open. The prototype uses four custom-0 opcodes. An opcode-space request is the hardest kind of allocation to get through RVI.
- **Proposal:** Make the CSR route the default:
  - one M-mode control CSR;
  - indexed readout through the ratified indirect CSR access extensions (Smcsrind/Sscsrind, `miselect`/`mireg`).

  This gives indexed readout without new opcodes and fits a collector that runs only in privileged mode. Keep instructions as the alternative.

### R3. Extension naming and privileged/unprivileged split

- **Where:** Status and provenance, l.79-90.
- **Issue:** If control and readout are privileged-only, RVI naming would put that part in an `Sm*`/`Ss*` extension, not in `Zk*`.
- **Proposal:** Add one sentence saying that final naming is for RVI to assign. That includes the split between an unprivileged Zk-side contract (delivery coupling) and Sm/Ss-side privileged control.

### R4. Hypervisor (H) behaviour and `mseccfg` bits

- **Where:** §Concurrency and lifecycle, l.578-584; §Implementation status, l.700-702.
- **Issue:** The paper only implies how the hypervisor extension behaves. It does not name `mseccfg.SSEED/USEED`. VS/VU `seed` accesses trap to HS, as virtual-instruction exceptions when the access can be emulated, so the hypervisor is the component that emulates guest reads.
- **Proposal:** Name `mseccfg.SSEED/USEED` and cite Zkr §31.1.4. State normatively that reads emulated by a hypervisor are never hardware-bound deliveries; they may be reported only under the virtual-source topology.

### R5. Debug Mode reads during a transaction

- **Where:** §Retirement-coupled updates, l.404-439.
- **Issue:** The paper does not cover Debug Mode (Sdext). A debugger can halt the hart and read `seed` through an abstract command or the program buffer. If it does so during an active transaction, the transcript is extended or desynchronised. Zkr itself says nothing about Debug Mode.
- **Proposal:** Specify that a `seed` read in Debug Mode during an active transaction invalidates the transaction and sets a discontinuity flag in the capture. The alternative is to exclude such reads from the binding and record that they happened.

### R6. Counter-exhaustion exception

- **Where:** l.436-439; §Decisions before freezing the proposal.
- **Issue:** The paper says the exception for counter exhaustion "remains open". The prototype already closes it: it uses 64-bit counters and raises illegal-instruction ([`zkre/spike_ext.cc`](../zkre/spike_ext.cc) l.25, [`zkre/engine.h`](../zkre/engine.h) l.94).
- **Proposal:** Require `count`/`total` counters of at least 64 bits. Exhaustion is then unreachable in practice: 2^64 reads at 1 GHz take about 585 years. Raise illegal-instruction on a `seed` access when a counter is exhausted, consistent with the existing `seed` access-control traps. Then remove the item from §Decisions.

### R7. Hardware cost of the per-sample binding hash

- **Where:** §Binding construction, l.441-463.
- **Issue:** The paper does not discuss the hardware cost. The prototype's sample tag is `ZKRE-SEED-SAMPLE-v1` plus its terminating NUL, 20 bytes in all. Each update therefore hashes 20 + 32 + 8 + 2 = 62 bytes, which after SHA-256 padding means **two compressions per 16-bit sample**, on the `seed` read path. It also needs a SHA-256 core on the entropy path, independent of Zknh.
- **Proposal:**
  - **Option A (preferred):** define the binding as one streaming SHA-256 over `T_init ‖ C ‖ s_1 ‖ … ‖ s_n ‖ enc64(n)`. It costs about one compression per 32 samples and exposes no per-sample chained digest, which also helps disclosure item 1 (l.535-540).
  - **Option B:** shorten the tags so that a chained update is at most 55 bytes, one compression.

  Either way, state the per-sample cost explicitly.

### R8. Normative summary appendix

- **Where:** missing.
- **Issue:** The state machine, operation and return codes, reset values, the 128-byte bank map and the context encoding exist only in the repository code and documents.
- **Proposal:** Add a one-page appendix with:
  - the operations (BEGIN, ABSORB, SEAL, CAPTURE, RELEASE, ABORT), their legal states and their results;
  - the bank word map (see below);
  - the context encoding;
  - RV32 readout, which takes two reads per 64-bit word.

  The bank word map:

  | Word | Content |
  |---|---|
  | 0 | magic `ZKRE` and revision |
  | 1 | length |
  | 2 | boot epoch |
  | 3 | hart |
  | 4 | source |
  | 5 | transaction serial |
  | 6 | count |
  | 7 | total |
  | 8 | alarms |
  | 9 | source alarms |
  | 10-13 | digest |
  | 14 | validity |
  | 15 | reserved |

### R9. Related work

- **Where:** missing.
- **Issue:** The paper has no related-work section, and RVI reviewers will ask "why not X?".
- **Proposal:** Add a short section covering:
  - the Arm TRNG Firmware Interface (DEN0098);
  - x86 RDSEED/RDRAND, which provide no evidence;
  - TPM 2.0 `GetRandom`;
  - NIST ESV certificates (static validation, as opposed to runtime evidence);
  - Arm CCA / realm attestation;
  - SPDM measurements.

  One or two lines each on what Zkre adds.

### R10. Discovery and software ABI

- **Where:** §Decisions before freezing the proposal, l.755; §Software integration responsibilities, l.641-662.
- **Issue:** Discovery and the software ABI are missing. The only mention is "not an OpenSBI implementation" (l.701).
- **Proposal:** Name the intended paths:
  - discovery through the ISA string, the device-tree `riscv,isa-extensions` property and the ACPI RHCT;
  - an SBI extension in the experimental EID range for platforms without virtualisation;
  - the CoVE TSM ABI call for the Salus path;
  - the bank magic and revision as the profile identifier.

## Minor

### R11. Missing references

- **Where:** Bibliography, l.789-818; l.298-301, l.596-616.
- **Issue:** The bibliography has six entries. The paper names DICE, CoVE, EAT, COSE, Salus, Spike, QEMU, the privileged specification (`mseccfg`), SP 800-90B and AIS 31 without citing them. CoVE is not ratified.
- **Proposal:** Add:
  - TCG DICE Layering Architecture / DICE Attestation Architecture;
  - the RISC-V CoVE (AP-TEE) specification, marked as a draft;
  - RFC 9711 (EAT) and RFC 9052 (COSE);
  - the RISC-V Privileged ISA (`mseccfg`);
  - NIST SP 800-90B and BSI AIS 31;
  - the Salus, Spike and QEMU repositories, with their pinned revisions.

### R12. Exact domain-separation tags and context layout

- **Where:** l.692-695.
- **Issue:** The paper names the context tag (`ZKRE-CONTEXT-INIT-v2`) but not the sample tag. It also does not say that both tags include the terminating NUL byte ([`integration/salus_zkre/verify.py`](../integration/salus_zkre/verify.py) l.10-12). An implementer who works from the paper alone gets a different digest.
- **Proposal:** Give both tags exactly, "including the terminating NUL". Also give the 76-byte context layout: 2-byte length ‖ 64-byte challenge ‖ 2-byte length ‖ 8-byte subject.

### R13. Validation baseline commit and CI link

- **Where:** l.683-688.
- **Issue:** "The validated Linux baseline is commit `2ffd603`" refers to the private development repository; that commit does not exist in this repository's history. The CI link points to this repository's workflow page, not to a specific run.
- **Proposal:** Before external circulation, tag this repository (for example `paper-v1`) once CI passes, and cite that tag and its run ID. Alternatively, write "development revision 2ffd603 (provenance only)".

### R14. Inconsistent name for one accepted limit

- **Where:** l.733 vs l.706.
- **Issue:** The table says "Trojan controls" and the text says "predictable-output controls" for the same accepted limit. "Trojan" appears nowhere else in the paper.
- **Proposal:** Write "predictable-output (Trojan) controls" once, then use a single term.

### R15. Test-mode separation not anchored in Zkr

- **Where:** l.551-556.
- **Issue:** The test-mode separation is not tied to the Zkr text.
- **Proposal:** Cite Zkr §31.1.7.6, the suggested GetNoise test interface with its non-normative `mnoise` CSR.

## Editorial

### R16. Running header

- **Where:** l.26.
- **Issue:** The header "Independent draft" is ambiguous on a paper with four Quside authors. On l.81, "independent" means independent of Saarinen et al.
- **Proposal:** Change it to "Draft — not a RISC-V International document".

### R17. Unreferenced tables

- **Where:** l.346-359, l.411-426, l.619-631, l.717-740.
- **Issue:** The tables have no `\label` and the text never references them. In two-column layout they float away from the text they belong to.
- **Proposal:** Add labels and `Table~\ref{}` references.

### R18. `seed` bit-field precision

- **Where:** l.101-104.
- **Proposal:** Say that "bits [15:0] carry the sample when OPST=ES16 and are zero otherwise; OPST is bits [31:30]".
