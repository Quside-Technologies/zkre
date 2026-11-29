# ZKre integration specification and simulator demonstrations

## Executable ZKre seed integration — 29 November 2026

The new `integration/salus_zkre/` overlay ports the real Salus public-sample
attestation diagnostic to Zkr `seed` and ZKre SHA-256 binding. The old
`integration/legacy_salus_zkre/` and signed Spike v5 pipelines remain regression
fixtures. They are not relabelled as seed implementations.

```mermaid
sequenceDiagram
    participant G as Confidential guest
    participant T as Salus HS collector
    participant H as QEMU seed + ZKre engine
    participant S as Salus evidence signer
    participant V as Host verifier
    G->>T: Existing GetEvidence SBI, private format, nonce pointer
    T->>T: Copy nonce once; derive protected page-owner subject
    T->>H: BEGIN_CONTEXT, ABSORB_CONTEXT, SEAL_CONTEXT
    loop Bounded polling until 8 successful samples
        T->>H: CSRRW rd, seed, x0
        H-->>T: ES16 / WAIT / BIST / DEAD
        Note over H: Only ES16 updates indexed binding
    end
    T->>H: CAPTURE; read immutable bank; RELEASE
    T->>S: Validated diagnostic payload
    S-->>G: Ed25519-signed DICE TCB-info certificate
    G-->>V: Certificate
    V->>V: Enrolled-key signature, nonce, subject, digest, alarm policy
```

### Software and privilege boundary

`prepare.py` pins Salus `27b8d1dbeec96cbcac929c7875a21ec0af03d1bb` and QEMU
`7c949c53e936aa3a658d84ab53bae5cadaa5d59c`. It creates separate ignored checkouts,
checks exact patch anchors and refuses unknown local edits. `qemu_model.cpp`
uses the same C++ engine as Spike; the Python SHA-256 oracle is independently
implemented. Sharing that engine is not independent implementation validation.

The overlay changes QEMU's `target/riscv/csr.c` seed delivery callback, adds the
three experimental evidence operations to its decoder, and checks RV64,
non-virtual M/HS access and `mseccfg.SSEED`. QEMU's existing seed permission
predicate and read-only CSR rejection remain in place. CSRRW[I] with `rd=x0`
has no entropy read side effect; set/clear forms still read even when discarding
the result. PREPARING forbids entropy reads until the entire context is sealed.

The simulator's explicit `ZKRE_LAB_SSEED=1` reset-policy fixture models M-firmware
delegation to HS. It is **not an implemented OpenSBI integration**. Production
M firmware must deliberately grant SSEED (bit 9 of `mseccfg`, CSR `0x747`) to a
trusted HS environment, retain USEED clear, and enforce its platform policy.
The custom evidence instructions separately reject VS/VU and U access. Salus
provides a synchronous per-hart manager slot; the guest cannot select its subject
or access the bank. This is not a hardware per-VM domain implementation.
Interrupt-driven competing entropy consumers would invalidate the recomputed
binding; arbitration and production scheduling remain integration obligations.

The Salus modifications are `src/zkre.rs`, the existing evidence dispatcher in
`src/vm.rs`, its `src/umode.rs` handoff, `u-mode-api/src/cert.rs`, the certificate
builder in `u-mode/src/cert.rs`, and `test-workloads/src/bin/guestvm.rs`. DICE key
derivation is unchanged. The extra bytes enter the signed TCB-info vendorInfo
extension. There is no new standard CoVE function identifier. The private
request-format selector is `0x5a4b5245`.

### Context, capture and signed format

The existing single-word BEGIN remains laboratory revision 1. Revision 2 adds:

| Control | Value | Requirement |
|---|---:|---|
| BEGIN_CONTEXT | 4 | IDLE; length 1–256 bytes; allocate new transaction serial |
| ABSORB_CONTEXT | 5 | PREPARING; next big-endian 8-byte chunk, zero-pad final chunk |
| SEAL_CONTEXT | 6 | Exactly the declared length received; initialize digest; enter ACTIVE |
| CAPTURE / RELEASE / ABORT | 1 / 2 / 3 | Terminal nonempty capture, explicit release, or abort ACTIVE/PREPARING |

INFO indices 0/1/2 report interface revision 2, capture word count 16 and maximum
context length 256 bytes. Readout/discovery use `rs2=x0`. These are experimental
custom-0 encodings, not allocated standard instructions.

The collector context is `u16(64) || nonce[64] || u16(8) || u64(subject)` (76 bytes).
All integers are big-endian; hash tags include their terminating NUL:

```text
A0 = SHA256("ZKRE-CONTEXT-INIT-v2\0" || u64(boot=1) || u64(hart) ||
            u64(source=1) || u64(transaction_serial) || u64(76) || context)
Ai = SHA256("ZKRE-SEED-SAMPLE-v1\0" || Ai-1 || u64(i) || u16(sample))
```

The revision-2 bank remains 16 words / 128 bytes: magic
`0x5a4b524500000002`, word count, boot, hart, source, transaction serial,
transaction successful count, source successful count, interval alarms, source
alarms, four digest words, interval-valid flag and a zero reserved word.
BIST and DEAD latch alarms; WAIT does not. Recovery cannot erase an alarm.
CAPTURE freezes all words until RELEASE. This bank intentionally omits rich
v5 telemetry and is not a production replacement for that profile.

The signed `ZKRESL01` payload is **232 bytes**:

| Byte range | Field |
|---|---|
| 0–7 | `ZKRESL01` format tag |
| 8–71 | Full 64-byte verifier challenge |
| 72–79 | Protected Salus workload subject |
| 80–207 | Revision-2 capture bank |
| 208–223 | Eight public diagnostic samples, u16 each |
| 224–231 | Reserved, all zero |

The collector polls at most 64 times for eight ES16 deliveries. DEAD or timeout
aborts without a certificate. BIST followed by recovery can produce signed
failure evidence; the laboratory verifier rejects its alarm state. This
conservative source-alarm policy belongs to the verifier, not an ISA eligibility
floor; a production recovery policy needs profile-defined recovery evidence. Collection validates the
bank and releases before signing. Failed BEGIN never aborts another transaction.

### Reproduction and evidence limits

Follow [the Linux guide](linux_demo.md#3-salusqemu-signed-seed-flow). `run.py`
checks source/artifact hashes before executing. It boots an explicit trusted
local reference to enroll the CDI public key, then independently appraises seven
candidate boots: healthy, WAIT, BIST/recovery, DEAD, timeout, lying reporter and
predictable-output Trojan. Guest checks cover direct seed/evidence denial,
unsupported format and invalid request pointers. Negative verification checks
cover signature, key, nonce, subject and replay. Lying-report and Trojan cases
remain accepted known limits, not detections.

This is a complete **laboratory signed diagnostic flow**, not production DICE
chain verification, private guest key generation or continuous monitoring.
The reference-key enrollment and fixed test nonce are test fixtures. Production
needs trusted endorsement/identity enrollment and unpredictable outstanding
challenges. Fixed boot/source IDs do not provide persistent anti-rollback.
QEMU blocks snapshot save/load and disables this model after a reset that had
allocated state; that is fail-closed behavior, not secure migration support.
The earlier specification below retains its historical v5 scope, including its
richer telemetry and continuous-evidence design. Those mechanisms have not all
been ported to this narrow seed diagnostic.


## Earlier seed-foundation migration snapshot (superseded status)

The forward design is **Zkr `seed` + ZKre evidence**, not a second entropy
instruction. The [companion paper](../pdf/zkre_entropy_evidence.pdf) defines the
proposed seed contract, and [zkre/](../zkre/README.md) implements its first
single-hart M-mode diagnostic. Use the [Linux guide](linux_demo.md) for setup.

Zkr continues to define delivery, access, health and entropy-quality obligations.
ZKre does not remove those requirements or introduce universal certification
eligibility. Deployment policy remains with the verifier/relying party.

| Component | Executable status | Remaining migration |
|---|---|---|
| `zkre/` Spike source/collector/oracle | Seed CSR, internal index, full SHA-256, immutable 128-byte laboratory capture | Full challenge context, protected persistent identity, source checkpoints and domain integration |
| `integration/` signed Spike pipeline | Historical v5, custom `rnd`, 224-byte bank | Replace producer and collector together; version signed payload; update independent verifier |
| `integration/legacy_salus_zkre/` real Salus/QEMU | Historical v5 diagnostic; Linux host build selection added | Hook QEMU seed while preserving privilege checks; use M/HS delegation explicitly; update Salus collector, payload and verifier together |
| `mini-zkre/`, root `spike/`, older papers and concept decks | Historical design/regression material | Use only with their identified profile, not as a ZKre implementation claim |

The 128-byte experimental capture is **not** a reduction or replacement of the
224-byte platform profile. It isolates delivery semantics for testing. Do not
reinterpret old captures under new digest rules. A completed platform port must
carry the full challenge, protected workload subject and reset/domain generation,
retain interval telemetry and classify source-only versus transaction evidence.
Its format identifier and envelope must distinguish it from both existing formats.

In the target software flow the trusted collector establishes context, then
reads `seed`; each successful delivery updates the hardware-owned transcript.
Capture freezes it; the trusted signer authenticates its validated copy. The
Verifier appraises source reports and provenance, and the Relying Party acts on
the result. With CoVE the TSM supplies protected workload association; without
CoVE protected firmware supplies that association. DICE key derivation itself
does not need an entropy-evidence-specific replacement.

The next end-to-end port must test denied U/VS reads, normal seed use outside
transactions, BIST/DEAD suppression, context switching, asynchronous alarms,
capture interruption and reset. A sequential single-hart Spike result does not
establish speculative retirement safety or a Linux Salus boot. The new seed
experiment has separately passed [clean Linux CI](https://github.com/joseramasa/zkae/actions/runs/46248934806);
the [validation record](linux_demo.md#recorded-validation--29-november-2026)
distinguishes that result from the platform work still pending.

## Historical v5 integration contract

The remainder describes the executable **ZKee v5** platform baseline. Its
four-instruction references and example byte layouts are historical, not the
target ZKre ISA. The addendum above governs the migration status.

Revision 0.6 — engineering review draft, 30 September 2026.

This is the single integration specification. It replaces the earlier overview
and exploratory integration study. The code README is only a run guide; test
results and the implementation roadmap are recorded here.

**Current implementation status:** the Spike/model end-to-end ZKee demo works.
A real Salus/QEMU **diagnostic transaction** now also works: a confidential
guest requests evidence, Salus executes the four instructions, and its existing
signer covers the challenge, manager-derived subject, 224-byte bank and eight
disclosed test samples. A separate host verifier checks the signature and
binding and applies health policy. This is not the complete production flow:
it uses a private format, a fixed regression challenge and a CDI public key
enrolled from a trusted local reference boot, not a verified production DICE
chain. Guest key generation, secret delivery and continuous monitoring remain
implemented only in the Spike/model path. See section 7.5.

This document defines the contracts between ZKee hardware, a trusted collector,
a DICE-based signing service, a CoVE adapter, a RATS Verifier and a Relying
Party. Its working reference is [integration/](../integration/README.md).
MUST/SHOULD statements below specify **this proposed integration profile**;
they do not claim additions to a ratified ISA or a standardized CoVE ABI.

## 1. Ecosystem overview

| Name | What it is | Contribution |
|---|---|---|
| IETF RATS | Architecture for remote attestation | Attester produces Evidence; Verifier appraises it with endorsements, reference values and policy; Relying Party acts on the Attestation Result. |
| TCG DICE | Measured identity and layered attestation architecture | Derives layer identities from a device root and measurements, allowing evidence to be authenticated through a hardware-rooted chain. |
| RISC-V CoVE | Draft confidential-VM architecture and interfaces | Isolates a TVM and provides the TSM/guest interface for evidence about the platform, TSM and TVM. |
| ZKee | Proposed entropy-evidence ISA | Delivers samples, binds ordered consumption to a transaction, and captures source/interval metadata coherently. |

They are complementary mechanisms. RATS describes the overall exchange.
DICE supplies an identity foundation within the Attester. CoVE supplies a
confidential-workload context and evidence interface. ZKee contributes entropy
evidence to that interface. DICE can authenticate ZKee claims without CoVE:
a measured firmware collector can perform the same role on a non-VM device.

**RATS is the overall arrangement, not another software layer above DICE.**
DICE and CoVE provide different capabilities within the device.

```mermaid
flowchart TB
    subgraph RATS["RATS — overall attestation arrangement"]
        subgraph DEVICE["Device — the Attester"]
            Z["ZKee<br/>Samples and source-reported evidence"]
            C["CoVE / TSM<br/>Protected workload and collection"]
            D["DICE-based identity<br/>Identity and signing foundation"]
            E["Signed evidence"]
            Z -->|collected by| C
            C -->|packages claims| E
            D -->|authenticates| E
        end
        E --> V["Verifier<br/>Checks authenticity, freshness<br/>and entropy-evidence policy"]
        P["External policy<br/>Reference values and endorsements"] --> V
        V -->|Attestation Result| RP["Relying Party<br/>Allows or denies an operation"]
    end
```

In plain language:

- **ZKee:** here is what the source reports.
- **DICE-based signing:** here is whose authenticated report this is.
- **CoVE/TSM:** here is the protected workload and collection context.
- **Verifier:** does this evidence meet our policy?
- **Relying Party:** may I release the secret or allow the operation?

DICE-backed signatures authenticate the reporting identity and measured TCB.
They do not make a dishonest entropy sensor truthful. Certification and source
eligibility MUST remain external appraisal policy; ZKee has no architectural
default floor. Topology/reseed information is necessary interpretation metadata.
Our integration defaults to `require_eligibility=0` even though the pinned
upstream lab hardware emits an example bitmap.

The synthetic entropy source in the pinned simulator reports a ring-oscillator
TRNG profile. It is test input for the integration, not an implementation or
characterization of a Quside QRNG device.

### 1.1 Who actually checks entropy quality?

There are three different checks. They must not be called the same thing.

| Check | Owner and location | What it establishes |
|---|---|---|
| Physical-source health tests, alarms and estimator | Entropy subsystem on the device | What the source observes about itself. The source's qualified safety gate must stop unsafe delivery where its design requires it. Remote attestation does not replace that gate. |
| Evidence authenticity, structure and association | Trusted collector locally; Verifier remotely | Who reported the state, which workload/transaction it belongs to, whether it is fresh and internally consistent, and whether sample binding was checked. |
| Suitability for this operation | ZKee appraisal module at the Verifier, using deployment-owner policy | Whether the authenticated reports, source endorsements, measurements, interval history and topology meet the requirements for this request. |
| Permission to proceed | Relying Party, such as a key broker or certificate service | Whether to release a secret or authorize an operation, combining the Verifier's result with application policy. |

**The ZKee-specific remote appraisal module is additional integration work.**
RATS defines the roles; DICE supplies identity; CoVE supplies protected execution
and evidence interfaces. None automatically knows how to interpret ZKee health,
min-entropy reports, reseed provenance or Quside calibration data. Extend an
existing Verifier with this module, or implement it as a dedicated prototype
service. Do not claim it estimates true entropy by inspecting a few output bits.
It appraises authenticated reports under stated trust assumptions.

An authentic report of failure is useful evidence and SHOULD remain reportable.
The collector's structural/security checks must not turn it into a healthy
report or suppress monitoring by refusing every failing source observation.
Blocking unsafe entropy delivery locally and signing a truthful failure report
are compatible operations. The lab's injectable source deliberately returns
test samples during some failures to exercise rejection; that is not a
production source-safety policy.

Quside, as a source supplier, would provide versioned interpretation data and
endorsements within its authority. The platform vendor provides platform/TCB
endorsements and reference measurements. The deployment owner selects the
appraisal policy; the Relying Party owner selects the authorization policy.
Supplier recommendations are not an ISA minimum floor.

The **Attester is on the device being evaluated**: the workload/guest agent,
TSM evidence provider and platform signing chain collectively provide its
attestation function. The remote service is normally the **Verifier**, not a
separate "remote attester" that needs to generate device evidence. A guest
agent may transport evidence without becoming trusted to construct its claims.

### 1.2 Three paths through the complete system

```mermaid
flowchart TD
  S[Source health tests and safety gate] --> Z[ZKee delivery, binding and capture]
  Z -->|secret samples| K[Measured consumer and key generation]
  K -->|binding check and public key| C[Trusted collection and evidence provider]
  Z -->|captured hardware reports| C
  D[DICE-backed identity and signing] --> C
  C -->|signed evidence via guest agent| V[Remote Verifier: chain checks and ZKee appraisal]
  P[Quside and platform endorsements plus operator policy] --> V
  V -->|authenticated result, subject, key, expiry and reasons| R[Relying Party: release, deny or quarantine]
  R -->|encrypted secret after approval| K
  M[Platform checkpoint scheduler] -->|periodically capture source state| C
```

The sample path stays inside the measured consumer's trust boundary. The
evidence path exports reports and commitments, not secret key-generation
samples. The decision path is outside the ISA: Verifier appraisal followed by
Relying Party authorization. A local consumer can additionally enforce local
health policy; it cannot manufacture remote acceptance.

## 2. Baselines and demonstration scope

The integration materializes reviewed v4 commit
`1480c5f0b16eba1f0709bec42279c6b2825e95f9` and applies the repository's
`integration/patches/legacy-v5.patch` to its existing C++ and Python models.
The manifest records both baseline hashes and patch/materialized hashes.
The current bank is **224 bytes**: 22 EST and six INFO words, big-endian.
Legacy reference models elsewhere in the repository retain their original formats.

`integration/upstreams.json` pins the inspected CoVE specification, Salus,
QEMU and Caliptra DPE sources. These are reproducible baselines, not a claim
to track the newest upstream commits. The existing end-to-end ZKee
demonstration still executes ZKee/Spike with host-side integration models.
The separate real Salus diagnostic path crosses the SBI guest boundary and
uses Salus collection and signing, as shown in section 7.5. Its validation
status is recorded in section 9. The signing chain and TSM in the Spike
end-to-end lab remain functional models. Production DICE-chain verification,
DPE hardware, private guest entropy consumption and multi-hart domain switching
remain future integration requirements.

The single-source simulator profile treats freshness and source-delivery
sequence as the same delivered-sample count. It supports one installed domain
per Spike process. Environment-selected domain and boot values are trusted
test configuration, never a guest ABI. Running two processes is not evidence
of shared-source multi-domain isolation.

## 2.1 Current v5 evidence contract

Source: Jordi Prieto, *Fixed Entropy Claim, Live Entropy Assessment*, stored as
`legacy-entropy-evidence-structure-v5.pdf`, sections 4–8. This section defines the current
integration delta; dated v4 validation below remains a historical record.

`INFO[5]` contains static h-min Q8.8 in bits 63:48, capabilities in 47:40,
reserved zero in 39:16, and profile-local estimator ID in 15:0. EST is capability
bit 0 and COND bit 1; other capability bits are reserved. Estimator ID is zero
when EST is absent. `PROFILE_ID + estimator_id` identifies the profile's estimator
definition (inputs, parameters, cadence and confidence semantics).

**S1:** the claim word remains identical within an authenticated source boot.
Both verifiers track it after signature/request/binding checks; history is scoped
to their enrolled single-source identity and boot, not the requesting VM. History
is session-local. A deployment must persist it with replay state and distinguish
multiple sources; an initial observation alone cannot establish boot stability.
`INFO[1]` configuration remains live.

**S2:** without EST, h-min/confidence in EST[0], [11], [15], [19] are zero.
Without COND, condition fields in EST[1], [12], [13], [16], [17], [20] are zero.
Exact empty-summary sentinels are exempt. A source checkpoint can observe live
state even with zero entropy deliveries, so delivery count zero alone does not
mean an empty summary. Health, alarms and configuration-change counts are never
gated. The producer masks these fields; the decoder independently rejects
malformed signed copies. Existing bad-seed and lifecycle rules remain active.

The verifier reports static h-min, caps, estimator ID and whether an independently
provided profile declaration matches. No supplied endorsement is reported as
“not provided”; a mismatch is labelled as such. This is a comparison against
caller-trusted data, not endorsement signature/revocation processing. Acceptance
continues to use the existing explicit lab policy; no entropy floor or mandatory
EST/COND capability is added. A deployment can require an endorsed declaration
when consuming the result. Capabilities describe availability, not current health.

The current Salus payload is 328 bytes and signs all 224 bank bytes. Its private
version tag is `ZKEESL02`; the decoder also accepts historical `ZKAESL01`/v4
payloads with their exact lengths. Unknown/mixed versions reject. Hash-domain
labels and the private SBI format value remain stable: naming does not silently
change accumulator semantics or assert a standard allocation.

Existing RATS roles are unchanged: source reports evidence; the platform signs;
independently provisioned reference/endorsement data informs the verifier;
relying-party policy selects the action. The host model retains its private
COSE/CBOR profile, and Salus retains DICE TCB-info vendorInfo. No new EAT/SPDM
interoperability claim follows from this v5 update.

## 3. Software flow: attested key generation and secret release

```mermaid
sequenceDiagram
  participant V as Verifier
  participant W as Workload
  participant T as Trusted collector / TSM
  participant Z as ZKee
  participant D as DICE signing service
  participant R as Relying Party
  V->>W: Fresh nonce, operation, deadline
  W->>T: BEGIN(nonce, operation)
  T->>Z: CTRL BEGIN, ABSORB*, SEAL
  W->>Z: RND calls in installed domain
  Z-->>W: Samples; atomic binding update
  W->>W: Accumulate expected binding; generate candidate key
  W->>T: GET_EVIDENCE(same nonce)
  T->>Z: CTRL CAPTURE_TXN; EST/INFO reads; RELEASE
  T-->>W: Authenticated association to captured digest
  W->>W: Compare expected and captured binding
  W->>T: Protected local-check result and key possession proof
  T->>T: Validate subject, context, bank and measured-consumer result
  T->>D: Sign canonical claims
  D-->>T: Signed evidence
  T-->>W: Evidence with public key and proof of possession
  W->>V: Evidence
  V->>V: Authenticate chain; validate nonce, bank and policy
  V-->>R: Key-bound Attestation Result
  R-->>W: Secret encrypted to accepted key
```

For the executable lab the sample consumer and signing service run on the
trusted host side of the Spike transport. All ZKee instruction execution,
sample returns, captures and indexed reads happen in the RV64 C program.
The code does not pretend that `pk` creates a confidential VM.

The public-transcript use case publishes test samples in the signed claim,
letting the remote Verifier recompute the accumulator. Private-key generation
uses a measured local consumer that checks the accumulator and reports success.
Its samples are absent from network evidence. A public key and entropy digest
alone cannot prove how a hidden private key was generated; that claim depends
on the measured consumer and its protected interface to the collector.

### 3.1 Complete request-to-decision example

Use case: a tenant key broker will release a database credential only to an
approved confidential workload with an acceptable entropy-backed session key.

1. **Provision, before any request.** The Verifier enrolls authorized platform
   roots, expected TSM/consumer measurements, source interpretation data and
   policy. The broker enrolls the Verifier's result-verification identity. These
   values do not come from the requesting guest.
2. **Request.** The workload's attestation client asks the broker for a secret.
   The broker/Verifier establishes a request identifier, fresh nonce, expected
   workload identity, operation, intended broker audience and expiry. The lab
   implements nonce/subject/operation/deadline; an explicit distributed
   request/audience envelope remains part of the real service port.
3. **Begin.** The guest library invokes a negotiated experimental BEGIN service.
   Salus derives the subject from its VM context, installs the domain, commits
   the challenge before delivery and records protected transaction metadata.
4. **Consume.** The measured consumer obtains ZKee samples, computes the expected
   accumulator and generates a candidate key using the agreed keygen/DRBG
   construction. Samples/private key do not leave its protected boundary.
   An ordinary `getrandom()` call is not automatically this path: guest entropy
   plumbing must preserve the relevant seed/consumer provenance, or the first
   prototype must use a dedicated measured keygen service.
5. **Collect and check.** On final GET_EVIDENCE, Salus freezes and reads the bank,
   validates the saved challenge and domain association, and releases the latch.
   The trusted keygen component compares its expected digest to that capture.
   The TSM signs the result only through the specified measured-consumer path.
   A guest-controlled boolean saying "binding checked" is insufficient.
6. **Sign.** The evidence encoder includes subject, challenge, operation, exact
   bank, measured-consumer identity/result, public key and possession proof in
   the authenticated object. The existing DICE-backed signing service supplies
   the key/chain; it does not decide source quality.
7. **Transport.** The guest agent sends the package to the Verifier, directly
   or through the broker. Host/network relay code is not trusted to modify it.
8. **Appraise.** The Verifier first checks chain, measurements, freshness,
   subject/key binding and bank structure, then invokes the ZKee appraisal
   module with externally selected policy. If continuous monitoring is required,
   it also requires a recent acceptable checkpoint for the same platform,
   source and boot, not an unrelated healthy machine.
9. **Authorize.** The Verifier returns an authenticated result bound to this
   request, subject, public key, policy version, audience and expiry. The broker
   checks that result and its own authorization policy, then encrypts the
   credential to the attested key. Failure, unknown profile or missing required
   evidence means no release, not fallback to unsigned reports.
10. **Continue or stop.** Monitoring runs independently. A later fault can deny
    new releases, trigger rotation or quarantine, and terminate managed sessions
    under deployment policy. It cannot retroactively recover an already released
    secret or prove that an old key was never compromised.

For the lab, steps 3–6 use host models around a real RV64 collector; steps 7–9
are in-process calls. There is no deployed network service or real confidential
guest. These are explicit replacement points, not finished CoVE integration.

### 3.2 Use cases and required actions

| Use case | Trigger and evidence | Who evaluates and acts | Implemented versus remaining |
|---|---|---|---|
| Entropy-backed key / secret release | Fresh challenge, transaction, measured keygen, public key | Verifier appraises; broker releases only to accepted key | Spike lab covers binding, proof and encrypted round trip; real guest/key broker and authenticated result transport remain. |
| Continuous ageing/degradation supervision | Platform scheduler requests periodic source checkpoints and alarm-triggered captures | Verifier tracks failures/gaps/age; operator or broker blocks new work or initiates maintenance | Lab covers sticky failure, recovery, skipped checkpoint and timeout. Real scheduler, durable log, trend rules and enforcement remain. |
| DRBG output provenance | Transaction plus reseed-time source report and reseed distance | Verifier applies topology-specific policy; consumer retries/reseeds only through a safe path | Bad seed/healthy capture and cross-reseed rejection tested. Secret-output production DRBG integration remains. |
| Public-sample integration test | Disclosed test samples and contexts plus captured bank | Verifier recomputes binding independently | Implemented; never use this disclosure mode for secret key material. |
| Platform admission without key generation | Device/TCB evidence and fresh source checkpoint | Verifier appraises platform/source state; operator admits or quarantines | Source checks exist in lab. Actual admission service remains; a source checkpoint says nothing about a particular key. |
| Device without CoVE | Measured firmware collector plus DICE-backed evidence | Same remote appraisal and application decision | Contracts apply; replace Salus/TVM subject with device/workload identity. No VM-isolation claim. |

Continuous supervision is not a boot-only event and not a remote physical
measurement. Source tests must keep running locally. A production scheduler
needs a trusted time/event basis, checkpoint serialization and overload policy.
The Verifier needs durable history keyed by platform/source/boot, freshness
deadlines, missing-report detection, versioned trend thresholds and explicit
recovery rules. Ageing trends are a proposed use of reported measurements;
the present demo does not implement a calibrated ageing estimator.

### 3.3 Appraisal output and policy gaps in the current demo

Do not collapse all results into "good entropy." A production result should
separate `evidence_valid`, `transaction_binding`, `reported_quality_acceptable`,
`monitoring_current` and the aggregate decision, with reason codes and the
policy/reference-data versions. "Unknown" must not silently become "pass."

The current `integration/bank.py:policy_failure()` checks reported health,
seed failure, reseed distance and optional externally required eligibility bits.
`integration/verifier.py` checks source/profile allowlists, identity, freshness
and monitoring sequence/time. It **does not yet implement** calibrated
min-entropy/confidence thresholds, physical-range/trend appraisal, endorsement
revocation or a persistent multi-device service. Those are required modules
for an engineering deployment, not capabilities supplied by generic DICE/CoVE.

For the real port, define a versioned Quside interpretation package: field
units/scales, measurement window and age semantics, calibration applicability,
health-bit meaning, topology/reseed interpretation and authenticated product
reference data. Keep operator thresholds/eligibility policy separate. A missing
unit, unsupported profile or absent calibration required by policy returns
unknown/reject; a self-reported min-entropy value is not an independent proof.

For a broker that requires both transaction and continuous assurance, approval
is an explicit conjunction: valid measured identity AND valid transaction/key
association AND acceptable reported transaction/seed quality AND a current,
acceptable checkpoint from the same source/boot AND application authorization.
The present lab demonstrates the transaction and monitoring paths separately;
their combined broker policy and stable source-identity correlation are real
integration work, not an already-tested composite guarantee.

## 4. ISA ownership and trusted entry

| Operation | Integration caller | Required behavior |
|---|---|---|
| `zkae.ctrl` BEGIN/ABSORB/SEAL | Trusted manager in this profile | Absorb the full canonical nonce/operation context before any successful draw; retain its commitment. |
| `zkae.rnd` | Authorized sample consumer | Commit returned sample and binding update together; no successful delivery with an uncommitted digest update. |
| `zkae.ctrl` CAPTURE_TXN | Trusted collector | Freeze current-domain transaction; capture is terminal. |
| `zkae.ctrl` CAPTURE_SOURCE | Platform collector only | Close one source-wide monitoring interval. |
| `zkae.est` / `zkae.info` | Trusted collector | Read exactly the advertised, supported immutable bank. |
| `zkae.ctrl` RELEASE | Trusted collector | Release on success and failure; do not return signable bytes if release fails. |
| Domain allocate/enter/destroy | Platform/TSM context manager | Select opaque slot and generation outside guest-controlled ISA operands; zeroize before reuse. |

The broader prototype privilege profile allows an ordinary consumer to operate
its own transaction controls. This integration chooses manager ownership for
attested transactions. A real port MUST enforce it through platform access
control or traps; a C library convention is insufficient. In particular, a
guest MUST NOT replace BEGIN/context after the manager has recorded a challenge.

On TVM entry, the trusted context manager MUST install the domain before guest
execution; it MUST remove guest access on exit. TSM collection must select the
same domain while retaining the subject derived from the measured VM state.
An untrusted host scheduler cannot supply the attested subject or selector.

## 5. Normative integration contracts

### 5.1 Transaction context and state

`canonical_context = u16be(nonce_length) || nonce || u16be(operation_length) || operation`.
This demo allows nonces of 16–64 bytes, operations of 1–128 bytes and 1–64
sample returns per transaction. These bounded implementation limits are below
the general model's context capacity. Each sample uses `rs2 = 0xcafe0000 + i`,
where `i` starts at zero and increases over the whole transaction.

The v5 integration preserves the v4 accumulator and uses the existing SHA-256 tags and 128-bit truncation:

```text
A0 = SHA256("ZKAE-TXN-v1\0" || u32be(domain) ||
            u64be(domain_generation) || canonical_context)[0:16]
Ai+1 = SHA256("ZKAE-SAMPLE-v1\0" || Ai || u64be(rs2) || u16be(sample))[0:16]
```

The manager state is IDLE → ACTIVE → CAPTURED → IDLE. A second BEGIN while
ACTIVE returns BUSY. A wrong final nonce aborts the transaction before signing.
CAPTURED forbids further draws. ABORT discards the active transaction. Partial
delivery, capture/parse/release/signing failure produces no signed evidence.
Retry begins a fresh transaction with a fresh challenge.

The host model provides `ModelTSM.begin(nonce, operation)`, `consume(count)`,
`finish(nonce, mode=...)`, `checkpoint(nonce)` and `abort()`. There is no
guest-facing `sign(evidence_bytes)` method. `ModelDiceChain.evidence()` is
TCB-internal and is exposed to tests only to create malicious signed fixtures.

ZKee evidence MUST be an explicitly requested, negotiated feature in a CoVE
port. Ordinary evidence requests that do not request ZKee continue to work
without an entropy transaction. The lab entry point is dedicated to ZKee and
therefore requires a transaction for its transaction-evidence operation.

### 5.2 Captured bank and collection

Requirement C-01: collector MUST verify version 4, counts 22/5, lifecycle,
capture generation, nonzero boot and measurement generations before returning
a bank. The Verifier additionally validates reserved bits, transaction range,
domain generation, source-only sentinels, topology and seed-snapshot invariants.
Unknown versions/counts fail closed; padding to 256 bytes is not permitted.

Canonical order is `EST[0..21]`, then `INFO[0..4]`. Absolute INFO word offsets
are **22–26**. The reviewed layout's displayed offsets 20–24 are a text error;
the demo uses actual executable ordering and descriptor-relative interpretation.

Requirement C-02: caller may supply nonce and operation intent only. Bank
bytes, lifecycle in the returned claims, domain, generation and subject MUST
come from the trusted collection path. Requested lifecycle is validated against
the captured descriptor. Subject is provisioned by the lab manager; a real TSM
derives it from its measured TVM context.

Requirement C-03: collector MUST copy the captured bank into protected memory,
release the hardware latch, and only then expose it to the signing adapter.
Successful release does not authorize edits to the copied bank. Output buffers
must be size-checked; no partial evidence can be returned as a success.

### 5.3 Reseed boundary rule

V4 keeps one snapshot: the source report for the **latest** reseed. A
transaction spanning a reseed can contain samples generated from an earlier,
possibly bad seed whose snapshot is now gone. Therefore this integration
rejects a transaction when:

```text
first_transaction_freshness <= source_sample_sequence - samples_since_reseed
```

This expression is valid for this pinned single-source profile's equal
freshness/delivery counters. A multi-source or differently clocked counter
profile MUST supply an equivalent provable boundary; it cannot copy this
formula without that invariant. Production can instead add transaction-sticky
seed quality/history, or end the transaction before reseeding. That change
requires a reviewed bank/profile version or an authenticated additional claim.

### 5.4 Laboratory transport

The C collector accepts newline-delimited ASCII over a private, mode-0600 FIFO
in a temporary directory and responds over its owned stdout pipe. Host stdin
is disconnected because Spike's emulated console can poll and consume it.

| Request | Response |
|---|---|
| Startup | `READY 1 4` |
| `BEGIN nonce_hex operation_hex` | `OK` or `ERR reason` |
| `DRAW count` | `SAMPLES hhhh ...` |
| `CAPTURE` | `BANK <432 hex characters>` |
| `SOURCE` | `BANK <432 hex characters>` |
| `ABORT` | `OK` |
| `QUIT` | Process exit |

The transport is **trusted simulator infrastructure**. It is not an SBI ABI
and MUST NOT be exposed to untrusted clients. It carries secret samples for
the local-keygen model. A production port replaces it with protected direct
calls and keeps sample consumption inside the measured workload or TSM.

The host timeout is 15 seconds per response. Requests and responses are bounded;
unknown commands, extra arguments, unsupported counts and invalid state reject.
No command takes a domain selector, evidence buffer or signing key.

## 6. Signed evidence and appraisal

### 6.1 Implemented private laboratory format

The bundle is canonical CBOR with three byte-string values: `platform`, `tsm`
and `workload`. Each is a tagged COSE_Sign1 object with protected algorithm
`-8` (EdDSA), empty unprotected headers, canonical-CBOR payload and 64-byte
Ed25519 signature. COSE signing uses the RFC 9052 `Signature1` structure.
Maximum total input is 16 KiB; duplicate keys, trailing input, unknown claims
and noncanonical encodings reject in this deliberately narrow lab profile.

Every payload has `profile = urn:quside:zkae:spike-integration:1` and a layer.
Platform includes a measured hash and the platform public key, signed by the
enrolled root. TSM includes its measured hash, public key and SHA-256 of the
platform token, signed by the platform key. Workload includes its measured
hash, SHA-256 of the TSM token and the fields below, signed by the TSM key.

| Workload field | Meaning |
|---|---|
| `nonce`, `operation`, `subject` | Request continuity and manager-derived identity |
| `context` | SHA-256 of canonical transaction context; empty for source |
| `bank` | Exact 224-byte hardware capture |
| `mode` | `transcript`, `local-keygen`, or `source` |
| `samples` | Present only for disclosed test-transcript mode |
| `local_binding_checked` | True only after measured model consumer checks the captured digest |
| `public_key`, `proof` | Keygen-only Ed25519 public key and possession signature over `[profile, nonce, operation, subject, public_key]` |

This private format exercises real signing and verification. It is **not** the
full CoVE EAT layout, TCG DICE certificate encoding, or a Caliptra DPE command
implementation. The production adapter maps the ZKee claim into the selected
CoVE evidence format without changing the canonical hardware bytes. It uses
the negotiated signature algorithm rather than assuming this lab's Ed25519.

### 6.2 DICE and key boundaries

The lab uses a public deterministic UDS, HMAC-SHA256 illustrated CDI derivation,
and measured hashes of build outputs/source files. This is an executable model
of layered identity, not DICE compliance or secure boot. Production MUST use
the platform's approved DICE construction, endorsement chain and protected
key service. Dynamic health and accumulator state enter signed runtime claims,
not CDI derivation. Operational private keys are distinct from attestation keys.

Reference measurements and root public key are configured in the Verifier from
the local lab build. A deployed verifier MUST obtain them through authorized
endorsements/reference-value distribution; it cannot accept arbitrary reference
values delivered by the requester alongside its evidence.

### 6.3 Verifier and Relying Party

Requirement V-01: authenticate root→platform→TSM→workload before interpreting
ZKee policy. Require expected measurements, parent-token bindings, subject,
operation, active nonce and challenge deadline. Decode the bank strictly.

Requirement V-02: for transcript mode, independently recompute binding. For
keygen mode, require the measured local-consumer check and verify proof of key
possession. The model consumer derives a test key from 32 deterministic 16-bit
samples. No claim of 512 bits of entropy or an approved DRBG follows from that
count. A production keygen component must use its qualified entropy/DRBG path.

Requirement V-03: maintain boot/capture high-water state across both lifecycles;
reject rollback. A domain cannot change subject within the same generation.
Consume a nonce only on an authenticated, structurally valid observation, or
when its deadline expires. Persist observation state in production; the lab
uses memory within one Verifier instance and explicitly tests rollback.

Requirement V-04: apply deployment policy to health, seed snapshot and reseed
distance. Default eligibility requirement is zero. Source report/certification
metadata cannot independently establish source honesty or compliance. The
demo's default maximum reseed distance is 1024 delivered samples, purely a test
policy. A zero bitmap is accepted unless an explicitly selected external
policy requires bits.

`integration/policy.json` implements the named laboratory policy, including
allowed reported source profiles/configurations and topologies. It is loaded
from verifier configuration, never chosen by the evidence sender. Passing its
profile allowlist authenticates an allowed report; substituted hardware that
lies about the same profile can still pass. The package is local lab
configuration; distribution/signing of a production Quside endorsement package
is an integration task.

Requirement R-01: secret release MUST consume an authenticated, audience- and
request-bound Attestation Result. The lab directly calls the local Verifier
and passes its Result object to the RP, then uses a libsodium sealed box to
encrypt to the accepted key. A distributed deployment must protect that result
handoff; serializing the boolean `accepted` alone is insufficient.

### 6.4 Continuous evidence

Source checkpointing is platform-only and independent of transaction restart.
Checkpoint sequence starts at one in each boot epoch. The Verifier records
authenticated, valid observations even when health policy rejects them, so a
bad interval cannot vanish when the next interval recovers. Missing sequence
numbers reject the affected observation. Silence is detected by an external
deadline (60 seconds in the lab's controllable clock).

A source verdict from an older boot is not valid for a newly observed boot.
Production policy must explicitly define recovery after a health event or gap;
the lab accepts the next healthy contiguous interval. This does not erase the
previous failure record. Keygen approval and continuous-monitoring approval
are separate inputs; a deployment requiring both must explicitly combine them.

## 7. Code and repositories: build now, port later

### 7.0 Implementation decision: use a real TSM, retain the ISA oracle

**Preferred integration target: extend Salus, rather than develop the Python
TSM into a product.** CoVE is an architecture/interface specification, not a
single executable codebase. Salus is an implementation candidate with actual
guest/host boundaries, SBI dispatch and attestation code. Compatibility must
be established against pinned CoVE and Salus revisions; the names alone do
not establish current-draft conformance.

The pinned Salus README documents `bazel build //:salus-all` and
`scripts/run_tellus.sh` on QEMU. `tellus` is a host-side test VM and `guestvm`
is a confidential test guest. Start with those workloads rather than a full
Linux distribution. Linux guest integration requires additional kernel/build
work, which is unnecessary to demonstrate the first attestation flow.

| Stage | Actual execution | Acceptance boundary |
|---|---|---|
| Existing ISA/protocol oracle | Spike + RV64 C collector + host TSM/DICE models | Already runs; establishes vectors and protocol behavior, not CoVE isolation. |
| Real Salus baseline | Salus + tellus + guestvm on pinned QEMU 10.0.0 | Built and boot-tested on 17 September with build-only portability fixes; upstream guest attestation test passes. No ZKee claims or remote chain verification yet. |
| Real diagnostic integration | Salus + tellus + guestvm on QEMU with the pinned ZKee model behind real decoded instructions | Implemented in section 7.5: signed diagnostic transcript, independent signature/binding checks, negative cases. Not guest keygen or a production chain. |
| Optional Spike-hosted Salus target | Salus port to a supported Spike platform/boot/device configuration | Separate enablement effort; `pk` cannot substitute for this. Feasibility and boot support must be demonstrated before promising it. |
| Production target | Qualified source + RTL + platform firmware + real TSM/key service | Hardware/platform assurance and production operational controls still required. |

The real-integration simulator now uses a QEMU instruction adapter tested
against Spike vectors and the independent Python model. A Salus-on-Spike port
remains separate work. Neither requires waiting for RTL. Merely linking Salus functions into
the Python lab would not test the actual privilege, guest-memory or scheduling
boundaries. The QEMU integration is a separate test target; the existing Spike
demo remains available unchanged.

### 7.0.1 Changes across the entire stack

"Modify the TSM" is only one work package. The following is the integration
bill of materials; new modules are proposals, not existing upstream APIs.

| Component / owner | Required change | Existing starting point | Completion evidence |
|---|---|---|---|
| Simulator / ISA engineer | Implement four instructions, domain sideband, capture/interval/reseed state in chosen full-system simulator | Pinned ZKee `spike/zkre_ext.cc`; port into QEMU after inspecting that decoder/CPU-state tree | Identical bank/binding vectors; illegal-access, reset and fault tests. Exact QEMU files must be pinned/reviewed before coding, not guessed here. |
| Trusted boot / platform engineer | Measure collector/configuration, provision root chain, expose protected boot epoch and domain control | Platform firmware/OpenSBI and selected root-of-trust port | Untrusted host cannot select domains or reset epochs; verified boot/reference-measurement changes. |
| Salus domain manager | Allocate/enter/zeroize slots; handle scheduling, interrupts, concurrency and migration abort | `src/vm.rs` and the selected platform's entry/exit code | Two guests cannot access each other's evidence; preemption does not reassign the subject. |
| Salus evidence provider | Own BEGIN, retain challenge, collect bank, serialize signed claim, propagate errors | `src/vm.rs`, `src/umode.rs`, `u-mode-api/`, `u-mode/src/cert.rs` | Real SBI request produces independently verifiable evidence; guest-buffer substitution fails. |
| Guest SBI library / measured consumer | Add negotiated BEGIN/ABORT wrappers, sample/keygen path, local binding verification and protected result association | Salus `sbi-rs` submodule; `test-workloads/src/bin/guestvm.rs` | Key came through the measured consumer path; missing/false local-check result cannot be asserted by an arbitrary guest caller. |
| Guest attestation client | Orchestrate challenge, operation, key and evidence transport | First implement in `guestvm`; later port into guest service/library | Request correlation and timeout work end to end. Relay cannot change claims. |
| DICE identity/signing adapter | Preserve CDI derivation; bind fresh runtime claims into existing signed evidence; select identity/algorithm and protected key access | Salus `attestation/src/manager.rs`, `u-mode/src/cert.rs`; optional DPE backend | Verifier checks actual chain and covered nonce/bank/key. No need to alter DICE derivation merely to add an entropy claim. |
| Platform monitoring service | Periodic/alarm capture, protected source identity, queue/log, retry/backpressure and deadlines | New trusted scheduler calling the same collector; not guest-owned | Missing reports and restart are detected; one guest cannot clear another's source history. |
| Quside / platform reference-data providers | Publish authenticated source interpretation, calibration applicability, supported measurements and revocation information | New versioned endorsement/reference-data package | Verifier rejects unauthenticated, expired or mismatched required data. No ISA certification floor. |
| Remote Verifier | Add ZKee decoder/appraiser, private/public binding modes, persistent per-device replay/history, evidence-profile adapter and authenticated results | Current lab `bank.py`, `verifier.py`, `wire.py`; later integrate chosen service | Real Salus output is accepted/rejected by independent policy, including health, identity and replay failures. |
| Relying Party / application owner | Verify results, bind audience/request/key, authorize release/admission, handle faults and expiry | Lab `release_secret`; new broker/service adapter | No release on stale/wrong-key/wrong-audience/unknown-quality result; approved guest decrypts the released secret. |

The Verifier and Relying Party may share a process, as in the lab, or be separate
services. This changes transport requirements, not their responsibilities.
The untrusted VMM may require call/device plumbing, but must not become the
authority for hardware provenance or quality verdicts.

### 7.0.2 What changes in DICE, and what does not?

DICE is not a package that automatically gains a ZKee driver. For the first
real Salus prototype, reuse its identity/attestation infrastructure and extend
the evidence encoder and protected collector-to-signer handoff. Measure the
new collector/consumer code and update authorized reference values. **Do not
redesign CDI derivation or derive identity from live entropy-health reports.**

An external DPE is optional for this first prototype. If selected, add a signing
adapter, provisioning, context/algorithm mapping and lifecycle tests; only
modify DPE internals if that implementation lacks the needed protected
operation. Caliptra is a candidate, not a mandatory new dependency. Exporting
keys to the TSM as a convenience would change the trust boundary and is not
the intended protected-signing integration.

### 7.0.3 Ordered real-code milestones

1. Boot pinned Salus/tellus/guestvm with documented QEMU setup. Any build-only
   host portability fixes must be recorded separately from functional changes.
   Capture and independently validate its existing attestation output first.
2. Pin the QEMU revision, inspect its CPU/decoder/privilege code, then port ZKee
   state and instruction semantics. Compare positive and fault vectors to
   Spike before adding any signing integration.
3. Implement guest BEGIN/consume/GET_EVIDENCE and trusted Salus domain/collector
   hooks. Keep ordinary non-ZKee evidence requests working. Test malformed
   pointers/lengths, busy/release failures and two-guest subject isolation.
4. Extend the existing evidence format and remote decoder together. Reuse the
   identity chain; verify every byte of the bank and request/key association is
   signed. Do not silently replace the real format with the lab's private one.
5. Add the measured keygen consumer, appraisal module and broker result path.
   Demonstrate an actual guest receiving a secret only after remote approval.
6. Add trusted monitoring, durable history and combined transaction/monitor
   policy. Test bad seed, degradation/recovery, suppressed reports, restart,
   migration abort, concurrent guests and Verifier restart.

The implemented Python lab remains a regression oracle during these stages.
The diagnostic slice in section 7.5 now exercises parts of milestones 1–4.
It does not complete their production identity, domain or request-transport
requirements. Milestones 5–6 remain future work in real Salus.

### 7.1 Working example in this repository

```sh
git clone <your-authorized-ZKee-repository-url> zkae
cd zkae
git checkout <the-reviewed-integration-branch-or-commit>
git fetch origin 1480c5f0b16eba1f0709bec42279c6b2825e95f9
python3 -m venv .venv
.venv/bin/python -m pip install -r integration/requirements.txt
make -C integration demo
make -C integration test
```

The authorized repository is `https://github.com/joseramasa/zkae.git`; the
integration baseline was published on `arch/security-architecture-review` at
`7c1b8ea`. Access uses the Quside account. Select the reviewed revision when
reproducing; new local work is not automatically pushed by these commands.

Required tooling: RV64 GNU compiler, Spike with extension headers, RV64
riscv-pk, host C++ compiler, libsodium, and the pinned Python dependencies.
See [integration/README.md](../integration/README.md) for paths and Linux
overrides. Source repositories are:

- `https://github.com/riscv-software-src/riscv-isa-sim`
- `https://github.com/riscv-software-src/riscv-pk`
- `https://github.com/riscv-collab/riscv-gnu-toolchain`
- `https://github.com/jedisct1/libsodium`

| Local file | Implemented function / engineering reuse |
|---|---|
| `integration/prepare_baseline.py` | Extract exact simulator revision and hash input files; no branch mutation. |
| `integration/zkre_io.h` | RV64 `.insn` wrappers with compiler memory barriers. |
| `integration/collector.c` | Bounded transaction control and direct immutable-bank collection; port the collector core into trusted firmware. |
| `integration/spike_backend.py` | Own Spike process and trusted transport; replace with a platform driver in production. |
| `integration/attester.py` | Model TSM state, local consumer check, keygen and layered DICE identity; replace protected identity/keygen boundaries with platform implementations. |
| `integration/wire.py` | Strict canonical COSE lab framing; replace private claim schema with agreed CoVE/EAT profile. |
| `integration/bank.py` | Independent bank decoder and accumulator implementation; retain byte-exact vectors when translating to Rust/C. |
| `integration/verifier.py` | Challenge registry, chain checks, policy, replay history and RP secret-release demonstration. |
| `integration/policy.json` | External laboratory appraisal policy; source profile/configuration allowlists and no default eligibility floor. |
| `integration/demo.py` | End-to-end use cases and public output artifacts. |
| `integration/tests/test_integration.py` | ISA/model equivalence and adversarial integration tests. |

### 7.2 CoVE specification and Salus TSM port

The specification repository is documentation, not executable TSM code:

```sh
git clone https://github.com/riscv-non-isa/riscv-ap-tee
git -C riscv-ap-tee checkout fdf19ca9781497016b6b7705b54867873449e57b
git clone https://github.com/rivosinc/salus
git -C salus checkout 27b8d1dbeec96cbcac929c7875a21ec0af03d1bb
git -C salus submodule update --init --recursive
```

Salus is an inspected candidate port target. Its current attestation path is
not interchangeable with the newer CoVE draft simply because both have a
`GetEvidence` name. Its README runs on QEMU; this lab does not boot Salus under
Spike. A real Salus port needs its own simulator/platform enablement.

| Verified Salus file / symbol | Required port change |
|---|---|
| `src/vm.rs`: per-VM state, `handle_attestation_msg`, `guest_get_evidence` | Add protected per-VM ZKee session/domain ownership; dispatch an experimental BEGIN/ABORT; validate and copy challenge once; collect hardware on GET_EVIDENCE. Never use guest-chosen subject/domain. |
| **`src/vm.rs`: `guest_get_evidence`** | At the inspected revision `_request_data_addr` and `_evidence_format` are ignored. Implement validated request/challenge handling and supported-format rejection before claiming freshness or compatibility. |
| `src/umode.rs`: `UmodeTask::attestation_evidence` | Pass a protected capture and challenge through the trusted U-mode input region alongside measurements, rather than mapping a guest-provided ZKee bank. |
| `u-mode-api/src/cert.rs`: `MeasurementRegisters`; `u-mode-api/src/lib.rs`: request types | Define a bounded versioned evidence input carrying nonce, subject, hardware bank and local-consumer result; specify lengths/alignment and initialization. |
| `u-mode/src/main.rs`: `op_get_evidence`; `u-mode/src/cert.rs`: `get_certificate_sha384` | Encode the fresh challenge and ZKee claim into the signed certificate/EAT profile; include the entire bank; propagate errors. Existing code constructs a DICE TCB-info certificate extension, not our lab CBOR bundle. |
| `attestation/src/manager.rs`: `finalize`, `attestation_current_cdi` | Preserve the measured identity lifecycle. Add static collector measurement/configuration coverage; do not mix runtime entropy/health into CDI roll. |
| `sbi-rs/src/attestation.rs`, `sbi-rs/src/api/attestation.rs` (submodule) | Add private experimental call/argument wrappers in a coordinated fork; no invented standard EID/FID. Reconcile with the COVG draft before upstreaming. |
| `test-workloads/src/bin/guestvm.rs` | Add challenge→BEGIN→entropy use→GET_EVIDENCE workload and wrong-nonce/busy/foreign-domain tests. |
| New proposed `src/legacy_zkre.rs` | Rust instruction wrappers, protected context state and strict collector, translated from the C/Python contracts. Register it in crate/module and BUILD definitions. |

The GET_EVIDENCE code change has the following intended shape (pseudocode;
these ZKee helper names are new, not upstream functions):

```rust
let request = copy_and_validate_request_once(current_vm, guest_request)?;
let session = current_vm.zkae_session.lock();
session.require_nonce_and_subject(&request, current_vm.measured_identity())?;
let capture = zkae::capture_read_validate_release(session.domain())?;
let input = TrustedEvidenceInput::new(request, capture, session.local_result()?);
let evidence = emit_and_sign_supported_profile(input)?;
copy_evidence_to_guest(evidence)?;
```

Domain context entry/exit, interrupt handling and migration hooks require
platform-specific integration beyond the attestation function. The TSM MUST
hold the relevant per-domain lock across logical collection. Active
transactions abort on migration/restore; generation changes prevent stale
state reuse. These must be exercised on the chosen TSM/platform before release.

### 7.3 DPE port

```sh
git clone https://github.com/chipsalliance/caliptra-dpe
git -C caliptra-dpe checkout 0edc92061a031e565d087b4fd4047a28129fbd00
```

Use `dpe/src/commands/derive_context.rs`, `certify_key.rs`, and `sign.rs` as
the context/certification/signing integration points; platform and cryptographic
backends are under `platform/src/` and `crypto/src/`. Their profiles include
P-256/P-384 and optional ML-DSA at this revision; the lab's Ed25519 is not a
drop-in Caliptra algorithm. Select the DPE context, signing label, algorithm
and matching certificate chain together. A bare DPE Sign call does not create
the CoVE layered evidence package automatically.

Keep the ZKee collector outside DPE unless a platform design explicitly places
it there. The protected DPE signs the precisely encoded attestation object;
it must not be exposed to guests as a general signature oracle over arbitrary
purported ZKee banks. Use the upstream documented `cargo xtask` workflows when
testing this port; they are not executed by the Spike lab.

### 7.4 Real Salus baseline and validation boundary

The baseline uses the pinned Salus source and submodules from `upstreams.json`,
Bazel 6.0.0, an RV64 cross-compiler and QEMU 10.0.0 at
`7c949c53e936aa3a658d84ab53bae5cadaa5d59c`. It runs with two simulated harts,
2 GiB guest memory, the upstream AIA/vector settings and no network adapter.
This is a baseline boot, not the ZKee integration stage.

Build prerequisites and platform-specific commands are maintained in the
[integration run guide](../integration/README.md#real-salus-baseline-separate-from-the-spike-demo).
The runner records source/tool/binary hashes, refuses stale build artifacts
and bounds execution with a timeout. Host-toolchain details do not change the
integration architecture or its security claims.

Read `integration/build/salus-build.json` and `salus-boot.json` with their
matching logs. A passing boot report requires normal emulator exit, the
upstream attestation pass marker, guest shutdown and no failure/panic marker.
It explicitly reports `independent_remote_verification = not_performed` and
`zkae_integrated = false`. The observed boot has no usable IOMMU; device
assignment and DMA isolation are not validated. Upstream guest tests generate
and parse a DICE TCB-info certificate. The separate diagnostic target below
adds ZKee-aware independent verification.

### 7.5 Real Salus diagnostic transaction — implemented vertical slice

This is the implemented **diagnostic flow**, not yet the production
key-generation flow.

```mermaid
sequenceDiagram
    participant G as Confidential test guest
    participant T as Salus trusted collector
    participant Z as ZKee model in QEMU
    participant S as Salus certificate signer
    participant V as Independent host verifier

    G->>T: Request evidence with test challenge
    Note over T: Copy challenge once<br/>Derive guest identity internally
    T->>Z: Begin transaction and absorb context
    T->>Z: Read eight test samples
    T->>Z: Capture coherent evidence
    Z-->>T: 224-byte evidence bank
    T->>Z: Release captured bank
    T->>S: Challenge + guest identity + bank + test samples
    S-->>G: Signed certificate
    G->>V: Forward certificate
    Note over V: Check signature and expected challenge<br/>Recompute sample binding<br/>Apply external health policy
    Note over V: Record accept or reject verdict on the host
```

The current test runner records the verdict on the host, without a return
transport into the guest.
Salus consumes and discloses the test samples so the complete diagnostic path
can be checked. The test uses a fixed challenge and a locally enrolled signing
public key. Live challenges, production DICE-chain verification, private guest
key generation/secret delivery and continuous monitoring remain next steps in
real Salus; the latter two already have demonstrations in the Spike/model lab.

This uses the existing GetEvidence dispatch with private format value
`0x5a4b4145`, **not an allocated CoVE format or a new standard SBI FID**.
Ordinary DiceTcbInfo requests retain their existing behavior. Other format
values reject. The new format validates and copies exactly 64 bytes from the
requester's guest address space before collection. A guest cannot submit a
bank, domain selector or subject to the signer. Collection runs synchronously
in HS; QEMU rejects the four instructions from U/VS/VU contexts. The test
guest exercises all four denied opcodes with an exception handler.

The bank uses the per-hart **manager diagnostic slot zero**, generation one.
This is deliberately not per-guest direct entropy delivery: Salus consumes
eight public test samples and binds the manager-derived VM identifier into
the transaction context. No guest application key is created. The sample
count is not an entropy estimate. Interval health is appraised externally;
Salus does not impose an architectural eligibility/certification floor.

| Payload bytes | Private diagnostic encoding |
|---|---|
| 0–7 | ASCII `ZKEESL02` |
| 8–71 | Full 64-byte challenge |
| 72–79 | Manager-derived VM subject, big-endian |
| 80–303 | Exact v5 224-byte captured bank |
| 304–319 | Eight delivered 16-bit test samples, big-endian |
| 320–327 | Reserved zero; verifier rejects nonzero |

Context uses the existing length-delimited encoding: nonce plus the eight-byte
subject as operation ID. RND contexts are `0xcafe0000 + sample_index`. The
existing TCB-info `vendorInfo` OCTET STRING carries the private payload;
no new public OID, EAT schema or DICE derivation is asserted. All bytes are
inside the certificate's signed TBS. The verifier authenticates the signature
before parsing the bank, compares the expected challenge and subject, recomputes
binding, rejects reused challenges and applies health/seed policy.

**Identity boundary:** the runner enrolls a CDI public key from a separate,
trusted local reference boot. Candidate evidence cannot choose this key.
This demonstrates real Salus signing and independent verification, **not** a
validated manufacturer-rooted DICE chain or full PKIX validation. The test CSR
and challenge are public fixed fixtures. Live challenge transport, certificate
endorsements/reference distribution and durable replay state remain required.

#### Reproduction and source map

Follow the [diagnostic run guide](../integration/README.md#zkae-in-real-salus--diagnostic-prototype)
after preparing the baseline in section 7.4.

`prepare.py` creates a separate Salus checkout from the pinned local baseline,
applies exact recorded transformations, and refuses unknown edits. It adds
the QEMU adapter to the existing source tree but builds a separate executable
under `build-legacy-zkre/`; the old baseline binary is retained. Do not rebuild the
old QEMU `build/` directory while its source has these experimental patches.
Validated host prerequisites are listed in the run guide; portability to other
build hosts is not implied. Generated upstream source, logs and binaries stay ignored.

| Tracked integration source | Generated upstream change |
|---|---|
| `legacy_salus_zkre/collector.rs` | Salus `src/legacy_zkre.rs`: direct wrappers and strict capture/release sequence |
| `legacy_salus_zkre/guest.rs` | Additional guest workload: private request and denial/error tests |
| `legacy_salus_zkre/prepare.py` | Exact changes to `src/vm.rs`, `src/umode.rs`, `u-mode-api/src/cert.rs`, `u-mode/src/cert.rs`, module registration and QEMU build/CPU/decoder/reset files |
| `legacy_salus_zkre/qemu_helper.c`, `qemu_translate.c.inc` | RV64 decode and privilege checks; per-hart model invocation |
| Pinned Spike model, extracted by the adapter | Same C++ state machine with a C ABI; cryptographic/model semantics are reused, not independently reimplemented |
| `legacy_salus_zkre/verify.py` | Bounded private DER/payload parser, enrolled-key Ed25519 verification and independent sample binding/appraisal |
| `legacy_salus_zkre/run.py` | Build provenance, separate reference enrollment, fault boots, Spike byte comparison and remote negative controls |

The dedicated QEMU build fails save/restore rather than serializing insecure
state. A reset after engine use disables it until a new emulator process;
there is no protected persistent epoch service. Its source model remains
synthetic. Multi-hart shared sources, per-guest slot allocation, migration,
private guest-key generation, authenticated network transport and continuous
monitoring in real Salus are the next integration gates, not completed work.

## 8. Use cases and acceptance tests

| Use case / requirement | Executable evidence |
|---|---|
| Disclosed transaction, correct binding and full-bank equivalence under matched sample stimulus | `test_spike_binding_matches_independent_python_oracle` |
| Private keygen + proof + encrypted release | `test_private_keygen_encrypted_secret_release` |
| Current healthy after earlier failure | `test_faults_and_explicit_limits` recovery case |
| Bad seed, healthy current report | Same test's topology-4 seed case |
| Reseed replaces a bad seed mid-transaction | Same test's spans-reseed case; rejected conservatively |
| Nonce continuity / cleanup | `test_wrong_finish_nonce_does_not_sign_and_cleans_up` |
| Repeated transactions over an isolated command channel | `test_consecutive_transactions_on_one_spike_instance` |
| Busy, terminal capture, forbidden buffer/selector commands | `test_second_begin_busy_and_capture_terminal` |
| Consumer substitution | `test_local_transcript_substitution_rejected_before_signature` |
| Identity / subject / reference values | `test_cross_subject_rejected`, `test_wrong_root_and_reference_values` |
| Complete signature/descriptor/binding coverage | `test_tampering_and_validly_signed_bad_claims` |
| Continuous degradation, recovery, gap, silence | `test_continuous_health_recovery_gap_and_timeout` |
| Cross-lifecycle boot rollback and challenge expiry | `test_boot_rollback_is_checked_across_lifecycles`, `test_expired_challenge` |
| Strict parsing | `test_malformed_or_duplicate_cbor_fails_closed` |
| No mandatory ISA eligibility floor | zero-bitmap case and explicit external-policy test |
| Known detection limits remain visible | Trojan and lying-reporter cases intentionally accept |

The release handoff must preserve the distinction between these tested
functional properties and the remaining platform work: actual TVM isolation,
multi-hart shared-source arbitration, protected boot epoch, persistent replay
state, DPE key lifecycle, transport security, physical entropy validation and
appropriate source-policy calibration. The lab is a reference and test oracle
for that work; it is not a production attestation service.

## 9. Local validation record

### 9.1 Real Salus baseline — 17 September 2026

| Check | Observed result |
|---|---|
| Salus baseline build | Passed; runtime/attestation source unchanged. |
| Pinned QEMU 10.0.0 RISC-V build | Passed locally; no system-wide installation. |
| Salus/tellus/confidential-guest boot, repeated twice | Passed; normal guest shutdown and emulator exit, no test failure/panic marker. |
| Upstream guest attestation test | Passed; generated and parsed a 963-byte DICE TCB-info certificate and checked its runtime measurement flow. |
| Other observed guest tests | Memory sharing, vectors, emulated MMIO, interrupts and huge pages passed. |
| IOMMU availability | Probe failed; no usable IOMMU. Device-assignment/DMA isolation not validated. |
| Independent remote attestation verification | Not performed. |
| ZKee integration in real Salus/QEMU | Not implemented yet. |
| Updated `make -C integration test` | 39 tests passed: 31 existing integration cases plus eight baseline-runner checks. |

Reproduction and artifact locations are in section 7.4. The new runner tests
check outcome classification, missing/failed/timed-out boot handling and the
explicit IOMMU limitation; they are not additional hardware-isolation tests.

This baseline record remains unchanged. Section 9.3 records the later,
separately built diagnostic integration; baseline boot alone is not its proof.

### 9.2 Spike/model laboratory — 16 September 2026

16 September 2026. These results cover the existing
Spike laboratory, not the later real Salus diagnostic integration.

| Check | Observed result |
|---|---|
| `make -C integration all` | RV64 collector and pinned extension build; C uses `-Wall -Wextra -Werror`. |
| `make -C integration test` | 31 tests passed. |
| Full-bank oracle test, rerun after extending its comparison | All 216 captured bytes matched the independent model under identical sample stimulus. |
| `.venv/bin/python -m pytest -q mini-zkre` | Existing checkout's 88 tests passed. |
| `make -C integration demo` | All 13 expected verdicts matched; encrypted-secret round trip passed. |
| Repeated-session regression | Twelve transactions on one Spike instance passed over the private FIFO. |

Generated `integration/build/baseline.json` records source hashes;
`integration/build/results.json` records public root/reference values and
scenario outcomes. Regenerate after implementation changes. These generated
files are ignored by Git. Documentation-only consolidation does not imply a
new Salus, network-service or calibrated quality-appraisal test run.

Findings retained: latest-only reseed snapshots require conservative
cross-reseed rejection; Spike console input must be separate from collector
commands; lying reports and substituted predictable output can still pass;
eligibility requirements belong to external policy. Production gates remain
real isolation, protected epoch/key lifecycle, multi-hart arbitration, durable
state, authenticated service transport and source-specific physical assurance.

### 9.3 Real Salus diagnostic integration — 17 September 2026

The dedicated `legacy-salus-zkre` build executes real Salus and guest code; no Python
TSM or host-side signer substitutes for Salus in this path.

| Check | Observed result |
|---|---|
| QEMU and Salus experimental builds | Passed; original Salus baseline preserved. |
| Ordinary guest attestation and existing guest workloads | Continue to pass. |
| Direct guest RND/EST/INFO/CTRL | All four trap as illegal instructions; test handler verifies the cause. |
| Unsupported format / inaccessible nonce pointer | Rejected through real SBI entry path. |
| Healthy diagnostic transaction | Salus certificate signature, nonce, subject, all bank bytes and recomputed sample binding verify externally. |
| Failure then recovery | Rejected on sticky transaction health despite recovered current health. |
| Bad seed followed by healthy reporting | Rejected on frozen seed snapshot. |
| Lying reporter / post-conditioner Trojan | Intentionally accepted, preserving the documented detection limits. |
| QEMU vs Spike | Exact bank and sample equality in all five scenarios. |
| Independent Python model | Exact healthy bank equality using identical delivered samples. |
| Wrong nonce, issuer, subject, changed signature, replay | Rejected by the independent diagnostic verifier. |
| Strict DER/private-payload verifier tests | 18 unit tests pass, including authentically signed malformed claims. |
| Full integration test suite after these changes | 57 passed; existing checkout reference-model suite also passes all 88 tests. |

The first bad-seed regression caught an omitted reset callback in the QEMU
adapter; the adapter now runs the same initialization/reset semantics as Spike.
No production root chain, live challenge transport, per-guest hardware domain,
multi-hart shared-source arbitration or guest secret-key generation is claimed.
The two-hart upstream workload still reports no usable IOMMU. Reset disables
the diagnostic engine after use; save/restore is rejected in the dedicated
QEMU build. Those safeguards are not an implementation of secure migration.

Generated reports and public diagnostic certificates are under
`integration/build/legacy-salus-zkre-*`; they remain ignored by Git.

### 9.4 ZKee v5 update — 29 September 2026

Validated locally on the existing Apple Silicon build:

- 91 integration tests passed, including 34 new v5 tests; four additional
  zero-delivery/capability checkpoint tests passed after their addition
  (95 integration tests total).
- All 88 legacy reference-model tests passed after the naming update.
- The existing Spike/model demo matched all 13 verdicts and completed the
  encrypted secret-release round trip.
- The rebuilt real Salus/QEMU diagnostic matched all seven expected scenario
  verdicts in the run guide. All seven banks and sample transcripts matched
  Spike; the healthy bank matched the independent Python oracle.
- The Salus runner also passed signature/key/nonce/subject/replay negatives,
  ordinary attestation, invalid-pointer/format checks and all four guest opcode
  denials. The signed current bank is 224 bytes.

This record reports local execution, not remote CI or deployment. Remote GitHub
access returned Repository not found, so remote freshness and publication could
not be verified. Build/source hashes and detailed results remain in the existing
ignored `integration/build/` artifacts; rerun the documented commands to reproduce.

## 10. Sources

- [IETF RFC 9334 — RATS](https://www.rfc-editor.org/rfc/rfc9334.html)
- [IETF RFC 9052 — COSE](https://www.rfc-editor.org/rfc/rfc9052.html)
- [IETF RFC 9711 — EAT](https://www.rfc-editor.org/rfc/rfc9711.html)
- [TCG DICE Attestation Architecture](https://trustedcomputinggroup.org/resource/dice-attestation-architecture/)
- [CoVE attestation at the pinned revision](https://github.com/riscv-non-isa/riscv-ap-tee/blob/fdf19ca9781497016b6b7705b54867873449e57b/src/attestation.adoc)
- [CoVE SBI at the pinned revision](https://github.com/riscv-non-isa/riscv-ap-tee/blob/fdf19ca9781497016b6b7705b54867873449e57b/src/sbi_cove.adoc)
- [Salus VM evidence handler](https://github.com/rivosinc/salus/blob/27b8d1dbeec96cbcac929c7875a21ec0af03d1bb/src/vm.rs)
- [Salus build, QEMU boot and guest test workloads](https://github.com/rivosinc/salus/blob/27b8d1dbeec96cbcac929c7875a21ec0af03d1bb/README.md)
- [Salus trusted U-mode handoff](https://github.com/rivosinc/salus/blob/27b8d1dbeec96cbcac929c7875a21ec0af03d1bb/src/umode.rs)
- [Salus certificate encoding](https://github.com/rivosinc/salus/blob/27b8d1dbeec96cbcac929c7875a21ec0af03d1bb/u-mode/src/cert.rs)
- [Salus attestation manager](https://github.com/rivosinc/salus/blob/27b8d1dbeec96cbcac929c7875a21ec0af03d1bb/attestation/src/manager.rs)
- [Caliptra DPE Sign implementation](https://github.com/chipsalliance/caliptra-dpe/blob/0edc92061a031e565d087b4fd4047a28129fbd00/dpe/src/commands/sign.rs)
