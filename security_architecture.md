# ZKee security architecture

This document defines the security architecture that the ZKee ISA mechanism,
evidence profile, platform attester and relying party implement together. The
instruction encoding remains deliberately small; the state and lifecycle rules
below are security requirements, not implementation advice.

## 1. Security objective

ZKee exposes an integrated entropy source's runtime account of itself, binds
that account to entropy consumption where a transaction requires it, and feeds
the result into an existing platform-attestation chain. It does not prove the
physical truth of a source report, min-entropy or unpredictability.

The protected asset is the operation that depends on entropy, such as key or
DRBG-seed generation. A relying party appraises evidence for that operation;
the ISA does not contain acceptance policy.

## 2. Evidence lifecycles

The architecture has three lifecycles with different scope and state.

| Lifecycle | Scope | Question answered |
|---|---|---|
| Boot | Physical source and platform | What did the source report when this boot epoch began? |
| Transaction | Security domain and operation | What ordered samples and contexts were consumed by this operation? |
| Continuous | Physical source | How has the source behaved during this runtime interval? |

Boot evidence initializes a monitoring epoch. Continuous evidence consists of
repeated checkpoints within that epoch; evidence captured only once at boot is
not continuous evidence. Transaction evidence brackets restart, consumption
and capture for one operation.

Transaction capture is terminal: after the immutable bank is created, further
entropy delivery for that domain requires a new transaction begin, context
absorption and seal. This prevents evidence from being silently extended after
the operation it appraises has closed.

## 3. Two classes of architectural state

One restartable accumulator cannot correctly serve transaction binding and
continuous monitoring. Transaction isolation requires restart; continuous
history must survive transaction restarts. The architecture therefore defines
two logical state classes.

### 3.1 Transaction state

`A_txn[domain]` is a 128-bit, hardware-selected, non-software-writable
accumulator for a security domain. Each successful entropy return folds the
ordered caller context and delivered sample. A consumer independently
recomputes it, and transaction evidence is invalid unless the verifier requires
and compares that recomputation.

The normative construction must define its algorithm, initial value, domain
separation, byte order, truncation, failed-draw behavior and full-nonce-to-
context mapping. A vendor-private conditioning function is insufficient for an
interoperable consumer check.

### 3.2 Continuous state

Continuous state is source-scoped and is not reset by transaction consumers.
It records a discrete interval between source checkpoints using monotonic or
sticky values, including at
least:

- checkpoint and sample sequence numbers;
- sticky health failures and cumulative alarm count;
- the worst reported entropy estimate and confidence in the interval;
- extrema for profile-defined physical measurements;
- configuration-change and measurement-generation counters;
- calibration state or age where the source profile defines it.

A source capture freezes the completed interval and then resets only the live
interval summary. It does not reset the boot epoch, source-sample sequence,
measurement generation or checkpoint sequence. Therefore omitting a signed
checkpoint creates a detectable sequence gap rather than erasing the interval.

A source-wide rolling digest may bind all samples delivered during the
interval, but it does not replace measurement history. Detailed history and
trend analysis belong to the authenticated collector or remote verifier.

## 4. Coherent evidence capture

An evidence object must represent one captured generation. Independent reads
of live registers are not a snapshot: a draw, measurement update or domain
switch can otherwise tear the accumulator or combine fields from different
times.

The ISA mechanism must therefore provide either an immutable captured bank or
an equivalent generation protocol. A collector must be able to:

1. initiate capture for a specified lifecycle and current security domain;
2. obtain a capture generation identifier;
3. read every advertised evidence word from that generation;
4. verify that the generation did not change before signing it.

Capture atomically records the selected transaction binding, freshness range,
source measurement generation, source/profile identity, configuration, boot
epoch and relevant continuous interval state. This prevents an attester from
accidentally combining an accumulator from one generation with metrics from
another. It does not make dishonest sensors truthful.

For transaction evidence the useful freshness range is the first and last
successful draw in the operation, rather than only a device-global counter at
capture time.

### Trusted collection path

The platform signature is meaningful only if the signer obtains the captured
words through a trusted path. A DICE or CoVE signing service must not accept a
caller-provided evidence buffer or lifecycle label. Its measured firmware or
security monitor must own one indivisible operation:

1. select the caller's hardware-assigned security domain;
2. request the transaction or source capture in hardware;
3. read the complete advertised captured bank directly;
4. validate its format, hardware lifecycle, capture generation, boot epoch and
   measurement generation;
5. derive the attestation subject from the active measured execution context;
6. sign the exact canonical words together with the request nonce,
   hardware-derived lifecycle and length-delimited subject identity; and
7. release the captured bank.

Untrusted software may request this operation and receive the resulting quote,
but cannot provide or rewrite anything inside the signed region. The signing
entry point and register collection loop belong to the platform-attestation
TCB. A general-purpose kernel may expose unsigned diagnostic evidence, but it
is not the trusted collector unless it is itself measured into that TCB.

The caller never supplies evidence, lifecycle, domain, generation or subject
fields. `attestation_interface.md` specifies the full contract and failure
behavior.

The immutable bank removes collection-time torn reads; comparing the generation
returned by `CAPTURE` with the generation inside the bank detects substitution
or an incorrect bank selection. Access control and domain selection remain a
privileged-platform responsibility. This protocol prevents software
substitution; it does not make a dishonest hardware reporting path truthful.

## 5. Instant transaction evidence

The transaction sequence is:

1. allocate or select the caller's hardware security domain;
2. restart `A_txn` and bind a domain-separated digest of the verifier nonce and
   operation identifier;
3. consume entropy, updating `A_txn` on each successful delivered sample;
4. atomically capture the transaction and source evidence;
5. have the consumer recompute `A_txn` and the platform attester sign the
   captured generation;
6. have the relying party verify identity, challenge, replay state, binding and
   policy.

The binding establishes the ordered sample sequence. Measurement-generation
and sticky interval fields establish which source report accompanied the
capture. Neither establishes the physical truth of that report.

## 6. Continuous evidence and degradation

Continuous evidence is a sequence of authenticated runtime checkpoints, not a
single boot measurement. Checkpoints may be triggered by elapsed time, sample
count, health alarm, threshold crossing, configuration change, calibration
expiry, sensitive operation or relying-party challenge.

The platform attester signs each checkpoint. A verifier retains checkpoints
across boot epochs and evaluates trends, gaps and suspicious resets. Policies
for warning, quarantine, recalibration or fail-closed behavior remain outside
the ISA.

Reboot starts a new source-monitoring epoch; it does not erase previously
accepted history at the verifier. A platform that cannot preserve or export
checkpoint history cannot claim continuous monitoring across reboots.

`boot_id` is a non-zero, rollback-protected monotonic boot epoch for a given
platform identity. Source checkpoint numbering starts at one in each new boot.
A relying party sets a maximum permitted checkpoint-sequence gap; a later
checkpoint exposing a larger gap is rejected. Suppression remains detectable
only when the next checkpoint or an external delivery deadline is observed, so
wall-clock delivery deadlines remain relying-party policy rather than an ISA
claim.

Security generations and sequence counters never wrap. Exhaustion makes the
affected operation fail closed and requires trusted reprovisioning or platform
retirement; zero is reserved as invalid evidence state.

## 7. Virtualization

Physical-source boot and continuous evidence are platform-scoped. They are
collected once per source and conveyed to guests through the authenticated
CoVE or platform-attestation path. They are not duplicated as guest-owned
physical measurements.

Transaction state is security-domain-scoped. A shared per-hart accumulator is
fail-closed but permits cross-guest denial of service. A virtualization profile
therefore provides hardware-selected accumulator domains where guest isolation
is required.

Ordinary consumers may begin, absorb, seal, draw, capture and read only the
transaction state of their already-selected effective domain. Source capture
is restricted to the platform-attestation or TEE TCB because it closes and
resets a source-wide continuous interval. Domain allocation, entry,
destruction and reassignment are likewise TCB-only operations outside the four
ZKee instructions.

The domain identifier is not guest-writable. Hardware or a trusted security
monitor binds it to the current confidential-execution context. Captured
transaction evidence carries the domain identifier and a domain-generation
counter, and the platform Attesting Environment binds those values to the
attested TVM or workload subject. A
hypervisor may schedule execution but cannot read, write, save or restore
accumulator contents.

Domain entry installs an opaque `(slot, generation)` capability atomically with
entry to the isolated execution context. It is not derived from an ASID, VMID,
process identifier or guest-controlled CSR. If no isolated slot is available,
allocation fails rather than silently sharing state. On a CoVE platform these
operations belong to the TEE Security Manager or equivalent measured
component; the untrusted host only forwards requests and schedules execution.

Domain destruction or reassignment erases its transaction state and increments
its generation. Snapshot restore creates a new generation and requires a new
challenge and transaction. An active entropy transaction does not migrate.

Interrupt, multi-hart, reset, suspend, rollback and migration rules are
normatively specified in `concurrency_lifecycle.md`.

During live migration, the source platform finishes or aborts the transaction
and emits final evidence. The destination allocates a new domain generation,
restarts transaction state and captures evidence under the destination source
and boot epoch. Entropy consumed on the source platform remains associated with
that platform; it is never relabelled as destination entropy.

## 8. Appraisal invariants

A verifier accepts transaction evidence only when all of the following hold:

- the platform or confidential-domain identity is authenticated;
- the signed nonce equals the expected challenge;
- the boot, domain, capture and transaction generations satisfy replay policy;
- the consumer-computed transaction binding is present and matches;
- the captured evidence is internally coherent;
- the source checkpoint is recent enough for policy;
- source profile, configuration, health and continuous-state reports satisfy
  policy.

Boot or continuous evidence may omit a consumer transaction binding, but its
lifecycle, capture generation and source scope remain authenticated.

## 9. ISA/profile boundary

The ISA fixes capture coherence, lifecycle selection, binding semantics,
security-domain isolation and the architectural fields needed to verify them.
Profiles define measurement schemas, scales, continuous interval summaries and
vendor-specific evidence. COSE/EAT serialization and DICE/CoVE integration
remain above the ISA; no ZKee instruction emits CBOR or signs a claim set.

The executable architecture profile implements `zkae.ctrl`, a 24-word captured
bank, capture and measurement generations, transaction freshness ranges,
domain identity/generation, transaction interval extrema and source-wide
continuous state. Its tests cover full-nonce absorption, torn-read resistance,
degradation followed by recovery, terminal capture, checkpoint suppression,
reboot rollback, multi-domain interleaving, replay, migration, snapshot restore,
domain reuse, lifecycle mislabelling, signature coverage and counter exhaustion.
The Spike prototype implements the same four-instruction state machine and
executes transaction and source captures through compiled RISC-V code. An RTL
prototype remains necessary for implementation-cost evidence.
