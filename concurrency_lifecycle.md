# Concurrency and platform lifecycle rules

These rules are normative for a profile claiming isolated transaction evidence
or continuous source evidence.

## Harts, interrupts and scheduling

- Source sample, measurement, capture and checkpoint counters are source-wide
  atomic counters. Successful operations have one total order across harts.
- A transaction domain has an exclusive hart lease from `TXN_SEAL` until
  transaction capture, abort or reset. It is not executed concurrently on a
  second hart and its accumulator is never copied between harts.
- An interrupt or exception does not implicitly clear or change a transaction.
  A handler in the interrupted domain must not execute `zkae.rnd` or transaction
  control unless its samples intentionally belong to that transaction.
- A trusted context switch atomically changes the effective domain. Returning
  to the original domain resumes hardware-resident state. No scheduler image
  contains ZKee transaction state.
- Each hart has one immutable capture latch. Capture while it is occupied
  returns `CAPTURE_BUSY`; it cannot replace or merge the frozen bank. Trusted
  collection serializes capture, read, sign and release.
- Contention is denial of service, not successful evidence substitution.
  Timeouts and scheduling fairness are platform policy.

The Spike prototype is functional and single-hart. It implements the busy
latch rule but does not validate hardware atomicity or interconnect ordering;
those require an RTL multi-hart implementation.

## Reset and power state

`boot_id` identifies a platform-attestation boot epoch and is non-zero and
rollback protected. The platform root of trust supplies it; ZKee does not
derive persistence from an ordinary writable counter.

| Event | Required result |
|---|---|
| Transaction abort | erase transaction state; emit no transaction evidence |
| Hart reset | erase that hart's transactions and capture latch; advance the epoch unless the platform proves the attestation epoch continued |
| Warm reset | erase all transactions and captures; advance `boot_id` |
| Cold boot or power loss | erase volatile state; advance `boot_id` |
| Suspend retaining the epoch | release captures; abort active transactions; checkpoint the source before and after suspend |
| Hibernate or snapshot restore | new boot epoch and new domain generation |
| Firmware rollback | report through platform security-version policy; never roll back `boot_id` or verifier state |

A verifier rejects an epoch not strictly newer than its high-water state. If a
platform cannot provide a rollback-protected epoch, it needs a verifier-held
freshness protocol with equivalent anti-replay protection and must not claim
autonomous cross-boot replay protection.

## Migration

Active transaction state, captured banks and continuous interval state are not
migratable. Before live migration the source TSM completes and signs the
transaction or aborts and erases it. The destination uses its own platform
identity, source evidence, boot epoch, freshly allocated domain generation and
a new verifier challenge. Source entropy is never relabelled as destination
entropy.

Rollback or cloning creates a new attestation instance and domain generation.
Continuity, when required, is established by an explicit migration attestation
protocol above ZKee; the scalar extension alone makes no continuity claim.
