# ZKee — what is actually being attested?

ZKee is an **evidence interface**, not an attestation architecture. It exposes
what an entropy source is and what it reports about itself. Binding that to a
device identity and signing it belongs to DICE, one layer up.

That decomposition decides everything below. Every row is executable:
`python demo.py -v`.

---

## 1. The claim set, and who establishes each claim

| # | Claim | Established by | Rests on |
|---|-------|----------------|----------|
| **C1** | **Origin.** The evidence came from device *D*. | **DICE** | Platform identity key is device-unique and non-extractable. Not a ZKee property |
| **C2** | **Evidence freshness.** The signed evidence object answers *this* challenge and has not previously been accepted for this device/domain. | **Platform Attester + ZKee + verifier state** | A protected platform attestation key signs the nonce; `zkae.ctrl` absorbs the full challenge and ZKee supplies boot, domain, capture and checkpoint generations; the verifier retains high-water marks. This freshens the binding, not a dishonest measurement |
| **C3** | **Transaction binding.** The accumulator covers the full transaction context and ordered contexts and samples the consumer received. | **ZKee + consumer verification** | The consumer recomputes the normative domain-separated construction and the verifier requires and compares it. Sticky transaction extrema cover the sampling interval, but remain source reports |
| **C4** | **Configuration report.** The source reports design *P* and configuration *Q*. | **ZKee, as a report** | `INFO_PROFILE` holds values the source *asserts* about itself. Nothing outside the entropy subsystem measures them |
| **C5** | **Reported health.** Health tests and sensors read *X*. | **ZKee, as a report** | Sensor and health-engine integrity. The evidence proves the source *said* this |
| **C6** | **Min-entropy.** The delivered bits carry ≥ *h* bits/bit. | **Not established by this architecture** | The reported estimate characterises the source. C3 associates that report with specific bits; it does not make the estimate true |
| **C7** | **Unpredictability.** The adversary cannot predict the bits. | **Not established by this architecture** | An output-reporting interface cannot establish that no adversary already knows the output |

C1–C3 are conditional guarantees when their stated verification and state
requirements hold. C4 and C5 are authenticated *reports*. C6 and C7 are
explicit non-goals of this architecture.

**C3 is the claim that makes the rest worth having for transaction evidence.** Without it, a healthy
report and a stream of bits are two unrelated facts. With it, the report is
carried alongside a binding over *your* entropy. The verifier therefore rejects
transaction evidence when the consumer's independently computed binding is absent.

## 2. The adversary set

| # | Scenario | Verdict | Caught by |
|---|----------|---------|-----------|
| 1 | Healthy source, fresh challenge | ACCEPT | — |
| 2 | Active frequency injection, sensors honest | REJECT | **ZKee** — policy on the reported metrics |
| 3 | Replay of an accepted quote | REJECT | ZKee + DICE — freshness counter and boot epoch |
| 4 | Cloned device presenting its own identity | REJECT | **DICE** — never ZKee's job |
| 5 | TRNG IP substituted inside a genuine device | **ACCEPT** | nobody |
| 6 | Post-conditioner Trojan | **ACCEPT** | nobody |
| 7 | Same injection, but the reporting path lies | **ACCEPT** | nobody |

Three rejections, and **only one of them is ZKee's**. That ratio is the honest
picture of an evidence interface, and it is the same list Suresh drew
independently: substitution, Trojans, counterfeits and a compromised root of
trust are things this layer cannot detect.

Two pairs are worth reading together:

- **Scenarios 2 and 7** deliver byte-identical entropy and produce identical
  binding digests. They differ in six bytes: four of `EST_QUALITY`, and the
  oscillator deviation in `EST_PHYSICAL` --- 24000 ppm against 12. They get
  opposite verdicts. That difference *is* the C5 assumption.
- **Scenarios 1 and 5** produce byte-identical evidence — same profile id,
  same config digest, same metrics — from physically different sources. The
  profile is a value the source reports, not a measurement anyone takes of it.

## 2b. Scope of the accumulator

"Per-hart, per-process, per-VM, or per security domain?" is not answerable in
prose, because two of the candidate answers end in an accepted forgery. Each one
is a scenario.

| # | Scenario | Verdict | What it settles |
|---|----------|---------|-----------------|
| 8 | Two contexts sharing one accumulator | REJECT | Interference is **fail-closed**, not exploitable |
| 9 | Same interleaving, two security domains | ACCEPT | The escalation, and what it costs |
| 10 | Software-writable accumulator, restored across a switch | **ACCEPT** | Why there is no write path |
| 11 | Nonce-fresh evidence, stale measurement | **ACCEPT** | What a nonce does *not* freshen |

Scenario 8's rejection is counted separately from the adversary set on purpose.
Failing closed on benign interference is not the same achievement as detecting
an attacker, and folding the two together would inflate the claim.

**The baseline answer is per-hart; the isolated profile is per hardware-selected
security domain. Both are not software-writable.** A register software can write is a register software can
forge, which is scenario 10: bits drawn from a source failing every health test,
metrics genuinely read after it recovered, and a binding that matches because
software supplied it. So the accumulator cannot be saved and restored, and
therefore cannot be context-switched.

That sounds like a limitation and is actually a design statement: **the
accumulator is a transaction register, not a session register.** Restart it,
draw, read it back. A second context drawing in between makes the first
consumer's own recomputation fail, and the consumer is checking a digest it
computed itself, so nobody can talk it out of the mismatch.

Where fail-closed is not enough — a hypervisor that must not let one guest
invalidate another's attestation — the escalation is scenario 9: one accumulator
per security domain, selected by hardware, still never writable. That spends
silicon, not architectural surface. It also keeps migration honest, because an
accumulator cannot travel with a VM: the entropy it refers to did not.

**Freshness, and its limit.** `zkae.ctrl` absorbs a length-delimited full nonce
and operation identifier before sealing the transaction, without consuming
entropy. Scenario 11 remains the honest boundary: the nonce
freshens the **binding**, not the **measurement**. The metrics can be a real
reading from before the source degraded, and no register read distinguishes that
from a current one. Only the source's own re-measurement does, and that is a C5
report like any other.

## 3. What this buys over Zkr

| Attack | Zkr (`seed` CSR) | ZKee |
|---|---|---|
| Source degrades over time, or under injection | Health tests may fire, but the consumer sees only `WAIT`/`ES16` — no metrics, nothing exportable, nothing to write a policy against | Metrics are readable, exportable and bound to the delivered bits. **Policy moves to the relying party** |
| Supply-chain substitution of the TRNG IP | Undetectable | Still undetectable at this layer |
| Post-source Trojan / dopant-level bias | Undetectable | Still undetectable |

One of three, honestly stated. The value is not detection: it is that the
quality of an entropy source stops being a certificate issued once at
manufacture, and becomes a runtime property a relying party can interrogate
and act on. That is a change in what is *knowable*, not in what is *provable*.

## 4. Trust boundary

```
        +----------------------- RoT boundary ------------------------+
        |                                                              |
        |  noise source -> extraction -> conditioning -> [zkae.rnd]    |
        |       |              |                |                      |
        |    sensors      health tests    binding accumulator          |
        |       \______________/                |                      |
        |              |                        |                      |
        |        [zkae.est / zkae.info] <-------/                      |
        |                      |                                       |
        +----------------------|---------------------------------------+
                               |  captured XLEN-word evidence bank
                        +------v------+
                        |    DICE     |  identity, measurement, signature
                        +------v------+
                               |  quote
                        relying party      <- policy lives HERE
```

The ZKee delivery, accumulation and read-out mechanism is assumed to implement
its specified semantics. The source, sensors and health engine inside the box
are evidence producers, not independently trusted witnesses: their reports may
be false or stale. ZKee gives the outside world a *reading* (C4, C5) and, for
transaction evidence, a consumer-checked *handle on which samples accompany
it* (C3). DICE gives the evidence an authenticated device identity (C1).

Who attests the attester: nobody, at ISA level, and that is the correct
answer. An interface that claimed otherwise would be claiming something a
signature cannot deliver.

## 5. Why there is no signing engine

An earlier draft of this work put an Ed25519 engine and a per-sample witness
inside the entropy subsystem. Removing it was the right call, and not only for
cost:

- **The ISA gets simpler.** Four register-only instructions. No memory access, so no
  alignment, page-fault or ordering semantics to define — which was the single
  point on which the extension failed the Fast-Track "clean architectural fit"
  criterion.
- **The trust model gets honest.** A signature produced inside the boundary
  proves only that something inside the boundary said it. Moving the signature
  to DICE stops it from looking like more than that.
- **No duplicate root of trust.** Key generation, provisioning, rotation and
  revocation leave the ISA proposal entirely.

What is lost: device identity is no longer a ZKee claim, so scenario 4 is
caught by DICE rather than by the extension, and scenario 5 is not caught at
all. Both were already honest limits of any measurement-based scheme; the new
decomposition just puts them where they belong.

## 6. The evidence object, and where the schema lives

"Do not freeze today's evidence model into the ISA" has an answer that costs
nothing in encoding space, and it is a line drawn between two files:

| | Fixed by | Contains |
|---|---|---|
| `architecture_model.py` | the reviewed **architecture profile** | `zkae.ctrl`, immutable indexed capture, binding, interval summaries, continuous state and domain generations |
| `trusted_collector.py` | the **platform-attestation TCB path** | Direct capture-bank collection, framing/generation validation, exact-byte signing and release |
| `evidence_object.py` | a **profile document** | Claim names, CBOR encoding, COSE signing, RATS/EAT alignment |

**No silicon emits CBOR.** The captured bank crosses the boundary as the number
of register words advertised by the profile; the platform attester — the same DICE layer that already signs
measurements — serialises it. `test_no_cbor_anywhere_near_the_hardware_model`
enforces that, because if the schema ever leaks back into the ISA model, the
Fast-Track argument about memory and encoding semantics goes with it.

**No deployed signer accepts a caller-owned evidence buffer.** The trusted
collector inside measured firmware or the security monitor owns capture through
release and signs only the canonical words it reads directly. The raw-buffer
signing helper in the model exists solely for the off-target Spike harness.

Inside the read-out the same split applies, and it also costs nothing:

- **Architectural**: the binding indices, `EST_FRESHNESS`, all of `INFO`. Plus
  one reservation inside an otherwise profile-defined word — health flags at
  bits [31:16] of `EST` index 0 — so a consumer that does not recognise the
  profile can still fail closed instead of guessing.
- **Profile-defined**: every number. `h_min`, confidence, temperature, supply,
  frequency deviation. Their meaning, scale and presence come from the profile
  named in `INFO_PROFILE`, and a later profile may reallocate them without an
  ISA change.

`generic_view()` is that split, executable: hand it a snapshot from a profile
nobody has ever seen and it still yields a binding to check and an epoch to
order on.

**Capture class and evidence use are distinct.** Hardware records transaction
or source-checkpoint capture class; software labels boot or continuous use:

| Lifecycle | Read when | Accumulator |
|---|---|---|
| **boot** | platform bring-up, folded into what DICE measures into its layer certificate | empty — this is about a source, not about any bits |
| **transaction** | begin, absorb context, seal, draw and atomically capture | the transaction binding |
| **continuous** | repeated source-scoped checkpoints within a boot epoch | sticky, monotonic and interval state that transaction restarts do not erase |

Hardware distinguishes transaction capture from source capture. The collector
then labels a source capture as boot or continuous use. What that buys is a policy line:
`EntropyPolicy.allowed_lifecycles` lets a party issuing a certificate refuse a
boot-time reading, and a fleet monitor do the opposite.
`lifecycle_is_consistent()` cross-checks the label against the snapshot —
deliberately weakly, because a label is a claim like any other.

`verify()` and `verify_eat()` share every check after the signature. That is the
result worth having: the evidence object is a wire format, not a second trust
model.

## 7. Open

- **Continuous-checkpoint policy.** The architecture defines source checkpoints
  and monotonic sequence state; a deployment profile must still set maximum
  checkpoint gaps and the response to missing or reset history.
- **Claim key allocation.** The ZKee claims sit under a *string* key today. An
  IANA-registered integer claim key belongs to the joint artefact with TCG and
  the RATS working group; minting one here would pretend that work is done.
- **Implementation cost.** The reviewed profile is executable in Python and
  Spike, establishing functional semantics only. Area, latency and power for
  per-domain binding, context absorption, immutable capture and source-wide
  interval state require a CVA6 or Ibex prototype.
