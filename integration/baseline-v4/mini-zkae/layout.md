# Architecture profile v4: 216-byte captured layout

This is the canonical signed payload for the reviewed four-instruction profile.
It contains 27 RV64 words: `EST[0..21]`, then `INFO[0..4]`. Each word and the
payload itself are serialized most-significant byte first. The descriptor in
`INFO[0]` independently advertises 22 EST and five INFO words.

Version 4 supersedes v3 by claiming the two previously reserved `EST` words,
adding two more for the seed snapshot, and adding `INFO[4]`. That is the
discoverable-layout mechanism the architecture claims, used for the first
time: a v3 consumer reads the descriptor, sees counts it does not implement,
and fails closed instead of misparsing the bank.

| Word | Read-out | Name | Meaning |
|---:|---|---|---|
| 0 | EST[0] | CURRENT_QUALITY | h-min Q8.8 (16), confidence Q8.8 (16), health flags (16), alarm counter (16) |
| 1 | EST[1] | CURRENT_PHYSICAL | temperature Q8.8 signed (16), VDD mV (16), oscillator deviation signed ppm (16), reserved zero (16) |
| 2 | EST[2] | BINDING_LO | transaction accumulator bits 63:0; zero for source capture |
| 3 | EST[3] | BINDING_HI | transaction accumulator bits 127:64; zero for source capture |
| 4 | EST[4] | FIRST_FRESHNESS | first successful transaction draw; zero for source capture |
| 5 | EST[5] | LAST_FRESHNESS | last successful transaction draw; zero for source capture |
| 6 | EST[6] | CAPTURE_GENERATION | monotonic capture generation; architectural maximum is 60 bits |
| 7 | EST[7] | MEASUREMENT_GENERATION | increments whenever the reported source state changes |
| 8 | EST[8] | CHECKPOINT_SEQUENCE | monotonic source-checkpoint sequence within the boot epoch |
| 9 | EST[9] | SOURCE_SAMPLE_SEQUENCE | source-wide successful-delivery count within the boot epoch |
| 10 | EST[10] | TXN_SAMPLE_COUNT | successful samples in this transaction; zero for source capture |
| 11 | EST[11] | TXN_QUALITY_SUMMARY | sticky health (16), maximum observed alarm counter (16), worst h-min (16), worst confidence (16) |
| 12 | EST[12] | TXN_PHYSICAL_SUMMARY_0 | minimum/maximum temperature and minimum/maximum VDD, four 16-bit fields |
| 13 | EST[13] | TXN_PHYSICAL_SUMMARY_1 | minimum/maximum oscillator deviation (16 each), configuration-change count (32) |
| 14 | EST[14] | CONT_SAMPLE_COUNT | successful source deliveries since the previous source checkpoint |
| 15 | EST[15] | CONT_QUALITY_SUMMARY | sticky health, maximum alarm counter, worst h-min and confidence, as in word 11 |
| 16 | EST[16] | CONT_PHYSICAL_SUMMARY_0 | interval temperature and VDD extrema, as in word 12 |
| 17 | EST[17] | CONT_PHYSICAL_SUMMARY_1 | interval oscillator extrema and configuration changes, as in word 13 |
| 18 | EST[18] | RESEED_STATE | reseed generation (32), samples delivered since that reseed (32); zero throughout unless the topology is `RBG_DRBG_TAP` |
| 19 | EST[19] | SEED_QUALITY | the source's h-min Q8.8 (16), confidence Q8.8 (16), health flags (16) and alarm counter (16) **as measured when the current seed was drawn**; zero unless the topology expands |
| 20 | EST[20] | SEED_PHYSICAL | the source's temperature, VDD and oscillator deviation at that same instant, widths as word 1; low 16 bits reserved zero |
| 21 | EST[21] | SEED_MEASUREMENT_GENERATION | the measurement generation current when the seed was drawn; non-zero if and only if the topology expands |
| 20 | INFO[0] | DESCRIPTOR | format version (16), implementation version (16), n_est (8), n_info (8), hardware lifecycle (8), source type (8) |
| 21 | INFO[1] | PROFILE | entropy-source profile ID (32), configuration digest (32) |
| 22 | INFO[2] | BOOT_ID | non-zero, rollback-protected 64-bit boot epoch |
| 23 | INFO[3] | DOMAIN | hardware-selected domain ID (32), domain generation (32); both zero for source capture |
| 24 | INFO[4] | ASSURANCE | entropy-subsystem topology (8), eligibility claims (16), certification scheme (8), certification reference (32) |

## Topology, reseed distance and the minimum bar

`INFO[4]` answers three questions a relying party cannot otherwise ask.

**Topology** says what kind of entropy subsystem this is: `0` a bare source
with no post-processing, `1` algorithmic non-cryptographic post-processing,
`2` cryptographic conditioning, `3` a full RBG whose `zkae.rnd` delivers the
entropy source's own output, `4` a full RBG whose `zkae.rnd` delivers DRBG
expansion. Across all five, `CURRENT_QUALITY` and `CURRENT_PHYSICAL` describe
the *physical entropy source*, never the DRBG.

**The seed snapshot** matters only under topology `4`, where the delivered bits
are an expansion of a seed drawn at some earlier moment. `CURRENT_QUALITY` and
`CURRENT_PHYSICAL` describe the source *at capture*, which under this topology
is not the source state the output derives from. `EST[19..21]` therefore carry
the source report frozen **when the seed was drawn**, with the measurement
generation it was taken under.

Without it the interface admits a laundering attack: let the source fail while
the DRBG is seeded, let it recover, then draw expansion of that bad seed and
capture. Current measurements are clean, the transaction interval is clean, the
binding is correct, and the evidence verifies. `reseed_generation` and
`samples_since_reseed` do not close this, because a counter says nothing about
the condition of the seed. A verifier therefore appraises the seed reading, not
the capture reading, for topology-4 evidence.

`EST[18]` separately reports which reseed the measurements belong to and how
many samples have been delivered since. A long reseed period is legitimate;
what is not legitimate is leaving the relying party to guess the distance, so
delivery fails closed rather than let `samples_since_reseed` wrap.

**Eligibility** is the minimum bar, as a bitmap of claims: `0x0001` online
tests tuned to this noise source, `0x0002` a total-failure test on the raw
source, `0x0004` per-instance local monitoring rather than design constants,
`0x0008` a min-entropy estimate calibrated on this design, `0x0010` that
estimate verified by a third party, `0x0020` the RBG reseeds or blocks on a
source alarm. The floor is `0x000f`. These are claims like every other field
here: the extension cannot check them, and does not pretend to. What it does
is deny a subsystem the option of clearing none of the bar *silently*.
Certification scheme and reference are the same kind of claim, resolvable
against the scheme's own registry, which is what says whether the number is
real and current.

## Lifecycle invariants

`hardware lifecycle = 1` is a transaction capture. It requires a non-zero
domain generation, non-empty transaction sample count and consumer-verified
binding. Transaction capture is terminal.

`hardware lifecycle = 2` is a source checkpoint. Binding, transaction
freshness, transaction summary and domain fields are zero or their defined
empty-summary sentinels. The continuous summary covers the discrete interval
since the preceding source checkpoint and resets only after capture. Suppressed
signed checkpoints are detected by a gap in `CHECKPOINT_SEQUENCE`.

An empty summary has sample count zero, sticky health and alarm count zero,
unsigned minima `0xffff`, signed minima `0x7fff`, and signed maxima `0x8000`.
Consumers use sample count and lifecycle before interpreting extrema.

## Validation rules

- Reject lengths other than 216 bytes for format v4. Earlier prototype
  descriptors, including the superseded v2 total-word count and the v3
  192-byte bank, are not aliases.
- Reject descriptor counts other than 22 EST and five INFO words.
- Reject unknown hardware lifecycle values and non-zero reserved words.
- Reject an undeclared topology; reseed or seed-snapshot state under a topology
  that does not expand; and a `RBG_DRBG_TAP` capture reporting no reseed
  generation or no seed snapshot.
- For a topology that expands, appraise `SEED_QUALITY` rather than
  `CURRENT_QUALITY`: refuse evidence whose seed was drawn while the source
  reported failure, whatever the capture-time reading says.
- Reject transaction-only state in a source capture.
- Verify the platform signature over all 216 bytes and the challenge before
  interpreting any field.
- Apply replay policy to boot, capture, checkpoint and domain generations.
- Apply an eligibility policy to `INFO[4]`, and a reseed-distance policy where
  the topology expands.
- Treat current and interval measurements, eligibility claims and the
  certification reference as source reports, not proof of min-entropy, source
  honesty or unpredictability.
