# Architecture profile v3: 192-byte captured layout

This is the canonical signed payload for the reviewed four-instruction profile.
It contains 24 RV64 words: `EST[0..19]`, then `INFO[0..3]`. Each word and the
payload itself are serialized most-significant byte first. The descriptor in
`INFO[0]` independently advertises 20 EST and four INFO words.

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
| 18 | EST[18] | RESERVED_0 | must be zero in format v3 |
| 19 | EST[19] | RESERVED_1 | must be zero in format v3 |
| 20 | INFO[0] | DESCRIPTOR | format version (16), implementation version (16), n_est (8), n_info (8), hardware lifecycle (8), source type (8) |
| 21 | INFO[1] | PROFILE | entropy-source profile ID (32), configuration digest (32) |
| 22 | INFO[2] | BOOT_ID | non-zero, rollback-protected 64-bit boot epoch |
| 23 | INFO[3] | DOMAIN | hardware-selected domain ID (32), domain generation (32); both zero for source capture |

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

- Reject lengths other than 192 bytes for format v3. Earlier prototype
  descriptors, including the superseded v2 total-word count, are not aliases.
- Reject descriptor counts other than 20 EST and four INFO words.
- Reject unknown hardware lifecycle values and non-zero reserved words.
- Reject transaction-only state in a source capture.
- Verify the platform signature over all 192 bytes and the challenge before
  interpreting any field.
- Apply replay policy to boot, capture, checkpoint and domain generations.
- Treat current and interval measurements as source reports, not proof of
  min-entropy, source honesty or unpredictability.
