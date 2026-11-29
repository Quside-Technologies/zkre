# ZKre: seed-binding experiment

This is the forward implementation of **Zkr entropy delivery plus ZKre evidence**.
It is a new laboratory protocol, not a rename of the historical Zkae/ZKee v3–v5
formats. Start with the [paper](../pdf/zkre_entropy_evidence.pdf) and
[Linux instructions](../docs/linux_demo.md).

```sh
make -C zkre test
```

The target compiles a freestanding RV64 M-mode program, runs it on Spike and
compares its capture with an independent Python SHA-256 oracle. No proxy kernel,
newlib, Salus or network connection is required after installing build tools.
`demo.c` is the collector; `spike_ext.cc` supplies the CSR adapter;
`engine.h` is the portable functional state machine. It contains no key or signer.

## Interface and scope

* Entropy comes only from **Zkr `seed`, CSR 0x015**. No ZKre random instruction.
* Experimental custom-0 `funct7=1`: `funct3=1` reads a captured word,
  `funct3=2` discovers revision/word count/context capacity, `funct3=3` controls
  the transaction. Read/discovery require `rs2=x0`. These are not allocated
  standard encodings. Controls/readout require M-mode and RV64.
* Control operands are `BEGIN=0`, `CAPTURE=1`, `RELEASE=2`, `ABORT=3`.
  BEGIN accepts one 64-bit diagnostic context. CAPTURE/RELEASE/ABORT operands must be zero. Revision 2 adds
  BEGIN_CONTEXT=4 (length), ABSORB_CONTEXT=5 (chunk), SEAL_CONTEXT=6 (zero);
  see the [integration contract](../docs/integration_specification.md#context-capture-and-signed-format).
  Returns: OK=0, BAD_STATE=1, BAD_ARGUMENT=2, EXHAUSTED=3.
* BEGIN only from IDLE. Nonempty CAPTURE terminates ACTIVE and freezes the bank.
  RELEASE clears a frozen bank. ABORT clears an active transaction. Busy BEGIN,
  empty CAPTURE and overwrite of a frozen bank fail without changing state.
* ES16 appends exactly once using an internally generated, one-based index.
  Zicsr write-only `CSRRW[I] rd=x0` suppresses the read and does not append.
  Allowed set/clear forms with `rd=x0` still read and append a successful sample.
  WAIT does not append or raise an alarm. BIST/DEAD return no sample and make
  that transaction invalid. BIST recovery cannot erase that history; DEAD
  remains latched until reset. A failed transaction can be
  captured for diagnosis but must not be accepted as healthy consumption.
* Without an active transaction, seed reads continue normally. Source alarms
  remain sticky until reset. `observe()` also accepts asynchronous source events;
  the host test exercises a failure/recovery without an intervening read.
* The adapter retains Spike's Zkr access checks. During ACTIVE, a non-M-mode
  access is additionally rejected before delivery. This is a single-hart,
  single-collector experiment, not a completed domain-selection design.
* Exhausted counters cause a pre-delivery illegal-instruction trap in this
  experiment. That exception mapping is not a proposed ratified requirement.

The source emits **public deterministic test values**. It does not satisfy Zkr's
physical/virtual entropy-quality requirements and must never generate real keys.
The optional `ZKRE_TEST_SCRIPT` selects E/W/B/D outcomes for successive accesses.
It is fault injection in the simulator, not a software-accessible source control.

## Exact laboratory format

All fields and integers are big-endian. SHA-256 is **not truncated**.
Tags include their final NUL byte:

```text
C = u64(lab_boot=1) || u64(hart) || u64(source=1) || u64(transaction) || u64(context)
A0 = SHA256("ZKRE-SEED-INIT-v1\0" || C)
Ai = SHA256("ZKRE-SEED-SAMPLE-v1\0" || Ai-1 || u64(i) || u16(sample))
```

The immutable snapshot is 16 64-bit words (128 bytes):

| Word | Meaning |
|---|---|
| 0 | Magic and revision: `0x5a4b524500000001` (single-word context), or `0x5a4b524500000002` (staged context) |
| 1 | Word count, 16 |
| 2–5 | Lab boot ID, hart, lab source ID, transaction serial |
| 6–7 | Transaction successful samples, source successful deliveries at capture |
| 8–9 | Transaction alarms, source alarms since reset; bit 0 BIST, bit 1 DEAD |
| 10–13 | 256-bit binding, most significant word first |
| 14 | Transaction validity: 1 only if transaction alarms are zero |
| 15 | Reserved, zero |

This has a different identity from the old 224-byte capture. It omits its rich
telemetry and is **not a replacement integration wire format**. Fixed lab IDs
reset and cannot provide cross-boot anti-replay. A real collector needs protected
epochs, a full verifier challenge and operation context, authenticated subject
association, and a versioned signed envelope. Never feed this bank to a v5 verifier.

## Validation and limits

Tests exercise actual CSR instruction forms, read-only traps, write-only
suppression versus read-and-discard `rd=x0`, no-active
reads, waits, failure/recovery, capture immutability and busy-state rejection.
Instruction/commit logging is enabled in a second run of every scenario to catch
accidental extra source consumption. Host tests exercise asynchronous history,
abort/clear and counter-exhaustion guards.
The Spike adapter also supplies `read_for_write()` for newer simulator revisions:
an internal read-modify-write backing-value query must not draw another sample.

The original native test, 12 seed/oracle cases and 88 historical Python tests passed
on [clean Ubuntu 24.04 CI](https://github.com/Quside-Technologies/zkre/actions/workflows/zkre-linux.yml).
See the [validation record](../docs/linux_demo.md#recorded-validation--29-november-2026)
for exact scope and revisions.

The [Linux-validated](https://github.com/Quside-Technologies/zkre/actions/workflows/zkre-linux.yml)
`integration/salus_zkre/` target uses this engine in QEMU with a real
Salus collector and signer. It stages the full challenge and protected subject;
`context_demo.c` exercises the same transcript in Spike. See the integration
specification for the distinct revision-2 hash and signed payload.

Still outside this lab: production domain switching, multi-hart isolation,
source-only checkpoint export, persistent epochs, buffering/reseed provenance,
and RTL retirement/speculation safety. Historical v5 pipelines remain separate.

Do not expose intermediate bindings for secret entropy: the 16-bit next sample
can be guessed exhaustively when the previous digest is known. A final digest
also permits guesses of a weak transcript. Full SHA-256 does not solve that
information-disclosure problem; access and export policy remain required.
