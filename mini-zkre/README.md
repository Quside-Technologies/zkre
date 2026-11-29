# Mini-ZKee

An executable reference model of the ZKee extension, built to answer one
question: **what does the entropy evidence actually establish?**

ZKee is an evidence interface. The reviewed profile has four instructions:

```
zkae.rnd  rd, rs1, rs2    entropy sample; rs1 = flags, rs2 = context
zkae.est  rd, rs1         entropy quality metrics, read by index
zkae.info rd, rs1         implementation identity and versions, by index
zkae.ctrl rd, rs1, rs2    transaction setup and coherent evidence capture
```

No keys, no signatures, no memory access. The platform Attesting Environment
binds the claims to an identity using a DICE-derived or other attestation key;
`dice.py` models that layer precisely because it is not part of the extension.

## Run it

```sh
uv venv .venv && source .venv/bin/activate
uv pip install pynacl cbor2 pytest
cd mini-zkre

python demo.py               # the eleven-scenario table
python demo.py -v            # + reported state and delivered bits
python demo.py --evidence    # + the 64-byte snapshot, decoded per index
python demo.py --eat         # + the same snapshot as a COSE_Sign1 EAT
python demo.py --cost        # + instruction counts
python -m pytest -q          # 88 baseline, architecture, privilege, layout and collector tests
```

Read **[CLAIMS.md](CLAIMS.md)** first — it is the argument; the code is the
evidence for it.

The reviewed captured wire contract is listed word by word in
**[layout.md](layout.md)**.

## Files

| File | What it is |
|---|---|
| `zkre_model.py` | Executable 64-byte baseline profile and its three read-out instructions |
| `architecture_model.py` | Reviewed four-instruction profile: full transaction context, immutable capture, interval summaries, continuous state and domain generations |
| `layout.md` | Normative 24-word ordering, field widths, lifecycle applicability and validation rules |
| `architecture_verifier.py` | Appraisal of signed architecture-profile evidence, including lifecycle, binding and replay checks |
| `trusted_collector.py` | TCB path that captures, reads and validates hardware words before exact-byte DICE signing |
| `privilege_model.py` | Trusted opaque-domain allocation and instruction authority profile |
| `evidence_object.py` | The schema, in software: the three evidence lifecycles, the EAT claim set, COSE_Sign1. Nothing here exists in hardware |
| `dice.py` | The layer above. Signs the snapshot, raw or as an EAT. Deliberately not part of the ISA proposal |
| `verifier.py` | The relying party: signature, freshness, anti-replay, binding, policy — each labelled with the layer it comes from |
| `attacks.py` | Eleven scenarios: seven adversaries, four on the scope of the accumulator |
| `demo.py` | CLI |
| `test_zkre.py` | Tests, including ones that assert the undetectable attacks stay undetectable |
| `test_architecture.py` | Adversarial tests for tearing, nonce truncation, degraded intervals, checkpoint suppression, reboot rollback, migration, snapshot restore, counter exhaustion and domain reuse |
| `test_trusted_collector.py` | Tests that callers cannot supply evidence bytes or lifecycle, and substituted generations fail closed |
| `test_privilege_model.py` | Tests source-capture denial, stale handles, reassignment and capacity exhaustion |
| `CLAIMS.md` | The claim set, trust boundary, accumulator scope, and why there is no signing engine |

## Where the architecture ends and a profile begins

The ISA fixes the read-out *mechanism*; a profile document fixes the *schema*.
That line is the answer to "don't freeze today's evidence model into the ISA",
and it costs nothing in encoding space:

- **Architectural** — the indexed read-out, the index counts `INFO_VERSION`
  advertises, the binding indices, `EST_FRESHNESS`, all of `INFO`, and health
  flags at bits [31:16] of `EST` index 0 so an unfamiliar consumer can fail
  closed.
- **Profile-defined** — every number. A later profile may reallocate them
  without touching the ISA. `generic_view()` decodes a snapshot from a profile
  it has never seen.

**No silicon emits CBOR.** `test_no_cbor_anywhere_near_the_hardware_model`
enforces it: the moment the schema leaks back into the hardware model, the
Fast-Track argument about memory and encoding semantics goes with it.

## The binding accumulator

The baseline mechanism folds every **delivered** sample and caller context into
a 128-bit register:

```
A <- H(A || rs2 || sample16)        rs1 bit 1 restarts it
```

The reviewed profile replaces the restart flag with `zkae.ctrl`: it absorbs a
length-delimited full nonce and operation identifier, seals a domain-separated
initial accumulator, and atomically captures an immutable evidence bank.
`zkae.est` reads the captured binding at indices 2 and 3. Because it folds what software
received, a consumer recomputes it independently from its own samples — see
`expected_binding()` — and can then assert that the metrics describe *its*
entropy rather than some entropy. Fold a verifier's nonce in through `rs2` and
the same mechanism becomes challenge-response attestation, with no signature
anywhere in the ISA.

It is **per-hart and not software-writable**, and those are one property rather
than two: a register software can write is a register software can forge, so it
cannot be saved and restored across a context switch. That makes it a
*transaction* register — restart, draw, read back — and interference from another
context is fail-closed rather than exploitable, because the consumer is checking
a digest it computed itself. Scenarios 8–11 run each candidate answer, including
the two that end in an accepted forgery. See CLAIMS.md §2b.

## Design decisions this model had to take

The proposal leaves these open; the model needed them concrete.

1. **Indexed read-out rather than a memory buffer.** `zkae.est`/`zkae.info`
   take an index in `rs1` and return one 64-bit word. Writing a buffer to
   memory would drag in alignment, fault and ordering semantics that an
   `OP`-class instruction has no business defining.
2. **The evidence register map** — five `EST` indices, three `INFO` indices,
   64 bytes in canonical order. `INFO_VERSION` advertises how many indices
   exist, so software can discover the layout of a future implementation.
3. **`h_min` and `confidence` in Q8.8**, bits per bit. This is the field that
   answers the original objection that the proposal talked about sensor data
   and never about min-entropy.
4. **A monotonic `boot_id` in the evidence.** A freshness counter that resets
   on power cycle is not anti-replay. The architecture verifier rejects boot
   rollback and requires source checkpoint numbering to restart at one in a
   strictly newer boot epoch.
5. **Policy lives at the relying party**, not on the device. That is the whole
   reason the metrics are exported rather than acted on locally.

## History

An earlier version of this model implemented `zkae.try`/`zkae.wait`/
`zkae.attest` with an on-die Ed25519 engine producing a signed 128-byte
witness. That design was dropped: see CLAIMS.md §5 for what removing the
signing engine bought and what it cost.
