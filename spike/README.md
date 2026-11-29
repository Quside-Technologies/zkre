# ZKee on Spike

The reviewed four-instruction profile as a real Spike custom extension, executed by an
ordinary compiled RISC-V program, with the evidence signed by a modelled DICE
layer and appraised by the off-target relying party from `../mini-zkre`.

```
C source -> riscv64-unknown-elf-gcc -> RV64GC binary -> Spike + libzkre_legacy.so
                                                              |
                                                 192-byte coherent capture
                                                              |
                                          DICE (modelled, off-device) signs it
                                                              |
                                                 relying party appraises it
```

## Run it

```sh
brew tap riscv-software-src/riscv
brew trust riscv-software-src/riscv          # required since July 2026
brew install riscv-isa-sim riscv-pk riscv-gnu-toolchain libsodium dtc
make            # extension + test program
make scenarios  # transactions, adversaries, continuous capture and rollback
make disasm     # the instructions in the binary, and Spike's disassembly
make trace      # instruction trace
```

The RISC-V GNU toolchain is needed only to compile `zkre_demo.c`; the resulting
binary is a build artefact and is not committed. If a compatible binary is
already available, `make libzkre_legacy.so` and a host C++ compiler are sufficient.

`make scenarios` produces:

| # | Scenario | Verdict | Caught by |
|---|---|---|---|
| 1 | Healthy transaction | ACCEPT | — |
| 2 | Active frequency injection | REJECT | **ZKee** — policy on reported metrics |
| 3 | Cloned device | REJECT | **DICE** — identity |
| 4 | TRNG IP substituted inside a genuine device | ACCEPT | nobody |
| 5 | Post-conditioner Trojan | ACCEPT | nobody — **all 8 samples predicted off-device** |
| 6 | Injection + lying sensors | ACCEPT | nobody |
| 7 | Failure followed by recovery | REJECT | **ZKee** — sticky transaction interval |
| 8 | Replay of an accepted capture | REJECT | capture-generation high-water mark |
| 9 | Source checkpoint followed by boot rollback | ACCEPT, then REJECT | source high-water mark |

Scenarios 2 and 6 deliver byte-identical entropy and produce identical binding
digests; they differ in 22 bytes across six words --- `EST_QUALITY`,
`EST_PHYSICAL` and both interval summaries --- and get opposite verdicts.
Scenario 7 demonstrates why current-state-only evidence is insufficient: the
source is healthy at capture time, but its sticky transaction summary retains
the earlier failure. The accepted adversarial cases preserve the trust-boundary
limits: coherent binding cannot establish source honesty or unpredictability.

## What is real here and what is not

**Real:** instruction encodings, decode and execution inside a RISC-V
simulator; an unmodified GCC emitting them via `.insn`; the evidence snapshot
read out of guest registers; freshness, anti-replay, binding and policy checks
performed by a verifier that has no idea it is talking to a simulator.

**Modelled, deliberately outside the extension:** DICE. It signs in
`../mini-zkre/dice.py` to close the loop. Nothing in `zkre_ext.cc` holds a key.

**Not real:** timing, area, power. Spike is functional-only.

## Files

| File | What it is |
|---|---|
| `zkre_ext.cc` | Four instructions, transaction state, interval summaries and immutable capture. No keys |
| `zkre_demo.c` | Ordinary C program using them through `.insn` |
| `run_scenarios.py` | Exercises nine appraisal cases, has DICE sign each capture, verifies |
| `Makefile` | Build and run |

## Fault injection

One compiled binary, with fault and lifecycle inputs:

| Variable | Behaviour |
|---|---|
| `ZKAE_INJECT=1` | Frequency injection: entropy collapses, sensors report it honestly |
| `ZKAE_TROJAN=1` | Post-conditioner Trojan: output is an attacker keystream, sensors see nothing |
| `ZKAE_LIE=1` | Reporting path fabricates the nominal metrics |
| `ZKAE_SWAP=1` | A different TRNG block, reporting the audited profile id |
| `ZKAE_RECOVER_AFTER=N` | Stop an injected failure after N draws; sticky evidence must retain it |
| `ZKAE_BOOT_ID=N` | Select the monotonic boot epoch for rollback tests |
| `ZKAE_DOMAIN_ID=N` | Select the trusted hardware-domain identity |
| `ZKAE_DOMAIN_GENERATION=N` | Select its trusted reassignment generation |

## Two things worth knowing if you rebuild this

1. **Do not link `-lriscv` into the extension.** The Homebrew `spike` binary is
   statically linked and carries its own copy of the extension registry.
   Linking `libriscv.so` makes `REGISTER_EXTENSION` write into a second,
   unread registry, and Spike reports `couldn't find extension 'zkae'`. Build
   with `-undefined dynamic_lookup` and let `dlopen` resolve against the
   executable.
2. **libsodium is a hash library here, nothing more.** The accumulator stands
   in for the conditioning primitive an entropy subsystem already has. No
   signing happens inside the extension.

## Encoding

This prototype implements the reviewed architecture profile. `zkae.ctrl` at
`funct3 = 3` absorbs a length-delimited transaction context, seals it, creates
transaction or source captures, and releases the captured bank. Transaction
capture is terminal; all 24 captured words remain immutable while live state
continues to change.

`custom-0` (opcode `0001011`), `funct7 = 0`, discriminated on `funct3`:
`0` = `zkae.rnd`, `1` = `zkae.est`, `2` = `zkae.info`, `3` = `zkae.ctrl`.
Custom space is correct
for a pre-ratification prototype; a standard allocation is a separate
conversation. `../toolchain/scan_op_space.py` maps the free space in `OP` if
that conversation goes the other way.
