# Final security architecture review

## Review result

The reviewed four-instruction profile is internally coherent at the functional
model and Spike level. It can support transaction-bound evidence and periodic
source checkpoints without giving software a write path to binding state. The
profile does not prove entropy quality or unpredictability; it authenticates a
source report and binds that report to delivered samples and an attested
platform/workload context.

## Closed findings

| Finding | Resolution | Executable evidence |
|---|---|---|
| Truncated nonce/context | `zkae.ctrl` absorbs a length-delimited full nonce and operation identifier | binding tests |
| Torn multiword evidence | atomic immutable 192-byte capture with embedded generation | capture and collector tests |
| Capture overwrite race | occupied hart latch returns `CAPTURE_BUSY` until release | Python test; Spike behavior |
| Guest-selected domain | opaque slot/generation is installed only by measured manager | privilege model tests |
| Cross-guest state reuse | destroy erases state and increments generation; stale handles fail | reassignment tests |
| Signing-oracle substitution | trusted collector reads hardware directly; caller supplies no evidence metadata | collector API and substitution tests |
| TVM/workload confusion | TCB-derived subject is length-delimited into the signed region | subject mismatch/tamper tests |
| Recovered-current-state gap | transaction and continuous summaries retain sticky interval extrema | degradation/recovery tests |
| Cross-boot replay | non-zero rollback-protected `boot_id` plus verifier high-water state | rollback and reset tests |
| Snapshot/migration replay | no state migration; destination uses new epoch, generation and challenge | migration/restore tests |
| Counter wrap | security counters fail closed | exhaustion tests |

## Normative decisions

- Transaction state is hardware-domain scoped; continuous state is physical
  source scoped.
- Ordinary software can operate only on its effective transaction domain.
  Source capture and domain lifecycle operations are TCB-only.
- Transactions receive an exclusive hart lease. Source counters have one
  atomic order across harts. Interrupt handlers cannot accidentally borrow an
  interrupted workload's transaction.
- Reset and suspend abort transactions. Hibernate, restore and migration start
  new epochs/generations; transaction and continuous state are not copied.
- The platform is the RATS Attester. Its trusted collector is in the Attesting
  Environment and the entropy source is a Target Environment. ZKee is a
  claim-producing component, not an independent Attester.
- DICE may derive/protect the platform attestation key but does not define the
  runtime collection API. CoVE integration belongs to the TSM or equivalent;
  no provisional SBI number is claimed while that specification is evolving.

## Residual security limits

The following are intentional limits, not closed findings:

1. dishonest sensors, health logic or source identity can produce authentic
   but false reports;
2. a post-conditioner Trojan can produce predictable samples with a correct
   binding;
3. a substituted source inside a genuine platform can repeat an approved
   self-reported profile;
4. denial of service remains possible through scheduling, capture-latch or
   domain-slot contention;
5. privacy/linkability and detailed claim registration remain evidence-profile
   and deployment questions;
6. Spike is single-hart and functional: RTL is still required to verify
   atomicity, reset wiring, ordering, timing, area and power.

## Ecosystem alignment checked

- RISC-V Scalar Cryptography/Zkr remains the entropy-delivery baseline; ZKee
  complements rather than changes `seed` semantics.
- RISC-V CoVE/AP-TEE terminology uses TVM and TSM, while its unratified ABI is
  treated as evolving.
- TCG DICE is described as layered identity/key derivation, not falsely as the
  owner of this runtime API.
- RFC 9334 roles distinguish Attester, Attesting Environment, Target
  Environment, Verifier and Relying Party.
- RFC 9711 EAT and COSE are interchange/profile choices above the ISA.

## Validation gate

Before proposing a merge, all of the following must remain green:

```sh
git diff --check
.venv/bin/python -m pytest -q mini-zkre
make -C spike all
make -C spike scenarios
latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex
```
