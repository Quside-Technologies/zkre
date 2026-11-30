# Zkre entropy evidence: use cases and demonstration status

The current processor interface is Zkr `seed` with Zkre evidence. Application
use cases carry forward from the earlier design, but implementation coverage
must distinguish the historical custom-`rnd` pipeline from the current seed port.

## Demo 1 — Key generation and secret release

The historical custom-`rnd` Spike/host-model consumer checks entropy binding, creates an
ephemeral key and proves possession. The verifier appraises the evidence and
the relying party encrypts a secret to the accepted key. The consumer decrypts
it. The same runner includes interval/seed failure and checkpoint controls.

Entry folder: [`demos/1-key-secret-release/`](../demos/1-key-secret-release/).
After prerequisite setup, run `make build` then `make run` from that folder.
Expected: thirteen matching verdicts and a successful secret-release round trip.
This is a host-model application flow, not private key generation in a real TVM.

## Demo 2 — Signed seed diagnostics in Salus

A confidential test guest requests evidence through Salus. The collector derives
its protected subject, absorbs the full challenge, reads Zkr `seed`, freezes a
Zkre capture and signs the diagnostic payload through Salus's certificate path.
An independent host verifier checks the enrolled-key signature, challenge,
subject, sample binding, replay and alarm policy.

Entry folder: [`demos/2-salus-evidence/`](../demos/2-salus-evidence/).
Complete section 3 of [the Linux guide](linux_demo.md), then run `make build`
and `make run` in that folder. Seven scenarios cover healthy and WAIT (accept),
BIST/recovery (reject), DEAD and timeout (no certificate), and lying-report and
predictable-output controls (accepted known limits). Signed candidates also
undergo negative signature, key, nonce, subject and replay checks. Direct guest
seed/evidence access is denied.

The samples and challenges are synthetic regression data. Signing-key trust
comes from a separately enrolled local reference boot, not production DICE-chain
verification. Private guest key generation, secret-return transport and
source-only continuous checkpoint export are not implemented by this demo.

## Shared evidence flow and broader use cases

Request, collect, sign and appraise are stages supporting these applications,
not two additional demo names. The verifier owns deployment policy; no implicit
additional entropy floor is added by Zkre; Zkr conformance requirements still apply. Static claims are not substituted for absent live estimates.

The broader use-case inventory remains in section 3.2 of the
[integration specification](integration_specification.md): continuous supervision,
DRBG provenance, platform admission and devices without CoVE. Host-model checks
cover portions of these cases; deployed monitoring and admission services remain
unimplemented. The two named demo folders launch their respective implementations
without copying it or introducing another evidence framework.

The [v6 review revision](references/legacy-entropy-evidence-structure-v6.pdf) incorporates the feedback on Jordi’s proposal. It is a document revision for review, not a format-6 bank or a claim of author approval; that historical implementation uses format 5 (224 bytes), distinct from the current seed port's revision-2 128-byte capture and 232-byte signed diagnostic payload.
