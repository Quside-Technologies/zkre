# Demo 2: Salus signed Zkr seed evidence

Complete section 3 of the [Linux guide](../../docs/linux_demo.md), then run:

```sh
cd demos/2-salus-evidence
make build
make run
```

The real Salus collector reads Zkr `seed`, captures ZKre binding and invokes
Salus's certificate signer. An independent host verifier checks the enrolled-key
signature, full challenge, protected subject, digest and alarm policy.

Seven scenarios cover healthy, WAIT, BIST/recovery, DEAD, timeout, lying reports
and predictable output. Results are in `integration/build/salus-zkre-results.json`.
The last two scenarios deliberately pass as known trust limits. Samples are public;
this is not private guest key generation or production DICE-chain verification.

The historical custom-rnd demonstration is retained in
`integration/legacy_salus_zkre/` with its own format and run instructions.
