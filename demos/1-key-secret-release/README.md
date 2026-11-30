# Demo 1: key generation and secret release

Historical ZKee v5 signed pipeline, using custom `rnd`. For the new ZKre
`seed` contract run [zkre/](../../zkre/README.md) instead. Linux prerequisites
are in [the Linux guide](../../docs/linux_demo.md).

From the repository root, after completing the Spike/Python prerequisites in
[the run guide](../../integration/README.md):

```sh
cd demos/1-key-secret-release
make build
make run
```

`build` compiles the existing Spike extension and RV64 collector. `run` executes
[the existing host-model demo](../../integration/demo.py), including key
possession, encrypted secret release and checkpoint controls. Expect thirteen
matching verdicts and a successful secret-release round trip.

Results remain in `integration/build/results.json` relative to the repository
root. This folder is a launcher for the existing implementation, not a separate
copy. Synthetic entropy and a model DICE chain are test fixtures.
