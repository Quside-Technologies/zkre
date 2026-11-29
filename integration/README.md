# ZKee integration laboratory

For the new **Zkr seed + ZKre signed Salus flow**, use
[`salus_zkre/`](salus_zkre/) and [Linux guide section 3](../docs/linux_demo.md#3-salusqemu-signed-seed-flow).
The older v5 instructions below remain the `rnd`-based regression recipe.

**Historical v5 regression:** this pipeline uses custom `zkae.rnd`, not Zkr
`seed`. The forward ZKre implementation is [zkre/](../zkre/README.md).
Start with the [Linux setup](../docs/linux_demo.md); the instructions below
cover the retained signed pipeline and Salus diagnostic. A clean Linux execution
of this historical pipeline has not yet been recorded; the separate ZKre seed
experiment has passed Linux CI.

A runnable Spike demonstration accompanying
[the integration specification](../docs/integration_specification.md).
The end-to-end path is RV64 instructions → C collector → model TSM →
model DICE chain / real COSE signatures → Verifier → encrypted secret release.

The [single integration specification](../docs/integration_specification.md)
contains the pipeline, responsibility map, real-Salus implementation plan,
validation record and scope limits. This README is only the laboratory run guide.

## Presentation and live demo order

Use the [presentation deck](../deck/legacy-concept.pptx) for the concept,
architecture, selected use cases and executable demo walkthrough. Slides 10–12
show preparation, commands and expected results. Source code is in this same
repository, including `demo.py` and `legacy_salus_zkre/`.

1. Complete the **Run**, **Real Salus baseline** and **ZKee in real Salus** setup
   below on a Linux x86_64 host before the meeting. A fresh clone
   needs full Git history, toolchains and upstream downloads. Do not use a
   shallow clone. Use the `main` branch for this package.
2. Demo 1: from the repository root, enter `demos/1-key-secret-release/`,
   run `make build`, then `make run`. Show the thirteen matching verdicts and
   the encrypted secret-release confirmation. This launches the existing
   Spike/host-model application demo.
3. Demo 2: from the repository root, enter `demos/2-salus-evidence/`,
   run `make build`, then `make run`. The build includes shared Spike tools,
   diagnostic preparation and Salus/QEMU compilation. Show the seven verdicts
   listed below. This launches the existing Salus guest/SBI/certificate path.
4. Inspect `integration/build/results.json` and
   `integration/build/legacy-salus-zkre-results.json`. A rejected source scenario is
   expected where specified. The runners fail if a verdict differs from its
   expectation or a required control fails.

Return to the repository root before following the commands below.
Before presenting, run `make -C integration test` and
`(cd mini-zkre && ../.venv/bin/python -m pytest -q)`. If the Salus runner reports a
stale build, rerun `prepare.py` then `run.py build` using the setup below. Keep
build/download work out of the live demo slot. Generated certificates, logs and
results stay under the ignored `integration/build/` directory. Synthetic entropy,
fixed Salus regression challenges and local reference-key enrollment remain
explicit demo limitations.

## Run

From the ZKee repository root, with the existing RV64 toolchain:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r integration/requirements.txt
make -C integration demo
make -C integration test
```

The build extracts the reviewed v4 extension at
`1480c5f0b16eba1f0709bec42279c6b2825e95f9` from **local git objects** into
`integration/build/baseline/`. It then applies `patches/legacy-v5.patch` to the same model, yielding v5/224-byte captures. It does not switch branches. A new clone must
contain that commit; use your authorized remote to fetch it if necessary:

```sh
git fetch origin 1480c5f0b16eba1f0709bec42279c6b2825e95f9
```

If the remote is private/unavailable, obtain access or an authorized mirror
containing the commit. The implementation cannot reconstruct a missing git
object from the abbreviated revision. `build/baseline.json` records SHA-256
hashes of the baseline, v5 patch and materialized source files used.

On Linux the defaults discover Spike's include directory from its executable
and use system libsodium. Set the proxy-kernel path from the Linux guide.
For custom installations, configure paths explicitly:

```sh
PK=/path/to/riscv64/bin/pk SPIKE=/path/to/spike \
make -C integration demo SPIKE_INC=/path/to/include SODIUM=/path/to/libsodium \
  RVGCC=/path/to/riscv64-unknown-elf-gcc PYTHON=/path/to/python
```

Install source dependencies from
[Spike](https://github.com/riscv-software-src/riscv-isa-sim),
[riscv-pk](https://github.com/riscv-software-src/riscv-pk),
[RISC-V GNU toolchain](https://github.com/riscv-collab/riscv-gnu-toolchain), and
[libsodium](https://github.com/jedisct1/libsodium). Salus and Caliptra are
not requirements to run the Spike lab; exact reviewed
revisions are in [upstreams.json](upstreams.json).

## Real Salus baseline (separate from the Spike demo)

Salus now builds and boots its upstream confidential-guest tests on a local
QEMU 10.0.0 build. This **baseline target is not ZKee-enhanced** and does not perform
independent remote certificate-chain verification. The boot reports no usable
IOMMU, so it does not validate device-assignment isolation.

The following recipe targets Ubuntu 24.04 x86_64, with the dependencies and
toolchains in the Linux guide. It replaces the Apple Silicon presentation recipe.
The previous macOS execution remains the recorded boot evidence; Linux execution
is pending. Run from the repository root in fresh build directories.

Install the pinned local Bazel executable and verify its checksum first:

```sh
mkdir -p integration/build/tools
curl -fL https://github.com/bazelbuild/bazel/releases/download/6.0.0/bazel-6.0.0-linux-x86_64 \
  -o integration/build/tools/bazel-6.0.0-linux-x86_64
curl -fL https://github.com/bazelbuild/bazel/releases/download/6.0.0/bazel-6.0.0-linux-x86_64.sha256 \
  -o integration/build/tools/bazel-6.0.0-linux-x86_64.sha256
(cd integration/build/tools && sha256sum -c bazel-6.0.0-linux-x86_64.sha256)
# Continue only if the checksum check succeeds.
mv integration/build/tools/bazel-6.0.0-linux-x86_64 integration/build/tools/bazel
chmod +x integration/build/tools/bazel
```

Prepare the pinned QEMU build (the configuration step fetches its subprojects):

```sh
git clone --depth 1 --branch v10.0.0 https://github.com/qemu/qemu.git integration/build/qemu
git -C integration/build/qemu rev-parse HEAD
# Check against the full revision in upstreams.json before building.
python3 -m venv integration/build/qemu-python
integration/build/qemu-python/bin/python -m pip install \
  distlib==0.3.9 meson==1.7.2 pycotap==1.3.1
ZKAE_ROOT="$(pwd)"
(
  cd integration/build/qemu
  ./configure --python="$ZKAE_ROOT/integration/build/qemu-python/bin/python" \
    --target-list=riscv64-softmmu --disable-docs --disable-gtk --disable-sdl \
    --disable-tools --disable-user --disable-slirp --disable-werror
  ninja -C build -j4 qemu-system-riscv64
)
```

Then prepare, build and boot the baseline Salus workloads:

```sh
.venv/bin/python integration/salus_baseline.py prepare
.venv/bin/python integration/salus_baseline.py build
.venv/bin/python integration/salus_baseline.py boot \
  --qemu integration/build/qemu/build/qemu-system-riscv64 --timeout 120
```

For a macOS arm64 host only, use the Darwin arm64 Bazel binary and add
`--macos-toolchain` to prepare/build. That option selects a local compiler and a
build-only linker-path patch; it does not change Salus runtime logic.
Source changes beyond the exact patch
are refused by this baseline runner. Reports and logs are in
`integration/build/salus-{prepare,build,boot}.{json,log}` (prepare has JSON only).

## ZKee in real Salus — diagnostic prototype

A separate `legacy_salus_zkre/` target now runs the four instructions under QEMU,
collects within Salus and includes the bank, challenge, VM subject and disclosed
test samples in its signed certificate. An independent verifier checks the
signature/binding and health policy. See section 7.5 of the
[single specification](../docs/integration_specification.md) for the flow and
security boundary. After completing the baseline setup above:

```sh
.venv/bin/python integration/legacy_salus_zkre/prepare.py
ZKAE_ROOT="$(pwd)"
mkdir -p integration/build/qemu/build-legacy-zkre
(
  cd integration/build/qemu/build-legacy-zkre
  ../configure --python="$ZKAE_ROOT/integration/build/qemu-python/bin/python" \
    --target-list=riscv64-softmmu --disable-docs --disable-gtk --disable-sdl \
    --disable-tools --disable-user --disable-slirp --disable-werror \
    --extra-cxxflags=-std=c++17
)
.venv/bin/python integration/legacy_salus_zkre/run.py build
.venv/bin/python integration/legacy_salus_zkre/run.py demo
make -C integration test
```

The diagnostic target has a separate Salus checkout and QEMU executable. Do not
rebuild the original QEMU `build/` directory while its source tree carries the
diagnostic patches; use `build-legacy-zkre/`. Generated sources and outputs remain
under the ignored `integration/build/` tree.

This is a diagnostic transcript, not private guest key generation. Identity
uses a locally enrolled reference CDI key, not a production verified DICE
chain. The challenge is a fixed regression vector. Source health failures and
bad seed snapshots reject; Trojan and lying-report controls intentionally pass.
The unchanged baseline above remains available separately.

## Demonstrations and artifacts

- Public sample transcript: remote verifier independently recomputes binding.
- Local key generation: measured model consumer checks binding, produces an
  ephemeral key, and proves possession; the Relying Party encrypts a secret to
  that verified key and the consumer decrypts it.
- Continuous evidence: degradation persists through recovery until checkpoint;
  the next interval can recover; skipped checkpoints and deadlines reject.
- Seed-snapshot checks: a bad seed remains bad evidence after current health
  recovers; a transaction spanning reseeds is rejected because the v4/v5 layout retains
  only the latest seed snapshot.
- Negative controls: replay, wrong nonce/subject/root/measurement, malformed
  bank/COSE/CBOR, busy state, terminal capture, explicit external policy.
- Known limits: predictable Trojan output and dishonest reporting can pass;
  the demo asserts these limits instead of presenting them as detections.

`build/results.json` holds scenario verdicts and public reference measurements.
`build/keygen-evidence.cbor` is the signed private-profile evidence bundle.
`build/sealed-secret.bin` is the encrypted demonstration secret. No private key
or secret sample transcript from the keygen case is written to these artifacts.

## What runs where

| Component | Executed here? | Boundary |
|---|---|---|
| ZKee v5 custom instructions | Yes, Spike extension | Functional ISA simulation |
| C capture and register reads | Yes, RV64 ELF under `pk` | Same simulated process; no actual TVM/TSM isolation |
| Transaction/subject/nonce control | Yes, Python TSM model | Host process and its Spike pipes are trusted lab infrastructure |
| DICE chain | Simplified model | Public test UDS; HMAC-based CDI illustration; no DICE conformance claim |
| COSE_Sign1 | Real Ed25519 signatures | Private canonical CBOR profile; not full CoVE EAT interoperability |
| Local consumer/keygen | Host model | Samples remain inside lab trust boundary; no actual measured TVM |
| Verifier and RP | Real executable checks | In-process Result handoff; distributed result authentication is a port requirement |
| Real Salus + test guest | Yes, diagnostic target | Guest/SBI request, HS collection and signed v5 evidence; independent host verification |
| Caliptra DPE / production device isolation | No | See specification source map and outstanding integration gates |

All entropy and root key material are deliberately reproducible test data.
This demonstrates instruction/protocol behavior, not physical entropy quality,
real isolation, side-channel resistance, or safe production keys.

The deployment owner selects `policy.json` at the Verifier. Its profile IDs
refer to the synthetic source in this simulator, not a certified Quside QRNG.

## Direct implementation commands (alternative to the demo launchers)

Use the existing repository checkout and the prerequisites above. For an already
prepared local build, run these commands from the repository root:

```sh
make -C integration demo
make -C integration test
.venv/bin/python integration/legacy_salus_zkre/prepare.py
.venv/bin/python integration/legacy_salus_zkre/run.py build
.venv/bin/python integration/legacy_salus_zkre/run.py demo
(cd mini-zkre && ../.venv/bin/python -m pytest -q)
```

The first command exercises the existing host-model keygen/secret release and
monitoring cases. The Salus commands exercise the guest/SBI/certificate path;
they do not execute guest key generation. `run.py build` selects the upstream
Linux x86_64 toolchain or the macOS arm64 override explicitly. Only the latter
has a recorded local Salus boot; Linux command selection alone is not boot validation.

Expected real-Salus verdicts:

| Scenario | Verdict | What it demonstrates |
|---|---|---|
| healthy | accept | Signature, challenge, subject and sample binding |
| static-only | accept | Static claim with no live estimator/conditions; no implicit floor |
| static-only-bad-seed | reject | Disabling measurement capabilities cannot hide seed failure |
| failure-recovery | reject | Sticky transaction failure survives current-state recovery |
| bad-seed | reject | Seed-time failure survives current-state recovery |
| lying-report | accept, known limit | A signed dishonest report can pass |
| trojan | accept, known limit | Binding cannot establish physical unpredictability |

The runner checks QEMU/Spike byte equality for every scenario and the independent
Python oracle for healthy evidence. Signature/key/nonce/subject tampering and
replay controls must reject. `build/legacy-salus-zkre-results.json` records verdicts,
declarations and build hashes. `build/baseline.json` records v5 source provenance.
All generated artifacts stay under the existing ignored build directory.

The regression challenge remains fixed and enrollment remains a separate local
reference boot. These commands are an engineering demonstration, not a live
remote protocol or production DICE verifier. Legacy `ZKAE_*` environment variables
remain compatible; `ZKAE_CAPS=0..3` selects synthetic boot capabilities.
