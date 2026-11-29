# Linux build and demonstration guide

Target host: **Ubuntu 24.04, x86_64**. Run from a full clone of this repository.
These are the primary reproduction instructions; they do not require Homebrew.
The new seed experiment and original Python model pass on a clean Ubuntu 24.04
GitHub runner: Linux validation run 46248934806 (private development repository); current runs: [zkre-linux](https://github.com/Quside-Technologies/zkre/actions/workflows/zkre-linux.yml).
That earlier run validates section 1. Section 3 is the new signed seed port,
with a separate Linux CI job; legacy v5 execution evidence remains separate.

## 1. Install tools and build pinned Spike

```sh
sudo apt-get update
sudo apt-get install -y build-essential git curl autoconf automake libtool \
  device-tree-compiler libboost-regex-dev libboost-system-dev libsodium-dev \
  pkg-config python3 python3-venv gcc-riscv64-unknown-elf \
  libglib2.0-dev libpixman-1-dev ninja-build
python3 -m venv .venv
.venv/bin/python -m pip install -r integration/requirements.txt
mkdir -p integration/build/tools
export ZKRE_ROOT="$PWD"
export ZKRE_PREFIX="$ZKRE_ROOT/integration/build/tools/install"
export PATH="$ZKRE_PREFIX/bin:$PATH"
git clone https://github.com/riscv-software-src/riscv-isa-sim.git integration/build/spike-src
git -C integration/build/spike-src checkout --detach c54717c22e89de5338e2b30ec540b7035ac6c634
git -C integration/build/spike-src submodule update --init --recursive
mkdir -p integration/build/spike-src/build
(
  cd integration/build/spike-src/build
  ../configure --prefix="$ZKRE_PREFIX" CXXFLAGS='-O0 -g0'
  make -j4
  make install
)
make -C zkre test SPIKE_INC="$ZKRE_PREFIX/include"
```

Expected result: the native state-machine test succeeds and fifteen independent
Spike/hash-oracle tests pass. This new target is freestanding: the distribution
RISC-V compiler suffices without an embedded C library or `pk`.
Save the compiler version, Spike revision and full test output with any Linux
validation result. Dependencies are installed from the distribution repository;
this is a pinned-source recipe, not a hermetic binary build.
The simulator uses an unoptimized host build to reduce compilation time; this
is a functional experiment, not a performance measurement. CI caches that
installed simulator separately from the project plugin and tests.

## 2. Historical signed pipeline regressions

The existing Spike/TSM-model and Salus/QEMU paths still use ZKee v5 `rnd` and
224-byte captures. They test platform plumbing; they do **not** establish Zkr
seed coupling. Their immutable hash tags/format IDs must not be renamed.

Those C programs use a C library. Ubuntu's bare-metal GCC package alone does
not necessarily provide newlib. Build a separate pinned newlib toolchain:

```sh
sudo apt-get install -y gawk bison flex texinfo gperf patchutils bc zlib1g-dev \
  libgmp-dev libmpfr-dev libmpc-dev
git clone https://github.com/riscv-collab/riscv-gnu-toolchain.git integration/build/gnu-src
git -C integration/build/gnu-src checkout --detach 317ee3dd0f45156fbfbd112db9899e0933fb2911
export ZKRE_GNU="$ZKRE_ROOT/integration/build/tools/gnu"
(
  cd integration/build/gnu-src
  ./configure --prefix="$ZKRE_GNU" --with-arch=rv64gc --with-abi=lp64d
  make -j4
)
export PATH="$ZKRE_GNU/bin:$PATH"
git clone https://github.com/riscv-software-src/riscv-pk.git integration/build/pk-src
git -C integration/build/pk-src checkout --detach 9c61d29846d8521d9487a57739330f9682d5b542
mkdir -p integration/build/pk-src/build
(
  cd integration/build/pk-src/build
  ../configure --prefix="$ZKRE_PREFIX" --host=riscv64-unknown-elf --with-arch=rv64gc
  make -j4
  make install
)
export PK="$ZKRE_PREFIX/riscv64-unknown-elf/bin/pk"
make -C integration test SPIKE_INC="$ZKRE_PREFIX/include"
make -C integration demo SPIKE_INC="$ZKRE_PREFIX/include"
(cd mini-zkre && ../.venv/bin/python -m pytest -q)
```

The toolchain build downloads its pinned submodules and needs substantial disk
space/time. Keep the full repository history: the regression build extracts a
specific older commit rather than copying today's model under an old format ID.

## 3. Salus/QEMU signed seed flow

This uses the real pinned Salus collector/signer and QEMU seed CSR, with a
separately versioned ZKre transcript. No Spike, proxy kernel or newlib build is
needed for this demonstration. The host is Ubuntu 24.04 x86_64:

```sh
sudo apt-get update
sudo apt-get install -y build-essential pkg-config ninja-build libglib2.0-dev \
  libpixman-1-dev libsodium-dev libfdt-dev python3-venv curl git device-tree-compiler
bash integration/salus_zkre/linux_setup.sh
.venv/bin/python integration/salus_zkre/run.py build
.venv/bin/python -m pytest -q integration/tests/test_salus_seed.py
.venv/bin/python integration/salus_zkre/run.py demo
```

Expect seven scenarios: healthy and WAIT accepted; BIST/recovery rejected;
DEAD and timeout return no certificate; lying-report and Trojan accepted as
known trust limits. Signed candidates also undergo negative signature, key,
nonce, subject and replay checks. The runner records source/artifact hashes,
logs, DER certificates and `integration/build/salus-zkre-results.json`.

See the [integration contract](integration_specification.md#executable-zkre-seed-integration--29-november-2026)
for the laboratory M-to-HS delegation fixture, enrollment and exact payload.
It does not verify a production DICE certificate chain or generate a private key
inside the guest. It does not implement the old profile's continuous telemetry.

## 4. Paper

```sh
sudo apt-get install -y latexmk texlive-latex-extra texlive-fonts-recommended
latexmk -pdf -interaction=nonstopmode -halt-on-error docs/zkre_entropy_evidence.tex
```

The output is `build/zkre_entropy_evidence.pdf`. The committed copy is in `pdf/`.
No Linux build or physical-source certification is implied by a PDF build.

## Recorded validation — 29 November 2026

Code revision `3602c27f3d15f406d03e926b24b37056da3d44e9`:

| Environment | Result |
|---|---|
| Ubuntu 24.04 x86_64; RISC-V GCC 13.2.0; Spike `c54717c22e89de5338e2b30ec540b7035ac6c634` | Native state-machine test, 12 seed/oracle cases and 88 historical Python tests passed |
| macOS arm64 | Same 12 seed cases; 88 Python model tests; 98 integration tests passed |
| macOS historical demos | 13 signed-pipeline verdicts plus secret-release round trip; seven Salus scenarios; standalone Spike scenarios passed |
| Paper | LaTeX build passed; rendered pages visually reviewed |

The first Linux runs exposed a missing Spike submodule setup step and an extra
internal CSR read in the newer simulator. Both were corrected; the oracle was
not relaxed. The adapter now handles `read_for_write()` without consuming another
sample. CI caches the pinned installed simulator, while rebuilding the project
plugin and collector on every run.

The table above is the historical seed-foundation validation record. The new
signed seed port has its own CI job and evidence artifacts. The legacy
newlib/proxy-kernel Linux recipe remains separately unvalidated. Successful synthetic tests are not physical entropy
validation or production attestation assurance.

### Signed seed port validation

Ubuntu 24.04 signed-flow run 46261372783 (private development repository)
passed at code revision `6c0c077` on 29 November 2026. Both workflow jobs passed.
The `salus-signed-seed-evidence` artifact contains the build/source hash records,
boot logs, signed DER certificates and `salus-zkre-results.json`.

| Scenario | Certificate | Independent appraisal |
|---|---|---|
| Healthy | Yes | Accept |
| WAIT between successful reads | Yes | Accept |
| BIST followed by recovery | Yes | Reject: sticky alarm |
| DEAD | No | Collection aborted |
| Polling timeout | No | Collection aborted |
| Lying reporter | Yes | Accept: explicit trust limit |
| Predictable-output Trojan | Yes | Accept: explicit trust limit |

The run also passed 19 signed-format unit tests and the guest permission,
invalid-pointer and unsupported-format checks. Every signed candidate was
subjected to altered-signature, wrong-key, wrong-nonce, wrong-subject and replay
negative checks. Subsequent commits add a full-context compiled Spike oracle
and strengthen the guest denial test to use a read destination.

This validates the laboratory signed seed pipeline, not production entropy
quality, production DICE enrollment, private guest key generation or continuous
telemetry. The older v5 Linux pipeline is not covered by this result.
