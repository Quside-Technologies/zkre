#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo 'Requires Linux x86_64'; exit 1; }
# Host packages are installed separately (see the Linux run guide).
python3 -m venv .venv
.venv/bin/python -m pip install -r integration/requirements.txt
mkdir -p integration/build/tools
curl -fL https://github.com/bazelbuild/bazel/releases/download/6.0.0/bazel-6.0.0-linux-x86_64 -o integration/build/tools/bazel
curl -fL https://github.com/bazelbuild/bazel/releases/download/6.0.0/bazel-6.0.0-linux-x86_64.sha256 -o integration/build/tools/bazel.sha256
(cd integration/build/tools && sed 's/bazel-6.0.0-linux-x86_64/bazel/' bazel.sha256 | sha256sum -c -)
chmod +x integration/build/tools/bazel
.venv/bin/python integration/salus_zkre/prepare.py
python3 -m venv integration/build/qemu-python
integration/build/qemu-python/bin/python -m pip install meson==1.7.2 pycotap==1.3.1 distlib==0.3.9
mkdir -p integration/build/qemu-zkre/build-zkre
cd integration/build/qemu-zkre/build-zkre
../configure --python="$ROOT/integration/build/qemu-python/bin/python" \
  --target-list=riscv64-softmmu --disable-docs --disable-gtk --disable-sdl \
  --disable-tools --disable-user --disable-slirp --disable-werror --extra-cxxflags=-std=c++17
