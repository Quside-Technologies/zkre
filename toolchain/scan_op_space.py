#!/usr/bin/env python3
"""Map the free encoding space in the RISC-V OP major opcode.

Assembles all 128x8 (funct7, funct3) combinations under OP (0110011) and asks
the disassembler which of them are already a defined instruction. Whatever
comes back as a bare `.insn` is unclaimed by the toolchain.

This is how the collision between an early draft of ZKee and `bset` (Zbs) was
found. The prototype now lives in custom-0, so this script is not on the
critical path -- it is here for the day a standard allocation in OP is
pursued. It is a necessary condition for an allocation, not a sufficient one:
the RISC-V opcodes registry is the authority, not binutils.

    python scan_op_space.py
    python scan_op_space.py --check 0x15/0 0x15/1 0x15/2
    python scan_op_space.py --registry /tmp/riscv-opcodes --check 0x16/0 0x16/1
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

OP = 0x33
R_SLOT_MASK = 0xFE00_707F  # funct7, funct3 and 7-bit major opcode
ARCH = ("rv64gc_zba_zbb_zbc_zbs_zbkb_zbkc_zbkx"
        "_zknd_zkne_zknh_zksed_zksh")
PREFIX = "riscv64-unknown-elf-"


def toolchain() -> tuple[str, str]:
    gcc, objdump = PREFIX + "gcc", PREFIX + "objdump"
    for tool in (gcc, objdump):
        if shutil.which(tool) is None:
            sys.exit(f"{tool} not found on PATH (brew install riscv-gnu-toolchain)")
    return gcc, objdump


def scan() -> tuple[set, dict]:
    gcc, objdump = toolchain()
    with tempfile.TemporaryDirectory() as tmp:
        src, obj = Path(tmp) / "scan.S", Path(tmp) / "scan.o"
        body = "\n".join(f"    .insn r 0x{OP:02x}, {f3}, {f7}, a0, a1, a2"
                         for f7 in range(128) for f3 in range(8))
        src.write_text(f"    .text\n    .globl _start\n_start:\n{body}\n")
        subprocess.run([gcc, f"-march={ARCH}", "-c", str(src), "-o", str(obj)],
                       check=True, capture_output=True)
        dis = subprocess.run([objdump, "-d", str(obj)],
                             check=True, capture_output=True, text=True).stdout

    free, used = set(), {}
    for line in dis.splitlines():
        m = re.match(r"\s+[0-9a-f]+:\s+([0-9a-f]{8})\s+(\S+)", line)
        if not m:
            continue
        word, mnem = int(m.group(1), 16), m.group(2)
        key = ((word >> 25) & 0x7F, (word >> 12) & 0x7)
        (free.add(key) if mnem == ".insn" else used.__setitem__(key, mnem))
    return free, used


def runs(values: list[int]) -> list[tuple[int, int]]:
    out, start, prev = [], None, None
    for v in values:
        if start is None:
            start = prev = v
        elif v == prev + 1:
            prev = v
        else:
            out.append((start, prev))
            start = prev = v
    if start is not None:
        out.append((start, prev))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", nargs="*", default=["0x14/1", "0x15/0"],
                    help="funct7/funct3 pairs to report on, e.g. 0x14/1. The "
                         "defaults show the collision that was found and one "
                         "free neighbour")
    ap.add_argument("--registry", type=Path,
                    help="path to an official riscv-opcodes checkout; its "
                         "generated instruction dictionary is checked too")
    args = ap.parse_args()

    free, used = scan()
    print(f"march: {ARCH}")
    print(f"OP slots: 1024   defined: {len(used)}   free: {len(free)}\n")

    whole = [f7 for f7 in range(128) if all((f7, f3) in free for f3 in range(8))]
    print("funct7 rows entirely free:")
    for a, b in runs(whole):
        print(f"  0b{a:07b}-0b{b:07b}  (0x{a:02x}-0x{b:02x}, {(b - a + 1) * 8} encodings)")

    print("\nrequested slots:")
    for spec in args.check:
        f7s, f3s = spec.split("/")
        f7, f3 = int(f7s, 0), int(f3s, 0)
        state = "free" if (f7, f3) in free else f"TAKEN by {used[(f7, f3)]}"
        print(f"  funct7=0b{f7:07b} funct3={f3}  ->  {state}")

    if args.registry:
        registry = args.registry.resolve()
        generated = registry / "instr_dict.json"
        if not generated.exists():
            import os
            subprocess.run(
                [sys.executable, "-m", "riscv_opcodes", "-c", "rv*",
                 "unratified/rv*"], cwd=registry, check=True,
                env={**os.environ, "PYTHONPATH": str(registry / "src")})
        instructions = json.loads(generated.read_text())
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=registry, check=True,
            capture_output=True, text=True).stdout.strip()
        print(f"\nofficial registry: {commit}")
        for spec in args.check:
            f7s, f3s = spec.split("/")
            f7, f3 = int(f7s, 0), int(f3s, 0)
            candidate = (f7 << 25) | (f3 << 12) | OP
            hits = []
            for name, fields in instructions.items():
                mask, match = int(fields["mask"], 16), int(fields["match"], 16)
                # Two encodings overlap when every bit constrained by both
                # patterns agrees. This also catches instructions that use
                # part of funct7 as an operand or constrain register fields.
                common = R_SLOT_MASK & mask
                if candidate & common == match & common:
                    hits.append(name)
            state = "free" if not hits else "TAKEN by " + ", ".join(hits)
            print(f"  funct7=0b{f7:07b} funct3={f3}  ->  {state}")


if __name__ == "__main__":
    main()
