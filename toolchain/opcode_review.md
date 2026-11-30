# Opcode allocation review

Reviewed 2026-08-19 against the official `riscv/riscv-opcodes` repository at
commit `5f869fc6fead9a58a05ac2715accb8e7635e6315`, including ratified and
unratified extension files.

## Confirmed prototype allocation

The executable prototype uses `custom-0` major opcode `0001011` (`0x0b`),
`funct7=0000000`, and `funct3=000..011`. The RISC-V unprivileged ISA opcode map
states that `custom-0` through `custom-3` will be avoided by future standard
extensions and recommends them for custom extensions. The four ZKee encodings
are disjoint within that custom namespace. This is the confirmed allocation for
the pre-ratification Python/Spike prototype.

## Standard encoding candidate, not an allocation

If a standard encoding under scalar `OP` (`0110011`) is later requested, the
current collision-free candidate is:

| Instruction | funct7 | funct3 | opcode |
|---|---|---|---|
| `zkae.rnd` | `0010110` (`0x16`) | `000` | `OP` (`0x33`) |
| `zkae.est` | `0010110` (`0x16`) | `001` | `OP` (`0x33`) |
| `zkae.info` | `0010110` (`0x16`) | `010` | `OP` (`0x33`) |
| `zkae.ctrl` | `0010110` (`0x16`) | `011` | `OP` (`0x33`) |

All eight `funct3` slots in row `0x16` were unclaimed at the reviewed registry
commit. This proves current non-collision, not a reservation or promise that
RISC-V International will allocate the row.

The earlier statement that rows `0x15` through `0x17` were entirely free was
wrong. `aes32dsi` overlaps `0x15/funct3=0`, and `aes32dsmi` overlaps
`0x17/funct3=0`; their `bs` operand occupies bits 31:30, so checking only one
fully fixed `funct7` spelling can miss the overlap. Row `0x14` also contains
`bset`, `xperm4`, `xperm8` and other registered encodings.

## Reproduce

```sh
git clone --depth 1 https://github.com/riscv/riscv-opcodes.git /tmp/riscv-opcodes
PYTHONPATH=/tmp/riscv-opcodes/src \
  python3 -m riscv_opcodes -c 'rv*' 'unratified/rv*'
python3 toolchain/scan_op_space.py --registry /tmp/riscv-opcodes \
  --check 0x14/1 0x15/0 0x16/0 0x16/1 0x16/2 0x16/3 0x17/0
```

The installed-binutils scan remains useful as a second implementation check,
but the official opcode registry is authoritative. Repeat the registry check
immediately before any proposal or allocation request.
