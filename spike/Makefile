# ZKee on Spike.
#
#   make            build the extension and the test program
#   make run        run the demo once, healthy source
#   make scenarios  coherent captures, adversaries and rollback, appraised off-target
#   make disasm     show the ZKee instructions in the compiled binary
#   make trace      spike instruction trace, disassembled with our mnemonics

SODIUM     ?= $(if $(wildcard /opt/homebrew/opt/libsodium),/opt/homebrew/opt/libsodium,/usr)
SPIKE      ?= spike
SPIKE_PREFIX ?= $(abspath $(dir $(shell command -v $(SPIKE)))/..)
SPIKE_INC  ?= $(SPIKE_PREFIX)/include
PK         ?= $(or $(shell command -v pk),/opt/homebrew/Cellar/riscv-pk/main/riscv64-unknown-elf/bin/pk)
RVGCC      ?= riscv64-unknown-elf-gcc
RVOBJDUMP  ?= riscv64-unknown-elf-objdump
PYTHON     ?= ../.venv/bin/python

ISA        := rv64gc_xzkae

# The spike binary is statically linked, so it holds its own copy of the
# extension registry. Do NOT link -lriscv here: leave the symbols undefined
# and let dlopen resolve them against the executable, or the extension
# registers itself into a registry nobody reads.
#
# libsodium is here for hashing only. The extension holds no key and signs
# nothing -- that is the platform Attesting Environment's job, modelled in
# ../mini-zkre/dice.py with a DICE-derived key.
CXXFLAGS   := -std=c++17 -O2 -fPIC -shared \
              -I$(SPIKE_INC) -I$(SODIUM)/include
ifeq ($(shell uname -s),Darwin)
CXXFLAGS += -undefined dynamic_lookup
endif
LDLIBS     := -L$(SODIUM)/lib -lsodium

.PHONY: all run scenarios disasm trace clean

all: libzkre_legacy.so zkre_demo

libzkre_legacy.so: zkre_ext.cc
	c++ $(CXXFLAGS) -o $@ $< $(LDLIBS)

zkre_demo: zkre_demo.c
	$(RVGCC) -march=rv64gc -mabi=lp64d -O2 -o $@ $<

run: all
	$(SPIKE) --extlib=./libzkre_legacy.so --isa=$(ISA) $(PK) zkre_demo

scenarios: all
	$(PYTHON) run_scenarios.py -v

disasm: zkre_demo
	@echo "ZKee instructions as emitted by an unpatched assembler:"
	@$(RVOBJDUMP) -d zkre_demo | grep -E "\.insn\s+4, 0x[0-9a-f]{6}(0b|8b)" | sed 's/^/  /'
	@echo "and how Spike disassembles them, with the extension loaded:"
	@spike -l --extlib=./libzkre_legacy.so --isa=$(ISA) $(PK) zkre_demo 2>&1 \
	  | grep -oE "zkae\.[a-z]+ .*" | sort -u | sed 's/^/  /'

trace: all
	spike -l --log-commits --extlib=./libzkre_legacy.so --isa=$(ISA) $(PK) zkre_demo \
	  2>&1 | grep -iE "zkae" | head -20

clean:
	rm -f libzkre_legacy.so zkre_demo
