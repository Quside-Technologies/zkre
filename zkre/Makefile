PYTHON ?= ../.venv/bin/python
CXX ?= c++
RVGCC ?= riscv64-unknown-elf-gcc
SPIKE ?= spike
SPIKE_PREFIX ?= $(abspath $(dir $(shell command -v $(SPIKE)))/..)
SPIKE_INC ?= $(SPIKE_PREFIX)/include
SODIUM_FLAGS ?= $(shell pkg-config --cflags --libs libsodium)
SHARED = -shared
ifeq ($(shell uname -s),Darwin)
SHARED += -undefined dynamic_lookup
endif
.PHONY: all test clean
all: build/libzkre.so build/demo build/context_demo
build:
	mkdir -p $@
build/libzkre.so: spike_ext.cc engine.h source.h | build
	$(CXX) -std=c++17 -Wall -Wextra -Werror -O2 -fPIC $(SHARED) -I$(SPIKE_INC) $< -o $@ $(SODIUM_FLAGS)
build/demo: demo.c start.S link.ld | build
	$(RVGCC) -march=rv64gc -mabi=lp64d -mcmodel=medany -mno-relax -ffreestanding -fno-builtin -nostdlib -nostartfiles -Wall -Wextra -Werror -O2 -T link.ld start.S demo.c -o $@
build/context_demo: context_demo.c demo.c start.S link.ld | build
	$(RVGCC) -march=rv64gc -mabi=lp64d -mcmodel=medany -mno-relax -ffreestanding -fno-builtin -nostdlib -nostartfiles -Wall -Wextra -Werror -O2 -T link.ld start.S context_demo.c -o $@
build/engine_test: engine_test.cc engine.h | build
	$(CXX) -std=c++17 -Wall -Wextra -Werror -O2 $< -o $@ $(SODIUM_FLAGS)
test: all build/engine_test
	./build/engine_test
	$(PYTHON) -m pytest -q test_seed.py
clean:
	rm -rf build
