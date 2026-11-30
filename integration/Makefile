PYTHON ?= ../.venv/bin/python
RVGCC ?= riscv64-unknown-elf-gcc
CXX ?= c++
SODIUM ?= $(if $(wildcard /opt/homebrew/opt/libsodium),/opt/homebrew/opt/libsodium,/usr)
SPIKE ?= spike
SPIKE_PREFIX ?= $(abspath $(dir $(shell command -v $(SPIKE)))/..)
SPIKE_INC ?= $(SPIKE_PREFIX)/include
UNAME := $(shell uname -s)
SHARED := -shared
ifeq ($(UNAME),Darwin)
SHARED += -undefined dynamic_lookup
endif

.PHONY: all baseline demo test
all: baseline
	$(MAKE) build/libzkre_legacy.so build/collector

baseline:
	$(PYTHON) prepare_baseline.py

build/libzkre_legacy.so: build/baseline/spike/zkre_ext.cc
	$(CXX) -std=c++17 -O2 -fPIC $(SHARED) -I$(SPIKE_INC) -I$(SODIUM)/include -o $@ $< -L$(SODIUM)/lib -lsodium

build/collector: collector.c zkre_io.h
	$(RVGCC) -march=rv64gc -mabi=lp64d -std=c11 -Wall -Wextra -Werror -O2 -o $@ collector.c

demo: all
	$(PYTHON) demo.py

test: all
	$(PYTHON) -m pytest -q tests
