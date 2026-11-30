ROOT := $(abspath ../..)
PYTHON ?= $(ROOT)/.venv/bin/python
.PHONY: build run
build:
	cd "$(ROOT)" && "$(PYTHON)" integration/salus_zkre/prepare.py
	cd "$(ROOT)" && "$(PYTHON)" integration/salus_zkre/run.py build
run:
	cd "$(ROOT)" && "$(PYTHON)" integration/salus_zkre/run.py demo
