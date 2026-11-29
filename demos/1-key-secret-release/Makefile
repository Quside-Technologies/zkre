# Presentation entry point for the existing Spike/host-model demo.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)
PYTHON ?= $(ROOT)/.venv/bin/python
.DEFAULT_GOAL := help
.PHONY: help build run
help:
	@echo 'After the repository prerequisites: make build, then make run.'
build:
	$(MAKE) -C "$(ROOT)/integration" all PYTHON="$(PYTHON)"
run:
	cd "$(ROOT)" && "$(PYTHON)" integration/demo.py
