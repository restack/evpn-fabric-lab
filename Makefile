# Developer entry points (PLAN.md section 5).
#
# LAB, RUN_ID and SCENARIO reach scripts.lab only through the environment: make passes
# command-line variables to recipes as environment variables, and no recipe expands them.
# scripts.lab validates every value before using it.
#
#   make up LAB=01-l3-clos [RUN_ID=demo]
#   make fault LAB=01-l3-clos SCENARIO=active-uplink-down [RUN_ID=demo]

PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.DEFAULT_GOAL := help
.PHONY: help test-static test-integration build-images preflight render up verify fault collect down

help:
	@echo "targets: test-static test-integration build-images preflight render up verify fault collect down"
	@echo "labs: 00-compatibility 01-l3-clos (LAB=...), optional RUN_ID=..., fault needs SCENARIO=..."

test-static:
	$(PYTHON) -m pytest -q tests/unit

test-integration:
	EFL_INTEGRATION=1 $(PYTHON) -m pytest -q -s tests/integration

build-images:
	bash scripts/build-images.sh

preflight render up verify fault collect down:
	$(PYTHON) -m scripts.lab $@
