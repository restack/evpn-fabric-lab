override export LAB := $(value LAB)
override export RUN_ID := $(value RUN_ID)
override export SCENARIO := $(value SCENARIO)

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
