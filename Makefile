override export LAB := $(value LAB)
override export RUN_ID := $(value RUN_ID)
override export SCENARIO := $(value SCENARIO)

PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.DEFAULT_GOAL := help
.PHONY: help test-static test-integration build-images preflight render up verify fault collect down site

help:
	@echo "targets: test-static test-integration build-images preflight render up verify fault collect down site"
	@echo "labs (LAB=...) with their fault scenarios (SCENARIO=...), optional RUN_ID=...:"
	@$(PYTHON) -c 'from scripts.runtime import SCENARIOS; print(*(f"  {lab}: " + (" ".join(names) or "no fault scenarios") for lab, names in SCENARIOS.items()), sep="\n")'

test-static:
	$(PYTHON) -m pytest -q tests/unit

test-integration:
	EFL_INTEGRATION=1 $(PYTHON) -m pytest -q -s tests/integration

build-images:
	bash scripts/build-images.sh

preflight render up verify fault collect down:
	$(PYTHON) -m scripts.lab $@

site:
	cd .site && npm ci --no-audit --no-fund && npm run check
