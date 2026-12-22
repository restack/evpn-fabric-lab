override export LAB := $(value LAB)
override export RUN_ID := $(value RUN_ID)
override export SCENARIO := $(value SCENARIO)
override export EVE_NIC := $(value EVE_NIC)
override export EVE_MAC := $(value EVE_MAC)
override export EVE_PROFILE := $(value EVE_PROFILE)

PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.DEFAULT_GOAL := help
.PHONY: help test-static test-integration build-images preflight render up verify fault collect down site eve-plan eve-export eve-attach eve-check eve-detach
.PHONY: eve-ce-plan eve-ce-up eve-ce-check

help:
	@echo "targets: test-static test-integration build-images preflight render up verify fault collect down site"
	@echo "EVE-NG (LAB=03-evpn-l2 RUN_ID=...): eve-plan|eve-export [EVE_PROFILE=base|leaf3] eve-attach EVE_NIC=... eve-check EVE_MAC=... eve-detach"
	@echo "EVE-NG (LAB=04-irb-external): eve-ce-plan, eve-ce-up RUN_ID=... EVE_NIC=..., eve-ce-check RUN_ID=..., collect, down"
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

eve-plan:
	$(PYTHON) -m scripts.eve_plan

eve-export:
	$(PYTHON) -m scripts.eve_export

eve-attach eve-check eve-detach:
	$(PYTHON) -m scripts.eve $(@:eve-%=%)

eve-ce-plan eve-ce-up eve-ce-check:
	$(PYTHON) -m scripts.eve_ce $(@:eve-ce-%=%)

site:
	cd .site && npm ci --no-audit --no-fund && npm run check
