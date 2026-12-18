import copy
import json
import shutil

import pytest
import test_fault_tenants as fake

from scripts import fault, fault_tenants
from tests.integration import fault_states

make = fake.make


@pytest.fixture
def recorded(make):
    run = make()
    checks = fault.fault(run, fake.SCENARIO)
    assert all(c["passed"] for c in checks), checks
    (directory,) = (run.path / "faults" / fake.SCENARIO).iterdir()
    for name, pattern in zip(("probe", "control"), run.patterns, strict=True):
        log = directory / f"{name}.log"
        pid, output = log.read_text().split("\n", 1)
        log.write_text(f"{pid}\nPATTERN: 0x{pattern}\nPING 192.168.20.12 (192.168.20.12) from 192.168.10.11 : 120(148) bytes of data.\n{output}")
    return run, directory, {"scenario": fake.SCENARIO, "checks": checks}


def test_replay_identifies_both_streams_at_the_same_ip(recorded):
    run, _, event = recorded
    assert fault_states.check_tenants(run.path, run.manifest, event) == {
        "probe": ("192.168.20.12", "outage"), "control": ("192.168.20.12", "uninterrupted")}
    for key, value in (("node", "hosta"), ("evidence", "wrong.json")):
        damaged = copy.deepcopy(event)
        for check in damaged["checks"]:
            if check["id"] == "fault.control.clock":
                check[key] = value
        with pytest.raises(AssertionError):
            fault_states.check_tenants(run.path, run.manifest, damaged)
    for check_id in ("fault.config.before", "fault.config.restored", "fault.probe.repair", "fault.control.fault"):
        missing = [c for c in event["checks"] if c["id"] != check_id]
        with pytest.raises(AssertionError):
            fault_states.check_tenants(run.path, run.manifest, {**event, "checks": missing})


def test_raw_snapshots_and_log_headers_bind_the_results(recorded):
    run, folder, event = recorded
    edits = [
        ("probe.log", "PATTERN: 0xaa", "PATTERN: 0xcc"),
        ("control.log", "PATTERN: 0xcc", "PATTERN: 0xaa"),
        ("probe.log", "from 192.168.10.11", "from 192.168.10.12"),
        ("control.log", "192.168.20.12", "192.168.20.13"),
        ("fault.config.before/leaf1/show-running-config.txt", "tenant-b", "extra"),
        ("fault.config.restored/leaf2/show-running-config.txt", "tenant-a", "blue"),
        ("fault.state.during/leaf2/show-running-config.txt", "exit", "exit\nroute-map OTHER permit 10"),
        ("events.json", "hostd", "hostb"),
    ]
    for relative, old, new in edits:
        file = folder / relative
        text = file.read_text()
        assert old in text
        file.write_text(text.replace(old, new))
        with pytest.raises(AssertionError):
            fault_states.check_tenants(run.path, run.manifest, event)
        file.write_text(text)
    fault_states.check_tenants(run.path, run.manifest, event)


def test_a_missing_withdrawal_fails_even_if_the_producer_accepts_it(recorded, monkeypatch):
    run, folder, event = recorded
    before, during = (folder / f"fault.state.{p}" for p in ("before", "during"))
    shutil.copytree(before, during, dirs_exist_ok=True)
    initial = json.loads((before / "expected.json").read_text())
    monkeypatch.setattr(fault_tenants, "expect", lambda fabric, phase: initial)
    with pytest.raises(AssertionError):
        fault_states.check_tenants(run.path, run.manifest, event)
