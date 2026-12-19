import json
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest

from scripts import convergence_capture, convergence_state, convergence_timing, fault, fault_probe, lab
from scripts import mh_paths, mh_sources, verify_mh_wire
from scripts.runtime import Interrupted, MH_FAULTS
from tests.unit.mh_samples import manifest


@pytest.fixture
def run(tmp_path, monkeypatch):
    trial = SimpleNamespace(manifest=manifest(tmp_path), path=tmp_path, edits=[], events=[], streams=[], baseline=True,
                            crash=None, change_error=None, restore_error=None, drift=False, record_drop=False)
    trial.lab = trial.manifest["lab"]

    def execute(node, *cmd, **kwargs):
        if cmd == ("vtysh", "-c", "show running-config"):
            text = f"hostname {node}\n"
            if trial.edits and trial.drift and node == "spine1":
                text += "router bgp 5\n"
            return text
        trial.edits.append((node, *cmd))
        if len(trial.edits) == 1 and trial.change_error:
            raise trial.change_error
        if len(trial.edits) == 2 and trial.restore_error:
            raise trial.restore_error
        return ""

    class Stream:
        def __init__(self, client, node, src, dst, path, payload, pmtu, pattern, *, identifier):
            self.node, self.log = node, path
            self.src = src
            self.log.write_text("test")
            self.proc = SimpleNamespace(poll=lambda: None)
            self.marks = {"start": time.monotonic()}
            self.identifier, self.pattern = identifier, pattern
            self.wall_minus_monotonic = 1000.0
            self.exited_early = None
            self.closed = False
            trial.streams.append(self)

        def mark(self, key):
            self.marks[key] = time.monotonic()
            return self.marks[key]

        def wait_streak(self, since, need, deadline):
            return True

        def stop(self):
            self.mark("stop")
            self.marks["drift"] = 0
            self.closed = True

    class Capture:
        def __init__(self, client, folder, taps, *, udp_port):
            assert udp_port == 45100 and len(taps) == 10
            folder.mkdir()
            self.taps = taps
            self.status = {f"{n}-{dev}": {"complete": not trial.record_drop} for n, dev in taps}

        def __enter__(self):
            trial.events.append("capture")
            return self

        def __exit__(self, *args):
            trial.events.append("close")

    def measure(lab, key, *args, **kwargs):
        trial.events.append(key)
        ok = trial.baseline or not key.endswith(".before")
        lab.add(key, ok, "hosta", {"ok": True}, {"ok": ok})
        return {"ok": True} if ok else None

    def detect(lab, samples, **kw):
        return {k: measure(lab, k) for k in samples}

    def send(*args):
        trial.events.append("during-wire")
        if trial.crash:
            raise trial.crash

    def replay(s, directory, *, interval):
        marks = trial.streams[0].marks
        assert interval == (marks["injected"] + 1000, marks["repair"] + 1000)
        return {"echo_replies": 3}

    trial.exec = execute
    monkeypatch.setattr(fault_probe, "Stream", Stream)
    monkeypatch.setattr(convergence_capture, "Capture", Capture)
    monkeypatch.setattr(convergence_state, "poll", measure)
    monkeypatch.setattr(convergence_state, "poll_many", detect)
    monkeypatch.setattr(mh_paths, "selection", lambda *args: {"probe": "eth1", "control": "eth2"})
    monkeypatch.setattr(mh_paths, "replay", lambda *args: [{"seq": 1}])
    monkeypatch.setattr(mh_paths, "coverage", lambda *args: {"before": ["eth1", "eth2"]})
    monkeypatch.setattr(convergence_timing, "assess", lambda *args: ({"clock": (True, {}, {})}, []))
    monkeypatch.setattr(verify_mh_wire, "send", send)
    monkeypatch.setattr(verify_mh_wire, "replay", replay)
    return trial


def attempt(run, scenario):
    directory, = (run.path / "faults" / scenario).iterdir()
    return directory, {row["id"]: row for row in json.loads((directory / "checks.json").read_text())}


def test_missing_inject_and_restore_records_cannot_authorize_another_fault(run, monkeypatch):
    run.restore_error = RuntimeError("restore command failed")
    save = fault.FaultRun.save

    def lose_action_record(self, name, value):
        if name in ("fault.inject.json", "fault.restore.json"):
            raise OSError("evidence disk full")
        return save(self, name, value)

    monkeypatch.setattr(fault.FaultRun, "save", lose_action_record)
    results = fault.fault(run, "member1-down")
    ids = {c["id"]: c["passed"] for c in results}
    assert "fault.inject" not in ids and "fault.restore" not in ids
    assert ids["fault.config.restored"] and ids["fault.path-confirmation"]
    assert not ids["fault.error"] and all(stream.closed for stream in run.streams)
    step = {"command": "fault", "scenario": "member1-down", "attempt": "first"}
    lab.write_json(run.path / "results.json", {"events": [
        {**step, "phase": "pre", "passed": True},
        {**step, "phase": "inject", "passed": False, "checks": results},
    ]})
    with pytest.raises(RuntimeError, match="unconfirmed cleanup"):
        lab.require_repaired(run)


@pytest.mark.parametrize("scenario", MH_FAULTS)
def test_before_both_streams_change_during_restore_and_full_after(run, scenario):
    results = fault.fault(run, scenario)
    directory, checks = attempt(run, scenario)
    assert len(results) == len(checks) and all(r["passed"] for r in results)
    assert [(s.identifier, s.pattern) for s in run.streams] == [(1110, "a6"), (1112, "b6")]
    assert all(s.closed for s in run.streams)
    assert len(run.edits) == 2
    assert run.events[0] == "capture" and run.events[-1] == "close"
    assert run.events[-4:-1] == ["fault.state.during", "during-wire", "fault.state.after"]
    assert run.events.index("fault.state.before") < run.events.index("fault.state.during")
    assert set(checks) >= {
        "fault.state.before", "fault.state.during", "fault.state.after", "fault.config.before",
        "fault.config.restored", "fault.restore", "fault.inject", "fault.path-confirmation", "fault.members",
        "fault.capture", "fault.paths.probe", "fault.paths.control", "fault.wire",
    }
    assert set(k for k in checks if k.startswith("fault.detect.")) == (
        {"fault.detect.df"} if scenario == "df-preference" else {"fault.detect.carrier", "fault.detect.ead", "fault.detect.group"}
    )
    config = json.loads((directory / "contract.json").read_text())
    assert config["identifiers"] == {"probe": 1110, "control": 1112}
    assert config["flows"]["probe"]["fault_bound_s"] == 3
    assert config["flows"]["probe"]["expect"] == ("uninterrupted" if scenario == "df-preference" else "recover")
    assert len(json.loads((directory / "events.json").read_text())) == 2


def test_no_change_on_an_incomplete_before_view(run):
    run.baseline = False
    assert not all(r["passed"] for r in fault.fault(run, MH_FAULTS[0]))
    assert not run.edits and all(s.closed for s in run.streams)


def test_selected_source_is_bound_to_both_the_contract_and_the_live_stream(run, monkeypatch):
    selected = "192.168.10.25"
    run.manifest["multihoming"].update(control_ip="192.168.10.24", control_alternates=[selected])

    def replay(segment, directory):
        assert run.events == ["prepare"] and directory.name == "sources"
        return replace(segment, control_source=selected), {"control_ip": selected}

    monkeypatch.setattr(mh_sources, "capture", lambda *args: run.events.append("prepare"))
    monkeypatch.setattr(mh_sources, "replay", replay)
    assert all(r["passed"] for r in fault.fault(run, "member1-down"))
    directory, checks = attempt(run, "member1-down")
    assert checks["fault.source-selection"]["observed"] == {"control_ip": selected}
    assert json.loads((directory / "contract.json").read_text())["flows"]["control"]["src"] == selected
    assert [s.src for s in run.streams] == ["192.168.10.12", selected]
    assert run.manifest["multihoming"]["control_ip"] == "192.168.10.24"


def test_no_timed_probes_or_change_when_no_source_covers_both_members(run, monkeypatch):
    run.manifest["multihoming"].update(control_ip="192.168.10.24", control_alternates=["192.168.10.25"])

    def collision(*args):
        raise ValueError("no disjoint source")

    monkeypatch.setattr(mh_sources, "capture", lambda *args: None)
    monkeypatch.setattr(mh_sources, "replay", collision)
    results = fault.fault(run, "member1-down")
    assert any(not r["passed"] and "no disjoint source" in r["observed"] for r in results)
    directory, checks = attempt(run, "member1-down")
    assert checks["fault.config.restored"]["passed"]
    assert not run.edits and not run.streams and not run.events
    assert json.loads((directory / "events.json").read_text()) == []


def test_no_change_if_the_two_ping_ids_cannot_cover_both_members(run, monkeypatch):
    def collision(*args):
        raise ValueError("both streams on eth1")
    monkeypatch.setattr(mh_paths, "selection", collision)
    rows = fault.fault(run, MH_FAULTS[0])
    assert any(not r["passed"] for r in rows)
    assert not run.edits and all(s.closed for s in run.streams)


@pytest.mark.parametrize("where", ["crash", "change_error"])
@pytest.mark.parametrize("exception", [RuntimeError, KeyboardInterrupt])
def test_cleanup_even_if_the_change_reply_is_lost_or_the_wire_window_is_interrupted(run, where, exception):
    setattr(run, where, exception("aborted"))
    if exception is KeyboardInterrupt:
        with pytest.raises(Interrupted):
            fault.fault(run, MH_FAULTS[0])
    else:
        assert not all(r["passed"] for r in fault.fault(run, MH_FAULTS[0]))
    assert [e[-1] for e in run.edits] == ["down", "up"]
    assert all(s.closed for s in run.streams)
    _, checks = attempt(run, MH_FAULTS[0])
    for key in ("fault.restore", "fault.state.after", "fault.config.restored"):
        assert checks[key]["passed"] is True


@pytest.mark.parametrize("where,key", [
    ("restore_error", "fault.restore"), ("drift", "fault.config.restored"), ("record_drop", "fault.capture"),
])
def test_bad_restore_or_capture_is_reported_independently(run, where, key):
    setattr(run, where, RuntimeError("error") if where == "restore_error" else True)
    fault.fault(run, "df-preference")
    _, checks = attempt(run, "df-preference")
    assert checks[key]["passed"] is False


@pytest.mark.parametrize("scenario", ["spine-down", "wrong-name"])
def test_reject_before_any_command(run, scenario):
    with pytest.raises(ValueError):
        fault.fault(run, scenario)
    assert not run.edits and not run.streams and not (run.path / "faults").exists()


@pytest.mark.parametrize("missing", ["fault.restore", "fault.state.after", "fault.config.restored"])
def test_next_attempt_blocked_if_an_old_change_is_unconfirmed(run, missing):
    step = {"command": "fault", "scenario": MH_FAULTS[0], "passed": True, "attempt": "first"}
    checks = [{"id": key, "passed": True}
              for key in ("fault.inject", "fault.restore", "fault.state.after", "fault.config.restored") if key != missing]
    lab.write_json(run.path / "results.json", {"events": [
        {**step, "phase": "pre"}, {**step, "phase": "inject", "checks": checks}, {**step, "phase": "post"},
    ]})
    with pytest.raises(RuntimeError, match="redeploy"):
        lab.fault(run, MH_FAULTS[1], 1)
    assert not run.edits and not run.streams
