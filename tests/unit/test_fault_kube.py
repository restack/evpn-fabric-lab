import hashlib
import json
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from scripts import fault, fault_kube, kube, lab, render
from scripts.runtime import Interrupted, Run
from scripts.verify_kube import Phase


@pytest.mark.parametrize("change,steady", [
    ({}, True), ({"up": 1797656715}, True), ({"up": 1797656717}, True),
    ({"up": 1797656714}, False), ({"up": 1797656718}, False),
    ({"updates": 6}, False), ({"updates": 4}, False), ({"established": 2}, False),
    ({"dropped": 1}, False), ({"up": 1797656715, "updates": 6}, False),
])
@pytest.mark.parametrize("leaf", ["leaf1", "leaf2"])
def test_cluster_move_allows_one_second_of_epoch_rounding_only(leaf, change, steady):
    before = {node: {"up": 1797656716, "updates": 5, "established": 1, "dropped": 0} for node in ("leaf1", "leaf2")}
    after = {**before, leaf: {**before[leaf], **change}}
    assert fault_kube.sessions_steady(before, after) is steady


@pytest.fixture
def run(tmp_path):
    render.render("08-kubernetes-cilium", "trial", tmp_path)
    source = tmp_path / fault_kube.POD_FILE
    inputs = {fault_kube.POD_FILE: hashlib.sha256(source.read_bytes()).hexdigest()}
    (tmp_path / "run.json").write_text(json.dumps({"inputs": inputs}))
    return Run(tmp_path)


def test_withdrawal_never_replaces_the_service(run):
    steps, repair = fault_kube.plan(run, "service-withdraw", None, "id")
    assert [s.phase for s in steps] == [
        Phase("leaf2"), Phase(None), Phase(), Phase(policy="Cluster"), Phase("leaf2", "Cluster"),
    ]
    assert repair.phase == Phase()
    commands = [cmd for step in [*steps, repair] for cmd in step.commands]
    assert {cmd[1] for cmd in commands} == {"scale", "rollout", "patch"}
    assert [json.loads(cmd[-1]) for cmd in commands if cmd[1] == "patch"] == [
        {"spec": {"externalTrafficPolicy": value}} for value in ("Cluster", "Local")
    ]
    assert steps[0].commands == steps[-1].commands
    assert steps[0].commands[1][1:4] == ("rollout", "status", "deployment/backend-leaf2")


@pytest.mark.parametrize("scenario,expected,undo", [
    ("pod-cidr", ("kubectl", "create", "-f"), ("kubectl", "delete", "ciliumbgpadvertisement", "pod-cidr")),
    ("worker-down", ("docker", "pause", "id"), ("docker", "unpause", "id")),
    ("active-uplink-down", ("leaf1", "ip", "link", "set", "dev", "eth2", "down"),
     ("leaf1", "ip", "link", "set", "dev", "eth2", "up")),
])
def test_fault_targets_one_resource_and_repairs_it(run, scenario, expected, undo):
    (step,), repair = fault_kube.plan(run, scenario, "spine2", "id")
    assert step.commands[0][:len(expected)] == expected
    assert repair.commands[0][:len(undo)] == undo
    assert repair.phase == Phase()


def test_session_shutdown_uses_the_worker_in_the_tenant_vrf(run):
    (step,), repair = fault_kube.plan(run, "session-down", None, "id")
    prefix = ("leaf1", "vtysh", "-c", "configure terminal", "-c", "router bgp 65101 vrf tenant-a", "-c")
    assert step.commands == ((*prefix, "neighbor 192.168.10.11 shutdown"),)
    assert repair.commands == ((*prefix, "no neighbor 192.168.10.11 shutdown"),)


def test_refuse_a_modified_advertisement_or_an_unknown_uplink(run):
    (run.path / fault_kube.POD_FILE).write_text("kind: SomethingElse")
    with pytest.raises(RuntimeError, match="changed since make up"):
        fault_kube.plan(run, "pod-cidr", None, "id")
    with pytest.raises(ValueError):
        fault_kube.plan(run, "active-uplink-down", "not-a-spine", "id")
    with pytest.raises(ValueError):
        fault.fault(run, "tenant-import-withdraw")


@pytest.fixture
def experiment(run, monkeypatch):
    calls = []
    api = SimpleNamespace(run=run, kubectl=lambda *args, **kw: calls.append(args) or "")
    worker = kube.workers(run.name)["leaf1"]
    monkeypatch.setattr(kube, "client", lambda r: nullcontext(api))
    monkeypatch.setattr(kube, "_owned", lambda *a, **kw: (None, {worker: {"Id": "test-worker-id"}}))
    monkeypatch.setattr(fault_kube, "configuration", lambda *a: {"baseline": True})
    cls = fault_kube.Experiment
    monkeypatch.setattr(cls, "control_start", lambda self: setattr(self, "control", SimpleNamespace(mark=calls.append)))
    monkeypatch.setattr(cls, "control_stop", lambda self: calls.append("stop"))
    monkeypatch.setattr(cls, "begin", lambda self, step: setattr(self, "series", SimpleNamespace(settle=lambda: None)))
    monkeypatch.setattr(cls, "finish", lambda self: None)
    monkeypatch.setattr(cls, "state", lambda self, name, phase: calls.append(name))
    return calls


@pytest.mark.parametrize("problem", ["failure", "interrupt", "recording"])
def test_pause_is_undone_even_if_the_action_or_recording_raises(run, experiment, monkeypatch, problem):
    def docker(*args):
        experiment.append(args)
        if args[0] == "pause":
            if problem == "interrupt":
                raise KeyboardInterrupt()
            if problem == "failure":
                raise RuntimeError("no reply from docker")
        return "ok"

    monkeypatch.setattr(kube, "_docker", docker)
    if problem == "recording":
        def fail(self, step):
            if step.name == "after":
                raise RuntimeError("sampler failed")
            self.series = SimpleNamespace(settle=lambda: None)

        monkeypatch.setattr(fault_kube.Experiment, "begin", fail)
    if problem == "interrupt":
        with pytest.raises(Interrupted) as exc:
            fault.fault(run, "worker-down")
        rows = exc.value.checks
    else:
        rows = fault.fault(run, "worker-down")
        assert not all(c["passed"] for c in rows)
    assert ("pause", "test-worker-id") in experiment
    assert ("unpause", "test-worker-id") in experiment
    assert experiment[-2:] == ["after", "stop"]
    assert {c["id"] for c in rows if c["passed"]} >= {"fault.restore", "fault.config.restored"}


def test_failed_first_repair_command_does_not_skip_remaining_repairs(run, monkeypatch):
    commands = []

    def execute(*args, timeout):
        commands.append(args)
        if len(commands) == 1:
            raise RuntimeError("failed scale")
        return "ok"

    exp = fault_kube.Experiment(fault.FaultRun(run, "service-withdraw"), SimpleNamespace(kubectl=execute), "id")
    _, repair = fault_kube.plan(run, "service-withdraw", None, "id")
    with pytest.raises(RuntimeError, match="failed scale"):
        exp.execute(repair, restoring=True)
    assert commands == [cmd[1:] for cmd in repair.commands]
    assert [e["ok"] for e in exp.lab.events] == [False, True, True, True]


@pytest.mark.parametrize("bad", ["fault.restore", "fault.state.after", "fault.config.restored", "interrupted"])
def test_next_fault_refuses_unconfirmed_cleanup(run, bad):
    event = {"command": "fault", "attempt": "first", "scenario": "session-down"}
    events = [{**event, "phase": "pre", "passed": True}]
    if bad != "interrupted":
        ids = ["fault.inject", "fault.restore", "fault.state.after", "fault.config.restored"]
        events.append({**event, "phase": "inject", "checks": [{"id": key, "passed": key != bad} for key in ids]})
    (run.path / "results.json").write_text(json.dumps({"events": events}))
    with pytest.raises(RuntimeError, match="unconfirmed cleanup"):
        lab.fault(run, "worker-down", 0)
