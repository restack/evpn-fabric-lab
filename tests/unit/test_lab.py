import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest
import yaml

from scripts import lab, preflight
from scripts import render
from scripts.runtime import LABS, Interrupted, topology_name

ROLES = {"spine1": "spine", "spine2": "spine", "leaf1": "leaf", "leaf2": "leaf", "hosta": "host", "hostb": "host"}
LINKS = [
    ("spine1", "eth1", "leaf1", "eth1"),
    ("spine1", "eth2", "leaf2", "eth1"),
    ("spine2", "eth1", "leaf1", "eth2"),
    ("spine2", "eth2", "leaf2", "eth2"),
    ("leaf1", "eth3", "hosta", "eth1"),
    ("leaf2", "eth3", "hostb", "eth1"),
]


def topology(name, **node_overrides):
    return {
        "name": name,
        "mgmt": {"network": f"{name}-mgmt", "skip-when-unused": True},
        "topology": {
            "defaults": {"kind": "linux", "network-mode": "none", "cmd": "sleep infinity"},
            "nodes": {node: node_overrides.get(node, {"image": "img"}) for node in ROLES},
            "links": [{"endpoints": [f"{a}:{ai}", f"{b}:{bi}"], "mtu": 1600} for a, ai, b, bi in LINKS],
        },
    }


def fake_render(lab_name, run_id, out, topo=None):
    name = topology_name(lab_name, run_id)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {
        "lab": lab_name,
        "run_id": run_id,
        "name": name,
        "overlay": LABS[lab_name].overlay,
        "vni": 10010,
        "nodes": {node: {"role": role} for node, role in ROLES.items()},
        "links": [{"a": a, "a_if": ai, "b": b, "b_if": bi} for a, ai, b, bi in LINKS],
    }
    (out / "manifest.json").write_text(json.dumps(manifest))
    (out / "topology.clab.yml").write_text(yaml.safe_dump(topo or topology(name)))
    (out / "configs" / "leaf1").mkdir(parents=True, exist_ok=True)
    (out / "configs" / "leaf1" / "frr.conf").write_text("frr defaults datacenter\n")
    return manifest


class FakeHost:
    def __init__(self):
        self.containers = {}
        self.networks = set()
        self.calls = []
        self.deploy_code = 0
        self.deploy_creates = True
        self.daemons = "mgmtd zebra bgpd staticd"
        self.failing_command = None
        self.inspect_error = None
        self.vanishing = None

    def add(self, name, labels, running=True, image="sha256:frr"):
        state = {"Status": "running" if running else "exited", "Running": running}
        self.containers[name] = {"Id": name, "Name": f"/{name}", "Image": image, "State": state, "Config": {"Labels": labels, "Image": "evpn/frr"}}

    def clab_calls(self, verb=None):
        return [argv for argv in self.calls if argv[0] == "containerlab" and verb in (None, argv[1])]

    def __call__(self, argv, **kwargs):
        assert not kwargs.get("shell")
        self.calls.append(list(argv))
        tool, verb, *rest = argv
        if tool == "containerlab":
            return self.containerlab(argv, verb, rest)
        handler = getattr(self, f"docker_{verb}", None)
        return handler(argv, rest) if handler else self.done(argv, 1, err="unsupported")

    @staticmethod
    def done(argv, code=0, out="", err=""):
        return subprocess.CompletedProcess(argv, code, out, err)

    def containerlab(self, argv, verb, rest):
        if verb == "version":
            return self.done(argv, out="0.78.0\n")
        topo_path = Path(rest[rest.index("--topo") + 1])
        assert topo_path.is_absolute()
        topo = yaml.safe_load(topo_path.read_text())
        name = topo["name"]
        if verb == "deploy":
            for node in topo["topology"]["nodes"] if self.deploy_creates else ():
                labels = {"containerlab": name, "clab-node-name": node, "clab-topo-file": str(topo_path)}
                self.add(f"clab-{name}-{node}", labels)
            return self.done(argv, self.deploy_code)
        if verb == "destroy":
            for cname, c in list(self.containers.items()):
                if c["Config"]["Labels"].get("containerlab") == name:
                    del self.containers[cname]
            return self.done(argv)
        return self.done(argv, 1)

    def docker_ps(self, argv, rest):
        selector = rest[rest.index("--filter") + 1]
        key, _, value = selector.partition("=")
        if key == "label":
            label, _, wanted = value.partition("=")
            hits = [n for n, c in self.containers.items() if c["Config"]["Labels"].get(label) == wanted]
        else:
            hits = [n for n in self.containers if value in n]
        return self.done(argv, out="".join(f"{n}\n" for n in hits))

    def docker_inspect(self, argv, rest):
        if self.inspect_error is not None:
            return self.done(argv, 1, *self.inspect_error)
        self.containers.pop(self.vanishing, None)
        found = [self.containers[n] for n in rest if n in self.containers]
        missing = "".join(f"error: no such object: {n}\n" for n in rest if n not in self.containers)
        return self.done(argv, 1 if missing else 0, json.dumps(found) + "\n", missing)

    def docker_exec(self, argv, rest):
        container, *command = rest
        c = self.containers.get(container)
        if not c or not c["State"]["Running"]:
            return self.done(argv, 1, err=f"container {container} is not running")
        if command[:3] == ["ip", "-j", "link"]:
            links = [{"ifname": "lo", "operstate": "UNKNOWN"}] + [
                {"ifname": f"eth{i}", "operstate": "UP"} for i in (1, 2, 3)
            ]
            return self.done(argv, out=json.dumps(links))
        if command[0] == self.failing_command:
            return self.done(argv, 1, err=f"{command[0]}: failed")
        if command == ["vtysh", "-c", "show daemons"]:
            return self.done(argv, out=f" {self.daemons}\n")
        return self.done(argv, out="{}\n")

    def docker_logs(self, argv, rest):
        return self.done(argv, out="", err="bootstrap ok\n")

    def docker_image(self, argv, rest):
        return self.done(argv, out=json.dumps([{"Id": "sha256:frr", "RepoDigests": ["evpn/frr@sha256:1"]}]))

    def docker_network(self, argv, rest):
        return self.done(argv, 0 if rest[-1] in self.networks else 1, err="" if rest[-1] in self.networks else "not found")


@pytest.fixture
def host(monkeypatch, tmp_path):
    fake = FakeHost()
    monkeypatch.setattr(subprocess, "run", fake)
    monkeypatch.setattr(lab, "ARTIFACTS", tmp_path / "artifacts")
    monkeypatch.setattr(lab, "BUILD", tmp_path / "build")
    monkeypatch.setattr(preflight, "run", lambda lab_name, root=None, require_images=False: {"lab": lab_name, "passed": True, "checks": []})
    monkeypatch.setitem(sys.modules, "scripts.render", types.SimpleNamespace(render=fake_render))
    for var in ("RUN_ID", "SCENARIO"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("LAB", "01-l3-clos")
    return fake


def run_dir(run_id, lab_name="01-l3-clos"):
    return lab.ARTIFACTS / lab_name / run_id


def run_state(run_id, lab_name="01-l3-clos"):
    return json.loads((run_dir(run_id, lab_name) / "run.json").read_text())


def events(run_id, lab_name="01-l3-clos"):
    return json.loads((run_dir(run_id, lab_name) / "results.json").read_text())["events"]


def use_modules(monkeypatch, checks=None, fault=None):
    passing = [{"id": "underlay.sessions", "passed": True, "node": "leaf1", "expected": 2, "observed": 2, "evidence": "verify/x.json"}]
    verify_calls = []

    def verify(run, timeout):
        verify_calls.append(run.name)
        return passing if checks is None else checks(len(verify_calls))

    monkeypatch.setitem(sys.modules, "scripts.verify", types.SimpleNamespace(verify=verify))
    if fault:
        monkeypatch.setitem(sys.modules, "scripts.fault", types.SimpleNamespace(fault=fault))
    return verify_calls


def test_up_deploys_the_rendered_topology_and_records_a_ready_run(host, monkeypatch):
    monkeypatch.setenv("RUN_ID", "demo")
    assert lab.main(["up"]) == 0
    path = run_dir("demo")
    deploy = host.clab_calls("deploy")
    assert deploy == [["containerlab", "deploy", "--skip-labdir-acl", "--topo", str(path / "topology.clab.yml")]]
    state = run_state("demo")
    assert state["state"] == "up" and state["name"] == "efl-l1-demo"
    assert set(state["inputs"]) == {"manifest.json", "topology.clab.yml", "configs/leaf1/frr.conf"}
    assert state["input_hash"] == lab.digest(state["inputs"])
    assert (path / "preflight.json").is_file()


def test_up_generates_a_fresh_run_id(host):
    assert lab.main(["up"]) == 0
    [path] = (lab.ARTIFACTS / "01-l3-clos").iterdir()
    assert re.fullmatch(r"[a-z0-9]{1,12}", path.name)


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"LAB": "../01-l3-clos"}, "unknown LAB"),
        ({"LAB": ""}, "unknown LAB"),
        ({"RUN_ID": "a;touch pwned"}, "invalid RUN_ID"),
        ({"RUN_ID": "../../etc"}, "invalid RUN_ID"),
        ({"SCENARIO": "overlay-peer-down"}, "not one of 01-l3-clos's scenarios"),
        ({"SCENARIO": "rm -rf /"}, "not one of"),
        ({"SCENARIO": "vni-mismatch"}, "not one of 01-l3-clos's scenarios"),
        ({"LAB": "00-compatibility", "SCENARIO": "mtu-too-small"}, "not one of 00-compatibility's scenarios"),
        (
            {"LAB": "02-static-vxlan", "SCENARIO": "spine-down"},
            "not one of 02-static-vxlan's scenarios: flood-entry-down, vni-mismatch, mtu-too-small",
        ),
        ({"LAB": "02-static-vxlan", "SCENARIO": "overlay-peer-down"}, "not one of 02-static-vxlan's scenarios"),
        ({"LAB": "04-symmetric-irb", "SCENARIO": "type5-withdraw"}, "not one of 04-symmetric-irb's scenarios: l3vni-unbind, l3rt-mismatch"),
        ({"LAB": "04-irb-external", "SCENARIO": "l3vni-unbind"}, "not one of 04-irb-external's scenarios: type5-withdraw"),
        ({"LAB": "04-irb-external", "SCENARIO": "rt-mismatch"}, "not one of 04-irb-external's scenarios"),
        ({"LAB": "04-irb-stretched", "SCENARIO": "l3vni-unbind"}, "04-irb-stretched has no fault scenarios"),
        ({"LAB": "04-irb-stretched", "SCENARIO": ""}, "04-irb-stretched has no fault scenarios"),
        (
            {"LAB": "05-multi-tenancy", "SCENARIO": "l3rt-mismatch"},
            "not one of 05-multi-tenancy's scenarios: tenant-import-withdraw",
        ),
        (
            {"LAB": "05-multi-tenancy-stretched", "SCENARIO": "tenant-import-withdraw"},
            "05-multi-tenancy-stretched has no fault scenarios",
        ),
        ({"LAB": "05-multi-tenancy-stretched", "SCENARIO": ""}, "05-multi-tenancy-stretched has no fault scenarios"),
    ],
)
def test_unsafe_inputs_fail_before_any_command_runs(host, monkeypatch, capsys, env, message):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert lab.main(["fault" if "SCENARIO" in env else "up"]) == 1
    assert message in capsys.readouterr().err
    assert host.calls == []
    assert not lab.ARTIFACTS.exists()


@pytest.mark.parametrize(("lab_name", "name", "scenario"), [
    ("02-static-vxlan", "efl-l2-s", "flood-entry-down"),
    ("02-static-vxlan", "efl-l2-s", "vni-mismatch"),
    ("02-static-vxlan", "efl-l2-s", "mtu-too-small"),
    ("04-symmetric-irb", "efl-i4a-s", "l3vni-unbind"),
    ("04-symmetric-irb", "efl-i4a-s", "l3rt-mismatch"),
    ("04-irb-external", "efl-i4b-s", "type5-withdraw"),
    ("05-multi-tenancy", "efl-t5r-s", "tenant-import-withdraw"),
])
def test_the_selected_lab_runs_each_of_its_scenarios_through_the_lifecycle(host, monkeypatch, lab_name, name, scenario):
    monkeypatch.setenv("LAB", lab_name)
    monkeypatch.setenv("SCENARIO", scenario)
    assert lab.main(["up", "--run-id", "s"]) == 0
    injected = []

    def fault(run, name):
        injected.append((run.name, name))
        return [{"id": "fault.x", "passed": True, "node": "leaf1", "expected": 1, "observed": 1, "evidence": "f.json"}]

    use_modules(monkeypatch, fault=fault)
    assert lab.main(["fault"]) == 0
    assert injected == [(name, scenario)]
    assert [(e["phase"], e["passed"]) for e in events("s", lab_name)] == [("pre", True), ("inject", True), ("post", True)]
    assert lab.main(["down"]) == 0
    assert run_state("s", lab_name)["state"] == "down" and not host.containers


def test_up_rejects_an_existing_run_or_containers_already_using_the_name(host, monkeypatch, capsys):
    monkeypatch.setenv("RUN_ID", "demo")
    assert lab.main(["up"]) == 0
    assert lab.main(["up"]) == 1
    assert "choose another RUN_ID" in capsys.readouterr().err
    host.add("clab-efl-l1-other-leaf1", {"containerlab": "efl-l1-other", "clab-topo-file": "/elsewhere/topology.clab.yml"})
    assert lab.main(["up", "--run-id", "other"]) == 1
    assert "clab-efl-l1-other-leaf1" in capsys.readouterr().err
    assert len(host.clab_calls("deploy")) == 1
    assert not run_dir("other").exists()


@pytest.mark.parametrize(
    "unsafe",
    [
        lambda name: topology(name, leaf1={"network-mode": "host"}),
        lambda name: {**topology(name), "mgmt": {"network": "fabric-mgmt", "skip-when-unused": True}},
        lambda name: {**topology(name), "topology": {**topology(name)["topology"], "links": [{"endpoints": ["leaf1:eth9", "host:leaf1-eth9"]}]}},
    ],
)
def test_up_refuses_a_topology_that_reaches_outside_the_lab(host, monkeypatch, capsys, unsafe):
    def render(lab_name, run_id, out):
        return fake_render(lab_name, run_id, out, unsafe(topology_name(lab_name, run_id)))

    monkeypatch.setitem(sys.modules, "scripts.render", types.SimpleNamespace(render=render))
    assert lab.main(["up", "--run-id", "bad"]) == 1
    assert "unsafe to deploy" in capsys.readouterr().err
    assert host.clab_calls() == []
    assert run_state("bad")["state"] == "down"


def test_up_bounds_readiness_and_saves_diagnostics(host, capsys):
    host.daemons = "mgmtd zebra staticd"
    assert lab.main(["up", "--run-id", "slow", "--timeout", "0"]) == 1
    err = capsys.readouterr().err
    assert "leaf1: FRR bgpd is not running" in err and "make down LAB=01-l3-clos RUN_ID=slow" in err
    assert run_state("slow")["state"] == "failed"
    [diag] = (run_dir("slow") / "diagnostics").iterdir()
    assert "spine1: FRR bgpd is not running" in json.loads((diag / "problems.json").read_text())["problems"]
    assert (diag / "leaf1" / "frr-running-config.txt").is_file()
    assert (diag / "hosta" / "docker-logs.txt").read_text() == "bootstrap ok\n"


def test_up_records_a_failed_run_when_docker_cannot_describe_its_containers(host, capsys):
    host.inspect_error = ("", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock\n")
    assert lab.main(["up", "--run-id", "blind", "--timeout", "0"]) == 1
    assert "Cannot connect to the Docker daemon" in capsys.readouterr().err
    assert run_state("blind")["state"] == "failed"
    [diag] = (run_dir("blind") / "diagnostics").iterdir()
    assert "Cannot connect to the Docker daemon" in (diag / "error.txt").read_text()


def test_failed_deploy_leaves_a_run_that_down_cleans_up(host, monkeypatch, capsys):
    host.deploy_code = 1
    monkeypatch.setenv("RUN_ID", "partial")
    assert lab.main(["up"]) == 1
    assert "containerlab deploy exited 1" in capsys.readouterr().err
    assert run_state("partial")["state"] == "failed"
    assert lab.main(["down"]) == 0
    destroy = host.clab_calls("destroy")
    topo = str(run_dir("partial") / "topology.clab.yml")
    assert destroy == [["containerlab", "destroy", "--cleanup", "--keep-mgmt-net", "--topo", topo]]
    assert run_state("partial")["state"] == "down"
    assert not host.containers


def test_down_without_deployed_containers_never_calls_destroy(host, monkeypatch):
    host.deploy_code, host.deploy_creates = 1, False
    assert lab.main(["up", "--run-id", "empty"]) == 1
    assert lab.main(["down"]) == 0
    assert host.clab_calls("destroy") == []
    assert run_state("empty")["state"] == "down"


def test_down_is_repeatable_and_leaves_other_labs_networks_and_evidence_alone(host, monkeypatch, capsys):
    host.add("clab-fabric-spine1", {"containerlab": "fabric", "clab-topo-file": "/other/fabric.clab.yml"})
    host.networks.add("efl-l1-demo-mgmt")
    monkeypatch.setenv("RUN_ID", "demo")
    assert lab.main(["up"]) == 0
    use_modules(monkeypatch)
    assert lab.main(["verify"]) == 0
    assert lab.main(["down"]) == 0
    assert "network efl-l1-demo-mgmt exists and was left alone" in capsys.readouterr().out
    assert lab.main(["down"]) == 0
    assert "already down" in capsys.readouterr().out
    monkeypatch.delenv("RUN_ID")
    assert lab.main(["down"]) == 0
    assert len(host.clab_calls("destroy")) == 1
    assert list(host.containers) == ["clab-fabric-spine1"] and host.networks == {"efl-l1-demo-mgmt"}
    assert not [argv for argv in host.calls if argv[:3] == ["docker", "network", "rm"]]
    assert (run_dir("demo") / "results.json").is_file()


@pytest.mark.parametrize("edit", ["topology.clab.yml", "manifest.json"])
def test_commands_refuse_a_topology_or_manifest_changed_since_up(host, monkeypatch, capsys, edit):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    path = run_dir("demo") / edit
    if edit == "topology.clab.yml":
        path.write_text(yaml.safe_dump({**topology("efl-l1-demo"), "name": "fabric"}))
    else:
        path.write_text(path.read_text().replace('"overlay": "none"', '"overlay": "ibgp"'))
    injected = []
    verified = use_modules(monkeypatch, fault=lambda run, scenario: injected.append(scenario))
    commands = (["verify"], ["fault", "--scenario", "spine-down"], ["collect"], ["down"])
    assert [lab.main(command) for command in commands] == [1, 1, 1, 1]
    assert capsys.readouterr().err.count(f"{edit} in {run_dir('demo')} changed since make up") == len(commands)
    assert host.clab_calls("destroy") == [] and injected == [] and verified == []
    assert not (run_dir("demo") / "collect").exists() and not (run_dir("demo") / "results.json").exists()
    assert run_state("demo")["state"] == "up"


def test_down_keeps_a_deployed_run_whose_manifest_is_missing_until_its_containers_are_gone(host, monkeypatch, capsys):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    (run_dir("demo") / "manifest.json").unlink()
    use_modules(monkeypatch)
    assert lab.main(["down"]) == 1
    assert lab.main(["verify"]) == 1
    err = capsys.readouterr().err
    assert "manifest.json" in err and "clab-efl-l1-demo-leaf1" in err
    assert host.clab_calls("destroy") == [] and run_state("demo")["state"] == "up"
    host.containers.clear()
    assert lab.main(["down"]) == 0
    assert host.clab_calls("destroy") == [] and run_state("demo")["state"] == "down"


@pytest.mark.parametrize("stdout", ["", "[]\n"])
def test_down_fails_closed_when_docker_inspect_cannot_describe_listed_containers(host, monkeypatch, capsys, stdout):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    host.inspect_error = (stdout, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock\n")
    assert lab.main(["down"]) == 1
    assert "Cannot connect to the Docker daemon" in capsys.readouterr().err
    assert host.clab_calls("destroy") == [] and run_state("demo")["state"] == "up"

    host.inspect_error = None

    def destroy_that_loses_docker(argv, verb, rest):
        host.inspect_error = (stdout, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock\n")
        return host.done(argv)

    monkeypatch.setattr(host, "containerlab", destroy_that_loses_docker)
    assert lab.main(["down"]) == 1
    assert "Cannot connect to the Docker daemon" in capsys.readouterr().err
    assert run_state("demo")["state"] == "failed"


def test_a_container_removed_between_listing_and_inspection_counts_as_gone(host, monkeypatch):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    host.vanishing = "clab-efl-l1-demo-spine2"
    assert lab.main(["down"]) == 0
    assert len(host.clab_calls("destroy")) == 1 and not host.containers
    assert run_state("demo")["state"] == "down"


def test_down_refuses_when_a_container_with_the_run_name_was_deployed_elsewhere(host, monkeypatch, capsys):
    monkeypatch.setenv("RUN_ID", "demo")
    assert lab.main(["up"]) == 0
    host.containers["clab-efl-l1-demo-leaf1"]["Config"]["Labels"]["clab-topo-file"] = "/copy/topology.clab.yml"
    assert lab.main(["down"]) == 1
    assert "were not deployed from" in capsys.readouterr().err
    assert host.clab_calls("destroy") == []
    assert run_state("demo")["state"] == "up"


@pytest.mark.parametrize("lab_name", ["01-l3-clos", "05-multi-tenancy", "05-multi-tenancy-stretched"])
def test_commands_need_run_id_when_several_runs_are_active(host, monkeypatch, capsys, lab_name):
    monkeypatch.setenv("LAB", lab_name)
    assert lab.main(["up", "--run-id", "one"]) == 0
    assert lab.main(["up", "--run-id", "two"]) == 0
    use_modules(monkeypatch)
    assert lab.main(["verify"]) == 1
    assert "several active runs (one, two); set RUN_ID" in capsys.readouterr().err
    assert lab.main(["verify", "--run-id", "two"]) == 0
    assert lab.main(["collect", "--lab", "00-compatibility"]) == 1
    assert "00-compatibility has no active run" in capsys.readouterr().err


def malformed(n):
    return [{"id": "x", "passed": True, "node": "leaf1", "expected": 1, "observed": 1}]


def failing(n):
    return [{"id": "underlay.ecmp", "passed": False, "node": "leaf1", "expected": 2, "observed": 1, "evidence": "verify/r.json"}]


def raising(n):
    raise RuntimeError("vtysh unreachable")


@pytest.mark.parametrize(
    ("checks", "error"),
    [(failing, None), (lambda n: [], "no checks were returned"), (malformed, "malformed checks at positions [0]"), (raising, "RuntimeError: vtysh unreachable")],
)
def test_verify_fails_on_failed_missing_malformed_or_crashed_checks(host, monkeypatch, capsys, checks, error):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    use_modules(monkeypatch, checks)
    assert lab.main(["verify"]) == 1
    [event] = events("demo")
    assert event["passed"] is False and event["error"] == error
    out = capsys.readouterr().out
    assert "FAIL verify baseline" in out and (f"  error: {error}\n" in out) is bool(error)


def test_verify_records_passing_checks(host, monkeypatch):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    use_modules(monkeypatch)
    assert lab.main(["verify"]) == 0
    [event] = events("demo")
    assert event["passed"] and event["checks"][0]["id"] == "underlay.sessions"


def test_cli_prints_the_command_error_and_evidence_path(host, monkeypatch, capsys):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    check = {**failing(1)[0], "observed": None, "error": "vtysh exited 1"}
    use_modules(monkeypatch, checks=lambda _: [check])
    assert lab.main(["verify"]) == 1
    assert "vtysh exited 1 (verify/r.json)" in capsys.readouterr().out


def test_cli_distinguishes_loss_during_failure_from_loss_after_repair(host, monkeypatch, capsys):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    common = {"passed": True, "node": "leaf1", "expected": {}, "evidence": "probe.json"}
    quiet = {"lost": 0, "probes": 22, "duplicates": 0, "recovered": None, "recovery_s": 0.0}
    gap = {"lost": 11, "probes": 32, "duplicates": 0, "recovered": {"seq": 72}, "recovery_s": 1.272}
    restored = {"uplinks": {name: {"requests_out": 3, "answered": 3} for name in ("eth7", "eth9")}}

    def fault(run, scenario):
        return [
            {**common, "id": "fault.uplink.in-use", "observed": {"carrier": "eth1"}},
            {**common, "id": "fault.uplink.survivor", "observed": {"carrier": "eth2"}},
            {**common, "id": "fault.forwarding.restored", "observed": restored},
            {**common, "id": "fault.probe.fault", "observed": quiet},
            {**common, "id": "fault.probe.repair", "observed": gap},
        ]

    use_modules(monkeypatch, fault=fault)
    assert lab.main(["fault", "--scenario", "spine-down"]) == 0
    output = capsys.readouterr().out
    assert "eth1 before injection" in output and "eth2 during the fault" in output
    assert "leaf1 matched VTEP replies after repair for requests sent via eth7 (3/3), eth9 (3/3)" in output
    assert "0/22 probes during the fault" in output
    assert "11/32 probes after repair" in output
    assert "1.272 s" in output and "0.000 s" not in output


def test_cli_summarizes_the_matched_static_vxlan_capture(host, monkeypatch, capsys):
    monkeypatch.setenv("LAB", "02-static-vxlan")
    assert lab.main(["up", "--run-id", "demo"]) == 0
    seqs = [1, 2, 3, 4, 5]
    check = {
        "id": "static.vxlan-capture",
        "passed": True,
        "node": "leaf1",
        "evidence": "verify/leaf1/decoded.json",
        "expected": {"request": {"dport": 4789, "outer_len": 1550, "vni": 10010}, "paired": seqs},
        "observed": {
            "captures": {dev: {"complete": True} for dev in ("eth3", "eth1", "eth2")},
            "ping": {"src": "192.168.10.11", "dst": "192.168.10.12", "size": 1472, "transmitted": 5, "received": 5},
            "echo_id": 77,
            "echoes": {
                "eth3": {"request": seqs, "reply": seqs},
                "eth1": {"request": seqs, "reply": []},
                "eth2": {"request": [], "reply": seqs},
            },
            "paired": seqs,
            "vnis": [10010],
            "fragments": [],
            "mismatched": [],
            "malformed": [],
        },
    }
    use_modules(monkeypatch, checks=lambda _: [check])
    assert lab.main(["verify"]) == 0
    assert (
        "  leaf1 paired 5 echoes from 192.168.10.11 to 192.168.10.12 in VNI 10010 on UDP 4789, "
        "1472-byte payloads in unfragmented 1550-byte outer IPv4 packets (requests/replies eth3 5/5, eth1 5/0, eth2 0/5)\n"
    ) in capsys.readouterr().out


def test_cli_distinguishes_a_tenant_outage_from_vtep_control_delivery(host, monkeypatch, capsys):
    monkeypatch.setenv("LAB", "02-static-vxlan")
    assert lab.main(["up", "--run-id", "demo"]) == 0

    def fault(run, scenario):
        def window(flow, node, phase, count, lost):
            return {
                "id": f"fault.{flow}.{phase}", "passed": True, "node": node, "evidence": f"{flow}.json", "expected": {},
                "observed": {"lost": lost, "probes": count, "duplicates": 0},
            }

        return [
            window("probe", "hosta", "fault", 62, 61),
            window("control", "leaf1", "fault", 62, 0),
            window("control", "leaf1", "repair", 24, 0),
        ]

    use_modules(monkeypatch, fault=fault)
    assert lab.main(["fault", "--scenario", "flood-entry-down"]) == 0
    output = capsys.readouterr().out
    assert "hosta lost 61/62 probes during the fault" in output
    assert "leaf1 lost 0/62 VTEP control probes during the fault" in output
    assert "leaf1 lost 0/24 VTEP control probes after repair" in output


A, B = "192.168.10.11", "192.168.10.12"
VTEPS = ["10.254.0.11", "10.254.0.12"]
UPLINKS = ["eth1", "eth2"]
SEQS = [[24151, seq] for seq in (1, 2, 3, 4)]
LIVE = {"requests": {"eth1": 4, "eth2": 4}}
ARP = {"tap": "eth3", "arp_requests": {"from": A, "for": B, "count": "at least 1"},
       "replies": {"to": A, "kinds": ["arp-reply", "icmp-echo-reply"], "count": 0}}
NO_VXLAN = {"taps": UPLINKS, "outer_src": VTEPS[0], "vxlan_from": {"mac": "02:00:00:00:10:11", "ip": A, "vni": "any"},
            "frames": 0, "requires": "fault.wire.uplinks-live"}
ARRIVES = {"taps": UPLINKS, "echo_requests": {"outer": VTEPS, "vni": 10010, "inner": [A, B]}, "count": "at least 1"}
NOT_DELIVERED = {"tap": "eth3", "frames_from": {"mac": "02:00:00:00:10:11", "ip": A}, "frames": 0,
                 "tap_alive": {"reverse_requests": [B, A], "probes": "one identifier with sequences 1 to 4"}}
REVERSE = {"access": "eth3", "uplinks": UPLINKS, "requests": [B, A],
           "each_encapsulated": {"outer": VTEPS[::-1], "vni": 10011}}
LARGE = {"tap": "eth3", "echo_requests": {"from": A, "to": B, "inner_len": 1500, "inner_df": True}, "count": "at least 1"}
FRAG_NEEDED = [{"next_hop_mtu": 1450, "quoted_id": 11062, "quoted_seq": seq} for seq in range(23, 26)]
NOTHING_LARGE = {"taps": UPLINKS, "outer_len_over": 1500, "frames": 0, "fragments": 0, "requires": "fault.wire.uplinks-live"}
SMALL = {"ping": {"from": A, "to": B, "payload": 120, "received": 4}, "vxlan": {"taps": UPLINKS, "vni": 10010}}
WIRE = {
    "flood-entry-down": (
        [("leaf1", "uplinks-live", {}, LIVE),
         ("leaf1", "arp-unanswered", ARP, {"arp_requests": 8, "replies": 0}),
         ("leaf1", "no-vxlan-from-host", NO_VXLAN, {"frames": 0, "unreadable": 0, "uplinks_live": True})],
        [f"leaf1 captured 8 ARP requests from {A} for {B} on eth3 and no answer",
         f"leaf1 sent no VXLAN frame from {A} on live uplinks eth1, eth2"],
    ),
    "vni-mismatch": (
        [("leaf2", "baseline-vni-arrives", ARRIVES, {"echo_requests": 77}),
         ("leaf2", "not-delivered", NOT_DELIVERED, {"frames": 0, "reverse_requests": SEQS}),
         ("leaf2", "reverse-vni", REVERSE, {"at_access": SEQS, "encapsulated": SEQS, "missing": []})],
        [f"leaf2 received 77 echo requests from {A} to {B} in VNI 10010 (total across eth1, eth2)",
         f"leaf2 captured 0 frames from {A} and 4 echo requests from {B} on eth3"],
    ),
    "mtu-too-small": (
        [("leaf1", "uplinks-live", {}, LIVE),
         ("leaf1", "large-requests", LARGE, {"requests": 3, "frag_needed": FRAG_NEEDED, "frag_needed_unmatched": 0}),
         ("leaf1", "nothing-large-crosses", NOTHING_LARGE, {"frames": 0, "fragments": 0, "uplinks_live": True}),
         ("leaf1", "small-delivered", SMALL, {"received": 4, "requests": SEQS, "replies": SEQS, "without_outer_df": 0})],
        [f"leaf1 captured 3 echo requests from {A} to {B} on eth3 (1500-byte IPv4 packets, DF set). "
         "3 matching ICMP fragmentation-needed errors reported MTU 1450",
         "leaf1 captured no VTEP IPv4 packet over 1500 bytes and no fragments on live uplinks eth1, eth2"],
    ),
}


def wire_check(node, name, expected, observed):
    return {"id": f"fault.wire.{name}", "passed": True, "node": node, "evidence": f"fault.wire.{name}.json",
            "expected": expected, "observed": observed}


def fault_lines(monkeypatch, capsys, scenario, checks):
    monkeypatch.setenv("LAB", "02-static-vxlan")
    assert lab.main(["up", "--run-id", "demo"]) == 0
    use_modules(monkeypatch, fault=lambda run, name: [wire_check(*check) for check in checks])
    assert lab.main(["fault", "--scenario", scenario]) == 0
    return [line[2:] for line in capsys.readouterr().out.splitlines() if line.startswith("  ")]


@pytest.mark.parametrize("scenario", sorted(WIRE))
def test_cli_explains_where_static_fault_packets_stopped(host, monkeypatch, capsys, scenario):
    checks, lines = WIRE[scenario]
    assert fault_lines(monkeypatch, capsys, scenario, checks) == lines


def test_cli_claims_no_icmp_error_when_none_was_recorded(host, monkeypatch, capsys):
    observed = {"requests": 3, "frag_needed": [], "frag_needed_unmatched": 2}
    lines = fault_lines(monkeypatch, capsys, "mtu-too-small", [("leaf1", "large-requests", LARGE, observed)])
    assert lines == [f"leaf1 captured 3 echo requests from {A} to {B} on eth3 (1500-byte IPv4 packets, DF set)"]


@pytest.mark.parametrize("name, expected, observed", [
    ("arp-unanswered", ARP, {"arp_requests": 8}),
    ("arp-unanswered", ARP, {"arp_requests": 8, "replies": 1}),
    ("no-vxlan-from-host", NO_VXLAN, {"frames": 0, "unreadable": 0, "uplinks_live": False}),
    ("baseline-vni-arrives", {**ARRIVES, "echo_requests": {"outer": VTEPS, "inner": [A, B]}}, {"echo_requests": 77}),
    ("not-delivered", NOT_DELIVERED, {"frames": 1, "reverse_requests": SEQS}),
    ("large-requests", {**LARGE, "echo_requests": {**LARGE["echo_requests"], "inner_df": False}},
     {"requests": 3, "frag_needed": [], "frag_needed_unmatched": 0}),
    ("large-requests", LARGE, {"requests": 3, "frag_needed": [{"quoted_id": 11062, "quoted_seq": 23}]}),
    ("nothing-large-crosses", NOTHING_LARGE, {"frames": 0, "uplinks_live": True}),
])
def test_cli_prints_no_static_fault_line_from_incomplete_records(host, monkeypatch, capsys, name, expected, observed):
    assert fault_lines(monkeypatch, capsys, "flood-entry-down", [("leaf1", name, expected, observed)]) == []


FIVE = [1, 2, 3, 4, 5]


def arp_exchange(check_id, vni, over_vni, echoes=None, **observed):
    def leg(kind, src, dst):
        return {"access": {"kind": kind, "inner_src": src, "inner_dst": dst},
                "fabric": {"kind": kind, "inner_src": src, "inner_dst": dst, "vni": vni}, "copies": {"access": 1, "fabric": over_vni}}

    echoes = echoes or {"eth3": {"request": FIVE, "reply": FIVE}, "eth1": {"request": FIVE, "reply": [1, 2, 3]},
                        "eth2": {"request": [], "reply": [4, 5]}}
    return {
        "id": check_id, "passed": True, "node": "leaf1", "evidence": "verify/leaf1/decoded.json",
        "expected": {"arp": {"request": leg("arp-request", A, B), "reply": leg("arp-reply", B, A)}, "paired": FIVE, "vnis": [vni]},
        "observed": {
            "arp": {"request": {"access": 1, "fabric": over_vni}, "reply": {"access": 1, "fabric": over_vni}},
            "ping": {"src": A, "dst": B, "size": 1472, "transmitted": 5, "received": 5},
            "paired": FIVE, "echoes": echoes, "vnis": [vni], "fragments": [], "mismatched": [], "malformed": [], **observed,
        },
    }


def verify_lines(monkeypatch, capsys, lab_name, checks):
    monkeypatch.setenv("LAB", lab_name)
    assert lab.main(["up", "--run-id", "demo"]) == 0
    use_modules(monkeypatch, checks=lambda _: checks)
    assert lab.main(["verify"]) == 0
    return [line[2:] for line in capsys.readouterr().out.splitlines() if line.startswith("  ")]


ECHO_LEGS = "then paired 5 echoes with 1472-byte payloads (requests/replies eth3 5/5, eth1 5/3, eth2 0/2)"


@pytest.mark.parametrize(("check_id", "vni", "over_vni", "line"), [
    ("arp.first-exchange", 10010, 1,
     f"leaf1 matched the first ARP from {A} for {B} (requests/replies on access 1/1, in VNI 10010 on the uplinks 1/1)"),
    ("arp.svi-exchange", 20030, 1,
     f"leaf1 matched ARP from {A} for {B} with the temporary SVIs up (requests/replies on access 1/1, "
     "in VNI 20030 on the uplinks 1/1)"),
    ("arp.suppressed-exchange", 10010, 0,
     f"leaf1 matched ARP from {A} for {B} with ARP suppression on (requests/replies on access 1/1, "
     "in VNI 10010 on the uplinks 0/0)"),
])
def test_cli_shows_where_each_lab03_arp_exchange_was_matched(host, monkeypatch, capsys, check_id, vni, over_vni, line):
    lines = verify_lines(monkeypatch, capsys, "03-evpn-l2", [arp_exchange(check_id, vni, over_vni)])
    assert lines == [f"{line}, {ECHO_LEGS}"]


@pytest.mark.parametrize("check", [
    arp_exchange("arp.first-exchange", 10010, 1, echoes={"eth3": {"request": FIVE}}),
    arp_exchange("arp.first-exchange", 10010, 1, echoes={"eth3": {"request": FIVE, "reply": 5}}),
    arp_exchange("arp.first-exchange", 10010, 1, ping={"src": A, "dst": B}),
    arp_exchange("arp.first-exchange", 10010, 1, arp={"request": {"access": 1, "fabric": 1}}),
    arp_exchange("arp.first-exchange", 10010, 1, arp={"request": {"access": "1", "fabric": 1}, "reply": {"access": 1, "fabric": 1}}),
    arp_exchange("arp.first-exchange", 10010, 1, paired=None),
])
def test_cli_prints_no_arp_line_from_an_incomplete_record(host, monkeypatch, capsys, check):
    assert verify_lines(monkeypatch, capsys, "03-evpn-l2", [check]) == []


def type2(check_id, prefix, rd="10.255.0.12:10010", rt="65530:10010", vtep="10.254.0.12", reflectors=("10.255.0.1", "10.255.0.2")):
    paths = [{"peer": rr, "nexthop": vtep, "rts": [rt], "originator": rd.split(":")[0], "clusters": [rr],
              "locPrf": 175, "valid": True} for rr in reflectors]
    rds = ["10.255.0.11:10010", rd]
    return {"id": check_id, "passed": True, "node": "leaf1", "evidence": "verify/leaf1/type-2.json",
            "expected": {"rd": rd, "prefix": prefix, "paths": paths}, "observed": {"rds": rds, "prefixes": [prefix], "paths": paths}}


MAC_ONLY, MAC_IP = "[2]:[0]:[48]:[02:00:00:00:10:12]", "[2]:[0]:[48]:[02:00:00:00:20:22]:[32]:[172.16.20.22]"
TYPE2 = [type2("overlay.type2-paths", MAC_ONLY),
         type2("svi.macip-paths", MAC_IP, "10.255.1.22:20030", "65000:20030", "10.254.1.22", ("10.255.1.9",))]


def test_cli_names_the_rd_rt_and_vtep_of_each_lab03_type2_route(host, monkeypatch, capsys):
    assert verify_lines(monkeypatch, capsys, "03-evpn-l2", TYPE2) == [
        f"leaf1 received MAC-only Type 2 route {MAC_ONLY} with RD 10.255.0.12:10010, RT 65530:10010 and VTEP 10.254.0.12, "
        "reflected by 10.255.0.1, 10.255.0.2",
        f"leaf1 received MAC/IP Type 2 route {MAC_IP} with RD 10.255.1.22:20030, RT 65000:20030 and VTEP 10.254.1.22, "
        "reflected by 10.255.1.9",
    ]


IMET = "[3]:[0]:[32]:[10.254.7.42]"


def flood(zebra=None, **row):
    fdb = [{"dst": "10.254.7.42", "extern_learn": False, "ifname": "vx7", "master": None, "src_vni": 12027, "vlan": None, **row}]
    observed = {"zebra": zebra or [{"flood": "HER", "ip": "10.254.7.42"}], "fdb": fdb}
    return {"id": "overlay.flood-list", "passed": True, "node": "leaf1", "evidence": "verify/leaf1/flood.json",
            "expected": observed, "observed": observed}


LEAF1_FLOOD = [type2("overlay.type3-paths", IMET, "10.255.7.42:12027", "65000:12027", "10.254.7.42"), flood()]


def test_cli_names_the_type3_route_and_her_flood_entry_of_leaf1_only(host, monkeypatch, capsys):
    leaf2 = [{**check, "node": "leaf2"} for check in LEAF1_FLOOD]
    assert verify_lines(monkeypatch, capsys, "03-evpn-l2", LEAF1_FLOOD + leaf2) == [
        f"leaf1 received IMET Type 3 route {IMET} with RD 10.255.7.42:12027, RT 65000:12027 and VTEP 10.254.7.42, "
        "reflected by 10.255.0.1, 10.255.0.2",
        "leaf1 has a HER flood entry to 10.254.7.42 for VNI 12027 on vx7",
    ]


@pytest.mark.parametrize("check_id", ["overlay.type2-paths", "svi.macip-paths", "overlay.type3-paths"])
@pytest.mark.parametrize("damage", [
    lambda check: check["observed"]["paths"][1].pop("peer"),
    lambda check: check["observed"]["paths"][1].pop("nexthop"),
    lambda check: check["observed"]["paths"][1].update(rts=[]),
    lambda check: check["expected"].update(rd=None),
    lambda check: check["expected"].update(prefix=None),
], ids=["peer", "nexthop", "rts", "rd", "prefix"])
def test_cli_prints_no_route_line_from_an_incomplete_record(host, monkeypatch, capsys, check_id, damage):
    check = type2(check_id, IMET)
    damage(check)
    assert verify_lines(monkeypatch, capsys, "03-evpn-l2", [check]) == []


@pytest.mark.parametrize("check", [
    flood(dst="10.254.7.43"),
    flood(zebra=[{"flood": "unknown", "ip": "10.254.7.42"}]),
    flood(ifname=None),
])
def test_cli_prints_no_flood_line_from_an_incomplete_record(host, monkeypatch, capsys, check):
    assert verify_lines(monkeypatch, capsys, "03-evpn-l2", [check]) == []


def test_cli_keeps_phase0_route_and_flood_checks_silent(host, monkeypatch, capsys):
    assert verify_lines(monkeypatch, capsys, "00-compatibility", TYPE2 + LEAF1_FLOOD) == []


def svi_restore(skipped):
    steps = (["ip", "link", "del", "dev", "vlan10"], ["bridge", "vlan", "del", "dev", "br0", "vid", "10", "self"])
    events = [{"node": node, "argv": argv, "ok": True} for node in ("leaf2", "leaf1") for argv in steps]
    for event in events[:skipped]:
        event["skipped"] = "gone"
    return {"id": "svi.restore", "passed": True, "node": "leaf1,leaf2", "evidence": "verify/u/svi.restore.json",
            "expected": {"undone": [[event["node"], *event["argv"]] for event in events]}, "observed": {"events": events}}


@pytest.mark.parametrize(("skipped", "lines"), [
    (1, ["leaf1,leaf2 ran 3 commands to undo the SVI experiment"]), (4, []),
])
@pytest.mark.parametrize("interrupted", [False, True])
def test_cli_counts_the_commands_that_undid_the_svi_experiment(host, monkeypatch, capsys, skipped, lines, interrupted):
    monkeypatch.setenv("LAB", "03-evpn-l2")
    assert lab.main(["up", "--run-id", "demo"]) == 0
    checks = [svi_restore(skipped)]

    def verify(run, timeout):
        if interrupted:
            raise Interrupted(checks)
        return checks

    monkeypatch.setitem(sys.modules, "scripts.verify", types.SimpleNamespace(verify=verify))
    assert lab.main(["verify"]) == (130 if interrupted else 0)
    assert [line[2:] for line in capsys.readouterr().out.splitlines() if line.startswith("  ")] == lines


def imet_check(unicast, replies):
    return {
        "id": "fault.imet-broadcast", "passed": True, "node": "leaf1", "evidence": "faults/imet-withdraw/u/checks.json",
        "expected": {"broadcasts": {"tap": "eth3", "kind": "arp-request", "inner_src": A, "inner_dst": B, "count": "at least 3"},
                     "crossed": {"taps": UPLINKS, "count": 0}, "echo_pairs": {"vni": 10010, "count": "at least 3"}},
        "observed": {"broadcasts": 3, "unicast_requests": unicast, "replies": replies, "crossed": 0, "unreadable": 0,
                     "echo_pairs": 34, "timely": True},
    }


def l2_fault_lines(monkeypatch, capsys, scenario, checks):
    monkeypatch.setenv("LAB", "03-evpn-l2")
    assert lab.main(["up", "--run-id", "demo"]) == 0
    svd = {"id": "l2.svd", "passed": True, "node": "leaf1", "expected": 1, "observed": 1, "evidence": "verify/x.json"}
    monkeypatch.setitem(sys.modules, "scripts.verify", types.SimpleNamespace(verify=lambda run, timeout, learn: [svd]))
    monkeypatch.setitem(sys.modules, "scripts.fault", types.SimpleNamespace(fault=lambda run, name: checks))
    assert lab.main(["fault", "--scenario", scenario]) == 0
    return [line[2:] for line in capsys.readouterr().out.splitlines() if line.startswith("  ")]


@pytest.mark.parametrize(("scenario", "control"), [
    ("imet-withdraw", "VTEP"), ("rt-mismatch", "VTEP"), ("vtep-withdraw", "router ID"),
])
def test_cli_names_the_control_stream_each_lab03_fault_measured(host, monkeypatch, capsys, scenario, control):
    def window(flow, node, phase, count, lost):
        return {"id": f"fault.{flow}.{phase}", "passed": True, "node": node, "evidence": f"{flow}.json", "expected": {},
                "observed": {"lost": lost, "probes": count, "duplicates": 0}}

    checks = [window("probe", "hosta", "fault", 39, 37), window("control", "leaf1", "fault", 39, 0),
              window("control", "leaf1", "repair", 22, 0)]
    assert l2_fault_lines(monkeypatch, capsys, scenario, checks) == [
        "hosta lost 37/39 probes during the fault (0 duplicates)",
        f"leaf1 lost 0/39 {control} control probes during the fault (0 duplicates)",
        f"leaf1 lost 0/22 {control} control probes after repair (0 duplicates)",
    ]


@pytest.mark.parametrize(("unicast", "replies", "tail"), [
    (0, 0, ""), (2, 1, f", and {B} answered 1 of 2 unicast ARP requests"),
])
def test_cli_counts_broadcast_arp_that_stayed_local_during_imet_withdrawal(host, monkeypatch, capsys, unicast, replies, tail):
    assert l2_fault_lines(monkeypatch, capsys, "imet-withdraw", [imet_check(unicast, replies)]) == [
        f"leaf1 captured 3 broadcast ARP requests from {A} for {B} on eth3 and 0 in VXLAN on eth1, eth2. "
        f"34 echo pairs of the running probe crossed VNI 10010 in the same window{tail}"
    ]


def state_check(phase, view):
    return {"id": f"fault.state.{phase}", "passed": True, "node": "leaf1,leaf2", "evidence": f"fault.state.{phase}.json",
            "expected": {"mismatch": {}}, "observed": {"after_s": 0.4, "at_s": 2.6, "value": {"mismatch": {}, "view": view}}}


@pytest.mark.parametrize("scenario", LABS["03-evpn-l2"].scenarios)
def test_cli_points_at_the_state_observed_during_each_lab03_fault(host, monkeypatch, capsys, scenario):
    folder = f"faults/{scenario}/20261218T034832Z-baf4"
    checks = [state_check(phase, f"{folder}/fault.state.{phase}/observed.json") for phase in ("before", "during", "after")]
    assert l2_fault_lines(monkeypatch, capsys, scenario, checks) == [
        f"leaf1,leaf2 state during the fault is saved in {folder}/fault.state.during/observed.json"
    ]


@pytest.mark.parametrize("view", [None, "faults/rt-mismatch/u/fault.state.during/observed.json"])
def test_cli_prints_no_state_pointer_outside_the_scenario_folder(host, monkeypatch, capsys, view):
    assert l2_fault_lines(monkeypatch, capsys, "imet-withdraw", [state_check("during", view)]) == []


def test_cli_prints_no_imet_line_from_an_incomplete_record(host, monkeypatch, capsys):
    check = imet_check(0, 0)
    del check["observed"]["echo_pairs"]
    assert l2_fault_lines(monkeypatch, capsys, "imet-withdraw", [check]) == []


LAB04_FAULTS = [(lab_name, scenario) for lab_name in ("04-symmetric-irb", "04-irb-external") for scenario in LABS[lab_name].scenarios]


def test_cli_shows_both_remote_paths_from_the_first_leaf_in_the_external_case(host, monkeypatch, capsys):
    checks = [
        {"id": f"underlay.kernel-ecmp.{peer}", "passed": True, "node": "leaf1", "evidence": f"verify/{peer}.json",
         "expected": {"prefix": f"{vtep}/32"}, "observed": {"nexthops": [["10.0.0.0", "eth1"], ["10.0.0.2", "eth2"]]}}
        for peer, vtep in (("leaf2", "10.254.0.12"), ("border1", "10.254.0.13"))
    ]
    assert verify_lines(monkeypatch, capsys, "04-irb-external", checks) == [
        "leaf1 reaches 10.254.0.12/32 via 10.0.0.0 on eth1, 10.0.0.2 on eth2",
        "leaf1 reaches 10.254.0.13/32 via 10.0.0.0 on eth1, 10.0.0.2 on eth2",
    ]


def irb_fault_lines(monkeypatch, capsys, lab_name, scenario, checks):
    monkeypatch.setenv("LAB", lab_name)
    assert lab.main(["up", "--run-id", "demo"]) == 0
    use_modules(monkeypatch, fault=lambda run, name: checks)
    assert lab.main(["fault", "--scenario", scenario]) == 0
    return [line[2:] for line in capsys.readouterr().out.splitlines() if line.startswith("  ")]


def probe_window(flow, node, phase, count, lost):
    return {"id": f"fault.{flow}.{phase}", "passed": True, "node": node, "evidence": f"{flow}.json", "expected": {},
            "observed": {"lost": lost, "probes": count, "duplicates": 0}}


def test_outage_summary_separates_on_time_replies_received_after_repair():
    check = probe_window("probe", "hosta", "fault", 77, 72)
    check["observed"]["replied_after_repair"] = [[94, 97]]
    assert lab.observation(check, "02-static-vxlan", "vni-mismatch") == (
        "hosta lost 72/77 probes during the fault (0 duplicates), 4 answered within the deadline after repair began"
    )


@pytest.mark.parametrize(("lab_name", "scenario", "control"), [
    ("04-symmetric-irb", "l3vni-unbind", "leaf1 lost 0/41 VTEP"),
    ("04-symmetric-irb", "l3rt-mismatch", "leaf1 lost 0/41 VTEP"),
    ("04-irb-external", "type5-withdraw", "hosta lost 0/41 internal host"),
])
def test_cli_names_the_control_stream_each_lab04_fault_measured(host, monkeypatch, capsys, lab_name, scenario, control):
    node = control.split()[0]
    checks = [probe_window("probe", "hosta", "fault", 41, 40), probe_window("control", node, "fault", 41, 0)]
    assert irb_fault_lines(monkeypatch, capsys, lab_name, scenario, checks) == [
        "hosta lost 40/41 probes during the fault (0 duplicates)",
        f"{control} control probes during the fault (0 duplicates)",
    ]


@pytest.mark.parametrize(("lab_name", "scenario"), LAB04_FAULTS)
def test_cli_points_at_the_state_observed_during_each_lab04_fault(host, monkeypatch, capsys, lab_name, scenario):
    folder = f"faults/{scenario}/20261218T101500Z-7c1e"
    checks = [state_check(phase, f"{folder}/fault.state.{phase}/observed.json") for phase in ("before", "during", "after")]
    assert irb_fault_lines(monkeypatch, capsys, lab_name, scenario, checks) == [
        f"leaf1,leaf2 state during the fault is saved in {folder}/fault.state.during/observed.json"
    ]


def test_lab04_distinguishes_poll_completion_from_the_first_returning_reply(host, monkeypatch, capsys):
    scenario = "l3rt-mismatch"
    folder = f"faults/{scenario}/test"
    states = [state_check(phase, f"{folder}/fault.state.{phase}/observed.json") for phase in ("during", "after")]
    states[0]["observed"].update(attempts=1, after_s=0.074)
    states[1]["observed"].update(attempts=2, after_s=0.395)
    repair = probe_window("probe", "hosta", "repair", 21, 1)
    repair["observed"].update(recovered=True, recovery_s=0.155)
    assert irb_fault_lines(monkeypatch, capsys, "04-symmetric-irb", scenario, [*states, repair]) == [
        f"leaf1,leaf2 state during the fault is saved in {folder}/fault.state.during/observed.json"
        " (matched 0.074 s after injection finished on poll 1)",
        "leaf1,leaf2 matched the restored state 0.395 s after repair began on poll 2",
        "hosta lost 1/21 probes after repair (0 duplicates), first sustained reply after 0.155 s",
    ]


@pytest.mark.parametrize("errors", [True, False])
def test_lab04_reports_the_settled_loss_and_orders_icmp_reporters_by_time(host, monkeypatch, capsys, errors):
    window = probe_window("probe", "hosta", "fault", 39, 38)
    window["observed"]["dark"] = {"lost": 29, "probes": 29}
    window["expected"]["settle_s"] = 1.0
    if errors:
        window["observed"]["first_error_by_source"] = {
            "192.168.10.1": {"at_s": 2.519, "seq": 25},
            "10.1.0.0": {"at_s": 2.311, "seq": 23},
        }
    lines = irb_fault_lines(monkeypatch, capsys, "04-irb-external", "type5-withdraw", [window])
    assert lines == [
        "hosta lost 38/39 probes during the fault (0 duplicates), 29/29 after 1 s of settling",
        *(["First ICMP errors since probe start came from 10.1.0.0 at 2.311 s, 192.168.10.1 at 2.519 s"] if errors else []),
    ]


RRS = ("10.255.0.1", "10.255.0.2")
B_MACIP, APPROVED = "[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12]", "[5]:[0]:[24]:[203.0.113.0]"


def irb_route(check_id, node, prefix, rd, rts, rmac, vtep):
    def routes():
        return {prefix: {"rds": [rd], "paths": [
            {"aspath": [], "clusters": [rr], "locPrf": 175, "nexthop": vtep, "originator": rd.split(":")[0], "peer": rr,
             "rmacs": [rmac], "rts": rts, "valid": True} for rr in RRS
        ]}}

    return {"id": check_id, "passed": True, "node": node, "evidence": f"verify/{node}/{check_id}.json",
            "expected": routes(), "observed": routes()}


def b_macip(node="leaf1"):
    return irb_route("irb.type2-macip", node, B_MACIP, "10.255.0.12:10020", ["65530:10020", "65530:50001"],
                     "02:00:00:00:04:02", "10.254.0.12")


def approved_type5(node="leaf1"):
    return irb_route("irb.type5-paths", node, APPROVED, "10.255.0.13:50001", ["65530:50001"], "02:00:00:00:04:03", "10.254.0.13")


B_MACIP_RDS = f"leaf1 received MAC/IP Type 2 route {B_MACIP} with RD 10.255.0.12:10020, RTs 65530:10020, 65530:50001"
B_MACIP_LINE = f"{B_MACIP_RDS}, router MAC 02:00:00:00:04:02 and VTEP 10.254.0.12, reflected by 10.255.0.1, 10.255.0.2"


@pytest.mark.parametrize("lab_name", ["04-symmetric-irb", "04-irb-external"])
def test_cli_ties_the_remote_hosts_type2_route_on_leaf1_to_both_rts_and_its_router_mac(host, monkeypatch, capsys, lab_name):
    assert verify_lines(monkeypatch, capsys, lab_name, [b_macip(), b_macip("leaf2"), b_macip("border1")]) == [B_MACIP_LINE]


@pytest.mark.parametrize(("damage", "lines"), [
    (lambda routes: [path.pop("rmacs") for path in routes[B_MACIP]["paths"]],
     [f"{B_MACIP_RDS} and VTEP 10.254.0.12, reflected by 10.255.0.1, 10.255.0.2"]),
    (lambda routes: routes[B_MACIP]["paths"][1].pop("peer"), []),
    (lambda routes: routes[B_MACIP]["paths"][1].update(rmacs=[None]), []),
    (lambda routes: routes[B_MACIP].update(rds=["10.255.0.12:10020", "10.255.0.11:10010"]), []),
    (lambda routes: routes[B_MACIP].update(paths=[]), []),
    (lambda routes: routes.update({APPROVED: routes[B_MACIP]}), []),
], ids=["no-rmacs", "peer", "rmac", "rds", "paths", "two-prefixes"])
def test_cli_prints_only_the_type2_fields_a_lab04_record_holds(host, monkeypatch, capsys, damage, lines):
    check = b_macip()
    damage(check["observed"])
    assert verify_lines(monkeypatch, capsys, "04-symmetric-irb", [check]) == lines


def ce_import(**observed):
    received = {prefix: {"nextHop": "10.1.0.1", "path": "65201"} for prefix in ("198.51.100.0/24", "203.0.113.0/24")}
    accepted = {"203.0.113.0/24": [{"bestpath": True, "nexthops": ["10.1.0.1"], "path": "65201", "peer": "10.1.0.1", "valid": True}]}
    record = {"received": received, "counters": {"filteredPrefixCounter": 1, "totalPrefixCounter": 2}, "accepted": accepted,
              "from_ce": ["203.0.113.0/24"], "rejected_in_vrf": False}
    return {"id": "ce.import", "passed": True, "node": "border1", "evidence": "verify/border1/ce.import.json",
            "expected": record, "observed": {**record, **observed}}


def border_return(**observed):
    record = {"imported": [{"nexthops": ["10.254.0.11"], "peer": rr, "valid": True} for rr in RRS], "best": 1,
              "advertised": ["192.168.10.11/32"], "total": 1}
    return {"id": "ce.return", "passed": True, "node": "border1", "evidence": "verify/border1/ce.return.json",
            "expected": record, "observed": {**record, **observed}}


def ce_return(**observed):
    route = {"dev": "eth1", "dst": "192.168.10.11/32", "gateway": "10.1.0.0", "protocol": "bgp"}
    record = {
        "learned": {"192.168.10.11/32": [{"bestpath": True, "nexthops": ["10.1.0.0"], "path": "65103", "peer": "10.1.0.0", "valid": True}]},
        "rib": {"192.168.10.11/32": [{"installed": True, "nexthops": [{"active": True, "fib": True, "interfaceName": "eth1", "ip": "10.1.0.0"}],
                                     "protocol": "bgp", "selected": True}]},
        "kernel": [{"dev": "eth1", "dst": "10.1.0.0/31", "prefsrc": "10.1.0.1", "protocol": "kernel", "scope": "link"}, route],
    }
    return {"id": "ce.return", "passed": True, "node": "ce1", "evidence": "verify/ce1/ce.return.json",
            "expected": record, "observed": {**record, **observed}}


def test_cli_follows_the_approved_prefix_from_the_ce_to_leaf1_and_the_return_route_back(host, monkeypatch, capsys):
    checks = [approved_type5(), approved_type5("leaf2"), ce_import(), border_return(), ce_return()]
    assert verify_lines(monkeypatch, capsys, "04-irb-external", checks) == [
        f"leaf1 received IP prefix Type 5 route {APPROVED} with RD 10.255.0.13:50001, RT 65530:50001, "
        "router MAC 02:00:00:00:04:03 and VTEP 10.254.0.13, reflected by 10.255.0.1, 10.255.0.2",
        "border1 accepted 203.0.113.0/24 from the CE, filtered 1 of 2 received prefixes "
        "and kept 198.51.100.0/24 out of the VRF table",
        "border1 imported 192.168.10.11/32 via VTEP 10.254.0.11, reflected by 10.255.0.1, 10.255.0.2, "
        "and advertised only that prefix to the CE",
        "ce1 installed the return route 192.168.10.11/32 via 10.1.0.0 on eth1",
    ]


@pytest.mark.parametrize("check", [
    ce_import(rejected_in_vrf=True),
    ce_import(counters={"totalPrefixCounter": 2}),
    ce_import(accepted={}),
    border_return(advertised=["192.168.10.11/32", "192.168.20.12/32"], total=2),
    border_return(imported=[{"nexthops": ["10.254.0.11"], "peer": "10.255.0.1", "valid": False}]),
    border_return(best=2),
    ce_return(kernel=[]),
    ce_return(learned={}),
], ids=["rejected-in-vrf", "counters", "nothing-accepted", "advertised", "invalid-import", "best", "no-kernel-route", "unlearned"])
def test_cli_prints_no_ce_line_from_an_incomplete_record(host, monkeypatch, capsys, check):
    assert verify_lines(monkeypatch, capsys, "04-irb-external", [check]) == []


MAC_A, MAC_B, ANYCAST = "02:00:00:00:10:11", "02:00:00:00:10:12", "02:00:00:00:00:0a"
RMAC1, RMAC2, RMAC3 = "02:00:00:00:04:01", "02:00:00:00:04:02", "02:00:00:00:04:03"
ROUTED_B, GATEWAY, APPROVED_IP, REJECTED_IP = "192.168.20.12", "192.168.10.1", "203.0.113.1", "198.51.100.1"
ROUTED = {"leaf1 eth3": (MAC_A, RMAC1, 64), "leaf1 eth1+eth2": (RMAC1, RMAC2, 63), "leaf2 eth3": (RMAC2, MAC_B, 62)}
BRIDGED = {name: (MAC_A, MAC_B, 64) for name in ROUTED}
HANDOFF = ("02:00:00:00:04:04", "02:00:00:00:04:05", 62)
EXTERNAL = {"leaf1 eth3": (MAC_A, RMAC1, 64), "leaf1 eth1+eth2": (RMAC1, RMAC3, 63), "border1 eth3": HANDOFF, "ce1 eth1": HANDOFF}


def echo_flow(host, dst, hops, answered=True, **seen):
    def echoes():
        return {name: {"request": [1, 2, 3], "reply": [1, 2, 3] if answered else []} for name in hops}

    received = 3 if answered else 0
    expected = {
        "host": host, "ping": {"transmitted": 3, "received": received}, "echoes": echoes(), "mismatched": [], "foreign": [],
        "hops": {name: {"request": {"kind": "icmp-echo-request", "inner_dst": dst, "inner_src_mac": src_mac, "inner_dst_mac": dst_mac,
                                    "inner_ttl": ttl}} for name, (src_mac, dst_mac, ttl) in hops.items()},
    }
    observed = {"echo_id": 7, "echoes": echoes(), "mismatched": [], "foreign": [],
                "ping": {"exit": 0 if answered else 1, "ran": True, "transmitted": 3, "received": received}, **seen}
    return expected, observed


def capture(check_id, node, flows, judged, **observed):
    return {"id": check_id, "passed": True, "node": node, "evidence": f"verify/{node}/{check_id}/eth3.pcap",
            "expected": {"flows": {name: flow[0] for name, flow in flows.items()}, "stray": [], **judged},
            "observed": {"flows": {name: flow[1] for name, flow in flows.items()}, "stray": [], **judged, **observed}}


def hosts(dst, hops, vni):
    return capture("irb.wire.hosts", "leaf1", {f"{A} to {dst}": echo_flow("hosta", dst, hops)}, {"vnis": [vni]})


ROUTED_REQUESTS = f"{MAC_A} -> {RMAC1} TTL 64 at leaf1 eth3; {RMAC1} -> {RMAC2} TTL 63 at leaf1 eth1+eth2; {RMAC2} -> {MAC_B} TTL 62 at leaf2 eth3"


@pytest.mark.parametrize(("lab_name", "dst", "hops", "vni", "requests"), [
    ("04-symmetric-irb", ROUTED_B, ROUTED, 50001, ROUTED_REQUESTS),
    ("04-irb-external", ROUTED_B, ROUTED, 50001, ROUTED_REQUESTS),
    ("04-irb-stretched", B, BRIDGED, 10010, f"{MAC_A} -> {MAC_B} TTL 64 at leaf1 eth1+eth2, leaf1 eth3, leaf2 eth3"),
], ids=["routed", "external", "stretched"])
def test_cli_shows_the_vni_count_macs_and_ttls_of_the_host_ping_in_each_lab04_case(
    host, monkeypatch, capsys, lab_name, dst, hops, vni, requests
):
    assert verify_lines(monkeypatch, capsys, lab_name, [hosts(dst, hops, vni)]) == [
        f"leaf1 matched 18 echo packets for the ping from {A} to {dst} (VNI {vni} on the uplinks). Requests carried {requests}"
    ]


def test_cli_leaves_out_hop_fields_the_host_capture_did_not_record(host, monkeypatch, capsys):
    check = hosts(ROUTED_B, ROUTED, 50001)
    del check["expected"]["flows"][f"{A} to {ROUTED_B}"]["hops"]["leaf2 eth3"]["request"]["inner_ttl"]
    assert verify_lines(monkeypatch, capsys, "04-symmetric-irb", [check]) == [
        f"leaf1 matched 18 echo packets for the ping from {A} to {ROUTED_B} (VNI 50001 on the uplinks)"
    ]


def resolution(mac):
    return {"requests": [[mac, "ff:ff:ff:ff:ff:ff"]], "replies": [[ANYCAST, mac]]}


def gateways(**observed):
    flows = {f"{A} to {GATEWAY}": echo_flow("hosta", GATEWAY, {"leaf1 eth3": (MAC_A, ANYCAST, 64)}),
             f"{B} to {GATEWAY}": echo_flow("hostb", GATEWAY, {"leaf2 eth3": (MAC_B, ANYCAST, 64)})}
    judged = {"resolution": {"hosta": resolution(MAC_A), "hostb": resolution(MAC_B)},
              "gateway_macs": {"leaf1": [ANYCAST], "leaf2": [ANYCAST]}, "through_vxlan": [], "unpinned": []}
    pinned = {f"{leaf} {iface}": 4 for leaf in ("leaf1", "leaf2") for iface in ("eth1", "eth2")}
    return capture("irb.wire.gateways", "leaf1,leaf2", flows, judged, pinned=pinned, **observed)


def test_cli_shows_each_stretched_host_resolving_the_gateway_on_its_own_leaf(host, monkeypatch, capsys):
    assert verify_lines(monkeypatch, capsys, "04-irb-stretched", [gateways()]) == [
        f"leaf1,leaf2 answered ARP for the gateway locally for hosta ({GATEWAY} at {ANYCAST} on leaf1 eth3) "
        f"and hostb ({GATEWAY} at {ANYCAST} on leaf2 eth3). No gateway packet crossed the live uplinks"
    ]


@pytest.mark.parametrize("check", [
    gateways(through_vxlan=[{"tap": "leaf1 eth1", "kind": "arp-reply"}]),
    gateways(unpinned=["leaf2 eth1"]),
    gateways(resolution={"hosta": resolution(MAC_A), "hostb": {"requests": [[MAC_B, "ff:ff:ff:ff:ff:ff"]], "replies": []}}),
    gateways(resolution={"hosta": resolution(MAC_A)}),
], ids=["through-vxlan", "unpinned", "unanswered", "unresolved"])
def test_cli_prints_no_gateway_line_from_an_incomplete_record(host, monkeypatch, capsys, check):
    assert verify_lines(monkeypatch, capsys, "04-irb-stretched", [check]) == []


def external(blocked=None, **observed):
    flows = {f"{A} to {APPROVED_IP}": echo_flow("hosta", APPROVED_IP, EXTERNAL),
             f"{A} to {REJECTED_IP}": blocked or echo_flow("hosta", REJECTED_IP, {"leaf1 eth3": (MAC_A, RMAC1, 64)}, False, errors=2)}
    taps = {tap: {"complete": True, "listening": True, "malformed": 0}
            for tap in ("border1 eth3", "ce1 eth1", "leaf1 eth1", "leaf1 eth2", "leaf1 eth3")}
    return capture("irb.wire.external", "leaf1", flows, {"vnis": [50001], "leaks": [], "unpinned": []}, taps=taps, **observed)


def test_cli_contrasts_the_answered_approved_ping_with_the_blocked_one(host, monkeypatch, capsys):
    assert verify_lines(monkeypatch, capsys, "04-irb-external", [external()]) == [
        f"leaf1 matched 24 echo packets for the ping from {A} to {APPROVED_IP} at leaf1 eth3, leaf1 eth1+eth2, border1 eth3, "
        f"ce1 eth1 (VNI 50001 on the uplinks). The ping from {A} to {REJECTED_IP} got 0/3 replies and 2 ICMP errors, "
        "and no packet to or from that address reached border1 eth3, ce1 eth1, leaf1 eth1, leaf1 eth2"
    ]


@pytest.mark.parametrize("check", [
    external(leaks=[{"tap": "ce1 eth1", "inner_dst": REJECTED_IP}]),
    external(vnis=[]),
    external(echo_flow("hosta", REJECTED_IP, {"leaf1 eth3": (MAC_A, RMAC1, 64)}, False)),
    external(echo_flow("hosta", REJECTED_IP, {"leaf1 eth3": (MAC_A, RMAC1, 64)}, errors=0)),
], ids=["leak", "no-vni", "no-error-count", "blocked-answered"])
def test_cli_prints_no_external_line_from_an_incomplete_record(host, monkeypatch, capsys, check):
    assert verify_lines(monkeypatch, capsys, "04-irb-external", [check]) == []


def test_verify_refuses_a_run_whose_containers_are_gone(host, monkeypatch, capsys):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    calls = use_modules(monkeypatch)
    del host.containers["clab-efl-l1-demo-spine2"]
    assert lab.main(["verify"]) == 1
    assert "missing or stopped: spine2" in capsys.readouterr().err
    assert calls == []


def test_fault_verifies_before_and_after_a_failed_injection(host, monkeypatch):
    assert lab.main(["up", "--run-id", "demo"]) == 0

    def fault(run, scenario):
        assert scenario == "active-uplink-down"
        raise RuntimeError("tcpdump saw no probe")

    verify_calls = use_modules(monkeypatch, fault=fault)
    monkeypatch.setenv("SCENARIO", "active-uplink-down")
    assert lab.main(["fault"]) == 1
    phases = [(e["phase"], e["passed"]) for e in events("demo")]
    assert phases == [("pre", True), ("inject", False), ("post", True)]
    assert len({e["attempt"] for e in events("demo")}) == 1 and len(verify_calls) == 2


@pytest.mark.parametrize(("lab_name", "scenario", "options"), [
    *(("03-evpn-l2", scenario, {"learn": False}) for scenario in LABS["03-evpn-l2"].scenarios),
    ("00-compatibility", "overlay-peer-down", {}),
    ("05-multi-tenancy", "tenant-import-withdraw", {}),
])
def test_only_lab03_faults_verify_without_the_svi_stage(host, monkeypatch, lab_name, scenario, options):
    monkeypatch.setenv("LAB", lab_name)
    assert lab.main(["up", "--run-id", "e"]) == 0
    calls = []

    def verify(run, **kwargs):
        calls.append(kwargs)
        return [{"id": "l2.svd", "passed": True, "node": "leaf1", "expected": 1, "observed": 1, "evidence": "verify/x.json"}]

    def fault(run, name):
        return [{"id": "fault.x", "passed": True, "node": "leaf1", "expected": 1, "observed": 1, "evidence": "f.json"}]

    monkeypatch.setitem(sys.modules, "scripts.verify", types.SimpleNamespace(verify=verify))
    monkeypatch.setitem(sys.modules, "scripts.fault", types.SimpleNamespace(fault=fault))
    assert lab.main(["verify"]) == 0
    assert lab.main(["fault", "--scenario", scenario, "--timeout", "30"]) == 0
    assert lab.main(["verify", "--timeout", "9"]) == 0
    assert calls == [{"timeout": 45}, {"timeout": 30, **options}, {"timeout": 30, **options}, {"timeout": 9}]
    assert [e["phase"] for e in events("e", lab_name)] == ["baseline", "pre", "inject", "post", "baseline"]


@pytest.mark.parametrize("damage", [
    "fault.restore", "fault.config.restored", "fault.tc.cleanup", "fault.state.after", "fault.after.error",
    "fault.tc.error", "fault.config.error", "no result", "no cleanup", "no restoration",
])
def test_convergence_needs_a_fresh_run_after_uncertain_cleanup(host, monkeypatch, capsys, damage):
    name = "07-failure-convergence"
    monkeypatch.setenv("LAB", name)
    assert lab.main(["up", "--run-id", "demo"]) == 0
    path = run_dir("demo", name) / "results.json"
    ids = {"fault.inject", "fault.tc.preflight", "fault.restore", "fault.state.after", "fault.config.restored", "fault.tc.cleanup"}
    if damage.startswith("fault."):
        ids.add(damage)
    elif damage == "no cleanup":
        ids.remove("fault.tc.cleanup")
    elif damage == "no restoration":
        ids.remove("fault.restore")
    step = {"command": "fault", "scenario": "bfd-link", "attempt": "first", "passed": True}
    history = [{**step, "phase": "pre"}]
    if damage != "no result":
        history += [{**step, "phase": "inject", "passed": False,
                     "checks": [{"id": key, "passed": key != damage} for key in ids]}, {**step, "phase": "post"}]
    lab.write_json(path, {"lab": name, "events": history})
    calls = use_modules(monkeypatch, fault=lambda *_: pytest.fail("second injection"))
    assert lab.main(["verify"]) == 0
    assert lab.main(["fault", "--scenario", "mac-move"]) == 1
    assert "redeploy" in capsys.readouterr().err
    assert len(calls) == 1 and events("demo", name)[:-1] == history
    assert lab.main(["down"]) == 0


def test_convergence_keeps_a_failed_measurement_but_allows_retry_after_clean_repair(host, monkeypatch):
    name = "07-failure-convergence"
    monkeypatch.setenv("LAB", name)
    assert lab.main(["up", "--run-id", "demo"]) == 0
    checks = ["fault.inject", "fault.restore", "fault.state.after", "fault.config.restored", "fault.paths.probe"]
    use_modules(monkeypatch, fault=lambda *_: [
        {"id": key, "passed": key != "fault.paths.probe", "node": "leaf1", "expected": 1, "observed": 1, "evidence": "x"}
        for key in checks
    ])
    for _ in range(2):
        assert lab.main(["fault", "--scenario", "mac-move"]) == 1
    assert [e["phase"] for e in events("demo", name)] == ["pre", "inject", "post"] * 2


def test_fault_is_not_injected_on_a_broken_baseline(host, monkeypatch):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    injected = []
    use_modules(monkeypatch, checks=failing, fault=lambda run, scenario: injected.append(scenario))
    assert lab.main(["fault", "--scenario", "spine-down"]) == 1
    assert [e["phase"] for e in events("demo")] == ["pre", "inject", "post"]
    assert "not injected" in events("demo")[1]["error"] and injected == []


def test_interrupted_fault_still_runs_post_verification(host, monkeypatch, capsys):
    assert lab.main(["up", "--run-id", "demo"]) == 0

    def fault(run, scenario):
        raise KeyboardInterrupt

    use_modules(monkeypatch, fault=fault)
    assert lab.main(["fault", "--scenario", "both-uplinks-down"]) == 130
    assert "fault interrupted" in capsys.readouterr().err
    assert [(e["phase"], e["error"]) for e in events("demo")] == [("pre", None), ("inject", "interrupted"), ("post", None)]


UP, DEL = ["leaf2", "ip", "link", "set", "dev", "vxlan10010", "up"], ["leaf2", "ip", "link", "del", "dev", "vxlan10011"]


@pytest.mark.parametrize("restored", [[UP, DEL], [DEL]])
def test_an_interrupted_fault_reports_the_checks_it_saved(host, monkeypatch, capsys, restored):
    monkeypatch.setenv("LAB", "02-static-vxlan")
    assert lab.main(["up", "--run-id", "demo"]) == 0
    restore = {"id": "fault.restore", "passed": restored == [UP, DEL], "node": "leaf2", "expected": {"restored": [UP, DEL]},
               "observed": {"restored": restored}, "evidence": "faults/vni-mismatch/u/fault.restore.json"}

    def fault(run, scenario):
        raise Interrupted([restore])

    use_modules(monkeypatch, fault=fault)
    assert lab.main(["fault", "--scenario", "vni-mismatch"]) == 130
    out, err = capsys.readouterr()
    pre, inject, post = events("demo", "02-static-vxlan")
    assert (pre["passed"], post["passed"]) == (True, True) and "fault interrupted" in err
    assert (inject["passed"], inject["error"], inject["checks"]) == (False, "interrupted", [restore])
    assert f"INTERRUPTED fault vni-mismatch inject: 1 checks completed, {int(restore['passed'])} passed\n" in out
    assert ("FAIL fault.restore on leaf2" in out) is not restore["passed"]
    assert "fault vni-mismatch inject: 1/1" not in out and "0/1" not in out and "error: interrupted" not in out


def test_an_interrupted_verify_counts_its_completed_checks_without_a_pass_count_line(host, monkeypatch, capsys):
    monkeypatch.setenv("LAB", "03-evpn-l2")
    assert lab.main(["up", "--run-id", "demo"]) == 0
    done = [{"id": f"l2.check{n}", "passed": n != 3, "node": "leaf1", "expected": 1, "observed": 1, "evidence": "v.json"}
            for n in range(80)]

    def verify(run, timeout):
        raise Interrupted(done)

    monkeypatch.setitem(sys.modules, "scripts.verify", types.SimpleNamespace(verify=verify))
    capsys.readouterr()
    assert lab.main(["verify"]) == 130
    out, err = capsys.readouterr()
    assert out.splitlines() == [
        "INTERRUPTED verify baseline: 80 checks completed, 79 passed",
        "  FAIL l2.check3 on leaf1: expected 1, observed 1 (v.json)",
    ]
    assert err == "verify interrupted\n"
    [event] = events("demo", "03-evpn-l2")
    assert (event["passed"], event["error"], len(event["checks"])) == (False, "interrupted", 80)


def test_collect_saves_metadata_with_input_hash_and_node_state(host, monkeypatch):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    assert lab.main(["collect"]) == 0
    [dest] = (run_dir("demo") / "collect").iterdir()
    meta = json.loads((dest / "metadata.json").read_text())
    assert meta["input_hash"] == meta["input_hash_now"] == run_state("demo")["input_hash"]
    assert meta["inputs_changed"] == [] and meta["not_running"] == []
    assert meta["nodes"]["leaf1"]["repo_digests"] == ["evpn/frr@sha256:1"]
    assert (dest / "leaf1" / "frr-bgp-ipv4.json").is_file() and (dest / "leaf1" / "ip-nexthop.json").is_file()
    assert not (dest / "hosta" / "frr-running-config.txt").exists()
    assert not (dest / "leaf1" / "frr-evpn-routes.json").exists()

    (run_dir("demo") / "configs" / "leaf1" / "frr.conf").write_text("edited\n")
    host.containers["clab-efl-l1-demo-hostb"]["State"] = {"Status": "exited", "Running": False}
    assert lab.main(["collect"]) == 1
    latest = max((run_dir("demo") / "collect").iterdir())
    meta = json.loads((latest / "metadata.json").read_text())
    assert meta["inputs_changed"] == ["configs/leaf1/frr.conf"] and meta["not_running"] == ["hostb"]


FRR_COMMANDS = [
    "show version",
    "show daemons",
    "show running-config",
    "show bgp vrf all summary json",
    "show bgp ipv4 unicast json",
    "show ip route json",
]
BGP_EVPN = ["show bgp l2vpn evpn summary json", "show bgp l2vpn evpn route detail json"]
IBGP_EVPN = [*BGP_EVPN, "show evpn vni detail json", "show evpn mac vni all json"]


def vni_commands(vni):
    return [f"show bgp vni {vni} json", f"show bgp l2vpn evpn vni {vni} json", f"show evpn vni {vni} json"]


@pytest.mark.parametrize(
    ("lab_name", "evpn", "leaf_only"),
    [
        ("00-compatibility", IBGP_EVPN, []),
        ("01-l3-clos", [], []),
        ("02-static-vxlan", BGP_EVPN, []),
        ("03-evpn-l2", IBGP_EVPN, vni_commands(10010)),
    ],
)
def test_collect_records_kernel_forwarding_state_and_the_evpn_state_of_each_lab(host, monkeypatch, lab_name, evpn, leaf_only):
    monkeypatch.setenv("LAB", lab_name)
    assert lab.main(["up", "--run-id", "c"]) == 0
    assert lab.main(["collect"]) == 0
    [dest] = (run_dir("c", lab_name) / "collect").iterdir()
    index = json.loads((dest / "index.json").read_text())
    for node, role in ROLES.items():
        execs = [e["argv"][3:] for e in index if e["node"] == node and e["argv"][1] == "exec"]
        expected = {"host": [], "spine": FRR_COMMANDS + evpn, "leaf": FRR_COMMANDS + evpn + leaf_only}[role]
        assert [argv[2] for argv in execs if argv[0] == "vtysh"] == expected
        assert ["ip", "-d", "-j", "link", "show"] in execs and ["bridge", "-j", "fdb", "show"] in execs
    assert (dest / "leaf2" / "frr-evpn-routes.json").is_file() == bool(evpn)


def test_collect_reads_lab03_leaf_vni_state_for_the_manifest_vni_without_an_arp_cache(host, monkeypatch):
    def render(lab_name, run_id, out):
        manifest = {**fake_render(lab_name, run_id, out), "vni": 20030}
        (out / "manifest.json").write_text(json.dumps(manifest))
        return manifest

    monkeypatch.setitem(sys.modules, "scripts.render", types.SimpleNamespace(render=render))
    monkeypatch.setenv("LAB", "03-evpn-l2")
    assert lab.main(["up", "--run-id", "v"]) == 0
    assert lab.main(["collect"]) == 0
    [dest] = (run_dir("v", "03-evpn-l2") / "collect").iterdir()
    index = json.loads((dest / "index.json").read_text())
    vni = {e["file"]: e["argv"][-1] for e in index if e["argv"][-1] in vni_commands(20030)}
    assert vni == {
        f"{leaf}/{file}": command
        for leaf in ("leaf1", "leaf2")
        for file, command in zip(
            ("frr-bgp-vni-20030.json", "frr-bgp-evpn-vni-20030.json", "frr-evpn-vni-20030.json"), vni_commands(20030)
        )
    }
    assert all((dest / file).is_file() for file in vni)
    assert not [e for e in index if "arp-cache" in " ".join(e["argv"])]


def irb_render(case):
    def render(lab_name, run_id, out):
        name = topology_name(lab_name, run_id)
        topo = topology(name)
        manifest = fake_render(lab_name, run_id, out)
        access = {"leaf1": {"host": "hosta", "vni": 10010}, "leaf2": {"host": "hostb", "vni": 10010 if case == "stretched" else 10020}}
        external = None
        if case == "external":
            manifest["nodes"].update(border1={"role": "leaf"}, ce1={"role": "ce"})
            manifest["links"].append({"a": "border1", "a_if": "eth3", "a_ip": "172.16.9.4", "b": "ce1", "b_if": "eth1", "b_ip": "172.16.9.5"})
            topo["topology"]["nodes"].update(border1={"image": "img"}, ce1={"image": "img"})
            external = {"border": "border1", "ce": "ce1"}
        manifest["irb"] = {"case": case, "vrf": "blue", "l3vni": 50077, "access": access, "external": external}
        (out / "manifest.json").write_text(json.dumps(manifest))
        (out / "topology.clab.yml").write_text(yaml.safe_dump(topo))
        return manifest

    return render


def tenant_state(l2vni=None):
    kernel = {
        "ip-rule.json": "ip -j rule show",
        "ip-route-vrf-blue.json": "ip -j route show vrf blue",
        "ip-neigh-vrf-blue.json": "ip -j neigh show vrf blue",
        "bridge-vni.json": "bridge -j vni show",
        "bridge-vlan-tunnel.json": "bridge -j vlan tunnelshow",
    }
    frr = {
        "frr-vrf-vni.json": "show vrf vni json",
        "frr-bgp-evpn-vni.json": "show bgp l2vpn evpn vni json",
        "frr-bgp-vrf-blue-ipv4.json": "show bgp vrf blue ipv4 unicast json",
        "frr-route-vrf-blue.json": "show ip route vrf blue json",
        "frr-evpn-vni-50077.json": "show evpn vni 50077 json",
        "frr-evpn-rmac.json": "show evpn rmac vni all json",
    }
    if l2vni:
        frr[f"frr-evpn-vni-{l2vni}.json"] = f"show evpn vni {l2vni} json"
    return kernel | {file: f"vtysh -c {command}" for file, command in frr.items()}


BORDER_ROUTES = {
    f"frr-bgp-vrf-blue-ipv4-ce1-{kind}.json": f"vtysh -c show bgp vrf blue ipv4 unicast neighbors 172.16.9.5 {command} json"
    for kind, command in (("accepted", "routes"), ("received", "received-routes"), ("advertised", "advertised-routes"))
}
CE_ROUTES = {
    f"frr-bgp-ipv4-border1-{kind}.json": f"vtysh -c show bgp ipv4 unicast neighbors 172.16.9.4 {command} json"
    for kind, command in (("accepted", "routes"), ("advertised", "advertised-routes"))
}


@pytest.mark.parametrize(
    ("lab_name", "case", "extra"),
    [
        ("04-symmetric-irb", "routed", {"leaf1": tenant_state(10010), "leaf2": tenant_state(10020)}),
        ("04-irb-stretched", "stretched", {"leaf1": tenant_state(10010), "leaf2": tenant_state(10010)}),
        (
            "04-irb-external", "external",
            {"leaf1": tenant_state(10010), "leaf2": tenant_state(10020), "border1": tenant_state() | BORDER_ROUTES, "ce1": CE_ROUTES},
        ),
    ],
)
def test_collect_records_lab04_tenant_state_and_the_ce_handoff_routes(host, monkeypatch, lab_name, case, extra):
    monkeypatch.setitem(sys.modules, "scripts.render", types.SimpleNamespace(render=irb_render(case)))
    monkeypatch.setenv("LAB", lab_name)
    assert lab.main(["up", "--run-id", "t"]) == 0
    assert lab.main(["collect"]) == 0
    [dest] = (run_dir("t", lab_name) / "collect").iterdir()
    index = json.loads((dest / "index.json").read_text())
    roles = {**ROLES, "border1": "leaf", "ce1": "ce"} if case == "external" else ROLES
    base = {"host": [], "spine": FRR_COMMANDS + IBGP_EVPN, "leaf": FRR_COMMANDS + IBGP_EVPN, "ce": FRR_COMMANDS}
    kernel = [" ".join(argv) for _, argv in lab.KERNEL_STATE]
    for node, role in roles.items():
        execs = {e["file"].removeprefix(f"{node}/"): " ".join(e["argv"][3:]) for e in index if e["node"] == node and e["argv"][1] == "exec"}
        known = {file: command for file, command in execs.items() if command in kernel or command.removeprefix("vtysh -c ") in base[role]}
        assert sorted(known.values()) == sorted(kernel + [f"vtysh -c {command}" for command in base[role]])
        assert {file: command for file, command in execs.items() if file not in known} == extra.get(node, {})
        assert all((dest / node / file).is_file() for file in execs)


def test_lab04_diagnostics_snapshot_the_tenant_and_handoff_before_frr_is_ready(host, monkeypatch):
    monkeypatch.setitem(sys.modules, "scripts.render", types.SimpleNamespace(render=irb_render("external")))
    monkeypatch.setenv("LAB", "04-irb-external")
    host.daemons = "mgmtd zebra staticd"
    assert lab.main(["up", "--run-id", "d", "--timeout", "0"]) == 1
    [diag] = (run_dir("d", "04-irb-external") / "diagnostics").iterdir()
    assert (diag / "border1" / "frr-bgp-vrf-blue-ipv4-ce1-received.json").is_file()
    assert (diag / "ce1" / "frr-bgp-ipv4-border1-advertised.json").is_file()


def tenants_render(case):
    def render(lab_name, run_id, out):
        manifest = fake_render(lab_name, run_id, out)
        manifest.pop("vni")
        manifest["nodes"].update(hostc={"role": "host"}, hostd={"role": "host"})
        tenants = []
        for vrf, l3vni, left, right, l2vni in (
            ("green", 50077, "hosta", "hostb", 20010), ("gold", 50088, "hostc", "hostd", 20110),
        ):
            manifest["nodes"][left]["ip"] = "198.51.100.11"
            manifest["nodes"][right]["ip"] = "198.51.100.12" if case == "stretched" else "203.0.113.12"
            tenants.append({"vrf": vrf, "l3vni": l3vni, "access": {
                "leaf1": {"host": left, "vni": l2vni},
                "leaf2": {"host": right, "vni": l2vni if case == "stretched" else l2vni + 10},
            }})
        manifest["tenancy"] = {"case": case, "tenants": tenants}
        topo = topology(manifest["name"])
        topo["topology"]["nodes"].update(hostc={"image": "img"}, hostd={"image": "img"})
        (out / "manifest.json").write_text(json.dumps(manifest))
        (out / "topology.clab.yml").write_text(yaml.safe_dump(topo))
        return manifest

    return render


@pytest.mark.parametrize(("lab_name", "case"), [
    ("05-multi-tenancy", "routed"), ("05-multi-tenancy-stretched", "stretched"),
])
def test_collect_records_both_tenants_without_overwriting_files(host, monkeypatch, lab_name, case):
    monkeypatch.setitem(sys.modules, "scripts.render", types.SimpleNamespace(render=tenants_render(case)))
    monkeypatch.setenv("LAB", lab_name)
    assert lab.main(["up", "--run-id", "t"]) == 0
    assert lab.main(["collect"]) == 0
    [dest] = (run_dir("t", lab_name) / "collect").iterdir()
    index = json.loads((dest / "index.json").read_text())
    files = [entry["file"] for entry in index]
    assert len(files) == len(set(files))
    for leaf, l2vnis, peer in (
        ("leaf1", (20010, 20110), "203.0.113.12"),
        ("leaf2", (20010, 20110) if case == "stretched" else (20020, 20120), "198.51.100.11"),
    ):
        commands = {e["file"].removeprefix(f"{leaf}/"): " ".join(e["argv"][3:])
                    for e in index if e["node"] == leaf and e["argv"][1] == "exec"}
        expected = {
            "ip-rule.json": "ip -j rule show", "bridge-vni.json": "bridge -j vni show",
            "bridge-vlan-tunnel.json": "bridge -j vlan tunnelshow",
            "frr-vrf-vni.json": "vtysh -c show vrf vni json",
            "frr-bgp-evpn-vni.json": "vtysh -c show bgp l2vpn evpn vni json",
            "frr-evpn-rmac.json": "vtysh -c show evpn rmac vni all json",
        }
        for vrf in ("green", "gold"):
            expected.update({
                f"ip-route-vrf-{vrf}.json": f"ip -j route show vrf {vrf}",
                f"ip-neigh-vrf-{vrf}.json": f"ip -j neigh show vrf {vrf}",
                f"frr-bgp-vrf-{vrf}-ipv4.json": f"vtysh -c show bgp vrf {vrf} ipv4 unicast json",
                f"frr-route-vrf-{vrf}.json": f"vtysh -c show ip route vrf {vrf} json",
            })
            if case == "routed":
                expected[f"frr-bgp-vrf-{vrf}-ipv4-{peer}-32.json"] = f"vtysh -c show bgp vrf {vrf} ipv4 unicast {peer}/32 json"
        for vni in (50077, 50088, *l2vnis):
            expected.update(dict(zip(
                (f"frr-bgp-vni-{vni}.json", f"frr-bgp-evpn-vni-{vni}.json", f"frr-evpn-vni-{vni}.json"),
                (f"vtysh -c {command}" for command in vni_commands(vni)),
            )))
        base = {file for file, _ in (*lab.KERNEL_STATE, *lab.FRR_STATE, *lab.OVERLAY_STATE["ibgp"])}
        assert {file: command for file, command in commands.items() if file not in base} == expected
        assert all((dest / leaf / file).is_file() for file in commands)
    for node in ("spine1", "spine2", "hosta", "hostb", "hostc", "hostd"):
        assert not any("vrf-green" in e["file"] or "vrf-gold" in e["file"] for e in index if e["node"] == node)


def test_lab05_diagnostics_collect_both_tenants_before_bgp_is_ready(host, monkeypatch):
    monkeypatch.setitem(sys.modules, "scripts.render", types.SimpleNamespace(render=tenants_render("routed")))
    monkeypatch.setenv("LAB", "05-multi-tenancy")
    host.daemons = "mgmtd zebra staticd"
    assert lab.main(["up", "--run-id", "d", "--timeout", "0"]) == 1
    [dest] = (run_dir("d", "05-multi-tenancy") / "diagnostics").iterdir()
    assert (dest / "leaf1/frr-bgp-vrf-green-ipv4-203.0.113.12-32.json").is_file()
    assert (dest / "leaf1/frr-bgp-vrf-gold-ipv4-203.0.113.12-32.json").is_file()


def test_collect_keeps_lab05_diagnostics_when_a_leaf_is_stopped_and_bgp_fails(host, monkeypatch):
    monkeypatch.setitem(sys.modules, "scripts.render", types.SimpleNamespace(render=tenants_render("routed")))
    monkeypatch.setenv("LAB", "05-multi-tenancy")
    assert lab.main(["up", "--run-id", "partial"]) == 0
    host.containers["clab-efl-t5r-partial-leaf2"]["State"] = {"Status": "exited", "Running": False}
    host.failing_command = "vtysh"
    assert lab.main(["collect"]) == 1
    [dest] = (run_dir("partial", "05-multi-tenancy") / "collect").iterdir()
    index = json.loads((dest / "index.json").read_text())
    for vrf in ("green", "gold"):
        file = f"leaf1/frr-bgp-vrf-{vrf}-ipv4-203.0.113.12-32.json"
        assert next(e for e in index if e["file"] == file)["returncode"] == 1
        assert (dest / file).is_file()
        assert (dest / f"leaf1/ip-route-vrf-{vrf}.json").is_file()
    assert [e["file"] for e in index if e["node"] == "leaf2"] == ["leaf2/docker-logs.txt"]


def test_collect_surfaces_failed_commands(host, capsys):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    host.failing_command = "sysctl"
    assert lab.main(["collect"]) == 1
    err = capsys.readouterr().err
    assert "leaf1/sysctl.txt: `docker exec clab-efl-l1-demo-leaf1 sysctl" in err and "exited 1" in err


def test_a_second_command_on_a_busy_run_fails_fast(host, monkeypatch, capsys):
    assert lab.main(["up", "--run-id", "demo"]) == 0
    use_modules(monkeypatch)
    with open(run_dir("demo") / ".lock", "a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        assert lab.main(["verify"]) == 1
    assert "another lifecycle command is running" in capsys.readouterr().err


def test_render_replaces_the_static_preview(host):
    stale = lab.BUILD / "01-l3-clos" / "stale.txt"
    stale.parent.mkdir(parents=True)
    stale.write_text("old")
    assert lab.main(["render"]) == 0
    assert not stale.exists()
    assert yaml.safe_load((lab.BUILD / "01-l3-clos" / "topology.clab.yml").read_text())["name"] == "efl-l1-preview"
    assert host.calls == []


HELP_LABS = [
    "  00-compatibility: active-uplink-down both-uplinks-down spine-down overlay-peer-down",
    "  01-l3-clos: active-uplink-down both-uplinks-down spine-down",
    "  02-static-vxlan: flood-entry-down vni-mismatch mtu-too-small",
    "  03-evpn-l2: imet-withdraw rt-mismatch vtep-withdraw",
    "  04-symmetric-irb: l3vni-unbind l3rt-mismatch",
    "  04-irb-external: type5-withdraw",
    "  04-irb-stretched: no fault scenarios",
    "  05-multi-tenancy: tenant-import-withdraw",
    "  05-multi-tenancy-stretched: no fault scenarios",
    "  06-evpn-multihoming: member1-down member2-down df-preference",
    "  07-failure-convergence: active-uplink-down spine-down overlay-peer-down vtep-down l3rt-mismatch "
    "vni-mismatch mtu-too-small mac-move type5-withdraw silent-link bfd-link",
    "  08-kubernetes-cilium: service-withdraw pod-cidr session-down worker-down active-uplink-down",
    "  09-ai-datacenter-fabric: backend-link-down",
]


@pytest.mark.skipif(shutil.which("make") is None, reason="make is not installed")
def test_make_help_lists_every_lab_with_its_scenarios_without_reading_selectors():
    root = Path(lab.__file__).resolve().parents[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("MAKE")}

    def make(*argv):
        return subprocess.run(["make", "--no-print-directory", *argv], cwd=root, env=env, capture_output=True, text=True, check=True).stdout

    assert "marker" not in make("-n", "help", "LAB=lab-marker;touch pwned", "RUN_ID=run-marker", "SCENARIO=scenario-marker")
    assert make("help").splitlines()[-len(HELP_LABS):] == HELP_LABS


@pytest.mark.skipif(shutil.which("make") is None, reason="make is not installed")
def test_make_help_needs_only_the_standard_library_before_the_virtualenv_exists(tmp_path):
    root = Path(lab.__file__).resolve().parents[1]
    for folder in ("bin", "repo/scripts"):
        (tmp_path / folder).mkdir(parents=True)
    for name in ("Makefile", "scripts/__init__.py", "scripts/runtime.py"):
        shutil.copyfile(root / name, tmp_path / "repo" / name)
    stdlib_python = tmp_path / "bin/python3"
    stdlib_python.write_text(f'#!/bin/sh\nexec "{sys.executable}" -S "$@"\n')
    stdlib_python.chmod(0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MAKE", "PYTHON"))}
    env["PATH"] = f"{tmp_path / 'bin'}{os.pathsep}{env['PATH']}"
    result = subprocess.run(["make", "--no-print-directory", "help"], cwd=tmp_path / "repo", env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[-len(HELP_LABS):] == HELP_LABS


@pytest.mark.skipif(shutil.which("make") is None, reason="make is not installed")
def test_make_recipes_never_expand_lab_inputs():
    root = Path(lab.__file__).resolve().parents[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("MAKE")}
    for target in ("up", "fault", "down"):
        out = subprocess.run(
            ["make", "-n", "--no-print-directory", target, "LAB=x;touch pwned", "RUN_ID=$$(id)", "SCENARIO=`id`"],
            cwd=root, env=env, capture_output=True, text=True, check=True,
        ).stdout
        assert out.splitlines() == [out.split()[0] + f" -m scripts.lab {target}"]


@pytest.mark.skipif(shutil.which("make") is None, reason="make is not installed")
@pytest.mark.parametrize("via_environment", [False, True])
def test_make_exports_literal_selector_values(via_environment):
    env = {k: v for k, v in os.environ.items() if not k.startswith("MAKE")}
    selectors = {k: f"$(error expanded {k})" for k in ("LAB", "RUN_ID", "SCENARIO")}
    command = ["make", "--no-print-directory", "-f", "Makefile", "-f", "-", "selectors"]
    if via_environment:
        env.update(selectors)
    else:
        command += [f"{k}={v}" for k, v in selectors.items()]
    result = subprocess.run(
        command, cwd=Path(lab.__file__).resolve().parents[1], env=env,
        input='selectors:\n\t@printf "%s\\n" "$$LAB" "$$RUN_ID" "$$SCENARIO"\n',
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == list(selectors.values())


def tenants_check(check_id, observed, expected=None, node="leaf1"):
    return {"id": f"tenants.{check_id}", "passed": True, "node": node, "expected": expected or {},
            "observed": observed, "evidence": f"verify/{check_id}.json"}


def tenant_gateway_arp():
    resolution = {}
    for host, ip, gateway, mac in (
        ("hosta", "198.51.100.11", "198.51.100.1", "02:00:00:00:04:01"),
        ("hostb", "203.0.113.12", "203.0.113.1", "02:00:00:00:04:02"),
        ("hostc", "198.51.100.11", "198.51.100.1", "02:00:00:00:05:01"),
        ("hostd", "203.0.113.12", "203.0.113.1", "02:00:00:00:05:02"),
    ):
        resolution[host] = [{"kind": "arp-request", "src": ip, "dst": gateway},
                            {"kind": "arp-reply", "src": gateway, "dst": ip, "src_mac": mac}]
    return tenants_check("gateway-arp", {"resolution": resolution}, node="leaf1,leaf2")


def tenant_bgp():
    observed = {}
    for vrf, l2, l3 in (("green", 20020, 50077), ("gold", 20120, 50088)):
        paths = [{"importedFrom": f"10.255.7.12:{l2}", "vni": f"{l2}/{l3}", "peer": rr,
                  "valid": True, "nexthops": [{"ip": "10.254.7.12", "accessible": True}]} for rr in RRS]
        observed[vrf] = {"rib": {"203.0.113.12/32": [{"peer": rr} for rr in RRS]},
                         "paths": {"203.0.113.12/32": paths}}
    return tenants_check("vrf-bgp", observed)


def tenant_wire(stretched=False):
    expected, observed = {}, {}
    for vrf, host, pattern, vni, port in (("green", "hosta", "aa", 50077, "eth7"),
                                         ("gold", "hostc", "cc", 50088, "eth8")):
        for kind in ("unicast", "broadcast") if stretched else ("unicast",):
            name = f"{vrf} {kind}"
            dst = "198.51.100.255" if kind == "broadcast" else "198.51.100.12"
            hops = {f"leaf1 {port}": {"request": {}},
                    "leaf1 eth1+eth2": {"request": {"inner_src": "198.51.100.11", "inner_dst": dst, "vni": vni}},
                    f"leaf2 {port}": {"request": {}}}
            expected[name] = {"host": host, "pattern": pattern, "hops": hops}
            observed[name] = {"echoes": {tap: {"request": [1, 2, 3], "reply": [] if kind == "broadcast" else [1, 2, 3]}
                                        for tap in hops}, "mismatched": [],
                              "payloads": {str(seq): "00" * 16 + pattern * 40 for seq in (1, 2, 3)},
                              "ping": {"transmitted": 3, "received": 0 if kind == "broadcast" else 3}}
    return tenants_check("wire.isolation", {"streams": observed, "stray": [], "unpinned": []}, {"streams": expected})


def test_cli_reports_the_observed_gateway_mac_for_each_overlapping_host(host, monkeypatch, capsys):
    gateway = tenants_check("gateway", {"gateway": "198.51.100.1", "mac": "02:00:00:00:05:01",
                                        "dev": "eth9", "learned": True}, node="hostc")
    assert verify_lines(monkeypatch, capsys, "05-multi-tenancy", [tenant_gateway_arp(), gateway]) == [
        "leaf1,leaf2 captured gateway ARP replies for hosta (198.51.100.1 at 02:00:00:00:04:01), "
        "hostb (203.0.113.1 at 02:00:00:00:04:02), hostc (198.51.100.1 at 02:00:00:00:05:01), "
        "hostd (203.0.113.1 at 02:00:00:00:05:02)",
        "hostc learned gateway 198.51.100.1 at 02:00:00:00:05:01 on eth9",
    ]


def test_cli_reports_both_vrf_imports_with_distinct_rds_and_vnis(host, monkeypatch, capsys):
    assert verify_lines(monkeypatch, capsys, "05-multi-tenancy", [tenant_bgp()]) == [
        "leaf1 imported 203.0.113.12/32 into green (RD 10.255.7.12:20020, VNI 20020/50077, 2 paths via 10.254.7.12); "
        "203.0.113.12/32 into gold (RD 10.255.7.12:20120, VNI 20120/50088, 2 paths via 10.254.7.12)",
    ]


def test_cli_reports_empty_stretched_vrf_tables(host, monkeypatch, capsys):
    check = tenants_check("vrf-bgp", {vrf: {"rib": {}, "paths": {}} for vrf in ("green", "gold")}, node="leaf2")
    assert verify_lines(monkeypatch, capsys, "05-multi-tenancy-stretched", [check]) == [
        "leaf2 has no imported IPv4 BGP routes in green, gold",
    ]


def test_cli_reports_observed_type2_rts_for_both_tenants(host, monkeypatch, capsys):
    routes = {}
    lines = []
    for l2, l3, mac in ((20020, 50077, "02:00:00:00:10:12"), (20120, 50088, "02:00:00:00:11:12")):
        prefix = f"[2]:[0]:[48]:[{mac}]:[32]:[203.0.113.12]"
        check = irb_route("tenants.type2", "leaf1", prefix, f"10.255.7.12:{l2}",
                          [f"65000:{l2}", f"65000:{l3}"], "02:00:00:00:04:02", "10.254.7.12")
        routes[f"10.255.7.12:{l2}"] = {prefix: check["observed"][prefix]["paths"]}
        lines.append(f"leaf1 received Type 2 route {prefix} with RD 10.255.7.12:{l2}, RTs 65000:{l2}, 65000:{l3}, "
                     "router MAC 02:00:00:00:04:02 and VTEP 10.254.7.12, reflected by 10.255.0.1, 10.255.0.2")
    assert verify_lines(monkeypatch, capsys, "05-multi-tenancy", [tenants_check("type2", routes)]) == lines


@pytest.mark.parametrize("stretched", [False, True])
def test_cli_reports_each_payload_stream_and_broadcast_without_multiplying_tap_counts(host, monkeypatch, capsys, stretched):
    name = "05-multi-tenancy-stretched" if stretched else "05-multi-tenancy"
    lines = verify_lines(monkeypatch, capsys, name, [tenant_wire(stretched)])
    expected = []
    for vrf, sender, pattern, vni, port in (("green", "hosta", "aa", 50077, "eth7"), ("gold", "hostc", "cc", 50088, "eth8")):
        expected.append(f"leaf1 matched {vrf} unicast pattern {pattern} from {sender} (198.51.100.11) "
                        f"to 198.51.100.12 at leaf2 {port} in VNI {vni}: 3 requests, 3 replies at each of 3 capture points")
        if stretched:
            expected.append(f"leaf1 matched {vrf} broadcast pattern {pattern} from {sender} (198.51.100.11) "
                            f"to 198.51.100.255 at leaf2 {port} in VNI {vni}: 3 requests, 0 replies at each of 3 capture points")
    expected.append("No mismatched or stray packets were observed in the capture window")
    assert lines == expected


@pytest.mark.parametrize("factory,damage", [
    (tenant_gateway_arp, lambda c: c["observed"].update(resolution=None)),
    (tenant_gateway_arp, lambda c: c["observed"]["resolution"].update(hostc=[None])),
    (tenant_bgp, lambda c: c["observed"]["gold"].update(paths=None)),
    (tenant_bgp, lambda c: c["observed"]["gold"]["paths"]["203.0.113.12/32"][1].update(importedFrom=None)),
    (tenant_bgp, lambda c: c["observed"]["gold"]["paths"]["203.0.113.12/32"][1].update(nexthops=[None])),
    (tenant_wire, lambda c: c["observed"].update(streams=[])),
    (tenant_wire, lambda c: c["expected"]["streams"]["gold unicast"].update(hops=None)),
    (tenant_wire, lambda c: c["observed"]["streams"]["gold unicast"]["echoes"].update({"leaf2 eth8": None})),
    (tenant_wire, lambda c: c["observed"]["streams"]["gold unicast"].update(mismatched=[{}])),
    (tenant_wire, lambda c: c["observed"]["streams"]["gold unicast"].update(payloads={"1": "aa"})),
    (tenant_wire, lambda c: c["observed"].update(stray=[{}])),
])
def test_cli_skips_incomplete_tenant_observations(host, monkeypatch, capsys, factory, damage):
    check = factory()
    damage(check)
    assert verify_lines(monkeypatch, capsys, "05-multi-tenancy", [check]) == []


def test_cli_names_tenant_control_and_keeps_outage_and_state_evidence(host, monkeypatch, capsys):
    scenario = "tenant-import-withdraw"
    view = f"faults/{scenario}/test/fault.state.during/observed.json"
    state = state_check("during", view)
    state["observed"].update(attempts=2)
    window = probe_window("probe", "hosta", "fault", 39, 38)
    window["observed"]["dark"] = {"lost": 29, "probes": 29}
    window["expected"]["settle_s"] = 1.0
    control = probe_window("control", "hostc", "fault", 39, 0)
    assert irb_fault_lines(monkeypatch, capsys, "05-multi-tenancy", scenario, [state, window, control]) == [
        f"leaf1,leaf2 state during the fault is saved in {view} (matched 0.400 s after injection finished on poll 2)",
        "hosta lost 38/39 probes during the fault (0 duplicates), 29/29 after 1 s of settling",
        "hostc lost 0/39 other tenant C to D control probes during the fault (0 duplicates)",
    ]


@pytest.mark.parametrize("interrupted", [False, True])
def test_cli_preserves_completed_tenant_summaries_and_skips_failed_checks(host, monkeypatch, capsys, interrupted):
    monkeypatch.setenv("LAB", "05-multi-tenancy")
    assert lab.main(["up", "--run-id", "demo"]) == 0
    passed = tenant_gateway_arp()
    failed = {**tenant_wire(), "passed": False}

    def verify(run, timeout):
        if interrupted:
            raise Interrupted([passed])
        return [passed, failed]

    monkeypatch.setitem(sys.modules, "scripts.verify", types.SimpleNamespace(verify=verify))
    assert lab.main(["verify"]) == (130 if interrupted else 1)
    output = capsys.readouterr().out
    assert "captured gateway ARP replies for hosta" in output
    assert "matched green unicast" not in output
    assert "No mismatched or stray packets" not in output


def test_cli_resolves_tenant_receivers_independently_of_json_key_order(host, monkeypatch, capsys):
    check = tenant_wire()
    for stream in check["expected"]["streams"].values():
        stream["hops"] = dict(reversed(list(stream["hops"].items())))
    lines = verify_lines(monkeypatch, capsys, "05-multi-tenancy", [check])
    assert "to 198.51.100.12 at leaf2 eth7 in VNI 50077" in lines[0]
    assert "to 198.51.100.12 at leaf2 eth8 in VNI 50088" in lines[1]


def test_collect_convergence_preserves_tenant_border_and_mobility_state(host, tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "scripts.render", render)
    render.render("07-failure-convergence", "snap", tmp_path)
    run = lab.Run(tmp_path)
    for node in run.manifest["nodes"]:
        host.add(run.container(node), {"containerlab": run.name, "clab-node-name": node, "clab-topo-file": str(run.topology)})
    execute = host.docker_exec

    def without_optional_tools(argv, rest):
        if rest[1] == "tc" or rest[-1] == "show bfd peers json":
            return host.done(argv, 127, err="unavailable")
        return execute(argv, rest)

    monkeypatch.setattr(host, "docker_exec", without_optional_tools)
    dest, errors = lab.collect(run)
    assert not errors
    index = json.loads((dest / "index.json").read_text())
    assert len(index) == len({row["file"] for row in index})
    commands = {node: [" ".join(row["argv"][3:]) for row in index if row["node"] == node] for node in run.manifest["nodes"]}
    for node, rows in commands.items():
        assert any("tenant-b" in cmd for cmd in rows) == (node in ("leaf1", "leaf2"))
        assert ("vtysh -c show evpn vni 10210 json" in rows) == (node in ("leaf1", "leaf2", "border1"))
        assert ("vtysh -c show bfd peers json" in rows) == (node in ("leaf1", "spine1", "spine2"))
    assert "vtysh -c show bgp vrf tenant-a ipv4 unicast neighbors 10.1.0.1 received-routes json" in commands["border1"]
    assert "vtysh -c show bgp ipv4 unicast neighbors 10.1.0.0 advertised-routes json" in commands["ce1"]
    for node in ("hoste", "hostf"):
        assert "bridge -j vlan show" in commands[node]
        assert "ip -d -j link show" in commands[node]
    assert "tc -s -j filter show dev eth2 ingress" in commands["leaf1"]
    assert "tc -s -j filter show dev eth1 ingress" in commands["spine2"]


@pytest.mark.parametrize(("scenario", "control"), [
    ("active-uplink-down", "C to local gateway"),
    ("spine-down", "C to local gateway"),
    ("overlay-peer-down", "C to local gateway"),
    ("silent-link", "C to local gateway"),
    ("bfd-link", "C to local gateway"),
    ("vtep-down", "A to approved CE"),
    ("l3rt-mismatch", "C to D"),
    ("mtu-too-small", "small A to B"),
    ("vni-mismatch", "A to B"),
    ("mac-move", "A to B"),
    ("type5-withdraw", "A to B"),
])
def test_convergence_control_labels(scenario, control):
    for phase in ("fault", "repair"):
        check = probe_window("control", "hostc" if control.startswith("C") else "hosta", phase, 41, 0)
        assert f"0/41 {control} control probes" in lab.observation(check, "07-failure-convergence", scenario)


@pytest.mark.parametrize("node, key, value, fragment", [
    ("leaf1", "path-confirmation", {"spine": "spine2"}, "probe requests used spine2 just before injection"),
    ("leaf2", "detect.peer", {"after_s": 0.21, "attempts": 1}, "leaf2 first observed the peer change 0.210 s after injection began"),
    ("leaf1", "state.during", {"value": {"view": "faults/vtep-down/1/observed.json"}, "after_s": 2.4, "attempts": 3},
     "matched 2.400 s after injection began on poll 3"),
    ("hosta", "paths.probe", {"sequences": 42, "errors": []}, "42 probe sequences"),
    ("hosta", "paths.control", {"sequences": 41, "errors": []}, "41 control sequences"),
])
def test_convergence_reports_elapsed_time_and_points_to_each_packet_path(node, key, value, fragment):
    path = "faults/vtep-down/1/" + key + ".json"
    check = {"node": node, "id": "fault." + key, "observed": value, "evidence": path, "expected": {}}
    line = lab.observation(check, "07-failure-convergence", "vtep-down")
    assert line and fragment in line
    if key.startswith("paths."):
        assert path in line
    if key != "state.during":
        assert lab.observation(check, "04-symmetric-irb", "vtep-down") is None


def test_convergence_stretched_summary_includes_both_blocked_destinations():
    flows = {"e to f": {"host": "hoste"}, "c to approved": {"host": "hostc"}, "c to rejected": {"host": "hostc"}}
    seen = {key: {"ping": {"transmitted": 3, "received": 0}} for key in flows}
    seen["e to f"]["ping"]["received"] = 3
    check = {"id": "convergence.wire.stretched", "node": "leaf1", "expected": {"flows": flows},
             "observed": {"flows": seen, "vnis": [10210], "stray": [], "unpinned": []}}
    line = lab.observation(check, "07-failure-convergence", None)
    assert "hoste (e to f) received 3/3 replies on VNI 10210" in line
    assert "hostc (c to approved) received 0/3 replies" in line
    assert "hostc (c to rejected) received 0/3 replies" in line
    del seen["c to rejected"]
    assert lab.observation(check, "07-failure-convergence", None) is None


MH_LAB = "06-evpn-multihoming"


@pytest.mark.parametrize("mode", ["native", "linux-assist"])
def test_collect_multihoming_reports_the_linux_and_frr_sides_of_the_same_segment(host, tmp_path, mode, monkeypatch):
    monkeypatch.setitem(sys.modules, "scripts.render", render)
    render.render(MH_LAB, "snap", tmp_path)
    run = lab.Run(tmp_path)
    run.manifest["multihoming"]["dataplane"] = mode
    run.manifest["evpn"].update(vni=12008, vxlan="vxl8")
    for node in run.manifest["nodes"]:
        host.add(run.container(node), {"containerlab": run.name, "clab-node-name": node, "clab-topo-file": str(run.topology)})
    dest, errors = lab.collect(run)
    assert not errors
    rows = json.loads((dest / "index.json").read_text())
    assert len(rows) == len({row["file"] for row in rows})
    for node, spec in run.manifest["nodes"].items():
        commands = {" ".join(row["argv"][3:]) for row in rows if row["node"] == node}
        assert ("cat /proc/net/bonding/bond0" in commands) == (node in ("hosta", "leaf1", "leaf2"))
        assert ("cat /tmp/mh-sync.log" in commands) == (mode == "linux-assist" and spec["role"] == "leaf")
        assert ("vtysh -c show zebra dplane" in commands) == (mode == "native" and spec["role"] == "leaf")
        assert ("tc -s -j filter show dev vxl8 ingress" in commands) == (node in ("leaf1", "leaf2"))
        assert ("tc -s -j filter show dev bond0 egress" in commands) == (mode == "native" and node in ("leaf1", "leaf2"))
        assert ("cat /tmp/frr.log" in commands) == (spec["role"] != "host")
        if spec["role"] == "leaf":
            assert {
                "vtysh -c show evpn es detail json", "vtysh -c show bgp l2vpn evpn es detail json",
                "vtysh -c show evpn vni 12008 json", "vtysh -c show bgp l2vpn evpn route detail json",
                "ip -j nexthop show", "bridge -j -d fdb show", "bridge -j -d link show",
                "bridge -j vlan tunnelshow", "bridge -j vni show",
            } <= commands


@pytest.mark.parametrize(("key", "node", "observed", "message"), [
    ("mh.lacp", "hosta", {"partner": "02:00:00:00:06:ab", "ports": 2},
     "hosta has 2 active LACP ports with partner 02:00:00:00:06:ab"),
    ("mh.forwarding", "leaf3", {"esi": "03:02:00:00:00:06:ab:00:00:09", "gateways": ["10.1.2.3", "10.1.2.4"],
                                "remote": "02:00:00:00:10:11"},
     "leaf3 forwards 02:00:00:00:10:11 on ESI 03:02:00:00:00:06:ab:00:00:09 via 10.1.2.3, 10.1.2.4"),
    ("fault.path-confirmation", "hosta", {"probe": "eth2", "control": "eth1"},
     "hosta sent probe replies on eth2 and control replies on eth1 before injection"),
    ("fault.detect.ead", "leaf3", {"attempts": 3, "after_s": 0.1247},
     "leaf3 first observed the per-ES Type 1 withdrawal 0.125 s after injection began on poll 3"),
    ("fault.probe.fault", "hostb", {"lost": 2, "probes": 50, "duplicates": 0},
     "hostb lost 2/50 probes to hosta during the fault (0 duplicates)"),
    ("fault.control.fault", "hostb", {"lost": 1, "probes": 50, "duplicates": 0},
     "hostb lost 1/50 control probes to hosta during the fault (0 duplicates)"),
    ("fault.state.during", "hosta,leaf1,leaf2,leaf3",
     {"attempts": 2, "after_s": 1.001, "value": {"view": "faults/member1-down/proof.json"}},
     "hosta,leaf1,leaf2,leaf3 state during the fault is saved in faults/member1-down/proof.json "
     "(matched 1.001 s after injection began on poll 2)"),
    ("fault.state.after", "hosta,leaf1,leaf2,leaf3", {"attempts": 1, "after_s": 2.75},
     "hosta,leaf1,leaf2,leaf3 matched the restored state 2.750 s after repair began on poll 1"),
])
def test_multihoming_cli(key, node, observed, message):
    check = {"id": key, "node": node, "expected": {}, "observed": observed}
    assert lab.observation(check, MH_LAB, "member1-down") == message


@pytest.mark.parametrize("key", ["mh.wire", "fault.wire"])
def test_multihoming_cli_reports_unicast_and_broadcast_separately(key):
    value = {"vni": 12345, "udp_by_member": {"eth2": 40}, "df_member": "eth2",
             "broadcasts_from_bond": 12, "broadcasts_to_bond": 3, "reflections": 0}
    check = {"id": key, "node": "hosta,hostb", "expected": {}, "observed": value}
    assert lab.observation(check, MH_LAB, "member1-down") == (
        "VNI 12345 delivered 40 UDP packets on eth2. The bond received 3 broadcasts once each via the DF on eth2 "
        "and sent 12 with 0 reflections"
    )
    for broken in ({"udp_by_member": {}}, {"udp_by_member": {"eth1": None}}, {"df_member": None}):
        assert lab.observation({**check, "observed": {**value, **broken}}, MH_LAB, None) is None


@pytest.mark.parametrize("mode", ["linux-assist", "native"])
def test_multihoming_run_labels_the_experimental_dataplane(tmp_path, capsys, mode):
    render.render(MH_LAB, "proof", tmp_path)
    run = lab.Run(tmp_path)
    run.manifest["multihoming"]["dataplane"] = mode
    lab.run_step(run, {"command": "verify"}, list)
    assert f"Experimental EVPN multihoming ({mode})" in capsys.readouterr().out
