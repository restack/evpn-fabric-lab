import json
import shlex
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from scripts import fault_kube, fault_probe, kube, kube_probe, verify_kube, verify_kube_wire, verify_underlay
from scripts.runtime import Run
from scripts.verify_capture import capture_frames_and_status
from scripts.verify_kube import Phase
from tests.integration import lab05

LAB = "08-kubernetes-cilium"


def read(path):
    return json.loads(path.read_text())


def check_request(run, node, ip, row):
    command = shlex.split(row["command"])
    assert command[:4] == ["docker", "exec", run.container(node), "curl"]
    assert command[command.index("--interface") + 1] == verify_underlay.node_links(run.manifest, node)[0].interface
    assert command[command.index("--noproxy") + 1] == "*"
    assert command[-1] == f"http://{ip}:{run.manifest['kubernetes']['port']}/?efl={row['nonce']}"


class Replay(lab05.Replay):
    def __init__(self, run, directory, rows):
        checks = {(c["id"], c["node"]): c for c in rows}
        assert len(rows) == len(checks), "duplicate check in a phase"
        super().__init__(run.path, run.manifest, checks)
        self.run, self.directory = run, directory

    def check(self, kind, node, expected, probe, **options):
        row = self.checks.pop((kind, node))
        assert row["passed"] and row["expected"] == expected, (kind, node)
        self.saved = {}
        for name in row["evidence"].split():
            path = self.path / name
            owner, check, filename = path.relative_to(self.directory).parts
            assert check == kind and (owner, filename) not in self.saved
            self.saved[owner, filename] = path
        assert self.saved, (kind, node)
        if kind == "kube.wire":
            self.wire(expected, row["observed"])
        else:
            passed, observed = probe()
            assert passed and observed == row["observed"], (kind, node, observed)
        assert not self.saved, self.saved
        return row

    def call(self, *args):
        assert args[-2:] == ("-o", "json")
        match args:
            case "kubectl", "get", "service", "api", "denied", *_:
                key = "services"
            case "kubectl", "get", "endpointslices", *_:
                key = "endpoints"
            case "kubectl", "get", "nodes", *_:
                key = "nodes"
            case "kubectl", "get", "ciliumbgppeerconfig", "fabric", *_:
                key = "peer-config"
            case "cilium", "bgp", "routes", "advertised", "ipv4", "unicast", *_:
                key = "advertised"
            case "cilium", "bgp", "peers", *_:
                key = "peers"
            case "cilium", "status", *_:
                key = "status"
            case _:
                raise AssertionError(args)
        return self.saved["cluster", key + ".json"].read_text()

    def route(self, command, worker, *args):
        assert command == "exec" and args[:-1] == ("ip", "-j", "-4", "route", "get")
        path, = [p for (node, _), p in self.saved.items() if node == worker and read(p)[0]["dst"] == args[-1]]
        return path.read_text()

    def save(self, node, name, data):
        assert self.saved.pop((node, name)).read_text() == data

    def request(self, run, node, ip, nonce):
        row = read(self.saved[node, "curl.json"])
        check_request(run, node, ip, row)
        return row

    def wire(self, expected, observed):
        frames, counters = {}, {}
        for key, tap in verify_kube_wire.taps(self.manifest).items():
            pcap = self.saved.pop(("wire", key + ".pcap")).read_bytes()
            log = self.saved.pop(("wire", key + ".log")).read_text()
            listening = f"listening on {tap.iface}," in log.partition("\n")[0]
            frames[key], counters[key] = capture_frames_and_status(listening, pcap, log)
            assert counters[key]["complete"], (key, counters[key])
        client = self.request(self.run, "client", self.manifest["kubernetes"]["vip"], None)
        self.saved.pop(("client", "curl.json"))
        assert client == observed["client"] and counters == observed["captures"]
        elapsed = observed["request_finished_s"]
        assert 0 <= elapsed < verify_kube_wire.WINDOW
        ips = {n["metadata"]["labels"]["efl-leaf"]: a["address"]
               for n in read(self.directory / "cluster/kube.nodes/nodes.json")["items"]
               for a in n["status"]["addresses"] if a["type"] == "InternalIP" and "efl-leaf" in n["metadata"]["labels"]}
        result = verify_kube_wire.path(self.manifest, frames, client, set(expected["origins"]),
                                       expected["backend"], expected["pod"], ips)
        assert {**result, "client": client, "captures": counters, "request_finished_s": elapsed} == observed

    def replay(self, phase=None, uplink=False):
        with (patch.object(kube, "client", return_value=nullcontext(self)), patch.object(kube, "_docker", self.route),
              patch.object(verify_kube_wire, "request", self.request)):
            if phase is None:
                verify_kube.checks(self)
            else:
                if uplink:
                    border = self.manifest["irb"]["external"]["border"]
                    for src, dst in (("leaf1", border), (border, "leaf1")):
                        list(verify_underlay._ecmp(self, src, dst, exclude_spine=phase.cut_spine))
                verify_kube.observe(self, self, phase)
        assert not self.checks, self.checks.keys()


def verify(run, event):
    rows = event["checks"]
    stamp, = {Path(p).parts[1] for c in rows for p in c["evidence"].split()}
    directory = run.path / "verify" / stamp
    assert read(directory / "checks.json") == rows
    Replay(run, directory, rows).replay()


def steady(run, directory, check):
    class Neighbors:
        manifest = run.manifest

        def vtysh(self, leaf, command):
            return read(folder / leaf / "adhoc" / (lab05.command_name(command) + ".json"))

    saved = read(directory / "kube.cluster-steady.json")
    for label, key in (("before", "expected"), ("after", "observed")):
        folder = directory / f"counters-{label}"
        assert fault_kube.counters(Neighbors()) == check[key] == saved[key]
    assert fault_kube.sessions_steady(saved["expected"], saved["observed"])


def control(directory, checks):
    timing = read(directory / "control.json")
    probes = fault_probe.parse_ping((directory / "control.log").read_text(), timing["dst"], timing["offset"])
    results = fault_probe.assess(probes, timing["marks"], "uninterrupted")
    assert set(results) == {"clock", "baseline", "fault", "repair"}
    for label, (passed, expected, observed) in results.items():
        check = checks.pop("kube.control." + label)
        assert passed and check["expected"] == expected and check["observed"] == observed


def timeline(run, directory, checks, steps, commands, uninterrupted):
    pending = steps.copy()
    current = "leaf1"
    workers = kube.workers(run.name)
    while pending:
        label = pending[0].name
        check = checks.pop(f"kube.http.{label}")
        data = read(directory / f"{label}-http.json")
        assert data["contract"] == check["expected"] == kube_probe.CONTRACT
        changes = data["changes"]
        assert changes[0]["name"] == "baseline" and changes[0]["backend"] == workers[current]
        assert changes[0]["uninterrupted"] and len(changes) == (2 if pending[0].phase.origins else 3)
        for change in changes[1:]:
            step = pending.pop(0)
            current = step.phase.backend
            assert change["name"] == step.name and change["uninterrupted"] is uninterrupted
            assert change["backend"] == (workers[current] if step.phase.origins else None)
            recorded = [e for e in commands if e["stage"] == step.name]
            assert change["start_s"] <= recorded[0]["start_s"] <= recorded[-1]["end_s"] <= change["end_s"]
        for sample in data["samples"]:
            check_request(run, "client", run.manifest["kubernetes"]["vip"], sample)
        summary = kube_probe.assess(run, data["samples"], changes)
        assert summary == check["observed"]


def fault(run, event):
    rows, scenario = event["checks"], event["scenario"]
    checks = {c["id"]: c for c in rows if "stage" not in c}
    assert len(checks) == sum("stage" not in c for c in rows)
    directory = (run.path / checks["fault.inject"]["evidence"]).parent
    assert directory.parent == run.path / "faults" / scenario
    assert read(directory / "checks.json") == rows
    before, after = read(directory / "before.json"), read(directory / "after.json")
    assert before == after and checks.pop("fault.config.restored")["observed"] == {"changed": []}
    assert before["service_uid"] == read(run.path / "cluster.json")["service_uid"]
    uplink = scenario == "active-uplink-down"
    spine = checks.pop("fault.path-confirmation")["observed"]["spine"] if uplink else None
    steps, restore = fault_kube.plan(run, scenario, spine, before["worker"])
    if scenario == "pod-cidr":
        topology = Path(read(run.path / "run.json")["topology"])
        assert topology.parts[-3:] == (run.lab, run.run_id, run.topology.name)
        source = topology.parent / fault_kube.POD_FILE
        inject, = steps
        command, = inject.commands
        assert command[-1] == str(run.path / fault_kube.POD_FILE)
        steps = [replace(inject, commands=((*command[:-1], str(source)),))]
    steps.append(restore)
    contract = read(directory / "contract.json")
    assert contract["scenario"] == scenario and contract["http"] == kube_probe.CONTRACT
    assert contract["steps"] == [
        {"name": step.name, "backend": step.phase.backend, "policy": step.phase.policy,
         "origins": sorted(step.phase.origins), "commands": [list(command) for command in step.commands]}
        for step in steps
    ]
    commands = read(directory / "commands.json")
    assert commands == checks.pop("fault.inject")["observed"] + checks.pop("fault.restore")["observed"]
    assert [(e["stage"], e["node"], *e["argv"]) for e in commands] == [
        (s.name, *cmd) for s in steps for cmd in s.commands
    ]
    assert all(e["ok"] and 0 <= e["start_s"] <= e["end_s"] for e in commands)
    assert all(a["end_s"] <= b["start_s"] for a, b in zip(commands, commands[1:]))
    if scenario == "service-withdraw":
        steady(run, directory, checks.pop("kube.cluster-steady"))
    if scenario == "worker-down":
        assert checks.pop("kube.paused")["observed"] == "true"
    timeline(run, directory, checks, steps, commands, scenario == "pod-cidr")
    control(directory, checks)
    phases = {s.name: s.phase for s in steps}
    if uplink:
        phases["before"] = Phase()
    assert {r["stage"] for r in rows if "stage" in r} == phases.keys()
    for name, phase in phases.items():
        stage = [r for r in rows if r.get("stage") == name]
        assert read(directory / name / "checks.json") == stage
        state = checks.pop("fault.state." + name)
        assert state["observed"]["failed"] == [] and state["expected"]["origins"] == sorted(phase.origins)
        end = state["observed"]["end_s"]
        start = max((e["end_s"] for e in commands if e["stage"] == name), default=0)
        assert start <= stage[0]["end_s"] <= stage[-1]["end_s"] <= end
        assert all(a["end_s"] <= b["end_s"] for a, b in zip(stage, stage[1:]))
        Replay(run, directory / name, stage).replay(phase, uplink)
        if uplink:
            wire, = (r["observed"] for r in stage if r["id"] == "kube.wire")
            if name == "before":
                assert spine == wire["request_spine"]
            elif name == "during":
                assert spine not in (wire["request_spine"], wire["reply_spine"])
    assert not checks, checks.keys()


def check_event(path, event):
    run = Run(path)
    if event["phase"] == "inject":
        fault(run, event)
    else:
        verify(run, event)


def cluster(path):
    network, items = kube._owned(Run(path), require_running=True)
    assert len(items) == 3
    return network["Id"], {c["Id"] for c in items.values()}


def check_collection(path, snapshot):
    run = Run(path)
    root = snapshot / "kubernetes"
    assert not (snapshot / "collection-errors.json").exists()
    assert not list(path.rglob("*kubeconfig*"))
    state = read(path / "cluster.json")
    for key in ("resources", "pool", "bgp", "status", "values"):
        assert read(root / f"{key}.json")
    peers = verify_kube.bgp_state(run.manifest, read(root / "peers.json"), read(root / "advertised.json"), None)
    assert peers == verify_kube.advertisements(run.manifest, Phase(), state["pod_cidrs"])
    for leaf in kube.workers(run.name):
        interfaces = read(root / f"{leaf}-worker-addr.json")
        assert {"eth0", "pod0", run.manifest["kubernetes"]["worker_if"]} <= {row["ifname"] for row in interfaces}
        routes = read(root / f"{leaf}-worker-route.json")
        prefix = run.manifest["irb"]["external"]["approved"]
        assert [row["dev"] for row in routes if row["dst"] == prefix] == [run.manifest["kubernetes"]["worker_if"]]
