import json
import math
from collections import deque
from functools import partial
from itertools import zip_longest
from pathlib import Path
from types import SimpleNamespace

from scripts import convergence_access as access, convergence_detect as detect, convergence_plan as plan
from scripts import convergence_state as state, convergence_tc as tc, fault, mh_plan, verify_mh
from scripts.convergence import matches
from scripts.multihoming import Segment
from scripts.runtime import LABS
from scripts.verify import PROBE_ERRORS, Session
from scripts.verify_underlay import nodes
from tests.integration.lab05 import command_name


def read(path):
    assert path.is_file(), path
    return json.loads(path.read_text())


def interval(row, earliest, latest):
    start, end = row["start_s"], row["end_s"]
    assert type(start) is float and type(end) is float
    assert earliest <= start <= end <= latest and math.isfinite(end), (earliest, start, end, latest)
    return end


class Replay(Session):
    def __init__(self, root, folder, manifest, sample):
        self.root, self.folder, self.manifest = root, folder, manifest
        self.sample = sample
        self.cursor = sample["start_s"]
        self.replies = set()

    def exec(self, node, *argv, timeout=10):
        index = len(self.replies)
        assert index < len(self.sample["commands"]), (node, argv)
        command = self.sample["commands"][index]
        assert set(command) == {"node", "argv", "file", "start_s", "end_s"}, command
        assert command["node"] == node and command["argv"] == list(argv), command
        self.cursor = interval(command, self.cursor, self.sample["end_s"])
        words = argv[2:] if argv[:2] == ("vtysh", "-c") else argv
        suffix = ".json" if "json" in words[-1].split() or "-j" in words else ".txt"
        if command["file"].endswith(".err"):
            suffix = ".err"
        reply = self.folder / node / str(index + 1) / (command_name(*words) + suffix)
        assert command["file"] == str(reply) and (self.root / reply).is_file(), command
        self.replies.add(reply)
        raw = (self.root / reply).read_text()
        if suffix == ".err":
            raise RuntimeError(raw.removesuffix("\n"))
        return raw

    def replay(self, measure, last):
        entry = self.sample
        saved = {p.relative_to(self.root) for p in (self.root / self.folder).rglob("*") if p.is_file()}
        try:
            expected, observed = measure(self)
        except PROBE_ERRORS as exc:
            assert not last and entry.get("error") == f"{type(exc).__name__}: {exc}", self.folder
            assert not {"expected", "view", "mismatch"} & entry.keys()
            expected = observed = None
        else:
            assert "error" not in entry
            for field, name, value in (("expected", "expected", expected), ("view", "observed", observed)):
                file = self.folder / (name + ".json")
                assert entry[field] == str(file) and matches(read(self.root / file), value), file
                saved.remove(file)
            assert expected and matches(expected, observed) is last, self.folder
            mismatch = sorted(k for k in expected.keys() | observed.keys()
                              if k not in expected or k not in observed or not matches(expected[k], observed[k]))
            assert entry.get("mismatch", []) == mismatch, self.folder
        assert self.replies == saved and len(saved) == len(entry["commands"]) > 0, self.folder
        assert entry["passed"] is last, self.folder
        return expected, observed


def configs(root, folder, manifest, checks, bfd_nodes):
    routers = nodes(manifest, "leaf", "spine", "ce")
    assert len(routers) == (5 if LABS[manifest["lab"]].multihoming else 6)
    ok = dict.fromkeys(routers, True)
    before = {}
    for stage in ("before", "restored"):
        key = "fault.config." + stage
        files = [folder / key / (node + ".txt") for node in routers]
        check = checks[key]
        assert {p.name for p in (root / folder / key).iterdir()} == {p.name for p in files}
        assert check["evidence"].split() == list(map(str, files)) and check["node"] == ",".join(routers)
        assert matches(check["expected"], ok) and matches(check["observed"], ok)
        for node, file in zip(routers, files, strict=True):
            raw = (root / file).read_bytes()
            lines = raw.decode().splitlines()
            assert f"hostname {node}" in lines and f"router bgp {manifest['nodes'][node]['asn']}" in lines
            assert lines[-1] == "end" and before.setdefault(node, raw) == raw, file
            if node in bfd_nodes:
                assert not any("bfd" in line.split() for line in lines), file


def setup(manifest, scenario, spine, check):
    harness = tc.Harness(SimpleNamespace(scenario=scenario))
    install, undo = [], []
    if scenario not in (*tc.SILENT, "mtu-too-small"):
        return harness, install, undo
    harness.ports = tc._ports(manifest, scenario, spine)
    clean = {"qdisc": ["noqueue"], "ingress": [], "egress": []}
    if scenario in tc.SILENT:
        clean.update(bfd_config=[], bfd=[])
    ports = {f"{p.node}/{p.dev}": clean for p in harness.ports}
    routers = ",".join(sorted({p.node for p in harness.ports}))
    for stage in ("preflight", "cleanup"):
        check("fault.tc." + stage, routers, ports, ports)
    for p in harness.ports:
        install.append([p.node, "tc", "qdisc", "add", "dev", p.dev, "clsact"])
        undo.append([p.node, "tc", "qdisc", "del", "dev", p.dev, "clsact"])
        if scenario == "mtu-too-small":
            install.append([p.node, *tc._df(p)])
    if scenario == "bfd-link":
        for p in harness.ports:
            asn = manifest["nodes"][p.node]["asn"]
            line = f"neighbor {p.peer} bfd"
            install.append([p.node, *fault.vty(asn, line)])
            undo.append([p.node, *fault.vty(asn, "no " + line)])
    return harness, install, undo[::-1]


def check_states(path: Path, manifest: dict, event: dict) -> None:
    assert event["phase"] == "inject" and event["passed"] is True and event.get("error") is None
    assert event.get("signal") is None
    scenario = event["scenario"]
    checks = {c["id"]: c for c in event["checks"]}
    assert len(checks) == len(event["checks"]) and all(c["passed"] is True for c in checks.values())
    segment = Segment(manifest, scenario) if LABS[manifest["lab"]].multihoming else None
    selected = checks["fault.path-confirmation" if segment else "fault.path-selection"]
    folder = Path(selected["evidence"]).parent
    assert folder.parent == Path("faults") / scenario and folder.name != ".."
    contract = read(path / folder / "contract.json")
    marks = read(path / folder / "probe.json")["timing"]["marks"]
    start, inject, injected, repair, repaired, stop, stopped = (
        marks[k] - contract["origin_monotonic_s"] for k in ("start", *fault.PHASES, "stop_requested", "stop"))
    assert 0 <= start < inject < injected < repair < repaired <= stop <= stopped

    def check(key, routers, expected, observed):
        file = folder / (key + ".json")
        proof = {"expected": expected, "observed": observed}
        assert matches(read(path / file), proof), key
        assert matches(checks[key], dict(proof, node=routers, evidence=str(file), passed=True, id=key)), key

    if segment:
        install, teardown, cleanup = [], [], []
        goals = mh_plan.observations(segment)
        actions = [mh_plan.change(segment)]
        bfd_nodes = set()
    else:
        spine = selected["observed"]["spine"]
        harness, install, teardown = setup(manifest, scenario, spine, check)
        goals = {k: partial(detect.sample, scenario=scenario, spine=spine, goal=k)
                 for k in detect.goals(manifest, scenario, spine)}
        actions, cleanup = plan.changes(manifest, scenario, spine, harness)
        bfd_nodes = {p.node for p in harness.ports} if scenario in tc.SILENT else set()
    guard = access.hold_source(manifest) if scenario == "vni-mismatch" else None
    wanted = ["fault.config.before", *(["fault.tc.preflight"] if install else []), "fault.state.before",
              "fault.inject", *("fault.detect." + goal for goal in goals), "fault.state.during",
              *(["fault.state.relearn"] if guard else []), "fault.restore",
              "fault.state.after", *(["fault.tc.cleanup"] if teardown else []), "fault.config.restored"]
    prefixes = ("fault.config.", "fault.tc.", "fault.state.", "fault.detect.", "fault.inject", "fault.restore")
    assert [key for key in checks if key.startswith(prefixes)] == wanted

    configs(path, folder, manifest, checks, bfd_nodes)
    routers = ",".join(sorted({a.node for a in actions}))
    apply = [[a.node, *cmd] for a in actions for cmd in a.commands]
    undo = [[a.node, *a.restore] for a in reversed(actions)] + [[node, *cmd] for node, cmd in cleanup]
    if guard:
        undo = [[guard.node, *guard.apply], *undo, [guard.node, *guard.restore]]
    events = deque(read(path / folder / "events.json"))

    def commands(wanted, earliest, latest):
        rows = []
        previous = round(earliest, 3)
        for command in wanted:
            assert events, command
            row = events.popleft()
            rows.append(row)
            assert set(row) == {"node", "argv", "start_s", "end_s", "ok"} and row["ok"] is True, row
            assert [row["node"], *row["argv"]] == command, row
            previous = interval(row, previous, round(latest, 3))
            assert all(row[key] == round(row[key], 3) for key in ("start_s", "end_s")), row
        return rows

    before = None

    def poll(key, measure, earliest, latest, since, timeout):
        file = folder / (key + ".json")
        history = read(path / file)
        check = checks[key]
        assert history and check["evidence"] == str(file)
        assert {p.name for p in (path / folder / key).iterdir()} == {str(i + 1) for i in range(len(history))}
        first, last = history[0], history[-1]
        if since is None:
            since = last["end_s"] - check["observed"]["after_s"]
            assert earliest <= since <= first["start_s"]
        previous = earliest
        can_prune = scenario == "mac-move" and key == "fault.state.after"
        for index, sample in enumerate(history, 1):
            previous = interval(sample, previous, min(latest, since + timeout))
            replay = Replay(path, folder / key / str(index), manifest, sample)
            expected, observed = replay.replay(measure, index == len(history))
            if can_prune and expected and index < len(history):
                if prune := access.prune_command(manifest, before, expected, observed):
                    commands([["leaf2", *prune]], previous, history[index]["start_s"])
                    can_prune = False
        owners = sorted({cmd["node"] for sample in history for cmd in sample["commands"]})
        assert check["node"] == ",".join(owners)
        assert matches(check["expected"], {"deadline_s": timeout, "mismatch": [], "view": last["expected"]})
        assert matches(check["observed"], {"attempts": len(history), "value": {"view": last["view"]},
                                          "first_at_s": first["end_s"], "at_s": previous, "after_s": previous - since})
        return observed, history

    def phase(name, earliest, latest, since):
        if segment:
            measure = partial(verify_mh.state, s=segment if name == "during" else Segment(manifest))
        else:
            measure = partial(plan.measure, scenario=scenario, spine=spine, phase=name, before=before, tc=harness)
        return poll("fault.state." + name, measure, earliest, latest, since, state.STATE_TIMEOUT_S)

    before, baseline = phase("before", start, inject, None)
    warm_end = 0
    if "fault.gateway" in checks:
        hosts = []
        pings = []
        for tenant in manifest["tenancy"]["tenants"]:
            for leaf in ("leaf1", "leaf2"):
                port = tenant["access"][leaf]
                host = port["host"]
                hosts.append(host)
                pings.append([host, *fault.GATEWAY_PING, "-I", manifest["nodes"][host]["ip"], port["gateway"]])
        rows = commands(pings, 0, start)
        check("fault.gateway", ",".join(hosts), {"exit": 0, "pings": pings}, rows)
        warm_end = rows[-1]["end_s"]
    if scenario == "mtu-too-small":
        commands(install, warm_end, start)
    else:
        commands(install, start, baseline[0]["start_s"])
    check("fault.inject", routers, apply, commands(apply, inject, injected))
    histories = []
    for goal, measure in goals.items():
        _, samples = poll("fault.detect." + goal, measure, injected, repair, inject, fault.EVPN_WITHDRAW_DEADLINE_S)
        histories.append(samples)
    previous = injected
    for batch in zip_longest(*histories):
        for sample in batch:
            if sample is not None:
                previous = interval(sample, previous, repair)
    phase("during", previous, repair, inject)
    restored = commands(undo, repair, repaired)
    if guard:
        _, samples = poll("fault.state.relearn", access.relearn, repair, repaired, repair, state.STATE_TIMEOUT_S)
        assert restored[-2]["end_s"] <= round(samples[0]["start_s"], 3)
        assert round(samples[-1]["end_s"], 3) <= restored[-1]["start_s"]
    check("fault.restore", routers, {"restored": undo}, {"restored": undo, "events": restored})
    phase("after", repaired, stop, repair)
    commands(teardown, stopped, math.inf)
    assert not events, events
