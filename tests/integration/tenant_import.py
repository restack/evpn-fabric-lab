import json
import time
from pathlib import Path
from types import SimpleNamespace

from scripts.fault import vtyconf
from scripts.fault_irb import _blocks
from scripts.lab import now, write_json
from scripts.runtime import handle_termination
from scripts.tenants import LEAVES, pair
from scripts.verify_tenants_routes import vrf_imports

DIRECTORY = "foreign-import"
EVPN = "address-family l2vpn evpn"
POLL_S, TIMEOUT_S = 0.2, 15.0


def _scope(m, leaf, tenant):
    return f"router bgp {m['nodes'][leaf]['asn']} vrf {tenant['vrf']}", EVPN


def _commands(m):
    a, b = pair(m)
    if m["tenancy"]["case"] != "routed":
        raise ValueError("the import experiment requires routed tenants")
    line = f"route-target import {b['l3rt']}"
    return [vtyconf(*_scope(m, "leaf1", a), edit) for edit in (line, f"no {line}")]


def _policy(m, config, both):
    a, b = pair(m)
    for leaf in LEAVES:
        groups = _blocks(config[leaf])
        for t in (a, b):
            expected = [f"rd {t['l3rds'][leaf]}", f"route-target import {t['l3rt']}", f"route-target export {t['l3rt']}"]
            if both and leaf == "leaf1" and t is a:
                expected.append(f"route-target import {b['l3rt']}")
            actual = groups.get(_scope(m, leaf, t), [])
            if sorted(actual) != sorted(expected):
                raise RuntimeError(f"unexpected EVPN policy on {leaf} in {t['vrf']}: {actual}")


def _queries(m):
    prefix = m["nodes"]["hostb"]["ip"] + "/32"
    for tenant in m["tenancy"]["tenants"]:
        base = f"show bgp vrf {tenant['vrf']} ipv4 unicast"
        yield tenant, f"{base} json", f"{base} {prefix} json"


def _judge(m, outputs, both):
    a, b = pair(m)
    prefix = m["nodes"]["hostb"]["ip"] + "/32"
    peers = [m["nodes"][spine]["router_id"] for spine in ("spine1", "spine2")]
    session = SimpleNamespace(manifest=m, vtysh=lambda leaf, command: outputs[command])
    accepted = {}
    for t, table, detail in _queries(m):
        ok, _ = vrf_imports(session, "leaf1", t)
        accepted[t["vrf"]] = ok
        origins = (a, b) if both and t is a else (t,)
        expected = []
        for origin in origins:
            far = origin["access"]["leaf2"]
            expected.extend((far["rd"], f"{far['vni']}/{origin['l3vni']}", peer) for peer in peers)
        rib, paths = outputs[table]["routes"], outputs[detail]["paths"]
        assert set(rib) == {prefix} and len(rib[prefix]) == len(paths)
        assert all(p["valid"] is True for p in [*rib[prefix], *paths])
        assert sorted(p["peerId"] for p in rib[prefix]) == sorted(peers * len(origins))
        assert sorted((p["importedFrom"], p["vni"], p["peer"]["peerId"]) for p in paths) == sorted(expected)
        winners = [p["importedFrom"] for p in paths if p.get("bestpath", {}).get("overall") is True]
        assert winners == [t["access"]["leaf2"]["rd"]], winners
    assert accepted == {a["vrf"]: not both, b["vrf"]: True}, accepted
    return accepted


def exercise(run) -> Path:
    m, root, changes = run.manifest, run.path / DIRECTORY, []
    add, remove = _commands(m)
    root.mkdir()

    def stage(name):
        start = time.monotonic()
        record = {"at": now(), "polls": 0, "outputs": {}, "config": {}}
        try:
            for leaf in LEAVES:
                record["config"][leaf] = run.exec(leaf, "vtysh", "-c", "show running-config")
            _policy(m, record["config"], name == "both")
            while True:
                record["polls"] += 1
                for _, table, detail in _queries(m):
                    for command in (table, detail):
                        record["outputs"][command] = json.loads(run.exec("leaf1", "vtysh", "-c", command))
                try:
                    record["accepted"] = _judge(m, record["outputs"], name == "both")
                    return record["config"]
                except (AssertionError, LookupError, ValueError) as exc:
                    if time.monotonic() - start >= TIMEOUT_S:
                        raise AssertionError(f"{name} failed to converge: {exc}") from exc
                    time.sleep(POLL_S)
        finally:
            record["elapsed_s"] = time.monotonic() - start
            write_json(root / f"{name}.json", record)

    def configure(argv):
        with handle_termination(defer=True):
            change = {"at": now(), "node": "leaf1", "argv": list(argv), "passed": False}
            changes.append(change)
            try:
                run.exec("leaf1", *argv)
                change["passed"] = True
            finally:
                write_json(root / "changes.json", changes)

    with handle_termination():
        before = stage("before")
        try:
            configure(add)
            stage("both")
        finally:
            configure(remove)
        after = stage("after")
        assert after == before, "the import experiment changed a leaf running config"
    return root


def replay(path: Path, manifest: dict) -> None:
    root = path / DIRECTORY
    commands = _commands(manifest)
    changes = json.loads((root / "changes.json").read_text())
    assert [(c["node"], c["argv"]) for c in changes] == [("leaf1", list(argv)) for argv in commands]
    assert all(c["passed"] is True for c in changes)
    configs = {}
    for name in ("before", "both", "after"):
        saved = json.loads((root / f"{name}.json").read_text())
        configs[name] = saved["config"]
        _policy(manifest, configs[name], name == "both")
        accepted = _judge(manifest, saved["outputs"], name == "both")
        assert saved["accepted"] == accepted
    assert configs["before"] == configs["after"]
    assert configs["before"]["leaf2"] == configs["both"]["leaf2"]
