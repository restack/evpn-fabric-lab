import json
import time
from ipaddress import ip_network
from pathlib import Path
from typing import NamedTuple

from scripts.eve_restore import sections
from scripts.lab import now, write_json
from scripts.runtime import LABS, handle_termination
from scripts.verify_ce import APPROVED, EXPORT, Handoff, _handoff

DIRECTORY = "export-filter"
WIDENED = "WIDENED-IN"
UNICAST, EVPN = "address-family ipv4 unicast", "address-family l2vpn evpn"
STAGES = {"before": (False, False), "accept-both": (True, False), "no-export-filter": (True, True),
          "restore-export": (True, False), "after": (False, False)}
POLL_S, HOLD_S, TIMEOUT_S = 0.2, 2.0, 20.0
UNSETTLED = "a path without valid true"


class Plan(NamedTuple):
    ext: Handoff
    router: str
    probes: dict[str, tuple[str, ...]]
    edits: dict[str, list[str]]


def plan(manifest: dict) -> Plan:
    if LABS[manifest["lab"]].case != "external" or manifest["irb"]["case"] != "external":
        raise ValueError(f"{manifest['lab']} is not the external IRB case; it has no CE export filter to exercise")
    ext = _handoff(manifest)
    leaf, ce, router = min(manifest["irb"]["access"]), ext.ce.ip, f"router bgp {ext.border.asn} vrf {ext.vrf}"
    probes = {
        "imported": (ext.border.node, "vtysh", "-c", f"show bgp vrf {ext.vrf} ipv4 unicast neighbors {ce} routes json"),
        "type5": (leaf, "vtysh", "-c", "show bgp l2vpn evpn route detail type 5 json"),
        "installed": (leaf, "ip", "-j", "route", "show", "vrf", ext.vrf),
        "config": (ext.border.node, "vtysh", "-c", "show running-config"),
    }
    edits = {
        "widen-ingress": [f"ip prefix-list {WIDENED} seq 10 permit {ext.approved}",
                          f"ip prefix-list {WIDENED} seq 20 permit {ext.rejected}",
                          router, UNICAST, f"neighbor {ce} prefix-list {WIDENED} in"],
        "lift-export": [router, EVPN, "no advertise ipv4 unicast", "advertise ipv4 unicast"],
        "restore-export": [router, EVPN, "no advertise ipv4 unicast", f"advertise ipv4 unicast route-map {EXPORT}"],
        "restore-ingress": [router, UNICAST, f"neighbor {ce} prefix-list {APPROVED} in", "exit-address-family", "exit",
                            f"no ip prefix-list {WIDENED}"],
    }
    return Plan(ext, router, probes, edits)


def vtysh(lines: list[str]) -> list[str]:
    return ["vtysh", "-c", "configure terminal", *(arg for line in lines for arg in ("-c", line))]


def expected(p: Plan, stage: str) -> dict:
    widened, lifted = STAGES[stage]
    paths = len(p.ext.reflectors)
    return {"approved": {"imported": 1, "type5": paths, "installed": 1},
            "rejected": {"imported": int(widened), "type5": paths * lifted, "installed": int(lifted)}}


def observe(p: Plan, outputs: dict[str, str]) -> dict:
    rows = {
        "imported": [(prefix, path.get("valid")) for prefix, paths in json.loads(outputs["imported"])["routes"].items()
                     for path in paths],
        "type5": [(f"{route['ip']}/{route['ipLen']}", path.get("valid"))
                  for table in json.loads(outputs["type5"]).values() if isinstance(table, dict)
                  for key, route in table.items() if key.startswith("[5]")
                  for group in route["paths"] for path in group],
        "installed": [(route["dst"], True) for route in json.loads(outputs["installed"]) if route["dst"] != "default"],
    }

    def count(kind, net):
        valid = [flag for prefix, flag in rows[kind] if ip_network(prefix) == net]
        return len(valid) if all(flag is True for flag in valid) else UNSETTLED

    return {role: {kind: count(kind, ip_network(getattr(p.ext, role))) for kind in rows}
            for role in ("approved", "rejected")}


def check_policy(p: Plan, config: str) -> None:
    tree, border = sections(config), p.ext.border.node
    if any(line.startswith(f"ip prefix-list {WIDENED} ") for line in tree.get((), [])):
        raise RuntimeError(f"{border} already has prefix-list {WIDENED}; refusing to change it")
    restored = {UNICAST: p.edits["restore-ingress"][2], EVPN: p.edits["restore-export"][3]}
    missing = [line for family, line in restored.items() if line not in tree.get((p.router, family), [])]
    if missing:
        raise RuntimeError(f"{border} lacks {missing} under {p.router}; restoring them would change its config")


def timed(run, node: str, *argv: str) -> dict:
    start = time.monotonic()
    output = run.exec(node, *argv)
    return {"node": node, "argv": list(argv), "elapsed_s": time.monotonic() - start, "output": output}


def exercise(run) -> Path:
    p = plan(run.manifest)
    border, directory, changes = p.ext.border.node, run.path / DIRECTORY, []
    directory.mkdir()

    def stage(name: str) -> str:
        want, start, polls, settled, outputs = expected(p, name), time.monotonic(), 0, None, {}
        try:
            while True:
                polls += 1
                outputs = {kind: timed(run, *argv) for kind, argv in p.probes.items()}
                seen = observe(p, {kind: out["output"] for kind, out in outputs.items()})
                elapsed = time.monotonic() - start
                if seen != want:
                    settled = None
                    assert elapsed <= TIMEOUT_S, (name, seen, want)
                elif settled is None:
                    settled = elapsed
                elif elapsed - settled >= HOLD_S:
                    return outputs["config"]["output"]
                time.sleep(POLL_S)
        finally:
            write_json(directory / f"{name}.json", {"at": now(), "settled_s": settled,
                                                   "elapsed_s": time.monotonic() - start, "polls": polls,
                                                   "outputs": outputs})

    def configure(edit: str) -> None:
        entry = {"edit": edit, "at": now(), "node": border, "argv": vtysh(p.edits[edit]), "error": None}
        start = time.monotonic()
        try:
            run.exec(border, *entry["argv"])
        except BaseException as exc:
            entry["error"] = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            entry["elapsed_s"] = time.monotonic() - start
            changes.append(entry)
            write_json(directory / "changes.json", changes)

    def restore(edit: str) -> None:
        with handle_termination(defer=True):
            configure(edit)

    with handle_termination():
        before = stage("before")
        check_policy(p, before)
        try:
            configure("widen-ingress")
            stage("accept-both")
            try:
                configure("lift-export")
                stage("no-export-filter")
            finally:
                restore("restore-export")
            stage("restore-export")
        finally:
            restore("restore-ingress")
        assert stage("after") == before, f"{border} running-config differs from before the experiment"
    return directory


def replay(path: Path, manifest: dict) -> None:
    p, directory, configs = plan(manifest), Path(path) / DIRECTORY, {}
    for name in STAGES:
        saved = json.loads((directory / f"{name}.json").read_text())
        outputs = saved["outputs"]
        assert {kind: (out["node"], *out["argv"]) for kind, out in outputs.items()} == p.probes, name
        assert observe(p, {kind: out["output"] for kind, out in outputs.items()}) == expected(p, name), name
        assert saved["elapsed_s"] - saved["settled_s"] >= HOLD_S, name
        configs[name] = outputs["config"]["output"]
        if name == "no-export-filter":
            assert saved["settled_s"] < HOLD_S, f"the leak took {saved['settled_s']}s to reach the leaf"
    check_policy(p, configs["before"])
    assert configs["after"] == configs["before"]
    changes = json.loads((directory / "changes.json").read_text())
    assert [(c["edit"], c["node"], c["argv"], c["error"]) for c in changes] == [
        (edit, p.ext.border.node, vtysh(lines), None) for edit, lines in p.edits.items()]
