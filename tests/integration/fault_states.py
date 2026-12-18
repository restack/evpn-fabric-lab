import json
from collections import Counter
from typing import NamedTuple

from scripts import fault_irb, fault_tenants
from scripts.fault import GATEWAY_PING, LEAF, REMOTE, undo, vtyconf
from scripts.fault_evpn import diff, response_file

PHASES = ("before", "during", "after")
CONFIG = "show-running-config.txt"


class Change(NamedTuple):
    node: str
    context: tuple[str, ...]
    lines: list[str]
    gone: set[str]
    added: set[str]
    changed: set[str]


def replay(path, checks, expect, commands_for, observe):
    views, folders = {}, {}
    for phase in PHASES:
        check = checks[f"fault.state.{phase}"]
        folder = folders[phase] = (path / check["expected"]["view"]).parent
        observed = str(folder.relative_to(path) / "observed.json")
        assert folder.name == check["id"] and check["observed"]["value"] == {"view": observed, "mismatch": {}}, check
        expected, views[phase] = (json.loads((folder / name).read_text()) for name in ("expected.json", "observed.json"))
        assert views[phase] == expected == expect(phase), phase
        assert sorted(check["node"].split(",")) == sorted(expected), check["node"]
        commands = commands_for(expected)
        files = {node: {layer: folder / node / response_file(layer, argv) for layer, argv in layers.items()}
                 for node, layers in commands.items()}
        saved = {folder / "expected.json", folder / "observed.json", *(f for row in files.values() for f in row.values())}
        assert {f for f in folder.rglob("*") if f.is_file()} == saved, phase
        raw = {node: {layer: f.read_text() for layer, f in layers.items()} for node, layers in files.items()}
        assert observe(raw, commands) == views[phase], phase
    assert len({folder.parent for folder in folders.values()}) == 1 and views["before"] == views["after"]
    for node in (node for node, layers in views["before"].items() if "config" in layers):
        assert len({(folders[phase] / node / CONFIG).read_bytes() for phase in ("before", "after")}) == 1, node
    return views, folders


def change(t):
    a, b, x = t.local, t.remote, t.external
    near, far = a.leaf.name, b.leaf.name

    def lost(node, prefix):
        return {f"{node}/rib/routes/{prefix}", f"{node}/fib/{prefix}"}

    if t.scenario == "l3vni-unbind":
        auto = f"{a.leaf.asn}:{t.l3vni}"
        return Change(near, (f"vrf {t.vrf}",), [f"no vni {t.l3vni}"],
                      {f"{near}/vrf/{t.vrf}", f"{near}/vni/rd", f"{near}/vni/rmac", f"{near}/config/vrf/vni {t.l3vni}",
                       f"{near}/vni/import/{t.l3rt}", f"{near}/vni/export/{t.l3rt}", *lost(near, f"{b.ip}/32"),
                       *lost(far, f"{a.ip}/32")},
                      {f"{near}/vni/import/{auto}", f"{near}/vni/export/{auto}"},
                      {f"{near}/vni/type", f"{far}/evpn/{a.rd}/{a.macip}"})
    if t.scenario == "l3rt-mismatch":
        return Change(near, (f"router bgp {a.leaf.asn} vrf {t.vrf}", "address-family l2vpn evpn"),
                      [f"route-target import {t.alternate}", f"no route-target import {t.l3rt}"],
                      {f"{near}/vni/import/{t.l3rt}", f"{near}/config/evpn/route-target import {t.l3rt}",
                       *lost(near, f"{b.ip}/32")},
                      {f"{near}/vni/import/{t.alternate}", f"{near}/config/evpn/route-target import {t.alternate}"},
                      set())
    return Change(x.ce, (f"router bgp {x.ce_asn}", "address-family ipv4 unicast"), [f"no network {x.approved}"],
                  {f"{x.ce}/advertised/{x.approved}", f"{x.ce}/config/origination/network {x.approved}",
                   f"{near}/evpn/{x.border.l3rd}", f"{far}/evpn/{x.border.l3rd}",
                   *(key for r in t.routers() for key in lost(r.name, x.approved))},
                  set(), set())


def keyed(value):
    if isinstance(value, dict):
        return {key: keyed(item) for key, item in value.items()}
    return dict.fromkeys(value, True) if isinstance(value, list) and all(isinstance(i, str) for i in value) else value


def edits(before, during):
    old, new = (Counter(line.strip() for line in text.splitlines()) for text in (before, during))
    return sorted((new - old).elements()), sorted((old - new).elements())


def check_states(path, t, checks):
    views, folders = replay(path, checks, lambda phase: fault_irb.expect(t, phase),
                            lambda view: fault_irb.commands_for(view, t),
                            lambda raw, commands: fault_irb.observe(raw, t, commands))
    want = change(t)
    check_change(views, folders, want)
    return want, folders["before"].parent


def check_change(views, folders, want):
    delta = diff(keyed(views["before"]), keyed(views["during"]))
    kinds = {kind: {key for key, seen in delta.items() if set(seen) == sides}
             for kind, sides in (("gone", {"expected"}), ("added", {"observed"}), ("changed", {"expected", "observed"}))}
    assert kinds == {"gone": want.gone, "added": want.added, "changed": want.changed}, kinds
    configs = {node: edits(*((folders[phase] / node / CONFIG).read_text() for phase in ("before", "during")))
               for node in views["before"]}
    added = sorted(line for line in want.lines if not line.startswith("no "))
    removed = sorted(undo(line) for line in want.lines if line.startswith("no "))
    assert configs == {node: ([], []) for node in views["before"]} | {want.node: (added, removed)}, configs


def check_irb(path, manifest, event):
    t = fault_irb.Tenant.from_manifest(manifest, event["scenario"], LEAF, REMOTE)
    checks = {check["id"]: check for check in event["checks"]}
    want, folder = check_states(path, t, checks)
    check_events(folder, checks, want, [t.local, t.remote])


def check_tenants(path, manifest, event):
    assert event["scenario"] == fault_tenants.SCENARIO
    fabric = fault_tenants.Fabric.from_manifest(manifest)
    a, b = fabric.tenants
    checks = {c["id"]: c for c in event["checks"]}
    windows = ("clock", "baseline", "fault", "repair")
    required = {"fault.gateway", "fault.inject", "fault.restore", "fault.config.before", "fault.config.restored",
                *(f"fault.state.{p}" for p in PHASES),
                *(f"fault.{s}.{w}" for s in ("probe", "control") for w in windows)}
    assert checks.keys() == required and len(event["checks"]) == len(required)
    views, folders = replay(path, checks, lambda phase: fault_tenants.expect(fabric, phase),
                            lambda view: fault_tenants.commands_for(fabric),
                            lambda raw, commands: fault_tenants.observe(raw, fabric, commands))
    folder = folders["before"].parent
    vrf, prefix = a.vrf, f"{a.remote.ip}/32"
    want = Change(LEAF, (f"router bgp {a.local.leaf.asn} vrf {vrf}", "address-family l2vpn evpn"),
                  [f"route-target import {a.alternate}", f"no route-target import {a.l3rt}"],
                  {f"{LEAF}/vni/{vrf}/import/{a.l3rt}", f"{LEAF}/config/{vrf}/evpn/route-target import {a.l3rt}",
                   f"{LEAF}/{vrf}.rib/routes/{prefix}", f"{LEAF}/{vrf}.fib/{prefix}"},
                  {f"{LEAF}/vni/{vrf}/import/{a.alternate}", f"{LEAF}/config/{vrf}/evpn/route-target import {a.alternate}"},
                  {f"{LEAF}/{vrf}.paths"})
    check_change(views, folders, want)
    assert views["during"][LEAF][f"{vrf}.paths"] == []
    check_events(folder, checks, want, [a.local, a.remote, b.local, b.remote])
    for phase in ("before", "restored"):
        name = f"fault.config.{phase}"
        files = [folder / name / leaf / CONFIG for leaf in (LEAF, REMOTE)]
        assert {path / item for item in checks[name]["evidence"].split()} == set(files)
        for file in files:
            assert file.read_bytes() == (folders["before"] / file.parent.name / CONFIG).read_bytes()

    targets = {}
    for flow, tenant, marker, outcome in (("probe", a, "aa", "outage"), ("control", b, "cc", "uninterrupted")):
        targets[flow] = tenant.remote.ip, outcome
        source = folder / f"{flow}.json"
        for window in windows:
            check = checks[f"fault.{flow}.{window}"]
            assert check["node"] == tenant.local.host and path / check["evidence"] == source
        stream = json.loads(source.read_text())
        log = path / stream["log"]
        assert log == folder / f"{flow}.log"
        header = log.read_text().splitlines()
        assert header[1] == f"PATTERN: 0x{marker}"
        assert header[2].startswith(f"PING {tenant.remote.ip} ({tenant.remote.ip}) from {tenant.local.ip} ")
    return targets


def check_events(folder, checks, want, access):
    inject, restore = checks["fault.inject"], checks["fault.restore"]
    pings = [[a.host, *GATEWAY_PING, "-I", a.ip, a.gateway] for a in access]
    applied = [[want.node, *vtyconf(*want.context, line)] for line in want.lines]
    restored = [[want.node, *vtyconf(*want.context, undo(line))] for line in reversed(want.lines)]
    assert inject["expected"] == applied and restore["expected"]["restored"] == restore["observed"]["restored"] == restored
    warmed, injected, undone = checks["fault.gateway"]["observed"], inject["observed"], restore["observed"]["events"]
    events = json.loads((folder / "events.json").read_text())
    assert events == [*warmed, *injected, *undone], events
    assert [[e["node"], *e["argv"]] for e in events if e["ok"]] == [*pings, *applied, *restored], events
    marks = checks["fault.probe.fault"]["observed"]["marks_s"]
    for phase, earliest, latest, origin in (
        ("before", warmed[-1]["end_s"], injected[0]["start_s"], 0.0),
        ("during", injected[-1]["end_s"], undone[0]["start_s"], marks["injected"]),
        ("after", undone[-1]["end_s"], marks["stop"], marks["repair"]),
    ):
        observed = checks[f"fault.state.{phase}"]["observed"]
        first, last, count = observed["first_at_s"], observed["at_s"], observed["attempts"]
        assert type(count) is int and count >= 1 and (count == 1) == (first == last), observed
        assert earliest <= first <= last <= latest, (phase, earliest, first, last, latest)
        assert abs(round(last - origin - observed["after_s"], 3)) <= 0.001, (phase, observed, marks)
