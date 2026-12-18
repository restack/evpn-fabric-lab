from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from scripts import fault_irb as irb
from scripts.fault_evpn import SHAPE_ERRORS, Phase, View, _drift, _save_raw, _sorted, _write, diff, fetch, response_file
from scripts.tenants import LEAVES, pair
from scripts.verify_tenants_routes import imported_paths

if TYPE_CHECKING:
    from scripts.fault import FaultRun

SCENARIO = "tenant-import-withdraw"


@dataclass(frozen=True)
class Fabric:
    tenants: tuple[irb.Tenant, irb.Tenant]
    patterns: tuple[str, str]
    local_preference: int

    @classmethod
    def from_manifest(cls, m: dict) -> Fabric:
        a, b = pair(m)
        if m["tenancy"]["case"] != "routed":
            raise ValueError(f"{SCENARIO} needs routed tenants")
        specs = (a, b)
        rts = {rt for t in specs for rt in (t["l3rt"], *(row["rt"] for row in t["access"].values()))}
        vnis = {vni for t in specs for vni in (t["l3vni"], *(row["vni"] for row in t["access"].values()))}
        alternate = irb._alternate(m["evpn"]["asn"], a["l3vni"], rts, vnis)
        rrs = tuple(sorted(info["router_id"] for info in m["nodes"].values() if info["role"] == "spine"))

        def tenant(spec: dict) -> irb.Tenant:
            ends = []
            for leaf in LEAVES:
                node, row = m["nodes"][leaf], spec["access"][leaf]
                host = m["nodes"][row["host"]]
                router = irb.Router(leaf, node["asn"], node["router_id"], node["vtep"], node["rmac"], spec["l3rds"][leaf])
                ends.append(irb.Access(router, row["host"], host["ip"], host["mac"], row["rd"], row["rt"], row["vni"],
                                       row["gw_if"], row["subnet"], row["gateway"]))
            return irb.Tenant(SCENARIO, spec["vrf"], spec["l3vni"], spec["l3rt"], spec["l3svi"], m["evpn"]["vxlan"],
                              alternate, rrs, *ends, None)

        return cls((tenant(a), tenant(b)), (a["pattern"], b["pattern"]), m["evpn"]["local_preference"])


def expect(fab: Fabric, phase: Phase) -> View:
    view: View = {leaf: {"vrf": {}, "vni": {}, "evpn": {}, "config": {}} for leaf in LEAVES}
    for t in fab.tenants:
        for me, other in ((t.local, t.remote), (t.remote, t.local)):
            leaf = view[me.leaf.name]
            expected = irb._leaf(t, me, other, True)
            for layer in ("vrf", "evpn"):
                leaf[layer].update(expected[layer])
            for layer in ("vni", "config"):
                leaf[layer][t.vrf] = expected[layer]
            for layer in ("rib", "fib"):
                leaf[f"{t.vrf}.{layer}"] = expected[layer]
            leaf[f"{t.vrf}.paths"] = _sorted([
                {"importedFrom": other.rd, "vni": f"{other.vni}/{t.l3vni}", "peer": rr,
                 "nexthops": [{"ip": other.leaf.vtep, "accessible": True}], "originator": other.leaf.router_id,
                 "clusters": [rr], "locPrf": fab.local_preference, "valid": True, "aspath": []} for rr in t.rrs
            ])
    if phase == "during":
        a = fab.tenants[0]
        local = view[a.local.leaf.name]
        local["vni"][a.vrf]["import"] = [a.alternate]
        lines = local["config"][a.vrf]["evpn"]
        lines[lines.index(f"route-target import {a.l3rt}")] = f"route-target import {a.alternate}"
        lines.sort()
        local[f"{a.vrf}.rib"]["routes"] = {}
        local[f"{a.vrf}.paths"] = []
        del local[f"{a.vrf}.fib"][f"{a.remote.ip}/32"]
    return view


def commands_for(fab: Fabric) -> dict[str, dict[str, tuple[str, ...]]]:
    commands = {}
    for node in LEAVES:
        layers = {layer: irb.command(layer, fab.tenants[0], node) for layer in ("vrf", "vni", "evpn", "config")}
        for t in fab.tenants:
            other = t.remote if node == t.local.leaf.name else t.local
            layers.update({f"{t.vrf}.{layer}": irb.command(layer, t, node) for layer in ("rib", "fib")})
            layers[f"{t.vrf}.paths"] = ("vtysh", "-c", f"show bgp vrf {t.vrf} ipv4 unicast {other.ip}/32 json")
        commands[node] = layers
    return commands


def observe(raw: dict, fab: Fabric, commands: dict) -> View:
    view: View = {}
    for node, layers in commands.items():
        leaf = view[node] = {}
        for layer in sorted(layers, key=lambda name: name.endswith(".paths")):
            argv = layers[layer]
            try:
                out = raw[node][layer]
                if isinstance(out, RuntimeError):
                    raise out
                data = out if layer == "config" else json.loads(out)
                if layer == "vrf":
                    leaf[layer] = irb._vrf(data, fab.tenants[0], node)
                elif layer in ("vni", "config"):
                    leaf[layer] = {t.vrf: irb.PARSERS[layer](data, t, node) for t in fab.tenants}
                elif layer == "evpn":
                    leaf[layer] = {rd: routes for t in fab.tenants for rd, routes in irb._evpn(data, t, node).items()}
                else:
                    vrf, kind = layer.rsplit(".", 1)
                    t = next(t for t in fab.tenants if t.vrf == vrf)
                    if kind != "paths":
                        leaf[layer] = irb.PARSERS[kind](data, t, node)
                    elif data == {} and not leaf[f"{vrf}.rib"]["routes"]:
                        leaf[layer] = []
                    else:
                        other = t.remote if node == t.local.leaf.name else t.local
                        if data["prefix"] != f"{other.ip}/32":
                            raise ValueError(f"prefix detail is for {data['prefix']!r}, expected {other.ip}/32")
                        leaf[layer] = imported_paths(data)
            except SHAPE_ERRORS as exc:
                raise ValueError(f"{node} `{' '.join(argv)}`: {type(exc).__name__}: {exc}") from exc
    return view


def check_state(lab: FaultRun, fab: Fabric, phase: Phase, deadline: float | None = None) -> bool:
    check_id = f"fault.state.{phase}"
    folder = lab.dir / check_id
    try:
        folder.mkdir()
    except FileExistsError:
        return lab.add(check_id, False, ",".join(LEAVES), "one measurement of each phase per fault run",
                       {"error": f"{lab.rel(check_id)} already exists"}, evidence=lab.rel(check_id))
    expected, commands = expect(fab, phase), commands_for(fab)
    _write(folder / "expected.json", expected)
    last: dict = {}

    def look() -> dict:
        last.clear()
        last["raw"] = fetch(lab.run, commands)
        last["view"] = observe(last["raw"], fab, commands)
        mismatch = diff(expected, last["view"])
        if phase == "after":
            mismatch |= _drift(lab, last["raw"], commands, LEAVES)
        return {"view": lab.rel(f"{check_id}/observed.json"), "mismatch": mismatch}

    try:
        return lab.poll_check(check_id, ",".join(LEAVES),
                              {"view": lab.rel(f"{check_id}/expected.json"), "mismatch": {}}, look,
                              ok=lambda seen: seen.get("mismatch") == {}, deadline=deadline)
    finally:
        _save_raw(folder, last.get("raw", {}), commands)
        _write(folder / "observed.json", last.get("view"))


def check_configs(lab: FaultRun, phase: Literal["before", "restored"]) -> bool:
    check_id = f"fault.config.{phase}"
    commands = {leaf: {"config": ("vtysh", "-c", "show running-config")} for leaf in LEAVES}
    raw = fetch(lab.run, commands)
    _save_raw(lab.dir / check_id, raw, commands)
    observed, evidence = {}, []
    for leaf in LEAVES:
        name = response_file("config", commands[leaf]["config"], failed=isinstance(raw[leaf]["config"], RuntimeError))
        evidence.append(lab.rel(f"{check_id}/{leaf}/{name}"))
        try:
            text = raw[leaf]["config"]
            if isinstance(text, RuntimeError):
                raise text
            if not text.strip():
                raise ValueError("empty running configuration")
            if phase == "before":
                for t in lab.tenants.tenants:
                    irb._config(text, t, leaf)
                observed[leaf] = True
            else:
                name = response_file("config", commands[leaf]["config"])
                before = lab.dir / "fault.config.before" / leaf / name
                observed[leaf] = before.read_bytes() == text.encode()
        except (OSError, RuntimeError, *SHAPE_ERRORS) as exc:
            observed[leaf] = {"error": str(exc)}
    expected = dict.fromkeys(LEAVES, True)
    return lab.add(check_id, observed == expected, ",".join(LEAVES), expected, observed, " ".join(evidence))
