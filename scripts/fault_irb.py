from __future__ import annotations

import copy
import json
from collections.abc import Callable
from itertools import chain
from dataclasses import dataclass
from ipaddress import ip_address, ip_interface, ip_network
from typing import TYPE_CHECKING

from scripts.fault_evpn import (
    ORIGINATION, SHAPE_ERRORS, Phase, View, _counted, _drift, _save_raw, _sorted, _write, diff, fetch,
)
from scripts.verify_overlay import vxlan_path

if TYPE_CHECKING:
    from scripts.fault import FaultRun

FAULTS = {"l3vni-unbind": "routed", "l3rt-mismatch": "routed", "type5-withdraw": "external"}
TENANT_B_L3VNI = 50002
ALT_OFFSET = 10
UNREACHABLE = ["unreachable", None, None, None]


@dataclass(frozen=True)
class Router:
    name: str
    asn: int
    router_id: str
    vtep: str
    rmac: str
    l3rd: str


@dataclass(frozen=True)
class Access:
    leaf: Router
    host: str
    ip: str
    mac: str
    rd: str
    rt: str
    vni: int
    gw_if: str
    subnet: str
    gateway: str

    @property
    def macip(self) -> str:
        return f"[2]:[0]:[48]:[{self.mac}]:[32]:[{self.ip}]"


@dataclass(frozen=True)
class External:
    border: Router
    ce: str
    ce_asn: int
    border_if: str
    border_ip: str
    ce_if: str
    ce_ip: str
    approved: str
    rejected: str
    approved_ip: str
    return_prefix: str

    @property
    def type5(self) -> str:
        net = ip_network(self.approved)
        return f"[5]:[0]:[{net.prefixlen}]:[{net.network_address}]"


@dataclass(frozen=True)
class Tenant:
    scenario: str
    vrf: str
    l3vni: int
    l3rt: str
    l3svi: str
    vxlan: str
    alternate: str
    rrs: tuple[str, ...]
    local: Access
    remote: Access
    external: External | None

    @classmethod
    def from_manifest(cls, m: dict, scenario: str, local: str, remote: str) -> Tenant:
        case = FAULTS[scenario]
        irb = m.get("irb") or {}
        if m.get("overlay") != "ibgp" or irb.get("case") != case:
            raise ValueError(f"{scenario} needs overlay 'ibgp' and irb.case {case!r}, got overlay "
                             f"{m.get('overlay')!r} and irb.case {irb.get('case')!r}")
        try:
            nodes, evpn = m["nodes"], m["evpn"]
            if set(irb["access"]) != {local, remote}:
                raise ValueError(f"irb.access names {sorted(irb['access'])}, expected {sorted([local, remote])}")
            ends = {name: _access(nodes, name, irb["access"][name]) for name in (local, remote)}
            external = _external(m, irb["external"]) if case == "external" else None
            if case != "external" and irb["external"] is not None:
                raise ValueError(f"case {case!r} has an external block")
            rrs = tuple(sorted(info["router_id"] for info in nodes.values() if info["role"] == "spine"))
            rts = {evpn["rt"], irb["l3rt"], *(a.rt for a in ends.values())}
            vnis = {evpn["vni"], *(a.vni for a in ends.values())}
            if irb["l3vni"] in vnis:
                raise ValueError(f"L3VNI {irb['l3vni']} is also an L2 VNI")
            alternate = _alternate(evpn["asn"], irb["l3vni"], rts, {*vnis, irb["l3vni"], TENANT_B_L3VNI})
            tenant = cls(scenario, irb["vrf"], irb["l3vni"], irb["l3rt"], irb["l3svi"], evpn["vxlan"], alternate, rrs,
                         ends[local], ends[remote], external)
            if external:
                _guard(tenant)
        except SHAPE_ERRORS as exc:
            raise ValueError(f"{scenario} refuses the Lab 04 inventory: {type(exc).__name__}: {exc}") from exc
        return tenant

    def routers(self) -> list[Router]:
        return [self.local.leaf, self.remote.leaf, *([self.external.border] if self.external else [])]


def _node(nodes: dict, name: str, role: str) -> dict:
    info = nodes.get(name)
    if not isinstance(info, dict) or info.get("role") != role:
        raise ValueError(f"{name!r} is not a {role} node")
    return info


def _router(nodes: dict, name: str) -> Router:
    info = _node(nodes, name, "leaf")
    return Router(name, info["asn"], info["router_id"], info["vtep"], info["rmac"], info["l3rd"])


def _access(nodes: dict, name: str, spec: dict) -> Access:
    host = _node(nodes, spec["host"], "host")
    return Access(_router(nodes, name), spec["host"], host["ip"], host["mac"], nodes[name]["rd"], spec["rt"], spec["vni"],
                  spec["gw_if"], spec["subnet"], spec["gateway"])


def _external(m: dict, spec: dict) -> External:
    border, ce = spec["border"], spec["ce"]
    ce_asn = _node(m["nodes"], ce, "ce")["asn"]
    link, = (link for link in m["links"] if (link["a"], link["b"]) == (border, ce))
    return External(_router(m["nodes"], border), ce, ce_asn, link["a_if"], link["a_ip"], link["b_if"], link["b_ip"],
                    spec["approved"], spec["rejected"], spec["approved_ip"], spec["return_prefix"])


def _alternate(asn: int, l3vni: int, rts: set[str], used: set[int]) -> str:
    if not 0 < asn <= 0xFFFFFFFF:
        raise ValueError(f"EVPN ASN {asn} cannot form a route target")
    limit = 0xFFFFFFFF if asn <= 0xFFFF else 0xFFFF
    start = min(l3vni + ALT_OFFSET, limit + 1)
    return next(f"{asn}:{n}" for n in chain(range(start, limit + 1), range(start - 1, 0, -1))
                if n not in used and f"{asn}:{n}" not in rts)


def _guard(t: Tenant) -> None:
    x = t.external
    nets = {"approved": ip_network(x.approved), "rejected": ip_network(x.rejected),
            "handoff": ip_interface(f"{x.border_ip}/31").network,
            **{a.leaf.name: ip_network(a.subnet) for a in (t.local, t.remote)}}
    clash = [(a, b) for a in nets for b in nets if a < b and nets[a].overlaps(nets[b])]
    if clash or ip_address(x.approved_ip) not in nets["approved"]:
        raise ValueError(f"approved {x.approved} must hold {x.approved_ip} and overlap none of {clash or nets}")
    if ip_network(x.return_prefix) != ip_network(f"{t.local.ip}/32"):
        raise ValueError(f"return prefix {x.return_prefix} must be {t.local.host}'s {t.local.ip}/32")


def _remote_rows(origin_vtep: str, rts: list[str], rmac: str | None, vni: str, rrs: tuple[str, ...]) -> list[dict]:
    return _sorted([{"peer": rr, "nexthop": origin_vtep, "rts": sorted(rts), "valid": True, "accessible": True,
                     "rmac": [rmac] if rmac else [], "vni": vni} for rr in rrs])


def _imported(t: Tenant, vtep: str) -> list[list]:
    return sorted([rr, vtep, True] for rr in t.rrs)


def _leaf(t: Tenant, me: Access, other: Access, routed: bool) -> dict:
    evpn = {other.rd: {other.macip: _remote_rows(other.leaf.vtep, [other.rt, t.l3rt], other.leaf.rmac,
                                                 f"{other.vni}/{t.l3vni}", t.rrs)}}
    routes = {f"{other.ip}/32": _imported(t, other.leaf.vtep)}
    fib = {"default": UNREACHABLE, me.subnet: ["unicast", "kernel", me.gw_if, None],
           f"{other.ip}/32": ["unicast", "bgp", t.l3svi, other.leaf.vtep]}
    if t.external:
        x = t.external
        evpn[x.border.l3rd] = {x.type5: _remote_rows(x.border.vtep, [t.l3rt], x.border.rmac, str(t.l3vni), t.rrs)}
        routes[x.approved] = _imported(t, x.border.vtep)
        fib[x.approved] = ["unicast", "bgp", t.l3svi, x.border.vtep]
    view = {"evpn": evpn, "rib": {"vrf": t.vrf, "router_id": me.leaf.router_id, "routes": routes}, "fib": fib}
    if not routed:
        return view | {"config": {}}
    rt = t.l3rt
    return {"vrf": {t.vrf: {"vni": t.l3vni, "state": "Up", "rmac": me.leaf.rmac, "svi": t.l3svi, "vxlan": t.vxlan}},
            "vni": {"type": "L3", "rd": me.leaf.l3rd, "rmac": me.leaf.rmac, "import": [rt], "export": [rt]},
            **view,
            "config": {"vrf": [f"vni {t.l3vni}"],
                       "evpn": sorted([f"rd {me.leaf.l3rd}", f"route-target export {rt}", f"route-target import {rt}"])}}


def baseline(t: Tenant) -> View:
    routed = t.external is None
    view: View = {t.local.leaf.name: _leaf(t, t.local, t.remote, routed),
                  t.remote.leaf.name: _leaf(t, t.remote, t.local, routed)}
    if t.external:
        x = t.external
        view[x.border.name] = {
            "sessions": {x.ce_ip: "Established"},
            "rib": {"vrf": t.vrf, "router_id": x.border.router_id,
                    "routes": {f"{a.ip}/32": _imported(t, a.leaf.vtep) for a in (t.local, t.remote)}
                    | {x.approved: [[x.ce_ip, x.ce_ip, True]]}},
            "fib": {"default": UNREACHABLE, str(ip_interface(f"{x.border_ip}/31").network): ["unicast", "kernel", x.border_if, None],
                    **{f"{a.ip}/32": ["unicast", "bgp", t.l3svi, a.leaf.vtep] for a in (t.local, t.remote)},
                    x.approved: ["unicast", "bgp", x.border_if, x.ce_ip]},
            "config": {},
        }
        view[x.ce] = {
            "sessions": {x.border_ip: "Established"},
            "advertised": sorted([x.approved, x.rejected]),
            "routes": {x.return_prefix: ["unicast", "bgp", x.ce_if, x.border_ip]},
            "config": {"origination": sorted([f"network {x.approved}", f"network {x.rejected}"])},
        }
    return view


def _forget(view: dict, prefix: str) -> None:
    del view["rib"]["routes"][prefix]
    del view["fib"][prefix]


def _unbound(view: View, t: Tenant) -> View:
    local, remote = view[t.local.leaf.name], view[t.remote.leaf.name]
    auto = f"{t.local.leaf.asn}:{t.l3vni}"
    local["vrf"], local["vni"] = {}, {"type": "L2", "import": [auto], "export": [auto]}
    local["config"]["vrf"] = []
    _forget(local, f"{t.remote.ip}/32")
    _forget(remote, f"{t.local.ip}/32")
    remote["evpn"][t.local.rd][t.local.macip] = _remote_rows(t.local.leaf.vtep, [t.local.rt], None, str(t.local.vni), t.rrs)
    return view


def _mismatched(view: View, t: Tenant) -> View:
    local = view[t.local.leaf.name]
    local["vni"]["import"] = [t.alternate]
    config = local["config"]["evpn"]
    config[config.index(f"route-target import {t.l3rt}")] = f"route-target import {t.alternate}"
    config.sort()
    _forget(local, f"{t.remote.ip}/32")
    return view


def _withdrawn(view: View, t: Tenant) -> View:
    x = t.external
    ce = view[x.ce]
    ce["advertised"].remove(x.approved)
    ce["config"]["origination"].remove(f"network {x.approved}")
    for router in t.routers():
        _forget(view[router.name], x.approved)
    for a in (t.local, t.remote):
        del view[a.leaf.name]["evpn"][x.border.l3rd]
    return view


DURING: dict[str, Callable[[View, Tenant], View]] = {
    "l3vni-unbind": _unbound,
    "l3rt-mismatch": _mismatched,
    "type5-withdraw": _withdrawn,
}


def expect(t: Tenant, phase: Phase) -> View:
    view = baseline(t)
    return DURING[t.scenario](copy.deepcopy(view), t) if phase == "during" else view


def command(layer: str, t: Tenant, node: str) -> tuple[str, ...]:
    ce = t.external is not None and node == t.external.ce
    if layer == "fib":
        return "ip", "-j", "route", "show", "vrf", t.vrf
    if layer == "routes":
        return "ip", "-j", "route", "show"
    vtysh = {"vrf": "show vrf vni json", "vni": "show bgp l2vpn evpn vni json",
             "evpn": "show bgp l2vpn evpn route detail json", "rib": f"show bgp vrf {t.vrf} ipv4 unicast json",
             "sessions": "show bgp ipv4 unicast summary json" if ce else f"show bgp vrf {t.vrf} ipv4 unicast summary json",
             "config": "show running-config"}
    if layer == "advertised":
        vtysh[layer] = f"show bgp ipv4 unicast neighbors {t.external.border_ip} advertised-routes json"
    return "vtysh", "-c", vtysh[layer]


def _vrf(data: dict, t: Tenant, node: str) -> dict:
    return {row["vrf"]: {"vni": row["vni"], "state": row["state"], "rmac": row["routerMac"], "svi": row["sviIntf"],
                         "vxlan": row["vxlanIntf"]} for row in data["vrfs"]}


def _vni(data: dict, t: Tenant, node: str) -> dict:
    row = data[str(t.l3vni)]
    view = {"type": row["type"], "import": sorted(row["importRTs"]), "export": sorted(row["exportRTs"])}
    return view | ({"rd": row["rd"], "rmac": row["rmac"]} if row["type"] == "L3" else {})


def _evpn_row(path: dict) -> dict:
    communities = path["extendedCommunity"]["string"].split()
    return {**vxlan_path(path, detail=True), "vni": path["vni"],
            "rmac": sorted(c.removeprefix("Rmac:") for c in communities if c.startswith("Rmac:"))}


def _evpn(data: dict, t: Tenant, node: str) -> dict:
    watched = {a.macip for a in (t.local, t.remote) if a.leaf.name != node}
    tables = {rd: {prefix: [p for group in route["paths"] for p in (group if isinstance(group, list) else [group])]
                   for prefix, route in routes.items() if prefix.startswith("[")}
              for rd, routes in data.items() if isinstance(routes, dict)}
    _counted(data, list(tables.values()))
    found = {rd: {prefix: _sorted([_evpn_row(p) for p in paths]) for prefix, paths in table.items()
                  if prefix in watched or prefix.startswith("[5]")} for rd, table in tables.items()}
    return {rd: table for rd, table in found.items() if table}


def _rib(data: dict, t: Tenant, node: str) -> dict:
    routes = {}
    for prefix, paths in data["routes"].items():
        rows = []
        for path in paths:
            hop, = path["nexthops"]
            rows.append([path["peerId"], hop["ip"], path.get("valid") is True])
        routes[prefix] = sorted(rows)
    found = (len(routes), sum(map(len, routes.values())))
    counts = data["totalRoutes"], data["totalPaths"]
    if any(type(value) is not int for value in counts) or counts != found:
        raise ValueError(f"totalRoutes {data['totalRoutes']} and totalPaths {data['totalPaths']} disagree with "
                         f"{found[0]} routes and {found[1]} paths")
    return {"vrf": data["vrfName"], "router_id": data["routerId"], "routes": routes}


def _table(routes: list, keep: Callable[[dict], bool] = lambda route: True) -> dict:
    found = {}
    for route in routes:
        dst = route["dst"] if route["dst"] == "default" or "/" in route["dst"] else f"{route['dst']}/32"
        if not keep(route):
            continue
        if dst in found:
            raise ValueError(f"two routes to {dst}")
        found[dst] = [route.get("type", "unicast"), route.get("protocol"), route.get("dev"), route.get("gateway")]
    return found


def _advertised(data: dict, t: Tenant, node: str) -> list[str]:
    routes = data["advertisedRoutes"]
    if data["totalPrefixCounter"] != len(routes):
        raise ValueError(f"totalPrefixCounter {data['totalPrefixCounter']} disagrees with {len(routes)} routes")
    return sorted(routes)


def _blocks(text: str) -> dict[tuple[str, ...], list[str]]:
    blocks: dict[tuple[str, ...], list[str]] = {}
    scope: tuple[str, ...] = ()
    for raw in text.splitlines():
        line = raw.strip()
        if line in ("", "!"):
            continue
        if not raw.startswith(" "):
            scope = (line,)
        elif line.startswith("address-family "):
            scope = (scope[0], line)
        elif line == "exit-address-family":
            scope = scope[:1]
        else:
            blocks.setdefault(scope, []).append(line)
            continue
        blocks.setdefault(scope, [])
    return blocks


def _config(text: str, t: Tenant, node: str) -> dict:
    blocks = _blocks(text)
    ce = t.external is not None and node == t.external.ce
    asn = t.external.ce_asn if ce else {r.name: r.asn for r in t.routers()}[node]
    if (f"router bgp {asn}",) not in blocks:
        raise ValueError(f"no `router bgp {asn}` block")
    if ce:
        lines = blocks.get((f"router bgp {asn}", "address-family ipv4 unicast"), [])
        return {"origination": sorted(line for line in lines if line.split()[0] in ORIGINATION)}
    if t.external:
        return {}
    return {"vrf": blocks.get((f"vrf {t.vrf}",), []),
            "evpn": sorted(blocks.get((f"router bgp {asn} vrf {t.vrf}", "address-family l2vpn evpn"), []))}


PARSERS: dict[str, Callable[[object, Tenant, str], object]] = {
    "vrf": _vrf, "vni": _vni, "evpn": _evpn, "rib": _rib,
    "fib": lambda routes, t, node: _table(routes),
    "routes": lambda routes, t, node: _table(routes, lambda r: r.get("protocol") == "bgp" or r["dst"] == "default"),
    "sessions": lambda data, t, node: {peer: info["state"] for peer, info in data["peers"].items()},
    "advertised": _advertised, "config": _config,
}


def commands_for(view: View, t: Tenant) -> dict[str, dict[str, tuple[str, ...]]]:
    return {node: {layer: command(layer, t, node) for layer in layers} for node, layers in view.items()}


def observe(raw: dict[str, dict[str, str | RuntimeError]], t: Tenant,
            commands: dict[str, dict[str, tuple[str, ...]]]) -> View:
    for layers in raw.values():
        for out in layers.values():
            if isinstance(out, RuntimeError):
                raise out
    view: View = {}
    for node, layers in raw.items():
        for layer, out in layers.items():
            try:
                data = out if layer == "config" else json.loads(out)
                view.setdefault(node, {})[layer] = PARSERS[layer](data, t, node)
            except SHAPE_ERRORS as exc:
                argv = commands[node][layer]
                raise ValueError(f"{node} `{' '.join(argv[2:] if argv[0] == 'vtysh' else argv)}`: "
                                 f"{type(exc).__name__}: {exc}") from exc
    return view


def check_state(lab: FaultRun, t: Tenant, phase: Phase, deadline: float | None = None) -> bool:
    check_id = f"fault.state.{phase}"
    nodes = ",".join(r.name for r in t.routers()) + (f",{t.external.ce}" if t.external else "")
    folder = lab.dir / check_id
    try:
        folder.mkdir()
    except FileExistsError:
        return lab.add(check_id, False, nodes, "one measurement of each phase per fault run",
                       {"error": f"{lab.rel(check_id)} already exists"}, evidence=lab.rel(check_id))
    expected = expect(t, phase)
    commands = commands_for(expected, t)
    _write(folder / "expected.json", expected)
    last: dict = {}

    def look() -> dict:
        last.clear()
        last["raw"] = fetch(lab.run, commands)
        last["view"] = observe(last["raw"], t, commands)
        mismatch = diff(expected, last["view"])
        if phase == "after":
            mismatch |= _drift(lab, last["raw"], commands, list(commands))
        return {"view": lab.rel(f"{check_id}/observed.json"), "mismatch": mismatch}

    passed = lab.poll_check(check_id, nodes, {"view": lab.rel(f"{check_id}/expected.json"), "mismatch": {}}, look,
                            ok=lambda seen: seen.get("mismatch") == {}, deadline=deadline)
    _save_raw(folder, last.get("raw", {}), commands)
    _write(folder / "observed.json", last.get("view"))
    return passed
