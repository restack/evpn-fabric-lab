"""Lab 07 isolation, import policy and CE origination faults."""

from __future__ import annotations

import re
from functools import cache
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING

from scripts import convergence_fabric as fabric
from scripts import fault_irb, fault_parse
from scripts import verify_ce as ce
from scripts import verify_irb_routes as irb
from scripts import verify_tenants_routes as routes
from scripts.convergence import link, validate
from scripts.verify_overlay import _fdb
from scripts.verify_underlay import fabric_links, node_links

if TYPE_CHECKING:
    from scripts.fault import Action

VTEP, RT, CE = "vtep-down", "l3rt-mismatch", "type5-withdraw"
SPINES = ("spine1", "spine2")


def _scope(m, scenario, spine):
    validate(m)
    if scenario not in (VTEP, RT, CE) or spine not in SPINES:
        raise ValueError(f"Invalid routing fault or spine: {scenario}, {spine}")
    handoff = link(m, "border1", "ce1")
    for side in ("a_ip", "b_ip"):
        IPv4Address(handoff.get(side))
    if type(m["irb"]["l3vni"]) is not int or not 0 < m["irb"]["l3vni"] < 2**24:
        raise ValueError("Invalid tenant L3VNI")
    for asn in (m["evpn"]["asn"], m["nodes"]["leaf1"].get("asn"), m["nodes"]["ce1"].get("asn")):
        if type(asn) is not int or not 0 < asn <= 0xFFFFFFFF:
            raise ValueError(f"Invalid ASN: {asn!r}")


def actions(m: dict, scenario: str, spine: str) -> list[Action]:
    from scripts.fault import Action, cut_spine_link, undo, vtyconf

    _scope(m, scenario, spine)
    if scenario == VTEP:
        cuts = []
        for rr in SPINES:
            port = link(m, rr, "leaf2").get("a_if")
            if (not isinstance(port, str) or not re.fullmatch(r"eth[1-9][0-9]*", port)
                    or sum(row.interface == port for row in node_links(m, rr)) != 1):
                raise ValueError(f"Invalid or shared {rr} port: {port!r}")
            cuts.append(cut_spine_link(rr, port))
        return cuts

    tenant = m["irb"]
    if scenario == RT:
        node = "leaf1"
        scope = (f"router bgp {m['nodes'][node]['asn']} vrf {tenant['vrf']}", "address-family l2vpn evpn")
        lines = [f"route-target import {m['convergence']['bad_rt']}", f"no route-target import {tenant['l3rt']}"]
    else:
        node = tenant["external"]["ce"]
        scope = (f"router bgp {m['nodes'][node]['asn']}", "address-family ipv4 unicast")
        lines = [f"no network {IPv4Network(tenant['external']['approved'])}"]
    return [Action(node, vtyconf(*scope, line), vtyconf(*scope, undo(line))) for line in lines]


class _Phase:
    """Collect existing verifier probes once, without their polling or pass/fail bookkeeping."""

    def __init__(self, session):
        self.manifest = session.manifest
        self.vtysh = cache(session.vtysh)
        self.iproute_json = cache(session.iproute_json)
        self.expected, self.observed = {}, {}

    def add(self, node, key, expected, observed):
        self.expected.setdefault(node, {})[key] = expected
        self.observed.setdefault(node, {})[key] = observed
        return expected

    def check(self, key, node, expected, probe):
        return self.add(node, key, expected, probe()[1])


def _leaf(p, node, fault):
    m = p.manifest
    bgp = routes.vrf_bgp(p, node)
    fib = routes._vrf_fib(p, node)
    kernel = routes._vrf_kernel(p, node)
    fdb = routes._rmac_fdb(p, node)
    if node == "leaf1":
        expected = sorted([t["vrf"], t["l3vni"], "Up", t["l3svi"], m["evpn"]["vxlan"]]
                          for t in m["tenancy"]["tenants"])
        bindings = p.vtysh(node, "show vrf vni json")["vrfs"]
        p.add(node, "bindings", expected,
              sorted([r["vrf"], r["vni"], r["state"], r["sviIntf"], r["vxlanIntf"]] for r in bindings))
    for tenant in m["tenancy"]["tenants"]:
        vrf = tenant["vrf"]
        for prefix, origin in routes._imports(m, node, tenant).items():
            if ((fault == VTEP and origin == "leaf2") or (fault == CE and origin == "border1")
                    or (fault == RT and node == "leaf1" and vrf == m["irb"]["vrf"])):
                del bgp[vrf]["rib"][prefix], bgp[vrf]["paths"][prefix], fib[vrf][prefix], kernel[vrf][prefix]
                del fdb[vrf][m["nodes"][origin]["rmac"]]


def _handoff(p, fault):
    ext = ce._handoff(p.manifest)
    border, peer = ext.border, ext.ce
    ce._session(p, border, peer, ext.vrf)
    ce._session(p, peer, border, "default")
    offered = [ext.rejected] if fault == CE else sorted([ext.approved, ext.rejected])
    sent = p.vtysh(peer.node, f"show bgp ipv4 unicast neighbors {border.ip} advertised-routes json")
    irb._counted(sent, {"totalPrefixCounter": len(sent["advertisedRoutes"])}, "CE advertisements")
    p.add(peer.node, "advertised", offered, sorted(sent["advertisedRoutes"]))
    received = p.vtysh(border.node, f"show bgp vrf {ext.vrf} ipv4 unicast neighbors {peer.ip} received-routes json")
    irb._counted(received, {"totalPrefixCounter": len(received["receivedRoutes"]), "filteredPrefixCounter": 1}, "CE offers")
    p.add(border.node, "received", {net: [peer.ip, str(peer.asn)] for net in offered},
          {net: [row["nextHop"], row["path"]] for net, row in received["receivedRoutes"].items()})

    table = p.vtysh(peer.node, "show bgp ipv4 unicast json")["routes"]
    local = [{"peer": ce.LOCAL, "nexthops": ["0.0.0.0"], "path": "", "valid": True, "bestpath": True}]
    expected = {net: local for net in offered}
    expected[ext.return_prefix] = [{"peer": border.ip, "nexthops": [border.ip], "path": str(border.asn),
                                    "valid": True, "bestpath": True}]
    p.add(peer.node, "bgp", expected, {net: [ce._path(path) for path in paths] for net, paths in table.items()})
    p.add(peer.node, "kernel", {ext.return_prefix: ["unicast", "bgp", peer.interface, border.ip]},
          fault_irb._table(p.iproute_json(peer.node, "ip", "route", "show"), lambda r: r.get("protocol") != "kernel"))

    imports = irb._imports(p.manifest, border.node)
    lost = {VTEP: "leaf2", CE: peer.node}.get(fault)
    remaining = {net: path for net, path in imports.items() if path.origin != lost}
    for check in (irb._vrf_bgp, irb._vrf_fib, irb._vrf_kernel, irb._l3_fdb):
        check(p, border.node, remaining)


def _underlay(p, node, down):
    m = p.manifest
    links = fabric_links(m, node)
    bgp = p.vtysh(node, "show bgp ipv4 unicast json")
    table = bgp["routes"]
    irb._counted(bgp, {"totalRoutes": len(table), "totalPaths": sum(map(len, table.values()))}, "underlay")
    kernel = p.iproute_json(node, "ip", "route", "show")
    anchor = "border1" if node == "leaf1" else "leaf1"
    for remote in ("leaf2", anchor):
        target = IPv4Address(m["nodes"][remote]["vtep"])
        wanted = [] if remote in down else links
        paths = table.get(f"{target}/32", [])
        p.add(node, f"{remote}.bgp", sorted([row.peer_ip, True] for row in wanted),
              sorted([path["peerId"], path["valid"]] for path in paths))
        matches = [r for r in kernel if r["dst"] == "default" or target in IPv4Network(r["dst"])]
        hops = sorted([row.peer_ip, row.interface] for row in wanted)
        p.add(node, f"{remote}.kernel", [[str(target), "bgp", hops]] if wanted else [],
              [[r["dst"], r["protocol"], fault_parse.kernel_nexthops([r], [])] for r in matches])


def _isolation(p, down):
    m = p.manifest
    domains = list(routes._domains(m))
    withdrawn = [domain.access[leaf]["rd"] for domain in domains for leaf in down]
    for rr in SPINES:
        p.add(rr, "links", *fabric._links(p, rr, down, False))
    for node in (*SPINES, "leaf1", "border1", "leaf2"):
        lost = down if node in SPINES else set()
        if node in down:
            lost = set(SPINES)
        p.add(node, "ipv4", *fabric._peers(p, node, "ipv4 unicast", lost))
        p.add(node, "evpn", *fabric._peers(p, node, "l2vpn evpn", lost))
        if node != "leaf2":
            for check in (routes._type2, routes._imet):
                expected = check(p, node, domains)
                for rd in withdrawn:
                    del expected[rd]
    segment = m["convergence"]
    mac, vtep = m["nodes"]["hostf"]["mac"], m["nodes"]["leaf2"]["vtep"]
    entries = [] if down else routes._remote_fdb(m, mac, vtep, segment["vlan"], segment["vni"])
    for node in ("leaf1", "border1"):
        _underlay(p, node, down)
        flood = routes._flood(p, node, domains)
        if down:
            flood[:] = [row for row in flood if row["dst"] != vtep]
        rows = p.iproute_json(node, "bridge", "fdb", "show")
        p.add(node, "hostf", _fdb(entries, mac), _fdb(rows, mac))
        if down:
            p.add(node, "stale", [], [row for row in rows if row.get("dst") == vtep])


def _targets(p, fault):
    table = p.vtysh("leaf1", "show bgp l2vpn evpn vni json")
    for t in p.manifest["tenancy"]["tenants"]:
        target = t["l3rt"]
        changed = fault == RT and t["vrf"] == p.manifest["irb"]["vrf"]
        expected = {"type": "L3", "rd": t["l3rds"]["leaf1"], "exportRTs": [target],
                    "importRTs": [p.manifest["convergence"]["bad_rt"] if changed else target]}
        row = table[str(t["l3vni"])]
        p.add("leaf1", t["vrf"], expected, {k: row[k] for k in expected})


def measure(session, scenario: str, spine: str, phase: str, before: dict | None) -> tuple[dict, dict]:
    p = _Phase(session)
    _scope(p.manifest, scenario, spine)
    if phase not in ("before", "during", "after"):
        raise ValueError(f"Invalid phase: {phase}")
    fault = scenario if phase == "during" else None
    try:
        if scenario == VTEP:
            _isolation(p, {"leaf2"} if fault else set())
        else:
            for node in ("leaf1", "leaf2", "border1"):
                p.add(node, "evpn", *fabric._peers(p, node, "l2vpn evpn", set()))
            routes._type2(p, "leaf1", list(routes._domains(p.manifest)))
        if scenario == RT:
            _targets(p, fault)
        for node in ("leaf1", "border1", *SPINES, "leaf2"):
            if node == "leaf2" and fault == VTEP:
                continue
            if fault == CE:
                routes._type5(p, node)
            else:
                irb._type5_routes(p, node)
                routes._external_paths(p, node)
        _leaf(p, "leaf1", fault)
        if scenario != VTEP:
            _leaf(p, "leaf2", fault)
        _handoff(p, fault)
    except (LookupError, TypeError, AttributeError) as exc:
        raise ValueError(f"Malformed routing evidence for {scenario} {phase}: {exc}") from exc
    return p.expected, p.observed
