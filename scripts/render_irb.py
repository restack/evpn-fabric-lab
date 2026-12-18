from __future__ import annotations

import itertools
import re
from collections import Counter
from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Any

from scripts.render import (
    ACCESS,
    BRIDGE,
    FIELDS,
    MAC,
    RD_ASSIGNED_MAX,
    UNDERLAY,
    VXLAN,
    Fabric,
    Link,
    Router,
    _fields,
    _int,
    _ip,
    _links,
    _mapping,
    _text,
)

VRF = re.compile(r"[a-z][a-z0-9-]{0,14}")
DEVICE = re.compile(rf"lo|{BRIDGE}|{VXLAN}|(?:eth|vlan|gw)[0-9]+")
KERNEL_TABLES = (253, 254, 255)


@dataclass(frozen=True)
class Segment:
    vlan: int
    vni: int
    subnet: IPv4Network

    @property
    def gateway(self) -> IPv4Address:
        return self.subnet[1]


@dataclass(frozen=True)
class Plan:
    segments: dict[str, dict]
    contexts: dict[str, dict]
    nodes: dict[str, dict]
    manifest: dict


@dataclass(frozen=True)
class Irb:
    vrf: str
    table: int
    l3vni: int
    l3vlan: int
    rmacs: dict[str, str]
    anycast_mac: str
    segment: Segment
    host: str
    ip: IPv4Address
    border: Router
    ce: Router
    links: tuple[Link, ...]
    approved: IPv4Network
    rejected: IPv4Network
    border_mac: str
    ce_mac: str


def _mac(value: Any, where: str) -> str:
    mac = _text(value, where, MAC)
    if int(mac[:2], 16) & 3 != 2:
        raise ValueError(f"{where}: {mac} must be a locally administered unicast MAC")
    return mac


def _reserved(data: dict, name: Any, where: str, vtep: bool) -> Router:
    nodes = data["reserved"]["nodes"]
    if not isinstance(name, str) or name not in nodes:
        raise ValueError(f"{where}: {name!r} is not a reserved node")
    if ("vtep" in nodes[name]) != vtep:
        raise ValueError(f"{where}: {name} {'needs' if vtep else 'must not have'} a reserved VTEP")
    values = {key: FIELDS[key](value, f"reserved.nodes.{name}.{key}") for key, value in nodes[name].items()}
    return Router(name, "leaf" if vtep else "ce", **values)


def _prefix(value: Any, where: str) -> IPv4Network:
    prefix = _ip(value, where, IPv4Network)
    if prefix.is_multicast or prefix.is_loopback or prefix.is_link_local or prefix.is_reserved:
        raise ValueError(f"{where}: {prefix} is not a routable unicast prefix")
    return prefix


def _vrf(value: Any, where: str) -> tuple[str, int, int, int]:
    vrf = _fields(value, where, ("name", "table", "l3vni", "l3vlan"))
    name = _text(vrf["name"], f"{where}.name", VRF)
    if name == "all":
        raise ValueError(f"{where}.name: FRR reserves 'all' for queries across VRFs")
    if name == "default" or DEVICE.fullmatch(name):
        raise ValueError(f"{where}.name: {name} names the default VRF or a device")
    table = _int(vrf["table"], f"{where}.table", 1, 4294967295)
    if table in KERNEL_TABLES:
        raise ValueError(f"{where}.table: {table} is a kernel routing table")
    l3vni = _int(vrf["l3vni"], f"{where}.l3vni", 1, RD_ASSIGNED_MAX)
    l3vlan = _int(vrf["l3vlan"], f"{where}.l3vlan", 1, 4094)
    return name, table, l3vni, l3vlan


def parse(data: dict, fabric: Fabric) -> Irb:
    top = _fields(data.get("irb"), "irb", ("vrf", "rmac", "anycast_mac", "segment", "links", "external"))
    name, table, l3vni, l3vlan = _vrf(top["vrf"], "irb.vrf")

    spec = _fields(top["segment"], "irb.segment", ("vlan", "vni", "subnet", "host", "ip"))
    segment = Segment(
        _int(spec["vlan"], "irb.segment.vlan", 1, 4094),
        _int(spec["vni"], "irb.segment.vni", 1, RD_ASSIGNED_MAX),
        _ip(spec["subnet"], "irb.segment.subnet", IPv4Network),
    )
    if segment.subnet.prefixlen > 30:
        raise ValueError(f"irb.segment.subnet: {segment.subnet} needs room for the gateway and host")
    for where, value, taken in (
        ("irb.segment.vlan", segment.vlan, {fabric.vlan}),
        ("irb.vrf.l3vlan", l3vlan, {fabric.vlan, segment.vlan}),
        ("irb.segment.vni", segment.vni, {fabric.vni}),
        ("irb.vrf.l3vni", l3vni, {fabric.vni, segment.vni}),
    ):
        if value in taken:
            raise ValueError(f"{where}: {value} is already used by another segment")
    hosts = [node for node in fabric.nodes.values() if node.role == "host"]
    host = spec["host"]
    leaf, destination = ACCESS[1]
    if host != destination:
        raise ValueError(f"irb.segment.host: expected {destination} on {leaf}, got {host!r}")
    ip = _ip(spec["ip"], "irb.segment.ip")
    if ip not in segment.subnet or ip in (segment.subnet.network_address, segment.subnet.broadcast_address, segment.gateway):
        raise ValueError(f"irb.segment.ip: {ip} is not a usable host address of {segment.subnet} besides its gateway")
    base_gateway = Segment(fabric.vlan, fabric.vni, fabric.subnet).gateway
    for node in hosts:
        if node.ip == base_gateway:
            raise ValueError(f"nodes.{node.name}.ip: {node.ip} is the gateway of segment.subnet")

    external = _fields(top["external"], "irb.external", ("border", "ce", "approved", "rejected", "border_mac", "ce_mac"))
    border = _reserved(data, external["border"], "irb.external.border", vtep=True)
    ce = _reserved(data, external["ce"], "irb.external.ce", vtep=False)
    routers = [node for node in fabric.nodes.values() if node.role in UNDERLAY]
    taken = {router.asn for router in routers} | {fabric.overlay_asn}
    for router, others in ((border, taken), (ce, taken | {border.asn})):
        if router.asn in others:
            raise ValueError(f"reserved.nodes.{router.name}.asn: {router.asn} must differ from the fabric, overlay and border ASNs")

    vteps = [router.name for router in routers if router.vtep] + [border.name]
    rmacs = {key: _mac(value, f"irb.rmac.{key}") for key, value in _mapping(top["rmac"], "irb.rmac").items()}
    if set(rmacs) != set(vteps):
        raise ValueError(f"irb.rmac: expected one router MAC for each of {vteps}, got {list(rmacs)}")
    anycast_mac = _mac(top["anycast_mac"], "irb.anycast_mac")
    border_mac = _mac(external["border_mac"], "irb.external.border_mac")
    ce_mac = _mac(external["ce_mac"], "irb.external.ce_mac")
    macs = [(f"nodes.{node.name}.mac", node.mac) for node in hosts] + [(f"irb.rmac.{key}", value) for key, value in rmacs.items()]
    macs += [("irb.anycast_mac", anycast_mac), ("irb.external.border_mac", border_mac), ("irb.external.ce_mac", ce_mac)]
    for (first, a), (second, b) in itertools.combinations(macs, 2):
        if a == b:
            raise ValueError(f"{second}: {b} is already {first}")

    links = _links(top["links"], {**fabric.nodes, border.name: border, ce.name: ce}, data["mtu"]["fabric"], fabric.access_mtu, "irb.links")
    spines = [router.name for router in routers if router.role == "spine"]
    if Counter((link.a, link.b) for link in links) != Counter([(spine, border.name) for spine in spines] + [(border.name, ce.name)]):
        raise ValueError(f"irb.links: expected one link from each spine to {border.name} and one from {border.name} to {ce.name}")
    used = {(link.a, link.a_if) for link in fabric.links} | {(link.b, link.b_if) for link in fabric.links}
    reserved = [IPv4Network(subnet) for subnet in data["reserved"]["subnets"]]
    for index, link in enumerate(links):
        for end, port in (("a", (link.a, link.a_if)), ("b", (link.b, link.b_if))):
            if port in used:
                raise ValueError(f"irb.links[{index}].{end}_if: {port[0]} {port[1]} is already used in links")
        if link.subnet not in reserved:
            raise ValueError(f"irb.links[{index}].subnet: {link.subnet} is not one of reserved.subnets")
        if link.subnet in [other.subnet for other in links[:index]]:
            raise ValueError(f"irb.links[{index}].subnet: {link.subnet} is used twice")

    approved = _prefix(external["approved"], "irb.external.approved")
    rejected = _prefix(external["rejected"], "irb.external.rejected")
    claims = [("segment.subnet", fabric.subnet)]
    claims += [(f"nodes.{router.name} loopback", IPv4Network(ip)) for router in routers for ip in router.loopbacks]
    claims += [(f"nodes.{node} loopback", IPv4Network(spec[key]))
               for node, spec in data["reserved"]["nodes"].items() for key in ("router_id", "vtep") if key in spec]
    claims += [(f"links[{index}].subnet", link.subnet) for index, link in enumerate(fabric.links) if link.subnet]
    claims += [(f"reserved.subnets[{index}]", subnet) for index, subnet in enumerate(reserved)]
    tenant = [("irb.segment.subnet", segment.subnet), ("irb.external.approved", approved), ("irb.external.rejected", rejected)]
    for index, (second, b) in enumerate(tenant):
        for first, a in claims + tenant[:index]:
            if a.overlaps(b):
                raise ValueError(f"{second}: {b} overlaps {first} {a}")

    return Irb(
        name, table, l3vni, l3vlan, rmacs, anycast_mac, segment, host, ip, border, ce, links, approved, rejected, border_mac, ce_mac
    )


def _handoff(fabric: Fabric, node: str, peer: Router, mac: str) -> dict:
    port = next(port for port in fabric.ports(node) if port.peer == peer.name)
    return {"port": port.name, "mac": mac, "address": f"{port.ip}/{port.prefixlen}", "peer": str(port.peer_ip), "peer_asn": peer.asn}


def plan(case: str, data: dict, fabric: Fabric) -> tuple[Fabric, Plan]:
    return build_plan(case, fabric, parse(data, fabric))


def build_plan(case: str, fabric: Fabric, irb: Irb) -> tuple[Fabric, Plan]:
    stretched = case == "stretched"
    access_links = [link for link in fabric.links if link.subnet is None]
    base = Segment(fabric.vlan, fabric.vni, fabric.subnet)
    nodes, links = dict(fabric.nodes), fabric.links
    if not stretched:
        nodes[irb.host] = replace(nodes[irb.host], ip=irb.ip)
    if case == "external":
        nodes |= {irb.border.name: irb.border, irb.ce.name: irb.ce}
        links += irb.links
    fabric = replace(fabric, nodes=nodes, links=links)

    l3 = {
        "vrf": irb.vrf,
        "table": irb.table,
        "l3vni": irb.l3vni,
        "l3vlan": irb.l3vlan,
        "l3svi": f"vlan{irb.l3vlan}",
        "l3rt": f"{fabric.overlay_asn}:{irb.l3vni}",
    }
    vteps = [node for node in nodes.values() if node.role == "leaf"]
    extras = {vtep.name: {"rmac": irb.rmacs[vtep.name], "l3rd": f"{vtep.router_id}:{irb.l3vni}"} for vtep in vteps}
    contexts = {vtep.name: {**l3, **extras[vtep.name], "access": None, "external": None} for vtep in vteps}
    access, segments = {}, {}
    for link in access_links:
        leaf, host = nodes[link.a], nodes[link.b]
        segment = irb.segment if not stretched and host.name == irb.host else base
        rt, svi = f"{fabric.overlay_asn}:{segment.vni}", f"vlan{segment.vlan}"
        access[leaf.name] = {
            "host": host.name,
            "vlan": segment.vlan,
            "vni": segment.vni,
            "rt": rt,
            "svi": svi,
            "subnet": str(segment.subnet),
            "gateway": str(segment.gateway),
            "gateway_mac": irb.anycast_mac if stretched else irb.rmacs[leaf.name],
            "gw_if": f"gw{segment.vlan}" if stretched else svi,
        }
        segments[leaf.name] = {"vlan": segment.vlan, "vni": segment.vni, "rt": rt, "rd": f"{leaf.router_id}:{segment.vni}"}
        contexts[leaf.name]["access"] = {**access[leaf.name], "address": f"{segment.gateway}/{segment.subnet.prefixlen}"}
        contexts[host.name] = {"address": f"{host.ip}/{segment.subnet.prefixlen}", "gateway": str(segment.gateway)}

    manifest = {"case": case, **l3, "access": access, "external": None}
    if case == "external":
        _, source = ACCESS[0]
        returned = f"{nodes[source].ip}/32"
        targets = [IPv4Interface((next(iter(net.hosts())), net.prefixlen)) for net in (irb.approved, irb.rejected)]
        manifest["external"] = {
            "border": irb.border.name,
            "ce": irb.ce.name,
            "approved": str(irb.approved),
            "rejected": str(irb.rejected),
            "approved_ip": str(targets[0].ip),
            "rejected_ip": str(targets[1].ip),
            "return_prefix": returned,
            "border_mac": irb.border_mac,
            "ce_mac": irb.ce_mac,
        }
        contexts[irb.border.name]["external"] = {
            **_handoff(fabric, irb.border.name, irb.ce, irb.border_mac),
            "approved": str(irb.approved),
            "return": returned,
        }
        contexts[irb.ce.name] = {
            **_handoff(fabric, irb.ce.name, irb.border, irb.ce_mac),
            "prefixes": [str(irb.approved), str(irb.rejected)],
            "targets": [str(address) for address in targets],
            "return": returned,
        }
    return fabric, Plan(segments, contexts, extras, manifest)
