from __future__ import annotations

import itertools
import re
from collections import Counter
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import Any

from scripts.render import (
    BRIDGE,
    FIELDS,
    MAC,
    RD_ASSIGNED_MAX,
    VXLAN,
    Fabric,
    Host,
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
        return next(self.subnet.hosts())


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


def parse(data: dict, fabric: Fabric) -> Irb:
    top = _fields(data.get("irb"), "irb", ("vrf", "rmac", "anycast_mac", "segment", "links", "external"))
    vrf = _fields(top["vrf"], "irb.vrf", ("name", "table", "l3vni", "l3vlan"))
    name = _text(vrf["name"], "irb.vrf.name", VRF)
    if name == "default" or DEVICE.fullmatch(name):
        raise ValueError(f"irb.vrf.name: {name} names the default VRF or a device")
    table = _int(vrf["table"], "irb.vrf.table", 1, 4294967295)
    if table in KERNEL_TABLES:
        raise ValueError(f"irb.vrf.table: {table} is a kernel routing table")
    l3vni = _int(vrf["l3vni"], "irb.vrf.l3vni", 1, RD_ASSIGNED_MAX)
    l3vlan = _int(vrf["l3vlan"], "irb.vrf.l3vlan", 1, 4094)

    spec = _fields(top["segment"], "irb.segment", ("vlan", "vni", "subnet", "host", "ip"))
    segment = Segment(
        _int(spec["vlan"], "irb.segment.vlan", 1, 4094),
        _int(spec["vni"], "irb.segment.vni", 1, RD_ASSIGNED_MAX),
        _ip(spec["subnet"], "irb.segment.subnet", IPv4Network),
    )
    for where, value, taken in (
        ("irb.segment.vlan", segment.vlan, {fabric.vlan}),
        ("irb.vrf.l3vlan", l3vlan, {fabric.vlan, segment.vlan}),
        ("irb.segment.vni", segment.vni, {fabric.vni}),
        ("irb.vrf.l3vni", l3vni, {fabric.vni, segment.vni}),
    ):
        if value in taken:
            raise ValueError(f"{where}: {value} is already used by another segment")
    hosts = [node for node in fabric.nodes.values() if isinstance(node, Host)]
    host = spec["host"]
    if host not in [node.name for node in hosts]:
        raise ValueError(f"irb.segment.host: expected one of the hosts, got {host!r}")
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
    routers = [node for node in fabric.nodes.values() if isinstance(node, Router)]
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
    claims += [(f"nodes.{router.name} loopback", IPv4Network(ip)) for router in routers + [border, ce] for ip in router.loopbacks]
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
