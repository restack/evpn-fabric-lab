from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace

from scripts import render_irb
from scripts.render import ACCESS, MAC, RD_ASSIGNED_MAX, Fabric, Host, Link, _fields, _int, _links, _text
from scripts.render_irb import Irb, Plan, _mac, _vrf

HOSTS = ("hostc", "hostd")
ATTACHMENTS = tuple((leaf, host) for (leaf, _), host in zip(ACCESS, HOSTS))


@dataclass(frozen=True)
class Tenancy:
    vrf: str
    table: int
    l3vni: int
    l3vlan: int
    anycast_mac: str
    gateway_mac: dict[str, str]
    segments: dict[str, dict[str, int]]
    hosts: dict[str, str]
    links: tuple[Link, ...]


def parse(data: dict, fabric: Fabric, irb: Irb) -> Tenancy:
    top = _fields(data.get("tenancy"), "tenancy", ("vrf", "anycast_mac", "gateway_mac", "segments", "hosts", "links"))
    name, table, l3vni, l3vlan = _vrf(top["vrf"], "tenancy.vrf")
    for key, value, taken in (("name", name, irb.vrf), ("table", table, irb.table)):
        if value == taken:
            raise ValueError(f"tenancy.vrf.{key}: {value} is already used by irb.vrf")

    segments = {}
    taken = {"vlan": {fabric.vlan, irb.segment.vlan, irb.l3vlan}, "vni": {fabric.vni, irb.segment.vni, irb.l3vni}}
    for key, value in (("vlan", l3vlan), ("vni", l3vni)):
        if value in taken[key]:
            raise ValueError(f"tenancy.vrf.l3{key}: {value} is already used")
        taken[key].add(value)
    specs = _fields(top["segments"], "tenancy.segments", HOSTS)
    for host in HOSTS:
        where = f"tenancy.segments.{host}"
        spec = _fields(specs[host], where, ("vlan", "vni"))
        segments[host] = {}
        for key, high in (("vlan", 4094), ("vni", RD_ASSIGNED_MAX)):
            value = _int(spec[key], f"{where}.{key}", 1, high)
            if value in taken[key]:
                raise ValueError(f"{where}.{key}: {value} is already used by an active or reserved segment")
            taken[key].add(value)
            segments[host][key] = value

    hosts = {}
    specs = _fields(top["hosts"], "tenancy.hosts", HOSTS)
    for host in HOSTS:
        where = f"tenancy.hosts.{host}"
        if host in data["reserved"]["nodes"]:
            raise ValueError(f"{where}: {host} is already a reserved node")
        spec = _fields(specs[host], where, ("mac",))
        mac = _text(spec["mac"], f"{where}.mac", MAC)
        if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            raise ValueError(f"{where}.mac: {mac} must be a nonzero unicast MAC")
        hosts[host] = mac
    anycast_mac = _mac(top["anycast_mac"], "tenancy.anycast_mac")
    specs = _fields(top["gateway_mac"], "tenancy.gateway_mac", tuple(leaf for leaf, _ in ACCESS))
    gateway_mac = {leaf: _mac(mac, f"tenancy.gateway_mac.{leaf}") for leaf, mac in specs.items()}
    macs = {node.mac: f"nodes.{node.name}.mac" for node in fabric.nodes.values() if isinstance(node, Host)}
    macs |= {mac: f"irb.rmac.{leaf}" for leaf, mac in irb.rmacs.items()}
    macs |= {irb.anycast_mac: "irb.anycast_mac", irb.border_mac: "irb.external.border_mac", irb.ce_mac: "irb.external.ce_mac"}
    for where, mac in (
        [(f"tenancy.hosts.{host}.mac", mac) for host, mac in hosts.items()]
        + [("tenancy.anycast_mac", anycast_mac)]
        + [(f"tenancy.gateway_mac.{leaf}", mac) for leaf, mac in gateway_mac.items()]
    ):
        if mac in macs:
            raise ValueError(f"{where}: {mac} is already {macs[mac]}")
        macs[mac] = where

    nodes = fabric.nodes | {host: Host(host, fabric.nodes[source].ip, hosts[host]) for (_, source), host in zip(ACCESS, HOSTS)}
    links = _links(top["links"], nodes, data["mtu"]["fabric"], fabric.access_mtu, "tenancy.links")
    if Counter((link.a, link.b) for link in links) != Counter(ATTACHMENTS):
        raise ValueError(f"tenancy.links: expected exactly the attachments {ATTACHMENTS}")
    used = {(node, port) for link in fabric.links + irb.links for node, port in ((link.a, link.a_if), (link.b, link.b_if))}
    for link in links:
        for node, port in ((link.a, link.a_if), (link.b, link.b_if)):
            if (node, port) in used:
                raise ValueError(f"tenancy.links: {node} {port} is already used")
    return Tenancy(name, table, l3vni, l3vlan, anycast_mac, gateway_mac, segments, hosts, links)


def plan(case: str, data: dict, fabric: Fabric) -> tuple[Fabric, Plan]:
    irb = render_irb.parse(data, fabric)
    tenancy = parse(data, fabric, irb)
    fabric, base = render_irb.build_plan(case, fabric, irb)
    return build_plan(case, fabric, base, tenancy)


def build_plan(case: str, fabric: Fabric, base: Plan, tenancy: Tenancy) -> tuple[Fabric, Plan]:
    nodes = fabric.nodes | {
        host: Host(host, fabric.nodes[source].ip, tenancy.hosts[host])
        for (_, source), host in zip(ACCESS, HOSTS)
    }
    fabric = replace(fabric, nodes=nodes, links=fabric.links + tenancy.links)
    tenants = [
        {key: value for key, value in base.manifest.items() if key not in ("case", "external", "access")},
        {
            "vrf": tenancy.vrf,
            "table": tenancy.table,
            "l3vni": tenancy.l3vni,
            "l3vlan": tenancy.l3vlan,
            "l3svi": f"vlan{tenancy.l3vlan}",
            "l3rt": f"{fabric.overlay_asn}:{tenancy.l3vni}",
        },
    ]
    extras = {leaf: {"rmac": base.nodes[leaf]["rmac"]} for leaf, _ in ACCESS}
    contexts = {leaf: {**node, "tenants": []} for leaf, node in extras.items()}
    for index, (tenant, pattern) in enumerate(zip(tenants, ("aa", "cc"))):
        tenant.update(access={}, pattern=pattern, l3rds={})
        for position, (leaf, source) in enumerate(ACCESS):
            host = HOSTS[position] if index else source
            segment = base.segments[leaf]
            gateway_mac = base.manifest["access"][leaf]["gateway_mac"]
            if index:
                segment = tenancy.segments[HOSTS[0] if case == "stretched" else host]
                gateway_mac = tenancy.anycast_mac if case == "stretched" else tenancy.gateway_mac[leaf]
            vlan, vni = segment["vlan"], segment["vni"]
            link = next(link for link in fabric.links if link.b == host)
            svi = f"vlan{vlan}"
            access = {
                **base.manifest["access"][leaf],
                "host": host,
                "vlan": vlan,
                "vni": vni,
                "rt": f"{fabric.overlay_asn}:{vni}",
                "svi": svi,
                "gateway_mac": gateway_mac,
                "gw_if": f"gw{vlan}" if case == "stretched" else svi,
                "rd": f"{nodes[leaf].router_id}:{vni}",
                "port": link.a_if,
                "host_if": link.b_if,
            }
            tenant["access"][leaf] = access
            tenant["l3rds"][leaf] = f"{nodes[leaf].router_id}:{tenant['l3vni']}"
            contexts[leaf]["tenants"].append({
                **tenant,
                "rmac": extras[leaf]["rmac"],
                "l3rd": tenant["l3rds"][leaf],
                "access": {**access, "address": base.contexts[leaf]["access"]["address"]},
                "external": None,
            })
            contexts[host] = base.contexts[source]
    return fabric, Plan({}, contexts, extras, {"case": case, "tenants": tenants})
