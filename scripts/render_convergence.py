from __future__ import annotations

from collections import Counter
from dataclasses import replace
from ipaddress import IPv4Network

from scripts import render_irb, render_tenants
from scripts.render import MAC, RD_ASSIGNED_MAX, Fabric, Host, _fields, _int, _ip, _links, _text
from scripts.render_irb import Irb, Plan, _prefix
from scripts.render_tenants import Tenancy

HOSTS = ("hoste", "hostf")


def _segment(top: dict, subnet: IPv4Network, fabric: Fabric, irb: Irb, tenancy: Tenancy) -> dict:
    vlans = {fabric.vlan, irb.segment.vlan, irb.l3vlan, tenancy.l3vlan}
    vnis = {fabric.vni, irb.segment.vni, irb.l3vni, tenancy.l3vni}
    for segment in tenancy.segments.values():
        vlans.add(segment["vlan"])
        vnis.add(segment["vni"])
    vlan = _int(top["vlan"], "convergence.vlan", 1, 4094)
    if vlan in vlans:
        raise ValueError(f"convergence.vlan: {vlan} is already used")
    for key in ("vni", "bad_vni", "bad_rt_suffix"):
        value = _int(top[key], f"convergence.{key}", 1, RD_ASSIGNED_MAX)
        if value in vnis:
            raise ValueError(f"convergence.{key}: {value} is already used")
        vnis.add(value)
    vni = top["vni"]
    bridge = _text(top["move_bridge"], "convergence.move_bridge", render_irb.VRF)
    if bridge in ("all", "default") or render_irb.DEVICE.fullmatch(bridge):
        raise ValueError(f"convergence.move_bridge: {bridge} is a reserved device name")
    return {
        "vlan": vlan,
        "vni": vni,
        "rt": f"{fabric.overlay_asn}:{vni}",
        "rds": {node.name: f"{node.router_id}:{vni}" for node in fabric.nodes.values() if node.role == "leaf"},
        "subnet": str(subnet),
        "move_bridge": bridge,
        "bad_vni": top["bad_vni"],
        "bad_rt": f"{fabric.overlay_asn}:{top['bad_rt_suffix']}",
    }


def _subnet(top: dict, reserved: dict, fabric: Fabric, irb: Irb) -> IPv4Network:
    subnet = _prefix(top["subnet"], "convergence.subnet")
    taken = [fabric.subnet, irb.segment.subnet, irb.approved, irb.rejected]
    taken.extend(link.subnet for link in fabric.links if link.subnet)
    taken.extend(IPv4Network(prefix) for prefix in reserved["subnets"])
    taken.extend(IPv4Network(ip) for node in fabric.nodes.values() if node.role != "host" for ip in node.loopbacks)
    taken.extend(IPv4Network(spec[key]) for spec in reserved["nodes"].values() for key in ("router_id", "vtep") if key in spec)
    for network in taken:
        if subnet.overlaps(network):
            raise ValueError(f"convergence.subnet: {subnet} overlaps {network}")

    return subnet


def _hosts(data: dict, subnet: IPv4Network, fabric: Fabric, irb: Irb, tenancy: Tenancy) -> dict[str, Host]:
    macs = {node.mac for node in fabric.nodes.values() if node.role == "host"}
    macs.update(irb.rmacs.values())
    macs.update(tenancy.gateway_mac.values())
    macs.update((irb.anycast_mac, irb.border_mac, irb.ce_mac, tenancy.anycast_mac))
    specs = _fields(data["convergence"]["hosts"], "convergence.hosts", HOSTS)
    hosts = {}
    unavailable = {subnet.network_address, subnet.broadcast_address}
    for name in HOSTS:
        where = f"convergence.hosts.{name}"
        if name in data["reserved"]["nodes"]:
            raise ValueError(f"{where}: already a reserved node")
        spec = _fields(specs[name], where, ("ip", "mac"))
        ip = _ip(spec["ip"], f"{where}.ip")
        if ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
            raise ValueError(f"{where}.ip: {ip} is not a routable unicast address")
        if ip not in subnet or ip in unavailable:
            raise ValueError(f"{where}.ip: {ip} must be a unique usable address of {subnet}")
        mac = _text(spec["mac"], f"{where}.mac", MAC)
        if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00" or mac in macs:
            raise ValueError(f"{where}.mac: {mac} must be a unique nonzero unicast MAC")
        hosts[name] = Host(name, ip, mac)
        unavailable.add(ip)
        macs.add(mac)
    return hosts


def plan(data: dict, fabric: Fabric) -> tuple[Fabric, Plan]:
    irb = render_irb.parse(data, fabric)
    if (irb.border.name, irb.ce.name) != ("border1", "ce1"):
        raise ValueError("convergence requires border1 and ce1")
    tenancy = render_tenants.parse(data, fabric, irb)
    fabric, external = render_irb.build_plan("external", fabric, irb)
    fabric, routed = render_tenants.build_plan("routed", fabric, external, tenancy)
    required = ("vlan", "vni", "subnet", "move_bridge", "bad_vni", "bad_rt_suffix", "hosts", "links")
    top = _fields(data.get("convergence"), "convergence", required)
    subnet = _subnet(top, data["reserved"], fabric, irb)
    segment = _segment(top, subnet, fabric, irb, tenancy)
    hosts = _hosts(data, subnet, fabric, irb, tenancy)
    nodes = fabric.nodes | hosts
    links = _links(top["links"], nodes, data["mtu"]["fabric"], fabric.access_mtu, "convergence.links")
    border = irb.border.name
    expected = [("leaf1", "hoste"), ("leaf2", "hostf"), (border, "hostf")]
    if Counter((link.a, link.b) for link in links) != Counter(expected):
        raise ValueError(f"convergence.links: expected exactly the attachments {expected}")

    contexts = external.contexts | routed.contexts
    contexts[border] = {"rmac": irb.rmacs[border], "tenants": [external.contexts[border]]}
    for link in links:
        if any(port.name == link.a_if for port in fabric.ports(link.a)):
            raise ValueError(f"convergence.links: {link.a} {link.a_if} is already used")
        contexts[link.a]["move"] = {**segment, "rd": segment["rds"][link.a], "port": link.a_if}
    fabric = replace(fabric, nodes=nodes, links=fabric.links + links)
    for host in hosts.values():
        contexts[host.name] = {"address": f"{host.ip}/{subnet.prefixlen}", "gateway": None}
    contexts["hostf"].update(
        move_bridge=segment["move_bridge"],
        mtu=fabric.access_mtu,
        members=[port.name for port in fabric.ports("hostf")],
        active=next(link.b_if for link in links if link.a == "leaf2"),
    )
    manifest = {"irb": external.manifest, "tenancy": routed.manifest, "convergence": segment}
    return fabric, Plan(external.segments, contexts, external.nodes, manifest)
