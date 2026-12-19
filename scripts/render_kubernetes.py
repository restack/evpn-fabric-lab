from __future__ import annotations

from dataclasses import asdict, dataclass, fields, replace
from ipaddress import IPv4Address, IPv4Network

from scripts import render_irb, render_tenants
from scripts.render import ACCESS, IFACE, Fabric, Host, Link, _fields, _int, _ip, _text
from scripts.render_irb import Irb, Plan, _mac
from scripts.render_tenants import Tenancy


@dataclass(frozen=True)
class Kubernetes:
    pod_cidr: IPv4Network
    service_cidr: IPv4Network
    vip: IPv4Address
    rejected_vip: IPv4Address
    worker_asn: int
    worker_if: str
    interconnect: IPv4Network
    port: int

    def manifest(self) -> dict:
        return {key: value if isinstance(value, int) else str(value) for key, value in asdict(self).items()}


def parse(data: dict, fabric: Fabric, irb: Irb) -> Kubernetes:
    required = tuple(field.name for field in fields(Kubernetes))
    top = _fields(data.get("kubernetes"), "kubernetes", (*required, "client"))
    config = Kubernetes(
        _ip(top["pod_cidr"], "kubernetes.pod_cidr", IPv4Network),
        _ip(top["service_cidr"], "kubernetes.service_cidr", IPv4Network),
        _ip(top["vip"], "kubernetes.vip"),
        _ip(top["rejected_vip"], "kubernetes.rejected_vip"),
        _int(top["worker_asn"], "kubernetes.worker_asn", 1, 4294967294),
        _text(top["worker_if"], "kubernetes.worker_if", render_irb.VRF),
        _ip(top["interconnect"], "kubernetes.interconnect", IPv4Network),
        _int(top["port"], "kubernetes.port", 1, 65535),
    )
    asns = {node.asn for node in fabric.nodes.values() if node.role != "host"}
    if config.worker_asn in asns | {fabric.overlay_asn, 23456, 65535}:
        raise ValueError("kubernetes.worker_asn: reserved or already used")
    if config.worker_if in ("lo", "eth0", "pod0", "all", "default", "yes", "no", "on", "off", "true", "false", "null", "y", "n"):
        raise ValueError("kubernetes.worker_if: reserved interface")
    if config.interconnect.prefixlen != 30:
        raise ValueError("kubernetes.interconnect: expected a /30")
    if config.pod_cidr.prefixlen > 22:
        raise ValueError("kubernetes.pod_cidr: need a /24 for each of three nodes")
    if not 12 <= config.service_cidr.prefixlen <= 28:
        raise ValueError("kubernetes.service_cidr: expected a /12 to /28 Service range")

    taken = [fabric.subnet, irb.segment.subnet, irb.approved, irb.rejected]
    taken.extend(link.subnet for link in fabric.links if link.subnet)
    taken.extend(IPv4Network(prefix) for prefix in data["reserved"]["subnets"])
    taken.extend(IPv4Network(ip) for node in fabric.nodes.values() if node.role != "host" for ip in node.loopbacks)
    taken.extend(IPv4Network(spec[key]) for spec in data["reserved"]["nodes"].values() for key in ("router_id", "vtep") if key in spec)
    taken.extend(IPv4Network(prefix) for prefix in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"))
    for key in ("pod_cidr", "service_cidr", "interconnect", "vip", "rejected_vip"):
        network = IPv4Network(getattr(config, key))
        for other in taken:
            if network.overlaps(other):
                raise ValueError(f"kubernetes.{key}: {network} overlaps {other}")
        taken.append(network)
    return config


def _client(data: dict, fabric: Fabric, irb: Irb, tenancy: Tenancy) -> tuple[Host, Link]:
    spec = _fields(data["kubernetes"]["client"], "kubernetes.client", ("ce_if", "client_if", "mac"))
    ce_if = _text(spec["ce_if"], "kubernetes.client.ce_if", IFACE)
    client_if = _text(spec["client_if"], "kubernetes.client.client_if", IFACE)
    if any(port.name == ce_if for port in fabric.ports("ce1")):
        raise ValueError(f"kubernetes.client.ce_if: ce1 {ce_if} is already used")
    mac = _mac(spec["mac"], "kubernetes.client.mac")
    used = {node.mac for node in fabric.nodes.values() if node.role == "host"}
    used.update(irb.rmacs.values())
    used.update(tenancy.gateway_mac.values())
    if mac in used or mac in (irb.anycast_mac, irb.border_mac, irb.ce_mac, tenancy.anycast_mac):
        raise ValueError(f"kubernetes.client.mac: {mac} is already used")
    if irb.approved.prefixlen > 30:
        raise ValueError("irb.external.approved: need usable addresses for ce1 and client")
    client = Host("client", irb.approved[2], mac)
    return client, Link("ce1", ce_if, client.name, client_if, fabric.access_mtu, None)


def plan(data: dict, fabric: Fabric) -> tuple[Fabric, Plan]:
    irb = render_irb.parse(data, fabric)
    if (irb.border.name, irb.ce.name) != ("border1", "ce1"):
        raise ValueError("kubernetes requires border1 and ce1")
    tenancy = render_tenants.parse(data, fabric, irb)
    fabric, external = render_irb.build_plan("external", fabric, irb)
    fabric, routed = render_tenants.build_plan("routed", fabric, external, tenancy)
    config = parse(data, fabric, irb)
    client, link = _client(data, fabric, irb, tenancy)
    fabric = replace(fabric, nodes=fabric.nodes | {client.name: client}, links=fabric.links + (link,))

    prefix = f"{config.vip}/32"
    contexts = external.contexts | routed.contexts
    for leaf, host in ACCESS:
        contexts[leaf]["tenants"][0]["worker"] = {"ip": fabric.nodes[host].ip, "asn": config.worker_asn, "prefix": prefix}
    border = external.contexts["border1"]
    border["external"]["return"] = prefix
    contexts["border1"] = {"rmac": border["rmac"], "tenants": [border]}
    external.manifest["external"]["return_prefix"] = prefix
    ce = contexts["ce1"]
    ce["return"] = prefix
    ce["client_port"] = link.a_if
    ce["client_address"] = ce["targets"].pop(0)
    contexts["client"] = {"address": f"{client.ip}/{irb.approved.prefixlen}", "gateway": str(irb.approved[1])}
    manifest = {"irb": external.manifest, "tenancy": routed.manifest, "kubernetes": config.manifest()}
    return fabric, Plan(external.segments, contexts, external.nodes, manifest)
