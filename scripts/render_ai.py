from __future__ import annotations

from dataclasses import dataclass, replace
from ipaddress import IPv4Network

from scripts import render_tenants
from scripts.render import IFACE, Fabric, Host, Link, _fields, _int, _ip, _text
from scripts.render_irb import Plan, _mac


@dataclass(frozen=True)
class Networks:
    api_port: int
    router_mac: str
    backend_table: int
    management_table: int
    near: Link
    far: Link
    management: Link


def parse(data: dict, fabric: Fabric) -> Networks:
    top = _fields(data.get("ai"), "ai", ("api_port", "router_mac", "backend", "management"))
    api_port = _int(top["api_port"], "ai.api_port", 1024, 65535)
    mac = _mac(top["router_mac"], "ai.router_mac")
    be = _fields(top["backend"], "ai.backend", ("table", "hosta", "hostb"))
    mg = _fields(top["management"], "ai.management", ("table", "hosta", "hostb", "subnet"))
    backend = _int(be["table"], "ai.backend.table", 256, 4294967295)
    management = _int(mg["table"], "ai.management.table", 256, 4294967295)
    if backend == management:
        raise ValueError("ai: back-end and management VRFs need distinct routing tables")
    if "backend" in data["reserved"]["nodes"]:
        raise ValueError("ai: backend is already reserved")
    used = {(node.name, port.name) for node in fabric.nodes.values() for port in fabric.ports(node.name)}
    networks = [fabric.subnet, IPv4Network(data["irb"]["segment"]["subnet"]), IPv4Network("127.0.0.0/8")]
    networks.extend(link.subnet for link in fabric.links if link.subnet)
    networks.extend(IPv4Network(ip) for node in fabric.nodes.values() if node.role != "host" for ip in node.loopbacks)
    networks.extend(map(IPv4Network, data["reserved"]["subnets"]))

    def link(where: str, a: str, a_if: str, b: str, b_if: str, prefix: str) -> Link:
        for node, name in ((a, a_if), (b, b_if)):
            port = (node, _text(name, where, IFACE))
            if port in used:
                raise ValueError(f"{where}: {node} {name} is used twice")
            used.add(port)
        subnet = _ip(prefix, where, IPv4Network)
        if subnet.prefixlen != 31 or subnet.is_multicast or subnet.is_reserved:
            raise ValueError(f"{where}: expected a unicast /31")
        for network in networks:
            if subnet.overlaps(network):
                raise ValueError(f"{where}: {subnet} overlaps {network}")
        networks.append(subnet)
        return Link(a, a_if, b, b_if, fabric.access_mtu, subnet)

    def attachment(host: str) -> Link:
        where = f"ai.backend.{host}"
        row = _fields(be[host], where, ("host_if", "router_if", "subnet"))
        return link(where, host, row["host_if"], "backend", row["router_if"], row["subnet"])

    return Networks(api_port, mac, backend, management, attachment("hosta"), attachment("hostb"),
                    link("ai.management", "hosta", mg["hosta"], "hostb", mg["hostb"], mg["subnet"]))


def plan(data: dict, fabric: Fabric) -> tuple[Fabric, Plan]:
    fabric, base = render_tenants.plan("routed", data, fabric)
    net = parse(data, fabric)
    router = Host("backend", net.near.ip("backend"), net.router_mac)
    fabric = replace(fabric, nodes=fabric.nodes | {"backend": router},
                     links=fabric.links + (net.near, net.far, net.management))
    contexts = dict(base.contexts)
    contexts["backend"] = {"ports": fabric.ports("backend")}
    for local, remote in ((net.near, net.far), (net.far, net.near)):
        host = local.a
        contexts[host] = {
            **contexts[host],
            "planes": [
                ("backend", net.backend_table, local.a_if, local.ip(host)),
                ("management", net.management_table, net.management.a_if if host == "hosta" else net.management.b_if,
                 net.management.ip(host)),
            ],
            "remote": remote.subnet, "via": local.ip("backend"), "device": local.a_if,
        }
    for host in ("hostb", "hostd"):
        contexts[host] = {**contexts[host], "api_port": net.api_port, "server": host}
    ai = {"api_port": net.api_port, "backend": net.backend_table, "management": net.management_table}
    return fabric, replace(base, contexts=contexts, manifest={"tenancy": base.manifest, "ai": ai})
