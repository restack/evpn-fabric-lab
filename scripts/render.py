from __future__ import annotations

import argparse
import copy
import itertools
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import TYPE_CHECKING, Any

import jinja2
import yaml

from scripts.runtime import LABS, ROOT, VERSIONS, read_versions, topology_name

if TYPE_CHECKING:
    from scripts.render_irb import Plan

INVENTORY = ROOT / "inventory" / "fabric.yaml"
RD_ASSIGNED_MAX = 65535
RT_ASN_MAX = 65535
VXLAN_IPV4_OVERHEAD = 50
VXLAN_PORT = 4789

NAME = re.compile(r"[a-z][a-z0-9]{0,15}")
IFACE = re.compile(r"eth[1-9][0-9]?")
MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
IMAGE = re.compile(r"[a-z0-9][a-z0-9._/-]*(?::[\w.-]+)?(?:@sha256:[0-9a-f]{64})?")

TEMPLATES = jinja2.Environment(
    loader=jinja2.FileSystemLoader(ROOT / "templates"),
    undefined=jinja2.StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)

SHAPE = {"spine1": "spine", "spine2": "spine", "leaf1": "leaf", "leaf2": "leaf", "hosta": "host", "hostb": "host"}
LEAF3 = "leaf3"
LEAF3_SUBNETS = {"spine1": "10.0.0.12/31", "spine2": "10.0.0.14/31"}
ACCESS = [("leaf1", "hosta"), ("leaf2", "hostb")]
NON_ROUTABLE = tuple(map(IPv4Network, ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3")))
BRIDGE, VXLAN = "br0", "vx0"
UNDERLAY = ("spine", "leaf")


@dataclass(frozen=True)
class Router:
    name: str
    role: str
    asn: int
    router_id: IPv4Address
    vtep: IPv4Address | None = None

    @property
    def loopbacks(self) -> list[IPv4Address]:
        return [self.router_id] if self.vtep is None else [self.router_id, self.vtep]


@dataclass(frozen=True)
class Host:
    name: str
    ip: IPv4Address
    mac: str
    role = "host"


@dataclass(frozen=True)
class Link:
    a: str
    a_if: str
    b: str
    b_if: str
    mtu: int
    subnet: IPv4Network | None

    def ip(self, node: str) -> IPv4Address | None:
        if self.subnet is None:
            return None
        spine_ip, leaf_ip = self.subnet[0], self.subnet[1]
        return spine_ip if node == self.a else leaf_ip


@dataclass(frozen=True)
class Port:
    name: str
    ip: IPv4Address | None
    prefixlen: int | None
    peer: str
    peer_ip: IPv4Address | None


@dataclass(frozen=True)
class Fabric:
    overlay_asn: int
    local_preference: int
    vlan: int
    vni: int
    subnet: IPv4Network
    access_mtu: int
    nodes: dict[str, Router | Host]
    links: tuple[Link, ...]

    def ports(self, node: str) -> list[Port]:
        ports = []
        for link in self.links:
            if node in (link.a, link.b):
                name, peer = (link.a_if, link.b) if node == link.a else (link.b_if, link.a)
                prefixlen = link.subnet.prefixlen if link.subnet else None
                ports.append(Port(name, link.ip(node), prefixlen, peer, link.ip(peer)))
        return ports

    def claimed_subnets(self, reserved: dict) -> list[IPv4Network]:
        networks = [self.subnet]
        networks.extend(link.subnet for link in self.links if link.subnet)
        networks.extend(map(IPv4Network, reserved["subnets"]))
        networks.extend(IPv4Network(ip) for node in self.nodes.values() if isinstance(node, Router) for ip in node.loopbacks)
        networks.extend(IPv4Network(node[key]) for node in reserved["nodes"].values() for key in ("router_id", "vtep") if key in node)
        return networks


def _mapping(value: Any, where: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{where}: expected a mapping, got {value!r}")
    return value


def _list(value: Any, where: str) -> list:
    if not isinstance(value, list):
        raise ValueError(f"{where}: expected a list, got {value!r}")
    return value


def _fields(value: Any, where: str, required: tuple[str, ...], optional: tuple[str, ...] = ()) -> dict:
    value = _mapping(value, where)
    missing = [key for key in required if key not in value]
    unknown = sorted(str(key) for key in value if key not in required + optional)
    if missing:
        raise ValueError(f"{where}: missing keys {missing}")
    if unknown:
        raise ValueError(f"{where}: unknown keys {unknown}")
    return value


def _int(value: Any, where: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{where}: expected an integer in {low}..{high}, got {value!r}")
    return value


def _text(value: Any, where: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"{where}: invalid value {value!r}")
    return value


def _ip(value: Any, where: str, kind: type = IPv4Address) -> Any:
    if not isinstance(value, str):
        raise ValueError(f"{where}: expected an IPv4 string, got {value!r}")
    try:
        return kind(value)
    except ValueError as error:
        raise ValueError(f"{where}: {error}") from None


FIELDS = {
    "asn": lambda value, where: _int(value, where, 1, 4294967295),
    "router_id": _ip,
    "vtep": _ip,
    "ip": _ip,
    "mac": lambda value, where: _text(value, where, MAC),
}
ROLES = {"spine": ("asn", "router_id"), "leaf": ("asn", "router_id", "vtep"), "host": ("ip", "mac")}


def _node(name: Any, spec: Any) -> Router | Host:
    where = f"nodes.{name}"
    _text(name, where, NAME)
    role = _mapping(spec, where).get("role")
    if role not in ROLES:
        raise ValueError(f"{where}.role: expected one of {sorted(ROLES)}, got {role!r}")
    _fields(spec, where, ("role", *ROLES[role]))
    values = {key: FIELDS[key](spec[key], f"{where}.{key}") for key in ROLES[role]}
    return Host(name, **values) if role == "host" else Router(name, role, **values)


def _links(
    specs: Any, nodes: dict[str, Router | Host], fabric_mtu: int, access_mtu: int, field: str = "links"
) -> tuple[Link, ...]:
    links, ports = [], set()
    for index, spec in enumerate(_list(specs, field)):
        where = f"{field}[{index}]"
        for end in ("a", "b"):
            name = _mapping(spec, where).get(end)
            if not isinstance(name, str) or name not in nodes:
                raise ValueError(f"{where}.{end}: unknown node {name!r}")
        roles = (nodes[spec["a"]].role, nodes[spec["b"]].role)
        if roles in (("spine", "leaf"), ("leaf", "ce")):
            _fields(spec, where, ("a", "a_if", "b", "b_if", "subnet"))
            subnet = _ip(spec["subnet"], f"{where}.subnet", IPv4Network)
            if subnet.prefixlen != 31:
                raise ValueError(f"{where}.subnet: expected a /31, got {subnet}")
            mtu = fabric_mtu if roles[1] == "leaf" else access_mtu
        elif roles == ("leaf", "host"):
            _fields(spec, where, ("a", "a_if", "b", "b_if"))
            subnet, mtu = None, access_mtu
        else:
            raise ValueError(f"{where}: expected a spine-to-leaf, leaf-to-host or leaf-to-ce link, got {roles[0]}-to-{roles[1]}")
        for end in ("a", "b"):
            port = (spec[end], _text(spec[f"{end}_if"], f"{where}.{end}_if", IFACE))
            if port in ports:
                raise ValueError(f"{where}.{end}_if: {port[0]} {port[1]} is used twice")
            ports.add(port)
        links.append(Link(spec["a"], spec["a_if"], spec["b"], spec["b_if"], mtu, subnet))
    return tuple(links)


def parse_inventory(data: Any, shape: dict[str, str] = SHAPE) -> Fabric:
    top = _fields(data, "inventory", ("overlay", "segment", "mtu", "nodes", "links", "reserved"),
                  ("irb", "tenancy", "multihoming", "convergence", "kubernetes", "ai"))
    overlay = _fields(top["overlay"], "overlay", ("asn", "local_preference"))
    overlay_asn = _int(overlay["asn"], "overlay.asn", 1, RT_ASN_MAX)
    local_preference = _int(overlay["local_preference"], "overlay.local_preference", 0, 4294967295)
    segment = _fields(top["segment"], "segment", ("vlan", "vni", "subnet"))
    vlan = _int(segment["vlan"], "segment.vlan", 1, 4094)
    vni = _int(segment["vni"], "segment.vni", 1, RD_ASSIGNED_MAX)
    subnet = _ip(segment["subnet"], "segment.subnet", IPv4Network)
    mtu = _fields(top["mtu"], "mtu", ("fabric", "access"))
    access_mtu = _int(mtu["access"], "mtu.access", 1280, 9000)
    fabric_mtu = _int(mtu["fabric"], "mtu.fabric", access_mtu + VXLAN_IPV4_OVERHEAD, 9216)
    nodes = {name: _node(name, spec) for name, spec in _mapping(top["nodes"], "nodes").items()}
    roles = {name: node.role for name, node in nodes.items()}
    if roles != shape:
        raise ValueError(f"nodes: expected the {'six ' if shape is SHAPE else ''}lab nodes {shape}, got {roles}")
    links = _links(top["links"], nodes, fabric_mtu, access_mtu)

    spines = [node for node in nodes.values() if node.role == "spine"]
    leaves = [node for node in nodes.values() if node.role == "leaf"]
    hosts = [node for node in nodes.values() if node.role == "host"]
    if len({spine.asn for spine in spines}) != 1:
        raise ValueError("nodes: spines must share one ASN so leaves can use both as equal-cost paths")
    leaf_asns = [leaf.asn for leaf in leaves]
    if len(set(leaf_asns)) != len(leaf_asns) or spines[0].asn in leaf_asns:
        raise ValueError("nodes: each leaf needs its own ASN, distinct from the spine ASN")
    if overlay_asn in leaf_asns or overlay_asn == spines[0].asn:
        raise ValueError(f"overlay.asn: {overlay_asn} must differ from every router ASN to serve as local-as")
    mesh = Counter((link.a, link.b) for link in links if link.subnet)
    if mesh != Counter((spine.name, leaf.name) for spine in spines for leaf in leaves):
        raise ValueError("links: fabric links must connect every spine to every leaf exactly once")
    access = sorted((link.a, link.b) for link in links if link.subnet is None)
    if access != ACCESS:
        raise ValueError(f"links: expected access links {ACCESS}, got {access}")
    for host in hosts:
        where = f"nodes.{host.name}"
        if host.ip not in subnet or host.ip in (subnet.network_address, subnet.broadcast_address):
            raise ValueError(f"{where}.ip: {host.ip} is outside the usable range of {subnet}")
        if int(host.mac[:2], 16) & 1 or host.mac == "00:00:00:00:00:00":
            raise ValueError(f"{where}.mac: {host.mac} must be a unicast MAC other than the all-zero flood entry")
    for label, values in (("host IP", [host.ip for host in hosts]), ("host MAC", [host.mac for host in hosts])):
        duplicates = [value for value, count in Counter(values).items() if count > 1]
        if duplicates:
            raise ValueError(f"nodes: duplicate {label} {duplicates[0]}")

    claims = [("segment.subnet", subnet)]
    for router in spines + leaves:
        claims += [(f"nodes.{router.name} loopback", IPv4Network(ip)) for ip in router.loopbacks]
    claims += [(f"links[{index}].subnet", link.subnet) for index, link in enumerate(links) if link.subnet]
    reserved = _fields(top["reserved"], "reserved", ("nodes", "subnets"))
    for name, spec in _mapping(reserved["nodes"], "reserved.nodes").items():
        where = f"reserved.nodes.{name}"
        if _text(name, where, NAME) in nodes:
            raise ValueError(f"{where}: already an active node")
        for key in _fields(spec, where, ("asn", "router_id"), ("vtep",)):
            value = FIELDS[key](spec[key], f"{where}.{key}")
            if key != "asn":
                claims.append((f"{where}.{key}", IPv4Network(value)))
    for index, value in enumerate(_list(reserved["subnets"], "reserved.subnets")):
        claims.append((f"reserved.subnets[{index}]", _ip(value, f"reserved.subnets[{index}]", IPv4Network)))
    for (first, a), (second, b) in itertools.combinations(claims, 2):
        if a.overlaps(b):
            raise ValueError(f"{second}: {b} overlaps {first} {a}")

    return Fabric(overlay_asn, local_preference, vlan, vni, subnet, access_mtu, nodes, links)


def load_inventory() -> dict:
    return _mapping(yaml.safe_load(INVENTORY.read_text()), "inventory")


def with_leaf3(inventory: dict) -> dict:
    grown = copy.deepcopy(inventory)
    grown["nodes"][LEAF3] = {"role": "leaf", **grown["reserved"]["nodes"].pop(LEAF3)}
    for port, (spine, subnet) in enumerate(LEAF3_SUBNETS.items(), 1):
        grown["reserved"]["subnets"].remove(subnet)
        used = sum(spine in (link["a"], link["b"]) for link in grown["links"])
        grown["links"].append({"a": spine, "a_if": f"eth{used + 1}", "b": LEAF3, "b_if": f"eth{port}", "subnet": subnet})
    return grown


def load_images(path: Path = VERSIONS, *, native_mh: bool = False) -> dict[str, str]:
    pins = read_versions(path)
    roles = {"router": "FRR_MH_IMAGE" if native_mh else "FRR_IMAGE", "host": "HOST_IMAGE"}
    return {role: _text(pins.get(key), f"{path.name} {key}", IMAGE) for role, key in roles.items()}


def _render(template: str, **context: Any) -> str:
    return TEMPLATES.get_template(template).render(**context)


def _address(value: IPv4Address | None) -> str | None:
    return None if value is None else str(value)


def _manifest_node(node: Router | Host, addressed: bool, rds: dict[str, str]) -> dict:
    if node.role == "host":
        return {"role": "host", "ip": _address(node.ip) if addressed else None, "mac": node.mac if addressed else None}
    entry = {"role": node.role, "asn": node.asn, "router_id": str(node.router_id), "vtep": _address(node.vtep)}
    if node.name in rds:
        entry["rd"] = rds[node.name]
    return entry


def _svi(fabric: Fabric) -> dict:
    leaves = [node.name for node in fabric.nodes.values() if node.role == "leaf"]
    _gateway, *addresses = itertools.islice(fabric.subnet.hosts(), len(leaves) + 1)
    if len(addresses) < len(leaves):
        raise ValueError(f"segment.subnet: {fabric.subnet} has no room for a gateway and an SVI on each of {len(leaves)} leaves")
    hosts = {node.ip: name for name, node in fabric.nodes.items() if node.role == "host"}
    for leaf, address in zip(leaves, addresses):
        if address in hosts:
            raise ValueError(f"nodes.{hosts[address]}.ip: {address} collides with the {leaf} SVI address")
    return {
        "ifname": f"vlan{fabric.vlan}",
        "addresses": {leaf: f"{address}/{fabric.subnet.prefixlen}" for leaf, address in zip(leaves, addresses)},
    }


def _build(
    lab: str, run_id: str, name: str, fabric: Fabric, images: dict[str, str], plan: Plan | None = None,
    *, mh: dict | None = None, eve_ce: bool = False,
) -> tuple[dict, dict[str, str]]:
    spec = LABS[lab]
    svi = _svi(fabric) if spec.svi else None
    routers = [node for node in fabric.nodes.values() if node.role in UNDERLAY]
    loopbacks = [ip for router in routers for ip in router.loopbacks]
    evpn = None
    if spec.overlay == "ibgp":
        evpn = {
            "asn": fabric.overlay_asn,
            "rt": f"{fabric.overlay_asn}:{fabric.vni}",
            "local_preference": fabric.local_preference,
            "vlan": fabric.vlan,
            "vni": fabric.vni,
            "bridge": BRIDGE,
            "vxlan": VXLAN,
        }
    static = None
    if spec.overlay == "static":
        static = {"bridge": f"br{fabric.vlan}", "vxlan": f"vxlan{fabric.vni}", "port": VXLAN_PORT, "df": "set"}
    if spec.tenant_case:
        evpn = {key: value for key, value in evpn.items() if key not in ("rt", "vlan", "vni")}
    if spec.convergence:
        evpn["df"] = "set"
    addressed = spec.overlay != "none"
    segments = plan.segments if plan else {
        router.name: {"vlan": fabric.vlan, "vni": fabric.vni, "rt": evpn["rt"], "rd": f"{router.router_id}:{fabric.vni}"}
        for router in routers
        if evpn and router.role == "leaf"
    }
    rds = {router: segment["rd"] for router, segment in segments.items()}
    contexts = plan.contexts if plan else {}
    files: dict[str, str] = {}
    topology_nodes = {}
    for node in fabric.nodes.values():
        ports = fabric.ports(node.name)
        tenant = contexts.get(node.name)
        if node.role == "ce":
            files[f"{node.name}/frr.conf"] = _render("frr/ce.conf.j2", node=node, tenant=tenant)
            files[f"{node.name}/bootstrap.sh"] = _render("linux/ce.sh.j2", node=node, tenant=tenant)
        elif node.role in UNDERLAY:
            fabric_ports = [port for port in ports if port.ip is not None and fabric.nodes[port.peer].role in UNDERLAY]
            attachment = mh["attachments"].get(node.name) if mh else None
            context = {"node": node, "evpn": evpn, "segment": segments.get(node.name), "tenant": tenant,
                       "mh": mh, "attachment": attachment}
            if mh and node.role == "leaf" and mh["dataplane"] == "linux-assist":
                context["mh_sync"] = True
                files[f"{node.name}/mh_sync.py"] = Path(__file__).with_name("mh_sync.py").read_text()
                if attachment:
                    peer = next(other for other in mh["attachments"] if other != node.name)
                    context["es_peer"] = fabric.nodes[peer].vtep
            if tenant and spec.tenant_case:
                segments_here = [item["access"] for item in tenant["tenants"] if item["access"]]
                if spec.convergence:
                    segments_here.append(tenant["move"])
                context.update(
                    tenants=tenant["tenants"],
                    segments=segments_here,
                    access_segments=[(item, [item["port"]]) for item in segments_here],
                )
            files[f"{node.name}/frr.conf"] = _render(
                "frr/irb.conf.j2" if tenant else "frr/frr.conf.j2",
                **context,
                underlay=[{"ip": port.peer_ip, "asn": fabric.nodes[port.peer].asn} for port in fabric_ports],
                overlay=[router.router_id for router in routers if evpn and router.role != node.role],
                fabric_loopbacks=loopbacks,
            )
            if eve_ce and node.name == "border1":
                context["tenant"] = {**tenant, "external": None}
            files[f"{node.name}/bootstrap.sh"] = _render(
                "linux/irb-router.sh.j2" if tenant else "linux/router.sh.j2",
                **context,
                enable_bfd=spec.convergence and (node.role == "spine" or node.name == "leaf1"),
                fabric_ports=fabric_ports,
                access_ports=[mh["bond"]] if attachment else [port.name for port in ports if port.ip is None],
                static=static,
                vni=fabric.vni,
                mtu=fabric.access_mtu,
                vteps=[router.vtep for router in routers if router.vtep],
            )
        elif spec.kubernetes and node.name in ("hosta", "hostb"):
            files[f"{node.name}/bootstrap.sh"] = _render("linux/worker-bridge.sh.j2", port=ports[0].name)
        elif spec.ai:
            template = "backend" if node.name == "backend" else "ai-host"
            files[f"{node.name}/bootstrap.sh"] = _render(
                f"linux/{template}.sh.j2", port=ports[0].name, mac=node.mac, **tenant,
            )
            if "server" in tenant:
                files[f"{node.name}/api.sh"] = _render("linux/api.sh.j2")
        elif mh and node.name == "hosta":
            files[f"{node.name}/bootstrap.sh"] = _render(
                "linux/mh-host.sh.j2", mh=mh, mac=node.mac, mtu=fabric.access_mtu,
                address=f"{node.ip}/{fabric.subnet.prefixlen}",
            )
        else:
            files[f"{node.name}/bootstrap.sh"] = _render(
                "linux/move-host.sh.j2" if tenant and "move_bridge" in tenant else "linux/host.sh.j2",
                port=ports[0].name,
                mac=node.mac,
                control_ips=(mh["control_ip"], *mh.get("control_alternates", ())) if mh and "control_ip" in mh else (),
                **(tenant or {"address": f"{node.ip}/{fabric.subnet.prefixlen}" if addressed else None, "gateway": None}),
            )
        topology_nodes[node.name] = {
            "image": images.get(node.role, images["router"]),
            "binds": [f"./{node.name}:/efl:ro"],
            "exec": ["sh /efl/bootstrap.sh"],
        }

    topology = {
        "name": name,
        "mgmt": {"network": f"{name}-mgmt", "skip-when-unused": True},
        "topology": {
            "defaults": {"kind": "linux", "network-mode": "none", "cmd": "sleep infinity"},
            "nodes": topology_nodes,
            "links": [
                {"endpoints": [f"{link.a}:{link.a_if}", f"{link.b}:{link.b_if}"], "mtu": link.mtu}
                for link in fabric.links
            ],
        },
    }
    manifest = {
        "lab": lab,
        "run_id": run_id,
        "name": name,
        "overlay": spec.overlay,
        "vni": fabric.vni,
        "nodes": {
            node.name: _manifest_node(node, addressed, rds) | (plan.nodes.get(node.name, {}) if plan else {})
            for node in fabric.nodes.values()
        },
        "links": [
            {
                "a": link.a,
                "a_if": link.a_if,
                "a_ip": _address(link.ip(link.a)),
                "b": link.b,
                "b_if": link.b_if,
                "b_ip": _address(link.ip(link.b)),
                "mtu": link.mtu,
            }
            for link in fabric.links
        ],
    }
    if evpn:
        manifest["evpn"] = evpn
    if static:
        manifest["static"] = static
    if svi:
        manifest["svi"] = svi
    if mh:
        manifest["multihoming"] = mh
    if spec.convergence or spec.kubernetes or spec.ai:
        manifest.update(plan.manifest)
    elif plan:
        manifest["tenancy" if spec.tenant_case else "irb"] = plan.manifest
    if spec.tenant_case:
        del manifest["vni"]
    if eve_ce:
        body = topology["topology"]
        [index] = [i for i, link in enumerate(body["links"]) if link["endpoints"] == ["border1:eth3", "ce1:eth1"]]
        body["links"].pop(index)
        del body["nodes"]["ce1"], files["ce1/frr.conf"], files["ce1/bootstrap.sh"]
        manifest["eve_ce"] = {"node": manifest["nodes"].pop("ce1"), "link": manifest["links"].pop(index)}
    files["topology.clab.yml"] = yaml.safe_dump(topology, sort_keys=False)
    files["manifest.json"] = json.dumps(manifest, indent=2) + "\n"
    return manifest, files


def build(lab: str, run_id: str, data: dict | None = None, shape: dict[str, str] = SHAPE,
          *, eve_ce: bool = False) -> tuple[dict, dict[str, str]]:
    if eve_ce and lab != "04-irb-external":
        raise ValueError("an EVE CE requires LAB=04-irb-external")
    name = topology_name(lab, run_id)
    data = load_inventory() if data is None else data
    fabric = parse_inventory(data, shape)
    plan = None
    mh = None
    if LABS[lab].multihoming:
        from scripts import render_mh

        fabric, mh = render_mh.plan(data, fabric)
    elif LABS[lab].convergence:
        from scripts import render_convergence

        fabric, plan = render_convergence.plan(data, fabric)
    elif LABS[lab].kubernetes:
        from scripts import render_kubernetes

        fabric, plan = render_kubernetes.plan(data, fabric)
    elif LABS[lab].ai:
        from scripts import render_ai

        fabric, plan = render_ai.plan(data, fabric)
    elif LABS[lab].tenant_case:
        from scripts import render_tenants

        fabric, plan = render_tenants.plan(LABS[lab].tenant_case, data, fabric)
    elif LABS[lab].case:
        from scripts import render_irb

        fabric, plan = render_irb.plan(LABS[lab].case, data, fabric)
    images = load_images(native_mh=mh is not None and mh["dataplane"] == "native")
    manifest, files = _build(lab, run_id, name, fabric, images, plan, mh=mh, eve_ce=eve_ce)
    if LABS[lab].kubernetes:
        pins = read_versions()
        for resource in ("kind", "values", "bgp", "services", "pod-cidr"):
            files[f"kubernetes/{resource}.yaml"] = _render(
                f"kubernetes/{resource}.yaml.j2", lab=manifest, kube=manifest["kubernetes"], pins=pins,
            )
    return manifest, files


def render(lab: str, run_id: str, out: Path, *, eve_ce: bool = False) -> dict:
    manifest, files = build(lab, run_id, eve_ce=eve_ce)
    for relative, text in files.items():
        path = Path(out) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render a lab from inventory/fabric.yaml.")
    parser.add_argument("lab", choices=list(LABS))
    parser.add_argument("--run-id", default="preview")
    parser.add_argument("--out", type=Path, help="output directory, default build/<lab>")
    args = parser.parse_args(argv)
    try:
        manifest = render(args.lab, args.run_id, args.out or ROOT / "build" / args.lab)
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
