"""Underlay checks: eBGP sessions, loopback /32s, ECMP in FRR and the kernel, loopback probes."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from scripts.verify import Session

PING_COUNT = 3
PING = ("ping", "-n", "-c", str(PING_COUNT), "-i", "0.2", "-w", "3")


def nodes(manifest: dict, *roles: str) -> list[str]:
    return sorted(name for name, node in manifest["nodes"].items() if node["role"] in roles)


def node_links(manifest: dict, node: str) -> list[tuple[str, str, str | None]]:
    """(local interface, peer node, peer address or None) for each link of node."""
    found = []
    for link in manifest["links"]:
        for local, remote in (("a", "b"), ("b", "a")):
            if link[local] == node:
                found.append((link[f"{local}_if"], link[remote], link.get(f"{remote}_ip")))
    return sorted(found, key=lambda link: link[0])


def fabric_links(manifest: dict, node: str) -> list[tuple[str, str, str]]:
    """The routed links of node."""
    return [link for link in node_links(manifest, node) if link[2]]


def loopbacks(manifest: dict, node: str) -> list[str]:
    info = manifest["nodes"][node]
    return [f"{ip}/32" for ip in (info["router_id"], info.get("vtep")) if ip]


def ping(session: Session, node: str, src: str, dst: str) -> tuple[bool, dict]:
    """Source-bound ping; passes once PING_COUNT replies arrive within ping's own deadline."""
    out = session.exec(node, *PING, "-I", src, dst)
    match = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", out)
    if not match:
        raise ValueError(f"no ping summary in output: {out.strip()[-200:]!r}")
    sent, received = map(int, match.groups())
    return received >= PING_COUNT, {"src": src, "dst": dst, "transmitted": sent, "received": received}


def checks(session: Session) -> list[dict]:
    manifest = session.manifest
    routers = nodes(manifest, "spine", "leaf")
    leaves = nodes(manifest, "leaf")
    allowed = sorted(prefix for node in routers for prefix in loopbacks(manifest, node))
    results = [_sessions(session, node) for node in routers]
    for node in routers:
        required = sorted(prefix for leaf in leaves if leaf != node for prefix in loopbacks(manifest, leaf))
        results.append(_bgp_routes(session, node, required, allowed))
        results.append(_kernel_routes(session, node, required, allowed))
    pairs = [(leaf, remote) for leaf in leaves for remote in leaves if remote != leaf]
    for leaf, remote in pairs:
        results += _ecmp(session, leaf, remote)
    for leaf, remote in pairs:
        for key, label in (("router_id", "router"), ("vtep", "vtep")):
            src, dst = manifest["nodes"][leaf][key], manifest["nodes"][remote][key]
            results.append(
                session.check(
                    f"underlay.ping-{label}",
                    leaf,
                    {"src": src, "dst": dst, "received": PING_COUNT},
                    lambda leaf=leaf, src=src, dst=dst: ping(session, leaf, src, dst),
                )
            )
    return results


def _sessions(session: Session, node: str) -> dict:
    manifest = session.manifest
    expected = {
        ip: {"remoteAs": manifest["nodes"][peer]["asn"], "state": "Established"}
        for _, peer, ip in fabric_links(manifest, node)
    }

    def probe() -> tuple[bool, Any]:
        peers = session.vtysh(node, "show bgp ipv4 unicast summary json").get("peers", {})
        observed = {ip: {"remoteAs": peer.get("remoteAs"), "state": peer.get("state")} for ip, peer in peers.items()}
        return observed == expected, observed

    return session.check("underlay.bgp-sessions", node, expected, probe)


def _compare(routes: list[str], required: list[str], allowed: list[str]) -> tuple[bool, dict]:
    missing = [prefix for prefix in required if prefix not in routes]
    unexpected = [prefix for prefix in routes if prefix not in allowed]
    return not missing and not unexpected, {"routes": routes, "missing": missing, "unexpected": unexpected}


def _bgp_routes(session: Session, node: str, required: list[str], allowed: list[str]) -> dict:
    def probe() -> tuple[bool, Any]:
        routes = session.vtysh(node, "show bgp ipv4 unicast json")["routes"]
        return _compare(sorted(routes), required, allowed)

    return session.check("underlay.bgp-routes", node, {"required": required, "allowed": allowed}, probe)


def _kernel_routes(session: Session, node: str, required: list[str], allowed: list[str]) -> dict:
    def probe() -> tuple[bool, Any]:
        table = session.ip_json(node, "ip", "route", "show")
        bgp = sorted(_prefix(route["dst"]) for route in table if route.get("protocol") == "bgp")
        passed, observed = _compare(bgp, required, allowed)
        observed["default"] = any(route["dst"] == "default" for route in table)
        return passed and not observed["default"], observed

    expected = {"required": required, "allowed": allowed, "default": False}
    return session.check("underlay.kernel-routes", node, expected, probe)


def _prefix(dst: str) -> str:
    return dst if "/" in dst else f"{dst}/32"


def _ecmp(session: Session, leaf: str, remote: str) -> list[dict]:
    """FRR best paths, Zebra next hops, the kernel next-hop group and the kernel's path choice to remote's VTEP."""
    manifest = session.manifest
    source, target = manifest["nodes"][leaf]["vtep"], manifest["nodes"][remote]["vtep"]
    prefix = f"{target}/32"
    links = fabric_links(manifest, leaf)
    uplinks = sorted([ip, ifname] for ifname, _, ip in links)
    remote_asn = manifest["nodes"][remote]["asn"]
    as_paths = sorted([ip, f"{manifest['nodes'][spine]['asn']} {remote_asn}"] for _, spine, ip in links)

    def bgp() -> tuple[bool, Any]:
        paths = session.vtysh(leaf, f"show bgp ipv4 unicast {prefix} json").get("paths", [])
        used = sorted(
            [hop["ip"], path["aspath"]["string"]]
            for path in paths
            if path.get("valid") and (path.get("multipath") or path.get("bestpath", {}).get("overall"))
            for hop in path["nexthops"]
        )
        return used == as_paths, {"paths": len(paths), "used": used}

    def zebra() -> tuple[bool, Any]:
        routes = session.vtysh(leaf, f"show ip route {prefix} json").get(prefix, [])
        installed = [route for route in routes if route.get("selected") and route.get("installed")]
        hops = sorted(
            [hop.get("ip"), hop.get("interfaceName")]
            for route in installed
            for hop in route["nexthops"]
            if hop.get("active") and hop.get("fib")
        )
        protocols = [route.get("protocol") for route in installed]
        return protocols == ["bgp"] and hops == uplinks, {"protocols": protocols, "nexthops": hops}

    def kernel() -> tuple[bool, Any]:
        routes = session.ip_json(leaf, "ip", "route", "show", prefix)
        if len(routes) != 1:
            return False, {"routes": routes}
        route = routes[0]
        nhid = route.get("nhid")
        if nhid is not None:
            members = _resolve(nhid, session.ip_json(leaf, "ip", "nexthop", "show"))
        elif "nexthops" in route:
            members = [(hop, hop["weight"]) for hop in route["nexthops"]]
        else:
            members = [(route, 1)]
        legs = sorted(([hop.get("gateway"), hop.get("dev")], weight, _usable(hop)) for hop, weight in members)
        observed = {
            "nhid": nhid,
            "nexthops": [hop for hop, _, _ in legs],
            "weights": [weight for _, weight, _ in legs],
            "unusable": [hop for hop, _, usable in legs if not usable],
        }
        equal = len(set(observed["weights"])) == 1
        return observed["nexthops"] == uplinks and equal and not observed["unusable"], observed

    def route_get() -> tuple[bool, Any]:
        route = session.ip_json(leaf, "ip", "route", "get", target, "from", source)[0]
        hop = [route.get("gateway"), route.get("dev")]
        return hop in uplinks, {"nexthop": hop}

    return [
        session.check("underlay.bgp-ecmp", leaf, {"prefix": prefix, "used": as_paths}, bgp),
        session.check("underlay.zebra-ecmp", leaf, {"prefix": prefix, "nexthops": uplinks}, zebra),
        session.check(
            "underlay.kernel-ecmp",
            leaf,
            {"prefix": prefix, "nexthops": uplinks, "equal_weights": True, "unusable": []},
            kernel,
        ),
        session.check("underlay.route-get", leaf, {"src": source, "dst": target, "one_of": uplinks}, route_get),
    ]


def overlay_absent(session: Session) -> list[dict]:
    """Lab 01 runs no overlay: no EVPN peers or VXLAN devices on routers, no IPv4 on host access ports."""
    manifest = session.manifest
    results = []
    for node in nodes(manifest, "spine", "leaf"):

        def probe(node: str = node) -> tuple[bool, Any]:
            summary = session.vtysh(node, "show bgp l2vpn evpn summary json")
            peers = {} if summary == {} else summary["peers"]
            if not isinstance(peers, dict):
                raise TypeError(f"EVPN summary peers are {type(peers).__name__}, not a mapping")
            vxlan = session.ip_json(node, "ip", "-d", "link", "show", "type", "vxlan")
            observed = {"evpn_peers": sorted(peers), "vxlan": sorted(link["ifname"] for link in vxlan)}
            return observed == {"evpn_peers": [], "vxlan": []}, observed

        results.append(session.check("underlay.no-overlay", node, {"evpn_peers": [], "vxlan": []}, probe))
    for host in nodes(manifest, "host"):
        for ifname, _, _ in node_links(manifest, host):

            def probe(host: str = host, ifname: str = ifname) -> tuple[bool, Any]:
                links = session.ip_json(host, "ip", "addr", "show", "dev", ifname)
                if not all(isinstance(link["addr_info"], list) for link in links):
                    raise TypeError(f"addr_info of {ifname} is not a list")
                names = [link["ifname"] for link in links]
                addresses = [addr["local"] for link in links for addr in link["addr_info"] if addr["family"] == "inet"]
                return names == [ifname] and not addresses, {"ifname": names, "ipv4": addresses}

            results.append(session.check("underlay.host-unaddressed", host, {"ifname": [ifname], "ipv4": []}, probe))
    return results


def _usable(hop: dict) -> bool:
    """The kernel lists the hop's flags and marks it neither dead nor linkdown."""
    flags = hop["flags"]
    return isinstance(flags, list) and not {"dead", "linkdown"} & set(flags)


def _resolve(nhid: int, objects: list[dict]) -> list[tuple[dict, int]]:
    """(nexthop object, weight) for each member of a kernel nexthop object, as `ip -j nexthop show` lists them.

    iproute2 prints a group member's weight only when it is not 1.
    """
    by_id = {obj["id"]: obj for obj in objects}
    if nhid not in by_id:
        raise LookupError(f"nhid {nhid} is absent from `ip nexthop show`")
    group = by_id[nhid].get("group")
    if not group:
        return [(by_id[nhid], 1)]
    missing = [member["id"] for member in group if member["id"] not in by_id]
    if missing:
        raise LookupError(f"nexthop group {nhid} members {missing} are absent from `ip nexthop show`")
    return [(by_id[member["id"]], member.get("weight", 1)) for member in group]
