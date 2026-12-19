from __future__ import annotations

import re
from collections.abc import Iterator
from ipaddress import ip_interface
from typing import TYPE_CHECKING, Any, NamedTuple

if TYPE_CHECKING:
    from scripts.verify import Session

PING_COUNT = 3
PING = ("ping", "-n", "-c", str(PING_COUNT), "-i", "0.2", "-w", "3")


def nodes(manifest: dict, *roles: str) -> list[str]:
    return sorted(name for name, node in manifest["nodes"].items() if node["role"] in roles)


class LinkEndpoint(NamedTuple):
    interface: str
    peer: str
    peer_ip: str | None


def node_links(manifest: dict, node: str) -> list[LinkEndpoint]:
    found = []
    for link in manifest["links"]:
        for local, remote in (("a", "b"), ("b", "a")):
            if link[local] == node:
                found.append(LinkEndpoint(link[f"{local}_if"], link[remote], link.get(f"{remote}_ip")))
    return sorted(found, key=lambda link: link.interface)


def fabric_links(manifest: dict, node: str) -> list[LinkEndpoint]:
    roles = {name: info["role"] for name, info in manifest["nodes"].items()}
    return [
        link
        for link in node_links(manifest, node)
        if link.peer_ip is not None and "ce" not in (roles[node], roles[link.peer])
    ]


def loopbacks(manifest: dict, node: str) -> list[str]:
    info = manifest["nodes"][node]
    return [f"{ip}/32" for ip in (info["router_id"], info.get("vtep")) if ip]


def ping_counts(out: str) -> tuple[int, int]:
    match = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", out)
    if not match:
        raise ValueError(f"no ping summary in output: {out.strip()[-200:]!r}")
    sent, received = map(int, match.groups())
    return sent, received


def ping(session: Session, node: str, src: str, dst: str) -> tuple[bool, dict]:
    sent, received = ping_counts(session.exec(node, *PING, "-I", src, dst))
    return received >= PING_COUNT, {"src": src, "dst": dst, "transmitted": sent, "received": received}


def host_ping(session: Session, check_id: str, src: str, dst: str) -> dict:
    hosts = session.manifest["nodes"]
    source, target = hosts[src]["ip"], hosts[dst]["ip"]
    expected = {"src": source, "dst": target, "received": PING_COUNT}
    return session.check(check_id, src, expected, lambda: ping(session, src, source, target))


def evpn_peers(session: Session, node: str) -> list[str]:
    summary = session.vtysh(node, "show bgp l2vpn evpn summary json")
    peers = {} if summary == {} else summary["peers"]
    if not isinstance(peers, dict):
        raise TypeError(f"EVPN summary peers are {type(peers).__name__}, not a mapping")
    return sorted(peers)


def checks(session: Session) -> Iterator[dict]:
    manifest = session.manifest
    routers = nodes(manifest, "spine", "leaf")
    leaves = nodes(manifest, "leaf")
    allowed = sorted(prefix for node in routers for prefix in loopbacks(manifest, node))
    for node in routers:
        yield _sessions(session, node)
    for node in routers:
        required = sorted(prefix for leaf in leaves if leaf != node for prefix in loopbacks(manifest, leaf))
        yield _bgp_routes(session, node, required, allowed)
        yield _kernel_routes(session, node, required, allowed)
    pairs = [(leaf, remote) for leaf in leaves for remote in leaves if remote != leaf]
    for leaf, remote in pairs:
        yield from _ecmp(session, leaf, remote)
    for leaf, remote in pairs:
        for key, label in (("router_id", "router"), ("vtep", "vtep")):
            src, dst = manifest["nodes"][leaf][key], manifest["nodes"][remote][key]
            yield session.check(
                _pair_id(manifest, f"ping-{label}", remote),
                leaf,
                {"src": src, "dst": dst, "received": PING_COUNT},
                lambda leaf=leaf, src=src, dst=dst: ping(session, leaf, src, dst),
            )


def _pair_id(manifest: dict, name: str, remote: str) -> str:
    check_id = f"underlay.{name}"
    return check_id if len(nodes(manifest, "leaf")) <= 2 else f"{check_id}.{remote}"


def _sessions(session: Session, node: str) -> dict:
    manifest = session.manifest
    expected = {
        link.peer_ip: {"remoteAs": manifest["nodes"][link.peer]["asn"], "state": "Established"}
        for link in fabric_links(manifest, node)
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
    manifest = session.manifest
    expected = {"required": required, "allowed": allowed, "default": False}
    if "irb" in manifest or "tenancy" in manifest:
        links = fabric_links(manifest, node)
        expected["non_bgp"] = sorted(str(ip_interface(f"{link.peer_ip}/31").network) for link in links)

    def probe() -> tuple[bool, Any]:
        table = session.iproute_json(node, "ip", "route", "show")
        bgp = sorted(_prefix(route["dst"]) for route in table if route.get("protocol") == "bgp")
        passed, observed = _compare(bgp, required, allowed)
        observed["default"] = any(route["dst"] == "default" for route in table)
        passed = passed and not observed["default"]
        if "non_bgp" in expected:
            observed["non_bgp"] = sorted(route["dst"] for route in table if route.get("protocol") != "bgp")
            passed = passed and observed["non_bgp"] == expected["non_bgp"]
        return passed, observed

    return session.check("underlay.kernel-routes", node, expected, probe)


def _prefix(dst: str) -> str:
    return dst if "/" in dst else f"{dst}/32"


def _ecmp(session: Session, leaf: str, remote: str, *, exclude_spine: str | None = None) -> Iterator[dict]:
    manifest = session.manifest
    source, target = manifest["nodes"][leaf]["vtep"], manifest["nodes"][remote]["vtep"]
    prefix = f"{target}/32"
    links = [link for link in fabric_links(manifest, leaf) if link.peer != exclude_spine]
    uplinks = sorted([link.peer_ip, link.interface] for link in links)
    remote_asn = manifest["nodes"][remote]["asn"]
    as_paths = sorted([link.peer_ip, f"{manifest['nodes'][link.peer]['asn']} {remote_asn}"] for link in links)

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
        routes = session.iproute_json(leaf, "ip", "route", "show", prefix)
        if len(routes) != 1:
            return False, {"routes": routes}
        route = routes[0]
        nhid = route.get("nhid")
        if nhid is not None:
            members = _resolve(nhid, session.iproute_json(leaf, "ip", "nexthop", "show"))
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
        route = session.iproute_json(leaf, "ip", "route", "get", target, "from", source)[0]
        hop = [route.get("gateway"), route.get("dev")]
        return hop in uplinks, {"nexthop": hop}

    yield session.check(_pair_id(manifest, "bgp-ecmp", remote), leaf, {"prefix": prefix, "used": as_paths}, bgp)
    yield session.check(_pair_id(manifest, "zebra-ecmp", remote), leaf, {"prefix": prefix, "nexthops": uplinks}, zebra)
    yield session.check(
        _pair_id(manifest, "kernel-ecmp", remote),
        leaf,
        {"prefix": prefix, "nexthops": uplinks, "equal_weights": True, "unusable": []},
        kernel,
    )
    expected = {"src": source, "dst": target, "one_of": uplinks}
    yield session.check(_pair_id(manifest, "route-get", remote), leaf, expected, route_get)


def _vxlan_devices(session: Session, node: str) -> list[str]:
    # Before Linux loads vxlan, a type-filtered dump can contain only empty JSON objects.
    links = session.iproute_json(node, "ip", "-d", "link", "show")
    missing = {link.interface for link in node_links(session.manifest, node)}
    tunnels = []
    for link in links:
        name = link["ifname"]
        if not isinstance(name, str) or not name:
            raise ValueError(f"invalid interface name {name!r}")
        missing.discard(name)
        if name == "lo" and link.get("link_type") == "loopback":
            continue
        kind = link["linkinfo"]["info_kind"]
        if not isinstance(kind, str) or not kind:
            raise ValueError(f"missing link kind for {name}")
        if kind == "vxlan":
            tunnels.append(name)
    if missing:
        raise ValueError(f"incomplete link dump, missing {sorted(missing)}")
    return sorted(tunnels)


def overlay_absent(session: Session) -> list[dict]:
    manifest = session.manifest
    results = []
    for node in nodes(manifest, "spine", "leaf"):

        def probe(node: str = node) -> tuple[bool, Any]:
            peers = evpn_peers(session, node)
            observed = {"evpn_peers": peers, "vxlan": _vxlan_devices(session, node)}
            return observed == {"evpn_peers": [], "vxlan": []}, observed

        results.append(session.check("underlay.no-overlay", node, {"evpn_peers": [], "vxlan": []}, probe))
    for host in nodes(manifest, "host"):
        for ifname, _, _ in node_links(manifest, host):

            def probe(host: str = host, ifname: str = ifname) -> tuple[bool, Any]:
                links = session.iproute_json(host, "ip", "addr", "show", "dev", ifname)
                if not all(isinstance(link["addr_info"], list) for link in links):
                    raise TypeError(f"addr_info of {ifname} is not a list")
                names = [link["ifname"] for link in links]
                addresses = [addr["local"] for link in links for addr in link["addr_info"] if addr["family"] == "inet"]
                return names == [ifname] and not addresses, {"ifname": names, "ipv4": addresses}

            results.append(session.check("underlay.host-unaddressed", host, {"ifname": [ifname], "ipv4": []}, probe))
    return results


def _usable(hop: dict) -> bool:
    flags = hop["flags"]
    return isinstance(flags, list) and not {"dead", "linkdown"} & set(flags)


def _resolve(nhid: int, objects: list[dict]) -> list[tuple[dict, int]]:
    # iproute2 omits the weight of a group member when it is 1.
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
