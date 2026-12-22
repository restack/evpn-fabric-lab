from __future__ import annotations

import re
from collections.abc import Iterator
from ipaddress import ip_interface, ip_network
from typing import TYPE_CHECKING, Any, NamedTuple

from scripts.verify_underlay import PING_COUNT, node_links, nodes, ping

if TYPE_CHECKING:
    from scripts.verify import Session

APPROVED, RETURN, EXPORT, SEND = "APPROVED", "RETURN", "APPROVED-ONLY", "SEND"
LOCAL = "(unspec)"
STATIC = ("ip route ", "ipv6 route ")
PREFIX_LIST = re.compile(r"ip prefix-list (\S+) seq \d+ (.+)")
ROUTE_KEYS = ("type", "table", "dst", "gateway", "dev", "protocol", "scope", "prefsrc")


class End(NamedTuple):
    node: str
    asn: int
    ip: str
    interface: str


class Handoff(NamedTuple):
    vrf: str
    border: End
    ce: End
    approved: str
    rejected: str
    addresses: tuple[str, str]
    return_prefix: str
    origin: str
    reflectors: list[str]


def _handoff(manifest: dict) -> Handoff:
    irb, info = manifest["irb"], manifest["nodes"]
    external = irb["external"]
    if not external:
        raise ValueError(f"{manifest['lab']} has no external CE")
    border, ce = external["border"], external["ce"]
    border_if, ce_ip = _port(manifest, border, ce)
    ce_if, border_ip = _port(manifest, ce, border)
    origins = [
        info[leaf]["vtep"]
        for leaf, access in irb["access"].items()
        if f"{info[access['host']]['ip']}/32" == external["return_prefix"]
    ]
    if len(origins) != 1:
        raise ValueError(f"return prefix {external['return_prefix']} is not one access host /32")
    return Handoff(
        vrf=irb["vrf"],
        border=End(border, info[border]["asn"], border_ip, border_if),
        ce=End(ce, info[ce]["asn"], ce_ip, ce_if),
        approved=external["approved"],
        rejected=external["rejected"],
        addresses=(external["approved_ip"], external["rejected_ip"]),
        return_prefix=external["return_prefix"],
        origin=origins[0],
        reflectors=sorted(info[spine]["router_id"] for spine in nodes(manifest, "spine")),
    )


def _port(manifest: dict, node: str, peer: str) -> tuple[str, str]:
    links = [link for link in node_links(manifest, node) if link.peer == peer]
    if len(links) != 1 or links[0].peer_ip is None:
        raise ValueError(f"expected one addressed {node}-{peer} link, got {links}")
    return links[0].interface, links[0].peer_ip


def checks(session: Session) -> Iterator[dict]:
    ext = _handoff(session.manifest)
    yield _session(session, ext.border, ext.ce, ext.vrf)
    yield _session(session, ext.ce, ext.border, "default")
    yield _border_policy(session, ext)
    yield _ce_policy(session, ext)
    yield _originate(session, ext)
    yield _local_ping(session, ext)
    yield _import(session, ext)
    yield _border_return(session, ext)
    yield _ce_return(session, ext)


def border_checks(session: Session) -> Iterator[dict]:
    """The border1 half of checks(), for a CE that runs outside the deployment and cannot be read."""
    ext = _handoff(session.manifest)
    yield _session(session, ext.border, ext.ce, ext.vrf)
    yield _border_policy(session, ext)
    yield _import(session, ext)
    yield _border_return(session, ext)


def _session(session: Session, local: End, peer: End, vrf: str) -> dict:
    scope = "" if vrf == "default" else f"vrf {vrf} "
    expected = {
        "vrfName": vrf,
        "as": local.asn,
        "peers": {peer.ip: {"remoteAs": peer.asn, "localAs": local.asn, "state": "Established"}},
    }

    def probe() -> tuple[bool, Any]:
        summary = session.vtysh(local.node, f"show bgp {scope}ipv4 unicast summary json")
        peers = summary["peers"]
        observed = {
            "vrfName": summary["vrfName"],
            "as": summary["as"],
            "peers": {ip: _pick(peers[ip], "remoteAs", "localAs", "state") for ip in peers},
        }
        return observed == expected, observed

    return session.check("ce.session", local.node, expected, probe)


def _border_policy(session: Session, ext: Handoff) -> dict:
    ce = ext.ce.ip
    expected = {
        "prefix_lists": {APPROVED: [f"permit {ext.approved}"], RETURN: [f"permit {ext.return_prefix}"]},
        "route_maps": {EXPORT: [["permit", [f"match ip address prefix-list {APPROVED}"]]]},
        "ipv4": sorted([f"neighbor {ce} prefix-list {APPROVED} in", f"neighbor {ce} prefix-list {RETURN} out"]),
        "evpn": [f"advertise ipv4 unicast route-map {EXPORT}"],
        "static": [],
    }
    router = f"router bgp {ext.border.asn} vrf {ext.vrf}"
    return _policy(session, ext.border.node, router, ce, expected)


def _ce_policy(session: Session, ext: Handoff) -> dict:
    border = ext.border.ip
    expected = {
        "prefix_lists": {SEND: sorted(f"permit {prefix}" for prefix in (ext.approved, ext.rejected)),
                         RETURN: [f"permit {ext.return_prefix}"]},
        "route_maps": {},
        "ipv4": sorted([
            f"network {ext.approved}",
            f"network {ext.rejected}",
            f"neighbor {border} prefix-list {RETURN} in",
            f"neighbor {border} prefix-list {SEND} out",
        ]),
        "evpn": [],
        "static": [],
    }
    return _policy(session, ext.ce.node, f"router bgp {ext.ce.asn}", border, expected)


def _policy(session: Session, node: str, router: str, peer: str, expected: dict) -> dict:
    benign = {f"neighbor {peer} activate", f"neighbor {peer} soft-reconfiguration inbound"}

    def probe() -> tuple[bool, Any]:
        tree = _tree(session.exec(node, "vtysh", "-c", "show running-config"))
        top = tree.get((), [])
        lists = [match.groups() for line in top if (match := PREFIX_LIST.fullmatch(line))]
        observed = {
            "prefix_lists": {name: sorted(entry for found, entry in lists if found == name)
                             for name in expected["prefix_lists"]},
            "route_maps": {name: [[line.split()[2], tree.get((line,), [])]
                                  for line in top if line.startswith(f"route-map {name} ")]
                           for name in expected["route_maps"]},
            "ipv4": sorted(line for line in tree.get((router, "address-family ipv4 unicast"), [])
                           if line not in benign),
            "evpn": [line for line in tree.get((router, "address-family l2vpn evpn"), [])
                     if line.startswith(("advertise", "default-originate"))],
            "static": [line for body in tree.values() for line in body if line.startswith(STATIC)],
        }
        return observed == expected, observed

    return session.check("ce.policy", node, expected, probe)


def _tree(config: str) -> dict[tuple[str, ...], list[str]]:
    tree: dict[tuple[str, ...], list[str]] = {}
    stack: list[tuple[int, str]] = []
    for raw in config.splitlines():
        line = raw.strip()
        if line in {"", "!", "end", "exit", "exit-vrf", "exit-address-family"}:
            continue
        depth = len(raw) - len(raw.lstrip())
        while stack and stack[-1][0] >= depth:
            stack.pop()
        tree.setdefault(tuple(header for _, header in stack), []).append(line)
        stack.append((depth, line))
    return tree


def _originate(session: Session, ext: Handoff) -> dict:
    node, prefixes = ext.ce.node, (ext.approved, ext.rejected)
    local = [{"peer": LOCAL, "nexthops": ["0.0.0.0"], "path": "", "valid": True, "bestpath": True}]
    expected = {
        "addresses": {ip: [ip_network(prefix).prefixlen] for ip, prefix in zip(ext.addresses, prefixes)},
        "originated": {prefix: local for prefix in prefixes},
        "advertised": sorted(prefixes),
        "total": len(prefixes),
    }

    def probe() -> tuple[bool, Any]:
        found = [
            (addr["local"], addr["prefixlen"])
            for link in session.iproute_json(node, "ip", "addr", "show")
            for addr in link["addr_info"]
            if addr["family"] == "inet"
        ]
        routes = session.vtysh(node, "show bgp ipv4 unicast json")["routes"]
        sent = session.vtysh(node, f"show bgp ipv4 unicast neighbors {ext.border.ip} advertised-routes json")
        observed = {
            "addresses": {ip: [length for local, length in found if local == ip] for ip in ext.addresses},
            "originated": {prefix: [_path(path) for path in routes[prefix]] if prefix in routes else []
                           for prefix in prefixes},
            "advertised": sorted(sent["advertisedRoutes"]),
            "total": sent["totalPrefixCounter"],
        }
        return observed == expected, observed

    return session.check("ce.originate", node, expected, probe)


def _local_ping(session: Session, ext: Handoff) -> dict:
    node = ext.ce.node
    expected = [{"src": ip, "dst": ip, "received": PING_COUNT} for ip in ext.addresses]

    def probe() -> tuple[bool, Any]:
        results = [ping(session, node, ip, ip) for ip in ext.addresses]
        return all(passed for passed, _ in results), [observed for _, observed in results]

    return session.check("ce.local-ping", node, expected, probe)


def _import(session: Session, ext: Handoff) -> dict:
    node, ce, path = ext.border.node, ext.ce.ip, str(ext.ce.asn)
    neighbor = f"show bgp vrf {ext.vrf} ipv4 unicast neighbors {ce}"
    expected = {
        "received": {prefix: {"nextHop": ce, "path": path} for prefix in (ext.approved, ext.rejected)},
        "counters": {"totalPrefixCounter": 2, "filteredPrefixCounter": 1},
        "accepted": {ext.approved: [{"peer": ce, "nexthops": [ce], "path": path, "valid": True, "bestpath": True}]},
        "from_ce": [ext.approved],
        "rejected_in_vrf": False,
    }

    def probe() -> tuple[bool, Any]:
        received = session.vtysh(node, f"{neighbor} received-routes json")
        accepted = session.vtysh(node, f"{neighbor} routes json")["routes"]
        table = session.vtysh(node, f"show bgp vrf {ext.vrf} ipv4 unicast json")["routes"]
        routes = received["receivedRoutes"]
        observed = {
            "received": {prefix: _pick(routes[prefix], "nextHop", "path") for prefix in routes},
            "counters": _pick(received, "totalPrefixCounter", "filteredPrefixCounter"),
            "accepted": {prefix: [_path(path) for path in accepted[prefix]] for prefix in accepted},
            "from_ce": sorted(prefix for prefix in table if any(path["peerId"] == ce for path in table[prefix])),
            "rejected_in_vrf": ext.rejected in table,
        }
        return observed == expected, observed

    return session.check("ce.import", node, expected, probe)


def _border_return(session: Session, ext: Handoff) -> dict:
    node, prefix = ext.border.node, ext.return_prefix
    expected = {
        "imported": [{"peer": rr, "nexthops": [ext.origin], "valid": True} for rr in ext.reflectors],
        "best": 1,
        "advertised": [prefix],
        "total": 1,
    }

    def probe() -> tuple[bool, Any]:
        table = session.vtysh(node, f"show bgp vrf {ext.vrf} ipv4 unicast json")["routes"]
        sent = session.vtysh(node, f"show bgp vrf {ext.vrf} ipv4 unicast neighbors {ext.ce.ip} advertised-routes json")
        paths = [_path(path) for path in table[prefix]] if prefix in table else []
        observed = {
            "imported": sorted((_pick(path, "peer", "nexthops", "valid") for path in paths), key=lambda path: path["peer"]),
            "best": sum(path.get("bestpath") is True for path in paths),
            "advertised": sorted(sent["advertisedRoutes"]),
            "total": sent["totalPrefixCounter"],
        }
        return observed == expected, observed

    return session.check("ce.return", node, expected, probe)


def _ce_return(session: Session, ext: Handoff) -> dict:
    border, ce = ext.border, ext.ce
    connected = str(ip_interface(f"{ce.ip}/31").network)
    expected = {
        "learned": {ext.return_prefix: [
            {"peer": border.ip, "nexthops": [border.ip], "path": str(border.asn), "valid": True, "bestpath": True}
        ]},
        "rib": {ext.return_prefix: [{
            "protocol": "bgp", "selected": True, "installed": True,
            "nexthops": [{"ip": border.ip, "interfaceName": ce.interface, "active": True, "fib": True}],
        }]},
        "kernel": sorted([
            {"dst": connected, "dev": ce.interface, "protocol": "kernel", "scope": "link", "prefsrc": ce.ip},
            {"dst": ext.return_prefix, "gateway": border.ip, "dev": ce.interface, "protocol": "bgp"},
        ], key=lambda route: route["dst"]),
    }

    def probe() -> tuple[bool, Any]:
        routes = session.vtysh(ce.node, "show bgp ipv4 unicast json")["routes"]
        learned = {prefix: [_path(path) for path in routes[prefix] if path["peerId"] != LOCAL] for prefix in routes}
        rib = session.vtysh(ce.node, "show ip route json")
        table = session.iproute_json(ce.node, "ip", "route", "show", "table", "all")
        observed = {
            "learned": {prefix: paths for prefix, paths in learned.items() if paths},
            "rib": {prefix: [_rib(entry) for entry in rib[prefix]] for prefix in rib
                    if any(entry["protocol"] not in ("connected", "local") for entry in rib[prefix])},
            "kernel": sorted((_route(route) for route in table if _forwarding(route)), key=lambda route: route["dst"]),
        }
        return observed == expected, observed

    return session.check("ce.return", ce.node, expected, probe)


def _pick(item: dict, *keys: str) -> dict:
    return {key: item[key] for key in keys if key in item}


def _path(path: dict) -> dict:
    return {"peer": path["peerId"], "nexthops": [hop["ip"] for hop in path["nexthops"]],
            **_pick(path, "path", "valid", "bestpath")}


def _rib(entry: dict) -> dict:
    return {**_pick(entry, "protocol", "selected", "installed"),
            "nexthops": [_pick(hop, "ip", "interfaceName", "active", "fib") for hop in entry["nexthops"]]}


def _forwarding(route: dict) -> bool:
    return route.get("table") != "local" and ":" not in route["dst"]


def _route(route: dict) -> dict:
    dst = route["dst"]
    return {**_pick(route, *ROUTE_KEYS), "dst": dst if dst == "default" else str(ip_network(dst))}
