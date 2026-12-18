from __future__ import annotations

import json
from collections.abc import Iterator
from ipaddress import ip_network
from typing import TYPE_CHECKING, Any, NamedTuple

from scripts.verify_overlay import _fdb, _path, reflected_paths
from scripts.verify_underlay import node_links, nodes
from scripts.verify_vrf import UNREACHABLE_DEFAULT

if TYPE_CHECKING:
    from scripts.verify import Session

CONNECTED = ("connected", "local")


class Import(NamedTuple):
    origin: str
    nexthop: str
    dev: str
    onlink: bool
    peers: list[str]
    aspath: str


def checks(session: Session) -> Iterator[dict]:
    manifest = session.manifest
    irb = manifest["irb"]
    for node in nodes(manifest, "spine", "leaf"):
        yield _type5_routes(session, node)
    if irb["case"] == "stretched":
        return
    external = irb["external"]
    for vtep in nodes(manifest, "leaf"):
        yield _macip(session, vtep)
        if external and vtep != external["border"]:
            yield _type5_paths(session, vtep)
        imports = _imports(manifest, vtep)
        for check in (_vrf_bgp, _vrf_fib, _vrf_kernel, _neighbors, _l3_fdb):
            yield check(session, vtep, imports)


def _imports(manifest: dict, vtep: str) -> dict[str, Import]:
    irb, info = manifest["irb"], manifest["nodes"]
    rrs = sorted(info[spine]["router_id"] for spine in nodes(manifest, "spine"))

    def fabric(origin: str, aspath: str) -> Import:
        return Import(origin, info[origin]["vtep"], irb["l3svi"], True, rrs, aspath)

    found = {f"{info[access['host']]['ip']}/32": fabric(leaf, "") for leaf, access in irb["access"].items() if leaf != vtep}
    external = irb["external"]
    if external:
        asn = str(info[external["ce"]]["asn"])
        if vtep == external["border"]:
            [link] = [link for link in node_links(manifest, vtep) if link.peer == external["ce"]]
            found[external["approved"]] = Import(external["ce"], link.peer_ip, link.interface, False, [link.peer_ip], asn)
        else:
            found[external["approved"]] = fabric(external["border"], asn)
    return found


def _sorted(rows: Any) -> list[dict]:
    return sorted(rows, key=lambda row: json.dumps(row, sort_keys=True))


def _object(value: Any, what: str) -> dict:
    if not isinstance(value, dict):
        raise TypeError(f"{what} is a JSON {type(value).__name__}, not an object")
    return value


def _counted(reply: dict, listed: dict[str, int], what: str) -> None:
    counts = {key: reply.get(key) for key in listed}
    if not all(type(count) is int for count in counts.values()) or counts != listed:
        raise ValueError(f"{what} counters {counts} disagree with the {listed} it lists")


def _flag(row: dict, key: str) -> bool:
    value = row.get(key, False)
    if not isinstance(value, bool):
        raise ValueError(f"expected a boolean {key} flag, got {value!r}")
    return value


def _evpn_table(session: Session, node: str, route_type: int) -> dict[str, dict[str, list[dict]]]:
    table = session.vtysh(node, f"show bgp l2vpn evpn route detail type {route_type} json")
    routes = {
        rd: {
            prefix: [path for group in route["paths"] for path in (group if isinstance(group, list) else [group])]
            for prefix, route in entries.items()
            if prefix.startswith("[")
        }
        for rd, entries in table.items()
        if isinstance(entries, dict)
    }
    routes = {rd: found for rd, found in routes.items() if found}
    listed = {
        "numPrefix": sum(map(len, routes.values())),
        "numPaths": sum(len(paths) for found in routes.values() for paths in found.values()),
    }
    _counted(table, listed, f"type {route_type} table")
    return routes


def _type5_prefix(network: str) -> str:
    address, length = network.split("/")
    return f"[5]:[0]:[{length}]:[{address}]"


def _type5_routes(session: Session, node: str) -> dict:
    manifest = session.manifest
    external = manifest["irb"]["external"]
    expected = {}
    if external:
        expected = {manifest["nodes"][external["border"]]["l3rd"]: [_type5_prefix(external["approved"])]}

    def probe() -> tuple[bool, Any]:
        observed = {rd: sorted(found) for rd, found in _evpn_table(session, node, 5).items()}
        return observed == expected, observed

    return session.check("irb.type5-routes", node, expected, probe)


def _reflected(manifest: dict, origin: str, rts: list[str], aspath: list[dict]) -> list[dict]:
    rmac = manifest["nodes"][origin]["rmac"]
    return [{**row, "rts": sorted(rts), "rmacs": [rmac], "aspath": aspath} for row in reflected_paths(manifest, origin)]


def _row(path: dict, vni: str) -> dict:
    communities = path.get("extendedCommunity", {}).get("string", "").split()
    rmacs = sorted(community.removeprefix("Rmac:") for community in communities if community.startswith("Rmac:"))
    return {**_path(path, {"vni": vni}), "rmacs": rmacs, "aspath": path["aspath"]["segments"]}


def _evpn_paths(session: Session, check_id: str, node: str, route_type: int, wanted: list[tuple]) -> dict:
    expected = {prefix: {"rds": [rd], "paths": paths} for prefix, rd, _, paths in wanted}

    def probe() -> tuple[bool, Any]:
        routes = _evpn_table(session, node, route_type)
        observed = {
            prefix: {
                "rds": sorted(key for key, found in routes.items() if prefix in found),
                "paths": sorted(
                    (_row(path, vni) for path in routes.get(rd, {}).get(prefix, [])), key=lambda row: row["peer"]
                ),
            }
            for prefix, rd, vni, _ in wanted
        }
        return observed == expected, observed

    return session.check(check_id, node, expected, probe)


def _macip(session: Session, vtep: str) -> dict:
    manifest = session.manifest
    irb, info = manifest["irb"], manifest["nodes"]
    wanted = []
    for leaf, access in irb["access"].items():
        if leaf != vtep:
            host = info[access["host"]]
            prefix = f"[2]:[0]:[48]:[{host['mac']}]:[32]:[{host['ip']}]"
            paths = _reflected(manifest, leaf, [access["rt"], irb["l3rt"]], [])
            wanted.append((prefix, info[leaf]["rd"], f"{access['vni']}/{irb['l3vni']}", paths))
    return _evpn_paths(session, "irb.type2-macip", vtep, 2, wanted)


def _type5_paths(session: Session, vtep: str) -> dict:
    manifest = session.manifest
    irb = manifest["irb"]
    external = irb["external"]
    aspath = [{"type": "as-sequence", "list": [manifest["nodes"][external["ce"]]["asn"]]}]
    paths = _reflected(manifest, external["border"], [irb["l3rt"]], aspath)
    l3rd = manifest["nodes"][external["border"]]["l3rd"]
    wanted = [(_type5_prefix(external["approved"]), l3rd, str(irb["l3vni"]), paths)]
    return _evpn_paths(session, "irb.type5-paths", vtep, 5, wanted)


def _vrf_bgp(session: Session, vtep: str, imports: dict[str, Import]) -> dict:
    vrf = session.manifest["irb"]["vrf"]
    expected = {
        prefix: _sorted(
            {"peer": peer, "nexthops": [route.nexthop], "path": route.aspath, "valid": True} for peer in route.peers
        )
        for prefix, route in imports.items()
    }

    def probe() -> tuple[bool, Any]:
        observed = vrf_rib(session, vtep, vrf)
        return observed == expected, observed

    return session.check("irb.vrf-bgp", vtep, expected, probe)


def vrf_rib(session: Session, vtep: str, vrf: str) -> dict:
    reply = session.vtysh(vtep, f"show bgp vrf {vrf} ipv4 unicast json")
    if reply.get("vrfName") != vrf:
        raise ValueError(f"VRF BGP table is for VRF {reply.get('vrfName')!r}, not {vrf!r}")
    routes = _object(reply["routes"], "VRF BGP routes")
    _counted(reply, {"totalRoutes": len(routes), "totalPaths": sum(map(len, routes.values()))}, "VRF BGP table")
    return {
        prefix: _sorted(
            {"peer": path["peerId"], "nexthops": [hop["ip"] for hop in path["nexthops"]],
             "path": path["path"], "valid": _flag(path, "valid")}
            for path in paths
        )
        for prefix, paths in routes.items()
    }


def _vrf_fib(session: Session, vtep: str, imports: dict[str, Import]) -> dict:
    irb = session.manifest["irb"]
    expected = {
        prefix: [{"protocol": "bgp", "selected": True, "installed": True, "table": irb["table"],
                  "nexthops": [{"ip": route.nexthop, "interface": route.dev, "onLink": route.onlink}]}]
        for prefix, route in imports.items()
    }

    def probe() -> tuple[bool, Any]:
        observed = vrf_fib(session, vtep, irb)
        return observed == expected, observed

    return session.check("irb.vrf-fib", vtep, expected, probe)


def vrf_fib(session: Session, vtep: str, tenant: dict) -> dict:
    table = session.vtysh(vtep, f"show ip route vrf {tenant['vrf']} json")
    defaults = table.get("0.0.0.0/0", [])
    if not _rejects_default(defaults, tenant["table"]):
        raise ValueError(f"Expected only the unreachable default in {tenant['vrf']}, got {defaults}")
    observed = {
        prefix: [_fib_route(route) for route in routes if route["protocol"] not in CONNECTED]
        for prefix, routes in table.items()
        if prefix != "0.0.0.0/0"
    }
    return {prefix: routes for prefix, routes in observed.items() if routes}


def _rejects_default(routes: list, table: int) -> bool:
    if len(routes) != 1:
        return False
    route = routes[0]
    hops = route["nexthops"]
    return (
        route["protocol"] == "kernel" and route["table"] == table
        and route["installed"] is True and route["selected"] is True
        and len(hops) == 1 and hops[0].get("unreachable") is True and hops[0].get("fib") is True
    )


def _fib_route(route: dict) -> dict:
    hops = [hop for hop in route["nexthops"] if _flag(hop, "fib")]
    return {
        "protocol": route["protocol"], "table": route["table"],
        "selected": _flag(route, "selected"), "installed": _flag(route, "installed"),
        "nexthops": [
            {"ip": hop.get("ip"), "interface": hop.get("interfaceName"), "onLink": _flag(hop, "onLink")} for hop in hops
        ],
    }


def _vrf_kernel(session: Session, vtep: str, imports: dict[str, Import]) -> dict:
    vrf = session.manifest["irb"]["vrf"]
    expected = {
        prefix: [
            {"gateway": route.nexthop, "dev": route.dev, "protocol": "bgp", "flags": ["onlink"] if route.onlink else []}
        ]
        for prefix, route in imports.items()
    }

    def probe() -> tuple[bool, Any]:
        observed: dict[str, list[dict]] = {}
        routes = session.iproute_json(vtep, "ip", "route", "show", "vrf", vrf)
        defaults = [route for route in routes if route["dst"] == "default"]
        if defaults != [UNREACHABLE_DEFAULT]:
            raise ValueError(f"Expected only the unreachable default in {vrf}, got {defaults}")
        for route in routes:
            if route["dst"] != "default" and route.get("protocol") != "kernel":
                found = {key: route.get(key) for key in ("gateway", "dev", "protocol")}
                observed.setdefault(str(ip_network(route["dst"])), []).append({**found, "flags": sorted(route["flags"])})
        return observed == expected, observed

    return session.check("irb.vrf-kernel", vtep, expected, probe)


def _origins(manifest: dict, imports: dict[str, Import]) -> dict[str, dict]:
    return {route.origin: manifest["nodes"][route.origin] for route in imports.values() if route.onlink}


def _neighbors(session: Session, vtep: str, imports: dict[str, Import]) -> dict:
    irb = session.manifest["irb"]
    origins = _origins(session.manifest, imports)
    expected = _sorted(
        {"dst": info["vtep"], "lladdr": info["rmac"], "state": ["NOARP"], "extern_learn": True, "protocol": "zebra"}
        for info in origins.values()
    )

    def probe() -> tuple[bool, Any]:
        observed = _sorted(
            {"dst": entry.get("dst"), "lladdr": entry.get("lladdr"), "state": entry.get("state"),
             "extern_learn": entry.get("extern_learn", False) is None, "protocol": entry.get("protocol")}
            for entry in session.iproute_json(vtep, "ip", "neigh", "show", "vrf", irb["vrf"])
            if entry.get("dev") == irb["l3svi"]
        )
        return observed == expected, observed

    return session.check("irb.rmac-neighbors", vtep, expected, probe)


def _l3_fdb(session: Session, vtep: str, imports: dict[str, Import]) -> dict:
    manifest = session.manifest
    irb, evpn = manifest["irb"], manifest["evpn"]
    rmacs = {info["rmac"]: info["vtep"] for info in _origins(manifest, imports).values()}
    tunnel = {"ifname": evpn["vxlan"], "flags": ["extern_learn"]}
    expected = {
        mac: _fdb(
            [{**tunnel, "mac": mac, "vlan": irb["l3vlan"], "master": evpn["bridge"]},
             {**tunnel, "mac": mac, "dst": ip, "src_vni": irb["l3vni"], "flags": ["self", "extern_learn"]}],
            mac,
        )
        for mac, ip in sorted(rmacs.items())
    }

    def probe() -> tuple[bool, Any]:
        entries = [
            entry
            for entry in session.iproute_json(vtep, "bridge", "fdb", "show")
            if entry.get("ifname") == evpn["vxlan"]
            and (entry.get("src_vni") == irb["l3vni"]
                 or (entry.get("vlan") == irb["l3vlan"] and entry.get("state") != "permanent"))
        ]
        observed = {mac: _fdb(entries, mac) for mac in sorted({entry["mac"] for entry in entries})}
        return observed == expected, observed

    return session.check("irb.rmac-fdb", vtep, expected, probe)
