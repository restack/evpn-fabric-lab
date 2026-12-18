from __future__ import annotations

from typing import TYPE_CHECKING, Any

from scripts.verify_overlay import _path, reflected_paths
from scripts.verify_underlay import nodes

if TYPE_CHECKING:
    from scripts.verify import Session


def checks(session: Session) -> list[dict]:
    manifest = session.manifest
    irb = manifest["irb"]
    results = [_type5_routes(session, node) for node in nodes(manifest, "spine", "leaf")]
    if irb["case"] == "stretched":
        return results
    external = irb["external"]
    for vtep in nodes(manifest, "leaf"):
        results.append(_macip(session, vtep))
        if external and vtep != external["border"]:
            results.append(_type5_paths(session, vtep))
    return results


def _object(value: Any, what: str) -> dict:
    if not isinstance(value, dict):
        raise TypeError(f"{what} is a JSON {type(value).__name__}, not an object")
    return value


def _counted(reply: dict, listed: dict[str, int], what: str) -> None:
    counts = {key: reply.get(key) for key in listed}
    if not all(type(count) is int for count in counts.values()) or counts != listed:
        raise ValueError(f"{what} counters {counts} disagree with the {listed} it lists")


def _evpn_table(session: Session, node: str, route_type: int) -> dict[str, dict[str, list[dict]]]:
    table = _object(session.vtysh(node, f"show bgp l2vpn evpn route detail type {route_type} json"), "EVPN table")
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
                "paths": sorted((_row(path, vni) for path in routes.get(rd, {}).get(prefix, [])), key=lambda row: row["peer"]),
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
