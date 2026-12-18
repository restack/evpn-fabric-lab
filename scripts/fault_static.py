from __future__ import annotations

import secrets

from scripts.verify_static import ZERO_MAC


def _roles(manifest: dict) -> dict[str, str]:
    return {name: node["role"] for name, node in manifest["nodes"].items()}


def access_mtu(manifest: dict, node: str) -> int:
    roles = _roles(manifest)
    (link,) = [link for link in manifest["links"]
               if node in (link["a"], link["b"]) and "host" in (roles[link["a"]], roles[link["b"]])]
    return link["mtu"]


def fabric_ends(manifest: dict) -> list[tuple[str, str, int]]:
    roles = _roles(manifest)
    ends = [(link[end], link[f"{end}_if"], link["mtu"]) for link in manifest["links"]
            if {roles[link["a"]], roles[link["b"]]} == {"leaf", "spine"} for end in ("a", "b")]
    return sorted(ends, key=lambda end: (roles[end[0]] != "leaf", end[0], end[1]))


def tunnel_names(manifest: dict) -> tuple[str, str]:
    return manifest["static"]["vxlan"], f"vxlan{manifest['vni'] + 1}"


def spare_mac() -> str:
    return "02:" + ":".join(f"{byte:02x}" for byte in secrets.token_bytes(5))


def tunnels(manifest: dict, links: list[dict], fdb: list[dict]) -> dict[str, dict | None]:
    found = {link.get("ifname"): link for link in links}
    out: dict[str, dict | None] = {}
    for name in tunnel_names(manifest):
        link = found.get(name)
        if link is None:
            out[name] = None
            continue
        info = link.get("linkinfo", {})
        data, port = info.get("info_data", {}), info.get("info_slave_data", {})
        flood = [{"dst": e.get("dst"), "flags": e.get("flags"), "state": e.get("state")} for e in fdb
                 if e.get("ifname") == name and e.get("mac") == ZERO_MAC]
        out[name] = {"kind": info.get("info_kind"), "vni": data.get("id"), "local": data.get("local"),
                     "port": data.get("port"), "df": data.get("df"), "vxlan_learning": data.get("learning"),
                     "master": link.get("master"), "mtu": link.get("mtu"), "up": "UP" in link.get("flags", []),
                     "learning": port.get("learning"), "flood": sorted(flood, key=str)}
    return out


def baseline_tunnels(manifest: dict, leaf: str) -> dict[str, dict | None]:
    static, nodes = manifest["static"], manifest["nodes"]
    peers = sorted(node["vtep"] for name, node in nodes.items() if node["role"] == "leaf" and name != leaf)
    vxlan, spare = tunnel_names(manifest)
    return {vxlan: {"kind": "vxlan", "vni": manifest["vni"], "local": nodes[leaf]["vtep"], "port": static["port"],
                    "df": static["df"], "vxlan_learning": False, "master": static["bridge"],
                    "mtu": access_mtu(manifest, leaf), "up": True, "learning": False,
                    "flood": [{"dst": peer, "flags": ["self"], "state": "permanent"} for peer in peers]},
            spare: None}


def cached_mtu(routes: list[dict]) -> int | None:
    return next((metric["mtu"] for route in routes for metric in route.get("metrics", []) if "mtu" in metric), None)


def route_mtu(rows: object, dst: str, src: str, dev: str | None = None) -> int | None:
    match rows:
        case [{"dst": found_dst, "from": found_src} as route] if (found_dst, found_src) == (dst, src) and (
                dev is None or route.get("dev") == dev):
            return cached_mtu(rows)
    pinned = f" oif {dev}" if dev else ""
    raise ValueError(f"route get {dst} from {src}{pinned} did not return that one route: {rows!r}")
