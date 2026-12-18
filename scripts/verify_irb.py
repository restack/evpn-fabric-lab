from __future__ import annotations

from ipaddress import IPv4Network
from typing import TYPE_CHECKING

from scripts import verify_irb_routes, verify_overlay
from scripts.verify_static import _ports, _up
from scripts.verify_underlay import node_links

if TYPE_CHECKING:
    from scripts.verify import Session

LEARNED = ("REACHABLE", "STALE", "DELAY", "PROBE")


def imet(session: Session, viewer: str) -> dict:
    manifest = session.manifest
    expected, labels = {}, {}
    for leaf, segment in manifest["irb"]["access"].items():
        origin = manifest["nodes"][leaf]
        prefix = f"[3]:[0]:[32]:[{origin['vtep']}]"
        if viewer == leaf:
            paths = [{"peer": "0.0.0.0", "originator": None, "clusters": None, "locPrf": None,
                      "nexthop": origin["vtep"], "valid": True}]
        else:
            paths = verify_overlay.reflected_paths(manifest, leaf)
        expected[origin["rd"]] = {prefix: [{**path, "rts": [segment["rt"]]} for path in paths]}
        labels[origin["rd"]] = {"pmsi": {"tunnelType": verify_overlay.INGRESS_REPLICATION,
                                         "label": segment["vni"], "id": origin["vtep"]}}

    def probe():
        routes = verify_irb_routes._evpn_table(session, viewer, 3)
        observed = {
            rd: {
                prefix: sorted((verify_overlay._path(path, labels[rd]) for path in paths), key=lambda row: row["peer"])
                for prefix, paths in entries.items()
            }
            for rd, entries in routes.items()
        }
        return observed == expected, observed

    return session.check("irb.imet", viewer, expected, probe)


def gateway(session: Session, leaf: str) -> dict:
    manifest = session.manifest
    segment = manifest["irb"]["access"][leaf]
    host, ip = segment["host"], segment["gateway"]
    node = manifest["nodes"][host]
    (port,) = node_links(manifest, host)
    iface = port.interface
    expected = {
        "gateway": ip, "mac": segment["gateway_mac"], "dev": iface, "learned": True,
        "up": True, "mtu": _ports(manifest, host)[iface], "host_mac": node["mac"],
        "ipv4": [f"{node['ip']}/{IPv4Network(segment['subnet']).prefixlen}"],
        "routes": [
            {"dst": "default", "gateway": ip, "dev": iface, "flags": []},
            {"dst": segment["subnet"], "dev": iface, "protocol": "kernel", "scope": "link",
             "prefsrc": node["ip"], "flags": []},
        ],
    }

    def probe():
        addresses = session.iproute_json(host, "ip", "addr", "show")
        routes = session.iproute_json(host, "ip", "route", "show")
        neighbors = session.iproute_json(host, "ip", "neigh", "show", "nud", "all")
        (access,) = (row for row in addresses if row["ifname"] != "lo")
        (neighbor,) = (row for row in neighbors if row["dst"] == ip)
        (state,) = neighbor["state"]
        observed = {
            "gateway": neighbor["dst"], "mac": neighbor["lladdr"], "dev": neighbor["dev"], "learned": state in LEARNED,
            "up": _up(access) and access["ifname"] == iface, "mtu": access["mtu"], "host_mac": access["address"],
            "ipv4": [f"{row['local']}/{row['prefixlen']}" for row in access["addr_info"] if row["family"] == "inet"],
            "routes": routes,
        }
        return observed == expected, observed

    return session.check("irb.gateway", host, expected, probe)


def local_mac(session: Session, leaf: str) -> dict:
    manifest = session.manifest
    segment = manifest["irb"]["access"][leaf]
    (link,) = (link for link in node_links(manifest, leaf) if link.peer == segment["host"])
    host_mac = manifest["nodes"][segment["host"]]["mac"]
    local = {"type": "local", "intf": link.interface, "vlan": segment["vlan"], "isDuplicate": False}
    row = {"mac": host_mac, "ifname": link.interface, "master": manifest["evpn"]["bridge"],
           "vlan": segment["vlan"], "flags": [], "state": ""}
    expected = {"zebra": local, "fdb": [row], "unexpected": []}

    def probe():
        zebra = session.vtysh(leaf, f"show evpn mac vni {segment['vni']} json")["macs"][host_mac]
        entries = session.iproute_json(leaf, "bridge", "fdb", "show")
        unexpected = []
        if manifest["irb"]["case"] != "stretched":
            unexpected = [r for r in entries if "dst" in r and r.get("src_vni") != manifest["irb"]["l3vni"]]
        observed = {
            "zebra": {field: zebra[field] for field in local},
            "fdb": [r for r in entries if r["mac"] == host_mac],
            "unexpected": unexpected,
        }
        return observed == expected and zebra["isDuplicate"] is False, observed

    return session.check("irb.local-mac", leaf, expected, probe)
