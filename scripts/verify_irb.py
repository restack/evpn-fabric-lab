from __future__ import annotations

from ipaddress import IPv4Network
from typing import TYPE_CHECKING

from scripts import verify_ce, verify_irb_routes, verify_irb_wire, verify_overlay, verify_underlay, verify_vrf
from scripts.runtime import LABS, Interrupted, handle_termination
from scripts.verify_static import _ports, _up, link_mtu
from scripts.verify_underlay import PING_COUNT, node_links, nodes, ping

if TYPE_CHECKING:
    from scripts.verify import Session

LEARNED = ("REACHABLE", "STALE", "DELAY", "PROBE")


def checks(session: Session, *, ce_reachable: bool = True) -> list[dict]:
    """With ce_reachable False, every check that reads the CE or captures on it is left out (EVE-hosted CE)."""
    manifest = session.manifest
    lab = manifest["lab"]
    irb = manifest.get("irb")
    case = LABS[lab].case
    if not case or manifest.get("overlay") != "ibgp" or not isinstance(irb, dict) or irb.get("case") != case:
        raise ValueError(f"{lab} needs its own IRB manifest and the ibgp overlay")
    access = irb.get("access")
    hosts = {"leaf1": "hosta", "leaf2": "hostb"}
    if not isinstance(access, dict) or set(access) != set(hosts) or any(
        not isinstance(access[leaf], dict) or access[leaf].get("host") != host for leaf, host in hosts.items()
    ):
        raise ValueError(f"{lab} needs one access segment on each host leaf")
    external = irb.get("external")
    leaves = set(nodes(manifest, "leaf"))
    border = leaves - access.keys()
    ce = nodes(manifest, "ce")
    if case == "external":
        valid = (isinstance(external, dict) and len(border) == 1 and external.get("border") in border
                 and ce == [external.get("ce")])
    else:
        valid = "external" in irb and external is None and not border and not ce
    if not valid or not access.keys() <= leaves:
        raise ValueError(f"{lab} has inconsistent border and CE membership")
    if not ce_reachable and case != "external":
        raise ValueError(f"{lab} has no CE to leave out")
    results: list[dict] = []
    try:
        with handle_termination():
            _sequence(session, results, ce_reachable)
    except KeyboardInterrupt as exc:
        raise Interrupted(results + getattr(exc, "checks", [])) from exc
    return results


def _sequence(session: Session, results: list[dict], ce_reachable: bool = True) -> None:
    manifest = session.manifest
    irb = manifest["irb"]
    stretched = irb["case"] == "stretched"
    results.extend(verify_underlay.checks(session))
    roles = ("spine", "ce") if ce_reachable else ("spine",)
    results.extend(link_mtu(session, "irb.link-mtu", node) for node in nodes(manifest, *roles))
    results.extend(verify_overlay._sessions(session, node) for node in nodes(manifest, "spine", "leaf"))
    for leaf in nodes(manifest, "leaf"):
        results.extend(verify_vrf.checks(session, leaf))
        results.append(imet(session, leaf))
        if stretched:
            results.append(verify_overlay._flood(session, leaf))
    if not all(c["passed"] for c in results):
        return

    if stretched:
        results.extend(verify_irb_wire.gateways(session))
    else:
        results.extend(_prime(session, segment) for segment in irb["access"].values())
    for leaf, segment in irb["access"].items():
        results.append(gateway(session, segment))
        results.append(local_mac(session, leaf))
        if stretched:
            (remote,) = (name for name in irb["access"] if name != leaf)
            host = irb["access"][remote]["host"]
            prefix = f"[2]:[0]:[48]:[{manifest['nodes'][host]['mac']}]"
            results.append(verify_overlay._reflected(session, "overlay.type2-paths", leaf, remote, 2, prefix))
            results.append(verify_overlay._remote_mac(session, leaf, remote, host))
    results.extend(verify_irb_routes.checks(session))
    if irb["external"]:
        results.extend(verify_ce.checks(session) if ce_reachable else verify_ce.border_checks(session))
    if all(c["passed"] for c in results):
        wire = verify_irb_wire.checks(session) if ce_reachable else verify_irb_wire.checks(session, ce_tap=False)
        results.extend(wire)


def _prime(session: Session, segment: dict) -> dict:
    host = segment["host"]
    src, dst = session.manifest["nodes"][host]["ip"], segment["gateway"]
    expected = {"src": src, "dst": dst, "received": PING_COUNT}
    return session.check("irb.gateway-ping", host, expected, lambda: ping(session, host, src, dst))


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


def gateway(session: Session, segment: dict, *, check_id: str = "irb.gateway") -> dict:
    manifest = session.manifest
    host, ip = segment["host"], segment["gateway"]
    node = manifest["nodes"][host]
    if manifest.get("ai"):
        iface = segment["host_if"]
    else:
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
        if manifest.get("ai"):
            addresses = [row for row in addresses if row["ifname"] == iface]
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

    return session.check(check_id, host, expected, probe)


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
