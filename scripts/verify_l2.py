from __future__ import annotations

import importlib
import ipaddress
import json
from typing import TYPE_CHECKING, Any

from scripts import verify_underlay
from scripts.runtime import LABS, Interrupted, handle_termination
from scripts.verify_capture import VXLAN_PORT
from scripts.verify_overlay import FDB_FIELDS, ZERO_MAC, _flood, _reflected, _remote_mac, _sessions
from scripts.verify_static import _linkinfo, _ports, _up
from scripts.verify_underlay import LinkEndpoint, host_ping, node_links, nodes

if TYPE_CHECKING:
    from scripts.verify import Session

EVPN_KEYS = ("asn", "rt", "local_preference", "vlan", "vni", "bridge", "vxlan")
PORT_KEYS = ("state", "learning", "flood", "bcast_flood", "neigh_suppress", "neigh_vlan_suppress", "vlan_tunnel")
VXLAN_KEYS = ("local", "port", "external", "vnifilter", "learning", "proxy", "remote", "group")


def checks(session: Session, *, learn: bool) -> list[dict]:
    _require(session.manifest)
    results: list[dict] = []
    try:
        with handle_termination():
            _sequence(session, results, learn)
    except KeyboardInterrupt as exc:
        raise Interrupted(results + getattr(exc, "checks", [])) from exc
    return results


def _sequence(session: Session, results: list[dict], learn: bool) -> None:
    manifest = session.manifest
    routers, leaves, hosts = nodes(manifest, "spine", "leaf"), nodes(manifest, "leaf"), nodes(manifest, "host")
    pairs = [(leaf, remote) for leaf in leaves for remote in leaves if remote != leaf]
    results.extend(verify_underlay.checks(session))
    results.extend(_sessions(session, node) for node in routers)
    results.extend(_vxlan_inventory(session, node) for node in routers)
    for leaf in leaves:
        results.append(_svd(session, leaf))
        results.append(_no_svi(session, leaf))
        results.append(_local_vni(session, leaf))
    for leaf, remote in pairs:
        results.append(_reflected(session, "overlay.type3-paths", leaf, remote, 3, _type3(manifest, remote)))
    results.extend(_flood(session, leaf) for leaf in leaves)
    results.extend(_routes(session, "l2.routes-before-traffic", leaf, learned=False) for leaf in leaves)
    results.extend(_tunnels(session, "l2.tunnels-before-traffic", leaf, learned=False) for leaf in leaves)
    if _passed(results):
        results += _stage("verify_arp", session)
        results.extend(host_ping(session, "overlay.host-ping", src, dst) for src in hosts for dst in hosts if dst != src)
        for leaf, remote in pairs:
            for host in _hosts(manifest, remote):
                results.append(_reflected(session, "overlay.type2-paths", leaf, remote, 2, _type2(manifest, host)))
                results.append(_remote_mac(session, leaf, remote, host))
        results.extend(_routes(session, "l2.routes-after-traffic", leaf, learned=True) for leaf in leaves)
        results.extend(_tunnels(session, "l2.tunnels-after-traffic", leaf, learned=True) for leaf in leaves)
    else:
        results.append(_skipped("l2.tenant-traffic", hosts[0], "no tenant ARP or ping was sent", results))
    if learn:
        if _passed(results):
            results += _stage("verify_svi", session)
        else:
            results.append(_skipped("l2.svi-experiment", leaves[0], "no temporary SVI was added", results))


def _require(manifest: dict) -> None:
    lab, evpn, svi = manifest["lab"], manifest.get("evpn"), manifest.get("svi")
    if manifest.get("overlay") != "ibgp" or LABS[lab].overlay != "ibgp" or not LABS[lab].svi:
        raise ValueError(f"{lab} with overlay {manifest.get('overlay')!r} is not an EVPN bridging lab on the ibgp overlay")
    if not isinstance(evpn, dict) or not set(EVPN_KEYS) <= evpn.keys() or evpn["vni"] != manifest.get("vni"):
        raise ValueError(f"{lab} needs manifest evpn with {', '.join(EVPN_KEYS)} and the manifest VNI")
    leaves = nodes(manifest, "leaf")
    addresses = svi.get("addresses") if isinstance(svi, dict) else None
    if not isinstance(addresses, dict) or svi.get("ifname") != f"vlan{evpn['vlan']}" or sorted(addresses) != leaves:
        raise ValueError(f"{lab} needs manifest svi vlan{evpn['vlan']} with one address for each of {', '.join(leaves)}")
    subnets = {ipaddress.ip_interface(address).network for address in addresses.values()}
    hosts = [ipaddress.ip_address(manifest["nodes"][host]["ip"]) for host in nodes(manifest, "host")]
    if len(subnets) != 1 or not all(ip in next(iter(subnets)) for ip in hosts):
        raise ValueError(f"{lab} SVI addresses {sorted(addresses.values())} do not share one subnet with every host")


def _passed(results: list[dict]) -> bool:
    return all(check.get("passed") is True for check in results)


def _stage(module: str, session: Session) -> list[dict]:
    found = importlib.import_module(f"scripts.{module}").checks(session)
    if not isinstance(found, list) or not found:
        raise TypeError(f"scripts.{module}.checks returned {found!r}, not a list of checks")
    return found


def _skipped(check_id: str, node: str, outcome: str, earlier: list[dict]) -> dict:
    failed = [[check.get("id"), check.get("node")] for check in earlier if check.get("passed") is not True]
    return {
        "id": check_id,
        "passed": False,
        "node": node,
        "expected": {"failed_before": []},
        "observed": {"failed_before": failed},
        "evidence": "",
        "attempts": 0,
        "error": f"{len(failed)} earlier checks failed, so {outcome}",
    }


def _access(manifest: dict, leaf: str) -> list[LinkEndpoint]:
    return [link for link in node_links(manifest, leaf) if manifest["nodes"][link.peer]["role"] == "host"]


def _hosts(manifest: dict, leaf: str) -> list[str]:
    return [link.peer for link in _access(manifest, leaf)]


def _type3(manifest: dict, leaf: str) -> str:
    return f"[3]:[0]:[32]:[{manifest['nodes'][leaf]['vtep']}]"


def _type2(manifest: dict, host: str) -> str:
    return f"[2]:[0]:[48]:[{manifest['nodes'][host]['mac']}]"


def _listed(item: Any, found: list, where: str) -> None:
    if item not in found:
        raise LookupError(f"{item} is missing from {where}, so nothing absent there can be trusted")


def _sorted(entries) -> list[dict]:
    return sorted(entries, key=lambda entry: json.dumps(entry, sort_keys=True))


def _between(found: list, required: list, allowed: list) -> bool:
    return all(item in found for item in required) and all(item in allowed for item in found)


def _vxlan_inventory(session: Session, node: str) -> dict:
    manifest = session.manifest
    expected = {"vxlan": [manifest["evpn"]["vxlan"]] if manifest["nodes"][node]["role"] == "leaf" else []}

    def probe() -> tuple[bool, Any]:
        links = session.iproute_json(node, "ip", "-d", "link", "show", "type", "vxlan")
        observed = {"vxlan": sorted(link["ifname"] for link in links)}
        return observed == expected, observed

    return session.check("l2.vxlan-inventory", node, expected, probe)


def _svd(session: Session, leaf: str, *, bond: str | None = None, flood: bool = True) -> dict:
    manifest = session.manifest
    evpn, vtep = manifest["evpn"], manifest["nodes"][leaf]["vtep"]
    bridge, vxlan, vlan = evpn["bridge"], evpn["vxlan"], evpn["vlan"]
    port = {"state": "forwarding", "flood": True, "bcast_flood": True, "neigh_suppress": False, "neigh_vlan_suppress": False}
    physical = [link.interface for link in _access(manifest, leaf)]
    access = [bond] if bond else physical
    expected = {
        "mtus": dict.fromkeys([bridge, vxlan, *physical, *access], _ports(manifest, leaf)[physical[0]]),
        "bridge": {"kind": "bridge", "vlan_filtering": 1, "up": True},
        "vxlan": {
            "kind": "vxlan", "local": vtep, "port": VXLAN_PORT, "external": True, "vnifilter": True, "learning": False,
            "proxy": False, "remote": None, "group": None, "master": bridge, "up": True,
        },
        "ports": {
            **{ifname: {**port, "learning": True, "vlan_tunnel": False, "flood": flood, "bcast_flood": flood}
               for ifname in access},
            vxlan: {**port, "learning": False, "vlan_tunnel": True},
        },
        "vlans": {
            **{ifname: [{"vlan": vlan, "flags": ["Egress Untagged", "PVID"]}] for ifname in access},
            vxlan: [{"vlan": vlan, "flags": []}],
        },
        "vnis": {vxlan: [{"vni": evpn["vni"]}]},
        "zebra": {"vni": evpn["vni"], "type": "L2", "vlan": vlan, "bridge": bridge, "vxlanInterface": vxlan, "vtepIp": vtep},
    }
    if "multihoming" in manifest:
        expected["tunnels"] = [{"ifname": vxlan, "tunnels": [{"vlan": vlan, "tunid": evpn["vni"]}]}]

    def probe() -> tuple[bool, Any]:
        links = {link["ifname"]: link for link in session.iproute_json(leaf, "ip", "-d", "link", "show")}
        kind, data, _ = _linkinfo(links.get(bridge, {}))
        vx_kind, vx_data, _ = _linkinfo(links.get(vxlan, {}))
        vlans = session.iproute_json(leaf, "bridge", "vlan", "show")
        zebra = session.vtysh(leaf, f"show evpn vni {evpn['vni']} json")
        observed = {
            "mtus": {name: links.get(name, {}).get("mtu") for name in expected["mtus"]},
            "bridge": {"kind": kind, "vlan_filtering": data.get("vlan_filtering"), "up": _up(links.get(bridge, {}))},
            "vxlan": {
                "kind": vx_kind,
                **{key: vx_data.get(key) for key in VXLAN_KEYS},
                "master": links.get(vxlan, {}).get("master"),
                "up": _up(links.get(vxlan, {})),
            },
            "ports": {
                name: {key: _linkinfo(link)[2].get(key) for key in PORT_KEYS}
                for name, link in links.items()
                if link.get("master") == bridge
            },
            "vlans": {
                entry["ifname"]: [{**row, "flags": sorted(row.get("flags", []))} for row in entry["vlans"]]
                for entry in vlans
                if entry["ifname"] != bridge
            },
            "vnis": {entry["ifname"]: entry["vnis"] for entry in session.iproute_json(leaf, "bridge", "vni", "show")},
            "zebra": {key: zebra.get(key) for key in expected["zebra"]},
        }
        if "tunnels" in expected:
            observed["tunnels"] = session.iproute_json(leaf, "bridge", "vlan", "tunnelshow")
        return observed == expected, observed

    return session.check("l2.svd", leaf, expected, probe)


def _no_svi(session: Session, leaf: str) -> dict:
    manifest = session.manifest
    evpn, vtep = manifest["evpn"], manifest["nodes"][leaf]["vtep"]
    subnet = ipaddress.ip_interface(manifest["svi"]["addresses"][leaf]).network
    expected = {"vlan_devices": [], "bridge_vlans": [], "tenant_addresses": [], "zebra_svi": None}

    def probe() -> tuple[bool, Any]:
        links = session.iproute_json(leaf, "ip", "-d", "link", "show")
        vlans = session.iproute_json(leaf, "bridge", "vlan", "show")
        interfaces = session.iproute_json(leaf, "ip", "addr", "show")
        addresses = [(link["ifname"], addr) for link in interfaces for addr in link["addr_info"]]
        zebra = session.vtysh(leaf, f"show evpn vni {evpn['vni']} json")
        _listed(evpn["bridge"], [link["ifname"] for link in links], "`ip -d link show`")
        _listed(evpn["vxlan"], [entry["ifname"] for entry in vlans], "`bridge vlan show`")
        _listed(vtep, [addr.get("local") for _, addr in addresses], "`ip addr show`")
        _listed(evpn["vni"], [zebra.get("vni")], f"`show evpn vni {evpn['vni']}`")
        observed = {
            "vlan_devices": sorted(link["ifname"] for link in links if _linkinfo(link)[0] == "vlan"),
            "bridge_vlans": sorted(
                row["vlan"] for entry in vlans if entry["ifname"] == evpn["bridge"] for row in entry["vlans"]
            ),
            "tenant_addresses": sorted(
                f"{addr['local']}/{addr['prefixlen']} on {name}"
                for name, addr in addresses
                if addr.get("family") == "inet" and ipaddress.ip_address(addr["local"]) in subnet
            ),
            "zebra_svi": zebra.get("sviInterface"),
        }
        return observed == expected, observed

    return session.check("l2.no-svi", leaf, {"subnet": str(subnet), **expected}, probe)


def _local_vni(session: Session, leaf: str) -> dict:
    manifest = session.manifest
    evpn, node = manifest["evpn"], manifest["nodes"][leaf]
    expected = {
        "vni": evpn["vni"],
        "type": "L2",
        "inKernel": "True",
        "rd": node["rd"],
        "originatorIp": node["vtep"],
        "importRts": [evpn["rt"]],
        "exportRts": [evpn["rt"]],
        "advertiseGatewayMacip": "Disabled",
        "advertiseSviMacIp": "Disabled",
    }

    def probe() -> tuple[bool, Any]:
        reply = session.vtysh(leaf, f"show bgp l2vpn evpn vni {evpn['vni']} json")
        observed = {key: reply.get(key) for key in expected}
        return observed == expected, observed

    return session.check("l2.local-vni", leaf, expected, probe)


def _routes(session: Session, check_id: str, leaf: str, *, learned: bool) -> dict:
    manifest = session.manifest
    vni = manifest["evpn"]["vni"]
    required, allowed = [], []
    for origin in nodes(manifest, "leaf"):
        rd = manifest["nodes"][origin]["rd"]
        macs = [[rd, _type2(manifest, host)] for host in _hosts(manifest, origin)]
        required += [[rd, _type3(manifest, origin)], *(macs if learned else [])]
        allowed += [[rd, _type3(manifest, origin)], *macs]
    expected = {"required": sorted(required), "allowed": sorted(allowed), "zebra_neighbors": 0}

    def probe() -> tuple[bool, Any]:
        table = session.vtysh(leaf, "show bgp l2vpn evpn route detail json")
        routes = sorted(
            [rd, key] for rd, value in table.items() if isinstance(value, dict) for key in value if key.startswith("[")
        )
        neighbors = session.vtysh(leaf, f"show evpn vni {vni} json")["numArpNd"]
        clean = type(neighbors) is int and neighbors == 0
        return clean and _between(routes, required, allowed), {"routes": routes, "zebra_neighbors": neighbors}

    return session.check(check_id, leaf, expected, probe)


def _tunnels(session: Session, check_id: str, leaf: str, *, learned: bool) -> dict:
    manifest = session.manifest
    evpn = manifest["evpn"]
    tunnel = {"ifname": evpn["vxlan"], "src_vni": evpn["vni"], "vlan": None, "master": None}
    flood, macs = [], []
    for remote in nodes(manifest, "leaf"):
        if remote != leaf:
            dst = manifest["nodes"][remote]["vtep"]
            flood.append({"mac": ZERO_MAC, **tunnel, "dst": dst, "flags": ["self"]})
            macs += [
                {"mac": manifest["nodes"][host]["mac"], **tunnel, "dst": dst, "flags": ["extern_learn", "self"]}
                for host in _hosts(manifest, remote)
            ]
    required, allowed = _sorted(flood + macs if learned else flood), _sorted(flood + macs)

    def probe() -> tuple[bool, Any]:
        found = _sorted(
            {**{key: entry.get(key) for key in ("mac", *FDB_FIELDS)}, "flags": sorted(entry["flags"])}
            for entry in session.iproute_json(leaf, "bridge", "fdb", "show")
            if "dst" in entry
        )
        return _between(found, required, allowed), {"destinations": found}

    return session.check(check_id, leaf, {"required": required, "allowed": allowed}, probe)
