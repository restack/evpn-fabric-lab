from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from scripts.verify_capture import VXLAN_PORT, Capture, decode, capture_frames_and_status
from scripts.verify_underlay import fabric_links, host_ping, node_links, nodes, ping

if TYPE_CHECKING:
    from scripts.verify import Session

ZERO_MAC = "00:00:00:00:00:00"
CAPTURE_SECONDS = 4
FDB_FIELDS = ("ifname", "dst", "src_vni", "vlan", "master")
VXLAN_ENCAPSULATION = "ET:8"
INGRESS_REPLICATION = "Ingress Replication"


def checks(session: Session) -> list[dict]:
    manifest = session.manifest
    if manifest["overlay"] != "ibgp":
        raise ValueError(f"overlay model {manifest['overlay']!r} is not verified; only 'ibgp' is rendered")
    leaves, hosts = nodes(manifest, "leaf"), nodes(manifest, "host")
    leaf_of = {host: node_links(manifest, host)[0].peer for host in hosts}
    pairs = [(leaf, remote) for leaf in leaves for remote in leaves if remote != leaf]
    results = [_sessions(session, node) for node in nodes(manifest, "spine", "leaf")]
    for leaf, remote in pairs:
        prefix = f"[3]:[0]:[32]:[{manifest['nodes'][remote]['vtep']}]"
        results.append(_reflected(session, "overlay.type3-paths", leaf, remote, 3, prefix))
    results += [_flood(session, leaf) for leaf in leaves]
    results.append(_capture(session, hosts, leaf_of))
    for src in hosts:
        for dst in hosts:
            if dst != src:
                results.append(host_ping(session, "overlay.host-ping", src, dst))
    for leaf, remote in pairs:
        for host in (host for host in hosts if leaf_of[host] == remote):
            prefix = f"[2]:[0]:[48]:[{manifest['nodes'][host]['mac']}]"
            results.append(_reflected(session, "overlay.type2-paths", leaf, remote, 2, prefix))
            results.append(_remote_mac(session, leaf, remote, host))
    return results


def _sessions(session: Session, node: str) -> dict:
    manifest = session.manifest
    asn = manifest["evpn"]["asn"]
    peer_role = "leaf" if manifest["nodes"][node]["role"] == "spine" else "spine"
    peers = sorted(manifest["nodes"][peer]["router_id"] for peer in nodes(manifest, peer_role))
    expected = {ip: {"remoteAs": asn, "localAs": asn, "state": "Established"} for ip in peers}

    def probe() -> tuple[bool, Any]:
        found = session.vtysh(node, "show bgp l2vpn evpn summary json")["peers"]
        observed = {
            ip: {"remoteAs": peer.get("remoteAs"), "localAs": peer.get("localAs"), "state": peer.get("state")}
            for ip, peer in found.items()
        }
        return observed == expected, observed

    return session.check("overlay.evpn-sessions", node, expected, probe)


def reflected_paths(manifest: dict, remote: str, *, rts: list[str] | None = None) -> list[dict]:
    evpn, origin = manifest["evpn"], manifest["nodes"][remote]
    targets = [evpn["rt"]] if rts is None else sorted(rts)
    return [
        {"peer": rr, "nexthop": origin["vtep"], "rts": targets, "originator": origin["router_id"],
         "clusters": [rr], "locPrf": evpn["local_preference"], "valid": True}
        for rr in sorted(manifest["nodes"][spine]["router_id"] for spine in nodes(manifest, "spine"))
    ]


def advertised(manifest: dict, remote: str, route_type: int) -> dict:
    vni = manifest["evpn"]["vni"]
    if route_type == 2:
        return {"vni": str(vni)}
    return {"pmsi": {"tunnelType": INGRESS_REPLICATION, "label": vni, "id": manifest["nodes"][remote]["vtep"]}}


def vxlan_path(path: dict, *, detail: bool) -> dict:
    peer = path["peer"]["peerId"] if detail else path["peerId"]
    hops = path["nexthops"]
    communities = path.get("extendedCommunity", {}).get("string", "").split()
    if VXLAN_ENCAPSULATION not in communities:
        raise ValueError(f"path from {peer} has extendedCommunity {' '.join(communities) or 'none'}, "
                         f"without the VXLAN encapsulation {VXLAN_ENCAPSULATION}")
    if not (isinstance(hops, list) and len(hops) == 1 and isinstance(hops[0], dict)):
        raise ValueError(f"path from {peer} requires one VXLAN nexthop, got nexthops {hops!r}")
    if not isinstance(path["valid"], bool):
        raise ValueError(f"path from {peer} requires a boolean valid flag")
    row = {
        "peer": peer,
        "nexthop": hops[0]["ip"],
        "rts": sorted(c.removeprefix("RT:") for c in communities if c.startswith("RT:")),
        "valid": path["valid"],
    }
    if detail:
        if not isinstance(hops[0].get("accessible"), bool):
            raise ValueError(f"path from {peer} requires a boolean accessible flag in nexthops {hops!r}")
        row["accessible"] = hops[0]["accessible"]
    return row


def _path(path: dict, label: dict) -> dict:
    row = vxlan_path(path, detail=True)
    if not row.pop("accessible"):
        raise ValueError(f"path from {row['peer']} has an inaccessible nexthop {row['nexthop']}")
    seen = {key: path.get(key) for key in label}
    if "pmsi" in label:
        pmsi = seen["pmsi"]
        matches = isinstance(pmsi, dict) and type(pmsi.get("label")) is int and label["pmsi"].items() <= pmsi.items()
    else:
        matches = path.get("vni") == label["vni"]
    if not matches:
        raise ValueError(f"path from {row['peer']} advertises {seen}, not {label}")
    return {
        **row,
        "originator": path.get("originatorId"),
        "clusters": path.get("clusterList", {}).get("list"),
        "locPrf": path.get("locPrf"),
    }


def _reflected(session: Session, check_id: str, leaf: str, remote: str, route_type: int, prefix: str) -> dict:
    origin = session.manifest["nodes"][remote]
    label = advertised(session.manifest, remote, route_type)
    paths = [{**path, "aspath": []} for path in reflected_paths(session.manifest, remote)]

    def probe() -> tuple[bool, Any]:
        table = session.vtysh(leaf, f"show bgp l2vpn evpn route detail type {route_type} json")
        routes = table.get(origin["rd"], {})
        found = sorted(
            (
                {**_path(path, label), "aspath": path.get("aspath", {}).get("segments")}
                for group in routes.get(prefix, {}).get("paths", [])
                for path in (group if isinstance(group, list) else [group])
            ),
            key=lambda path: path["peer"],
        )
        observed = {
            "rds": sorted(key for key, value in table.items() if isinstance(value, dict)),
            "prefixes": sorted(key for key in routes if key.startswith("[")),
            "paths": found,
        }
        return found == paths, observed

    return session.check(check_id, leaf, {"rd": origin["rd"], "prefix": prefix, "paths": paths}, probe)


def _fdb(entries: list[dict], mac: str) -> list[dict]:
    found = [
        {**{field: entry.get(field) for field in FDB_FIELDS}, "extern_learn": "extern_learn" in entry["flags"]}
        for entry in entries
        if entry["mac"] == mac
    ]
    return sorted(found, key=lambda entry: json.dumps(entry, sort_keys=True))


def remote_vteps(reply: dict) -> list[dict]:
    count = reply["numRemoteVteps"]
    if type(count) is not int or count < 0:
        raise ValueError(f"numRemoteVteps {count!r} is not a nonnegative integer")
    # FRR drops remoteVteps once numRemoteVteps reaches 0.
    vteps = reply["remoteVteps"] if count or "remoteVteps" in reply else []
    if not isinstance(vteps, list) or not all(isinstance(vtep, dict) for vtep in vteps):
        raise ValueError(f"remoteVteps {vteps!r} is not a list of objects")
    if len(vteps) != count:
        raise ValueError(f"numRemoteVteps {count} disagrees with {len(vteps)} remoteVteps")
    return vteps


def _flood(session: Session, leaf: str) -> dict:
    manifest = session.manifest
    evpn = manifest["evpn"]
    vteps = sorted(manifest["nodes"][other]["vtep"] for other in nodes(manifest, "leaf") if other != leaf)
    entries = [
        {"mac": ZERO_MAC, "ifname": evpn["vxlan"], "dst": vtep, "src_vni": evpn["vni"], "flags": ["self"]}
        for vtep in vteps
    ]
    expected = {"zebra": [{"ip": vtep, "flood": "HER"} for vtep in vteps], "fdb": _fdb(entries, ZERO_MAC)}

    def probe() -> tuple[bool, Any]:
        listed = remote_vteps(session.vtysh(leaf, f"show evpn vni {evpn['vni']} json"))
        observed = {
            "zebra": sorted(({"ip": v.get("ip"), "flood": v.get("flood")} for v in listed), key=json.dumps),
            "fdb": _fdb(session.iproute_json(leaf, "bridge", "fdb", "show"), ZERO_MAC),
        }
        return observed == expected, observed

    return session.check("overlay.flood-list", leaf, expected, probe)


def _remote_mac(session: Session, leaf: str, remote: str, host: str) -> dict:
    manifest = session.manifest
    evpn = manifest["evpn"]
    mac, vtep = manifest["nodes"][host]["mac"], manifest["nodes"][remote]["vtep"]
    tunnel = {"mac": mac, "ifname": evpn["vxlan"]}
    entries = [
        {**tunnel, "vlan": evpn["vlan"], "master": evpn["bridge"], "flags": ["extern_learn"]},
        {**tunnel, "dst": vtep, "src_vni": evpn["vni"], "flags": ["self", "extern_learn"]},
    ]
    expected = {"zebra": {"type": "remote", "remoteVtep": vtep, "isDuplicate": False}, "fdb": _fdb(entries, mac)}

    def probe() -> tuple[bool, Any]:
        entry = session.vtysh(leaf, f"show evpn mac vni {evpn['vni']} json")["macs"].get(mac, {})
        observed = {
            "zebra": {key: entry.get(key) for key in expected["zebra"]},
            "fdb": _fdb(session.iproute_json(leaf, "bridge", "fdb", "show"), mac),
        }
        return observed == expected and entry.get("isDuplicate") is False, observed

    return session.check("overlay.remote-mac", leaf, {"mac": mac, **expected}, probe)


def _capture(session: Session, hosts: list[str], leaf_of: dict[str, str]) -> dict:
    manifest = session.manifest
    first, second = hosts
    leaf = leaf_of[first]
    uplinks = [link.interface for link in fabric_links(manifest, leaf)]
    directions = ((first, second), (second, first))

    def flow(src: str, dst: str, kind: str) -> dict:
        return {
            "outer_src": manifest["nodes"][leaf_of[src]]["vtep"],
            "outer_dst": manifest["nodes"][leaf_of[dst]]["vtep"],
            "dport": VXLAN_PORT,
            "vni": manifest["evpn"]["vni"],
            "inner_src_mac": manifest["nodes"][src]["mac"],
            "inner_dst_mac": manifest["nodes"][dst]["mac"],
            "inner_vlan": None,
            "kind": kind,
            "inner_src": manifest["nodes"][src]["ip"],
            "inner_dst": manifest["nodes"][dst]["ip"],
        }

    requests = [flow(src, dst, "icmp-echo-request") for src, dst in directions]
    replies = [flow(dst, src, "icmp-echo-reply") for src, dst in directions]

    def probe() -> tuple[bool, Any]:
        captures = [Capture(session.run.container(leaf), ifname, CAPTURE_SECONDS) for ifname in uplinks]
        pings = [_traffic(session, src, dst) for src, dst in directions] if all(c.listening for c in captures) else []
        finished = [(capture, *capture.finish()) for capture in captures]
        listening, complete, decoded = {}, {}, {}
        for capture, pcap, log in finished:
            session.save(leaf, f"vxlan-{capture.iface}.pcap", pcap)
            session.save(leaf, f"vxlan-{capture.iface}.log", log)
            listening[capture.iface] = capture.listening
            records, status = capture_frames_and_status(capture.listening, pcap, log)
            complete[capture.iface] = status["complete"]
            decoded[capture.iface] = [packet for packet in map(decode, records) if packet]
        session.save(leaf, "vxlan-decoded.json", json.dumps(decoded, indent=2) + "\n")

        def echoes(expected: dict) -> set[tuple[int, int]]:
            return {
                (packet["icmp_id"], packet["icmp_seq"])
                for packets in decoded.values() for packet in packets
                if expected.items() <= packet.items()
            }

        matches = {
            host: [list(pair) for pair in sorted(echoes(request) & echoes(reply))]
            for host, request, reply in zip(hosts, requests, replies, strict=True)
        }
        observed = {
            "listening": listening, "complete": complete, "pings": pings, "matched_echoes": matches,
            "vxlan_packets": {dev: len(packets) for dev, packets in decoded.items()},
        }
        return all(listening.values()) and all(complete.values()) and all(matches.values()), observed

    expected = {"uplinks": uplinks, "flows": requests + replies, "matched_echoes_per_host_min": 1}
    return session.check("overlay.vxlan-capture", leaf, expected, probe)


def _traffic(session: Session, src: str, dst: str) -> dict:
    hosts = session.manifest["nodes"]
    try:
        return ping(session, src, hosts[src]["ip"], hosts[dst]["ip"])[1]
    except (RuntimeError, ValueError) as exc:
        return {"src": hosts[src]["ip"], "dst": hosts[dst]["ip"], "error": str(exc)}
