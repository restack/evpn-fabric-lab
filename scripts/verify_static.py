from __future__ import annotations

import json
from collections import Counter
from typing import TYPE_CHECKING, Any

from scripts.verify_capture import Capture, decode_access, decode_wire, capture_frames_and_status
from scripts.verify_underlay import evpn_peers, fabric_links, host_ping, node_links, nodes, ping_counts

if TYPE_CHECKING:
    from scripts.verify import Session

ZERO_MAC = "00:00:00:00:00:00"
CAPTURE_SECONDS = 5
ECHOES = 5
ICMP_IPV4_HEADERS = 28
VXLAN_IPV4_OVERHEAD = 50
PORT_KEYS = ("learning", "flood", "bcast_flood", "state")


def checks(session: Session) -> list[dict]:
    manifest = session.manifest
    leaves = nodes(manifest, "leaf")
    routers = nodes(manifest, "spine", "leaf")
    first, second = nodes(manifest, "host")
    results = [_no_evpn(session, node) for node in routers]
    results += [_vxlan_inventory(session, node) for node in routers]
    results += [link_mtu(session, "static.link-mtu", node) for node in sorted(manifest["nodes"])]
    for leaf in leaves:
        results += [_bridge(session, leaf), _vxlan_device(session, leaf)]
    results += [_fdb(session, "static.fdb-before-traffic", leaf) for leaf in leaves]
    results.append(_capture(session, first, second))
    results += [host_ping(session, "static.host-ping", src, dst) for src, dst in ((first, second), (second, first))]
    results += [_fdb(session, "static.fdb-after-traffic", leaf, retry=False) for leaf in leaves]
    return results


def _ports(manifest: dict, node: str) -> dict[str, int]:
    return {link[f"{end}_if"]: link["mtu"] for link in manifest["links"] for end in ("a", "b") if link[end] == node}


def _access(manifest: dict, leaf: str) -> tuple[str, str, int]:
    links = [link for link in node_links(manifest, leaf) if manifest["nodes"][link.peer]["role"] == "host"]
    if len(links) != 1:
        raise ValueError(f"{leaf} has {len(links)} access links; static VXLAN verification expects one")
    port, host = links[0].interface, links[0].peer
    return port, host, _ports(manifest, leaf)[port]


def _leaf_of(manifest: dict, host: str) -> str:
    return node_links(manifest, host)[0].peer


def _linkinfo(link: dict) -> tuple[Any, dict, dict]:
    info = link.get("linkinfo", {})
    return info.get("info_kind"), info.get("info_data", {}), info.get("info_slave_data", {})


def _up(link: dict) -> bool:
    return {"UP", "LOWER_UP"} <= set(link.get("flags", ()))


def _no_evpn(session: Session, node: str) -> dict:
    expected = {"evpn_peers": [], "evpn_prefixes": 0, "evpn_paths": 0}

    def probe() -> tuple[bool, Any]:
        routes = session.vtysh(node, "show bgp l2vpn evpn route detail json")
        if not isinstance(routes, dict):
            raise TypeError(f"EVPN route table is {type(routes).__name__}, not a mapping")
        observed = {
            "evpn_peers": evpn_peers(session, node),
            "evpn_prefixes": routes.get("numPrefix"),
            "evpn_paths": routes.get("numPaths"),
        }
        return observed == expected, observed

    return session.check("static.no-evpn", node, expected, probe)


def _vxlan_inventory(session: Session, node: str) -> dict:
    manifest = session.manifest
    expected = {"vxlan": [manifest["static"]["vxlan"]] if manifest["nodes"][node]["role"] == "leaf" else []}

    def probe() -> tuple[bool, Any]:
        links = session.iproute_json(node, "ip", "-d", "link", "show", "type", "vxlan")
        observed = {"vxlan": sorted(link["ifname"] for link in links)}
        return observed == expected, observed

    return session.check("static.vxlan-inventory", node, expected, probe)


def link_mtu(session: Session, check_id: str, node: str) -> dict:
    expected = _ports(session.manifest, node)

    def probe() -> tuple[bool, Any]:
        mtus = {link["ifname"]: link["mtu"] for link in session.iproute_json(node, "ip", "link", "show")}
        observed = {port: mtus.get(port) for port in expected}
        return observed == expected, observed

    return session.check(check_id, node, expected, probe)


def _bridge(session: Session, leaf: str) -> dict:
    static = session.manifest["static"]
    access, _, mtu = _access(session.manifest, leaf)
    port = {"flood": True, "bcast_flood": True, "state": "forwarding", "mtu": mtu}
    expected = {
        "kind": "bridge",
        "vlan_filtering": 0,
        "mtu": mtu,
        "up": True,
        "ports": {access: {"learning": True, **port}, static["vxlan"]: {"learning": False, **port}},
    }

    def probe() -> tuple[bool, Any]:
        links = session.iproute_json(leaf, "ip", "-d", "link", "show")
        bridge = next((link for link in links if link.get("ifname") == static["bridge"]), {})
        kind, data, _ = _linkinfo(bridge)
        ports = {}
        for link in links:
            if link.get("master") == static["bridge"]:
                slave = _linkinfo(link)[2]
                ports[link["ifname"]] = {**{key: slave.get(key) for key in PORT_KEYS}, "mtu": link.get("mtu")}
        observed = {
            "kind": kind,
            "vlan_filtering": data.get("vlan_filtering"),
            "mtu": bridge.get("mtu"),
            "up": _up(bridge),
            "ports": ports,
        }
        return observed == expected, observed

    return session.check("static.bridge", leaf, {"bridge": static["bridge"], **expected}, probe)


def _vxlan_device(session: Session, leaf: str) -> dict:
    manifest = session.manifest
    static = manifest["static"]
    expected = {
        "kind": "vxlan",
        "id": manifest["vni"],
        "local": manifest["nodes"][leaf]["vtep"],
        "port": static["port"],
        "df": static["df"],
        "learning": False,
        "proxy": False,
        "external": False,
        "vnifilter": False,
        "remote": None,
        "group": None,
        "mtu": _access(manifest, leaf)[2],
        "master": static["bridge"],
        "up": True,
    }

    def probe() -> tuple[bool, Any]:
        links = session.iproute_json(leaf, "ip", "-d", "link", "show", "dev", static["vxlan"])
        if len(links) != 1:
            raise LookupError(f"`ip link show dev {static['vxlan']}` listed {len(links)} links")
        kind, data, _ = _linkinfo(links[0])
        observed = {
            "kind": kind,
            **{key: data.get(key) for key in ("id", "local", "port", "df", "learning", "proxy", "external")},
            # iproute2 prints vnifilter only when it is on.
            "vnifilter": data.get("vnifilter", False),
            "remote": data.get("remote"),
            "group": data.get("group"),
            "mtu": links[0].get("mtu"),
            "master": links[0].get("master"),
            "up": _up(links[0]),
        }
        return observed == expected, observed

    return session.check("static.vxlan-device", leaf, {"device": static["vxlan"], **expected}, probe)


def _entries(entries: Any) -> list[dict]:
    return sorted(entries, key=lambda entry: json.dumps(entry, sort_keys=True))


def _fdb(session: Session, check_id: str, leaf: str, *, retry: bool = True) -> dict:
    manifest = session.manifest
    vxlan = manifest["static"]["vxlan"]
    others = [other for other in nodes(manifest, "leaf") if other != leaf]
    flood = [
        {"mac": ZERO_MAC, "ifname": vxlan, "dst": manifest["nodes"][other]["vtep"], "flags": ["self"], "state": "permanent"}
        for other in others
    ]
    remote_macs = sorted(manifest["nodes"][_access(manifest, other)[1]]["mac"] for other in others)
    expected = {"flood": _entries(flood), "unicast": []}

    def unicast(entry: dict) -> bool:
        if entry["mac"] == ZERO_MAC:
            return False
        own_address = "master" in entry and entry.get("state") == "permanent" and "dst" not in entry
        return entry["mac"] in remote_macs or (entry.get("ifname") == vxlan and not own_address)

    def probe() -> tuple[bool, Any]:
        entries = session.iproute_json(leaf, "bridge", "fdb", "show")
        observed = {
            "flood": _entries(entry for entry in entries if entry["mac"] == ZERO_MAC),
            "unicast": _entries(entry for entry in entries if unicast(entry)),
        }
        return observed == expected, observed

    return session.check(check_id, leaf, {"remote_macs": remote_macs, **expected}, probe, retry=retry)


def _inner(src: dict, dst: dict, kind: str, length: int) -> dict:
    return {
        "inner_src_mac": src["mac"],
        "inner_dst_mac": dst["mac"],
        "inner_vlan": None,
        "kind": kind,
        "inner_src": src["ip"],
        "inner_dst": dst["ip"],
        "inner_len": length,
    }


def _echo(session: Session, host: str, src: str, dst: str, size: int) -> dict:
    argv = ("ping", "-n", "-c", str(ECHOES), "-i", "0.2", "-w", "3", "-M", "do", "-s", str(size), "-I", src, dst)
    result = {"src": src, "dst": dst, "size": size}
    try:
        sent, received = ping_counts(session.exec(host, *argv))
    except (RuntimeError, ValueError) as exc:
        return {**result, "error": str(exc)}
    return {**result, "transmitted": sent, "received": received}


def _pair(decoded: dict[str, list[dict | None]], access: str, legs: dict[str, tuple[dict, dict]]) -> dict:
    request = legs["request"][0]
    ids = {
        packet["icmp_id"]
        for packet in decoded[access]
        if packet
        and packet["kind"] == request["kind"]
        and (packet["inner_src"], packet["inner_dst"]) == (request["inner_src"], request["inner_dst"])
    }
    echo_id = ids.pop() if len(ids) == 1 else None
    echoes = {iface: {leg: [] for leg in legs} for iface in decoded}
    mismatched, malformed, fragments, vnis = [], [], [], set()
    for iface, packets in decoded.items():
        tunnel = iface != access
        for index, packet in enumerate(packets):
            if packet is None:
                malformed.append({"iface": iface, "frame": index})
                continue
            if tunnel and packet["fragmented"]:
                fragments.append({"iface": iface, **{key: packet[key] for key in ("outer_src", "outer_dst", "outer_len")}})
            if "vni" in packet:
                vnis.add(packet["vni"])
            for leg, sides in legs.items():
                fields = sides[tunnel]
                if packet.get("kind") != fields["kind"] or packet.get("icmp_id") != echo_id:
                    continue
                wrong = sorted(key for key, value in fields.items() if key not in packet or packet[key] != value)
                if wrong:
                    mismatched.append({"iface": iface, "leg": leg, "seq": packet["icmp_seq"], "fields": wrong})
                else:
                    echoes[iface][leg].append(packet["icmp_seq"])
    uplinks = [iface for iface in decoded if iface != access]
    copies = [
        Counter(seq for iface in ifaces for seq in echoes[iface][leg]) for leg in legs for ifaces in ([access], uplinks)
    ]
    paired = [seq for seq in range(1, ECHOES + 1) if all(counts[seq] == 1 for counts in copies)]
    return {
        "echo_id": echo_id,
        "echoes": {iface: {leg: sorted(seqs) for leg, seqs in seen.items()} for iface, seen in echoes.items()},
        "paired": paired,
        "vnis": sorted(vnis),
        "fragments": fragments,
        "mismatched": mismatched,
        "malformed": malformed,
    }


def _capture(session: Session, src: str, dst: str) -> dict:
    manifest = session.manifest
    static, hosts = manifest["static"], manifest["nodes"]
    leaf, remote = _leaf_of(manifest, src), _leaf_of(manifest, dst)
    access, _, mtu = _access(manifest, leaf)
    local, far = hosts[leaf]["vtep"], hosts[remote]["vtep"]
    filters = {access: "arp or icmp"}
    filters.update((link.interface, f"ip and host {local} and host {far}") for link in fabric_links(manifest, leaf))
    size = mtu - ICMP_IPV4_HEADERS
    request = {**_inner(hosts[src], hosts[dst], "icmp-echo-request", mtu), "inner_df": True}
    reply = _inner(hosts[dst], hosts[src], "icmp-echo-reply", mtu)
    outer = {
        "outer_len": mtu + VXLAN_IPV4_OVERHEAD,
        "outer_df": static["df"] == "set",
        "fragmented": False,
        "proto": 17,
        "dport": static["port"],
        "vni": manifest["vni"],
    }
    legs = {
        "request": (request, {**request, **outer, "outer_src": local, "outer_dst": far}),
        "reply": (reply, {**reply, **outer, "outer_src": far, "outer_dst": local}),
    }
    expected = {
        "captures": filters,
        "ping": {"src": hosts[src]["ip"], "dst": hosts[dst]["ip"], "size": size, "transmitted": ECHOES, "received": ECHOES},
        "request": legs["request"][1],
        "reply": legs["reply"][1],
        "paired": list(range(1, ECHOES + 1)),
        "vnis": [manifest["vni"]],
        "fragments": [],
        "mismatched": [],
        "malformed": [],
    }

    def probe() -> tuple[bool, Any]:
        container = session.run.container(leaf)
        captures = [Capture(container, iface, CAPTURE_SECONDS, bpf=bpf) for iface, bpf in filters.items()]
        if all(capture.listening for capture in captures):
            ping = _echo(session, src, hosts[src]["ip"], hosts[dst]["ip"], size)
        else:
            ping = {"error": "a capture was not listening, so no echo was sent"}
        statuses, decoded = {}, {}
        for capture in captures:
            pcap, log = capture.finish()
            session.save(leaf, f"{capture.iface}.pcap", pcap)
            session.save(leaf, f"{capture.iface}.log", log)
            records, statuses[capture.iface] = capture_frames_and_status(capture.listening, pcap, log)
            decoder = decode_access if capture.iface == access else decode_wire
            decoded[capture.iface] = [decoder(record) for record in records]
        session.save(leaf, "decoded.json", json.dumps(decoded, indent=2) + "\n")
        observed = {"captures": statuses, "ping": ping, **_pair(decoded, access, legs)}
        exact = ("ping", "paired", "vnis", "fragments", "mismatched", "malformed")
        passed = all(status["complete"] for status in statuses.values()) and all(
            observed[key] == expected[key] for key in exact
        )
        return passed, observed

    return session.check("static.vxlan-capture", leaf, expected, probe, retry=False)
