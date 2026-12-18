from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

from scripts.fault_wire import ACCESS_BPF, Edge, edge
from scripts.verify_capture import VXLAN_PORT, Capture, capture_frames_and_status, decode_access, decode_wire
from scripts.verify_static import ECHOES, ICMP_IPV4_HEADERS, VXLAN_IPV4_OVERHEAD, _echo, _inner, _pair
from scripts.verify_underlay import nodes

if TYPE_CHECKING:
    from scripts.verify import Session

CAPTURE_SECONDS = 4
SETTLE_S = 10.0
SETTLE_POLL_S = 0.5
BROADCAST = "ff:ff:ff:ff:ff:ff"
NEIGH = ("ip", "neigh", "show", "nud", "all")
RESOLVING = {"INCOMPLETE", "DELAY", "PROBE"}
DYNAMIC = RESOLVING | {"REACHABLE", "STALE", "FAILED"}
ERRORS = (OSError, RuntimeError, LookupError, ValueError, TypeError)
PAIRING = ("paired", "vnis", "fragments", "mismatched", "malformed")


def checks(session: Session, *, suppressed: bool = False, with_svi: bool = False) -> list[dict]:
    manifest = session.manifest
    a, b = (edge(manifest, host) for host in nodes(manifest, "host"))
    if a.leaf == b.leaf:
        raise ValueError(f"{a.host} and {b.host} both attach to {a.leaf}, so their ARP never crosses the fabric")
    expected = _expected(manifest, a, b, suppressed)

    def probe() -> tuple[bool, Any]:
        peer, waited = _settle(session, b, a.ip)
        neighbor: dict[str, Any] = {"peer": peer, "peer_wait_s": waited, "cleared": False}
        taps: dict[str, tuple[float, Capture]] = {}
        done = None
        statuses, decoded = {}, {}
        try:
            for iface, bpf in expected["captures"].items():
                taps[iface] = time.monotonic(), Capture(session.run.container(a.leaf), iface, CAPTURE_SECONDS, bpf=bpf)
            if not all(capture.listening for _, capture in taps.values()):
                ping = {"error": f"a capture was not listening, so {a.host} was left alone and no echo was sent"}
            elif _resolving(peer):
                ping = {"error": f"{b.host} was still resolving {a.ip}, so {a.host} was left alone and no echo was sent"}
            else:
                neighbor.update(_clear(session, a, b.ip))
                ping = _echo(session, a.host, a.ip, b.ip, expected["ping"]["size"]) if neighbor["cleared"] else {
                    "error": f"{a.host}'s entry for {b.ip} was not cleared cleanly, so no echo was sent"
                }
                done = time.monotonic()
        finally:
            for iface, (_, capture) in taps.items():
                pcap, log = capture.finish()
                session.save(a.leaf, f"{iface}.pcap", pcap)
                session.save(a.leaf, f"{iface}.log", log)
                records, statuses[iface] = capture_frames_and_status(capture.listening, pcap, log)
                decoded[iface] = [(decode_access if iface == a.access else decode_wire)(record) for record in records]
            session.save(a.leaf, "decoded.json", json.dumps(decoded, indent=2) + "\n")
        stimulus_s = None if done is None else done - min(start for start, _ in taps.values())
        return _judge(expected, a.access, statuses, decoded, neighbor, ping, stimulus_s)

    check_id = "arp.suppressed-exchange" if suppressed else "arp.svi-exchange" if with_svi else "arp.first-exchange"
    return [session.check(check_id, a.leaf, expected, probe, retry=False)]


def _expected(manifest: dict, a: Edge, b: Edge, suppressed: bool) -> dict:
    hosts, vni = manifest["nodes"], manifest["evpn"]["vni"]

    def vxlan(src: Edge, dst: Edge) -> dict:
        return {"outer_src": src.vtep, "outer_dst": dst.vtep, "fragmented": False, "proto": 17, "dport": VXLAN_PORT,
                "vni": vni}

    def arp(kind: str, src: Edge, dst: Edge, dst_mac: str) -> dict:
        fields = {"inner_src_mac": src.mac, "inner_dst_mac": dst_mac, "inner_vlan": None, "kind": kind,
                  "inner_src": src.ip, "inner_dst": dst.ip}
        return {"access": fields, "fabric": {**fields, **vxlan(src, dst)},
                "copies": {"access": 1, "fabric": 0 if suppressed else 1}}

    def echo(kind: str, src: Edge, dst: Edge, **fields: Any) -> dict:
        inner = {**_inner(hosts[src.host], hosts[dst.host], kind, a.mtu), **fields}
        return {"access": inner, "fabric": {**inner, **vxlan(src, dst), "outer_len": a.mtu + VXLAN_IPV4_OVERHEAD}}

    return {
        "captures": {a.access: ACCESS_BPF, **dict.fromkeys(a.uplinks, f"ip and host {a.vtep} and host {b.vtep}")},
        "window_s": CAPTURE_SECONDS,
        "neighbor": {
            "peer": f"{b.host}'s entry for {a.ip} absent or not {'/'.join(sorted(RESOLVING))} within {SETTLE_S:g}s",
            "before": f"{a.host}'s entry for {b.ip} on {a.host_if} absent, or dynamic and flushed",
            "after": None,
            "unrelated_changed": [],
        },
        "ping": {"src": a.ip, "dst": b.ip, "size": a.mtu - ICMP_IPV4_HEADERS, "transmitted": ECHOES, "received": ECHOES},
        "arp": {"request": arp("arp-request", a, b, BROADCAST), "reply": arp("arp-reply", b, a, a.mac)},
        "order": ["request", "reply", "first_echo"],
        "echo": {
            "request": echo("icmp-echo-request", a, b, inner_df=True),
            "reply": echo("icmp-echo-reply", b, a),
        },
        "paired": list(range(1, ECHOES + 1)),
        "vnis": [vni],
        "fragments": [],
        "mismatched": [],
        "malformed": [],
    }


def _entry(entries: list[dict], ip: str, dev: str) -> dict | None:
    found = [entry for entry in entries if (entry["dst"], entry["dev"]) == (ip, dev)]
    match found:
        case []:
            return None
        case [{"state": [str(state)]} as row] if state in DYNAMIC or state in {"PERMANENT", "NOARP"}:
            return row
        case _:
            raise ValueError(f"expected one neighbor state for {ip} on {dev}, got {found!r}")


def _resolving(entry: dict | None) -> bool:
    return entry is not None and entry["state"][0] in RESOLVING


def _settle(session: Session, b: Edge, a_ip: str) -> tuple[dict | None, float]:
    start = time.monotonic()
    while True:
        entry = _entry(session.iproute_json(b.host, *NEIGH), a_ip, b.host_if)
        waited = time.monotonic() - start
        if not _resolving(entry) or waited >= SETTLE_S:
            return entry, round(waited, 3)
        time.sleep(SETTLE_POLL_S)


def _clear(session: Session, a: Edge, b_ip: str) -> dict:
    try:
        before = session.iproute_json(a.host, *NEIGH)
        entry = _entry(before, b_ip, a.host_if)
        flushed = entry is not None and entry["state"][0] in DYNAMIC
        if flushed:
            session.exec(a.host, "ip", "neigh", "flush", "to", b_ip, "dev", a.host_if)
        after = session.iproute_json(a.host, *NEIGH) if flushed else before
    except ERRORS as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}

    def others(entries: list[dict]) -> set[tuple]:
        keys = {(e.get("dst"), e.get("dev"), e.get("lladdr")) for e in entries}
        return {key for key in keys if key[:2] != (b_ip, a.host_if)}

    gone, new = others(before) - others(after), others(after) - others(before)
    changed = [{"change": change, "dst": dst, "dev": dev, "lladdr": mac}
               for change, keys in (("removed", gone), ("added", new)) for dst, dev, mac in sorted(keys, key=str)]
    left = _entry(after, b_ip, a.host_if)
    return {"before": entry, "flushed": flushed, "after": left, "unrelated_changed": changed,
            "cleared": left is None and not changed}


def _matches(packet: dict | None, fields: dict) -> bool:
    return packet is not None and fields.items() <= packet.items()


def _first(packets: list[dict | None], fields: dict) -> int | None:
    return next((index for index, packet in enumerate(packets) if _matches(packet, fields)), None)


def _judge(expected: dict, access: str, statuses: dict, decoded: dict[str, list[dict | None]], neighbor: dict,
           ping: dict, stimulus_s: float | None) -> tuple[bool, dict]:
    side = {iface: "access" if iface == access else "fabric" for iface in decoded}
    copies = {
        leg: {where: sum(_matches(packet, want[where]) for iface in decoded if side[iface] == where
                         for packet in decoded[iface]) for where in ("access", "fabric")}
        for leg, want in expected["arp"].items()
    }
    other_arp = [
        {"iface": iface, **packet}
        for iface, packets in decoded.items()
        for packet in packets
        if packet and packet.get("kind", "").startswith("arp")
        and not any(_matches(packet, want[side[iface]]) for want in expected["arp"].values())
    ]
    for leg, want in expected["arp"].items():
        if want["copies"]["fabric"] == 0:
            flow = {field: want["fabric"][field] for field in ("kind", "inner_src", "inner_dst")}
            copies[leg]["fabric"] += sum(p["iface"] != access and _matches(p, flow) for p in other_arp)
    order = {
        "request": _first(decoded[access], expected["arp"]["request"]["access"]),
        "reply": _first(decoded[access], expected["arp"]["reply"]["access"]),
        "first_echo": _first(decoded[access], expected["echo"]["request"]["access"]),
    }
    pairing = _pair(decoded, access, {leg: (want["access"], want["fabric"]) for leg, want in expected["echo"].items()})
    pairing["malformed"].extend(
        {"iface": iface, "frame": index}
        for iface, packets in decoded.items() if iface != access
        for index, packet in enumerate(packets)
        if packet and packet.get("proto") == 17 and not packet["fragmented"] and "vni" not in packet
    )
    observed = {
        "captures": statuses,
        "stimulus_s": stimulus_s,
        "neighbor": neighbor,
        "ping": ping,
        "arp": copies,
        "order": order,
        "other_arp": other_arp,
        "outer_df": sorted({packet["outer_df"] for iface in decoded if side[iface] == "fabric"
                            for packet in decoded[iface] if packet and "vni" in packet}),
        **pairing,
    }
    passed = (
        all(status["complete"] for status in statuses.values())
        and stimulus_s is not None
        and stimulus_s <= expected["window_s"]
        and ping == expected["ping"]
        and copies == {leg: want["copies"] for leg, want in expected["arp"].items()}
        and None not in order.values()
        and order["request"] < order["reply"] < order["first_echo"]
        and all(pairing[key] == expected[key] for key in PAIRING)
    )
    return passed, observed
