from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING

from scripts import fault_probe as probe
from scripts.fault_wire import ACCESS_BPF, _echoes, edge
from scripts.verify_capture import Capture, capture_frames_and_status, decode_access, decode_wire
from scripts.verify_underlay import nodes

if TYPE_CHECKING:
    from scripts.fault import FaultRun
    from scripts.fault_wire import Edge

WINDOW_S = 8
ARPING_COUNT = 3
ARPING_WAIT_S = 4
MIN_PAIRS = 3
BROADCAST = "ff:ff:ff:ff:ff:ff"
_SENT = re.compile(r"^Sent (\d+) probe", re.M)
_RECEIVED = re.compile(r"^Received (\d+) response", re.M)


def observe(lab: FaultRun) -> None:
    manifest = lab.run.manifest
    a, b = (edge(manifest, host) for host in nodes(manifest, "host"))
    vni = manifest["evpn"]["vni"]
    taps = {a.access: ACCESS_BPF, **dict.fromkeys(a.uplinks, f"ip and host {a.vtep} and host {b.vtep}")}
    argv = ["arping", "-b", "-s", a.ip, "-c", str(ARPING_COUNT), "-w", str(ARPING_WAIT_S), "-I", a.host_if, b.ip]
    status, seen, arping, timely, closes = _watch(lab, a, taps, argv)
    asked = {"kind": "arp-request", "inner_src_mac": a.mac, "inner_dst_mac": BROADCAST, "inner_src": a.ip,
             "inner_dst": b.ip}
    nud = {**asked, "inner_dst_mac": b.mac}
    access, wire = seen[a.access], [p for iface in a.uplinks for p in seen[iface]]
    found = {
        "broadcasts": sum(asked.items() <= p.items() for p in access),
        "unicast_requests": sum(nud.items() <= p.items() for p in access),
        "replies": sum(p["kind"] == "arp-reply" and (p["inner_src"], p["inner_dst"]) == (b.ip, a.ip) for p in access),
        "crossed": sum(asked.items() <= p.items() for p in wire),
        "unreadable": sum(p["fragmented"] or p["proto"] == 17 and "vni" not in p
                          for p in wire if p["outer_src"] == a.vtep),
        "echo_pairs": len(unicast_pairs(a, b, vni, access, wire)),
    }
    passed = (
        timely and all(tap["complete"] and not tap["malformed"] for tap in status.values())
        and arping["exit"] == 1 and arping["received"] is not None and arping["received"] <= found["unicast_requests"]
        and found["broadcasts"] >= ARPING_COUNT and found["replies"] <= found["unicast_requests"]
        and found["crossed"] == found["unreadable"] == 0 and found["echo_pairs"] >= MIN_PAIRS
    )
    expected = {
        "window_s": WINDOW_S, "taps": taps, "each_tap": {"listening": True, "complete": True, "malformed": 0},
        "arping": {"node": a.host, "argv": argv, "after": "every tap listens",
                   "ends_before_s": "first tap start + window_s", "exit": 1,
                   "received": "at most unicast_requests, arping also counts B's answers to them",
                   "sent": "not judged, the access tap counts the broadcasts"},
        "broadcasts": {"tap": a.access, **asked, "count": f"at least {ARPING_COUNT}"},
        "unicast_requests": {"tap": a.access, **nud, "count": "any, B still answers them through its MAC route"},
        "replies": {"tap": a.access, "kind": "arp-reply", "inner_src": b.ip, "inner_dst": a.ip,
                    "count": "at most unicast_requests"},
        "crossed": {"taps": list(a.uplinks), **asked, "vni": "any", "count": 0},
        "unreadable": {"taps": list(a.uplinks), "outer_src": a.vtep, "count": 0,
                       "means": "a fragment or UDP that does not decode as VXLAN"},
        "echo_pairs": {"requests": [a.mac, b.mac, a.ip, b.ip], "replies": [b.mac, a.mac, b.ip, a.ip], "vni": vni,
                       "outer": [a.vtep, b.vtep], "each": "one id and seq seen as request and reply at the access tap "
                       "and in VXLAN on an uplink", "count": f"at least {MIN_PAIRS}"},
    }
    observed = {"taps": status, "arping": arping, "closes_s": closes, "timely": timely, **found}
    lab.add("fault.imet-broadcast", passed, a.leaf, expected, observed)


def _watch(lab: FaultRun, a: Edge, taps: dict[str, str],
           argv: list[str]) -> tuple[dict[str, dict], dict[str, list[dict]], dict | None, bool, float]:
    started: dict[str, tuple[float, Capture]] = {}
    arping, done = None, None
    try:
        for iface, bpf in taps.items():
            started[iface] = time.monotonic(), Capture(lab.run.container(a.leaf), iface, WINDOW_S, bpf=bpf)
        if all(capture.listening for _, capture in started.values()):
            arping = _arping(lab, a.host, argv)
            done = time.monotonic()
    finally:
        raw = {}
        for iface, (_, capture) in started.items():
            pcap, log = capture.finish()
            (lab.dir / f"imet-{a.leaf}-{iface}.pcap").write_bytes(pcap)
            (lab.dir / f"imet-{a.leaf}-{iface}.log").write_text(log)
            raw[iface] = capture.listening, pcap, log
    closes = min(start for start, _ in started.values()) + WINDOW_S
    status, seen = {}, {}
    for iface, (listening, pcap, log) in raw.items():
        records, status[iface] = capture_frames_and_status(listening, pcap, log)
        decoded = [(decode_access if iface == a.access else decode_wire)(record) for record in records]
        status[iface].update(bpf=taps[iface], start_s=round(started[iface][0] - lab.origin, 3),
                             malformed=sum(packet is None for packet in decoded),
                             pcap=lab.rel(f"imet-{a.leaf}-{iface}.pcap"), log=lab.rel(f"imet-{a.leaf}-{iface}.log"),
                             decoded=lab.save(f"imet-{a.leaf}-{iface}.json", decoded))
        seen[iface] = [packet for packet in decoded if packet is not None]
    return status, seen, arping, done is not None and done <= closes, round(closes - lab.origin, 3)


def arping_counts(text: str) -> tuple[int | None, int | None]:
    sent, received = _SENT.search(text), _RECEIVED.search(text)
    return (int(sent[1]) if sent else None, int(received[1]) if received else None)


def _arping(lab: FaultRun, host: str, argv: list[str]) -> dict:
    log = lab.dir / f"imet-{host}-arping.txt"
    start = time.monotonic()
    code = probe.ping(lab.run, host, argv, log)["exit"]
    sent, received = arping_counts(log.read_text(errors="replace"))
    return {"node": host, "argv": argv, "exit": code, "sent": sent, "received": received, "log": lab.rel(log.name),
            "start_s": round(start - lab.origin, 3), "end_s": round(time.monotonic() - lab.origin, 3)}


def unicast_pairs(a: Edge, b: Edge, vni: int, access: list[dict], wire: list[dict]) -> set[tuple[int, int]]:
    def unicast(packets: list[dict], src: Edge, dst: Edge) -> list[dict]:
        return [p for p in packets if (p.get("inner_src_mac"), p.get("inner_dst_mac")) == (src.mac, dst.mac)]

    tunnel = [p for p in wire if p.get("vni") == vni]
    return (_echoes(unicast(access, a, b), "icmp-echo-request", (a.ip, b.ip))
            & _echoes(unicast(tunnel, a, b), "icmp-echo-request", (a.ip, b.ip), (a.vtep, b.vtep))
            & _echoes(unicast(tunnel, b, a), "icmp-echo-reply", (b.ip, a.ip), (b.vtep, a.vtep))
            & _echoes(unicast(access, b, a), "icmp-echo-reply", (b.ip, a.ip)))
