from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from scripts import fault_probe as probe
from scripts.verify_capture import Capture, capture_frames_and_status, decode_access, decode_wire
from scripts.verify_underlay import nodes

if TYPE_CHECKING:
    from collections.abc import Callable

    from scripts.fault import FaultRun

WINDOW_S = 8
ECHOES = 4
PIN_PAYLOAD = 200
ICMP_IPV4_HEADERS = 28
ACCESS_BPF = "arp or icmp"


@dataclass(frozen=True)
class Edge:
    host: str
    ip: str
    mac: str
    host_if: str
    leaf: str
    vtep: str
    access: str
    mtu: int
    uplinks: tuple[str, ...]


def edge(manifest: dict, host: str) -> Edge:
    info = manifest["nodes"]
    (link,) = [link for link in manifest["links"] if host in (link["a"], link["b"])]
    leaf_end, host_end = ("a", "b") if link["b"] == host else ("b", "a")
    leaf = link[leaf_end]
    uplinks = sorted(other[f"{end}_if"] for other in manifest["links"] for end, peer in (("a", "b"), ("b", "a"))
                     if other[end] == leaf and info[other[peer]]["role"] == "spine")
    return Edge(host, info[host]["ip"], info[host]["mac"], link[f"{host_end}_if"], leaf, info[leaf]["vtep"],
                link[f"{leaf_end}_if"], link["mtu"], tuple(uplinks))


def observe(lab: FaultRun, scenario: str) -> None:
    manifest = lab.run.manifest
    if scenario not in SCENARIOS:
        raise ValueError(f"no wire observation for fault scenario {scenario!r}, expected one of: {', '.join(SCENARIOS)}")
    if manifest.get("overlay") != "static":
        raise ValueError(f"{scenario} needs the static VXLAN overlay, not {manifest.get('overlay')!r}")
    a, b = (edge(manifest, host) for host in nodes(manifest, "host"))
    SCENARIOS[scenario](lab, a, b, manifest["vni"])


def _echo(src: str, dst: str, payload: int, *via: str) -> list[str]:
    return ["ping", "-n", "-c", str(ECHOES), "-i", "0.2", "-W", "1", "-s", str(payload), *via, "-I", src, dst]


def _ping(lab: FaultRun, node: str, name: str, argv: list[str]) -> dict:
    log = lab.dir / f"wire-{node}-{name}.txt"
    start = time.monotonic()
    result = probe.ping(lab.run, node, argv, log)
    return {"node": node, "argv": argv, **result, "log": lab.rel(log.name),
            "start_s": round(start - lab.origin, 3), "end_s": round(time.monotonic() - lab.origin, 3),
            "ran": result["exit"] in (0, 1) and result["transmitted"] == ECHOES}


def _pins(lab: FaultRun, near: Edge, far: Edge) -> dict[str, dict]:
    return {f"pin-{iface}": _ping(lab, near.leaf, f"pin-{iface}", _echo(near.vtep, far.vtep, PIN_PAYLOAD, "-I", iface))
            for iface in near.uplinks}


def _watch(lab: FaultRun, near: Edge, far: Edge,
           stimulate: Callable[[], dict[str, dict]]) -> tuple[dict[str, list[dict]], dict[str, dict], bool]:
    container = lab.run.container(near.leaf)
    bpf = {near.access: ACCESS_BPF, **dict.fromkeys(near.uplinks, f"ip and host {near.vtep} and host {far.vtep}")}
    taps: dict[str, tuple[float, Capture]] = {}
    stimuli: dict[str, dict] = {}
    done = None
    try:
        for iface, expr in bpf.items():
            taps[iface] = time.monotonic(), Capture(container, iface, WINDOW_S, bpf=expr)
        if all(capture.listening for _, capture in taps.values()):
            stimuli = stimulate()
            done = time.monotonic()
    finally:
        raw = {}
        for iface, (_, capture) in taps.items():
            pcap, log = capture.finish()
            (lab.dir / f"wire-{near.leaf}-{iface}.pcap").write_bytes(pcap)
            (lab.dir / f"wire-{near.leaf}-{iface}.log").write_text(log)
            raw[iface] = capture.listening, pcap, log

    closes = min(start for start, _ in taps.values()) + WINDOW_S
    seen, status = {}, {}
    for iface, (listening, pcap, log) in raw.items():
        records, status[iface] = capture_frames_and_status(listening, pcap, log)
        decoded = [(decode_access if iface == near.access else decode_wire)(record) for record in records]
        status[iface].update(bpf=bpf[iface], start_s=round(taps[iface][0] - lab.origin, 3),
                             malformed=sum(packet is None for packet in decoded),
                             decoded=lab.save(f"wire-{near.leaf}-{iface}.json", decoded))
        seen[iface] = [packet for packet in decoded if packet is not None]
    timely = done is not None and done <= closes
    sound = (timely and all(tap["complete"] and not tap["malformed"] for tap in status.values())
             and all(stimulus["ran"] for stimulus in stimuli.values()))
    expected = {"window_s": WINDOW_S, "taps": bpf, "each_tap": {"listening": True, "complete": True, "malformed": 0},
                "stimuli": {"after": "every tap listens", "ran": "pings exit 0 or 1 after all echoes, the flush succeeds",
                            "end_before_s": "first tap start + window_s"}}
    observed = {"taps": status, "stimuli": stimuli, "closes_s": round(closes - lab.origin, 3),
                "stimuli_end_s": None if done is None else round(done - lab.origin, 3), "timely": timely}
    lab.add("fault.wire.window", sound, near.leaf, expected, observed)
    return seen, stimuli, sound


def _uplinks_live(lab: FaultRun, near: Edge, far: Edge, seen: dict[str, list[dict]], sound: bool) -> bool:
    marker = (near.vtep, far.vtep, 1, PIN_PAYLOAD + ICMP_IPV4_HEADERS, False)
    markers = {iface: sum((p["outer_src"], p["outer_dst"], p["proto"], p["outer_len"], p["fragmented"]) == marker
                          for p in seen[iface]) for iface in near.uplinks}
    live = sound and all(markers.values())
    expected = {"each_uplink": "at least 1 echo request pinned to it", "outer_src": near.vtep, "outer_dst": far.vtep,
                "proto": 1, "outer_len": marker[3], "replies": "not judged, they may return on the other uplink"}
    lab.add("fault.wire.uplinks-live", live, near.leaf, expected, {"requests": markers})
    return live


def _flood(lab: FaultRun, a: Edge, b: Edge, vni: int) -> None:
    flush = ("ip", "neigh", "flush", "to", b.ip, "dev", a.host_if)

    def stimulate() -> dict[str, dict]:
        ran = {"flush": {"node": a.host, "argv": list(flush), "ran": lab.act(a.host, flush, strict=False)}}
        return {**ran, **_pins(lab, a, b)}

    seen, _, sound = _watch(lab, a, b, stimulate)
    live = _uplinks_live(lab, a, b, seen, sound)
    access = seen[a.access]
    asks = sum(p["kind"] == "arp-request" and (p["inner_src"], p["inner_dst"]) == (a.ip, b.ip) for p in access)
    answers = sum(p["kind"] in ("arp-reply", "icmp-echo-reply") and p["inner_dst"] == a.ip for p in access)
    lab.add("fault.wire.arp-unanswered", sound and asks > 0 and answers == 0, a.leaf,
            {"tap": a.access, "arp_requests": {"from": a.ip, "for": b.ip, "count": "at least 1"},
             "replies": {"to": a.ip, "kinds": ["arp-reply", "icmp-echo-reply"], "count": 0}},
            {"arp_requests": asks, "replies": answers})
    outbound = [p for iface in a.uplinks for p in seen[iface] if p["outer_src"] == a.vtep]
    carrying = sum("vni" in p and (p["inner_src_mac"] == a.mac or p["inner_src"] == a.ip) for p in outbound)
    unreadable = sum(p["fragmented"] or (p["proto"] == 17 and "vni" not in p) for p in outbound)
    lab.add("fault.wire.no-vxlan-from-host", live and carrying == 0 and unreadable == 0, a.leaf,
            {"taps": list(a.uplinks), "outer_src": a.vtep, "vxlan_from": {"mac": a.mac, "ip": a.ip, "vni": "any"},
             "frames": 0, "unreadable": "0 fragments or UDP packets that do not decode as VXLAN",
             "requires": "fault.wire.uplinks-live"},
            {"frames": carrying, "unreadable": unreadable, "uplinks_live": live})


SCENARIOS: dict[str, Callable[[FaultRun, Edge, Edge, int], None]] = {
    "flood-entry-down": _flood,
}
