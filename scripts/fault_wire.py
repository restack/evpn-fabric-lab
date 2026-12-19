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
SMALL_PAYLOAD = 120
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
    (link,) = [link for link in manifest["links"] if host in (link["a"], link["b"])
               and (not manifest.get("ai") or info[link["a"]]["role"] == "leaf")]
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


def _echoes(packets: list[dict], kind: str, inner: tuple[str, str],
            outer: tuple[str, str] | None = None) -> set[tuple[int, int]]:
    return {(p["icmp_id"], p["icmp_seq"]) for p in packets if p.get("kind") == kind
            and (p["inner_src"], p["inner_dst"]) == inner and (outer is None or (p["outer_src"], p["outer_dst"]) == outer)}


def _every_probe(echoes: set[tuple[int, int]]) -> bool:
    return len({ident for ident, _ in echoes}) == 1 and sorted(seq for _, seq in echoes) == list(range(1, ECHOES + 1))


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


def _vni(lab: FaultRun, a: Edge, b: Edge, vni: int) -> None:
    reverse = _echo(b.ip, a.ip, SMALL_PAYLOAD)
    seen, _, sound = _watch(lab, b, a, lambda: {"reverse": _ping(lab, b.host, "reverse", reverse)})
    wire = [p for iface in b.uplinks for p in seen[iface]]
    access = seen[b.access]
    tagged = _echoes([p for p in wire if p.get("vni") == vni], "icmp-echo-request", (a.ip, b.ip), (a.vtep, b.vtep))
    lab.add("fault.wire.baseline-vni-arrives", sound and bool(tagged), b.leaf,
            {"taps": list(b.uplinks), "echo_requests": {"outer": [a.vtep, b.vtep], "vni": vni, "inner": [a.ip, b.ip]},
             "count": "at least 1"}, {"echo_requests": len(tagged)})
    requests = _echoes(access, "icmp-echo-request", (b.ip, a.ip))
    every = f"one identifier with sequences 1 to {ECHOES}"
    from_a = sum(p["inner_src_mac"] == a.mac or p["inner_src"] == a.ip for p in access)
    lab.add("fault.wire.not-delivered", sound and _every_probe(requests) and from_a == 0, b.leaf,
            {"tap": b.access, "frames_from": {"mac": a.mac, "ip": a.ip}, "frames": 0,
             "tap_alive": {"reverse_requests": [b.ip, a.ip], "probes": every}},
            {"frames": from_a, "reverse_requests": sorted(requests)})
    encapsulated = _echoes([p for p in wire if p.get("vni") == vni + 1], "icmp-echo-request", (b.ip, a.ip),
                           (b.vtep, a.vtep))
    lab.add("fault.wire.reverse-vni", sound and _every_probe(requests) and requests <= encapsulated, b.leaf,
            {"access": b.access, "uplinks": list(b.uplinks), "requests": [b.ip, a.ip], "at_access": every,
             "each_encapsulated": {"outer": [b.vtep, a.vtep], "vni": vni + 1}},
            {"at_access": sorted(requests), "encapsulated": sorted(encapsulated),
             "missing": sorted(requests - encapsulated)})


def _mtu(lab: FaultRun, a: Edge, b: Edge, vni: int) -> None:
    small = SMALL_PAYLOAD + ICMP_IPV4_HEADERS
    seen, ran, sound = _watch(lab, a, b, lambda: {"small": _ping(lab, a.host, "small", _echo(a.ip, b.ip, SMALL_PAYLOAD)),
                                                  **_pins(lab, a, b)})
    live = _uplinks_live(lab, a, b, seen, sound)
    access = seen[a.access]
    large = {(p["icmp_id"], p["icmp_seq"]) for p in access if p["kind"] == "icmp-echo-request"
             and (p["inner_src"], p["inner_dst"], p["inner_len"], p["inner_df"]) == (a.ip, b.ip, a.mtu, True)}
    errors = [p for p in access if p["kind"] == "icmp-frag-needed"]
    quoting = [{key: p[key] for key in ("next_hop_mtu", "quoted_id", "quoted_seq")} for p in errors
               if (p.get("quoted_src"), p.get("quoted_dst")) == (a.ip, b.ip)
               and (p.get("quoted_id"), p.get("quoted_seq")) in large]
    lab.add("fault.wire.large-requests", sound and bool(large), a.leaf,
            {"tap": a.access, "echo_requests": {"from": a.ip, "to": b.ip, "inner_len": a.mtu, "inner_df": True},
             "count": "at least 1", "frag_needed": "recorded when it quotes a captured request, not required"},
            {"requests": len(large), "frag_needed": quoting, "frag_needed_unmatched": len(errors) - len(quoting)})
    wire = [p for iface in a.uplinks for p in seen[iface]]
    oversized = sum(p["outer_len"] > a.mtu for p in wire)
    fragments = sum(p["fragmented"] for p in wire)
    lab.add("fault.wire.nothing-large-crosses", live and oversized == 0 and fragments == 0, a.leaf,
            {"taps": list(a.uplinks), "outer_len_over": a.mtu, "frames": 0, "fragments": 0,
             "requires": "fault.wire.uplinks-live"},
            {"frames": oversized, "fragments": fragments, "uplinks_live": live})
    echoes = [p for p in wire if p.get("vni") == vni and p.get("inner_len") == small
              and p["kind"] in ("icmp-echo-request", "icmp-echo-reply")]
    requests = _echoes(echoes, "icmp-echo-request", (a.ip, b.ip), (a.vtep, b.vtep))
    replies = _echoes(echoes, "icmp-echo-reply", (b.ip, a.ip), (b.vtep, a.vtep))
    without_df = sum(not p["outer_df"] for p in echoes)
    received = ran.get("small", {}).get("received")
    lab.add("fault.wire.small-delivered",
            sound and received == ECHOES and _every_probe(requests) and replies == requests and without_df == 0, a.leaf,
            {"ping": {"from": a.ip, "to": b.ip, "payload": SMALL_PAYLOAD, "received": ECHOES},
             "vxlan": {"taps": list(a.uplinks), "vni": vni, "inner_len": small, "outer_df": True,
                       "requests": f"one identifier with sequences 1 to {ECHOES}", "replies": "one per request"}},
            {"received": received, "requests": sorted(requests), "replies": sorted(replies), "without_outer_df": without_df})


SCENARIOS: dict[str, Callable[[FaultRun, Edge, Edge, int], None]] = {
    "flood-entry-down": _flood,
    "vni-mismatch": _vni,
    "mtu-too-small": _mtu,
}
