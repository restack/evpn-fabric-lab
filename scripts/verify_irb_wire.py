from __future__ import annotations

import json
import signal
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, NamedTuple

from scripts import fault_probe
from scripts.fault_wire import ACCESS_BPF, Edge, edge
from scripts.runtime import Interrupted, handling, interrupt
from scripts.verify_capture import VXLAN_PORT, Capture, capture_frames_and_status, decode_access, decode_wire
from scripts.verify_static import ICMP_IPV4_HEADERS, VXLAN_IPV4_OVERHEAD

if TYPE_CHECKING:
    from scripts.verify import Session

WINDOW_S = 8
ECHOES = 3
SEQS = list(range(1, ECHOES + 1))
TTL = 64
CASES = ("routed", "external", "stretched")
UPLINK_BPF = f"ip and (udp port {VXLAN_PORT} or icmp or ip[6:2] & 0x3fff != 0)"
LEGS = {"request": "icmp-echo-request", "reply": "icmp-echo-reply"}
BENIGN = ("arp-request", "arp-reply", "ethertype-0x86dd")
SUMMARY = ("kind", "inner_src", "inner_dst", "inner_src_mac", "inner_dst_mac", "icmp_id", "icmp_seq", "vni",
           "outer_src", "outer_dst", "proto", "fragmented")


class Tap(NamedTuple):
    node: str
    iface: str
    uplink: bool = False

    @property
    def name(self) -> str:
        return f"{self.node} {self.iface}"


class Side(NamedTuple):
    edge: Edge
    gateway: str
    gateway_mac: str
    vni: int
    rmac: str

    @property
    def access(self) -> Tap:
        return Tap(self.edge.leaf, self.edge.access)

    @property
    def uplinks(self) -> tuple[Tap, ...]:
        return tuple(Tap(self.edge.leaf, iface, True) for iface in self.edge.uplinks)


class Hop(NamedTuple):
    taps: tuple[Tap, ...]
    macs: tuple[str, str]
    ttls: tuple[int, int]
    tunnel: tuple[str, str, int] | None = None

    @property
    def name(self) -> str:
        return f"{self.taps[0].node} {'+'.join(tap.iface for tap in self.taps)}"


class Flow(NamedTuple):
    host: str
    src: str
    dst: str
    length: int
    hops: tuple[Hop, ...]

    @property
    def name(self) -> str:
        return f"{self.src} to {self.dst}"


class Window(NamedTuple):
    check_id: str
    node: str
    flows: tuple[Flow, ...]
    expected: dict
    extra: Callable[[dict[Tap, list]], dict]

    @property
    def taps(self) -> tuple[Tap, ...]:
        return tuple(dict.fromkeys(tap for flow in self.flows for hop in flow.hops for tap in hop.taps))


def checks(session: Session) -> list[dict]:
    manifest = session.manifest
    a, b = _sides(manifest)
    return _run(session, [_hosts(manifest, a, b)])


def _run(session: Session, windows: list[Window]) -> list[dict]:
    results: list[dict] = []
    try:
        with handling(interrupt, signal.SIGTERM):
            for window in windows:
                expected = _expected(window)
                results.append(session.check(window.check_id, window.node, expected,
                                             lambda w=window, e=expected: _probe(session, w, e), retry=False))
    except KeyboardInterrupt as exc:
        raise Interrupted(results + getattr(exc, "checks", [])) from exc
    return results


def _sides(manifest: dict) -> tuple[Side, Side]:
    irb = manifest.get("irb")
    if not isinstance(irb, dict) or irb.get("case") not in CASES:
        raise ValueError(f"{manifest['lab']} has no irb record with a case of {', '.join(CASES)}")
    if (irb["case"] == "external") != isinstance(irb.get("external"), dict):
        raise ValueError(f"irb case {irb['case']} has external {irb.get('external')!r}; only case external has one")
    sides = []
    for leaf, row in sorted(irb["access"].items()):
        host = edge(manifest, row["host"])
        if host.leaf != leaf:
            raise ValueError(f"{row['host']} attaches to {host.leaf}, not to its access leaf {leaf}")
        sides.append(Side(host, row["gateway"], row["gateway_mac"], row["vni"], manifest["nodes"][leaf]["rmac"]))
    if len(sides) != 2:
        raise ValueError(f"irb access lists {len(sides)} leaves, expected 2")
    return sides[0], sides[1]


def _hosts(manifest: dict, a: Side, b: Side) -> Window:
    irb = manifest["irb"]
    if irb["case"] == "stretched":
        macs, vni = (a.edge.mac, b.edge.mac), a.vni
        hops = (Hop((a.access,), macs, (TTL, TTL)), Hop(a.uplinks, macs, (TTL, TTL), (a.edge.vtep, b.edge.vtep, vni)),
                Hop((b.access,), macs, (TTL, TTL)))
    else:
        vni = irb["l3vni"]
        hops = (
            Hop((a.access,), (a.edge.mac, a.gateway_mac), (TTL, TTL - 2)),
            Hop(a.uplinks, (a.rmac, b.rmac), (TTL - 1, TTL - 1), (a.edge.vtep, b.edge.vtep, vni)),
            Hop((b.access,), (b.gateway_mac, b.edge.mac), (TTL - 2, TTL)),
        )
    flow = Flow(a.edge.host, a.edge.ip, b.edge.ip, a.edge.mtu, hops)
    return Window("irb.wire.hosts", a.edge.leaf, (flow,), {"vnis": [vni]}, lambda seen: {"vnis": _vnis(seen)})


def _fields(flow: Flow, hop: Hop, leg: str) -> dict:
    request = leg == "request"
    src_mac, dst_mac = hop.macs if request else hop.macs[::-1]
    fields = {
        "inner_src_mac": src_mac,
        "inner_dst_mac": dst_mac,
        "inner_vlan": None,
        "kind": LEGS[leg],
        "inner_src": flow.src if request else flow.dst,
        "inner_dst": flow.dst if request else flow.src,
        "inner_len": flow.length,
        "inner_df": request,
        "inner_ttl": hop.ttls[0 if request else 1],
    }
    if hop.tunnel:
        near, far, vni = hop.tunnel
        fields.update(outer_src=near if request else far, outer_dst=far if request else near, fragmented=False,
                      outer_len=flow.length + VXLAN_IPV4_OVERHEAD, proto=17, dport=VXLAN_PORT, vni=vni)
    return fields


def _expected(window: Window) -> dict:
    flows = {
        flow.name: {
            "host": flow.host,
            "ping": {"transmitted": ECHOES, "received": ECHOES},
            "hops": {hop.name: {leg: _fields(flow, hop, leg) for leg in LEGS} for hop in flow.hops},
            "echoes": {hop.name: dict.fromkeys(LEGS, SEQS) for hop in flow.hops},
            "mismatched": [],
            "foreign": [],
        }
        for flow in window.flows
    }
    return {
        "window_s": WINDOW_S,
        "taps": {tap.name: UPLINK_BPF if tap.uplink else ACCESS_BPF for tap in window.taps},
        "each_tap": {"listening": True, "complete": True, "malformed": 0},
        "stimuli": "start after every tap listens, each runs to the end, all end before the first tap stops",
        "flows": flows,
        "stray": [],
        **window.expected,
    }


def _probe(session: Session, window: Window, expected: dict) -> tuple[bool, Any]:
    seen, observed = _capture(session, window.taps, lambda: _stimulate(session, window))
    flows, stray = _trace(window, seen)
    for flow in window.flows:
        flows[flow.name]["ping"] = observed["stimuli"].get(flow.name)
    observed.update(flows=flows, stray=stray, **window.extra(seen))
    sound = (
        len(observed["taps"]) == len(window.taps)
        and all(tap["complete"] and not tap["malformed"] for tap in observed["taps"].values())
        and observed["timely"]
        and all(stimulus["ran"] for stimulus in observed["stimuli"].values())
    )
    delivered = all(
        {key: (flows[name]["ping"] or {}).get(key) for key in want["ping"]} == want["ping"]
        and all(flows[name][key] == want[key] for key in ("echoes", "mismatched", "foreign"))
        for name, want in expected["flows"].items()
    )
    judged = ["stray", *window.expected]
    return sound and delivered and all(observed[key] == expected[key] for key in judged), observed


def _capture(session: Session, taps: tuple[Tap, ...],
             stimulate: Callable[[], dict[str, dict]]) -> tuple[dict[Tap, list], dict]:
    captures: dict[Tap, Capture] = {}
    stimuli: dict[str, dict] = {}
    opened = time.monotonic()
    done = None
    try:
        for tap in taps:
            captures[tap] = Capture(session.run.container(tap.node), tap.iface, WINDOW_S,
                                    bpf=UPLINK_BPF if tap.uplink else ACCESS_BPF)
            if not captures[tap].listening:
                break
        if len(captures) == len(taps) and all(capture.listening for capture in captures.values()):
            stimuli = stimulate()
            done = time.monotonic()
    finally:
        seen, statuses = {}, {}
        for tap, capture in captures.items():
            pcap, log = capture.finish()
            session.save(tap.node, f"{tap.iface}.pcap", pcap)
            session.save(tap.node, f"{tap.iface}.log", log)
            records, status = capture_frames_and_status(capture.listening, pcap, log)
            seen[tap] = [(decode_wire if tap.uplink else decode_access)(record, with_ttl=True) for record in records]
            session.save(tap.node, f"{tap.iface}.json", json.dumps(seen[tap], indent=2) + "\n")
            statuses[tap.name] = {**status, "malformed": seen[tap].count(None)}
    stimuli_s = None if done is None else round(done - opened, 3)
    observed = {"taps": statuses, "stimuli": stimuli, "stimuli_s": stimuli_s,
                "timely": stimuli_s is not None and stimuli_s <= WINDOW_S}
    return seen, observed


def _stimulate(session: Session, window: Window) -> dict[str, dict]:
    ran = {}
    for flow in window.flows:
        size = str(flow.length - ICMP_IPV4_HEADERS)
        argv = ["ping", "-n", "-c", str(ECHOES), "-i", "0.2", "-W", "1", "-M", "do", "-s", size,
                "-I", flow.src, flow.dst]
        ran[flow.name] = _ping(session, flow.host, f"ping-{flow.dst}", argv, ECHOES)
    return ran


def _ping(session: Session, node: str, name: str, argv: list[str], count: int) -> dict:
    log = session.run.path / session.save(node, f"{name}.txt", "")
    result = fault_probe.ping(session.run, node, argv, log)
    return {**result, "ran": result["exit"] in (0, 1) and result["transmitted"] == count}


def _trace(window: Window, seen: dict[Tap, list]) -> tuple[dict[str, dict], list[dict]]:
    report = {
        flow.name: {
            "echo_id": _echo_id(flow, seen),
            "echoes": {hop.name: {"request": [], "reply": []} for hop in flow.hops},
            "mismatched": [],
            "foreign": [],
        }
        for flow in window.flows
    }

    def claim(tap: Tap, packet: dict) -> bool:
        for flow in window.flows:
            found = report[flow.name]
            leg = _leg(flow, packet)
            if leg:
                hop = next((hop for hop in flow.hops if tap in hop.taps), None)
                if hop is None:
                    return False
                where = {"tap": tap.name, "leg": leg}
                if packet["icmp_id"] != found["echo_id"]:
                    found["foreign"].append({**where, "icmp_id": packet["icmp_id"], "seq": packet["icmp_seq"]})
                elif wrong := {key: packet.get(key) for key, value in _fields(flow, hop, leg).items()
                               if packet.get(key) != value}:
                    found["mismatched"].append({**where, "seq": packet["icmp_seq"], "observed": wrong})
                else:
                    found["echoes"][hop.name][leg].append(packet["icmp_seq"])
                return True
        return packet.get("kind") in BENIGN

    stray = []
    for tap, packets in seen.items():
        for packet in packets:
            if packet is not None and not claim(tap, packet):
                stray.append(_summary(tap, packet))
    for found in report.values():
        for legs in found["echoes"].values():
            for seqs in legs.values():
                seqs.sort()
    return report, stray


def _leg(flow: Flow, packet: dict) -> str | None:
    pair = (packet.get("inner_src"), packet.get("inner_dst"))
    if packet.get("kind") == LEGS["request"] and pair == (flow.src, flow.dst):
        return "request"
    if packet.get("kind") == LEGS["reply"] and pair == (flow.dst, flow.src):
        return "reply"
    return None


def _echo_id(flow: Flow, seen: dict[Tap, list]) -> int | None:
    ids = {packet["icmp_id"] for tap in flow.hops[0].taps for packet in seen.get(tap, [])
           if packet and _leg(flow, packet) == "request"}
    return ids.pop() if len(ids) == 1 else None


def _vnis(seen: dict[Tap, list]) -> list[int]:
    return sorted({packet["vni"] for tap, packets in seen.items() if tap.uplink for packet in packets
                   if packet and "vni" in packet})


def _summary(tap: Tap, packet: dict) -> dict:
    return {"tap": tap.name, **{key: packet[key] for key in SUMMARY if packet.get(key) is not None}}
