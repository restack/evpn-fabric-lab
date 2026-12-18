from __future__ import annotations

import ipaddress
import time
from typing import TYPE_CHECKING, NamedTuple

from scripts import fault_probe, verify_irb_wire as irb_wire
from scripts.fault_wire import ACCESS_BPF, edge
from scripts.runtime import Interrupted, handle_termination
from scripts.tenants import LEAVES
from scripts.verify_capture import decode_access, decode_wire
from scripts.verify_irb_wire import BROADCAST, LEGS, SEQS, UPLINK_BPF, WINDOW_S, Flow, Hop, Pin, Side, Tap, _fields

if TYPE_CHECKING:
    from scripts.verify import Session

CHECK_ID = "tenants.wire.isolation"
PAYLOAD_BYTES = 56
PATTERN_BYTES = 40
PIN_PATTERN = "ee"
ARP = ("arp-request", "arp-reply")


class Stream(NamedTuple):
    name: str
    pattern: str
    flow: Flow


class Window(NamedTuple):
    streams: tuple[Stream, ...]
    pins: tuple[Pin, ...]

    @property
    def taps(self) -> tuple[Tap, ...]:
        return tuple(dict.fromkeys(tap for stream in self.streams for hop in stream.flow.hops for tap in hop.taps))


def window(manifest: dict) -> Window:
    tenancy = manifest["tenancy"]
    if tenancy["case"] not in ("routed", "stretched"):
        raise ValueError(f"unsupported tenant case {tenancy['case']!r}")
    streams, pins = [], []
    for tenant in tenancy["tenants"]:
        sides = []
        for leaf, row in sorted(tenant["access"].items()):
            host = edge(manifest, row["host"])
            if (host.leaf, host.access, host.host_if) != (leaf, row["port"], row["host_if"]):
                raise ValueError(f"{row['host']} access binding differs from its link")
            sides.append(Side(host, row["gateway"], row["gateway_mac"], row["vni"], manifest["nodes"][leaf]["rmac"]))
        a, b = sides
        if tenancy["case"] == "stretched":
            macs = (a.edge.mac, b.edge.mac)
            hops = (Hop((a.access,), macs, (64, 64)),
                    Hop(a.uplinks, macs, (64, 64), (a.edge.vtep, b.edge.vtep, a.vni)),
                    Hop((b.access,), macs, (64, 64)))
        else:
            hops = (Hop((a.access,), (a.edge.mac, a.gateway_mac), (64, 62)),
                    Hop(a.uplinks, (a.rmac, b.rmac), (63, 63), (a.edge.vtep, b.edge.vtep, tenant["l3vni"])),
                    Hop((b.access,), (b.gateway_mac, b.edge.mac), (62, 64)))
        flow = Flow(a.edge.host, a.edge.ip, b.edge.ip, 28 + PAYLOAD_BYTES, hops)
        streams.append(Stream(f"{tenant['vrf']} unicast", tenant["pattern"], flow))
        if tenancy["case"] == "stretched":
            subnet = tenant["access"][a.edge.leaf]["subnet"]
            broadcast = str(ipaddress.ip_network(subnet).broadcast_address)
            hops = tuple(hop._replace(macs=(a.edge.mac, BROADCAST)) for hop in hops)
            streams.append(Stream(f"{tenant['vrf']} broadcast", tenant["pattern"],
                                  flow._replace(dst=broadcast, hops=hops, answered=False)))
        pins.extend(Pin(tap, a.edge.vtep, b.edge.vtep) for tap in a.uplinks)
    return Window(tuple(streams), tuple(dict.fromkeys(pins)))


def decode(frame: bytes, tap: Tap) -> dict | None:
    packet = (decode_wire if tap.uplink else decode_access)(frame, with_ttl=True, with_payload=True)
    if packet and tap.uplink and packet.get("proto") == 1 and not packet.get("fragmented"):
        packet.update(decode_access(frame, with_ttl=True, with_payload=True) or {})
    return packet


def judge(manifest: dict, seen: dict[Tap, list[dict | None]], evidence: dict) -> tuple[bool, dict]:
    win = window(manifest)
    streams, stray, pinned = _trace(win, seen)
    stray.extend(stray_arp(manifest, seen))
    stimuli = evidence["stimuli"]
    for stream in win.streams:
        streams[stream.name]["ping"] = stimuli.get(stream.name)
    unpinned = [name for name, count in pinned.items() if count != 1]
    observed = {**evidence, "streams": streams, "stray": stray, "pinned": pinned, "unpinned": unpinned}
    elapsed = evidence.get("stimuli_s")
    sound = (
        set(seen) == set(win.taps)
        and set(evidence["taps"]) == {tap.name for tap in win.taps}
        and evidence["timely"] is True and type(elapsed) in (int, float) and 0 <= elapsed < WINDOW_S
        and all(_complete(evidence["taps"][tap.name], seen[tap]) for tap in win.taps)
    )
    wanted_stimuli = {stream.name for stream in win.streams} | {f"{pin.tap.name} pin" for pin in win.pins}
    ran = set(stimuli) == wanted_stimuli and all(s["ran"] and s["exit"] in (0, 1) for s in stimuli.values())
    delivered = all(
        streams[stream.name]["echo_id"] is not None
        and streams[stream.name]["echoes"] == _echoes(stream)
        and not streams[stream.name]["mismatched"]
        and (ping := stimuli.get(stream.name, {})).get("transmitted") == len(SEQS)
        and ping.get("exit") == (0 if stream.flow.answered else 1)
        and ping.get("received") == (len(SEQS) if stream.flow.answered else 0)
        for stream in win.streams
    )
    pins_ran = all(stimuli.get(f"{pin.tap.name} pin", {}).get("transmitted") == 1 for pin in win.pins)
    return bool(sound and ran and delivered and pins_ran and not stray and not unpinned), observed


def _complete(status: dict | None, packets: list) -> bool:
    return (
        isinstance(status, dict) and status["listening"] is True and status["complete"] is True
        and status["error"] is None and status["dropped"] == status["malformed"] == 0
        and status["captured"] == status["received"] == status["frames"] == len(packets)
        and None not in packets
    )


def _mobility_arp(manifest: dict, p: dict) -> bool:
    nodes = manifest["nodes"]
    for src, dst, near, far in (("hoste", "hostf", "leaf1", "leaf2"), ("hostf", "hoste", "leaf2", "leaf1")):
        identity = nodes[src]["mac"], nodes[src]["ip"], nodes[dst]["ip"], nodes[near]["vtep"], None
        if (p["inner_src_mac"], p["inner_src"], p["inner_dst"], p.get("outer_src"), p["inner_vlan"]) != identity:
            continue
        if p["inner_dst_mac"] == BROADCAST:
            peers = {nodes[node]["vtep"] for node in manifest["convergence"]["rds"] if node != near}
            return p["kind"] == "arp-request" and p.get("outer_dst") in peers
        return p["inner_dst_mac"] == nodes[dst]["mac"] and p.get("outer_dst") == nodes[far]["vtep"]
    return False


def stray_arp(manifest: dict, seen: dict[Tap, list]) -> list[dict]:
    tenancy = manifest["tenancy"]
    ports, segments = {}, {}
    for tenant in tenancy["tenants"]:
        for leaf, row in tenant["access"].items():
            host = manifest["nodes"][row["host"]]
            ports[Tap(leaf, row["port"])] = row["vni"]
            endpoints = segments.setdefault(row["vni"], {})
            endpoints[host["mac"]] = host["ip"]
            endpoints[row["gateway_mac"]] = row["gateway"]

    def allowed(tap: Tap, p: dict) -> bool:
        if tap.uplink:
            segment = manifest.get("convergence")
            if segment and p.get("vni") == segment["vni"]:
                return _mobility_arp(manifest, p)
            if tenancy["case"] != "stretched":
                return False
            if {p.get("outer_src"), p.get("outer_dst")} != {manifest["nodes"][leaf]["vtep"] for leaf in LEAVES}:
                return False
            vni = p.get("vni")
        else:
            vni = ports.get(tap)
        endpoints = segments.get(vni, {})
        if p["inner_vlan"] is not None or endpoints.get(p["inner_src_mac"]) != p["inner_src"]:
            return False
        if p["inner_dst_mac"] == BROADCAST:
            return p["kind"] == "arp-request"
        return endpoints.get(p["inner_dst_mac"]) == p["inner_dst"]

    return [{"tap": tap.name, **p} for tap, packets in seen.items() for p in packets
            if p and p.get("kind") in ARP and not allowed(tap, p)]


def _echoes(stream: Stream) -> dict:
    return {hop.name: {"request": SEQS, "reply": SEQS if stream.flow.answered else []} for hop in stream.flow.hops}


def _pattern(packet: dict, pattern: str) -> bool:
    payload = packet.get("icmp_payload", "")
    return len(payload) == PAYLOAD_BYTES * 2 and payload[32:] == pattern * PATTERN_BYTES


def _leg(stream: Stream, packet: dict) -> str | None:
    flow = stream.flow
    pair = packet.get("inner_src"), packet.get("inner_dst")
    if packet.get("kind") == LEGS["request"] and pair == (flow.src, flow.dst):
        return "request"
    if flow.answered and packet.get("kind") == LEGS["reply"] and pair == (flow.dst, flow.src):
        return "reply"
    return None


def _source(stream: Stream, seen: dict[Tap, list]) -> tuple[int | None, dict[int, str]]:
    hop = stream.flow.hops[0]
    fields = _fields(stream.flow, hop, "request")
    requests = [p for tap in hop.taps for p in seen.get(tap, []) if p and _pattern(p, stream.pattern)
                and all(p.get(key) == value for key, value in fields.items())]
    ids = {p["icmp_id"] for p in requests}
    payloads = {seq: matches[0]["icmp_payload"] for seq in SEQS
                if len(matches := [p for p in requests if p["icmp_seq"] == seq]) == 1}
    return next(iter(ids)) if len(ids) == 1 else None, payloads


def _trace(win: Window, seen: dict[Tap, list]) -> tuple[dict, list, dict]:
    report = {}
    for stream in win.streams:
        echo_id, payloads = _source(stream, seen)
        report[stream.name] = {"echo_id": echo_id, "payloads": payloads,
                               "echoes": {hop.name: {"request": [], "reply": []} for hop in stream.flow.hops},
                               "mismatched": []}
    pinned = dict.fromkeys((pin.tap.name for pin in win.pins), 0)
    pin_requests = [p for pin in win.pins for p in seen.get(pin.tap, []) if p and _pin(p, pin, "request")]
    stray = []
    for tap, packets in seen.items():
        for packet in packets:
            if packet is None:
                continue
            if tap.uplink and "vni" not in packet:
                matching = [pin for pin in win.pins if pin.tap == tap and _pin(packet, pin, "request")]
                if matching:
                    pinned[tap.name] += 1
                    continue
                if (any(_pin(packet, pin, "reply") for pin in win.pins)
                        and any((p["icmp_id"], p["icmp_payload"]) == (packet["icmp_id"], packet["icmp_payload"])
                                for p in pin_requests)):
                    continue
            candidates = [(stream, leg) for stream in win.streams
                          if _pattern(packet, stream.pattern) and (leg := _leg(stream, packet))]
            if len(candidates) == 1:
                stream, leg = candidates[0]
                found = report[stream.name]
                hop = next((hop for hop in stream.flow.hops if tap in hop.taps), None)
                seq = packet["icmp_seq"]
                fields = {"icmp_id": found["echo_id"], "icmp_payload": found["payloads"].get(seq)}
                if hop is not None:
                    fields.update(_fields(stream.flow, hop, leg))
                wrong = {key: packet.get(key) for key, value in fields.items() if packet.get(key) != value}
                if hop is None or wrong:
                    found["mismatched"].append({"tap": tap.name, "leg": leg, "seq": seq,
                                                "wrong_port": hop is None, "observed": wrong})
                else:
                    found["echoes"][hop.name][leg].append(seq)
            elif packet.get("kind") not in ARP:
                stray.append({"tap": tap.name, **packet})
    for found in report.values():
        for legs in found["echoes"].values():
            for seqs in legs.values():
                seqs.sort()
    return report, stray, pinned


def _pin(packet: dict, pin: Pin, leg: str) -> bool:
    src, dst = (pin.src, pin.dst) if leg == "request" else (pin.dst, pin.src)
    fields = {"outer_src": src, "outer_dst": dst, "inner_src": src, "inner_dst": dst, "proto": 1,
              "fragmented": False, "kind": LEGS[leg], "icmp_seq": 1, "inner_len": 84, "outer_len": 84}
    return "vni" not in packet and _pattern(packet, PIN_PATTERN) and all(packet.get(k) == v for k, v in fields.items())


def expected(manifest: dict) -> dict:
    win = window(manifest)
    return {
        "window_s": WINDOW_S,
        "taps": {tap.name: UPLINK_BPF if tap.uplink else ACCESS_BPF for tap in win.taps},
        "each_tap": {"listening": True, "complete": True, "malformed": 0, "dropped": 0},
        "stimuli": "all taps listen before probes; all probes finish before the first tap stops",
        "streams": {stream.name: {
            "host": stream.flow.host, "pattern": stream.pattern,
            "payload": "all 56 bytes, including the 16-byte timestamp, equal the ingress request for that sequence",
            "ping": {"transmitted": len(SEQS), "received": len(SEQS) if stream.flow.answered else 0},
            "hops": {hop.name: {leg: _fields(stream.flow, hop, leg) for leg in LEGS
                                if stream.flow.answered or leg == "request"} for hop in stream.flow.hops},
            "echoes": _echoes(stream), "mismatched": [],
        } for stream in win.streams},
        "stray": [], "unpinned": [],
    }


def checks(session: Session) -> list[dict]:
    win = window(session.manifest)
    results = []
    try:
        with handle_termination():
            results.append(session.check(CHECK_ID, win.pins[0].tap.node, expected(session.manifest),
                                         lambda: _probe(session, win), retry=False))
    except KeyboardInterrupt as exc:
        raise Interrupted(results + getattr(exc, "checks", [])) from exc
    return results


def _probe(session: Session, win: Window) -> tuple[bool, dict]:
    deadline = time.monotonic() + WINDOW_S
    seen, evidence = irb_wire._capture(session, win.taps, lambda: _stimulate(session, win, deadline), decoder=decode)
    return judge(session.manifest, seen, evidence)


def _stimulate(session: Session, win: Window, deadline: float) -> dict:
    commands = []
    for stream in win.streams:
        flow = stream.flow
        argv = ["ping", "-n", "-p", stream.pattern, "-s", str(PAYLOAD_BYTES), "-c", str(len(SEQS)),
                "-i", "0.2", "-W", "1", *([] if flow.answered else ["-b"]), "-I", flow.src, flow.dst]
        commands.append((stream.name, flow.host, argv, len(SEQS)))
    for pin in win.pins:
        argv = ["ping", "-n", "-c", "1", "-W", "1", "-p", PIN_PATTERN, "-s", str(PAYLOAD_BYTES),
                "-I", pin.tap.iface, "-I", pin.src, pin.dst]
        commands.append((f"{pin.tap.name} pin", pin.tap.node, argv, 1))
    ran = {}
    for name, node, argv, count in commands:
        if time.monotonic() >= deadline:
            ran[name] = {"ran": False, "exit": None, "transmitted": 0, "received": 0, "error": "capture deadline"}
            continue
        log = session.run.path / session.save(node, f"{name.replace(' ', '-')}.txt", "")
        result = fault_probe.ping(session.run, node, argv, log)
        ran[name] = {**result, "ran": result["exit"] in (0, 1) and result["transmitted"] == count}
    return ran
