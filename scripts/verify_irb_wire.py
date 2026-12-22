from __future__ import annotations

import ipaddress
import json
import time
from collections import Counter
from collections.abc import Callable
from contextlib import ExitStack
from typing import TYPE_CHECKING, Any, NamedTuple

from scripts import fault_probe
from scripts.fault_wire import ACCESS_BPF, Edge, edge
from scripts.runtime import Interrupted, handle_termination
from scripts.verify_capture import VXLAN_PORT, Capture, capture_frames_and_status, decode_access, decode_wire
from scripts.verify_static import ICMP_IPV4_HEADERS, VXLAN_IPV4_OVERHEAD
from scripts.verify_underlay import node_links

if TYPE_CHECKING:
    from scripts.verify import Session

WINDOW_S = 8
ECHOES = 3
SEQS = list(range(1, ECHOES + 1))
TTL = 64
CASES = ("routed", "external", "stretched")
UPLINK_BPF = f"ip and (udp port {VXLAN_PORT} or icmp or ip[6:2] & 0x3fff != 0)"
BROADCAST = "ff:ff:ff:ff:ff:ff"
LEGS = {"request": "icmp-echo-request", "reply": "icmp-echo-reply"}
# iputils writes a timeval over the first 16 bytes of its default 56-byte pattern.
PIN_BYTES = 56
PIN_SUFFIX = bytes(range(16, PIN_BYTES)).hex()
BENIGN = ("arp-request", "arp-reply", "ethertype-0x86dd")
ADDRESSES = ("inner_src", "inner_dst", "outer_src", "outer_dst")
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
    answered: bool = True
    errors_from: str | None = None
    flush: str | None = None

    @property
    def name(self) -> str:
        return f"{self.src} to {self.dst}"


class Pin(NamedTuple):
    tap: Tap
    src: str
    dst: str


class Window(NamedTuple):
    check_id: str
    node: str
    flows: tuple[Flow, ...]
    pins: tuple[Pin, ...]
    expected: dict
    extra: Callable[[dict[Tap, list]], dict]

    @property
    def taps(self) -> tuple[Tap, ...]:
        found = [tap for flow in self.flows for hop in flow.hops for tap in hop.taps] + [pin.tap for pin in self.pins]
        return tuple(dict.fromkeys(found))


def checks(session: Session, *, ce_tap: bool = True) -> list[dict]:
    manifest = session.manifest
    a, b = _sides(manifest)
    windows = [_hosts(manifest, a, b)]
    if manifest["irb"]["case"] == "external":
        windows.append(_external(manifest, a, ce_tap))
    elif not ce_tap:
        raise ValueError(f"irb case {manifest['irb']['case']} has no CE tap to leave out")
    return _run(session, windows)


def gateways(session: Session) -> list[dict]:
    manifest = session.manifest
    return _run(session, [_gateways(manifest, _sides(manifest))])


def _run(session: Session, windows: list[Window]) -> list[dict]:
    results: list[dict] = []
    try:
        with handle_termination():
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


def _port(manifest: dict, node: str, peer: str) -> str:
    (iface,) = [link.interface for link in node_links(manifest, node) if link.peer == peer]
    return iface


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
    return Window("irb.wire.hosts", a.edge.leaf, (flow,), (), {"vnis": [vni]}, lambda seen: {"vnis": _vnis(seen)})


def _external(manifest: dict, a: Side, ce_tap: bool = True) -> Window:
    irb, ext = manifest["irb"], manifest["irb"]["external"]
    border, ce, rejected = ext["border"], ext["ce"], ext["rejected_ip"]
    if ipaddress.ip_address(a.edge.ip) not in ipaddress.ip_network(ext["return_prefix"]):
        raise ValueError(f"return prefix {ext['return_prefix']} does not cover {a.edge.host} at {a.edge.ip}")
    vtep, rmac = manifest["nodes"][border]["vtep"], manifest["nodes"][border]["rmac"]
    macs = (ext["border_mac"], ext["ce_mac"])
    access = Hop((a.access,), (a.edge.mac, a.gateway_mac), (TTL, TTL - 2))
    hops = (
        access,
        Hop(a.uplinks, (a.rmac, rmac), (TTL - 1, TTL - 1), (a.edge.vtep, vtep, irb["l3vni"])),
        Hop((Tap(border, _port(manifest, border, ce)),), macs, (TTL - 2, TTL)),
    )
    if ce_tap:
        hops += (Hop((Tap(ce, _port(manifest, ce, border)),), macs, (TTL - 2, TTL)),)
    approved = Flow(a.edge.host, a.edge.ip, ext["approved_ip"], a.edge.mtu, hops)
    blocked = Flow(a.edge.host, a.edge.ip, rejected, a.edge.mtu, (access,), answered=False, errors_from=a.gateway)

    def extra(seen: dict[Tap, list]) -> dict:
        leaks = [_summary(tap, packet) for tap, packets in seen.items() if tap != a.access for packet in packets
                 if packet and rejected in (packet.get(key) for key in ADDRESSES)]
        return {"vnis": _vnis(seen), "leaks": leaks}

    pins = tuple(Pin(tap, a.edge.vtep, vtep) for tap in a.uplinks)
    expected = {"vnis": [irb["l3vni"]], "leaks": []}
    check_id = "irb.wire.external" if ce_tap else "eve.wire.external"
    return Window(check_id, a.edge.leaf, (approved, blocked), pins, expected, extra)


def _gateways(manifest: dict, sides: tuple[Side, Side]) -> Window:
    if manifest["irb"]["case"] != "stretched":
        raise ValueError(f"the anycast gateway check needs the stretched case, not {manifest['irb']['case']}")
    if len({(side.gateway, side.gateway_mac) for side in sides}) != 1:
        raise ValueError("the stretched case needs one gateway address and MAC on every access leaf")
    gateway, mac = sides[0].gateway, sides[0].gateway_mac
    flows = tuple(Flow(side.edge.host, side.edge.ip, gateway, side.edge.mtu,
                       (Hop((side.access,), (side.edge.mac, mac), (TTL, TTL)),), flush=side.edge.host_if)
                  for side in sides)
    pins = tuple(Pin(tap, side.edge.vtep, other.edge.vtep)
                 for side, other in zip(sides, sides[::-1], strict=True) for tap in side.uplinks)

    def extra(seen: dict[Tap, list]) -> dict:
        resolution, macs, through = {}, {}, []
        for side in sides:
            packets = [packet for packet in seen.get(side.access, []) if packet]
            asked = (side.edge.ip, gateway)
            resolution[side.edge.host] = {
                "requests": [[p["inner_src_mac"], p["inner_dst_mac"]] for p in packets
                             if p["kind"] == "arp-request" and (p["inner_src"], p["inner_dst"]) == asked],
                "replies": [[p["inner_src_mac"], p["inner_dst_mac"]] for p in packets
                            if p["kind"] == "arp-reply" and p["inner_src"] == gateway],
            }
            macs[side.edge.leaf] = sorted({p["inner_src_mac"] for p in packets if p["inner_src"] == gateway})
            through += [_summary(tap, p) for tap in side.uplinks for p in seen.get(tap, [])
                        if p and {gateway, mac} & {p.get(key) for key in (*ADDRESSES, "inner_src_mac", "inner_dst_mac")}]
        return {"resolution": resolution, "gateway_macs": macs, "through_vxlan": through}

    expected = {
        "resolution": {side.edge.host: {"requests": [[side.edge.mac, BROADCAST]], "replies": [[mac, side.edge.mac]]}
                       for side in sides},
        "gateway_macs": {side.edge.leaf: [mac] for side in sides},
        "through_vxlan": [],
    }
    return Window("irb.wire.gateways", ",".join(side.edge.leaf for side in sides), flows, pins, expected, extra)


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
            "ping": {"transmitted": ECHOES, "received": ECHOES if flow.answered else 0},
            "hops": {hop.name: {leg: _fields(flow, hop, leg) for leg in LEGS if flow.answered or leg == "request"}
                     for hop in flow.hops},
            "echoes": {hop.name: {"request": SEQS, "reply": SEQS if flow.answered else []} for hop in flow.hops},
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
        **({"unpinned": []} if window.pins else {}),
        **window.expected,
    }


def _probe(session: Session, window: Window, expected: dict) -> tuple[bool, Any]:
    seen, observed = _capture(session, window.taps, lambda: _stimulate(session, window))
    flows, stray, pinned = _trace(window, seen)
    for flow in window.flows:
        flows[flow.name]["ping"] = observed["stimuli"].get(flow.name)
    observed.update(flows=flows, stray=stray, **window.extra(seen))
    if window.pins:
        observed["pinned"] = {pin.tap.name: pinned[pin.tap] for pin in window.pins}
        observed["unpinned"] = [name for name, count in observed["pinned"].items() if count != 1]
    sound = (
        len(observed["taps"]) == len(window.taps)
        and all(tap["complete"] and not tap["malformed"] for tap in observed["taps"].values())
        and observed["timely"]
        and all(stimulus["ran"] for stimulus in observed["stimuli"].values())
        and all(observed["stimuli"].get(f"{pin.tap.name} pin", {}).get("transmitted") == 1 for pin in window.pins)
    )
    delivered = all(
        {key: (flows[name]["ping"] or {}).get(key) for key in want["ping"]} == want["ping"]
        and all(flows[name][key] == want[key] for key in ("echoes", "mismatched", "foreign"))
        for name, want in expected["flows"].items()
    )
    judged = ["stray", *(["unpinned"] if window.pins else []), *window.expected]
    return sound and delivered and all(observed[key] == expected[key] for key in judged), observed


def _capture(session: Session, taps: tuple[Tap, ...],
             stimulate: Callable[[], dict[str, dict]], *,
             decoder: Callable[[bytes, Tap], dict | None] | None = None) -> tuple[dict[Tap, list], dict]:
    seen, statuses = {}, {}

    def save(tap: Tap, capture: Capture) -> None:
        pcap, log = capture.finish()
        session.save(tap.node, f"{tap.iface}.pcap", pcap)
        session.save(tap.node, f"{tap.iface}.log", log)
        records, status = capture_frames_and_status(capture.listening, pcap, log)
        decode = decode_wire if tap.uplink else decode_access
        seen[tap] = [decoder(record, tap) if decoder else decode(record, with_ttl=True) for record in records]
        session.save(tap.node, f"{tap.iface}.json", json.dumps(seen[tap], indent=2) + "\n")
        if tap.uplink and decoder is None:
            decode_pins(seen[tap], records)
        statuses[tap.name] = {**status, "malformed": seen[tap].count(None)}

    stimuli: dict[str, dict] = {}
    opened = time.monotonic()
    stimuli_s = None
    with handle_termination(defer=True) as deferred, ExitStack() as stack:
        for tap in taps:
            capture = Capture(session.run.container(tap.node), tap.iface, WINDOW_S, own_process_group=True,
                              bpf=UPLINK_BPF if tap.uplink else ACCESS_BPF)
            stack.callback(save, tap, capture)
            if deferred or not capture.listening:
                break
        else:
            with handle_termination():
                stimuli = stimulate()
                stimuli_s = time.monotonic() - opened
    observed = {"taps": statuses, "stimuli": stimuli, "stimuli_s": stimuli_s,
                "timely": stimuli_s is not None and stimuli_s < WINDOW_S}
    return seen, observed


def _stimulate(session: Session, window: Window) -> dict[str, dict]:
    ran = {}
    for flow in window.flows:
        if flow.flush:
            ran[f"{flow.host} flush {flow.dst}"] = _flush(session, flow.host, flow.dst, flow.flush)
        size = str(flow.length - ICMP_IPV4_HEADERS)
        argv = ["ping", "-n", "-c", str(ECHOES), "-i", "0.2", "-W", "1", "-M", "do", "-s", size,
                "-I", flow.src, flow.dst]
        ran[flow.name] = _ping(session, flow.host, f"ping-{flow.dst}", argv, ECHOES)
    for pin in window.pins:
        argv = ["ping", "-n", "-c", "1", "-W", "1", "-I", pin.tap.iface, "-I", pin.src, pin.dst]
        ran[f"{pin.tap.name} pin"] = _ping(session, pin.tap.node, f"pin-{pin.tap.iface}", argv, 1)
    return ran


def _flush(session: Session, host: str, dst: str, dev: str) -> dict:
    try:
        session.exec(host, "ip", "neigh", "flush", "to", dst, "dev", dev)
    except RuntimeError as exc:
        return {"ran": False, "error": str(exc)}
    return {"ran": True}


def _ping(session: Session, node: str, name: str, argv: list[str], count: int) -> dict:
    log = session.run.path / session.save(node, f"{name}.txt", "")
    result = fault_probe.ping(session.run, node, argv, log)
    return {**result, "ran": result["exit"] in (0, 1) and result["transmitted"] == count}


def decode_pins(packets: list, records: list[bytes]) -> None:
    for packet, frame in zip(packets, records, strict=True):
        if (not packet or packet["proto"] != 1 or packet["fragmented"]
                or packet["outer_len"] != ICMP_IPV4_HEADERS + PIN_BYTES):
            continue
        echo = decode_access(frame, with_payload=True) or {}
        payload = echo.get("icmp_payload", "")
        if (echo.get("kind") in LEGS.values() and echo.get("icmp_seq") == 1
                and len(payload) == 2 * PIN_BYTES and payload.endswith(PIN_SUFFIX)):
            src, dst = packet["outer_src"], packet["outer_dst"]
            if echo["kind"] == LEGS["reply"]:
                src, dst = dst, src
            packet["pin"] = (src, dst, echo["icmp_id"], payload)


def pin_request(packet: dict, src: str, dst: str) -> bool:
    return ("pin" in packet and packet["outer_src"] == src and packet["outer_dst"] == dst
            and packet["pin"][:2] == (src, dst))


def _trace(window: Window, seen: dict[Tap, list]) -> tuple[dict[str, dict], list[dict], Counter]:
    report = {
        flow.name: {
            "echo_id": _echo_id(flow, seen),
            "echoes": {hop.name: {"request": [], "reply": []} for hop in flow.hops},
            "mismatched": [],
            "foreign": [],
            **({"errors": 0} if flow.errors_from else {}),
        }
        for flow in window.flows
    }
    pinned: Counter = Counter()
    requests = set()
    for pin in window.pins:
        for packet in seen.get(pin.tap, []):
            if packet and pin_request(packet, pin.src, pin.dst):
                requests.add(packet["pin"])
                pinned[pin.tap] += 1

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
            if (flow.errors_from and tap in flow.hops[0].taps and packet.get("kind") == "ipv4-proto-1"
                    and (packet["inner_src"], packet["inner_dst"]) == (flow.errors_from, flow.src)):
                found["errors"] += 1
                return True
        if tap.uplink and packet["proto"] == 1:
            return packet.get("pin") in requests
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
    return report, stray, pinned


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
