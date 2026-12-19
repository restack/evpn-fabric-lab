from collections import defaultdict
from itertools import groupby
from pathlib import Path
from typing import NamedTuple

from scripts import convergence_capture, verify_irb_wire as irb
from scripts.convergence import Flow, flows, link
from scripts.fault_probe import RECOVERY_STREAK, SETTLE_S
from scripts.verify_capture import decode_access, decode_wire
from scripts.verify_irb_wire import Hop, Tap
from scripts.verify_static import ICMP_IPV4_HEADERS


def taps(m: dict) -> convergence_capture.Taps:
    return tuple((row[end], row[end + "_if"]) for row in m["links"] for end in ("a", "b")
                 if m["nodes"][row[end]]["role"] == "leaf")


def _uplinks(m: dict) -> dict[Tap, str]:
    return {Tap(row["b"], row["b_if"], True): row["a"] for row in m["links"]
            if m["nodes"][row["a"]]["role"] == "spine"}


def _route(m: dict, flow: Flow, remote: str = "leaf2", *, bad_vni: bool = False) -> irb.Flow:
    nodes, ext = m["nodes"], m["irb"]["external"]
    if flow.target == ext["ce"]:
        remote = ext["border"]
    src = Tap("leaf1", link(m, "leaf1", flow.node)["a_if"])
    if flow.node == "hoste":
        first = inner = last = nodes[flow.node]["mac"], nodes[flow.target]["mac"]
        vni = m["convergence"]["bad_vni" if bad_vni else "vni"]
        routed = False
    else:
        tenant, = (t for t in m["tenancy"]["tenants"] if t["access"]["leaf1"]["host"] == flow.node)
        first = nodes[flow.node]["mac"], tenant["access"]["leaf1"]["gateway_mac"]
        if flow.target == "gateway":
            return irb.Flow(flow.node, flow.src, flow.dst, flow.payload + ICMP_IPV4_HEADERS, (Hop((src,), first, (64, 64)),))
        inner = nodes["leaf1"]["rmac"], nodes[remote]["rmac"]
        if flow.target == ext["ce"]:
            last = ext["border_mac"], ext["ce_mac"]
        else:
            last = tenant["access"][remote]["gateway_mac"], nodes[flow.target]["mac"]
        vni = tenant["l3vni"]
        routed = True

    dst = Tap(remote, link(m, remote, flow.target)["a_if"])
    tunnel = nodes["leaf1"]["vtep"], nodes[remote]["vtep"], vni
    uplinks = _uplinks(m)
    hops = (
        Hop((src,), first, (64, 62 if routed else 64)),
        *(Hop(tuple(tap for tap in uplinks if tap.node == node), inner, (63, 63) if routed else (64, 64), tunnel)
          for node in ("leaf1", remote)),
        Hop((dst,), last, (62 if routed else 64, 64)),
    )
    return irb.Flow(flow.node, flow.src, flow.dst, flow.payload + ICMP_IPV4_HEADERS, hops)


def _key(tap: Tap) -> str:
    return f"{tap.node}-{tap.iface}"


class Echo(NamedTuple):
    time: float
    tap: Tap
    frame: int
    packet: dict

    @property
    def identity(self) -> tuple[int, int, str]:
        return self.packet["icmp_id"], self.packet["icmp_seq"], self.packet["icmp_payload"]


def _echoes(directory: Path, tap: Tap, *, live=False):
    frames = convergence_capture.records(directory / f"{_key(tap)}.pcap", live=live)
    for number, (stamp, frame) in enumerate(frames, 1):
        packet = decode_wire(frame, with_ttl=True, with_payload=True)
        if not packet or "vni" not in packet:
            packet = decode_access(frame, with_ttl=True, with_payload=True)
        if packet and "icmp_id" in packet:
            yield Echo(stamp, tap, number, packet)


def _matches(flow: Flow, p: dict) -> bool:
    pair = p["inner_src"], p["inner_dst"]
    if p["kind"] == irb.LEGS["reply"]:
        pair = pair[::-1]
    payload = p.get("icmp_payload", "")
    # iputils puts a 16-byte timeval before the repeated pattern.
    return (pair == (flow.src, flow.dst) and len(payload) == 2 * flow.payload
            and payload[32:] == flow.pattern * (flow.payload - 16))


def _wrong(route: irb.Flow, hop: Hop, leg: str, echo: Echo) -> dict:
    fields = irb._fields(route, hop, leg)
    if not hop.tunnel:
        fields["vni"] = None
    return {k: echo.packet.get(k) for k, v in fields.items() if echo.packet.get(k) != v}


def active(m: dict, directory: Path, flow: Flow) -> str:
    """Choose the spine carrying consecutive recent sends while tcpdump is running."""
    route = _route(m, flow)
    if len(route.hops) == 1:
        raise ValueError("local gateway has no VXLAN path")
    source, near = route.hops[:2]
    sends = [e.identity for e in _echoes(directory, source.taps[0], live=True)
             if _matches(flow, e.packet) and not _wrong(route, source, "request", e)]
    uplinks = _uplinks(m)
    observed = defaultdict(list)
    for tap in near.taps:
        for e in _echoes(directory, tap, live=True):
            if _matches(flow, e.packet) and not _wrong(route, near, "request", e):
                observed[e.identity].append(uplinks[tap])
    # The most recent access frame can still be in flight.
    if sends and sends[-1] not in observed:
        sends.pop()
    tail = sends[-RECOVERY_STREAK:]
    if len(tail) == RECOVERY_STREAK and len(observed[tail[0]]) == 1:
        spine, = observed[tail[0]]
        ident, first, _ = tail[0]
        if all(key[:2] == (ident, first + i) and observed[key] == [spine] for i, key in enumerate(tail)):
            return spine
    raise ValueError(f"no stable forward VXLAN path for {flow.node} to {flow.dst}")


def _steps(route: irb.Flow) -> list[tuple[str, Hop]]:
    return [("request", hop) for hop in route.hops] + [("reply", hop) for hop in reversed(route.hops)]


def _order_ties(route: irb.Flow, events: list[Echo]) -> list[Echo]:
    """Order copies that share one capture stamp on distinct taps by their unique step on the expected path."""
    step = {(irb.LEGS[leg], tap): i for i, (leg, hop) in enumerate(_steps(route)) for tap in hop.taps}
    ordered = []
    for _, tied in groupby(events, key=lambda e: e.time):
        tied = list(tied)
        steps = {step.get((e.packet["kind"], e.tap)) for e in tied}
        if None not in steps and len(steps) == len({e.tap for e in tied}) == len(tied):
            tied.sort(key=lambda e: step[e.packet["kind"], e.tap])
        ordered += tied
    return ordered


def _check_trace(route: irb.Flow, send: Echo, events: list[Echo], uplinks: dict[Tap, str]) -> list[str]:
    steps = _steps(route)
    errors = []
    if len(events) > len(steps):
        errors.append(f"extra copies on {[_key(e.tap) for e in events]}")
    via = {}
    for e, (leg, hop) in zip(events, steps):
        where = f"{_key(e.tap)} frame {e.frame}"
        if e.tap not in hop.taps:
            errors.append(f"{where} expected {leg} on {[_key(t) for t in hop.taps]}")
        elif e.identity != send.identity:
            errors.append(f"{where} echo identifier or payload differs from access request")
        elif wrong := _wrong(route, hop, leg, e):
            errors.append(f"{where} unexpected {leg} fields {wrong}")
        elif e.tap.uplink and via.setdefault(leg, uplinks[e.tap]) != uplinks[e.tap]:
            errors.append(f"{where} {leg} crossed different spines")
    return errors


def _row(route: irb.Flow, send: Echo, events: list[Echo], uplinks: dict[Tap, str], offset: float) -> dict:
    source = send.tap
    target, = route.hops[-1].taps
    request = [e for e in events if e.packet["kind"] == irb.LEGS["request"]]
    reply = [e for e in events if e.packet["kind"] == irb.LEGS["reply"]]
    arrivals = [e.time - offset for e in reply if e.tap == source]
    wire = next((e.packet for e in request if "vni" in e.packet), {})
    return {
        "sent_s": send.time - offset, "seq": send.packet["icmp_seq"], "id": send.packet["icmp_id"],
        "replies_s": arrivals, "request": [_key(e.tap) for e in request], "reply": [_key(e.tap) for e in reply],
        "request_frames": [e.frame for e in request], "reply_frames": [e.frame for e in reply],
        "req_spine": next((uplinks[e.tap] for e in request if e.tap.uplink), None),
        "reply_spine": next((uplinks[e.tap] for e in reply if e.tap.uplink), None),
        "vni": wire.get("vni"), "remote_vtep": wire.get("outer_dst"),
        "delivered": bool(arrivals) if target == source else any(e.tap == target for e in request),
    }


def _phases(m: dict, scenario: str | None, spine: str, flow: Flow, rows: list[dict], marks: dict) -> list[str]:
    before = [r for r in rows if marks["start"] <= r["sent_s"] < marks["inject"]]
    during = [r for r in rows if marks["injected"] <= r["sent_s"] < marks["repair"]]
    after = [r for r in rows if marks["repaired"] <= r["sent_s"] < marks["stop"]]
    errors = []
    if not before or not before[-1]["replies_s"]:
        errors.append("missing complete baseline path")
    if not after or not after[-1]["replies_s"]:
        errors.append("missing complete restored path")
    if not during:
        errors.append("missing fault traffic")
    elif flow.expect == "uninterrupted" and not any(r["replies_s"] for r in during):
        errors.append("missing bidirectional path during fault")
    link_down = scenario in ("active-uplink-down", "spine-down", "silent-link", "bfd-link")
    if link_down or scenario == "mtu-too-small":
        if any(r["req_spine"] != spine for r in before[-RECOVERY_STREAK:]):
            errors.append(f"baseline requests did not use the selected {spine}")
    settled = [r for r in during if r["sent_s"] >= marks["injected"] + SETTLE_S]
    if flow.expect == "outage" and any(r["delivered"] for r in settled):
        errors.append("request reached the receiver during the settled outage")
    if link_down:
        survivor, = set(_uplinks(m).values()) - {spine}
        # A silent link can keep blackholing requests until BGP detects the fault.
        recovered = next((i for i, r in enumerate(settled) if r["replies_s"]), None)
        if recovered is None:
            errors.append(f"no bidirectional recovery via {survivor}")
        elif any(spine in (r["req_spine"], r["reply_spine"]) for r in settled[recovered:]):
            errors.append(f"traffic still used failed {spine} after recovery")
    if scenario == "vni-mismatch":
        bad = m["convergence"]["bad_vni"]
        if not any(r["vni"] == bad and len(r["request"]) == 3 for r in settled):
            errors.append(f"no wrong VNI {bad} observed at both VTEPs during fault")
        if any(r["vni"] not in (None, bad) for r in settled):
            errors.append("unexpected VNI during the settled mismatch")
    if scenario == "mac-move":
        moved = m["nodes"]["border1"]["vtep"]
        if not any(r["replies_s"] and r["remote_vtep"] == moved for r in settled):
            errors.append("no bidirectional path to hostf via border1 during fault")
        if any(r["remote_vtep"] != moved and r["replies_s"] for r in during):
            errors.append("hostf replied via leaf2 while active on border1")
        if any(r["remote_vtep"] not in (None, moved) for r in settled):
            errors.append("hostf traffic still sent to leaf2 after the move")
        if any(r["remote_vtep"] == moved and r["replies_s"] for r in after):
            errors.append("hostf did not return to leaf2")
    return errors


def replay(m: dict, scenario: str, spine: str, directory: Path, name: str, timing: dict) -> tuple[list[dict], list[str]]:
    """Keep final sends between the stop mark and ping exit for comparison with the log."""
    streams = flows(m, scenario)
    flow = streams.pop(name)
    other, = streams.values()
    normal = _route(m, flow)
    source, = normal.hops[0].taps
    fault = scenario if name == "probe" else None
    uplinks = _uplinks(m)
    if spine not in uplinks.values():
        raise ValueError(f"unknown spine {spine}")
    errors, rows = [], []
    traces = defaultdict(list)
    offset, marks = timing["wall_minus_monotonic_s"], timing["marks"]
    for node, iface in taps(m):
        tap = Tap(node, iface, Tap(node, iface, True) in uplinks)
        for e in _echoes(directory, tap):
            if _matches(flow, e.packet):
                traces[e.packet["icmp_seq"]].append(e)
            elif not _matches(other, e.packet):
                errors.append(f"{_key(tap)} frame {e.frame} unrecognized echo addresses, length or pattern")

    for seq, events in sorted(traces.items()):
        events.sort(key=lambda e: e.time)
        sends = [e for e in events if e.tap == source and e.packet["kind"] == irb.LEGS["request"]]
        if len(sends) != 1:
            errors.append(f"seq {seq} has {len(sends)} source requests on {_key(source)}")
            continue
        send, = sends
        route = normal
        sent = send.time - offset
        if sent >= marks["inject"] and fault in ("mac-move", "vni-mismatch"):
            wire = next((e.packet for e in events if "vni" in e.packet), {})
            if fault == "mac-move" and wire.get("outer_dst") == m["nodes"]["border1"]["vtep"]:
                route = _route(m, flow, "border1")
            elif fault == "vni-mismatch" and wire.get("vni") == m["convergence"]["bad_vni"]:
                route = _route(m, flow, bad_vni=True)
                if len(events) > 3:
                    errors.append(f"seq {seq} wrong VNI reached access")
        events = _order_ties(route, events)
        errors.extend(f"seq {seq} {issue}" for issue in _check_trace(route, send, events, uplinks))
        rows.append(_row(route, send, events, uplinks, offset))

    if len({r["id"] for r in rows}) != 1 or [r["seq"] for r in rows] != list(range(1, len(rows) + 1)):
        errors.append("expected one echo identifier and contiguous source sequences starting at 1")
    if any(a["sent_s"] >= b["sent_s"] for a, b in zip(rows, rows[1:])):
        errors.append("source timestamps do not follow sequence order")
    errors.extend(_phases(m, fault, spine, flow, rows, marks))
    return rows, errors
