"""Trace each numbered echo at the access ports and both ends of its VXLAN path."""

from collections import defaultdict
from pathlib import Path
from typing import NamedTuple

from scripts import convergence_capture, verify_irb_wire as irb
from scripts.convergence import Flow, link
from scripts.fault_probe import RECOVERY_STREAK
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
