"""Correlate the spine's ICMP quote with the oversized VXLAN request on the wire."""

from pathlib import Path

from scripts.convergence import flows, link
from scripts.convergence_capture import records
from scripts.fault_probe import INTERVAL_S
from scripts.fault_wire import Edge, edge
from scripts.verify_capture import _ethernet, _ipv4, decode_access, decode_wire
from scripts.verify_static import ICMP_IPV4_HEADERS, VXLAN_IPV4_OVERHEAD


def _captures(directory: Path, timing: dict, *edges: Edge):
    marks = timing["marks"]
    for host in edges:
        for iface in (*host.uplinks, host.access):
            for wall, frame in records(directory / f"{host.leaf}-{iface}.pcap"):
                t = wall - timing["wall_minus_monotonic_s"]
                if marks["start"] <= t <= marks["stop"]:
                    yield host, iface, t, frame


def _quote(frame: bytes) -> bytes:
    raw = _ethernet(frame).payload
    error = _ipv4(raw)
    return error.payload[8:] if error.length == len(raw) else b""


def judge(manifest: dict, directory: Path, spine: str, timing: dict) -> tuple[dict, dict]:
    streams = flows(manifest, "mtu-too-small")
    probe = streams["probe"]
    a, b = edge(manifest, probe.node), edge(manifest, probe.target)
    ingress, egress = link(manifest, spine, a.leaf), link(manifest, spine, b.leaf)
    vni = manifest["irb"]["l3vni"]
    small = streams["control"].payload + ICMP_IPV4_HEADERS
    marks = timing["marks"]
    inject, injected, repair, repaired = (marks[k] for k in ("inject", "injected", "repair", "repaired"))

    def phase(t, length):
        if length == small and injected <= t < repair:
            return "control"
        if length == a.mtu:
            if t < inject:
                return "baseline"
            if t >= repaired:
                return "recovery"
            if t < repair:
                return "fault"
        return None

    # The first drop can happen inside the injection command. Later requests
    # can hit the cached PMTU locally and never appear on an uplink.
    sent, arrived, replied = set(), set(), set()
    attempts, quoted, delivered = {}, set(), set()
    outer_mtu, inner_mtu = set(), set()
    leaks, sizes = set(), set()
    fragments = invalid = 0
    for host, iface, t, frame in _captures(directory, timing, a, b):
        access = iface == host.access
        wire = decode_wire(frame, with_payload=True)
        if not wire:
            continue
        if wire["fragmented"]:
            pair = {a.ip, b.ip} if access else {a.vtep, b.vtep}
            if {wire["outer_src"], wire["outer_dst"]} == pair:
                fragments += 1
            continue

        packet = decode_access(frame) if access or wire["proto"] == 1 else wire
        if packet.get("kind") == "icmp-frag-needed" and host == a and inject <= t < repair:
            if access and (packet.get("quoted_src"), packet.get("quoted_dst"), packet["inner_dst"]) == (a.ip, b.ip, a.ip):
                inner_mtu.add(packet["next_hop_mtu"])
            elif iface == ingress["b_if"] and (packet["inner_src"], packet["inner_dst"]) == (ingress["a_ip"], a.vtep):
                outer_mtu.add(packet["next_hop_mtu"])
                quote = _quote(frame)
                # Compare through at least the encapsulated echo identifier and sequence.
                if len(quote) >= VXLAN_IPV4_OVERHEAD + ICMP_IPV4_HEADERS:
                    quoted.update(key for key, raw in attempts.items() if raw.startswith(quote))
            continue

        reply = access and host == a
        kind, src, dst = ("icmp-echo-reply", b.ip, a.ip) if reply else ("icmp-echo-request", a.ip, b.ip)
        if packet.get("kind") != kind or (packet["inner_src"], packet["inner_dst"]) != (src, dst):
            continue
        if not access and (wire["outer_src"], wire["outer_dst"], wire.get("vni")) != (a.vtep, b.vtep, vni):
            continue
        length = packet["inner_len"]
        key = packet["icmp_id"], packet["icmp_seq"]
        stage = phase(t, length)
        if (host == b or reply) and length == a.mtu:
            delivered.add(key)
            if injected + INTERVAL_S <= t < repair:
                leaks.add(key)
        if reply:
            replied.add((stage, key))
        if access or not stage:
            continue

        sizes.add((length, wire["outer_len"]))
        port = ingress["b_if"] if host == a else egress["b_if"]
        if (wire["outer_len"] != length + VXLAN_IPV4_OVERHEAD or not wire["outer_df"]
                or len(wire.get("icmp_payload", "")) != 2 * (length - ICMP_IPV4_HEADERS)
                or (length == a.mtu and (not wire["inner_df"] or iface != port))):
            invalid += 1
        elif stage == "fault":
            if host == a:
                attempts[key] = _ethernet(frame).payload
        elif stage == "control" and iface != port:
            continue
        elif host == a:
            sent.add((stage, key))
        else:
            arrived.add((stage, key))

    successes = sent & arrived & replied
    counts = {stage: sum(name == stage for name, _ in successes) for stage in ("baseline", "control", "recovery")}
    counts["quoted_drops"] = len(quoted - delivered)
    observed = {
        **counts, "inner_outer_bytes": [list(pair) for pair in sorted(sizes)],
        "outer_mtu": sorted(outer_mtu), "inner_mtu": sorted(inner_mtu), "fragments": fragments,
        "invalid_requests": invalid, "delivered_during_fault": len(leaks), "quoted_delivered": len(quoted & delivered),
    }
    expected = {
        **{k: max(1, n) for k, n in counts.items()},
        "inner_outer_bytes": [[n, n + VXLAN_IPV4_OVERHEAD] for n in (small, a.mtu)],
        "outer_mtu": [a.mtu], "inner_mtu": [a.mtu - VXLAN_IPV4_OVERHEAD] if inner_mtu else [],
        "fragments": 0, "invalid_requests": 0, "delivered_during_fault": 0, "quoted_delivered": 0,
    }
    return expected, observed
