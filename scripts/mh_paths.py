from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path

from scripts import fault_probe
from scripts.convergence import Flow
from scripts.convergence_paths import Echo, _echoes, _matches
from scripts.multihoming import PES, REMOTE, Segment
from scripts.verify_irb_wire import Tap
from scripts.verify_mh_wire import STREAM_IDS, taps

IDENTIFIERS = dict(zip(("probe", "control"), STREAM_IDS, strict=True))


def flows(s: Segment) -> dict[str, Flow]:
    outcome = "uninterrupted" if s.scenario == "df-preference" else "recover"
    primary = s.nodes["hostb"]["ip"]
    control = s.control_source or s.mh.get("control_ip", primary)
    return {
        name: Flow("hostb", src, "hosta", s.nodes["hosta"]["ip"], pattern, outcome, launch_delay_s=delay)
        for name, src, pattern, delay in (("probe", primary, "a6", 0.0), ("control", control, "b6", fault_probe.INTERVAL_S / 2))
    }


def _directions(s: Segment) -> tuple[str, ...]:
    return ("request", "reply") if "control_ip" in s.mh else ("reply",)


def coverage_rule(s: Segment) -> str:
    traffic = "requests and replies" if "control_ip" in s.mh else "replies"
    return f"active members carry {traffic} in every phase"


def selection(s: Segment, directory: Path) -> dict:
    members = {leg: {} for leg in _directions(s)}
    for name, flow in flows(s).items():
        seen = {leg: [] for leg in members}
        for pe in PES:
            tap = Tap("hosta", s.ports[pe]["member"])
            for echo in _echoes(directory, tap, live=True):
                p = echo.packet
                leg = p["kind"].removeprefix("icmp-echo-")
                if p["icmp_id"] == IDENTIFIERS[name] and leg in seen and _matches(flow, p):
                    seen[leg].append((p["icmp_seq"], tap.iface))
        for leg in members:
            members[leg][name] = _stable(sorted(seen[leg]))
    for leg, paths in members.items():
        if len(set(paths.values())) != len(PES):
            raise ValueError(f"both baseline {leg} paths use the same member {paths}. Check multihoming.control_ip")
    return members["reply"]


def _stable(seqs: list[tuple[int, str]]) -> str:
    count = fault_probe.RECOVERY_STREAK
    tail = seqs[-count:]
    if len(tail) != count or len({member for _, member in tail}) != 1 or any(
        b[0] != a[0] + 1 for a, b in zip(tail, tail[1:])
    ):
        raise ValueError(f"no stable bond member for {tail}")
    return tail[-1][1]


def _path(s: Segment, pe: str, reply: bool) -> list[tuple]:
    member = s.ports[pe]["member"]
    pair = s.nodes[REMOTE]["vtep"], s.nodes[pe]["vtep"]
    src, dst = pair[::-1] if reply else pair
    path = [
        ("hostb", s.remote_link["b_if"]), (REMOTE, src, dst), (pe, src, dst),
        ("hosta", member), ("hosta", s.mh["bond"]),
    ]
    return path[::-1] if reply else path


def check_echo(s: Segment, flow: Flow, echo: Echo, reply: bool) -> None:
    src, dst = ("hosta", "hostb") if reply else ("hostb", "hosta")
    p = echo.packet
    if (not _matches(flow, p) or p["inner_ttl"] != 64 or p["inner_vlan"] is not None
            or p["inner_src_mac"] != s.nodes[src]["mac"] or p["inner_dst_mac"] != s.nodes[dst]["mac"]
            or p["inner_len"] != flow.payload + 28):
        raise ValueError(f"wrong echo at {echo.tap.name} frame {echo.frame}")


def _leg(s: Segment, flow: Flow, events: list[Echo], reply: bool) -> str | None:
    hops = []
    for e in events:
        tap, p = e.tap, e.packet
        check_echo(s, flow, e, reply)
        if tap.node in PES or tap.node == REMOTE:
            if p.get("vni") != s.evpn["vni"] or p["outer_len"] != p["inner_len"] + 50:
                raise ValueError(f"wrong VXLAN at {tap.name} frame {e.frame}")
            hops.append((tap.node, p["outer_src"], p["outer_dst"]))
        else:
            if "vni" in p:
                raise ValueError(f"unexpected tunnel at {tap.name} frame {e.frame}")
            hops.append((tap.node, tap.iface))
    for pe in PES:
        path = _path(s, pe, reply)
        if len(hops) <= len(path) and Counter(hops) == Counter(path[:len(hops)]):
            return s.ports[pe]["member"] if ("hosta", s.ports[pe]["member"]) in hops else None
    raise ValueError(f"unexpected {'reply' if reply else 'request'} path {hops}")


def replay(s: Segment, wire: Path, name: str, timing: dict) -> list[dict]:
    flow, identifier = flows(s)[name], IDENTIFIERS[name]
    groups = defaultdict(lambda: ([], []))
    for node, dev in taps(s):
        for e in _echoes(wire, Tap(node, dev)):
            p = e.packet
            if p["icmp_id"] == identifier:
                groups[p["icmp_seq"]][p["kind"] == "icmp-echo-reply"].append(e)
            elif _matches(flow, p):
                raise ValueError(f"{name} unexpected echo ID at {node} {dev}")
    offset, marks = timing["wall_minus_monotonic_s"], timing["marks"]
    rows = []
    for seq, (outbound, inbound) in sorted(groups.items()):
        [start] = [e for e in outbound if e.tap.node == "hostb"]
        if any(e.identity != start.identity for e in outbound + inbound) or (inbound and len(outbound) != 5):
            raise ValueError(f"{name} #{seq} inconsistent echo or incomplete request")
        sent = start.time - offset
        replies = [e.time - offset for e in inbound if e.tap.node == "hostb"]
        request = _leg(s, flow, outbound, False)
        reply = _leg(s, flow, inbound, True)
        if marks["inject"] + fault_probe.RECOVERY_BOUND_S <= sent < marks["repair"]:
            active = {s.ports[pe]["member"] for pe in s.active}
            if request not in active or reply not in active:
                raise ValueError(f"{name} #{seq} outside the surviving members {active}")
        rows.append({"seq": seq, "sent_s": sent, "replies_s": replies, "request": request, "reply": reply})
    if [r["seq"] for r in rows] != list(range(1, len(rows) + 1)) or not rows:
        raise ValueError(f"{name} source sequence is empty or discontinuous")
    return rows


def coverage(s: Segment, rows: dict, timing: dict) -> dict:
    marks = timing["marks"]
    observed = {}
    for phase, start, end in (("before", "start", "inject"), ("during", "injected", "repair"),
                              ("after", "repaired", "stop")):
        expected = sorted(s.ports[pe]["member"] for pe in (s.active if phase == "during" else PES))
        for leg in _directions(s):
            members = set()
            for name in IDENTIFIERS:
                pairs = [
                    (i, row[leg]) for i, row in enumerate(rows[name])
                    if marks[start] <= row["sent_s"] and row["replies_s"] and row["replies_s"][0] < marks[end]
                ]
                members.add(_stable(pairs))
            if sorted(members) != expected:
                raise ValueError(f"{phase} expected {leg} paths via {expected}, got {members}")
        observed[phase] = expected
    return observed
