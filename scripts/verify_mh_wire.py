from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING

from scripts import convergence_capture as capture
from scripts import fault_probe
from scripts.multihoming import LEAVES, PES, REMOTE, Segment
from scripts.verify_capture import decode_access, decode_wire
from scripts.verify_underlay import fabric_links

if TYPE_CHECKING:
    from scripts.runtime import Run
    from scripts.verify import Session

BROADCAST_IP = "255.255.255.255"
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
FROM_A = (1100, 1101, 1102, 1103)
FROM_B = 1104
ECHO = 1105
STREAM_IDS = (1110, 1112)
SEQUENCES = (1, 2, 3)
PORTS = range(46001, 46041)
DEST_PORT = 45100
Tap = tuple[str, str]
Packet = tuple[Tap, dict]


def taps(s: Segment) -> capture.Taps:
    return (
        ("hosta", s.mh["bond"]), *(("hosta", s.ports[pe]["member"]) for pe in PES),
        ("hostb", s.remote_link["b_if"]),
        *((node, link.interface) for node in LEAVES for link in fabric_links(s.manifest, node)),
    )


def packets(s: Segment, directory: Path, *, interval: tuple[float, float] | None = None) -> list[Packet]:
    selected = taps(s)
    for name, row in capture.status(directory, selected).items():
        if not row["complete"]:
            raise ValueError(f"{name}: {row['error']}")
    seen = []
    for node, dev in selected:
        uplink = node in LEAVES
        decode = decode_wire if uplink else decode_access
        for stamp, raw in capture.records(directory / f"{node}-{dev}.pcap"):
            p = decode(raw, with_ttl=True, with_payload=True)
            if not p:
                continue
            if uplink and "vni" not in p:
                raise ValueError(f"{node} {dev} unexpected plain IP or malformed tunnel {p}")
            if p["kind"].startswith("arp") or p["kind"] == "ipv4-proto-1":
                continue
            if s.scenario and p.get("icmp_id") in STREAM_IDS and p["inner_dst"] != BROADCAST_IP:
                continue
            if interval and not interval[0] <= stamp < interval[1]:
                raise ValueError(f"{node} {dev} probe outside the fault interval")
            seen.append(((node, dev), p))
    return seen


def _key(p: dict) -> tuple:
    if "icmp_id" in p:
        return p["kind"], p["icmp_id"], p["icmp_seq"]
    if "udp_src" in p:
        return "udp", p["udp_src"], 0
    raise ValueError(f"unexpected or incomplete packet {p}")


def _hops(s: Segment, pe: str, identifier: int, reply: bool) -> list[tuple]:
    if identifier in FROM_A:
        return [(pe, n) for n in LEAVES if n != pe]
    if identifier == FROM_B:
        return [(REMOTE, n) for n in PES]
    return [(pe, REMOTE)] if reply else [(REMOTE, pe)]


def _route(s: Segment, key: tuple, copies: list[Packet]) -> tuple[str, str]:
    kind, identifier, _ = key
    bond, host = ("hosta", s.mh["bond"]), ("hostb", s.remote_link["b_if"])
    members = {s.ports[pe]["member"]: pe for pe in s.active}
    physical = [dev for (n, dev), _ in copies if n == "hosta" and dev != bond[1]]
    if len(physical) != 1 or physical[0] not in members:
        raise ValueError(f"{key} expected one active physical member, saw {physical}")
    member = physical[0]
    pe = members[member]
    if identifier == FROM_B and pe != s.df:
        raise ValueError(f"{key} arrived via {pe}, DF is {s.df}")

    reply = kind == "icmp-echo-reply"
    broadcast = identifier in (*FROM_A, FROM_B)
    src, dst = ("hosta", "hostb") if reply or identifier in FROM_A else ("hostb", "hosta")
    expected = {
        "inner_src": s.nodes[src]["ip"], "inner_src_mac": s.nodes[src]["mac"],
        "inner_dst": BROADCAST_IP if broadcast else s.nodes[dst]["ip"],
        "inner_dst_mac": BROADCAST_MAC if broadcast else s.nodes[dst]["mac"],
        "inner_vlan": None, "inner_ttl": 64, "inner_len": 44 if kind == "udp" else 84,
    }
    if kind == "udp":
        payload = f"mh-unicast-{identifier}".encode().hex()
        expected.update(udp_dst=DEST_PORT, udp_payload=payload)
    else:
        payload = copies[0][1].get("icmp_payload", "")
        if len(payload) != 112 or payload[32:] != bytes(range(16, 56)).hex():
            raise ValueError(f"{key} missing or unexpected echo payload")
        expected["icmp_payload"] = payload

    required = Counter([bond, host, ("hosta", member)])
    for a, b in _hops(s, pe, identifier, reply):
        for n in (a, b):
            required[n, s.nodes[a]["vtep"], s.nodes[b]["vtep"]] += 1
    seen = Counter()
    for tap, p in copies:
        node, _ = tap
        for field, value in expected.items():
            if field not in p or p[field] != value:
                raise ValueError(f"{key} at {tap} expected {field} {value}, got {p.get(field)}")
        if node in LEAVES:
            if p["vni"] != s.evpn["vni"] or p["outer_len"] != p["inner_len"] + 50:
                raise ValueError(f"{key} at {tap} unexpected VXLAN VNI or length")
            seen[node, p["outer_src"], p["outer_dst"]] += 1
        else:
            seen[tap] += 1
    if seen != required:
        raise ValueError(f"{key} missing {dict(required - seen)}, extra {dict(seen - required)}")
    return member, payload


def judge(s: Segment, rows: list[Packet]) -> dict:
    groups = defaultdict(list)
    for tap, p in rows:
        groups[_key(p)].append((tap, p))
    keys = {("udp", port, 0) for port in PORTS}
    keys.update(("icmp-echo-request", i, seq) for i in (*FROM_A, FROM_B, ECHO) for seq in SEQUENCES)
    keys.update(("icmp-echo-reply", ECHO, seq) for seq in SEQUENCES)
    if groups.keys() != keys:
        raise ValueError(f"missing probes {sorted(keys - groups.keys())}, unexpected {sorted(groups.keys() - keys)}")
    paths = {key: _route(s, key, copies) for key, copies in groups.items()}
    for seq in SEQUENCES:
        if paths["icmp-echo-request", ECHO, seq][1] != paths["icmp-echo-reply", ECHO, seq][1]:
            raise ValueError(f"echo reply {seq} has the wrong payload")
    udp = Counter(paths["udp", port, 0][0] for port in PORTS)
    flooded = Counter(paths["icmp-echo-request", i, seq][0] for i in FROM_A for seq in SEQUENCES)
    active = {s.ports[pe]["member"] for pe in s.active}
    if udp.keys() != active or flooded.keys() != active:
        raise ValueError(f"missing member coverage for {active}: UDP {dict(udp)}, broadcasts {dict(flooded)}")
    return {
        "vni": s.evpn["vni"], "df_member": paths["icmp-echo-request", FROM_B, 1][0],
        "udp_by_member": dict(udp), "broadcasts_by_member": dict(flooded),
        "broadcasts_to_bond": len(SEQUENCES), "broadcasts_from_bond": sum(flooded.values()),
        "echo_replies": len(SEQUENCES), "reflections": 0,
    }


def _sender(s: Segment, identifier: int) -> tuple[str, str, str]:
    if identifier in FROM_A:
        return "hosta", s.mh["bond"], BROADCAST_IP
    target = s.nodes["hosta"]["ip"] if identifier == ECHO else BROADCAST_IP
    return "hostb", s.remote_link["b_if"], target


def replay(s: Segment, directory: Path, *, interval: tuple[float, float] | None = None) -> dict:
    for i in (*FROM_A, FROM_B, ECHO):
        node, dev, dst = _sender(s, i)
        text = (directory / f"ping-{i}.log").read_text()
        header = f"PING {dst} ({dst}) from {s.nodes[node]['ip']} {dev}: 56(84) bytes of data."
        counts = re.findall(r"^(\d+) packets transmitted, (\d+) received,", text, re.M)
        received = len(SEQUENCES) if i == ECHO else 0
        if (text.splitlines().count(header) != 1 or counts != [(str(len(SEQUENCES)), str(received))]
                or "DUP!" in text):
            raise ValueError(f"unexpected ping header or statistics for {node} {dev} id {i}")
    return judge(s, packets(s, directory, interval=interval))


_UDP = """import socket, sys, time
src, dst, port, start, stop = sys.argv[1:]
for number in range(int(start), int(stop)):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((src, number))
        sock.sendto(f"mh-unicast-{number}".encode(), (dst, int(port)))
        time.sleep(.01)
"""


def expected(s: Segment) -> dict:
    return {
        "vni": s.evpn["vni"], "df_member": s.ports[s.df]["member"],
        "active_members": sorted(s.ports[pe]["member"] for pe in s.active),
        "echo_replies": len(SEQUENCES), "udp": len(PORTS),
        "broadcasts_to_bond": len(SEQUENCES), "broadcasts_from_bond": len(SEQUENCES) * len(FROM_A),
        "reflections": 0,
    }


def send(run: Run, s: Segment, directory: Path) -> None:
    def ping(i: int):
        node, dev, dst = _sender(s, i)
        cmd = ["ping", "-n", "-I", dev, "-c", str(len(SEQUENCES)), "-i", "0.2", "-e", str(i), "-W", "1"]
        if i != ECHO:
            cmd.append("-b")
        result = fault_probe.ping(run, node, [*cmd, dst], directory / f"ping-{i}.log")
        return i, result["exit"]

    replies = [ping(ECHO)]
    run.exec("hostb", "python3", "-c", _UDP, s.nodes["hostb"]["ip"], s.nodes["hosta"]["ip"],
             str(DEST_PORT), str(PORTS.start), str(PORTS.stop))
    with ThreadPoolExecutor(len(FROM_A) + 1) as pool:
        replies.extend(pool.map(ping, (*FROM_A, FROM_B)))
    time.sleep(0.25)
    for i, code in replies:
        if code != (0 if i == ECHO else 1):
            raise RuntimeError(f"unexpected ping exit {code} for ID {i}")


def stimulate(run: Run, s: Segment, directory: Path) -> None:
    with capture.Capture(run, directory, taps(s), udp_port=DEST_PORT):
        send(run, s, directory)


def check(session: Session, s: Segment) -> dict:
    directory = session.dir / "hosta" / "mh.wire"

    def probe():
        try:
            stimulate(session.run, s, directory)
        finally:
            index = capture.status(directory, taps(s))
            session.save("hosta", "captures.json", json.dumps(index, indent=2) + "\n")
        return True, replay(s, directory)

    return session.check("mh.wire", "hosta,hostb", expected(s), probe, retry=False)
