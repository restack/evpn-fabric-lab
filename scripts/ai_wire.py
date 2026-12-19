from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from scripts.convergence_capture import records
from scripts.fault_wire import edge
from scripts.tenants import pair
from scripts.verify_capture import decode_access, decode_wire
from scripts.verify_irb_wire import Tap


@dataclass(frozen=True)
class Flow:
    name: str
    client: Tap
    server: Tap
    src: str
    dst: str
    gateway: str | None
    reverse_gateway: str | None
    port: int | None = None
    tunnel: tuple[str, str, int] | None = None

    def marker(self, seq: int) -> str:
        return f"/health/{self.name}/{seq}"

    def identifier(self, seq: int) -> int:
        return (1000 if self.name == "backend" else 2000) + seq


def flows(m: dict) -> tuple[Flow, ...]:
    result = []
    for name, tenant in zip(("api", "control"), pair(m), strict=True):
        a, b = (edge(m, tenant["access"][leaf]["host"]) for leaf in ("leaf1", "leaf2"))
        result.append(Flow(name, Tap(a.host, a.host_if), Tap(b.host, b.host_if), a.ip, b.ip,
                           tenant["access"]["leaf1"]["gateway"], tenant["access"]["leaf2"]["gateway"],
                           m["ai"]["api_port"], (a.vtep, b.vtep, tenant["l3vni"])))
    near, far = (attachment(m, host) for host in ("hosta", "hostb"))
    (mg,) = (link for link in m["links"] if link["a"] == "hosta" and link["b"] == "hostb")
    result.append(Flow("backend", Tap("hosta", near["a_if"]), Tap("hostb", far["a_if"]),
                       near["a_ip"], far["a_ip"], near["b_ip"], far["b_ip"]))
    result.append(Flow("management", Tap("hosta", mg["a_if"]), Tap("hostb", mg["b_if"]),
                       mg["a_ip"], mg["b_ip"], None, None))
    return tuple(result)


def attachment(m: dict, host: str) -> dict:
    (link,) = (link for link in m["links"] if link["a"] == host and link["b"] == "backend")
    return link


def taps(m: dict, paths: tuple[Flow, ...]) -> tuple[Tap, ...]:
    ports = tuple(port for flow in paths for port in (flow.client, flow.server))
    if len(set(ports)) != len(ports):
        raise ValueError("AI flows must use distinct client and server ports")
    return ports + tuple(Tap("leaf1", dev, True) for dev in edge(m, "hosta").uplinks)


def decode(frame: bytes, tap: Tap) -> dict | None:
    if tap.uplink and frame[12:14] != b"\x08\x06":
        return decode_wire(frame, with_ttl=True, with_payload=True)
    return decode_access(frame, with_ttl=True, with_payload=True)


def _hop(tap: Tap, p: dict) -> tuple:
    outer = (p["outer_src"], p["outer_dst"], p["vni"]) if tap.uplink else None
    return ("vxlan" if tap.uplink else tap.name, p["inner_src"], p["inner_dst"], p["inner_ttl"], outer)


def _matches(seen: dict[Tap, list], flow: Flow, seq: int, reply: bool) -> list[tuple[Tap, dict]]:
    if not flow.port:
        kind = "icmp-echo-reply" if reply else "icmp-echo-request"
        return [(tap, p) for tap, packets in seen.items() for p in packets
                if p.get("kind") == kind and p.get("icmp_id") == flow.identifier(seq) and p.get("icmp_seq") == 1]

    get = f"GET {flow.marker(seq)} HTTP/1.1\r\n".encode()
    requests = [(tap, p) for tap, packets in seen.items() for p in packets
                if p.get("tcp_dst") == flow.port and bytes.fromhex(p["tcp_payload"]).startswith(get)]
    if not reply:
        return requests
    ports = {p["tcp_src"] for _, p in requests}
    if len(ports) != 1:
        return []
    return _responses(seen, flow, seq, ports.pop())


def _responses(seen: dict[Tap, list], flow: Flow, seq: int, client_port: int) -> list[tuple[Tap, dict]]:
    streams = defaultdict(list)
    for tap, packets in seen.items():
        for p in packets:
            if p.get("tcp_src") == flow.port and p["tcp_payload"]:
                streams[tap, _hop(tap, p), p["tcp_dst"]].append(p)

    marker = f"{flow.marker(seq)}\n".encode()
    expected_body = flow.server.node.encode() + b" " + marker
    reference = None
    replies = []
    for (tap, _, port), parts in streams.items():
        first = parts[0]
        payload = bytearray()
        contiguous = True
        for p in parts:
            contiguous &= p["tcp_seq"] == (first["tcp_seq"] + len(payload)) % (1 << 32)
            contiguous &= p["tcp_ack"] == first["tcp_ack"]
            payload.extend(bytes.fromhex(p["tcp_payload"]))
        tenant = tap in (flow.client, flow.server) or (flow.tunnel and first.get("vni") == flow.tunnel[2])
        if marker not in payload and not (tenant and port == client_port):
            continue
        body = payload.partition(b"\r\n\r\n")[2]
        if (not contiguous or port != client_port or not payload.startswith(b"HTTP/1.0 200 OK\r\n")
                or body != expected_body):
            return []
        stream = first["tcp_seq"], first["tcp_ack"], payload
        if reference is not None and reference != stream:
            return []
        reference = stream
        replies.append((tap, parts[-1]))
    return replies


def read(directory: Path, taps: tuple[Tap, ...], offset: float) -> dict[Tap, list]:
    seen = {}
    for tap in taps:
        packets = []
        for stamp, frame in records(directory / f"{tap.node}-{tap.iface}.pcap"):
            packet = decode(frame, tap)
            if packet is None:
                raise ValueError(f"malformed frame on {tap.name}")
            packets.append({**packet, "time": stamp - offset})
        seen[tap] = packets
    return seen


def timeline(flow: Flow, seen: dict[Tap, list], rows: list[dict]) -> list[dict]:
    client = {flow.client: seen[flow.client]}
    result = []
    for row in rows:
        sample = {"seq": row["seq"]}
        for reply, key in ((False, "send"), (True, "reply")):
            matches = _matches(client, flow, row["seq"], reply)
            sample[key] = matches[0][1]["time"] if matches else None
        result.append(sample)
    return result


def _expected(flow: Flow, reply: bool, outage: bool) -> Counter:
    if outage and reply:
        return Counter()
    sender, receiver = (flow.server, flow.client) if reply else (flow.client, flow.server)
    src, dst = (flow.dst, flow.src) if reply else (flow.src, flow.dst)
    hops = [(sender.name, src, dst, 64, None)]
    if outage:
        return Counter(hops)
    ttl = 63 if flow.name == "backend" else 64
    if flow.tunnel:
        a, b, vni = flow.tunnel
        tunnel = (b, a, vni) if reply else flow.tunnel
        hops.append(("vxlan", src, dst, 63, tunnel))
        ttl = 62
    hops.append((receiver.name, src, dst, ttl, None))
    return Counter(hops)


def _observed(seen: dict[Tap, list], flow: Flow, seq: int, reply: bool) -> Counter:
    return Counter(_hop(tap, p) for tap, p in _matches(seen, flow, seq, reply))


def trace(paths: tuple[Flow, ...], seen: dict[Tap, list], rounds: dict[int, str]) -> list[dict]:
    errors = []
    for flow in paths:
        for seq, phase in rounds.items():
            for reply in (False, True):
                expected = _expected(flow, reply, phase == "during" and flow.name == "backend")
                actual = _observed(seen, flow, seq, reply)
                if actual != expected:
                    errors.append({"flow": flow.name, "seq": seq, "reply": reply, "phase": phase,
                                   "missing": list((expected - actual).elements()),
                                   "unexpected": list((actual - expected).elements())})
    return errors
