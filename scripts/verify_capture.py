from __future__ import annotations

import ipaddress
import selectors
import struct
import subprocess
from typing import NamedTuple

from scripts import tcpdump

VXLAN_PORT = 4789
SNAPLEN = 256


class Capture:
    def __init__(self, container: str, iface: str, seconds: int, *, bpf: str = f"udp port {VXLAN_PORT}",
                 own_process_group: bool = False, image: str | None = None, snaplen: int = SNAPLEN) -> None:
        self.iface = iface
        self.seconds = seconds
        self.listening = False
        self._finished = None
        self._startup = ""
        prefix = ["docker", "exec", "-i", container] if not image else [
            "docker", "run", "--rm", "-i", "--network", f"container:{container}", image,
        ]
        for attempt in range(2):
            self.proc = subprocess.Popen(
                [*prefix, *tcpdump.command(seconds, iface, snaplen, bpf)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                process_group=0 if own_process_group else None,
            )
            self.banner = ""
            try:
                self.banner = self._line()
                if not tcpdump.listening(self.banner, iface):
                    return
                tcpdump.control(self.proc, b"stats")
                line = self._line()
                self.banner += line
                counts = tcpdump.progress(line.removesuffix("\n"))
                if counts and counts.ready:
                    tcpdump.control(self.proc, b"timed")
                    self.listening = True
                    return
                tcpdump.control(self.proc, b"stop")
            except BrokenPipeError:
                return
            except BaseException:
                self.finish()
                raise
            if attempt or not counts or not counts.can_reopen:
                return
            pcap, log = self.finish()
            try:
                if self.proc.returncode or not tcpdump.report(log).can_reopen(len(frames(pcap))):
                    return
            except ValueError:
                return
            self._startup = "".join(f"startup: {row}\n" for row in log.splitlines())
            self._finished = None

    def _line(self) -> str:
        with selectors.DefaultSelector() as selector:
            selector.register(self.proc.stderr, selectors.EVENT_READ)
            if not selector.select(timeout=self.seconds):
                return ""
        return self.proc.stderr.readline().decode(errors="replace")

    def finish(self) -> tuple[bytes, str]:
        if self._finished is not None:
            return self._finished
        try:
            pcap, err = self.proc.communicate(timeout=self.seconds + 10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            pcap, err = self.proc.communicate()
        log = self.banner + err.decode(errors="replace")
        if self.proc.returncode:
            log += f"capture exited with status {self.proc.returncode}\n"
        self._finished = pcap, log + self._startup
        return self._finished


def capture_frames_and_status(listening: bool, pcap: bytes, log: str) -> tuple[list[bytes], dict]:
    report = tcpdump.report(log)
    records, error = [], None
    if listening:
        try:
            records = frames(pcap)
        except ValueError as exc:
            error = str(exc)
    error = error or report.validate(len(records))
    status = {
        "listening": listening,
        "frames": len(records),
        "captured": report.captured,
        "received": report.received,
        "dropped": report.dropped,
        "error": error,
    }
    status["complete"] = (
        listening and error is None and status["captured"] == status["received"] == len(records) and report.dropped == 0
    )
    return records, status


def frames(pcap: bytes) -> list[bytes]:
    if len(pcap) < 24:
        raise ValueError(f"pcap is {len(pcap)} bytes, shorter than its 24-byte header")
    if pcap[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        order = "<"
    elif pcap[:4] in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        order = ">"
    else:
        raise ValueError(f"not a pcap file: magic {pcap[:4].hex()}")
    (linktype,) = struct.unpack(order + "I", pcap[20:24])
    if linktype & 0xFFFF != 1:
        raise ValueError(f"pcap link type {linktype} is not Ethernet")
    packets, offset = [], 24
    while offset < len(pcap):
        if offset + 16 > len(pcap):
            raise ValueError(f"truncated packet header at offset {offset}")
        (length,) = struct.unpack(order + "I", pcap[offset + 8 : offset + 12])
        if offset + 16 + length > len(pcap):
            raise ValueError(f"truncated packet data at offset {offset}")
        packets.append(pcap[offset + 16 : offset + 16 + length])
        offset += 16 + length
    return packets


class Ethernet(NamedTuple):
    dst: str
    src: str
    ethertype: int
    payload: bytes
    vlan: int | None


class IPv4(NamedTuple):
    src: str
    dst: str
    length: int
    df: bool
    fragmented: bool
    proto: int
    ttl: int
    payload: bytes


WIRE_ONLY = ("outer_len", "outer_df", "fragmented", "proto", "inner_len", "inner_df")


def decode(frame: bytes) -> dict | None:
    packet = decode_wire(frame)
    if packet is None or "vni" not in packet:
        return None
    return {key: value for key, value in packet.items() if key not in WIRE_ONLY}


def decode_wire(frame: bytes, *, with_ttl: bool = False, with_payload: bool = False) -> dict | None:
    outer = _ethernet(frame)
    ip = _ipv4(outer.payload) if outer and outer.ethertype == 0x0800 else None
    if ip is None:
        return None
    packet = {
        "outer_src": ip.src,
        "outer_dst": ip.dst,
        "outer_len": ip.length,
        "outer_df": ip.df,
        "fragmented": ip.fragmented,
        "proto": ip.proto,
    }
    udp = ip.payload
    if ip.proto != 17 or ip.fragmented or len(udp) < 16 or int.from_bytes(udp[2:4]) != VXLAN_PORT or not udp[8] & 0x08:
        return packet
    if with_payload:
        udp = udp[:ip.length - (outer.payload[0] & 0x0F) * 4]
        udp = udp[:int.from_bytes(udp[4:6])]
    inner = _ethernet(udp[16:])
    if inner is None:
        return packet
    return {**packet, "dport": VXLAN_PORT, "vni": int.from_bytes(udp[12:15]), **_frame(inner, with_ttl, with_payload)}


def decode_access(frame: bytes, *, with_ttl: bool = False, with_payload: bool = False) -> dict | None:
    ethernet = _ethernet(frame)
    if ethernet is None:
        return None
    packet = _frame(ethernet, with_ttl, with_payload)
    if packet["kind"] == "ipv4-proto-1":
        packet.update(_frag_needed(_ipv4(ethernet.payload)))
    return packet


def _frag_needed(ip: IPv4) -> dict:
    icmp = ip.payload
    if ip.fragmented or len(icmp) < 8 or icmp[:2] != b"\x03\x04":
        return {}
    found = {"kind": "icmp-frag-needed", "next_hop_mtu": int.from_bytes(icmp[6:8])}
    quoted = _ipv4(icmp[8:])
    echo = quoted.payload if quoted and quoted.proto == 1 and not quoted.fragmented else b""
    if len(echo) >= 8 and echo[:2] == b"\x08\x00":
        identifier, seq = struct.unpack_from("!HH", echo, 4)
        found.update(quoted_src=quoted.src, quoted_dst=quoted.dst, quoted_id=identifier, quoted_seq=seq)
    return found


def _ethernet(frame: bytes) -> Ethernet | None:
    if len(frame) < 14:
        return None
    ethertype, body = int.from_bytes(frame[12:14]), frame[14:]
    vlan = None
    if ethertype == 0x8100 and len(body) >= 4:
        vlan = int.from_bytes(body[:2]) & 0x0FFF
        ethertype, body = int.from_bytes(body[2:4]), body[4:]
    if ethertype == 0x0806:
        if len(body) < 28 or struct.unpack_from("!HHBB", body) != (1, 0x0800, 6, 4):
            return None
        if body[8:14] != frame[6:12] or (body[6:8] == b"\x00\x02" and body[18:24] != frame[:6]):
            return None
    return Ethernet(_mac(frame[0:6]), _mac(frame[6:12]), ethertype, body, vlan)


def _ipv4(raw: bytes) -> IPv4 | None:
    if len(raw) < 20 or raw[0] >> 4 != 4:
        return None
    header, length = (raw[0] & 0x0F) * 4, int.from_bytes(raw[2:4])
    if header < 20 or len(raw) < header or length < header:
        return None
    flags = int.from_bytes(raw[6:8])
    return IPv4(_ip(raw[12:16]), _ip(raw[16:20]), length, bool(flags & 0x4000), bool(flags & 0x3FFF), raw[9], raw[8], raw[header:])


def _frame(ethernet: Ethernet, with_ttl: bool, with_payload: bool) -> dict:
    return {
        "inner_src_mac": ethernet.src,
        "inner_dst_mac": ethernet.dst,
        "inner_vlan": ethernet.vlan,
        **_payload(ethernet.ethertype, ethernet.payload, with_ttl, with_payload),
    }


def _payload(ethertype: int, body: bytes, with_ttl: bool, with_payload: bool) -> dict:
    if ethertype == 0x0806:
        kind = {1: "arp-request", 2: "arp-reply"}.get(int.from_bytes(body[6:8]), "arp")
        return {"kind": kind, "inner_src": _ip(body[14:18]), "inner_dst": _ip(body[24:28])}
    ip = _ipv4(body) if ethertype == 0x0800 else None
    if ip is None:
        return {"kind": f"ethertype-0x{ethertype:04x}", "inner_src": None, "inner_dst": None}
    packet = {"kind": f"ipv4-proto-{ip.proto}", "inner_src": ip.src, "inner_dst": ip.dst, "inner_len": ip.length, "inner_df": ip.df}
    if with_ttl:
        packet["inner_ttl"] = ip.ttl
    if with_payload and ip.proto == 17 and not ip.fragmented and len(ip.payload) >= 8:
        src, dst, length = struct.unpack_from("!HHH", ip.payload)
        if 8 <= length <= len(ip.payload) and length == ip.length - (body[0] & 0x0F) * 4:
            packet.update(udp_src=src, udp_dst=dst, udp_payload=ip.payload[8:length].hex())
    if with_payload and ip.proto == 6 and not ip.fragmented and len(ip.payload) >= 20:
        src, dst, seq, ack = struct.unpack_from("!HHII", ip.payload)
        length = ip.length - (body[0] & 0x0F) * 4
        offset = (ip.payload[12] >> 4) * 4
        if 20 <= offset <= length <= len(ip.payload):
            packet.update(tcp_src=src, tcp_dst=dst, tcp_seq=seq, tcp_ack=ack,
                          tcp_flags=ip.payload[13], tcp_payload=ip.payload[offset:length].hex())
    if ip.proto == 1 and len(ip.payload) >= 8 and not ip.fragmented:
        kind, code, _, identifier, seq = struct.unpack_from("!BBHHH", ip.payload)
        if code == 0 and kind in (0, 8):
            packet.update(kind="icmp-echo-request" if kind == 8 else "icmp-echo-reply", icmp_id=identifier, icmp_seq=seq)
            if with_payload:
                length = ip.length - (body[0] & 0x0F) * 4
                if 8 <= length <= len(ip.payload):
                    packet["icmp_payload"] = ip.payload[8:length].hex()
    return packet


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def _ip(raw: bytes) -> str:
    return str(ipaddress.IPv4Address(raw))
