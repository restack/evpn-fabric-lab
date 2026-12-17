"""tcpdump of VXLAN on one container interface, and a decoder for the pcap it writes."""

from __future__ import annotations

import ipaddress
import selectors
import struct
import subprocess

VXLAN_PORT = 4789
SNAPLEN = 256


class Capture:
    """UDP/4789 on one interface, ended by an in-container timeout so tcpdump flushes its pcap."""

    def __init__(self, container: str, iface: str, seconds: int) -> None:
        self.iface = iface
        self.seconds = seconds
        self.proc = subprocess.Popen(
            ["docker", "exec", container, "timeout", "-s", "INT", str(seconds),
             "tcpdump", "-i", iface, "-nn", "-U", "-s", str(SNAPLEN), "-w", "-", "udp", "port", str(VXLAN_PORT)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        with selectors.DefaultSelector() as selector:
            selector.register(self.proc.stderr, selectors.EVENT_READ)
            ready = selector.select(timeout=seconds)
        self.banner = self.proc.stderr.readline().decode(errors="replace") if ready else ""

    @property
    def listening(self) -> bool:
        return "listening on" in self.banner

    def finish(self) -> tuple[bytes, str]:
        """The pcap bytes and tcpdump's stderr once the capture window has closed."""
        try:
            pcap, err = self.proc.communicate(timeout=self.seconds + 10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            pcap, err = self.proc.communicate()
        return pcap, self.banner + err.decode(errors="replace")


def frames(pcap: bytes) -> list[bytes]:
    """Packets of a classic pcap file with an Ethernet link type."""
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
    while offset + 16 <= len(pcap):
        (length,) = struct.unpack(order + "I", pcap[offset + 8 : offset + 12])
        packets.append(pcap[offset + 16 : offset + 16 + length])
        offset += 16 + length
    return packets


def decode(frame: bytes) -> dict | None:
    """Outer and inner addresses of an Ethernet/IPv4/UDP/VXLAN frame; None for any other frame."""
    outer = _ethernet(frame)
    if outer is None or outer[2] != 0x0800:
        return None
    ip = outer[3]
    if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17 or int.from_bytes(ip[6:8]) & 0x1FFF:
        return None
    udp = ip[(ip[0] & 0x0F) * 4 :]
    if len(udp) < 16 or int.from_bytes(udp[2:4]) != VXLAN_PORT or not udp[8] & 0x08:
        return None
    inner = _ethernet(udp[16:])
    if inner is None:
        return None
    return {
        "outer_src": _ip(ip[12:16]),
        "outer_dst": _ip(ip[16:20]),
        "dport": int.from_bytes(udp[2:4]),
        "vni": int.from_bytes(udp[12:15]),
        "inner_src_mac": inner[1],
        "inner_dst_mac": inner[0],
        **_payload(inner[2], inner[3]),
    }


def _ethernet(frame: bytes) -> tuple[str, str, int, bytes] | None:
    if len(frame) < 14:
        return None
    ethertype, body = int.from_bytes(frame[12:14]), frame[14:]
    if ethertype == 0x8100 and len(body) >= 4:
        ethertype, body = int.from_bytes(body[2:4]), body[4:]
    return _mac(frame[0:6]), _mac(frame[6:12]), ethertype, body


def _payload(ethertype: int, body: bytes) -> dict:
    if ethertype == 0x0806 and len(body) >= 28:
        kind = {1: "arp-request", 2: "arp-reply"}.get(int.from_bytes(body[6:8]), "arp")
        return {"kind": kind, "inner_src": _ip(body[14:18]), "inner_dst": _ip(body[24:28])}
    if ethertype == 0x0800 and len(body) >= 20:
        header = (body[0] & 0x0F) * 4
        kind = f"ipv4-proto-{body[9]}"
        if body[9] == 1 and len(body) > header:
            kind = {8: "icmp-echo-request", 0: "icmp-echo-reply"}.get(body[header], f"icmp-type-{body[header]}")
        return {"kind": kind, "inner_src": _ip(body[12:16]), "inner_dst": _ip(body[16:20])}
    return {"kind": f"ethertype-0x{ethertype:04x}", "inner_src": None, "inner_dst": None}


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def _ip(raw: bytes) -> str:
    return str(ipaddress.IPv4Address(raw))
