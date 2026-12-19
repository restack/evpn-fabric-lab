import ipaddress
import struct

import pytest

from scripts.verify_capture import decode, decode_access, decode_wire, capture_frames_and_status

A = {"mac": "02:00:00:00:10:11", "ip": "192.168.10.11"}
B = {"mac": "02:00:00:00:10:12", "ip": "192.168.10.12"}
LEAF1, LEAF2 = "10.254.0.11", "10.254.0.12"
DF, MF = 0x4000, 0x2000
SNAPLEN = 256
WIRE_ONLY = {"outer_len", "outer_df", "fragmented", "proto", "inner_len", "inner_df"}


def ipv4(src, dst, proto, payload, *, flags=0, ihl=5, length=None, ttl=64):
    addresses = ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
    total = 4 * ihl + len(payload) if length is None else length
    header = struct.pack("!BBHHHBBH", 0x40 | ihl, 0, total, 1, flags, ttl, proto, 0) + addresses
    return header + bytes(max(0, 4 * ihl - 20)) + payload


def ether(dst, src, payload, ethertype=0x0800):
    return bytes.fromhex(dst.replace(":", "") + src.replace(":", "")) + ethertype.to_bytes(2, "big") + payload


def tagged(frame, vlan=10):
    return frame[:12] + b"\x81\x00" + vlan.to_bytes(2, "big") + frame[12:]


def echo(src, dst, icmp_type=8, *, seq=1, size=1472, flags=DF, data=None, code=0, **ip):
    icmp = struct.pack("!BBHHH", icmp_type, code, 0, 9881, seq) + (bytes(size) if data is None else data)
    return ether(dst["mac"], src["mac"], ipv4(src["ip"], dst["ip"], 1, icmp, flags=flags, **ip))


def arp_request(src, dst):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + bytes.fromhex(src["mac"].replace(":", ""))
    body += ipaddress.IPv4Address(src["ip"]).packed + bytes(6) + ipaddress.IPv4Address(dst["ip"]).packed
    return ether("ff:ff:ff:ff:ff:ff", src["mac"], body, 0x0806)


def tunnel(inner, src=LEAF1, dst=LEAF2, *, vni=10010, flags=DF, **ip):
    vxlan = bytes([0x08, 0, 0, 0]) + vni.to_bytes(3, "big") + b"\0" + inner
    udp = struct.pack("!HHHH", 49152, 4789, 8 + len(vxlan), 0) + vxlan
    return ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", ipv4(src, dst, 17, udp, flags=flags, **ip))


def frag_needed(quote, mtu=1450):
    icmp = struct.pack("!BBHHH", 3, 4, 0, 0, mtu) + quote
    return ether(A["mac"], B["mac"], ipv4(B["ip"], A["ip"], 1, icmp, flags=DF))


def inner(src, dst, kind, **fields):
    return {
        "inner_src_mac": src["mac"],
        "inner_dst_mac": dst["mac"],
        "inner_vlan": None,
        "kind": kind,
        "inner_src": src["ip"],
        "inner_dst": dst["ip"],
        **fields,
    }


def test_wire_decode_reads_sizes_and_df_from_headers_of_a_snapped_frame():
    frame = tunnel(echo(A, B, seq=4))[:SNAPLEN]
    fields = {"inner_len": 1500, "inner_df": True, "icmp_id": 9881, "icmp_seq": 4}

    assert decode_wire(frame) == {
        "outer_src": LEAF1,
        "outer_dst": LEAF2,
        "outer_len": 1550,
        "outer_df": True,
        "fragmented": False,
        "proto": 17,
        "dport": 4789,
        "vni": 10010,
        **inner(A, B, "icmp-echo-request", **fields),
    }


def test_phase0_decode_keeps_its_fields_and_ignores_non_vxlan():
    frame = tunnel(echo(B, A, 0, flags=0), LEAF2, LEAF1)[:SNAPLEN]
    vtep_ping = ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", ipv4(LEAF1, LEAF2, 1, bytes(64)))

    assert decode(frame) == {key: value for key, value in decode_wire(frame).items() if key not in WIRE_ONLY}
    assert list(decode(frame)) == [
        "outer_src", "outer_dst", "dport", "vni", "inner_src_mac", "inner_dst_mac", "inner_vlan",
        "kind", "inner_src", "inner_dst", "icmp_id", "icmp_seq",
    ]
    assert decode(vtep_ping) is None
    assert decode_wire(vtep_ping) == {
        "outer_src": LEAF1, "outer_dst": LEAF2, "outer_len": 84, "outer_df": False, "fragmented": False, "proto": 1,
    }


def test_access_decode_reports_the_untunneled_frame():
    reply = echo(B, A, 0, seq=2, flags=0)[:SNAPLEN]

    assert decode_access(reply) == inner(B, A, "icmp-echo-reply", inner_len=1500, inner_df=False, icmp_id=9881, icmp_seq=2)
    assert decode_access(arp_request(A, B)) == {**inner(A, B, "arp-request"), "inner_dst_mac": "ff:ff:ff:ff:ff:ff"}


@pytest.mark.parametrize(
    ("flags", "payload_bytes"),
    [(MF | DF, None), (MF | 185, 64), (185, 64)],
    ids=["first-fragment", "middle-fragment", "last-fragment"],
)
def test_wire_decode_flags_every_fragment_without_trusting_its_payload(flags, payload_bytes):
    if payload_bytes is None:
        frame = tunnel(echo(A, B), flags=flags)
    else:
        frame = ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", ipv4(LEAF1, LEAF2, 17, bytes(payload_bytes), flags=flags))

    packet = decode_wire(frame[:SNAPLEN])

    assert packet["fragmented"] is True
    assert (packet["outer_src"], packet["outer_dst"], packet["proto"]) == (LEAF1, LEAF2, 17)
    assert "vni" not in packet and "kind" not in packet
    assert decode(frame) is None


@pytest.mark.parametrize(
    ("frame", "wire"),
    [
        (tunnel(echo(A, B))[:13], None),
        (tunnel(echo(A, B))[:33], None),
        (ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", ipv4(LEAF1, LEAF2, 17, bytes(40), ihl=4)), None),
        (ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", ipv4(LEAF1, LEAF2, 17, bytes(40), length=19)), None),
        (ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", bytes(40), 0x86DD), None),
        (tunnel(echo(A, B))[:14 + 20 + 15], "outer"),
        (tunnel(echo(A, B))[:14 + 20 + 16 + 13], "outer"),
    ],
    ids=["no-ethernet", "cut-ip-header", "ihl-below-5", "length-below-header", "ipv6", "cut-vxlan", "cut-inner-ethernet"],
)
def test_wire_decode_rejects_incomplete_or_malformed_headers(frame, wire):
    packet = decode_wire(frame)

    if wire is None:
        assert packet is None
    else:
        assert set(packet) == {"outer_src", "outer_dst", "outer_len", "outer_df", "fragmented", "proto"}
    assert decode(frame) is None


def test_access_decode_needs_whole_headers_before_reporting_ip_or_icmp_fields():
    request = echo(A, B)

    assert decode_access(request[:13]) is None
    assert decode_access(request[:33]) == {**inner(A, B, "ethertype-0x0800"), "inner_src": None, "inner_dst": None}
    assert decode_access(request[:14 + 20 + 7]) == inner(A, B, "ipv4-proto-1", inner_len=1500, inner_df=True)


def test_access_decode_reports_the_echo_quoted_by_a_fragmentation_needed_error():
    quote = echo(A, B, seq=29)[14:14 + 28]
    packet = decode_access(frag_needed(quote + bytes(520)))

    assert packet == {
        **inner(B, A, "icmp-frag-needed", inner_len=576, inner_df=True),
        "next_hop_mtu": 1450,
        "quoted_src": A["ip"],
        "quoted_dst": B["ip"],
        "quoted_id": 9881,
        "quoted_seq": 29,
    }


@pytest.mark.parametrize(
    "quote",
    [
        b"",
        echo(A, B)[14:14 + 19],
        echo(A, B)[14:14 + 27],
        echo(A, B, 0)[14:14 + 28],
        tunnel(echo(A, B))[14:14 + 28],
        echo(A, B, flags=MF)[14:14 + 28],
    ],
    ids=["no-quote", "short-ip-header", "short-icmp-header", "quoted-reply", "quoted-udp", "quoted-fragment"],
)
def test_frag_needed_without_a_whole_quoted_echo_request_reports_only_the_mtu(quote):
    packet = decode_access(frag_needed(quote, mtu=1400))

    assert packet["kind"] == "icmp-frag-needed"
    assert packet["next_hop_mtu"] == 1400
    assert not {"quoted_src", "quoted_dst", "quoted_id", "quoted_seq"} & set(packet)


@pytest.mark.parametrize(
    ("frame", "ttl"),
    [
        (tunnel(echo(A, B, ttl=63), ttl=64), 63),
        (tunnel(tagged(echo(B, A, 0, ttl=61, ihl=7)), LEAF2, LEAF1, ttl=62, ihl=6), 61),
        (tunnel(arp_request(A, B), ttl=63), None),
        (tunnel(echo(A, B, ttl=63), ttl=64)[:14 + 20 + 16 + 14 + 19], None),
        (tunnel(echo(A, B, ttl=63), flags=MF | DF, ttl=64), None),
        (ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", ipv4(LEAF1, LEAF2, 1, bytes(64), ttl=63)), None),
    ],
    ids=["routed", "tagged-with-options", "arp", "cut-inner-ip-header", "outer-fragment", "vtep-ping"],
)
def test_wire_decode_adds_only_the_inner_ipv4_ttl_when_asked(frame, ttl):
    packet = decode_wire(frame[:SNAPLEN], with_ttl=True)

    assert packet.pop("inner_ttl", None) == ttl
    assert packet == decode_wire(frame[:SNAPLEN])


@pytest.mark.parametrize(
    ("frame", "ttl"),
    [
        (echo(B, A, 0, ttl=62), 62),
        (tagged(echo(A, B, ttl=61, ihl=6)), 61),
        (frag_needed(echo(A, B, ttl=1)[14:14 + 28]), 64),
        (arp_request(A, B), None),
        (echo(A, B, ttl=62)[:33], None),
    ],
    ids=["echo", "tagged-with-options", "frag-needed", "arp", "cut-ip-header"],
)
def test_access_decode_adds_only_the_ttl_of_the_frames_own_ipv4_header_when_asked(frame, ttl):
    packet = decode_access(frame[:SNAPLEN], with_ttl=True)

    assert packet.pop("inner_ttl", None) == ttl
    assert packet == decode_access(frame[:SNAPLEN])


def test_only_access_decode_names_icmp_errors():
    error = frag_needed(echo(A, B)[14:14 + 28])

    assert decode_access(error[:14 + 20 + 7])["kind"] == "ipv4-proto-1"
    assert decode(tunnel(error, LEAF2, LEAF1))["kind"] == "ipv4-proto-1"


PING_TIMESTAMP = struct.pack("<qq", 1797612345, 123456)
PING_DATA = PING_TIMESTAMP + b"\xaa" * 40


@pytest.mark.parametrize("icmp_type", [8, 0], ids=["request", "reply"])
@pytest.mark.parametrize("pattern", ["aa", "cc"])
@pytest.mark.parametrize("with_ttl", [False, True])
@pytest.mark.parametrize("tags_and_options", [False, True])
def test_echo_payload_matches_across_access_and_wire_with_timestamp(icmp_type, pattern, with_ttl, tags_and_options):
    data = PING_TIMESTAMP + bytes.fromhex(pattern) * 40
    access = echo(A, B, icmp_type, data=data, ihl=7 if tags_and_options else 5, ttl=62)
    if tags_and_options:
        access = tagged(access, 110)
    wire = tunnel(access, ihl=6 if tags_and_options else 5)
    if tags_and_options:
        wire = tagged(wire, 20)

    observed = []
    for decoder, frame in ((decode_access, access), (decode_wire, wire)):
        packet = decoder(frame, with_ttl=with_ttl, with_payload=True)
        assert packet["icmp_payload"] == PING_TIMESTAMP.hex() + pattern * 40
        observed.append(packet.copy())
        packet.pop("icmp_payload")
        assert packet == decoder(frame, with_ttl=with_ttl)
        assert packet == decoder(frame, with_ttl=with_ttl, with_payload=False)
    assert {key: observed[1][key] for key in observed[0]} == observed[0]
    assert "icmp_payload" not in decode(wire)


@pytest.mark.parametrize("data", [b"", b"\xaa", PING_DATA])
@pytest.mark.parametrize("tag", [False, True])
def test_echo_payload_excludes_ethernet_padding(data, tag):
    access = echo(A, B, data=data)
    if tag:
        access = tagged(access)
    padded = access + b"\xcc" * max(18, 60 - len(access))

    assert decode_access(padded, with_payload=True)["icmp_payload"] == data.hex()
    assert decode_wire(tunnel(padded) + b"\xdd" * 18, with_payload=True)["icmp_payload"] == data.hex()


@pytest.mark.parametrize("decoder,wrap", [(decode_access, bytes), (decode_wire, tunnel)], ids=["access", "wire"])
@pytest.mark.parametrize(
    "frame",
    [
        echo(A, B, data=PING_DATA)[:13],
        echo(A, B, data=PING_DATA)[:33],
        echo(A, B, data=PING_DATA)[:14 + 20 + 7],
        echo(A, B, data=PING_DATA)[:-1],
        echo(A, B)[:SNAPLEN - 50],
        echo(A, B, data=PING_DATA, ihl=4),
        echo(A, B, data=PING_DATA, ihl=7)[:14 + 27],
        echo(A, B, data=PING_DATA, length=19),
        echo(A, B, data=PING_DATA, length=27),
        echo(A, B, data=PING_DATA, length=85),
        echo(A, B, data=PING_DATA, flags=MF),
        echo(A, B, data=PING_DATA, flags=MF | 1),
        echo(A, B, data=PING_DATA, flags=1),
        echo(A, B, data=PING_DATA, code=1),
        echo(A, B, 0, data=PING_DATA, code=1),
        echo(A, B, 3, data=PING_DATA),
        ether(B["mac"], A["mac"], ipv4(A["ip"], B["ip"], 17, b"\x08\x00" + bytes(6) + PING_DATA)),
        arp_request(A, B),
        frag_needed(echo(A, B, data=PING_DATA)[14:]),
    ],
    ids=[
        "cut-ethernet", "cut-ip-header", "cut-icmp-header", "cut-data", "snaplen", "bad-ihl", "cut-options",
        "length-below-header", "length-below-echo", "length-above-capture", "first-fragment", "middle-fragment",
        "last-fragment", "invalid-request-code", "invalid-reply-code", "non-echo", "udp", "arp", "frag-needed",
    ],
)
def test_payload_requires_a_complete_inner_echo(decoder, wrap, frame):
    packet = decoder(wrap(frame), with_payload=True)

    assert packet is None or "icmp_payload" not in packet
    assert packet == decoder(wrap(frame))


@pytest.mark.parametrize("ihl", [5, 7])
@pytest.mark.parametrize("length_field", ["ipv4", "udp"])
def test_wire_payload_cannot_extend_past_the_enclosing_lengths(ihl, length_field):
    frame = tunnel(echo(A, B, data=PING_DATA), ihl=ihl)
    offset = 16 if length_field == "ipv4" else 14 + ihl * 4 + 4
    declared = int.from_bytes(frame[offset:offset + 2]) - 1
    shortened = frame[:offset] + declared.to_bytes(2, "big") + frame[offset + 2:]

    assert "icmp_payload" not in decode_wire(shortened, with_payload=True)


def test_payload_is_absent_for_plain_outer_echo_and_outer_fragments():
    for frame in (echo(A, B, data=PING_DATA), tunnel(echo(A, B, data=PING_DATA), flags=MF)):
        assert decode_wire(frame, with_payload=True) == decode_wire(frame)


def test_payload_reports_changed_data_without_confusing_it_with_another_tenant():
    original = echo(A, B, data=PING_DATA)
    changed = original[:-1] + b"\xcc"

    for decoder, wrap in ((decode_access, bytes), (decode_wire, tunnel)):
        assert decoder(wrap(original), with_payload=True)["icmp_payload"] == PING_DATA.hex()
        assert decoder(wrap(changed), with_payload=True)["icmp_payload"] == PING_TIMESTAMP.hex() + "aa" * 39 + "cc"
        assert "icmp_payload" not in decoder(wrap(changed[:-1]), with_payload=True)


def pcap(packets):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, 1)
    for packet in packets:
        out += struct.pack("<IIII", 0, 0, len(packet), len(packet)) + packet
    return out


def tcpdump_log(captured, received, dropped="0 packets dropped by kernel\n"):
    return (
        "tcpdump: listening on eth1, link-type EN10MB (Ethernet), snapshot length 256 bytes\n"
        f"{captured} packets captured\n{received} packets received by filter\n{dropped}"
    )


TWO = [tunnel(echo(A, B))[:SNAPLEN], tunnel(echo(B, A, 0), LEAF2, LEAF1)[:SNAPLEN]]


def test_capture_accepts_a_capture_that_wrote_every_filtered_packet():
    records, status = capture_frames_and_status(True, pcap(TWO), tcpdump_log(2, 2))

    assert records == TWO
    assert status == {"listening": True, "frames": 2, "captured": 2, "received": 2, "dropped": 0, "error": None, "complete": True}
    assert capture_frames_and_status(True, pcap([]), tcpdump_log(0, 0))[1]["complete"]


@pytest.mark.parametrize("notice", [
    "tcpdump: 0 packets captured, 2 packets received by filter, 0 packets dropped by kernel",
    "tcpdump: 0 packets captured, 0 packets received by filter, 1 packet dropped by kernel",
    "tcpdump: 3 packets captured, 3 packets received by filter, 0 packets dropped by kernel",
    "tcpdump: counters unavailable", "0 packets dropped by kernel", "capture exited with status 1",
])
def test_startup_problems_cannot_be_erased_by_good_final_counters(notice):
    banner, counters = tcpdump_log(2, 2).split("\n", 1)
    log = f"{banner}\n{notice}\n{counters}"
    assert not capture_frames_and_status(True, pcap(TWO), log)[1]["complete"]


@pytest.mark.parametrize(
    ("listening", "data", "log", "observed"),
    [
        (False, b"", "tcpdump: eth9: No such device exists\n", {"listening": False, "captured": None}),
        (True, pcap(TWO), tcpdump_log(2, 2, "1 packet dropped by kernel\n"), {"dropped": 1}),
        (True, pcap(TWO), tcpdump_log(2, 2, "0 packets dropped by kernel\n3 packets dropped by interface\n"), {"dropped": 3}),
        (True, pcap(TWO), tcpdump_log(2, 2, ""), {"dropped": None}),
        (True, pcap(TWO), tcpdump_log(2, 22), {"received": 22}),
        (True, pcap(TWO), tcpdump_log(3, 3), {"frames": 2, "captured": 3}),
        (True, pcap(TWO)[:-1], tcpdump_log(2, 2), {"frames": 0, "error": "truncated packet data at offset 296"}),
        (True, b"", "tcpdump: listening on eth1, link-type EN10MB (Ethernet), snapshot length 256 bytes\n", {"captured": None}),
    ],
    ids=["deaf", "kernel-drop", "interface-drop", "no-drop-counter", "unread-tail", "missing-record", "cut-pcap", "killed"],
)
def test_capture_fails_closed_on_any_capture_it_cannot_account_for(listening, data, log, observed):
    _, status = capture_frames_and_status(listening, data, log)

    assert observed.items() <= status.items()
    assert status["complete"] is False


@pytest.mark.parametrize("decoder,wrap", [(decode_wire, tunnel), (decode_access, lambda x: x)])
@pytest.mark.parametrize("ihl", [5, 7])
@pytest.mark.parametrize("difference", [-1, 0, 1])
def test_numbered_udp_probe_needs_exact_datagram_lengths(decoder, wrap, ihl, difference):
    data = b"mh-unicast-46001"
    udp = struct.pack("!HHHH", 46001, 45100, len(data) + 8 + difference, 0) + data
    frame = tagged(ether(A["mac"], B["mac"], ipv4(B["ip"], A["ip"], 17, udp, ihl=ihl)))
    packet = decoder(wrap(frame + b"padding"), with_payload=True)
    if difference:
        assert "udp_payload" not in packet
    else:
        assert (packet["udp_src"], packet["udp_dst"], packet["udp_payload"]) == (46001, 45100, data.hex())
        assert "udp_payload" not in decoder(wrap(frame))
        assert "udp_payload" not in decoder(wrap(frame[:-1]), with_payload=True)
        fragment = ether(A["mac"], B["mac"], ipv4(B["ip"], A["ip"], 17, udp, flags=MF))
        assert "udp_payload" not in decoder(wrap(fragment), with_payload=True)
