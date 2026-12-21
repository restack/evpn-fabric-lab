import copy
import ipaddress
import json
import os
import stat
import struct
import sys
import types

import pytest

from scripts import verify_overlay
from scripts.verify import Session, verify
from scripts.verify_capture import Capture, capture_frames_and_status, decode, frames

PHASE0 = {
    "lab": "00-compatibility",
    "run_id": "t0",
    "name": "efl-p0-t0",
    "overlay": "ibgp",
    "vni": 10010,
    "nodes": {
        "spine1": {"role": "spine", "asn": 65000, "router_id": "10.255.0.1"},
        "spine2": {"role": "spine", "asn": 65000, "router_id": "10.255.0.2"},
        "leaf1": {"role": "leaf", "asn": 65101, "router_id": "10.255.0.11", "vtep": "10.254.0.11", "rd": "10.255.0.11:10010"},
        "leaf2": {"role": "leaf", "asn": 65102, "router_id": "10.255.0.12", "vtep": "10.254.0.12", "rd": "10.255.0.12:10010"},
        "hosta": {"role": "host", "ip": "192.168.10.11", "mac": "02:00:00:00:10:11"},
        "hostb": {"role": "host", "ip": "192.168.10.12", "mac": "02:00:00:00:10:12"},
    },
    "evpn": {
        "asn": 65530,
        "rt": "65530:10010",
        "local_preference": 175,
        "vlan": 10,
        "vni": 10010,
        "bridge": "br0",
        "vxlan": "vx0",
    },
    "links": [
        {"a": "spine1", "a_if": "eth1", "a_ip": "10.0.0.0", "b": "leaf1", "b_if": "eth1", "b_ip": "10.0.0.1", "mtu": 1600},
        {"a": "spine2", "a_if": "eth1", "a_ip": "10.0.0.2", "b": "leaf1", "b_if": "eth2", "b_ip": "10.0.0.3", "mtu": 1600},
        {"a": "spine1", "a_if": "eth2", "a_ip": "10.0.0.4", "b": "leaf2", "b_if": "eth1", "b_ip": "10.0.0.5", "mtu": 1600},
        {"a": "spine2", "a_if": "eth2", "a_ip": "10.0.0.6", "b": "leaf2", "b_if": "eth2", "b_ip": "10.0.0.7", "mtu": 1600},
        {"a": "leaf1", "a_if": "eth3", "b": "hosta", "b_if": "eth1", "mtu": 1500},
        {"a": "leaf2", "a_if": "eth3", "b": "hostb", "b_if": "eth1", "mtu": 1500},
    ],
}
LEAF = {"leaf1": ("10.255.0.11", "10.254.0.11", "hosta"), "leaf2": ("10.255.0.12", "10.254.0.12", "hostb")}
REMOTE = {"leaf1": "leaf2", "leaf2": "leaf1"}
HOST = {"hosta": ("192.168.10.11", "02:00:00:00:10:11", "leaf1"), "hostb": ("192.168.10.12", "02:00:00:00:10:12", "leaf2")}
PING_ARGS = ("ping", "-n", "-c", "3", "-i", "0.2", "-w", "3", "-I")


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def ip(text):
    return ipaddress.IPv4Address(text).packed


def ether(dst, src, ethertype, payload):
    return mac(dst) + mac(src) + ethertype.to_bytes(2, "big") + payload


def ipv4(src, dst, proto, payload, fragment=0):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, fragment, 64, proto, 0, ip(src), ip(dst)) + payload


def vxlan(outer_src, outer_dst, vni, inner, dport=4789):
    payload = bytes([0x08, 0, 0, 0]) + vni.to_bytes(3, "big") + b"\0" + inner
    udp = struct.pack("!HHHH", 49152, dport, 8 + len(payload), 0) + payload
    return ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", 0x0800, ipv4(outer_src, outer_dst, 17, udp))


def echo(src, dst, icmp_type, *, identifier=1, sequence=1, vlan=None):
    (src_ip, src_mac, src_leaf), (dst_ip, dst_mac, dst_leaf) = HOST[src], HOST[dst]
    icmp = struct.pack("!BBHHH", icmp_type, 0, 0, identifier, sequence) + bytes(56)
    inner = ether(dst_mac, src_mac, 0x0800, ipv4(src_ip, dst_ip, 1, icmp))
    if vlan is not None:
        inner = inner[:12] + struct.pack("!HH", 0x8100, vlan) + inner[12:]
    return vxlan(LEAF[src_leaf][1], LEAF[dst_leaf][1], 10010, inner)


def arp_request(src, dst):
    (src_ip, src_mac, src_leaf), (dst_ip, _, dst_leaf) = HOST[src], HOST[dst]
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, mac(src_mac), ip(src_ip), bytes(6), ip(dst_ip))
    return vxlan(LEAF[src_leaf][1], LEAF[dst_leaf][1], 10010, ether("ff:ff:ff:ff:ff:ff", src_mac, 0x0806, arp))


def pcap(packets, order="<", linktype=1):
    out = struct.pack(order + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 256, linktype)
    for packet in packets:
        out += struct.pack(order + "IIII", 0, 0, len(packet), len(packet)) + packet
    return out


def flow(src, dst, kind):
    (src_ip, src_mac, src_leaf), (dst_ip, dst_mac, dst_leaf) = HOST[src], HOST[dst]
    return {
        "outer_src": LEAF[src_leaf][1],
        "outer_dst": LEAF[dst_leaf][1],
        "dport": 4789,
        "vni": 10010,
        "inner_vlan": None,
        "inner_src_mac": src_mac,
        "inner_dst_mac": dst_mac,
        "kind": kind,
        "inner_src": src_ip,
        "inner_dst": dst_ip,
    }


def test_decodes_icmp_inside_vxlan():
    fields = {"icmp_id": 1, "icmp_seq": 1}
    assert decode(echo("hosta", "hostb", 8)) == {**flow("hosta", "hostb", "icmp-echo-request"), **fields}
    assert decode(echo("hostb", "hosta", 0)) == {**flow("hostb", "hosta", "icmp-echo-reply"), **fields}
    assert decode(echo("hosta", "hostb", 8, vlan=10))["inner_vlan"] == 10


def test_decodes_flooded_arp_behind_a_vlan_tag():
    frame = arp_request("hosta", "hostb")
    tagged = frame[:12] + b"\x81\x00\x00\x0a" + frame[12:]

    assert decode(tagged) == {
        **flow("hosta", "hostb", "arp-request"),
        "inner_dst_mac": "ff:ff:ff:ff:ff:ff",
    }


def test_ignores_frames_that_are_not_whole_vxlan_packets():
    dns = ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", 0x0800, ipv4("10.0.0.1", "10.0.0.0", 17, bytes(16)))
    fragment = echo("hosta", "hostb", 8)
    fragment = fragment[:20] + (185).to_bytes(2, "big") + fragment[22:]

    assert decode(echo("hosta", "hostb", 8)[:40]) is None
    assert decode(vxlan("10.254.0.11", "10.254.0.12", 10010, bytes(20), dport=4790)) is None
    assert decode(dns) is None
    assert decode(fragment) is None


def test_reads_pcap_in_either_byte_order():
    packets = [echo("hosta", "hostb", 8), arp_request("hostb", "hosta")]

    assert frames(pcap(packets, "<")) == packets
    assert frames(pcap(packets, ">")) == packets


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "shorter than its 24-byte header"),
        (b"\x0a\x0d\x0d\x0a" + bytes(28), "not a pcap file"),
        (pcap([], linktype=276), "not Ethernet"),
        (pcap([]) + bytes(15), "truncated packet header"),
        (pcap([echo("hosta", "hostb", 8)])[:-1], "truncated packet data"),
    ],
)
def test_rejects_unreadable_pcap(data, message):
    with pytest.raises(ValueError, match=message):
        frames(data)


@pytest.fixture
def fake_docker(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "docker"
    script.write_text(
        "#!/bin/sh\n"
        'printf "%s\\0" "$@" > "$FAKE_ARGS"\n'
        'printf "%s\\n" "$FAKE_BANNER" >&2\n'
        'read -r action && test "$action" = stats || exit 1\n'
        'received=0\n'
        'if test "$BUSY" = always || { test "$BUSY" = once && ! test -e "$FAKE_ARGS.first"; }; then received=2; fi\n'
        'touch "$FAKE_ARGS.first"\n'
        'printf "tcpdump: 0 packets captured, %s packets received by filter, %s packets dropped by kernel\\n" '
        '"$received" "$DROPS" >&2\n'
        'read -r action || exit 1\n'
        'printf "%s\\n" "$action" >> "$FAKE_ARGS.actions"\n'
        'cat "$FAKE_PCAP"\n'
        'printf "1 packet captured\\n%s packets received by filter\\n0 packets dropped by kernel\\n" "$((received + 1))" >&2\n'
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bin_dir}:" + os.environ["PATH"])
    monkeypatch.setenv("FAKE_ARGS", str(tmp_path / "args"))
    monkeypatch.setenv("FAKE_PCAP", str(tmp_path / "in.pcap"))
    monkeypatch.setenv("FAKE_BANNER", "tcpdump: listening on eth2, link-type EN10MB (Ethernet), snapshot length 256 bytes")
    monkeypatch.setenv("BUSY", "")
    monkeypatch.setenv("DROPS", "0")
    return tmp_path


@pytest.mark.parametrize(
    ("options", "bpf"),
    [
        ({}, ["udp", "port", "4789"]),
        ({"own_process_group": True}, ["udp", "port", "4789"]),
        ({"bpf": "ip and host 10.254.0.11 and host 10.254.0.12"}, ["ip", "and", "host", "10.254.0.11", "and", "host", "10.254.0.12"]),
    ],
    ids=["vxlan-default", "independent-reader", "underlay-filter"],
)
def test_capture_runs_a_bounded_tcpdump_and_returns_its_pcap(fake_docker, monkeypatch, options, bpf):
    data = pcap([echo("hosta", "hostb", 8)])
    (fake_docker / "in.pcap").write_bytes(data)

    capture = Capture("clab-efl-p0-t0-leaf1", "eth2", 4, **options)
    capture_group = os.getpgid(capture.proc.pid)
    out, log = capture.finish()

    assert (capture_group != os.getpgrp()) == options.get("own_process_group", False)
    assert capture.listening
    assert out == data
    assert capture_frames_and_status(capture.listening, out, log)[1]["complete"]
    args = (fake_docker / "args").read_text().split("\0")[:-1]
    assert args[:7] == ["exec", "-i", "clab-efl-p0-t0-leaf1", "timeout", "-s", "TERM", "4"]
    assert args[args.index("tcpdump"):] == [
        "tcpdump", "-i", "eth2", "-nn", "-U", "--immediate-mode", "-s", "256", "-w", "-", " ".join(bpf),
    ]


@pytest.mark.parametrize("busy,drops,ready,actions", [
    ("once", "0", True, ["stop", "timed"]),
    ("always", "0", False, ["stop", "stop"]),
    ("", "1", False, ["stop"]),
])
def test_fixed_capture_checks_startup_before_the_timed_window(fake_docker, monkeypatch, busy, drops, ready, actions):
    data = pcap([echo("hosta", "hostb", 8)])
    (fake_docker / "in.pcap").write_bytes(data)
    monkeypatch.setenv("BUSY", busy)
    monkeypatch.setenv("DROPS", drops)
    capture = Capture("worker", "eth2", 4, image="pinned")
    assert capture.listening is ready
    out, log = capture.finish()
    assert out == data and capture_frames_and_status(ready, out, log)[1]["complete"] is ready
    assert (fake_docker / "args.actions").read_text().splitlines() == actions
    assert (fake_docker / "args").read_text().split("\0")[:6] == ["run", "--rm", "-i", "--network", "container:worker", "pinned"]
    if busy:
        assert "startup" in log and "2 packets received by filter" in log
    if ready:
        modified = log.replace("0 packets received by filter", "3 packets received by filter")
        assert not capture_frames_and_status(True, out, modified)[1]["complete"]


def test_capture_reports_a_tcpdump_that_never_listened(fake_docker, monkeypatch):
    (fake_docker / "in.pcap").write_bytes(b"")
    monkeypatch.setenv("FAKE_BANNER", "tcpdump: eth9: No such device exists")

    capture = Capture("clab-efl-p0-t0-leaf1", "eth9", 4)

    assert not capture.listening
    assert capture.finish()[0] == b""


def evpn_route(prefix, origin, loc_prf=175, spines=("10.255.0.1", "10.255.0.2"), **fields):
    router_id, vtep, _ = LEAF[origin]
    label = {"vni": "10010"} if prefix.startswith("[2]") else {
        "pmsi": {"tunnelType": "Ingress Replication", "label": 10010, "id": vtep}
    }
    paths = [
        [
            {
                "aspath": {"string": "Local", "segments": [], "length": 0},
                "locPrf": loc_prf,
                "valid": True,
                "multipath": True,
                **({"bestpath": {"overall": True}} if index == 0 else {}),
                "extendedCommunity": {"string": "RT:65530:10010 ET:8"},
                "originatorId": router_id,
                **copy.deepcopy(label),
                "clusterList": {"list": [spine]},
                "nexthops": [{"ip": vtep, "afi": "ipv4", "accessible": True, "used": True}],
                "peer": {"peerId": spine, "routerId": spine, "type": "external"},
            }
        ]
        for index, spine in enumerate(spines)
    ]
    rd = f"{router_id}:10010"
    return {rd: {"rd": rd, prefix: {"prefix": prefix, "rd": rd, **fields, "paths": paths}, "numRoutes": 1}}


def healthy_overlay():
    responses = {}
    for node, peers in {
        "spine1": ("10.255.0.11", "10.255.0.12"),
        "spine2": ("10.255.0.11", "10.255.0.12"),
        "leaf1": ("10.255.0.1", "10.255.0.2"),
        "leaf2": ("10.255.0.1", "10.255.0.2"),
    }.items():
        responses[node, ("vtysh", "-c", "show bgp l2vpn evpn summary json")] = {
            "peers": {peer: {"remoteAs": 65530, "localAs": 65530, "state": "Established"} for peer in peers}
        }
    for leaf, remote in REMOTE.items():
        _, remote_vtep, remote_host = LEAF[remote]
        local_host = LEAF[leaf][2]
        remote_mac, local_mac = HOST[remote_host][1], HOST[local_host][1]
        type3 = f"[3]:[0]:[32]:[{remote_vtep}]"
        type2 = f"[2]:[0]:[48]:[{remote_mac}]"
        responses[leaf, ("vtysh", "-c", "show bgp l2vpn evpn route detail type 3 json")] = {
            **evpn_route(type3, remote, routeType=3, ip=remote_vtep),
            "numPrefix": 2,
            "numPaths": 3,
        }
        responses[leaf, ("vtysh", "-c", "show bgp l2vpn evpn route detail type 2 json")] = {
            **evpn_route(type2, remote, routeType=2, mac=remote_mac),
            "numPrefix": 2,
            "numPaths": 3,
        }
        responses[leaf, ("vtysh", "-c", "show evpn vni 10010 json")] = {
            "vni": 10010,
            "vxlanInterface": "vx0",
            "numRemoteVteps": 1,
            "remoteVteps": [{"ip": remote_vtep, "flood": "HER"}],
        }
        responses[leaf, ("vtysh", "-c", "show evpn mac vni 10010 json")] = {
            "numMacs": 2,
            "macs": {
                remote_mac: {"type": "remote", "remoteVtep": remote_vtep, "localSequence": 0, "isDuplicate": False},
                local_mac: {"type": "local", "intf": "eth3", "vlan": 10},
            },
        }
        responses[leaf, ("bridge", "-j", "fdb", "show")] = [
            {"mac": "33:33:00:00:00:01", "ifname": "br0", "flags": ["self"], "state": "permanent"},
            {"mac": remote_mac, "ifname": "vx0", "vlan": 10, "flags": ["extern_learn"], "master": "br0", "state": ""},
            {"mac": remote_mac, "ifname": "vx0", "dst": remote_vtep, "src_vni": 10010, "flags": ["self", "extern_learn"]},
            {"mac": "00:00:00:00:00:00", "ifname": "vx0", "dst": remote_vtep, "src_vni": 10010, "flags": ["self"]},
            {"mac": local_mac, "ifname": "eth3", "vlan": 10, "flags": [], "master": "br0", "state": ""},
        ]
    for src, dst in (("hosta", "hostb"), ("hostb", "hosta")):
        source, target = HOST[src][0], HOST[dst][0]
        responses[src, (*PING_ARGS, source, target)] = (
            f"PING {target} ({target}) from {source} : 56(84) bytes of data.\n\n"
            f"--- {target} ping statistics ---\n4 packets transmitted, 3 received, 25% packet loss, time 610ms\n"
        )
    return responses


HEALTHY_TRAFFIC = {
    "eth1": [arp_request("hosta", "hostb"), echo("hosta", "hostb", 8), echo("hosta", "hostb", 0)],
    "eth2": [echo("hostb", "hosta", 0), echo("hostb", "hosta", 8)],
}


class FakeRun:
    def __init__(self, path, responses, manifest=PHASE0):
        self.path, self.responses, self.manifest = path, responses, manifest

    def container(self, node):
        return f"clab-{self.manifest['name']}-{node}"

    def exec(self, node, *argv, timeout=10):
        if (node, argv) not in self.responses:
            raise RuntimeError(f"{node}: unexpected command {argv}")
        reply = self.responses[node, argv]
        return reply if isinstance(reply, str) else json.dumps(reply)


@pytest.fixture
def wire(monkeypatch):
    traffic = copy.deepcopy(HEALTHY_TRAFFIC)
    deaf = set()

    class FakeCapture:
        def __init__(self, container, iface, seconds):
            assert container == "clab-efl-p0-t0-leaf1" and seconds == verify_overlay.CAPTURE_SECONDS
            self.iface, self.listening = iface, iface not in deaf

        def finish(self):
            if not self.listening:
                return b"", f"tcpdump: {self.iface}: No such device exists\n"
            packets = traffic.get(self.iface, [])
            log = (
                f"tcpdump: listening on {self.iface}, link-type EN10MB\n{len(packets)} packets captured\n"
                f"{len(packets)} packets received by filter\n0 packets dropped by kernel\n"
            )
            return pcap(packets), log

    monkeypatch.setattr(verify_overlay, "Capture", FakeCapture)
    return traffic, deaf


def overlay_checks(tmp_path, responses):
    return verify_overlay.checks(Session(FakeRun(tmp_path, responses), 0))


def failed(checks):
    return sorted((check["id"], check["node"]) for check in checks if not check["passed"])


def test_healthy_overlay_passes_in_route_then_traffic_order(tmp_path, wire):
    checks = overlay_checks(tmp_path, healthy_overlay())

    assert failed(checks) == []
    assert [(check["id"], check["node"]) for check in checks] == [
        ("overlay.evpn-sessions", "leaf1"),
        ("overlay.evpn-sessions", "leaf2"),
        ("overlay.evpn-sessions", "spine1"),
        ("overlay.evpn-sessions", "spine2"),
        ("overlay.type3-paths", "leaf1"),
        ("overlay.type3-paths", "leaf2"),
        ("overlay.flood-list", "leaf1"),
        ("overlay.flood-list", "leaf2"),
        ("overlay.vxlan-capture", "leaf1"),
        ("overlay.host-ping", "hosta"),
        ("overlay.host-ping", "hostb"),
        ("overlay.type2-paths", "leaf1"),
        ("overlay.remote-mac", "leaf1"),
        ("overlay.type2-paths", "leaf2"),
        ("overlay.remote-mac", "leaf2"),
    ]


def test_reflected_paths_carry_origin_rt_rd_and_reflector_evidence(tmp_path, wire):
    check = {(c["id"], c["node"]): c for c in overlay_checks(tmp_path, healthy_overlay())}["overlay.type3-paths", "leaf2"]

    assert check["expected"]["rd"] == "10.255.0.11:10010"
    assert check["expected"]["prefix"] == "[3]:[0]:[32]:[10.254.0.11]"
    assert [
        (path["peer"], path["nexthop"], path["rts"], path["originator"], path["clusters"], path["locPrf"])
        for path in check["observed"]["paths"]
    ] == [
        ("10.255.0.1", "10.254.0.11", ["65530:10010"], "10.255.0.11", ["10.255.0.1"], 175),
        ("10.255.0.2", "10.254.0.11", ["65530:10010"], "10.255.0.11", ["10.255.0.2"], 175),
    ]


def test_reflection_needs_both_spines_local_preference_and_the_origin_rd(tmp_path, wire):
    responses = healthy_overlay()
    type3 = "[3]:[0]:[32]:[10.254.0.11]"
    responses["leaf2", ("vtysh", "-c", "show bgp l2vpn evpn route detail type 3 json")] = evpn_route(
        type3, "leaf1", spines=("10.255.0.1",)
    )
    type2 = "[2]:[0]:[48]:[02:00:00:00:10:12]"
    responses["leaf1", ("vtysh", "-c", "show bgp l2vpn evpn route detail type 2 json")] = evpn_route(
        type2, "leaf2", loc_prf=100
    )
    auto_rd = evpn_route(type2.replace("10:12", "10:11"), "leaf1")
    responses["leaf2", ("vtysh", "-c", "show bgp l2vpn evpn route detail type 2 json")] = {
        "10.255.0.11:2": auto_rd["10.255.0.11:10010"]
    }

    checks = {(c["id"], c["node"]): c for c in overlay_checks(tmp_path, responses)}

    assert failed(checks.values()) == [
        ("overlay.type2-paths", "leaf1"),
        ("overlay.type2-paths", "leaf2"),
        ("overlay.type3-paths", "leaf2"),
    ]
    assert [path["peer"] for path in checks["overlay.type3-paths", "leaf2"]["observed"]["paths"]] == ["10.255.0.1"]
    assert {path["locPrf"] for path in checks["overlay.type2-paths", "leaf1"]["observed"]["paths"]} == {100}
    assert checks["overlay.type2-paths", "leaf2"]["observed"] == {"rds": ["10.255.0.11:2"], "prefixes": [], "paths": []}


@pytest.mark.parametrize(("node", "own_asn"), [("spine1", 65000), ("leaf1", 65101)])
def test_an_evpn_session_fails_on_the_end_that_ignores_local_as(tmp_path, wire, node, own_asn):
    responses = healthy_overlay()
    peers = responses[node, ("vtysh", "-c", "show bgp l2vpn evpn summary json")]["peers"]
    next(iter(peers.values()))["localAs"] = own_asn

    assert failed(overlay_checks(tmp_path, responses)) == [("overlay.evpn-sessions", node)]


def leaf1_paths(responses, route_type):
    table = responses["leaf2", ("vtysh", "-c", f"show bgp l2vpn evpn route detail type {route_type} json")]
    [route] = [route for prefix, route in table["10.255.0.11:10010"].items() if prefix.startswith("[")]
    return [path for group in route["paths"] for path in group]


@pytest.mark.parametrize(
    "change",
    [
        lambda path: path["extendedCommunity"].update(string="RT:65530:10010"),
        lambda path: path.pop("extendedCommunity"),
        lambda path: path["nexthops"][0].update(accessible=False),
        lambda path: path["nexthops"][0].pop("accessible"),
        lambda path: path["nexthops"].append({**path["nexthops"][0], "ip": "10.254.0.99"}),
        lambda path: path["nexthops"].clear(),
    ],
    ids=["no-vxlan-encapsulation", "no-extended-community", "inaccessible", "unknown-access", "two-nexthops", "no-nexthop"],
)
def test_a_reflected_path_needs_vxlan_encapsulation_and_one_accessible_nexthop(tmp_path, wire, change):
    responses = healthy_overlay()
    for route_type in (2, 3):
        change(leaf1_paths(responses, route_type)[1])

    checks = {(c["id"], c["node"]): c for c in overlay_checks(tmp_path, responses)}

    assert failed(checks.values()) == [("overlay.type2-paths", "leaf2"), ("overlay.type3-paths", "leaf2")]
    for check_id in ("overlay.type2-paths", "overlay.type3-paths"):
        check = checks[check_id, "leaf2"]
        assert check["observed"] is None and check["error"].startswith("ValueError: ") and "10.255.0.2" in check["error"]


def test_a_reflected_path_may_carry_more_extended_communities_and_pmsi_fields(tmp_path, wire):
    responses = healthy_overlay()
    for path in leaf1_paths(responses, 2):
        path["extendedCommunity"]["string"] = "RT:65530:10010 ET:8 MM:23"
    for path in leaf1_paths(responses, 3):
        path["pmsi"]["flags"] = 0

    assert failed(overlay_checks(tmp_path, responses)) == []


@pytest.mark.parametrize(
    ("route_type", "change"),
    [
        (2, lambda path: path.pop("vni")),
        (2, lambda path: path.update(vni="10011")),
        (2, lambda path: path.update(vni=10010)),
        (3, lambda path: path.pop("pmsi")),
        (3, lambda path: path["pmsi"].update(tunnelType="PIM-SSM")),
        (3, lambda path: path["pmsi"].update(label=10011)),
        (3, lambda path: path["pmsi"].update(label="10010")),
        (3, lambda path: path["pmsi"].update(label=10010.0)),
        (3, lambda path: path["pmsi"].pop("label")),
        (3, lambda path: path.update(pmsi="Ingress Replication")),
        (3, lambda path: path["pmsi"].update(id="10.254.0.12")),
    ],
    ids=["no-vni", "wrong-vni", "integer-vni", "no-pmsi", "not-ingress-replication", "wrong-label", "text-label",
         "float-label", "no-label", "pmsi-not-an-object", "wrong-originating-vtep"],
)
def test_a_reflected_path_must_advertise_the_vni_it_carries(tmp_path, wire, route_type, change):
    responses = healthy_overlay()
    change(leaf1_paths(responses, route_type)[1])

    check = {(c["id"], c["node"]): c for c in overlay_checks(tmp_path, responses)}[f"overlay.type{route_type}-paths", "leaf2"]

    assert failed([check]) == [(f"overlay.type{route_type}-paths", "leaf2")]
    assert check["observed"] is None and check["error"].startswith("ValueError: path from 10.255.0.2 advertises ")


def fdb_entry(responses, leaf, mac, with_dst):
    return next(
        entry
        for entry in responses[leaf, ("bridge", "-j", "fdb", "show")]
        if entry["mac"] == mac and ("dst" in entry) == with_dst
    )


def test_flood_and_remote_mac_entries_match_the_rendered_svd_exactly(tmp_path, wire):
    checks = {(c["id"], c["node"]): c for c in overlay_checks(tmp_path, healthy_overlay())}

    assert checks["overlay.flood-list", "leaf1"]["observed"]["fdb"] == [
        {"ifname": "vx0", "dst": "10.254.0.12", "src_vni": 10010, "vlan": None, "master": None, "extern_learn": False}
    ]
    assert checks["overlay.remote-mac", "leaf2"]["observed"]["fdb"] == [
        {"ifname": "vx0", "dst": "10.254.0.11", "src_vni": 10010, "vlan": None, "master": None, "extern_learn": True},
        {"ifname": "vx0", "dst": None, "src_vni": None, "vlan": 10, "master": "br0", "extern_learn": True},
    ]


@pytest.mark.parametrize(
    ("leaf", "mac", "with_dst", "change", "check_id"),
    [
        ("leaf1", "00:00:00:00:00:00", True, lambda e: e.pop("src_vni"), "overlay.flood-list"),
        ("leaf1", "00:00:00:00:00:00", True, lambda e: e.update(ifname="vxlan10010"), "overlay.flood-list"),
        ("leaf2", "02:00:00:00:10:11", True, lambda e: e.update(flags=["self"]), "overlay.remote-mac"),
        ("leaf2", "02:00:00:00:10:11", True, lambda e: e.pop("src_vni"), "overlay.remote-mac"),
        ("leaf2", "02:00:00:00:10:11", False, lambda e: e.update(master="br1"), "overlay.remote-mac"),
    ],
    ids=["flood-no-src-vni", "flood-wrong-device", "mac-not-extern-learn", "mac-no-src-vni", "mac-wrong-bridge"],
)
def test_fdb_evidence_without_fallbacks(tmp_path, wire, leaf, mac, with_dst, change, check_id):
    responses = healthy_overlay()
    change(fdb_entry(responses, leaf, mac, with_dst))

    assert failed(overlay_checks(tmp_path, responses)) == [(check_id, leaf)]


def test_zebra_must_agree_with_the_kernel(tmp_path, wire):
    responses = healthy_overlay()
    responses["leaf1", ("vtysh", "-c", "show evpn vni 10010 json")]["remoteVteps"] = []
    responses["leaf2", ("vtysh", "-c", "show evpn mac vni 10010 json")]["macs"]["02:00:00:00:10:11"] = {
        "type": "local",
        "intf": "vx0",
    }

    checks = {(c["id"], c["node"]): c for c in overlay_checks(tmp_path, responses)}

    assert failed(checks.values()) == [("overlay.flood-list", "leaf1"), ("overlay.remote-mac", "leaf2")]
    assert checks["overlay.remote-mac", "leaf2"]["observed"]["zebra"] == {
        "type": "local", "remoteVtep": None, "isDuplicate": None
    }


@pytest.mark.parametrize(
    "change",
    [
        lambda entry: entry.pop("isDuplicate"),
        lambda entry: entry.update(isDuplicate=True),
        lambda entry: entry.update(isDuplicate=0),
    ],
    ids=["unreported", "duplicate", "numeric"],
)
def test_a_remote_mac_must_be_reported_as_not_duplicate(tmp_path, wire, change):
    responses = healthy_overlay()
    change(responses["leaf2", ("vtysh", "-c", "show evpn mac vni 10010 json")]["macs"]["02:00:00:00:10:11"])

    checks = {(c["id"], c["node"]): c for c in overlay_checks(tmp_path, responses)}

    assert failed(checks.values()) == [("overlay.remote-mac", "leaf2")]
    assert checks["overlay.remote-mac", "leaf2"]["expected"]["zebra"]["isDuplicate"] is False


def test_capture_decodes_both_uplinks_and_keeps_the_pcaps(tmp_path, wire):
    check = {(c["id"], c["node"]): c for c in overlay_checks(tmp_path, healthy_overlay())}["overlay.vxlan-capture", "leaf1"]

    assert check["passed"]
    assert check["observed"]["listening"] == {"eth1": True, "eth2": True}
    assert check["observed"]["vxlan_packets"] == {"eth1": 3, "eth2": 2}
    assert check["observed"]["matched_echoes"] == {"hosta": [[1, 1]], "hostb": [[1, 1]]}
    assert [ping["received"] for ping in check["observed"]["pings"]] == [3, 3]
    pcaps = {path.rsplit("/", 1)[1]: path for path in check["evidence"].split() if path.endswith(".pcap")}
    assert sorted(pcaps) == ["vxlan-eth1.pcap", "vxlan-eth2.pcap"]
    assert frames((tmp_path / pcaps["vxlan-eth1.pcap"]).read_bytes()) == HEALTHY_TRAFFIC["eth1"]


@pytest.mark.parametrize("fields", [{"identifier": 13}, {"sequence": 13}, {"vlan": 10}])
def test_reply_must_match_the_untagged_request_across_links(tmp_path, wire, fields):
    traffic, _ = wire
    traffic["eth2"][0] = echo("hostb", "hosta", 0, **fields)
    assert failed(overlay_checks(tmp_path, healthy_overlay())) == [("overlay.vxlan-capture", "leaf1")]


def test_capture_must_include_all_reported_records(tmp_path, wire, monkeypatch):
    finish = verify_overlay.Capture.finish

    def missing_record(capture):
        data, log = finish(capture)
        return data, log.replace("3 packets captured", "4 packets captured")

    monkeypatch.setattr(verify_overlay.Capture, "finish", missing_record)
    assert failed(overlay_checks(tmp_path, healthy_overlay())) == [("overlay.vxlan-capture", "leaf1")]


@pytest.mark.parametrize("fault", ["no-replies", "deaf-uplink", "wrong-vni"])
def test_capture_fails_without_both_directions_on_listening_uplinks(tmp_path, wire, fault):
    traffic, deaf = wire
    if fault == "no-replies":
        traffic["eth2"] = []
    elif fault == "deaf-uplink":
        deaf.add("eth2")
    else:
        traffic["eth1"] = [frame[:46] + (10011).to_bytes(3, "big") + frame[49:] for frame in traffic["eth1"]]

    checks = overlay_checks(tmp_path, healthy_overlay())

    assert failed(checks) == [("overlay.vxlan-capture", "leaf1")]


def test_verify_runs_overlay_checks_for_phase0(tmp_path, wire):
    checks = verify(FakeRun(tmp_path, healthy_overlay()), timeout=0)
    ids = {check["id"] for check in checks}

    assert {"underlay.bgp-sessions", "overlay.type3-paths", "overlay.vxlan-capture"} <= ids
    assert "underlay.no-overlay" not in ids


def test_phase0_ignores_learn_and_never_loads_lab03_stages(tmp_path, wire, monkeypatch):
    def refuse(session):
        raise AssertionError("Phase 0 ran a Lab 03 stage")

    for module in ("scripts.verify_arp", "scripts.verify_svi"):
        monkeypatch.setitem(sys.modules, module, types.SimpleNamespace(checks=refuse))

    ids = [check["id"] for check in verify(FakeRun(tmp_path, healthy_overlay()), timeout=0, learn=True)]

    assert "overlay.vxlan-capture" in ids
    assert not [check_id for check_id in ids if check_id.startswith(("l2.", "arp.", "svi."))]


@pytest.mark.parametrize("listed", [{}, {"remoteVteps": []}])
def test_flood_list_reads_a_zebra_vni_without_remote_vteps(tmp_path, wire, listed):
    responses = healthy_overlay()
    zebra = responses["leaf1", ("vtysh", "-c", "show evpn vni 10010 json")]
    del zebra["remoteVteps"]
    zebra.update(numRemoteVteps=0, **listed)
    responses["leaf2", ("vtysh", "-c", "show evpn vni 10010 json")].pop("remoteVteps")

    checks = {(c["id"], c["node"]): c for c in overlay_checks(tmp_path, responses)}

    assert checks["overlay.flood-list", "leaf1"]["observed"]["zebra"] == []
    assert checks["overlay.flood-list", "leaf2"]["error"] == "KeyError: 'remoteVteps'"
    assert failed(checks.values()) == [("overlay.flood-list", "leaf1"), ("overlay.flood-list", "leaf2")]


@pytest.mark.parametrize(
    "fields",
    [
        {"numRemoteVteps": 0},
        {"numRemoteVteps": 2},
        {"numRemoteVteps": True},
        {"numRemoteVteps": 1.0},
        {"numRemoteVteps": "1"},
        {"numRemoteVteps": -1},
        {"numRemoteVteps": None},
        {"remoteVteps": {"ip": "10.254.0.12", "flood": "HER"}},
        {"remoteVteps": ["10.254.0.12"]},
        {"numRemoteVteps": 0, "remoteVteps": None},
    ],
    ids=["zero-with-vtep", "inflated", "boolean", "float", "string", "negative", "null", "object", "strings", "null-list"],
)
def test_flood_list_fails_closed_on_a_malformed_or_inconsistent_vtep_count(tmp_path, wire, fields):
    responses = healthy_overlay()
    responses["leaf1", ("vtysh", "-c", "show evpn vni 10010 json")].update(fields)

    checks = {(c["id"], c["node"]): c for c in overlay_checks(tmp_path, responses)}

    assert failed(checks.values()) == [("overlay.flood-list", "leaf1")]
    flood = checks["overlay.flood-list", "leaf1"]
    assert flood["observed"] is None and flood["error"].startswith("ValueError: ")


@pytest.mark.parametrize("overlay", ["ebgp", "mpls"])
def test_only_the_rendered_ibgp_overlay_is_verified(tmp_path, wire, overlay):
    with pytest.raises(ValueError, match=f"overlay model '{overlay}' is not verified"):
        verify_overlay.checks(Session(FakeRun(tmp_path, {}, {**PHASE0, "overlay": overlay}), 0))
