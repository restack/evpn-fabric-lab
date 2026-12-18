import copy
import json

import pytest
from test_verify_capture import A, B, DF, LEAF1, LEAF2, MF, SNAPLEN, echo, ether, ipv4, pcap, tunnel

from scripts import verify as verify_module
from scripts import verify_static
from scripts.verify import Session, verify
from scripts.verify_capture import frames

LAB02 = {
    "lab": "02-static-vxlan",
    "run_id": "t2",
    "name": "efl-l2-t2",
    "overlay": "static",
    "vni": 10010,
    "nodes": {
        "spine1": {"role": "spine", "asn": 65000, "router_id": "10.255.0.1", "vtep": None},
        "spine2": {"role": "spine", "asn": 65000, "router_id": "10.255.0.2", "vtep": None},
        "leaf1": {"role": "leaf", "asn": 65101, "router_id": "10.255.0.11", "vtep": LEAF1},
        "leaf2": {"role": "leaf", "asn": 65102, "router_id": "10.255.0.12", "vtep": LEAF2},
        "hosta": {"role": "host", **A},
        "hostb": {"role": "host", **B},
    },
    "links": [
        {"a": "spine1", "a_if": "eth1", "a_ip": "10.0.0.0", "b": "leaf1", "b_if": "eth1", "b_ip": "10.0.0.1", "mtu": 1600},
        {"a": "spine2", "a_if": "eth1", "a_ip": "10.0.0.2", "b": "leaf1", "b_if": "eth2", "b_ip": "10.0.0.3", "mtu": 1600},
        {"a": "spine1", "a_if": "eth2", "a_ip": "10.0.0.4", "b": "leaf2", "b_if": "eth1", "b_ip": "10.0.0.5", "mtu": 1600},
        {"a": "spine2", "a_if": "eth2", "a_ip": "10.0.0.6", "b": "leaf2", "b_if": "eth2", "b_ip": "10.0.0.7", "mtu": 1600},
        {"a": "leaf1", "a_if": "eth3", "a_ip": None, "b": "hosta", "b_if": "eth1", "b_ip": None, "mtu": 1500},
        {"a": "leaf2", "a_if": "eth3", "a_ip": None, "b": "hostb", "b_if": "eth1", "b_ip": None, "mtu": 1500},
    ],
    "static": {"bridge": "br10", "vxlan": "vxlan10010", "port": 4789, "df": "set"},
}
ZERO = "00:00:00:00:00:00"
UP = ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"]
LEAVES = {"leaf1": (LEAF1, LEAF2, A, "3e:b6:92:b1:cc:3d"), "leaf2": (LEAF2, LEAF1, B, "4e:d7:c5:e3:3b:21")}
FILTER = f"ip and host {LEAF1} and host {LEAF2}"
VXLAN_TYPE = ("ip", "-j", "-d", "link", "show", "type", "vxlan")
JUMBO = ("ping", "-n", "-c", "5", "-i", "0.2", "-w", "3", "-M", "do", "-s", "1472", "-I", A["ip"], B["ip"])


def vtysh(command):
    return ("vtysh", "-c", command)


def ping_output(src, dst, size, sent, received):
    return (
        f"PING {dst} ({dst}) from {src} : {size}({size + 28}) bytes of data.\n\n"
        f"--- {dst} ping statistics ---\n{sent} packets transmitted, {received} received, 0% packet loss, time 800ms\n"
    )


def port(name, learning):
    slave = {
        "state": "forwarding", "priority": 32, "cost": 2, "hairpin": False, "learning": learning, "flood": True,
        "forward_delay_timer": 9.87, "proxy_arp": False, "mcast_flood": True, "bcast_flood": True, "neigh_suppress": False,
    }
    return {
        "ifname": name, "flags": UP, "mtu": 1500, "master": "br10", "operstate": "UP",
        "linkinfo": {"info_kind": "veth", "info_slave_kind": "bridge", "info_slave_data": slave},
    }


def vxlan_link(local):
    data = {
        "id": 10010, "local": local, "port_range": {"low": 0, "high": 0}, "port": 4789, "ttl": 0, "df": "set",
        "ageing": 300, "reserved_bits": "0xf7ffffff000000ff", "external": False, "learning": False, "proxy": False,
        "rsc": False, "l2miss": False, "l3miss": False, "udp_csum": True, "localbypass": True,
    }
    return {
        **port("vxlan10010", False),
        "operstate": "UNKNOWN",
        "linkinfo": {
            "info_kind": "vxlan", "info_data": data,
            "info_slave_kind": "bridge", "info_slave_data": port("vxlan10010", False)["linkinfo"]["info_slave_data"],
        },
    }


def _kind(link):
    return link.get("linkinfo", {}).get("info_kind")


def healthy_static():
    responses = {}
    for node in ("spine1", "spine2", "leaf1", "leaf2"):
        responses[node, vtysh("show bgp l2vpn evpn summary json")] = {}
        responses[node, vtysh("show bgp l2vpn evpn route detail json")] = {"numPrefix": 0, "numPaths": 0}
    for spine in ("spine1", "spine2"):
        responses[spine, VXLAN_TYPE] = []
        responses[spine, ("ip", "-j", "link", "show")] = [{"ifname": dev, "flags": UP, "mtu": 1600} for dev in ("eth1", "eth2")]
    for host, src, dst in (("hosta", A, B), ("hostb", B, A)):
        responses[host, ("ip", "-j", "link", "show")] = [
            {"ifname": "lo", "flags": ["LOOPBACK", "UP", "LOWER_UP"], "mtu": 65536},
            {"ifname": "eth1", "flags": UP, "mtu": 1500, "address": src["mac"]},
        ]
        responses[host, ("ping", "-n", "-c", "3", "-i", "0.2", "-w", "3", "-I", src["ip"], dst["ip"])] = ping_output(
            src["ip"], dst["ip"], 56, 3, 3
        )
    responses["hosta", JUMBO] = ping_output(A["ip"], B["ip"], 1472, 5, 5)
    for leaf, (local, remote, host, own) in LEAVES.items():
        vxlan = vxlan_link(local)
        links = [
            {"ifname": "lo", "flags": ["LOOPBACK", "UP", "LOWER_UP"], "mtu": 65536},
            {"ifname": "br10", "flags": UP, "mtu": 1500, "operstate": "UP",
             "linkinfo": {"info_kind": "bridge", "info_data": {"stp_state": 0, "vlan_filtering": 0}}},
            vxlan,
            port("eth3", True),
            *({"ifname": dev, "flags": UP, "mtu": 1600, "linkinfo": {"info_kind": "veth"}} for dev in ("eth1", "eth2")),
        ]
        responses[leaf, ("ip", "-j", "-d", "link", "show")] = links
        responses[leaf, ("ip", "-j", "link", "show")] = links
        responses[leaf, VXLAN_TYPE] = lambda links=links: [link for link in links if _kind(link) == "vxlan"]
        responses[leaf, ("ip", "-j", "-d", "link", "show", "dev", "vxlan10010")] = [vxlan]
        responses[leaf, ("bridge", "-j", "fdb", "show")] = [
            {"mac": "33:33:00:00:00:01", "ifname": "br10", "flags": ["self"], "state": "permanent"},
            {"mac": own, "ifname": "vxlan10010", "vlan": 1, "flags": [], "master": "br10", "state": "permanent"},
            {"mac": own, "ifname": "vxlan10010", "flags": [], "master": "br10", "state": "permanent"},
            {"mac": ZERO, "ifname": "vxlan10010", "dst": remote, "flags": ["self"], "state": "permanent"},
            {"mac": host["mac"], "ifname": "eth3", "flags": [], "master": "br10", "state": ""},
            {"mac": "33:33:00:00:00:01", "ifname": "eth1", "flags": ["self"], "state": "permanent"},
        ]
    return responses


def snapped(frames):
    return [frame[:SNAPLEN] for frame in frames]


def nd(src_mac, outer_src, outer_dst, vni=10010):
    return tunnel(ether("33:33:00:00:00:16", src_mac, bytes(76), 0x86DD), outer_src, outer_dst, vni=vni)


def healthy_traffic():
    requests = [echo(A, B, seq=seq) for seq in range(1, 6)]
    replies = [echo(B, A, 0, seq=seq, flags=0) for seq in range(1, 6)]
    vtep_ping = ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", ipv4(LEAF1, LEAF2, 1, bytes(64), flags=DF))
    return {
        "eth3": snapped([frame for pair in zip(requests, replies, strict=True) for frame in pair]),
        "eth1": snapped([tunnel(frame) for frame in requests] + [nd(LEAVES["leaf1"][3], LEAF1, LEAF2), vtep_ping]),
        "eth2": snapped([tunnel(frame, LEAF2, LEAF1) for frame in replies]),
    }


class FakeRun:
    def __init__(self, path, responses, manifest=LAB02):
        self.path, self.responses, self.manifest, self.calls = path, responses, manifest, []

    def container(self, node):
        return f"clab-{self.manifest['name']}-{node}"

    def exec(self, node, *argv, timeout=10):
        self.calls.append((node, argv))
        if (node, argv) not in self.responses:
            raise RuntimeError(f"{node}: unexpected command {argv}")
        reply = self.responses[node, argv]
        reply = reply() if callable(reply) else reply
        return reply if isinstance(reply, str) else json.dumps(reply)


def tcpdump_log(iface, captured, received=None, dropped=0):
    received = captured if received is None else received
    return (
        f"tcpdump: listening on {iface}, link-type EN10MB (Ethernet), snapshot length 256 bytes\n"
        f"{captured} packets captured\n{received} packets received by filter\n{dropped} packets dropped by kernel\n"
    )


@pytest.fixture
def wire(monkeypatch):
    state = {"traffic": healthy_traffic(), "deaf": set(), "logs": {}, "pcaps": {}, "filters": {}}

    class FakeCapture:
        def __init__(self, container, iface, seconds, *, bpf):
            assert container == "clab-efl-l2-t2-leaf1" and seconds == verify_static.CAPTURE_SECONDS
            state["filters"][iface] = bpf
            self.iface, self.listening = iface, iface not in state["deaf"]

        def finish(self):
            if not self.listening:
                return b"", f"tcpdump: {self.iface}: No such device exists\n"
            packets = state["traffic"].get(self.iface, [])
            data = state["pcaps"].get(self.iface, pcap(packets))
            return data, state["logs"].get(self.iface, tcpdump_log(self.iface, len(packets)))

    monkeypatch.setattr(verify_static, "Capture", FakeCapture)
    return state


def static_checks(tmp_path, responses):
    run = FakeRun(tmp_path, responses)
    return run, verify_static.checks(Session(run, 0))


def failed(checks):
    return sorted((check["id"], check["node"]) for check in checks if not check["passed"])


def by_key(checks):
    return {(check["id"], check["node"]): check for check in checks}


def test_healthy_static_vxlan_checks_state_then_traffic_then_state_again(tmp_path, wire):
    _, checks = static_checks(tmp_path, healthy_static())

    assert failed(checks) == []
    assert [(check["id"], check["node"]) for check in checks] == [
        ("static.no-evpn", "leaf1"),
        ("static.no-evpn", "leaf2"),
        ("static.no-evpn", "spine1"),
        ("static.no-evpn", "spine2"),
        ("static.vxlan-inventory", "leaf1"),
        ("static.vxlan-inventory", "leaf2"),
        ("static.vxlan-inventory", "spine1"),
        ("static.vxlan-inventory", "spine2"),
        ("static.link-mtu", "hosta"),
        ("static.link-mtu", "hostb"),
        ("static.link-mtu", "leaf1"),
        ("static.link-mtu", "leaf2"),
        ("static.link-mtu", "spine1"),
        ("static.link-mtu", "spine2"),
        ("static.bridge", "leaf1"),
        ("static.vxlan-device", "leaf1"),
        ("static.bridge", "leaf2"),
        ("static.vxlan-device", "leaf2"),
        ("static.fdb-before-traffic", "leaf1"),
        ("static.fdb-before-traffic", "leaf2"),
        ("static.vxlan-capture", "leaf1"),
        ("static.host-ping", "hosta"),
        ("static.host-ping", "hostb"),
        ("static.fdb-after-traffic", "leaf1"),
        ("static.fdb-after-traffic", "leaf2"),
    ]


def test_capture_pairs_five_full_size_echoes_across_either_uplink(tmp_path, wire):
    run, checks = static_checks(tmp_path, healthy_static())
    check = by_key(checks)["static.vxlan-capture", "leaf1"]

    assert wire["filters"] == {"eth3": "arp or icmp", "eth1": FILTER, "eth2": FILTER}
    assert ("hosta", JUMBO) in run.calls
    assert check["expected"]["request"] == {
        "inner_src_mac": A["mac"], "inner_dst_mac": B["mac"], "inner_vlan": None, "kind": "icmp-echo-request",
        "inner_src": A["ip"], "inner_dst": B["ip"], "inner_len": 1500, "inner_df": True,
        "outer_len": 1550, "outer_df": True, "fragmented": False, "proto": 17, "dport": 4789, "vni": 10010,
        "outer_src": LEAF1, "outer_dst": LEAF2,
    }
    observed = check["observed"]
    assert observed["echo_id"] == 9881
    assert observed["paired"] == [1, 2, 3, 4, 5]
    assert observed["echoes"] == {
        "eth3": {"request": [1, 2, 3, 4, 5], "reply": [1, 2, 3, 4, 5]},
        "eth1": {"request": [1, 2, 3, 4, 5], "reply": []},
        "eth2": {"request": [], "reply": [1, 2, 3, 4, 5]},
    }
    assert observed["vnis"] == [10010]
    assert observed["ping"] == {"src": A["ip"], "dst": B["ip"], "size": 1472, "transmitted": 5, "received": 5}
    assert {status["complete"] for status in observed["captures"].values()} == {True}
    names = sorted(path.split("/", 2)[2] for path in check["evidence"].split())
    assert names == [
        "hosta/static.vxlan-capture/ping-n-c-5-i-0.2-w-3-M-do-s-1472-I-192.168.10.11-192.168.10.12.txt",
        *(f"leaf1/static.vxlan-capture/{name}" for name in ("decoded.json", "eth1.log", "eth1.pcap", "eth2.log", "eth2.pcap", "eth3.log", "eth3.pcap")),
    ]
    assert frames((tmp_path / check["evidence"].split()[1]).read_bytes()) == wire["traffic"]["eth3"]
    assert check["attempts"] == 1


def replace(state, iface, index, frame):
    state["traffic"][iface][index] = frame[:SNAPLEN]


CAPTURE_FAULTS = {
    "access-not-listening": lambda s: s["deaf"].add("eth3"),
    "uplink-dropped-a-packet": lambda s: s["logs"].update(eth2=tcpdump_log("eth2", 5, dropped=1)),
    "uplink-left-packets-unread": lambda s: s["logs"].update(eth2=tcpdump_log("eth2", 5, received=7)),
    "uplink-pcap-cut": lambda s: s["pcaps"].update(eth1=pcap(s["traffic"]["eth1"])[:-3]),
    "missing-reply": lambda s: s["traffic"]["eth2"].pop(2),
    "reply-on-both-uplinks": lambda s: s["traffic"]["eth1"].append(s["traffic"]["eth2"][1]),
    "reply-with-another-vni": lambda s: replace(s, "eth2", 3, tunnel(echo(B, A, 0, seq=4, flags=0), LEAF2, LEAF1, vni=10011)),
    "unrelated-frame-with-another-vni": lambda s: s["traffic"]["eth2"].append(nd(B["mac"], LEAF2, LEAF1, 10011)[:SNAPLEN]),
    "outer-fragment": lambda s: s["traffic"]["eth1"].append(
        ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", ipv4(LEAF1, LEAF2, 17, bytes(64), flags=185))
    ),
    "first-outer-fragment": lambda s: replace(s, "eth1", 0, tunnel(echo(A, B, seq=1), flags=MF)),
    "outer-without-df": lambda s: replace(s, "eth1", 1, tunnel(echo(A, B, seq=2), flags=0)),
    "request-without-df": lambda s: replace(s, "eth3", 0, echo(A, B, seq=1, flags=0)),
    "wrong-inner-mac": lambda s: replace(s, "eth1", 2, tunnel(echo(A, {**B, "mac": "02:00:00:00:10:13"}, seq=3))),
    "outer-endpoints-swapped": lambda s: replace(s, "eth2", 0, tunnel(echo(B, A, 0, seq=1, flags=0))),
    "small-echoes": lambda s: s["traffic"].update(
        eth3=snapped([echo(A, B, seq=n, size=56) for n in range(1, 6)] + [echo(B, A, 0, seq=n, size=56) for n in range(1, 6)])
    ),
    "two-echo-ids": lambda s: s["traffic"]["eth3"].append(echo(A, B, seq=1)[:38] + b"\xff\xff" + echo(A, B, seq=1)[40:SNAPLEN]),
    "stray-copy-with-wrong-mac": lambda s: s["traffic"]["eth2"].append(
        tunnel(echo(A, {**B, "mac": "02:00:00:00:10:13"}, seq=5))[:SNAPLEN]
    ),
    "malformed-uplink-frame": lambda s: s["traffic"]["eth1"].append(bytes(10)),
}


@pytest.mark.parametrize("fault", CAPTURE_FAULTS)
def test_capture_fails_closed(tmp_path, wire, fault):
    CAPTURE_FAULTS[fault](wire)
    run, checks = static_checks(tmp_path, healthy_static())

    assert failed(checks) == [("static.vxlan-capture", "leaf1")]
    if fault == "access-not-listening":
        assert ("hosta", JUMBO) not in run.calls
        assert by_key(checks)["static.vxlan-capture", "leaf1"]["observed"]["ping"] == {
            "error": "a capture was not listening, so no echo was sent"
        }


def test_capture_reports_which_field_broke_the_pairing(tmp_path, wire):
    CAPTURE_FAULTS["reply-with-another-vni"](wire)
    CAPTURE_FAULTS["outer-fragment"](wire)
    observed = by_key(static_checks(tmp_path, healthy_static())[1])["static.vxlan-capture", "leaf1"]["observed"]

    assert observed["mismatched"] == [{"iface": "eth2", "leg": "reply", "seq": 4, "fields": ["vni"]}]
    assert observed["paired"] == [1, 2, 3, 5]
    assert observed["vnis"] == [10010, 10011]
    assert observed["fragments"] == [{"iface": "eth1", "outer_src": LEAF1, "outer_dst": LEAF2, "outer_len": 84}]


def test_failed_full_size_ping_is_recorded_without_losing_the_captures(tmp_path, wire):
    responses = healthy_static()
    del responses["hosta", JUMBO]

    check = by_key(static_checks(tmp_path, responses)[1])["static.vxlan-capture", "leaf1"]

    assert not check["passed"]
    assert "unexpected command" in check["observed"]["ping"]["error"]
    assert check["observed"]["paired"] == [1, 2, 3, 4, 5]


def leaf_link(responses, leaf, name):
    return next(link for link in responses[leaf, ("ip", "-j", "-d", "link", "show")] if link["ifname"] == name)


VXLAN_FAULTS = {
    "learning": lambda link, data: data.update(learning=True),
    "external": lambda link, data: data.update(external=True),
    "vnifilter": lambda link, data: data.update(vnifilter=True),
    "other-vni": lambda link, data: data.update(id=10011),
    "df-unset": lambda link, data: data.update(df="unset"),
    "df-absent": lambda link, data: data.pop("df"),
    "other-local": lambda link, data: data.update(local="10.254.0.13"),
    "other-port": lambda link, data: data.update(port=8472),
    "remote-attribute": lambda link, data: data.update(remote=LEAF2),
    "proxy": lambda link, data: data.update(proxy=True),
    "proxy-absent": lambda link, data: data.pop("proxy"),
    "mtu-1450": lambda link, data: link.update(mtu=1450),
    "down": lambda link, data: link.update(flags=["BROADCAST", "MULTICAST"]),
}


@pytest.mark.parametrize("fault", VXLAN_FAULTS)
def test_vxlan_device_must_match_the_fixed_vni_settings(tmp_path, wire, fault):
    responses = healthy_static()
    link = responses["leaf1", ("ip", "-j", "-d", "link", "show", "dev", "vxlan10010")][0]
    VXLAN_FAULTS[fault](link, link["linkinfo"]["info_data"])

    found = failed(static_checks(tmp_path, responses)[1])

    assert ("static.vxlan-device", "leaf1") in found
    assert {check_id for check_id, _ in found} <= {"static.vxlan-device", "static.bridge", "static.link-mtu"}


BRIDGE_FAULTS = {
    "vlan-filtering": lambda r: leaf_link(r, "leaf2", "br10")["linkinfo"]["info_data"].update(vlan_filtering=1),
    "tunnel-port-learning": lambda r: leaf_link(r, "leaf2", "vxlan10010")["linkinfo"]["info_slave_data"].update(learning=True),
    "access-port-not-learning": lambda r: leaf_link(r, "leaf2", "eth3")["linkinfo"]["info_slave_data"].update(learning=False),
    "tunnel-port-disabled": lambda r: leaf_link(r, "leaf2", "vxlan10010")["linkinfo"]["info_slave_data"].update(state="disabled"),
    "tunnel-port-not-flooding": lambda r: leaf_link(r, "leaf2", "vxlan10010")["linkinfo"]["info_slave_data"].update(flood=False),
    "tunnel-port-not-flooding-broadcast": lambda r: leaf_link(r, "leaf2", "vxlan10010")["linkinfo"]["info_slave_data"].update(
        bcast_flood=False
    ),
    "tunnel-port-broadcast-flood-absent": lambda r: leaf_link(r, "leaf2", "vxlan10010")["linkinfo"]["info_slave_data"].pop(
        "bcast_flood"
    ),
    "access-port-not-flooding": lambda r: leaf_link(r, "leaf2", "eth3")["linkinfo"]["info_slave_data"].update(flood=False),
    "access-port-not-flooding-broadcast": lambda r: leaf_link(r, "leaf2", "eth3")["linkinfo"]["info_slave_data"].update(
        bcast_flood=False
    ),
    "access-port-flood-absent": lambda r: leaf_link(r, "leaf2", "eth3")["linkinfo"]["info_slave_data"].pop("flood"),
    "uplink-enslaved": lambda r: leaf_link(r, "leaf2", "eth1").update(master="br10"),
    "bridge-missing": lambda r: leaf_link(r, "leaf2", "br10").update(ifname="br0"),
}


@pytest.mark.parametrize("fault", BRIDGE_FAULTS)
def test_bridge_has_exactly_the_access_and_tunnel_ports(tmp_path, wire, fault):
    responses = healthy_static()
    BRIDGE_FAULTS[fault](responses)

    assert failed(static_checks(tmp_path, responses)[1]) == [("static.bridge", "leaf2")]


def test_bridge_ports_report_their_flooding(tmp_path, wire):
    responses = healthy_static()
    BRIDGE_FAULTS["tunnel-port-not-flooding-broadcast"](responses)

    check = by_key(static_checks(tmp_path, responses)[1])["static.bridge", "leaf2"]

    assert check["expected"]["ports"]["vxlan10010"] == {
        "learning": False, "flood": True, "bcast_flood": True, "state": "forwarding", "mtu": 1500
    }
    assert check["observed"]["ports"] == {
        "eth3": {"learning": True, "flood": True, "bcast_flood": True, "state": "forwarding", "mtu": 1500},
        "vxlan10010": {"learning": False, "flood": True, "bcast_flood": False, "state": "forwarding", "mtu": 1500},
    }


UNASSERTED_NOISE = {
    "port-timers-and-cost": lambda r: leaf_link(r, "leaf2", "eth3")["linkinfo"]["info_slave_data"].update(
        cost=100, forward_delay_timer=0.0, hold_timer=0.21
    ),
    "bridge-counters": lambda r: leaf_link(r, "leaf2", "br10")["linkinfo"]["info_data"].update(gc_timer=12.5, fdb_n_learned=2),
    "vxlan-ageing": lambda r: leaf_link(r, "leaf2", "vxlan10010")["linkinfo"]["info_data"].update(ageing=600, rsc=True),
    "vxlan-promiscuous": lambda r: leaf_link(r, "leaf2", "vxlan10010").update(promiscuity=1, allmulti=1),
}


@pytest.mark.parametrize("noise", UNASSERTED_NOISE)
def test_unasserted_link_fields_do_not_fail_the_state_checks(tmp_path, wire, noise):
    responses = healthy_static()
    UNASSERTED_NOISE[noise](responses)

    assert failed(static_checks(tmp_path, responses)[1]) == []


def stray_vxlan(vni, local, flags):
    data = {"id": vni, "local": local, "port": 4789, "df": "set", "external": False, "learning": False, "proxy": False}
    return {"ifname": f"vxlan{vni}", "flags": flags, "mtu": 1500, "operstate": "DOWN", "linkinfo": {"info_kind": "vxlan", "info_data": data}}


INVENTORY_FAULTS = {
    "detached-other-vni-up": ("leaf2", lambda r: leaf_links(r, "leaf2").append(stray_vxlan(10011, LEAF2, UP))),
    "detached-other-vni-down": ("leaf2", lambda r: leaf_links(r, "leaf2").append(stray_vxlan(10011, LEAF2, ["BROADCAST", "MULTICAST"]))),
    "spine-with-vxlan": ("spine1", lambda r: r.update({("spine1", VXLAN_TYPE): [stray_vxlan(10010, "10.255.0.1", UP)]})),
}


def leaf_links(responses, leaf):
    return responses[leaf, ("ip", "-j", "-d", "link", "show")]


@pytest.mark.parametrize("fault", INVENTORY_FAULTS)
def test_routers_hold_only_the_manifest_vxlan_device(tmp_path, wire, fault):
    node, mutate = INVENTORY_FAULTS[fault]
    responses = healthy_static()
    mutate(responses)

    checks = static_checks(tmp_path, responses)[1]

    assert failed(checks) == [("static.vxlan-inventory", node)]
    check = by_key(checks)["static.vxlan-inventory", node]
    assert check["expected"] == {"vxlan": ["vxlan10010"] if node.startswith("leaf") else []}
    assert check["observed"] == {"vxlan": ["vxlan10010", "vxlan10011"] if node.startswith("leaf") else ["vxlan10010"]}


def test_a_leaf_without_its_vxlan_device_fails_the_inventory(tmp_path, wire):
    responses = healthy_static()
    responses["leaf1", VXLAN_TYPE] = []

    check = by_key(static_checks(tmp_path, responses)[1])["static.vxlan-inventory", "leaf1"]

    assert not check["passed"]
    assert check["observed"] == {"vxlan": []}


def test_a_detached_manifest_device_fails_the_bridge_but_not_the_inventory(tmp_path, wire):
    responses = healthy_static()
    leaf_link(responses, "leaf1", "vxlan10010").pop("master")

    assert failed(static_checks(tmp_path, responses)[1]) == [("static.bridge", "leaf1"), ("static.vxlan-device", "leaf1")]


def flood_entry(responses, leaf):
    return next(entry for entry in responses[leaf, ("bridge", "-j", "fdb", "show")] if entry["mac"] == ZERO)


FDB_FAULTS = {
    "no-flood-entry": lambda entries, entry: entries.remove(entry),
    "second-flood-entry": lambda entries, entry: entries.append({**entry, "dst": "10.254.0.13"}),
    "other-destination": lambda entries, entry: entry.update(dst="10.254.0.13"),
    "vni-override": lambda entries, entry: entry.update(vni=10011),
    "not-permanent": lambda entries, entry: entry.update(state="stale"),
    "remote-unicast-mapping": lambda entries, entry: entries.append({**entry, "mac": B["mac"]}),
    "static-remote-mac-on-bridge": lambda entries, entry: entries.append(
        {"mac": B["mac"], "ifname": "vxlan10010", "flags": [], "master": "br10", "state": "permanent"}
    ),
}


@pytest.mark.parametrize("fault", FDB_FAULTS)
def test_one_exact_static_flood_entry_before_and_after_traffic(tmp_path, wire, fault):
    responses = healthy_static()
    entries = responses["leaf1", ("bridge", "-j", "fdb", "show")]
    FDB_FAULTS[fault](entries, flood_entry(responses, "leaf1"))

    assert failed(static_checks(tmp_path, responses)[1]) == [
        ("static.fdb-after-traffic", "leaf1"),
        ("static.fdb-before-traffic", "leaf1"),
    ]


def test_a_mac_learned_behind_the_tunnel_during_traffic_fails_without_retry(tmp_path, wire, monkeypatch):
    responses = healthy_static()
    healthy = responses["leaf1", ("bridge", "-j", "fdb", "show")]
    learned = [*healthy, {"mac": "4e:d7:c5:e3:3b:21", "ifname": "vxlan10010", "flags": [], "master": "br10", "state": ""}]
    replies = iter([healthy, learned])
    responses["leaf1", ("bridge", "-j", "fdb", "show")] = lambda: next(replies, healthy)
    monkeypatch.setattr(verify_module, "POLL_INTERVAL", 0.01)

    checks = by_key(verify_static.checks(Session(FakeRun(tmp_path, responses), 5)))

    assert failed(checks.values()) == [("static.fdb-after-traffic", "leaf1")]
    after = checks["static.fdb-after-traffic", "leaf1"]
    assert after["observed"]["unicast"] == [learned[-1]]
    assert after["attempts"] == 1


@pytest.mark.parametrize(
    ("command", "reply"),
    [
        ("show bgp l2vpn evpn summary json", {"peers": {"10.255.0.11": {"state": "Established"}}}),
        ("show bgp l2vpn evpn route detail json", {"numPrefix": 1, "numPaths": 2}),
        ("show bgp l2vpn evpn route detail json", {"numPaths": 0}),
        ("show bgp l2vpn evpn route detail json", {"numPrefix": 0}),
        ("show bgp l2vpn evpn route detail json", []),
    ],
    ids=["evpn-peer", "evpn-route", "prefix-count-missing", "path-count-missing", "not-a-table"],
)
def test_no_router_runs_evpn(tmp_path, wire, command, reply):
    responses = healthy_static()
    responses["spine2", vtysh(command)] = reply

    assert failed(static_checks(tmp_path, responses)[1]) == [("static.no-evpn", "spine2")]


def test_link_mtu_is_checked_at_both_ends(tmp_path, wire):
    responses = healthy_static()
    responses["spine1", ("ip", "-j", "link", "show")][1]["mtu"] = 1500
    responses["hostb", ("ip", "-j", "link", "show")][1]["mtu"] = 1450

    check = by_key(static_checks(tmp_path, responses)[1])

    assert failed(check.values()) == [("static.link-mtu", "hostb"), ("static.link-mtu", "spine1")]
    assert check["static.link-mtu", "spine1"]["observed"] == {"eth1": 1600, "eth2": 1500}
    assert check["static.link-mtu", "leaf1"]["expected"] == {"eth1": 1600, "eth2": 1600, "eth3": 1500}


def test_verify_runs_static_checks_after_the_underlay(tmp_path, wire):
    checks = verify(FakeRun(tmp_path, healthy_static()), timeout=0)
    ids = [check["id"] for check in checks]

    assert ids.index("underlay.bgp-sessions") < ids.index("static.no-evpn")
    assert "static.vxlan-capture" in ids
    assert not any(check_id.startswith("overlay.") or check_id == "underlay.no-overlay" for check_id in ids)


def test_static_checks_read_names_from_the_manifest(tmp_path, wire):
    manifest = copy.deepcopy(LAB02)
    manifest["static"]["vxlan"] = "vx10010"
    run = FakeRun(tmp_path, healthy_static(), manifest)

    checks = by_key(verify_static.checks(Session(run, 0)))

    assert checks["static.vxlan-device", "leaf1"]["expected"]["device"] == "vx10010"
    assert ("leaf1", ("ip", "-j", "-d", "link", "show", "dev", "vx10010")) in run.calls
    assert checks["static.vxlan-inventory", "leaf1"]["expected"] == {"vxlan": ["vx10010"]}
    assert checks["static.vxlan-inventory", "leaf1"]["observed"] == {"vxlan": ["vxlan10010"]}
    assert checks["static.vxlan-inventory", "spine1"]["passed"]
    assert not checks["static.fdb-before-traffic", "leaf1"]["passed"]
