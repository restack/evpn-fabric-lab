from scripts import fault_parse as parse

PLAIN = """\
1797528118.416518 IP 10.254.0.11 > 10.254.0.12: ICMP echo request, id 58015, seq 21, length 128
1797528118.416549 IP 10.254.0.12 > 10.254.0.11: ICMP echo reply, id 58015, seq 21, length 128
1797528118.500000 ARP, Request who-has 10.0.0.0 tell 10.0.0.1, length 28
"""
VXLAN = """\
1797527531.055671 eth1  Out IP 10.254.0.11.59996 > 10.254.0.12.4789: VXLAN, flags [I] (0x08), vni 10010
IP 192.168.10.11 > 192.168.10.12: ICMP echo request, id 54372, seq 2, length 128
1797527531.055726 eth1  In  IP 10.254.0.12.59996 > 10.254.0.11.4789: VXLAN, flags [I] (0x08), vni 10010
IP 192.168.10.12 > 192.168.10.11: ICMP echo reply, id 54372, seq 2, length 128
"""
PINNED = """\
1797531712.188761 eth1  Out IP 10.254.0.11 > 10.254.0.12: ICMP echo request, id 7113, seq 1, length 150
1797531712.188796 eth1  In  IP 10.254.0.12 > 10.254.0.11: ICMP echo reply, id 7113, seq 1, length 150
1797531712.296543 eth1  Out IP 10.254.0.11 > 10.254.0.12: ICMP echo request, id 7113, seq 2, length 150
1797531712.296597 eth1  In  IP 10.254.0.12 > 10.254.0.11: ICMP echo reply, id 7113, seq 2, length 150
1797531712.400528 eth1  Out IP 10.254.0.11 > 10.254.0.12: ICMP echo request, id 7113, seq 3, length 150
1797531712.400572 eth1  In  IP 10.254.0.12 > 10.254.0.11: ICMP echo reply, id 7113, seq 3, length 150
1797531712.470369 eth1  Out IP 10.254.0.11 > 10.254.0.12: ICMP echo request, id 7114, seq 1, length 151
1797531712.470407 eth1  In  IP 10.254.0.12 > 10.254.0.11: ICMP echo reply, id 7114, seq 1, length 151
1797531712.783338 eth2  Out IP 10.254.0.11 > 10.254.0.12: ICMP echo request, id 7115, seq 1, length 160
1797531712.783379 eth1  In  IP 10.254.0.12 > 10.254.0.11: ICMP echo reply, id 7115, seq 1, length 160
1797531712.888531 eth2  Out IP 10.254.0.11 > 10.254.0.12: ICMP echo request, id 7115, seq 2, length 160
1797531712.888576 eth1  In  IP 10.254.0.12 > 10.254.0.11: ICMP echo reply, id 7115, seq 2, length 160
1797531712.992555 eth2  Out IP 10.254.0.11 > 10.254.0.12: ICMP echo request, id 7115, seq 3, length 160
1797531712.992612 eth1  In  IP 10.254.0.12 > 10.254.0.11: ICMP echo reply, id 7115, seq 3, length 160
"""


def test_echoes_from_plain_and_vxlan_captures():
    plain = parse.echoes(PLAIN)
    assert [(e["kind"], e["src"], e["id"], e["seq"], e["length"], e["ifname"]) for e in plain] == [
        ("request", "10.254.0.11", 58015, 21, 128, None), ("reply", "10.254.0.12", 58015, 21, 128, None)]
    inner = parse.echoes(VXLAN)
    assert [(e["kind"], e["src"], e["dst"], e["ifname"], e["dir"]) for e in inner] == [
        ("request", "192.168.10.11", "192.168.10.12", "eth1", "Out"),
        ("reply", "192.168.10.12", "192.168.10.11", "eth1", "In")]
    assert len(parse.packets(VXLAN)) == 2 and len(parse.packets(PLAIN)) == 3 and parse.packets("") == []


def test_frr_nexthops_keep_only_installed_active_legs():
    routes = {"10.254.0.12/32": [{"selected": True, "installed": True, "nexthops": [
        {"ip": "10.0.0.2", "interfaceName": "eth2", "fib": True, "active": True},
        {"ip": "10.0.0.0", "interfaceName": "eth1", "fib": True, "active": True},
        {"ip": "10.0.0.9", "interfaceName": "eth9", "active": True}]}]}
    assert parse.frr_nexthops(routes, "10.254.0.12/32") == [["10.0.0.0", "eth1"], ["10.0.0.2", "eth2"]]
    assert parse.frr_nexthops({}, "10.254.0.12/32") == [] and parse.frr_nexthops(None, "x") == []


def test_kernel_nexthops_inline_single_and_nhid_groups():
    objects = [{"id": 19, "gateway": "10.0.0.0", "dev": "eth1"}, {"id": 20, "gateway": "10.0.0.2", "dev": "eth2"},
               {"id": 25, "group": [{"id": 19}, {"id": 20}]}]
    inline = [{"dst": "10.254.0.12", "nhid": 25, "nexthops": [
        {"gateway": "10.0.0.0", "dev": "eth1", "flags": []},
        {"gateway": "10.0.0.2", "dev": "eth2", "flags": ["linkdown"]}]}]
    assert parse.kernel_nexthops(inline, objects) == [["10.0.0.0", "eth1"]]
    assert parse.kernel_nexthops([{"dst": "10.254.0.12", "nhid": 25}], objects) == [
        ["10.0.0.0", "eth1"], ["10.0.0.2", "eth2"]]
    assert parse.kernel_nexthops([{"dst": "10.254.0.12", "nhid": 20, "gateway": "10.0.0.2", "dev": "eth2"}], []) == [
        ["10.0.0.2", "eth2"]]
    assert parse.kernel_nexthops([{"type": "unreachable", "dst": "10.254.0.0/16"}], objects) == []
    assert parse.kernel_nexthops([], objects) == []


def test_evpn_paths_for_one_mac_across_reflectors():
    def path(peer, valid=True):
        return {"valid": valid, "peerId": peer, "nexthops": [{"ip": "10.254.0.12", "used": True}]}

    table = {
        "10.255.0.11:10010": {"rd": "10.255.0.11:10010", "[2]:[0]:[48]:[02:00:00:00:10:11]": {
            "prefix": "[2]:[0]:[48]:[02:00:00:00:10:11]", "paths": [[path("(unspec)")]]}},
        "10.255.0.12:10010": {"rd": "10.255.0.12:10010", "[2]:[0]:[48]:[02:00:00:00:10:12]": {
            "prefix": "[2]:[0]:[48]:[02:00:00:00:10:12]",
            "paths": [[path("10.255.0.2")], [path("10.255.0.1")], [path("10.255.0.9", valid=False)]]}},
        "numPrefix": 2,
    }
    assert parse.evpn_paths(table, "02:00:00:00:10:12") == [["10.255.0.1", "10.254.0.12"],
                                                            ["10.255.0.2", "10.254.0.12"]]
    assert parse.evpn_paths({"numPrefix": 0}, "02:00:00:00:10:12") == []


def test_remote_fdb_and_peer_states():
    fdb = [{"mac": "02:00:00:00:10:12", "ifname": "vx0", "vlan": 10, "flags": ["extern_learn"], "master": "br0"},
           {"mac": "02:00:00:00:10:12", "ifname": "vx0", "dst": "10.254.0.12", "src_vni": 10010,
            "flags": ["self", "extern_learn"]},
           {"mac": "00:00:00:00:00:00", "ifname": "vx0", "dst": "10.254.0.12", "src_vni": 10010}]
    assert parse.remote_fdb(fdb, "02:00:00:00:10:12") == [["vx0", "10.254.0.12", 10010]]
    summary = {"peers": {"10.255.0.1": {"state": "Idle (Admin)"}, "10.255.0.2": {"state": "Established"}}}
    assert parse.peer_states(summary) == {"10.255.0.1": "Idle (Admin)", "10.255.0.2": "Established"}
    assert parse.peer_states(None) == {}


def test_no_route_accepts_musl_and_glibc_unreachable_wordings_only():
    prefix = "leaf1: `ip -j route get 10.254.0.12 from 10.254.0.11` in clab-efl-p0-unreachable-leaf1 exited 2: "
    for message in ("RTNETLINK answers: Network unreachable", "RTNETLINK answers: Host is unreachable",
                    "RTNETLINK answers: Network is unreachable", "RTNETLINK answers: No route to host"):
        assert parse.no_route(prefix + message)
    for message in ("RTNETLINK answers: Permission denied", "RTNETLINK answers: Network is down",
                    "RTNETLINK answers: Host is down", "Error: No such container", ""):
        assert not parse.no_route(prefix + message)


def test_capture_ran_needs_listening_and_a_clean_exit():
    ok = ("tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\n"
          "listening on any, link-type LINUX_SLL2 (Linux cooked v2), snapshot length 262144 bytes\n"
          "0 packets captured\n0 packets received by filter\n0 packets dropped by kernel\n")
    assert parse.capture_ran(ok, "any")
    assert not parse.capture_ran(ok, "eth1")
    assert not parse.capture_ran(ok.split("0 packets captured")[0], "any")
    assert not parse.capture_ran("tcpdump: eth9: No such device exists\n", "eth9")


def test_capture_counts_reads_every_tcpdump_summary_line():
    no_leak = ("tcpdump: WARNING: any: That device doesn't support promiscuous mode\n"
               "(Promiscuous mode not supported on the \"any\" device)\n"
               "tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\n"
               "listening on any, link-type LINUX_SLL2 (Linux cooked v2), snapshot length 262144 bytes\n"
               "0 packets captured\n0 packets received by filter\n0 packets dropped by kernel\n")
    assert parse.capture_counts(no_leak) == {"captured": 0, "received by filter": 0, "dropped by kernel": 0}
    busy = ("listening on eth1, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n1 packet captured\n"
            "38 packets received by filter\n0 packets dropped by kernel\n2 packets dropped by interface\n")
    assert parse.capture_counts(busy) == {"captured": 1, "received by filter": 38, "dropped by kernel": 0,
                                          "dropped by interface": 2}
    assert parse.capture_counts(no_leak.split("0 packets received")[0]) == {"captured": 0}
    assert parse.capture_counts("tcpdump: eth9: No such device exists\n") == {}


def test_pinned_matches_requests_out_of_each_uplink_to_replies_on_any_uplink():
    vteps = ("10.254.0.11", "10.254.0.12")
    pinned = parse.pinned(PINNED, {"eth1": 150, "eth2": 160}, *vteps)
    assert pinned == {iface: {"icmp_length": length, "requests_out": 3, "answered": 3, "unanswered": [], "misrouted": [],
                              "replies_in": {"eth1": 3}} for iface, length in (("eth1", 150), ("eth2", 160))}
    swapped = parse.pinned(PINNED, {"eth1": 160, "eth2": 150}, *vteps)
    assert swapped["eth1"]["misrouted"] == [f"eth2 Out id 7115 seq {seq}" for seq in (1, 2, 3)]
    assert swapped["eth2"]["misrouted"] == [f"eth1 Out id 7113 seq {seq}" for seq in (1, 2, 3)]
    assert all((m["requests_out"], m["answered"], m["replies_in"]) == (0, 0, {}) for m in swapped.values())
    reversed_pair = parse.pinned(PINNED, {"eth1": 150, "eth2": 160}, *reversed(vteps))
    assert all(m["requests_out"] == 0 and not m["misrouted"] for m in reversed_pair.values())
