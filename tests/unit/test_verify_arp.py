import copy
import ipaddress
import json
import struct
from types import SimpleNamespace

import pytest
from test_verify_capture import A, B, LEAF1, LEAF2, MF, SNAPLEN, echo, ether, pcap, tunnel
from test_verify_static import FakeRun, ping_output, tcpdump_log

from scripts import verify_arp
from scripts.verify import Session

LAB03 = {
    "lab": "03-evpn-l2",
    "run_id": "t3",
    "name": "efl-e3-t3",
    "overlay": "ibgp",
    "vni": 10010,
    "evpn": {"asn": 65530, "rt": "65530:10010", "local_preference": 175, "vlan": 10, "vni": 10010, "bridge": "br0",
             "vxlan": "vx0"},
    "nodes": {
        "spine1": {"role": "spine", "asn": 65000, "router_id": "10.255.0.1", "vtep": None},
        "spine2": {"role": "spine", "asn": 65000, "router_id": "10.255.0.2", "vtep": None},
        "leaf1": {"role": "leaf", "asn": 65101, "router_id": "10.255.0.11", "vtep": LEAF1, "rd": "10.255.0.11:10010"},
        "leaf2": {"role": "leaf", "asn": 65102, "router_id": "10.255.0.12", "vtep": LEAF2, "rd": "10.255.0.12:10010"},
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
    "svi": {"ifname": "vlan10", "addresses": {"leaf1": "192.168.10.2/24", "leaf2": "192.168.10.3/24"}},
}
BROADCAST = "ff:ff:ff:ff:ff:ff"
FILTER = f"ip and host {LEAF1} and host {LEAF2}"
NEIGH = ("ip", "-j", "neigh", "show", "nud", "all")
FLUSH = ("ip", "neigh", "flush", "to", B["ip"], "dev", "eth1")
JUMBO = ("ping", "-n", "-c", "5", "-i", "0.2", "-w", "3", "-M", "do", "-s", "1472", "-I", A["ip"], B["ip"])
FIRST, SVI_ID, SUPPRESSED = "arp.first-exchange", "arp.svi-exchange", "arp.suppressed-exchange"


def neigh(ip, state, mac=None, dev="eth1"):
    return {"dst": ip, "dev": dev, **({"lladdr": mac} if mac else {}), "state": [state]}


CACHED_B = neigh(B["ip"], "REACHABLE", B["mac"])
SVI = neigh("192.168.10.2", "STALE", "02:f5:cb:4f:4d:cf")
GATEWAY = neigh("172.20.20.1", "REACHABLE", "02:42:ac:14:14:01", "eth0")


def arp(op, src, dst, dst_mac=None):
    target = bytes(6) if op == 1 else bytes.fromhex(dst["mac"].replace(":", ""))
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + bytes.fromhex(src["mac"].replace(":", ""))
    body += ipaddress.IPv4Address(src["ip"]).packed + target + ipaddress.IPv4Address(dst["ip"]).packed
    return ether(dst_mac or (BROADCAST if op == 1 else dst["mac"]), src["mac"], body, 0x0806)


def tagged(frame, vlan=10):
    return frame[:12] + b"\x81\x00" + vlan.to_bytes(2, "big") + frame[12:]


def exchange(a=A, b=B, *, size=1472, vni=10010, local=LEAF1, remote=LEAF2, suppressed=False):
    ask, answer = arp(1, a, b), arp(2, b, a)
    requests = [echo(a, b, seq=seq, size=size) for seq in range(1, 6)]
    replies = [echo(b, a, 0, seq=seq, size=size, flags=0) for seq in range(1, 6)]
    access = [ask, answer, *(frame for pair in zip(requests, replies, strict=True) for frame in pair)]
    out = [tunnel(frame, local, remote, vni=vni, flags=0) for frame in ([] if suppressed else [ask]) + requests]
    back = [tunnel(frame, remote, local, vni=vni, flags=0) for frame in ([] if suppressed else [answer]) + replies]
    return access, out, back


def layout(access, out, back, *, access_if="eth3", out_if="eth1", back_if="eth2", uplinks=("eth1", "eth2")):
    traffic = {iface: [] for iface in (access_if, *uplinks)}
    traffic[access_if] += access
    traffic[out_if] += out
    traffic[back_if] += back
    return {iface: [frame[:SNAPLEN] for frame in frames] for iface, frames in traffic.items()}


def healthy(**kwargs):
    return layout(*exchange(**kwargs))


def sequence(*replies):
    remaining = iter(replies)
    return lambda: next(remaining)


def responses(before=(), after=None, peer=()):
    return {
        ("hostb", NEIGH): list(peer),
        ("hosta", NEIGH): sequence(list(before), list(before if after is None else after)),
        ("hosta", FLUSH): "",
        ("hosta", JUMBO): ping_output(A["ip"], B["ip"], 1472, 5, 5),
    }


@pytest.fixture
def wire(monkeypatch):
    state = {"traffic": healthy(), "deaf": set(), "broken": set(), "logs": {}, "pcaps": {}, "filters": {}, "started": [],
             "finished": []}

    class FakeCapture:
        def __init__(self, container, iface, seconds, *, bpf):
            if iface in state["broken"]:
                raise OSError(f"tcpdump on {iface} did not start")
            state["filters"][iface] = bpf
            state["started"].append((container, iface, seconds))
            self.iface, self.listening = iface, iface not in state["deaf"]

        def finish(self):
            state["finished"].append(self.iface)
            if not self.listening:
                return b"", f"tcpdump: {self.iface}: No such device exists\n"
            packets = state["traffic"].get(self.iface, [])
            data = state["pcaps"].get(self.iface, pcap(packets))
            return data, state["logs"].get(self.iface, tcpdump_log(self.iface, len(packets)))

    monkeypatch.setattr(verify_arp, "Capture", FakeCapture)
    monkeypatch.setattr(verify_arp, "SETTLE_POLL_S", 0)
    return state


def run_checks(tmp_path, replies, manifest=LAB03, **kwargs):
    run = FakeRun(tmp_path, replies, manifest)
    return run, verify_arp.checks(Session(run, 0), **kwargs)


def only(checks):
    (check,) = checks
    return check


def evidence(check):
    return sorted(path.split("/", 2)[2] for path in check["evidence"].split())


def touched(run, node):
    return [argv for name, argv in run.calls if name == node]


def test_first_run_proves_the_broadcast_reply_and_five_full_size_echoes(tmp_path, wire):
    run, checks = run_checks(tmp_path, responses())
    check = only(checks)
    observed = check["observed"]

    assert (check["id"], check["node"], check["passed"], check["attempts"]) == (FIRST, "leaf1", True, 1)
    assert wire["filters"] == {"eth3": "arp or icmp", "eth1": FILTER, "eth2": FILTER}
    assert wire["started"] == [("clab-efl-e3-t3-leaf1", iface, 4) for iface in ("eth3", "eth1", "eth2")]
    assert [call for call in run.calls if call[0].startswith("host")] == [
        ("hostb", NEIGH), ("hosta", NEIGH), ("hosta", JUMBO)
    ]
    assert check["expected"]["arp"]["request"] == {
        "access": {"inner_src_mac": A["mac"], "inner_dst_mac": BROADCAST, "inner_vlan": None, "kind": "arp-request",
                   "inner_src": A["ip"], "inner_dst": B["ip"]},
        "fabric": {"inner_src_mac": A["mac"], "inner_dst_mac": BROADCAST, "inner_vlan": None, "kind": "arp-request",
                   "inner_src": A["ip"], "inner_dst": B["ip"], "outer_src": LEAF1, "outer_dst": LEAF2,
                   "fragmented": False, "proto": 17, "dport": 4789, "vni": 10010},
        "copies": {"access": 1, "fabric": 1},
    }
    assert check["expected"]["echo"]["reply"]["fabric"] == {
        "inner_src_mac": B["mac"], "inner_dst_mac": A["mac"], "inner_vlan": None, "kind": "icmp-echo-reply",
        "inner_src": B["ip"], "inner_dst": A["ip"], "inner_len": 1500, "outer_src": LEAF2, "outer_dst": LEAF1,
        "fragmented": False, "proto": 17, "dport": 4789, "vni": 10010, "outer_len": 1550,
    }
    assert {key: observed["neighbor"][key] for key in ("peer", "before", "flushed", "after", "unrelated_changed")} == {
        "peer": None, "before": None, "flushed": False, "after": None, "unrelated_changed": []
    }
    assert observed["ping"] == {"src": A["ip"], "dst": B["ip"], "size": 1472, "transmitted": 5, "received": 5}
    assert observed["arp"] == {"request": {"access": 1, "fabric": 1}, "reply": {"access": 1, "fabric": 1}}
    assert observed["order"] == {"request": 0, "reply": 1, "first_echo": 2}
    assert (observed["echo_id"], observed["paired"], observed["vnis"]) == (9881, [1, 2, 3, 4, 5], [10010])
    assert observed["echoes"]["eth1"] == {"request": [1, 2, 3, 4, 5], "reply": []}
    assert (observed["outer_df"], observed["other_arp"]) == ([False], [])
    assert 0 <= observed["stimulus_s"] <= 4
    assert evidence(check) == [
        f"hosta/{FIRST}/ip-j-neigh-show-nud-all.json",
        f"hosta/{FIRST}/ping-n-c-5-i-0.2-w-3-M-do-s-1472-I-192.168.10.11-192.168.10.12.txt",
        f"hostb/{FIRST}/ip-j-neigh-show-nud-all.json",
        *(f"leaf1/{FIRST}/{name}" for name in
          ("decoded.json", "eth1.log", "eth1.pcap", "eth2.log", "eth2.pcap", "eth3.log", "eth3.pcap")),
    ]
    decoded = json.loads((tmp_path / next(p for p in check["evidence"].split() if p.endswith("decoded.json"))).read_text())
    assert [packet["kind"] for packet in decoded["eth3"][:3]] == ["arp-request", "arp-reply", "icmp-echo-request"]


def test_repeat_flushes_only_the_cached_dynamic_entry_for_hostb(tmp_path, wire):
    run, checks = run_checks(tmp_path, responses(before=[GATEWAY, CACHED_B, SVI], after=[GATEWAY, SVI]))
    check = only(checks)

    assert check["passed"]
    assert touched(run, "hosta") == [NEIGH, FLUSH, NEIGH, JUMBO]
    assert {key: check["observed"]["neighbor"][key] for key in ("before", "flushed", "after", "unrelated_changed")} == {
        "before": CACHED_B, "flushed": True, "after": None, "unrelated_changed": []
    }


@pytest.mark.parametrize("before", [
    [{}],
    [{"dev": "eth1", "dst": B["ip"]}],
    [{**CACHED_B, "state": []}],
    [{**CACHED_B, "state": "PERMANENT"}],
    [{**CACHED_B, "state": ["UNKNOWN"]}],
    [{**CACHED_B, "state": ["STALE", "REACHABLE"]}],
    [CACHED_B, neigh(B["ip"], "PERMANENT", B["mac"])],
], ids=["missing-key", "missing-state", "empty-state", "string", "unknown", "two-states", "duplicate-key"])
def test_an_ambiguous_neighbor_table_never_authorizes_a_flush_or_ping(tmp_path, wire, before):
    run, checks = run_checks(tmp_path, responses(before=before, after=[]))
    assert not only(checks)["passed"]
    assert touched(run, "hosta") == [NEIGH]


NEIGHBOR_FAULTS = {
    "permanent-entry": ({"before": [neigh(B["ip"], "PERMANENT", B["mac"])]}, False),
    "noarp-entry": ({"before": [neigh(B["ip"], "NOARP", B["mac"])]}, False),
    "relearned-after-flush": ({"before": [CACHED_B], "after": [neigh(B["ip"], "STALE", B["mac"])]}, True),
    "unrelated-entry-removed": ({"before": [GATEWAY, CACHED_B, SVI], "after": [SVI]}, True),
    "unrelated-entry-added": ({"before": [CACHED_B], "after": [SVI]}, True),
    "unrelated-entry-readdressed": ({"before": [CACHED_B, SVI], "after": [{**SVI, "lladdr": "02:00:00:00:00:99"}]}, True),
}


@pytest.mark.parametrize("fault", NEIGHBOR_FAULTS)
def test_hostb_must_be_absent_from_hosta_before_any_echo(tmp_path, wire, fault):
    tables, flushed = NEIGHBOR_FAULTS[fault]
    run, checks = run_checks(tmp_path, responses(**tables))
    check = only(checks)

    assert not check["passed"]
    assert (FLUSH in touched(run, "hosta"), JUMBO in touched(run, "hosta")) == (flushed, False)
    assert check["observed"]["neighbor"]["cleared"] is False
    assert "no echo was sent" in check["observed"]["ping"]["error"]
    assert f"leaf1/{FIRST}/eth3.pcap" in evidence(check)


def test_a_failed_flush_still_saves_every_capture(tmp_path, wire):
    replies = responses(before=[CACHED_B])
    del replies["hosta", FLUSH]
    run, checks = run_checks(tmp_path, replies)
    check = only(checks)

    assert not check["passed"] and "error" not in check
    assert check["observed"]["neighbor"]["error"].startswith("RuntimeError: hosta: unexpected command")
    assert JUMBO not in touched(run, "hosta")
    assert sorted(wire["finished"]) == ["eth1", "eth2", "eth3"]
    assert {f"leaf1/{FIRST}/{iface}.pcap" for iface in ("eth1", "eth2", "eth3")} <= set(evidence(check))


def test_waits_for_hostb_to_stop_probing_hosta_before_clearing(tmp_path, wire):
    replies = responses(before=[CACHED_B], after=[])
    states = [neigh(A["ip"], state, A["mac"]) for state in ("DELAY", "PROBE", "REACHABLE")]
    replies["hostb", NEIGH] = sequence(*([entry] for entry in states))
    run, checks = run_checks(tmp_path, replies)
    check = only(checks)

    assert check["passed"]
    assert touched(run, "hostb") == [NEIGH, NEIGH, NEIGH]
    assert run.calls.index(("hosta", NEIGH)) > max(i for i, call in enumerate(run.calls) if call[0] == "hostb")
    assert check["observed"]["neighbor"]["peer"] == states[-1]


@pytest.mark.parametrize("state", ["DELAY", "PROBE", "INCOMPLETE"])
def test_leaves_hosta_alone_while_hostb_still_resolves_it(tmp_path, wire, monkeypatch, state):
    monkeypatch.setattr(verify_arp, "SETTLE_S", 0)
    run, checks = run_checks(tmp_path, responses(before=[CACHED_B], peer=[neigh(A["ip"], state, A["mac"])]))
    check = only(checks)

    assert not check["passed"]
    assert touched(run, "hosta") == []
    assert check["observed"]["neighbor"]["peer"]["state"] == [state]
    assert "hostb was still resolving 192.168.10.11" in check["observed"]["ping"]["error"]


def test_hostb_probing_hosta_is_not_hosta_asking_for_hostb(tmp_path, wire):
    probe, answer = arp(1, B, A, A["mac"]), arp(2, A, B)
    access, out, back = exchange()
    wire["traffic"] = layout(
        [probe, answer, *access[2:]],
        [tunnel(answer, flags=0), *out[1:]],
        [tunnel(probe, LEAF2, LEAF1, flags=0), *back[1:]],
    )
    check = only(run_checks(tmp_path, responses())[1])
    observed = check["observed"]

    assert not check["passed"]
    assert observed["arp"] == {"request": {"access": 0, "fabric": 0}, "reply": {"access": 0, "fabric": 0}}
    assert observed["order"] == {"request": None, "reply": None, "first_echo": 2}
    assert [(o["iface"], o["kind"], o["inner_src"], o["inner_dst"]) for o in observed["other_arp"]] == [
        ("eth3", "arp-request", B["ip"], A["ip"]),
        ("eth3", "arp-reply", A["ip"], B["ip"]),
        ("eth1", "arp-reply", A["ip"], B["ip"]),
        ("eth2", "arp-request", B["ip"], A["ip"]),
    ]
    assert observed["paired"] == [1, 2, 3, 4, 5]


def drop(iface, index):
    return lambda traffic: traffic[iface].pop(index)


def put(iface, index, frame):
    return lambda traffic: traffic[iface].__setitem__(index, frame[:SNAPLEN])


def add(iface, frame, index=None):
    return lambda traffic: traffic[iface].insert(len(traffic[iface]) if index is None else index, frame[:SNAPLEN])


def swap(iface, first, second):
    def apply(traffic):
        frames = traffic[iface]
        frames[first], frames[second] = frames[second], frames[first]

    return apply


ASK, ANSWER = arp(1, A, B), arp(2, B, A)
ANOTHER_ID = echo(A, B, seq=1)[:38] + b"\x26\x9a" + echo(A, B, seq=1)[40:]
MISSES = {
    "request-not-at-access": drop("eth3", 0),
    "request-not-on-fabric": drop("eth1", 0),
    "reply-not-at-access": drop("eth3", 1),
    "reply-not-on-fabric": drop("eth2", 0),
    "request-retried": lambda t: (add("eth3", ASK, 1)(t), add("eth1", tunnel(ASK, flags=0), 1)(t)),
    "request-copied-to-both-uplinks": add("eth2", tunnel(ASK, flags=0)),
    "request-unicast": put("eth3", 0, arp(1, A, B, B["mac"])),
    "invalid-arp-address-lengths": put("eth3", 0, ASK[:18] + b"\x05\x05" + ASK[20:]),
    "wrong-request-sender-hardware": put("eth1", 0, tunnel(ASK[:22] + bytes(6) + ASK[28:])),
    "wrong-reply-sender-hardware": put("eth3", 1, ANSWER[:22] + bytes(6) + ANSWER[28:]),
    "wrong-reply-target-hardware": put("eth3", 1, ANSWER[:32] + bytes(6) + ANSWER[38:]),
    "request-tagged-at-access": put("eth3", 0, tagged(ASK)),
    "request-with-another-vni": put("eth1", 0, tunnel(ASK, vni=10011, flags=0)),
    "request-from-the-wrong-vtep": put("eth1", 0, tunnel(ASK, LEAF2, LEAF1, flags=0)),
    "reply-from-another-mac": put("eth3", 1, arp(2, {**B, "mac": "02:00:00:00:10:13"}, A)),
    "reply-before-request": swap("eth3", 0, 1),
    "echo-before-arp": lambda t: t["eth3"].insert(0, t["eth3"].pop(2)),
    "echo-reply-missing-on-fabric": drop("eth2", 3),
    "echo-request-missing-at-access": drop("eth3", 6),
    "echo-request-outer-fragment": put("eth1", 2, tunnel(echo(A, B, seq=2), flags=MF)),
    "echo-request-endpoints-swapped": put("eth1", 3, tunnel(echo(A, B, seq=3), LEAF2, LEAF1, flags=0)),
    "stale-echo-from-another-ping": add("eth3", ANOTHER_ID),
    "malformed-uplink-frame": add("eth2", bytes(10)),
}


@pytest.mark.parametrize("miss", MISSES)
def test_any_missing_extra_or_misplaced_frame_fails(tmp_path, wire, miss):
    MISSES[miss](wire["traffic"])
    check = only(run_checks(tmp_path, responses())[1])

    assert not check["passed"]
    assert check["observed"]["ping"]["received"] == 5


def test_reports_which_leg_and_field_broke(tmp_path, wire):
    MISSES["request-with-another-vni"](wire["traffic"])
    MISSES["echo-request-endpoints-swapped"](wire["traffic"])
    observed = only(run_checks(tmp_path, responses())[1])["observed"]

    assert observed["arp"]["request"] == {"access": 1, "fabric": 0}
    assert [(o["iface"], o["kind"], o["vni"]) for o in observed["other_arp"]] == [("eth1", "arp-request", 10011)]
    assert observed["mismatched"] == [{"iface": "eth1", "leg": "request", "seq": 3, "fields": ["outer_dst", "outer_src"]}]
    assert observed["paired"] == [1, 2, 4, 5]
    assert observed["vnis"] == [10010, 10011]


CAPTURE_FAULTS = {
    "access-not-listening": lambda s: s["deaf"].add("eth3"),
    "uplink-not-listening": lambda s: s["deaf"].add("eth2"),
    "uplink-dropped-a-packet": lambda s: s["logs"].update(eth1=tcpdump_log("eth1", 6, dropped=1)),
    "uplink-left-packets-unread": lambda s: s["logs"].update(eth2=tcpdump_log("eth2", 6, received=8)),
    "access-pcap-cut": lambda s: s["pcaps"].update(eth3=pcap(s["traffic"]["eth3"])[:-3]),
}


@pytest.mark.parametrize("fault", CAPTURE_FAULTS)
def test_an_incomplete_capture_fails_and_a_deaf_one_sends_nothing(tmp_path, wire, fault):
    CAPTURE_FAULTS[fault](wire)
    run, checks = run_checks(tmp_path, responses(before=[CACHED_B], after=[]))
    check = only(checks)

    assert not check["passed"]
    assert sorted(wire["finished"]) == ["eth1", "eth2", "eth3"]
    if fault.endswith("not-listening"):
        assert touched(run, "hosta") == []
        assert check["observed"]["ping"] == {
            "error": "a capture was not listening, so hosta was left alone and no echo was sent"
        }
        assert check["observed"]["stimulus_s"] is None
    else:
        assert JUMBO in touched(run, "hosta")


def test_a_capture_that_cannot_start_stops_the_others(tmp_path, wire):
    wire["broken"].add("eth2")
    run, checks = run_checks(tmp_path, responses())
    check = only(checks)

    assert not check["passed"] and check["error"] == "OSError: tcpdump on eth2 did not start"
    assert wire["finished"] == ["eth3", "eth1"]
    assert touched(run, "hosta") == []
    assert {f"leaf1/{FIRST}/eth3.pcap", f"leaf1/{FIRST}/eth1.pcap"} <= set(evidence(check))


@pytest.mark.parametrize(("ping_s", "passed"), [(4.0, True), (4.0001, False)], ids=["ends-as-window-closes", "ends-after"])
def test_traffic_must_finish_before_the_first_capture_window_closes(tmp_path, wire, monkeypatch, ping_s, passed):
    clock = {"now": 100.0}
    monkeypatch.setattr(verify_arp, "time", SimpleNamespace(monotonic=lambda: clock["now"], sleep=lambda _: None))
    replies = responses()
    output = replies["hosta", JUMBO]

    def slow_ping():
        clock["now"] += ping_s
        return output

    replies["hosta", JUMBO] = slow_ping
    check = only(run_checks(tmp_path, replies)[1])

    assert check["observed"]["stimulus_s"] == pytest.approx(ping_s)
    assert check["expected"]["window_s"] == 4
    assert check["passed"] is passed
    assert check["observed"]["paired"] == [1, 2, 3, 4, 5]


@pytest.mark.parametrize("output", [None, ping_output(A["ip"], B["ip"], 1472, 5, 4)], ids=["ping-error", "lost-echo"])
def test_a_failed_echo_is_recorded_with_the_captures(tmp_path, wire, output):
    replies = responses()
    if output is None:
        del replies["hosta", JUMBO]
    else:
        replies["hosta", JUMBO] = output
    check = only(run_checks(tmp_path, replies)[1])

    assert not check["passed"]
    assert check["observed"]["ping"] != check["expected"]["ping"]
    assert check["observed"]["arp"] == {"request": {"access": 1, "fabric": 1}, "reply": {"access": 1, "fabric": 1}}


def alternate(traffic, uplinks=("eth1", "eth2")):
    access, out, back = traffic
    spread = {iface: [] for iface in uplinks}
    for index, frame in enumerate(out + back):
        spread[uplinks[index % 2]].append(frame[:SNAPLEN])
    return {"eth3": [frame[:SNAPLEN] for frame in access], **spread}


@pytest.mark.parametrize(
    "build",
    [
        lambda: layout(*exchange(), out_if="eth1", back_if="eth2"),
        lambda: layout(*exchange(), out_if="eth2", back_if="eth1"),
        lambda: layout(*exchange(), out_if="eth1", back_if="eth1"),
        lambda: layout(*exchange(), out_if="eth2", back_if="eth2"),
        lambda: alternate(exchange()),
    ],
    ids=["out-eth1-back-eth2", "out-eth2-back-eth1", "all-eth1", "all-eth2", "every-frame-alternates"],
)
def test_counts_both_uplinks_as_one_fabric_whatever_path_each_frame_takes(tmp_path, wire, build):
    wire["traffic"] = build()
    check = only(run_checks(tmp_path, responses())[1])

    assert check["passed"]
    assert check["observed"]["arp"] == {"request": {"access": 1, "fabric": 1}, "reply": {"access": 1, "fabric": 1}}


C = {"mac": "02:00:00:00:20:21", "ip": "192.168.20.21"}
D = {"mac": "02:00:00:00:20:22", "ip": "192.168.20.22"}
EDGE1, EDGE2 = "10.254.1.21", "10.254.1.22"
ALTERNATE = {
    **LAB03,
    "run_id": "alt",
    "name": "efl-e3-alt",
    "vni": 20020,
    "evpn": {**LAB03["evpn"], "rt": "65530:20020", "vlan": 20, "vni": 20020},
    "nodes": {
        "core1": {"role": "spine", "asn": 65000, "router_id": "10.255.1.1", "vtep": None},
        "core2": {"role": "spine", "asn": 65000, "router_id": "10.255.1.2", "vtep": None},
        "edge1": {"role": "leaf", "asn": 65201, "router_id": "10.255.1.21", "vtep": EDGE1, "rd": "10.255.1.21:20020"},
        "edge2": {"role": "leaf", "asn": 65202, "router_id": "10.255.1.22", "vtep": EDGE2, "rd": "10.255.1.22:20020"},
        "client": {"role": "host", **C},
        "server": {"role": "host", **D},
    },
    "links": [
        {"a": "core1", "a_if": "eth1", "a_ip": "10.0.1.0", "b": "edge1", "b_if": "eth4", "b_ip": "10.0.1.1", "mtu": 1600},
        {"a": "core2", "a_if": "eth1", "a_ip": "10.0.1.2", "b": "edge1", "b_if": "eth5", "b_ip": "10.0.1.3", "mtu": 1600},
        {"a": "core1", "a_if": "eth2", "a_ip": "10.0.1.4", "b": "edge2", "b_if": "eth4", "b_ip": "10.0.1.5", "mtu": 1600},
        {"a": "core2", "a_if": "eth2", "a_ip": "10.0.1.6", "b": "edge2", "b_if": "eth5", "b_ip": "10.0.1.7", "mtu": 1600},
        {"a": "server", "a_if": "ens6", "a_ip": None, "b": "edge2", "b_if": "eth9", "b_ip": None, "mtu": 1400},
        {"a": "client", "a_if": "ens5", "a_ip": None, "b": "edge1", "b_if": "eth7", "b_ip": None, "mtu": 1400},
    ],
}


def test_every_name_address_and_size_comes_from_the_inventory(tmp_path, wire):
    flush = ("ip", "neigh", "flush", "to", D["ip"], "dev", "ens5")
    ping = ("ping", "-n", "-c", "5", "-i", "0.2", "-w", "3", "-M", "do", "-s", "1372", "-I", C["ip"], D["ip"])
    cached = neigh(D["ip"], "STALE", D["mac"], "ens5")
    replies = {
        ("server", NEIGH): [neigh(C["ip"], "REACHABLE", C["mac"], "ens6")],
        ("client", NEIGH): sequence([cached], []),
        ("client", flush): "",
        ("client", ping): ping_output(C["ip"], D["ip"], 1372, 5, 5),
    }
    wire["traffic"] = layout(*exchange(C, D, size=1372, vni=20020, local=EDGE1, remote=EDGE2), access_if="eth7",
                             out_if="eth5", back_if="eth4", uplinks=("eth4", "eth5"))
    run, checks = run_checks(tmp_path, replies, ALTERNATE)
    check = only(checks)

    assert (check["id"], check["node"], check["passed"]) == (FIRST, "edge1", True)
    vteps = f"ip and host {EDGE1} and host {EDGE2}"
    assert wire["filters"] == {"eth7": "arp or icmp", "eth4": vteps, "eth5": vteps}
    assert {container for container, _, _ in wire["started"]} == {"clab-efl-e3-alt-edge1"}
    assert touched(run, "client") == [NEIGH, flush, NEIGH, ping]
    assert check["expected"]["echo"]["request"]["fabric"]["outer_len"] == 1450
    assert check["expected"]["arp"]["reply"]["fabric"]["vni"] == 20020
    assert check["observed"]["echoes"]["eth5"]["request"] == [1, 2, 3, 4, 5]


def test_hosts_on_one_leaf_are_rejected(tmp_path, wire):
    manifest = copy.deepcopy(LAB03)
    manifest["links"][-1].update(a="leaf1", a_if="eth4")

    with pytest.raises(ValueError, match="both attach to leaf1"):
        run_checks(tmp_path, responses(), manifest)


def test_suppression_answers_locally_and_keeps_the_echo_on_the_fabric(tmp_path, wire):
    wire["traffic"] = healthy(suppressed=True)
    check = only(run_checks(tmp_path, responses(), suppressed=True)[1])

    assert (check["id"], check["passed"]) == (SUPPRESSED, True)
    assert check["expected"]["arp"]["request"]["copies"] == {"access": 1, "fabric": 0}
    assert check["observed"]["arp"] == {"request": {"access": 1, "fabric": 0}, "reply": {"access": 1, "fabric": 0}}
    assert check["observed"]["paired"] == [1, 2, 3, 4, 5]


@pytest.mark.parametrize("extra", [
    tunnel(tagged(ASK)),
    tunnel(arp(1, A, B, B["mac"])),
    tunnel(ASK)[:42] + bytes(1) + tunnel(ASK)[43:],
    tunnel(ASK[:-4]),
], ids=["tagged-request", "unicast-request", "unreadable-udp", "short-arp"])
def test_suppression_needs_no_copy_of_the_measured_arp_on_either_uplink(tmp_path, wire, extra):
    wire["traffic"] = healthy(suppressed=True)
    wire["traffic"]["eth2"].append(extra)
    check = only(run_checks(tmp_path, responses(), suppressed=True)[1])
    assert not check["passed"]
    assert check["observed"]["paired"] == [1, 2, 3, 4, 5]
    assert check["observed"]["arp"]["request"]["fabric"] == 1 or check["observed"]["malformed"]


@pytest.mark.parametrize(("suppressed", "traffic"), [(True, False), (False, True)], ids=["arp-crossed", "arp-held"])
def test_each_mode_rejects_the_other_modes_capture(tmp_path, wire, suppressed, traffic):
    wire["traffic"] = healthy(suppressed=traffic)

    assert not only(run_checks(tmp_path, responses(), suppressed=suppressed)[1])["passed"]


@pytest.mark.parametrize(
    ("modes", "check_id"),
    [({}, FIRST), ({"with_svi": True}, SVI_ID), ({"suppressed": True}, SUPPRESSED),
     ({"suppressed": True, "with_svi": True}, SUPPRESSED)],
    ids=["default", "with-svi", "suppressed", "suppressed-wins"],
)
def test_each_mode_has_its_own_id(tmp_path, wire, modes, check_id):
    wire["traffic"] = healthy(suppressed=modes.get("suppressed", False))
    check = only(run_checks(tmp_path, responses(), **modes)[1])

    assert (check["id"], check["passed"]) == (check_id, True)


def test_every_mode_in_one_session_keeps_its_own_evidence(tmp_path, wire):
    run = FakeRun(tmp_path, {**responses(), ("hosta", NEIGH): []}, LAB03)
    session = Session(run, 0)
    results = []
    for modes in ({}, {"with_svi": True}, {"suppressed": True}):
        wire["traffic"] = healthy(suppressed=modes.get("suppressed", False))
        results.append(only(verify_arp.checks(session, **modes)))

    assert [(check["id"], check["passed"]) for check in results] == [(FIRST, True), (SVI_ID, True), (SUPPRESSED, True)]
    for check in results:
        paths = check["evidence"].split()
        assert {path.split("/")[3] for path in paths} == {check["id"]}
        assert all((tmp_path / path).exists() for path in paths)
    pcaps = [(tmp_path / f"verify/{results[0]['evidence'].split('/')[1]}/leaf1/{check['id']}/eth1.pcap").read_bytes()
             for check in results]
    assert pcaps[0] == pcaps[1] != pcaps[2]
