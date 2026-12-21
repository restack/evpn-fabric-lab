import copy
import json
import signal
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_verify_capture import echo, pcap, tunnel
from test_verify_static import FakeRun, tcpdump_log

from scripts import verify_irb_wire
from scripts.runtime import Interrupted
from scripts.verify import Session
from scripts.verify_capture import decode_access, decode_wire

PILOT = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "irb-wire.json").read_text())
LEAF1, LEAF2, BORDER = "10.254.0.11", "10.254.0.12", "10.254.0.13"
A = {"mac": "02:00:00:00:10:11", "ip": "192.168.10.11"}
B = {"mac": "02:00:00:00:10:12", "ip": "192.168.10.12"}
ROUTED_B = {**B, "ip": "192.168.20.12"}
GATEWAY, APPROVED, REJECTED = "192.168.10.1", "203.0.113.1", "198.51.100.1"
UPLINK_MAC = {"mac": "aa:c1:ab:00:00:01"}
HOSTS, EXTERNAL = "irb.wire.hosts", "irb.wire.external"
FLUSH = ("ip", "neigh", "flush", "to", GATEWAY, "dev", "eth1")
INNER = 50


def link(a, a_if, b, b_if, a_ip=None, b_ip=None, mtu=1500):
    return {"a": a, "a_if": a_if, "a_ip": a_ip, "b": b, "b_if": b_if, "b_ip": b_ip, "mtu": mtu}


def row(host, vlan, gateway, mac, gw_if):
    return {"host": host, "vlan": vlan, "vni": 10000 + vlan, "rt": f"65530:{10000 + vlan}", "svi": f"vlan{vlan}",
            "subnet": gateway.rsplit(".", 1)[0] + ".0/24", "gateway": gateway, "gateway_mac": mac, "gw_if": gw_if}


def lab04(case):
    stretched = case == "stretched"
    manifest = {
        "lab": "04", "name": "efl-i4-t4", "overlay": "ibgp",
        "nodes": {
            "spine1": {"role": "spine", "vtep": None},
            "spine2": {"role": "spine", "vtep": None},
            "leaf1": {"role": "leaf", "vtep": LEAF1, "rmac": "02:00:00:00:04:01"},
            "leaf2": {"role": "leaf", "vtep": LEAF2, "rmac": "02:00:00:00:04:02"},
            "hosta": {"role": "host", **A},
            "hostb": {"role": "host", **(B if stretched else ROUTED_B)},
        },
        "links": [
            link("spine1", "eth1", "leaf1", "eth1", "10.0.0.0", "10.0.0.1", 1600),
            link("spine2", "eth1", "leaf1", "eth2", "10.0.0.2", "10.0.0.3", 1600),
            link("spine1", "eth2", "leaf2", "eth1", "10.0.0.4", "10.0.0.5", 1600),
            link("spine2", "eth2", "leaf2", "eth2", "10.0.0.6", "10.0.0.7", 1600),
            link("leaf1", "eth3", "hosta", "eth1"),
            link("leaf2", "eth3", "hostb", "eth1"),
        ],
        "irb": {
            "case": case, "vrf": "tenant-a", "table": 1001, "l3vni": 50001, "l3vlan": 4001, "l3svi": "vlan4001",
            "l3rt": "65530:50001", "external": None,
            "access": {
                "leaf1": row("hosta", 10, GATEWAY, "02:00:00:00:00:0a" if stretched else "02:00:00:00:04:01",
                             "gw10" if stretched else "vlan10"),
                "leaf2": row("hostb", 10, GATEWAY, "02:00:00:00:00:0a", "gw10") if stretched
                else row("hostb", 20, "192.168.20.1", "02:00:00:00:04:02", "vlan20"),
            },
        },
    }
    if case == "external":
        manifest["nodes"].update(border1={"role": "leaf", "vtep": BORDER, "rmac": "02:00:00:00:04:03"},
                                 ce1={"role": "ce"})
        manifest["links"] += [link("spine1", "eth3", "border1", "eth1", "10.0.0.8", "10.0.0.9", 1600),
                              link("spine2", "eth3", "border1", "eth2", "10.0.0.10", "10.0.0.11", 1600),
                              link("border1", "eth3", "ce1", "eth1", "10.1.0.0", "10.1.0.1")]
        manifest["irb"]["external"] = {
            "border": "border1", "ce": "ce1", "approved": "203.0.113.0/24", "rejected": "198.51.100.0/24",
            "approved_ip": APPROVED, "rejected_ip": REJECTED, "return_prefix": "192.168.10.11/32",
            "border_mac": "02:00:00:00:04:04", "ce_mac": "02:00:00:00:04:05",
        }
    return manifest


def uplink(tap):
    node, iface = tap.split()
    return node in ("leaf1", "leaf2") and iface in ("eth1", "eth2")


def replay(scenario, drop=lambda packet: False, taps=None):
    found = {}
    for tap in taps or PILOT[scenario]:
        decoder = decode_wire if uplink(tap) else decode_access
        found[tap] = [frame for frame in map(bytes.fromhex, PILOT[scenario][tap]) if not drop(decoder(frame))]
    return found


def touches(*ips):
    return lambda packet: bool({packet.get("inner_src"), packet.get("inner_dst")} & set(ips))


def between_hosts(packet):
    return packet["kind"].startswith("icmp-echo") and {packet["inner_src"], packet["inner_dst"]} == {A["ip"], B["ip"]}


def pin(src, dst):
    return echo({**UPLINK_MAC, "ip": src}, {**UPLINK_MAC, "ip": dst}, data=bytes(range(56)), flags=0)


def patch(frame, offset, value):
    return frame[:offset] + value + frame[offset + len(value):]


def answer(request, ttl):
    macs, addresses = request[6:12] + request[:6], request[30:34] + request[26:30]
    return macs + request[12:20] + b"\x00\x00" + bytes([ttl]) + request[23:26] + addresses + b"\x00" + request[35:]


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


B_HOSTS = replay("b4", lambda p: touches(APPROVED, REJECTED)(p) or p["kind"] == "ipv4-proto-1",
                 ["leaf1 eth3", "leaf1 eth1", "leaf1 eth2", "leaf2 eth3"])
B_EXTERNAL = replay("b4", touches(ROUTED_B["ip"]),
                    ["leaf1 eth3", "leaf1 eth1", "leaf1 eth2", "border1 eth3", "ce1 eth1"])
for iface in ("eth1", "eth2"):
    B_EXTERNAL[f"leaf1 {iface}"].append(pin(LEAF1, BORDER))


def gateway_window(scenario):
    found = replay(scenario, between_hosts)
    for leaf, src, dst in (("leaf1", LEAF1, LEAF2), ("leaf2", LEAF2, LEAF1)):
        for iface in ("eth1", "eth2"):
            found[f"{leaf} {iface}"].append(pin(src, dst))
    return found


@pytest.fixture
def lab(monkeypatch):
    state = SimpleNamespace(traffic={}, deaf=set(), logs={}, started=[], finished=[], pings=[], answers={},
                            interrupt=None)

    class FakeCapture:
        def __init__(self, container, iface, seconds, *, bpf, own_process_group=False):
            assert own_process_group
            self.tap = f"{container.rsplit('-', 1)[1]} {iface}"
            self.listening = self.tap not in state.deaf
            self.frames = state.traffic[self.tap].pop(0) if state.traffic.get(self.tap) else []
            state.started.append((self.tap, seconds, bpf))

        def finish(self):
            state.finished.append(self.tap)
            if not self.listening:
                return b"", f"tcpdump: {self.tap}: No such device exists\n"
            return pcap(self.frames), state.logs.get(self.tap, tcpdump_log(self.tap.split()[1], len(self.frames)))

    def ping(run, node, argv, log):
        state.pings.append((node, argv))
        if argv[-1] == state.interrupt:
            raise KeyboardInterrupt
        count = int(argv[argv.index("-c") + 1])
        result = state.answers.get(argv[-1], {"exit": 0, "transmitted": count, "received": count})
        log.write_text(f"{count} packets transmitted\n")
        return result

    monkeypatch.setattr(verify_irb_wire, "Capture", FakeCapture)
    monkeypatch.setattr(verify_irb_wire.fault_probe, "ping", ping)
    return state


def feed(lab, *windows):
    lab.traffic = {}
    for window in windows:
        for tap, frames in window.items():
            lab.traffic.setdefault(tap, []).append(frames)


def run(tmp_path, manifest, api=verify_irb_wire.checks):
    replies = {(host, FLUSH): "" for host in ("hosta", "hostb")}
    return api(Session(FakeRun(tmp_path, replies, manifest), 0))


def by_id(results):
    return {check["id"]: check for check in results}


def test_routed_replay_pairs_three_full_size_echoes_with_ttl_64_63_62_in_the_l3_vni(lab, tmp_path):
    feed(lab, replay("a"))

    (check,) = run(tmp_path, lab04("routed"))

    assert check["passed"] and check["attempts"] == 1 and check["node"] == "leaf1"
    flow = check["observed"]["flows"]["192.168.10.11 to 192.168.20.12"]
    assert flow["echoes"] == {hop: {"request": [1, 2, 3], "reply": [1, 2, 3]}
                              for hop in ("leaf1 eth3", "leaf1 eth1+eth2", "leaf2 eth3")}
    hops = check["expected"]["flows"]["192.168.10.11 to 192.168.20.12"]["hops"]
    assert [hops[hop]["request"]["inner_ttl"] for hop in hops] == [64, 63, 62]
    assert [hops[hop]["reply"]["inner_ttl"] for hop in hops] == [62, 63, 64]
    assert hops["leaf1 eth1+eth2"]["request"]["inner_dst_mac"] == "02:00:00:00:04:02"
    assert check["observed"]["vnis"] == [50001] and check["observed"]["stray"] == []
    assert lab.pings == [("hosta", ["ping", "-n", "-c", "3", "-i", "0.2", "-W", "1", "-M", "do", "-s", "1472",
                                    "-I", A["ip"], ROUTED_B["ip"]])]
    assert [tap for tap, _, _ in lab.started] == ["leaf1 eth3", "leaf1 eth1", "leaf1 eth2", "leaf2 eth3"]
    saved = check["evidence"].split()
    assert {Path(path).name for path in saved} >= {"eth3.pcap", "eth3.log", "eth3.json", "ping-192.168.20.12.txt"}


def test_external_replay_proves_the_approved_ce_path_and_a_contained_rejected_probe(lab, tmp_path):
    lab.answers[REJECTED] = {"exit": 1, "transmitted": 3, "received": 0}
    feed(lab, B_HOSTS, B_EXTERNAL)

    checks = by_id(run(tmp_path, lab04("external")))

    assert checks[HOSTS]["passed"] and checks[EXTERNAL]["passed"]
    flows = checks[EXTERNAL]["observed"]["flows"]
    path = ("leaf1 eth3", "leaf1 eth1+eth2", "border1 eth3", "ce1 eth1")
    assert flows["192.168.10.11 to 203.0.113.1"]["echoes"] == dict.fromkeys(path, {"request": [1, 2, 3], "reply": [1, 2, 3]})
    assert flows["192.168.10.11 to 198.51.100.1"]["echoes"] == {"leaf1 eth3": {"request": [1, 2, 3], "reply": []}}
    assert flows["192.168.10.11 to 198.51.100.1"]["errors"] == 2
    assert checks[EXTERNAL]["observed"]["pinned"] == {"leaf1 eth1": 1, "leaf1 eth2": 1}
    hops = checks[EXTERNAL]["expected"]["flows"]["192.168.10.11 to 203.0.113.1"]["hops"]
    assert hops["border1 eth3"]["request"]["inner_src_mac"] == "02:00:00:00:04:04"
    assert [hops[hop]["reply"]["inner_ttl"] for hop in hops] == [62, 63, 64, 64]


def test_stretched_replay_bridges_in_the_l2_vni_even_when_host_arp_crosses_it(lab, tmp_path):
    feed(lab, replay("c5", touches(GATEWAY)), replay("c-no-suppress", touches(GATEWAY)))

    hosts, flooded = (run(tmp_path, lab04("stretched"))[0] for _ in range(2))

    assert hosts["passed"] and hosts["observed"]["vnis"] == [10010]
    hops = hosts["expected"]["flows"]["192.168.10.11 to 192.168.10.12"]["hops"]
    assert {hops[hop]["request"]["inner_ttl"] for hop in hops} == {64}
    assert {hops[hop]["request"]["inner_dst_mac"] for hop in hops} == {B["mac"]}
    assert flooded["passed"] and flooded["observed"]["taps"]["leaf1 eth2"]["frames"] == 10


def test_every_stretched_host_resolves_the_local_anycast_gateway(lab, tmp_path):
    feed(lab, gateway_window("c5"))

    (gateway,) = run(tmp_path, lab04("stretched"), verify_irb_wire.gateways)

    assert gateway["passed"] and gateway["node"] == "leaf1,leaf2"
    assert gateway["observed"]["gateway_macs"] == {"leaf1": ["02:00:00:00:00:0a"], "leaf2": ["02:00:00:00:00:0a"]}
    assert gateway["observed"]["through_vxlan"] == [] and gateway["observed"]["unpinned"] == []
    assert lab.pings[2] == ("leaf1", ["ping", "-n", "-c", "1", "-W", "1", "-I", "eth1", "-I", LEAF1, LEAF2])


def test_each_gateway_ping_follows_a_flush_that_runs_after_every_tap_listens(lab, tmp_path, monkeypatch):
    def flush(run, node, *argv, timeout=10):
        lab.pings.append((node, [*argv, len(lab.started)]))
        return ""

    monkeypatch.setattr(FakeRun, "exec", flush)
    feed(lab, gateway_window("c5"))

    run(tmp_path, lab04("stretched"), verify_irb_wire.gateways)

    assert [(node, argv[-1]) for node, argv in lab.pings[:4]] == [
        ("hosta", 6), ("hosta", GATEWAY), ("hostb", 6), ("hostb", GATEWAY)]
    assert lab.pings[0][1][:-1] == list(FLUSH)


@pytest.mark.parametrize(("scenario", "failure"), [
    ("c-no-suppress", {"through_vxlan": 8, "replies": {"hosta": 3, "hostb": 3}}),
    ("c-no-ignore", {"through_vxlan": 0, "replies": {"hosta": 1, "hostb": 2}}),
])
def test_recorded_gateway_arp_faults_fail_even_though_every_gateway_ping_answered(lab, tmp_path, scenario, failure):
    feed(lab, gateway_window(scenario))

    (check,) = run(tmp_path, lab04("stretched"), verify_irb_wire.gateways)

    observed = check["observed"]
    assert not check["passed"]
    assert len(observed["through_vxlan"]) == failure["through_vxlan"]
    assert {host: len(seen["replies"]) for host, seen in observed["resolution"].items()} == failure["replies"]
    if scenario == "c-no-ignore":
        assert observed["gateway_macs"]["leaf2"] == ["02:00:00:00:00:0a", "02:00:00:00:04:02"]


def mutate(traffic, tap, index, change):
    copied = copy.deepcopy(traffic)
    copied[tap][index] = change(copied[tap][index])
    return copied


def routed_frame(traffic, tap, kind, seq=1):
    decoder = decode_wire if uplink(tap) else decode_access
    return next(i for i, frame in enumerate(traffic[tap])
                if decoder(frame)["kind"] == kind and decoder(frame).get("icmp_seq") == seq)


ROUTED = replay("a")
REQUEST, REPLY = "icmp-echo-request", "icmp-echo-reply"


@pytest.mark.parametrize(("tap", "kind", "change", "wrong"), [
    ("leaf2 eth3", REQUEST, lambda f: patch(f, 22, b"\x3f"), {"inner_ttl": 63}),
    ("leaf1 eth1", REQUEST, lambda f: patch(f, 46, (10020).to_bytes(3, "big")), {"vni": 10020}),
    ("leaf1 eth1", REQUEST, lambda f: patch(f, INNER, mac(ROUTED_B["mac"])), {"inner_dst_mac": ROUTED_B["mac"]}),
    ("leaf1 eth1", REPLY, lambda f: patch(f, INNER + 22, b"\x40"), {"inner_ttl": 64}),
    ("leaf1 eth3", REPLY, lambda f: patch(f, 6, mac("02:00:00:00:04:02")), {"inner_src_mac": "02:00:00:00:04:02"}),
    ("leaf1 eth1", REQUEST, lambda f: patch(f, 16, (1500).to_bytes(2, "big")), {"outer_len": 1500}),
    ("leaf1 eth3", REQUEST, lambda f: patch(f, 20, b"\x00\x00"), {"inner_df": False}),
])
def test_a_hop_with_a_wrong_header_fails_and_names_the_field(lab, tmp_path, tap, kind, change, wrong):
    feed(lab, mutate(ROUTED, tap, routed_frame(ROUTED, tap, kind), change))

    (check,) = run(tmp_path, lab04("routed"))

    (mismatch,) = check["observed"]["flows"]["192.168.10.11 to 192.168.20.12"]["mismatched"]
    assert not check["passed"] and mismatch["tap"] == tap and mismatch["seq"] == 1
    assert {key: mismatch["observed"][key] for key in wrong} == wrong


def test_replies_on_the_other_uplink_still_pair_but_a_copy_on_both_or_a_missing_one_fails(lab, tmp_path):
    replies = [frame for frame in ROUTED["leaf1 eth1"] if decode_wire(frame)["kind"] == REPLY]
    moved = {**ROUTED, "leaf1 eth1": [f for f in ROUTED["leaf1 eth1"] if f not in replies], "leaf1 eth2": replies}
    doubled = {**ROUTED, "leaf1 eth2": replies[:1]}
    missing = {**ROUTED, "leaf2 eth3": [f for f in ROUTED["leaf2 eth3"] if decode_access(f).get("icmp_seq") != 2]}
    results = []
    for traffic in (moved, doubled, missing):
        feed(lab, traffic)
        results.append(run(tmp_path, lab04("routed"))[0])

    assert [check["passed"] for check in results] == [True, False, False]
    echoes = [check["observed"]["flows"]["192.168.10.11 to 192.168.20.12"]["echoes"] for check in results]
    assert echoes[1]["leaf1 eth1+eth2"]["reply"] == [1, 1, 2, 3]
    assert echoes[2]["leaf2 eth3"] == {"request": [1, 3], "reply": [1, 3]}


def test_a_second_echo_identifier_or_an_unclaimed_frame_fails_the_trace(lab, tmp_path):
    request = ROUTED["leaf2 eth3"][routed_frame(ROUTED, "leaf2 eth3", REQUEST)]
    renumbered = patch(request, 38, (4238).to_bytes(2, "big"))
    unencapsulated = ROUTED["leaf1 eth3"][routed_frame(ROUTED, "leaf1 eth3", REQUEST)]
    fragment = patch(ROUTED["leaf1 eth1"][0], 20, b"\x20\x00")
    results = []
    for traffic in ({**ROUTED, "leaf2 eth3": [*ROUTED["leaf2 eth3"], renumbered]},
                    {**ROUTED, "leaf1 eth3": [*ROUTED["leaf1 eth3"], echo(A, ROUTED_B, size=1472)]},
                    {**ROUTED, "leaf1 eth2": [unencapsulated]},
                    {**ROUTED, "leaf1 eth2": [fragment]},
                    {**ROUTED, "leaf1 eth2": [tunnel(echo(A, ROUTED_B), vni=10020)]}):
        feed(lab, traffic)
        results.append(run(tmp_path, lab04("routed"))[0])

    assert not any(check["passed"] for check in results)
    flows = [check["observed"]["flows"]["192.168.10.11 to 192.168.20.12"] for check in results]
    assert flows[0]["foreign"] == [{"tap": "leaf2 eth3", "leg": "request", "icmp_id": 4238, "seq": 1}]
    assert flows[0]["echoes"]["leaf2 eth3"] == {"request": [1, 2, 3], "reply": [1, 2, 3]}
    assert flows[1]["echo_id"] is None
    assert results[2]["observed"]["stray"] == [{"tap": "leaf1 eth2", "outer_src": A["ip"], "outer_dst": ROUTED_B["ip"],
                                                "proto": 1, "fragmented": False}]
    assert results[3]["observed"]["stray"][0]["fragmented"] is True
    assert results[4]["observed"]["vnis"] == [10020, 50001]


def test_ping_counts_must_agree_with_the_wire(lab, tmp_path):
    lab.answers[ROUTED_B["ip"]] = {"exit": 1, "transmitted": 3, "received": 2}
    feed(lab, ROUTED)

    (check,) = run(tmp_path, lab04("routed"))

    assert not check["passed"] and check["observed"]["stimuli"][f"{A['ip']} to {ROUTED_B['ip']}"]["ran"] is True
    assert check["observed"]["flows"]["192.168.10.11 to 192.168.20.12"]["mismatched"] == []


def test_a_failed_gateway_flush_fails_the_gateway_check(lab, tmp_path):
    feed(lab, gateway_window("c5"))
    session = Session(FakeRun(tmp_path, {("hosta", FLUSH): ""}, lab04("stretched")), 0)

    (check,) = verify_irb_wire.gateways(session)

    assert not check["passed"]
    assert check["observed"]["stimuli"]["hostb flush 192.168.10.1"]["ran"] is False
    assert check["observed"]["resolution"] == check["expected"]["resolution"]


def test_a_gap_in_any_capture_fails_and_a_deaf_tap_stops_before_any_probe(lab, tmp_path):
    feed(lab, ROUTED)
    lab.logs["leaf2 eth3"] = tcpdump_log("eth3", 8, dropped=1)
    (dropped,) = run(tmp_path, lab04("routed"))
    lab.logs.clear()
    lab.deaf.add("leaf1 eth1")
    lab.started.clear()
    (deaf,) = run(tmp_path, lab04("routed"))

    assert not dropped["passed"] and dropped["observed"]["taps"]["leaf2 eth3"]["complete"] is False
    assert not deaf["passed"] and deaf["observed"]["stimuli"] == {}
    assert [tap for tap, _, _ in lab.started] == ["leaf1 eth3", "leaf1 eth1"]
    assert len(lab.pings) == 1


@pytest.mark.parametrize("elapsed", [7.9998, 8.0, 8.0002, 8.5])
def test_probes_must_end_inside_the_window_before_rounding(lab, tmp_path, monkeypatch, elapsed):
    clock = iter([100.0, 100.0 + elapsed])
    monkeypatch.setattr(verify_irb_wire, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    feed(lab, ROUTED)

    (check,) = run(tmp_path, lab04("routed"))

    assert check["passed"] is check["observed"]["timely"] is (elapsed < verify_irb_wire.WINDOW_S)
    assert check["observed"]["stimuli_s"] == pytest.approx(elapsed)
    assert check["observed"]["flows"]["192.168.10.11 to 192.168.20.12"]["mismatched"] == []


@pytest.mark.parametrize("fault", ["answered", "leaked", "unsent", "unpinned"])
def test_the_rejected_probe_must_be_sent_unanswered_and_absent_beyond_the_leaf(lab, tmp_path, fault):
    lab.answers[REJECTED] = {"exit": 1, "transmitted": 3, "received": 0}
    traffic = copy.deepcopy(B_EXTERNAL)
    request = next(f for f in traffic["leaf1 eth3"] if decode_access(f).get("inner_dst") == REJECTED)
    if fault == "answered":
        traffic["leaf1 eth3"].append(answer(request, ttl=62))
    elif fault == "leaked":
        traffic["border1 eth3"].append(request)
    elif fault == "unsent":
        lab.answers[REJECTED] = {"exit": 1, "transmitted": 0, "received": 0}
    else:
        traffic["leaf1 eth2"] = [f for f in traffic["leaf1 eth2"] if decode_wire(f).get("proto") != 1]
    feed(lab, B_HOSTS, traffic)

    external = by_id(run(tmp_path, lab04("external")))[EXTERNAL]

    assert not external["passed"]
    blocked = external["observed"]["flows"]["192.168.10.11 to 198.51.100.1"]
    if fault == "answered":
        assert blocked["echoes"]["leaf1 eth3"]["reply"] == [1]
    if fault == "leaked":
        assert [leak["tap"] for leak in external["observed"]["leaks"]] == ["border1 eth3"]
        assert [stray["tap"] for stray in external["observed"]["stray"]] == ["border1 eth3"]
    if fault == "unsent":
        assert external["observed"]["stimuli"]["192.168.10.11 to 198.51.100.1"]["ran"] is False
    if fault == "unpinned":
        assert external["observed"]["unpinned"] == ["leaf1 eth2"]


@pytest.mark.parametrize("replace", [
    lambda q: [answer(q, ttl=63)],
    lambda q: [patch(q, 34, b"\x03\x01")],
    lambda q: [patch(q, 35, b"\x01")],
    lambda q: [patch(q, 40, b"\x00\x02")],
    lambda q: [q[:-1]],
    lambda q: [q[:-1] + b"\xff"],
    lambda q: [q, q],
], ids=["reply", "error", "bad-code", "wrong-seq", "truncated", "foreign-payload", "duplicate"])
def test_each_uplink_needs_one_outbound_pin_request(lab, tmp_path, replace):
    lab.answers[REJECTED] = {"exit": 1, "transmitted": 3, "received": 0}
    traffic = copy.deepcopy(B_EXTERNAL)
    packets = traffic["leaf1 eth2"]
    packets.extend(replace(packets.pop()))
    feed(lab, B_HOSTS, traffic)

    check = by_id(run(tmp_path, lab04("external")))[EXTERNAL]

    assert not check["passed"]
    assert check["observed"]["unpinned"] == ["leaf1 eth2"]


@pytest.mark.parametrize("foreign", [False, True])
def test_a_matching_reply_can_take_the_other_uplink(lab, tmp_path, foreign):
    lab.answers[REJECTED] = {"exit": 1, "transmitted": 3, "received": 0}
    traffic = copy.deepcopy(B_EXTERNAL)
    packets = traffic["leaf1 eth2"]
    packets[-1] = patch(packets[-1], 38, b"\x00\x37")
    reply = answer(packets[-1], ttl=63)
    traffic["leaf1 eth1"].append(patch(reply, 38, b"\x00\x38") if foreign else reply)
    feed(lab, B_HOSTS, traffic)

    check = by_id(run(tmp_path, lab04("external")))[EXTERNAL]

    assert check["passed"] is not foreign
    assert check["observed"]["pinned"] == {"leaf1 eth1": 1, "leaf1 eth2": 1}


@pytest.mark.parametrize("outbound", [False, True])
def test_the_peer_request_cannot_prove_local_egress(lab, tmp_path, outbound):
    traffic = gateway_window("c5")
    if not outbound:
        traffic["leaf1 eth2"].pop()
    traffic["leaf1 eth2"].append(traffic["leaf2 eth1"][-1])
    feed(lab, traffic)

    (gateway,) = run(tmp_path, lab04("stretched"), verify_irb_wire.gateways)

    assert gateway["passed"] is outbound
    assert gateway["observed"]["pinned"]["leaf1 eth2"] == int(outbound)


def test_an_interrupt_keeps_finished_checks_and_closes_and_saves_every_started_tap(lab, tmp_path):
    feed(lab, B_HOSTS, B_EXTERNAL)
    lab.interrupt = APPROVED

    with pytest.raises(Interrupted) as raised:
        run(tmp_path, lab04("external"))

    assert [check["id"] for check in raised.value.checks] == [HOSTS]
    window = [tap for tap, _, _ in lab.started[4:]]
    assert window == ["leaf1 eth3", "leaf1 eth1", "leaf1 eth2", "border1 eth3", "ce1 eth1"]
    assert sorted(lab.finished[4:]) == sorted(window)
    assert len(list(tmp_path.glob(f"verify/*/*/{EXTERNAL}/*.pcap"))) == 5


@pytest.mark.parametrize("stage", ["start", "finish"])
@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP])
def test_signals_during_capture_setup_or_cleanup_preserve_every_started_tap(lab, tmp_path, monkeypatch, stage, signum):
    feed(lab, ROUTED)
    capture = verify_irb_wire.Capture

    class Signaled(capture):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            if stage == "start":
                signal.raise_signal(signum)

        def finish(self):
            if stage == "finish" and not lab.finished:
                signal.raise_signal(signum)
            return super().finish()

    monkeypatch.setattr(verify_irb_wire, "Capture", Signaled)
    with pytest.raises(Interrupted):
        run(tmp_path, lab04("routed"))
    assert len(lab.started) == (1 if stage == "start" else 4)
    assert bool(lab.pings) == (stage == "finish")
    assert sorted(lab.finished) == sorted(tap for tap, _, _ in lab.started)
    assert len(list(tmp_path.glob(f"verify/*/*/{HOSTS}/*.pcap"))) == len(lab.started)


def test_a_failed_capture_write_still_drains_the_other_taps(lab, tmp_path, monkeypatch):
    feed(lab, ROUTED)
    save = Session.save

    def fail(session, node, name, data):
        if name == "eth1.pcap":
            raise OSError("disk full")
        return save(session, node, name, data)

    monkeypatch.setattr(Session, "save", fail)
    (check,) = run(tmp_path, lab04("routed"))
    assert not check["passed"] and "disk full" in check["error"]
    assert sorted(lab.finished) == sorted(tap for tap, _, _ in lab.started)
    assert len(list(tmp_path.glob(f"verify/*/*/{HOSTS}/*.pcap"))) == 3


def test_names_sizes_and_ports_come_from_the_manifest(lab, tmp_path):
    manifest = lab04("routed")
    manifest["nodes"]["alice"] = manifest["nodes"].pop("hosta")
    manifest["irb"]["access"]["leaf1"]["host"] = "alice"
    manifest["links"][4].update(b="alice", a_if="eth7", mtu=1400)
    feed(lab, {("leaf1 eth7" if tap == "leaf1 eth3" else tap): frames for tap, frames in ROUTED.items()})

    (check,) = run(tmp_path, manifest)

    assert lab.pings[0][0] == "alice" and lab.pings[0][1][lab.pings[0][1].index("-s") + 1] == "1372"
    hops = check["expected"]["flows"]["192.168.10.11 to 192.168.20.12"]["hops"]
    assert list(hops) == ["leaf1 eth7", "leaf1 eth1+eth2", "leaf2 eth3"]
    assert hops["leaf1 eth1+eth2"]["request"]["outer_len"] == 1450
    mismatched = check["observed"]["flows"]["192.168.10.11 to 192.168.20.12"]["mismatched"]
    assert not check["passed"] and {m["observed"]["inner_len"] for m in mismatched} == {1500}


@pytest.mark.parametrize("case", ["routed", "external"])
def test_only_the_stretched_case_has_an_anycast_gateway_check(lab, tmp_path, case):
    with pytest.raises(ValueError, match="stretched"):
        run(tmp_path, lab04(case), verify_irb_wire.gateways)
    assert lab.started == []


def test_a_manifest_without_an_irb_case_is_rejected_before_any_capture(lab, tmp_path):
    manifest = lab04("routed")
    del manifest["irb"]

    with pytest.raises(ValueError, match="irb"):
        run(tmp_path, manifest)
    assert lab.started == []
