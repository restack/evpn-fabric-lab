import copy
import json
import shlex
from pathlib import Path

import pytest

from scripts import verify_arp, verify_svi
from scripts.fault_wire import edge
from scripts.render import render
from scripts.runtime import Run
from scripts.verify import Session
from scripts.verify_capture import decode_access, decode_wire, frames
from scripts.verify_l2 import _type2, _type3
from scripts.verify_overlay import _reflected
from scripts.verify_underlay import nodes

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
RECORDING = json.loads((FIXTURES / "l2-leaf2-evpn.json").read_text())
LAB = "03-evpn-l2"


def packets(name, decoder):
    return [decoder(frame) for frame in frames((FIXTURES / name).read_bytes())]


def replay(path, check_id, monkeypatch, recording=RECORDING):
    render(LAB, "replay", path)
    run = Run(path)

    def execute(node, *argv, timeout):
        assert node == "leaf2"
        return json.dumps(recording[check_id][shlex.join(argv)])

    monkeypatch.setattr(run, "exec", execute)
    monkeypatch.setattr(verify_svi, "CONVERGE_S", 0)
    return Session(run, timeout=0)


def test_first_arp_and_echo_pass_the_strict_match_on_access_and_uplink(tmp_path):
    manifest = render(LAB, "replay", tmp_path)
    a, b = (edge(manifest, host) for host in nodes(manifest, "host"))
    expected = verify_arp._expected(manifest, a, b, suppressed=False)
    decoded = {a.access: packets("l2-access.pcap", decode_access), "eth1": packets("l2-uplink.pcap", decode_wire),
               "eth2": []}
    assert set(decoded) == {a.access, *a.uplinks}

    _, observed = verify_arp._judge(expected, a.access, {}, decoded, {}, expected["ping"], 0.0)

    copies = {"request": {"access": 1, "fabric": 1}, "reply": {"access": 1, "fabric": 1}}
    assert observed["arp"] == {leg: want["copies"] for leg, want in expected["arp"].items()} == copies
    assert observed["order"] == {"request": 0, "reply": 1, "first_echo": 2}
    assert observed["other_arp"] == []
    assert {key: observed[key] for key in verify_arp.PAIRING} == {
        **{key: expected[key] for key in verify_arp.PAIRING},
        "paired": [1],
    }
    assert (observed["echo_id"], observed["vnis"], observed["outer_df"]) == (62349, [10010], [False])


def test_first_arp_is_broadcast_on_access_and_unicast_vxlan_on_the_uplink():
    request, reply = packets("l2-access.pcap", decode_access)[:2]
    wire_request, wire_reply = packets("l2-uplink.pcap", decode_wire)[:2]
    assert (request["kind"], request["inner_dst_mac"]) == ("arp-request", "ff:ff:ff:ff:ff:ff")
    assert (reply["kind"], reply["inner_dst_mac"]) == ("arp-reply", "02:00:00:00:10:11")
    assert wire_request == {**request, "outer_src": "10.254.0.11", "outer_dst": "10.254.0.12", "outer_len": 78,
                            "outer_df": False, "fragmented": False, "proto": 17, "dport": 4789, "vni": 10010}
    assert wire_reply == {**reply, "outer_src": "10.254.0.12", "outer_dst": "10.254.0.11", "outer_len": 78,
                          "outer_df": False, "fragmented": False, "proto": 17, "dport": 4789, "vni": 10010}


def test_evpn_request_clears_the_outer_df_that_lab02_sets():
    [static] = packets("static-uplink.pcap", decode_wire)
    evpn, reply = packets("l2-uplink.pcap", decode_wire)[2:]
    for packet in (static, evpn):
        assert (packet["kind"], packet["icmp_seq"], packet["vni"]) == ("icmp-echo-request", 1, 10010)
        assert (packet["inner_src"], packet["inner_dst"]) == ("192.168.10.11", "192.168.10.12")
        assert (packet["inner_len"], packet["inner_df"], packet["outer_len"]) == (1500, True, 1550)
    assert (static["outer_df"], evpn["outer_df"]) == (True, False)
    assert (reply["kind"], reply["icmp_seq"]) == ("icmp-echo-reply", 1)
    assert (reply["inner_df"], reply["outer_df"]) == (False, False)


def test_type3_and_mac_only_type2_arrive_through_both_reflectors(tmp_path, monkeypatch):
    type3 = replay(tmp_path / "type3", "overlay.type3-paths", monkeypatch)
    type2 = replay(tmp_path / "type2", "overlay.type2-paths", monkeypatch)
    checks = [
        _reflected(type3, "overlay.type3-paths", "leaf2", "leaf1", 3, _type3(type3.manifest, "leaf1")),
        _reflected(type2, "overlay.type2-paths", "leaf2", "leaf1", 2, _type2(type2.manifest, "hosta")),
    ]
    assert all(check["passed"] for check in checks), checks


PREPENDED = {"string": "65101", "segments": [{"type": "as-sequence", "list": [65101]}], "length": 1}
REFLECTED = {"overlay.type3-paths": (3, lambda manifest: _type3(manifest, "leaf1")),
             "overlay.type2-paths": (2, lambda manifest: _type2(manifest, "hosta"))}


def reflected(tmp_path, monkeypatch, check_id, change):
    recording = copy.deepcopy(RECORDING)
    [table] = recording[check_id].values()
    [route] = [route for prefix, route in table["10.255.0.11:10010"].items() if prefix.startswith("[")]
    [spine2] = [path for group in route["paths"] for path in group if path["peer"]["peerId"] == "10.255.0.2"]
    change(spine2)
    session = replay(tmp_path, check_id, monkeypatch, recording)
    route_type, prefix = REFLECTED[check_id]
    return _reflected(session, check_id, "leaf2", "leaf1", route_type, prefix(session.manifest))


@pytest.mark.parametrize("check_id", REFLECTED)
@pytest.mark.parametrize("change", [
    lambda path: None,
    lambda path: path["peer"].update(type="internal"),
    lambda path: path["aspath"].update(string=""),
], ids=["recorded", "peer-type-internal", "aspath-display-string"])
def test_reflected_type2_and_type3_ignore_display_labels(tmp_path, monkeypatch, check_id, change):
    check = reflected(tmp_path, monkeypatch, check_id, change)
    assert check["passed"], check
    assert [path["aspath"] for path in check["observed"]["paths"]] == [[], []]


@pytest.mark.parametrize("check_id", REFLECTED)
@pytest.mark.parametrize(("change", "aspath"), [
    (lambda path: path.update(aspath=PREPENDED), PREPENDED["segments"]),
    (lambda path: path.pop("aspath"), None),
    (lambda path: path["aspath"].pop("segments"), None),
], ids=["prepended-65101", "no-aspath", "no-segments"])
def test_reflected_type2_and_type3_keep_the_empty_origin_aspath(tmp_path, monkeypatch, check_id, change, aspath):
    check = reflected(tmp_path, monkeypatch, check_id, change)
    assert not check["passed"]
    assert [(path["peer"], path["aspath"]) for path in check["observed"]["paths"]] == [
        ("10.255.0.1", []), ("10.255.0.2", aspath)]
    assert [path["aspath"] for path in check["expected"]["paths"]] == [[], []]


@pytest.mark.parametrize("check_id", REFLECTED)
def test_reflected_type2_and_type3_keep_the_origin_vtep_next_hop(tmp_path, monkeypatch, check_id):
    check = reflected(tmp_path, monkeypatch, check_id, lambda path: path["nexthops"][0].update(ip="10.255.0.2"))
    assert not check["passed"]
    assert [path["nexthop"] for path in check["observed"]["paths"]] == ["10.254.0.11", "10.255.0.2"]


def test_macip_route_appears_with_the_svi_and_is_withdrawn_after_rollback(tmp_path, monkeypatch):
    results = {}
    for check_id in ("overlay.type2-paths", "svi.macip-paths", "svi.macip-withdrawn"):
        session = replay(tmp_path / check_id, check_id, monkeypatch)
        macip = verify_svi._macip(session.manifest["nodes"]["hosta"])
        results[check_id] = (
            _reflected(session, "svi.macip-paths", "leaf2", "leaf1", 2, macip),
            verify_svi.Stage(session).macip("svi.macip-withdrawn", "leaf2", "leaf1", "hosta"),
        )
    assert {check_id: (paths["passed"], absent["passed"]) for check_id, (paths, absent) in results.items()} == {
        "overlay.type2-paths": (False, True),
        "svi.macip-paths": (True, False),
        "svi.macip-withdrawn": (False, True),
    }
    assert results["svi.macip-paths"][1]["observed"]["macip"] == [
        "10.255.0.11:10010 [2]:[0]:[48]:[02:00:00:00:10:11]:[32]:[192.168.10.11]"
    ]
