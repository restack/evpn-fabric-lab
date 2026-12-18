import json
import shlex
from pathlib import Path

from scripts import verify_overlay, verify_underlay
from scripts.render import render
from scripts.runtime import Run
from scripts.verify import Session
from scripts.verify_capture import decode, decode_access, decode_wire, frames

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def replay(path, lab, node, recording, monkeypatch):
    render(lab, "replay", path)
    run = Run(path)
    responses = json.loads((FIXTURES / recording).read_text())

    def execute(actual_node, *argv, timeout):
        assert actual_node == node
        return json.dumps(responses[shlex.join(argv)])

    monkeypatch.setattr(run, "exec", execute)
    return Session(run, timeout=0)


def test_leaf1_ecmp_recording(tmp_path, monkeypatch):
    session = replay(tmp_path, "01-l3-clos", "leaf1", "leaf1-ecmp.json", monkeypatch)
    checks = list(verify_underlay._ecmp(session, "leaf1", "leaf2"))
    assert len(checks) == 4
    assert all(check["passed"] for check in checks), checks


def test_leaf2_evpn_recording(tmp_path, monkeypatch):
    session = replay(tmp_path, "00-compatibility", "leaf2", "leaf2-evpn.json", monkeypatch)
    checks = [
        verify_overlay._reflected(session, "type3", "leaf2", "leaf1", 3, "[3]:[0]:[32]:[10.254.0.11]"),
        verify_overlay._flood(session, "leaf2"),
        verify_overlay._reflected(session, "type2", "leaf2", "leaf1", 2, "[2]:[0]:[48]:[02:00:00:00:10:11]"),
        verify_overlay._remote_mac(session, "leaf2", "leaf1", "hosta"),
    ]
    assert all(check["passed"] for check in checks), checks


def test_recorded_arp_and_ping():
    packets = [decode(frame) for frame in frames((FIXTURES / "phase0.pcap").read_bytes())]
    assert [p["kind"] for p in packets] == ["arp-request", "arp-reply", "icmp-echo-request", "icmp-echo-reply"]
    assert {(p["dport"], p["vni"]) for p in packets} == {(4789, 10010)}
    assert all(p["inner_vlan"] is None for p in packets)
    assert {(p["icmp_id"], p["icmp_seq"]) for p in packets[2:]} == {(47772, 1)}
    assert [(p["outer_src"], p["inner_src"], p["inner_dst"]) for p in packets[2:]] == [
        ("10.254.0.11", "192.168.10.11", "192.168.10.12"),
        ("10.254.0.12", "192.168.10.12", "192.168.10.11"),
    ]


def test_static_request_before_and_after_encapsulation():
    [access] = frames((FIXTURES / "static-access.pcap").read_bytes())
    [uplink] = frames((FIXTURES / "static-uplink.pcap").read_bytes())
    tenant = {
        "inner_src_mac": "02:00:00:00:10:11",
        "inner_dst_mac": "02:00:00:00:10:12",
        "inner_vlan": None,
        "inner_src": "192.168.10.11",
        "inner_dst": "192.168.10.12",
        "inner_len": 1500,
        "inner_df": True,
        "kind": "icmp-echo-request",
        "icmp_id": 9881,
        "icmp_seq": 1,
    }
    assert decode_access(access) == tenant
    assert decode_wire(uplink) == {
        **tenant,
        "outer_src": "10.254.0.11",
        "outer_dst": "10.254.0.12",
        "outer_len": 1550,
        "outer_df": True,
        "fragmented": False,
        "proto": 17,
        "dport": 4789,
        "vni": 10010,
    }


def test_static_mtu_error_quotes_the_blocked_request():
    request, error = [decode_access(frame) for frame in frames((FIXTURES / "static-mtu.pcap").read_bytes())]
    assert request["kind"] == "icmp-echo-request" and request["inner_df"] and request["inner_len"] == 1500
    assert error["kind"] == "icmp-frag-needed" and error["next_hop_mtu"] == 1450
    assert (error["quoted_src"], error["quoted_dst"]) == (request["inner_src"], request["inner_dst"])
    assert (error["quoted_id"], error["quoted_seq"]) == (request["icmp_id"], request["icmp_seq"]) == (56039, 27)
