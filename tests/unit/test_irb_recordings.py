import json
import shlex
from pathlib import Path

from scripts import verify_irb_routes
from scripts.render import render
from scripts.runtime import Run
from scripts.verify import Session
from scripts.verify_capture import decode_access, decode_wire, frames

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
ROUTES = json.loads((FIXTURES / "irb-routes.json").read_text())
VXLAN = {"outer_len": 1550, "outer_df": False, "fragmented": False, "proto": 17, "dport": 4789}


def packet(name, decoder):
    [frame] = frames((FIXTURES / name).read_bytes())
    return decoder(frame, with_ttl=True)


def request(manifest, src, dst, echo_id):
    return {"kind": "icmp-echo-request", "inner_src": manifest["nodes"][src]["ip"],
            "inner_dst": manifest["nodes"][dst]["ip"], "inner_len": 1500, "inner_df": True, "inner_vlan": None,
            "icmp_id": echo_id, "icmp_seq": 1}


def test_routed_request_crosses_the_l3vni_between_router_macs_and_loses_one_ttl_per_leaf(tmp_path):
    manifest = render("04-symmetric-irb", "replay", tmp_path)
    nodes, irb = manifest["nodes"], manifest["irb"]
    a, b = irb["access"]["leaf1"], irb["access"]["leaf2"]
    echo = request(manifest, "hosta", "hostb", 2956)

    assert packet("irb-access.pcap", decode_access) == {
        **echo, "inner_src_mac": nodes["hosta"]["mac"], "inner_dst_mac": a["gateway_mac"], "inner_ttl": 64}
    assert packet("irb-routed.pcap", decode_wire) == {
        **echo, **VXLAN, "outer_src": nodes["leaf1"]["vtep"], "outer_dst": nodes["leaf2"]["vtep"], "vni": irb["l3vni"],
        "inner_src_mac": nodes["leaf1"]["rmac"], "inner_dst_mac": nodes["leaf2"]["rmac"], "inner_ttl": 63}
    assert packet("irb-egress.pcap", decode_access) == {
        **echo, "inner_src_mac": b["gateway_mac"], "inner_dst_mac": nodes["hostb"]["mac"], "inner_ttl": 62}


def test_stretched_request_is_bridged_in_the_access_vni_between_host_macs(tmp_path):
    manifest = render("04-irb-stretched", "replay", tmp_path)
    nodes, access = manifest["nodes"], manifest["irb"]["access"]["leaf1"]

    assert packet("irb-stretched.pcap", decode_wire) == {
        **request(manifest, "hosta", "hostb", 3884), **VXLAN, "outer_src": nodes["leaf1"]["vtep"],
        "outer_dst": nodes["leaf2"]["vtep"], "vni": access["vni"], "inner_src_mac": nodes["hosta"]["mac"],
        "inner_dst_mac": nodes["hostb"]["mac"], "inner_ttl": 64}


def test_leaf1_holds_hostb_macip_and_only_the_approved_type5_from_border1(tmp_path, monkeypatch):
    render("04-irb-external", "replay", tmp_path)
    run = Run(tmp_path)

    def execute(node, *argv, timeout):
        assert node == "leaf1"
        return json.dumps(ROUTES[shlex.join(argv)])

    monkeypatch.setattr(run, "exec", execute)
    session = Session(run, timeout=0)
    routes, macip, paths = (check(session, "leaf1") for check in (
        verify_irb_routes._type5_routes, verify_irb_routes._macip, verify_irb_routes._type5_paths))

    assert [check["passed"] for check in (routes, macip, paths)] == [True, True, True], (routes, macip, paths)
    assert routes["observed"] == {"10.255.0.13:50001": ["[5]:[0]:[24]:[203.0.113.0]"]}
    imported = {prefix: {(row["nexthop"], *row["rts"], *row["rmacs"]) for row in found["paths"]}
                for prefix, found in {**macip["observed"], **paths["observed"]}.items()}
    assert imported == {
        "[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12]": {
            ("10.254.0.12", "65530:10020", "65530:50001", "02:00:00:00:04:02")},
        "[5]:[0]:[24]:[203.0.113.0]": {("10.254.0.13", "65530:50001", "02:00:00:00:04:03")},
    }
