from copy import deepcopy

import pytest

from scripts import render, verify
from scripts.runtime import Interrupted, Run

LAB = "07-failure-convergence"


@pytest.fixture
def run(tmp_path):
    render.render(LAB, "baseline", tmp_path)
    return Run(tmp_path)


def test_missing_standby_link_is_refused_before_verification(run):
    run.manifest["links"].pop()
    with pytest.raises(ValueError):
        verify.verify(run, timeout=0)


def test_background_neighbor_probes_must_belong_to_their_segment(run):
    from scripts.verify_irb_wire import Tap
    from scripts.verify_tenants_wire import stray_arp

    uplink = Tap("leaf1", "eth1", True)
    arp = {
        "kind": "arp-request", "outer_src": "10.254.0.12", "outer_dst": "10.254.0.11", "vni": 10210,
        "inner_src_mac": "02:00:00:00:07:12", "inner_dst_mac": "02:00:00:00:07:11",
        "inner_src": "192.168.30.12", "inner_dst": "192.168.30.11", "inner_vlan": None,
    }
    assert not stray_arp(run.manifest, {uplink: [arp]})
    assert stray_arp(run.manifest, {Tap("leaf1", "eth3"): [arp]})
    for patch in [
        {"outer_src": "10.254.0.13"}, {"outer_dst": "10.254.0.12"}, {"vni": 50001},
        {"inner_src_mac": "02:00:00:00:11:12"}, {"inner_dst": "192.168.10.11"}, {"inner_vlan": 10},
    ]:
        assert stray_arp(run.manifest, {uplink: [arp | patch]})


def test_stretched_and_denied_probes_are_distinct(run):
    from scripts.verify_convergence import stretched

    window = stretched(run.manifest)
    e, allowed, denied = window.flows
    assert e.host == "hoste" and e.dst == "192.168.30.12"
    assert [(hop.name, hop.tunnel) for hop in e.hops] == [
        ("leaf1 eth5", None), ("leaf1 eth1+eth2", ("10.254.0.11", "10.254.0.12", 10210)), ("leaf2 eth5", None)]
    assert [(f.host, f.dst, f.answered, f.errors_from) for f in (allowed, denied)] == [
        ("hostc", "203.0.113.1", False, "192.168.10.1"), ("hostc", "198.51.100.1", False, "192.168.10.1")]
    assert all(f.hops[0].name == "leaf1 eth4" for f in (allowed, denied))


def test_checks_reach_the_ce_and_mobility_hosts(run, monkeypatch):
    from scripts import verify_irb_wire, verify_tenants_routes

    def passing(self, check_id, node, expected, probe, **kwargs):
        return {"id": check_id, "node": node, "passed": True}

    monkeypatch.setattr(verify.Session, "check", passing)
    monkeypatch.setattr(verify_tenants_routes, "checks", lambda s: [{"id": "all-routes", "passed": True}])
    checks = verify.verify(run, timeout=0)
    ids = [c["id"] for c in checks]
    assert ids.count("tenants.vni") == 3
    assert ids.index("convergence.stretched-ping") < ids.index("all-routes")
    assert "ce.import" in ids and "ce.return" in ids
    assert "tenants.wire.isolation" in ids
    assert "irb.wire.external" in ids and "convergence.wire.stretched" in ids
    assert len({(c["id"], c.get("node")) for c in checks}) == len(checks)
    monkeypatch.setattr(verify_irb_wire, "_run", lambda *a: (_ for _ in ()).throw(Interrupted([])))
    with pytest.raises(Interrupted) as exc:
        verify.verify(run, timeout=0)
    assert any(c["id"] == "all-routes" for c in exc.value.checks)


def test_refuse_dual_forwarding_and_unwanted_standby_addresses(run, monkeypatch):
    from scripts.verify_convergence import mobility_host

    session = verify.Session(run, timeout=0)
    entry = {"vlan": 1, "flags": ["PVID", "Egress Untagged"]}
    members = [{"ifname": name, "vlans": [entry]} for name in ("brmove", "eth1")]
    ports = [
        {"ifname": name, "flags": ["UP", "LOWER_UP"], "master": "brmove", "mtu": 1500, "addr_info": []}
        for name in ("eth1", "eth2")
    ]
    ports.append({"ifname": "brmove", "address": run.manifest["nodes"]["hostf"]["mac"], "mtu": 1500,
                  "flags": ["UP", "LOWER_UP"], "addr_info": [{"family": "inet", "local": "192.168.30.12", "prefixlen": 24}]})
    links = deepcopy(ports)
    links[-1]["linkinfo"] = {"info_kind": "bridge", "info_data": {"vlan_filtering": 1, "vlan_default_pvid": 0}}

    def read(node, tool, *args):
        assert node == "hostf"
        return members if tool == "bridge" else links if "link" in args else ports

    monkeypatch.setattr(session, "iproute_json", read)
    assert mobility_host(session)["passed"]
    members.append({"ifname": "eth2", "vlans": [entry]})
    assert not mobility_host(session)["passed"]
    members.pop()
    ports[1]["addr_info"] = ports[2]["addr_info"]
    assert not mobility_host(session)["passed"]
    ports[1]["addr_info"] = []
    links[-1]["linkinfo"]["info_data"]["vlan_filtering"] = 0
    assert not mobility_host(session)["passed"]
