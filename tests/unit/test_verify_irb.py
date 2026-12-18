from copy import deepcopy

import pytest
from test_verify_irb_routes import EXTERNAL, evpn_table, routed, stretched
from test_verify_overlay import FakeRun

from scripts import verify_irb
from scripts.verify import Session

TYPE3 = ("vtysh", "-c", "show bgp l2vpn evpn route detail type 3 json")
FDB = ("bridge", "-j", "fdb", "show")
ADDR = ("ip", "-j", "addr", "show")
ROUTES = ("ip", "-j", "route", "show")
NEIGH = ("ip", "-j", "neigh", "show", "nud", "all")
MACS = ("vtysh", "-c", "show evpn mac vni 10010 json")
MAC = "02:00:00:00:10:11"
GATEWAY = "02:00:00:00:00:0a"
IMET = "[3]:[0]:[32]:[10.254.0.12]"


def imet_table(manifest, node):
    routes = []
    for name, seg in manifest["irb"]["access"].items():
        info = manifest["nodes"][name]
        prefix = f"[3]:[0]:[32]:[{info['vtep']}]"
        routes.append((name, info["rd"], prefix, seg["vni"], ["RT:" + seg["rt"]], []))
    table = evpn_table(manifest, node, routes)
    for leaf, rd, prefix, vni, *_ in routes:
        for (row,) in table[rd][prefix]["paths"]:
            del row["vni"]
            row["pmsi"] = {"label": vni, "id": manifest["nodes"][leaf]["vtep"], "tunnelType": "Ingress Replication"}
    return table


@pytest.mark.parametrize("manifest", [EXTERNAL, routed(), stretched()])
def test_imet_agrees_with_the_originating_vlan_even_when_local_segment_is_different(tmp_path, manifest):
    for node, info in manifest["nodes"].items():
        if info["role"] == "leaf":
            run = FakeRun(tmp_path, {(node, TYPE3): imet_table(manifest, node)}, manifest)
            result = verify_irb.imet(Session(run, 0), node)
            assert result["passed"], result


@pytest.mark.parametrize("change", [
    lambda paths: paths.pop(),
    lambda paths: paths[1][0]["pmsi"].update(label=10010),
    lambda paths: paths[0][0]["pmsi"].update(id="10.254.0.13"),
    lambda paths: paths[1][0]["extendedCommunity"].update(string="RT:65530:10010 ET:8"),
    lambda paths: paths[0][0]["nexthops"][0].update(accessible=False),
    lambda paths: paths[1][0].update(originatorId="10.255.0.11"),
])
def test_a_global_route_needs_both_valid_reflections(tmp_path, change):
    manifest = routed()
    table = imet_table(manifest, "leaf1")
    paths = table["10.255.0.12:10020"][IMET]["paths"]
    change(paths)
    table["numPaths"] = 1 + len(paths)
    run = FakeRun(tmp_path, {("leaf1", TYPE3): table}, manifest)
    assert not verify_irb.imet(Session(run, 0), "leaf1")["passed"]


def learned_host():
    return {
        ("hosta", ADDR): [
            {"ifname": "lo", "addr_info": []},
            {"ifname": "eth1", "address": MAC, "flags": ["UP", "LOWER_UP"], "mtu": 1500,
             "addr_info": [{"family": "inet", "local": "192.168.10.11", "prefixlen": 24}]},
        ],
        ("hosta", ROUTES): [
            {"dst": "default", "gateway": "192.168.10.1", "dev": "eth1", "flags": []},
            {"dst": "192.168.10.0/24", "dev": "eth1", "protocol": "kernel", "scope": "link",
             "prefsrc": "192.168.10.11", "flags": []},
        ],
        ("hosta", NEIGH): [
            {"dst": "192.168.10.1", "dev": "eth1", "lladdr": GATEWAY, "state": ["REACHABLE"]},
            {"dst": "192.168.10.12", "dev": "eth1", "lladdr": "02:00:00:00:10:12", "state": ["STALE"]},
        ],
    }


def test_host_keeps_the_same_gateway_after_repeated_resolution(tmp_path):
    responses = learned_host()
    run = FakeRun(tmp_path, responses, stretched())
    for state in ("REACHABLE", "STALE", "DELAY", "PROBE"):
        responses["hosta", NEIGH][0]["state"] = [state]
        result = verify_irb.gateway(Session(run, 0), run.manifest["irb"]["access"]["leaf1"])
        assert result["passed"], result
        assert result["node"] == "hosta"
        assert result["observed"]["mac"] == GATEWAY
        assert len(result["evidence"].split()) == 3


@pytest.mark.parametrize("cmd, change", [
    (NEIGH, lambda rows: rows.clear()),
    (NEIGH, lambda rows: rows[0].update(state=["PERMANENT"])),
    (NEIGH, lambda rows: rows[0].update(lladdr="02:00:00:00:04:01")),
    (NEIGH, lambda rows: rows.append(deepcopy(rows[0]))),
    (NEIGH, lambda rows: rows[0].update(dev="eth8")),
    (ROUTES, lambda rows: rows[0].update(gateway="192.168.10.254")),
    (ROUTES, lambda rows: rows.append({"dst": "192.168.10.12", "dev": "eth1"})),
    (ADDR, lambda rows: rows[-1].update(mtu=1400)),
    (ADDR, lambda rows: rows[-1]["addr_info"][0].update(prefixlen=20)),
    (ADDR, lambda rows: rows[-1].update(address="02:00:00:00:10:12")),
])
def test_a_reply_cannot_replace_the_gateway_cache_and_route_evidence(tmp_path, cmd, change):
    responses = learned_host()
    change(responses["hosta", cmd])
    run = FakeRun(tmp_path, responses, stretched())
    assert not verify_irb.gateway(Session(run, 0), run.manifest["irb"]["access"]["leaf1"])["passed"]


def test_gateway_check_accepts_a_segment_without_an_irb_record(tmp_path):
    manifest = stretched()
    segment = manifest.pop("irb")["access"]["leaf1"]
    run = FakeRun(tmp_path, learned_host(), manifest)
    check = verify_irb.gateway(Session(run, 0), segment, check_id="tenants.gateway")
    assert (check["id"], check["node"], check["passed"]) == ("tenants.gateway", "hosta", True)


def test_host_mac_is_local_and_routed_segments_have_no_remote_l2_forwarding(tmp_path):
    fdb = [{"mac": MAC, "ifname": "eth3", "vlan": 10, "flags": [], "master": "br0", "state": ""}]
    local = {"type": "local", "intf": "eth3", "vlan": 10, "isDuplicate": False, "detectionCount": 0}
    run = FakeRun(tmp_path, {("leaf1", FDB): fdb, ("leaf1", MACS): {"numMacs": 1, "macs": {MAC: local}}}, routed())

    def verify():
        return verify_irb.local_mac(Session(run, 0), "leaf1")["passed"]

    assert verify()
    for key, wrong in (("intf", "eth2"), ("vlan", 20), ("isDuplicate", 0), ("isDuplicate", True)):
        original = local[key]
        local[key] = wrong
        assert not verify()
        local[key] = original
    for mac in ("00:00:00:00:00:00", "02:00:00:00:10:12"):
        fdb.append({"mac": mac, "ifname": "vx0", "dst": "10.254.0.12", "src_vni": 10010, "flags": ["self"]})
        assert not verify()
        fdb.pop()
    fdb.clear()
    assert not verify()
