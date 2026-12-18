import copy
import json

import pytest

from scripts import convergence_access as access
from scripts.verify import Session
from tests.unit import test_verify_irb_routes as irb
from tests.unit import test_verify_tenants_routes as tenants
from tests.unit.test_verify_overlay import FakeRun

FILTERS = ("bridge", "-j", "vni", "show")
TUNNELS = ("bridge", "-j", "vlan", "tunnelshow")
LEAVES = ("leaf1", "leaf2", "border1")
ZERO = "00:00:00:00:00:00"
MAC = "02:00:00:00:07:12"


@pytest.fixture
def run(tmp_path):
    m = copy.deepcopy(irb.EXTERNAL)
    routed = tenants.manifest()
    m.update(lab="07-failure-convergence", evpn=routed["evpn"], tenancy=routed["tenancy"])
    m["nodes"]["hostf"] = {"role": "host", "mac": MAC, "ip": "192.168.30.19"}
    m["links"].extend([
        {"a": "border1", "a_if": "eth6", "b": "hostf", "b_if": "eth3", "mtu": 1500},
        {"a": "leaf2", "a_if": "eth7", "b": "hostf", "b_if": "eth8", "mtu": 1500},
    ])
    m["convergence"] = {"vlan": 210, "vni": 10210, "bad_vni": 10215, "move_bridge": "brtest", "rt": "65530:10210",
                        "rds": {leaf: m["nodes"][leaf]["router_id"] + ":10210" for leaf in LEAVES}}
    return FakeRun(tmp_path, {}, m)


def check(run, scenario, phase="before", before=None, *, passes=True):
    expected, observed = access.measure(Session(run, 0), scenario, "spine1", phase, before)
    assert (json.dumps(expected, sort_keys=True) == json.dumps(observed, sort_keys=True)) is passes
    return observed


def test_inject_wrong_vni_and_reverse_each_step(run):
    run.manifest["evpn"]["vxlan"] = "vx9"
    run.manifest["nodes"]["leaf2"]["vtep"] = "10.254.0.99"
    actions = access.actions(run.manifest, "vni-mismatch", "spine2")
    assert all(action.node == "leaf1" for action in actions)
    assert [" ".join(cmd) for action in actions for cmd in action.commands] == [
        "bridge vni add dev vx9 vni 10215",
        "bridge vlan del dev vx9 vid 210 tunnel_info id 10210",
        "bridge vlan add dev vx9 vid 210 tunnel_info id 10215",
        "bridge vni del dev vx9 vni 10210",
        "bridge fdb append 00:00:00:00:00:00 dev vx9 dst 10.254.0.99 src_vni 10215 self",
    ]
    assert [" ".join(action.restore) for action in reversed(actions)] == [
        "bridge fdb del 00:00:00:00:00:00 dev vx9 dst 10.254.0.99 src_vni 10215 self",
        "bridge vni add dev vx9 vni 10210",
        "bridge vlan del dev vx9 vid 210 tunnel_info id 10215",
        "bridge vlan add dev vx9 vid 210 tunnel_info id 10210",
        "bridge vni del dev vx9 vni 10215",
    ]
    assert not access.cleanup(run.manifest, "vni-mismatch", "spine2")


def mappings(run, wrong=False):
    for leaf, vid in zip(LEAVES, (10, 20, None), strict=True):
        changed = wrong and leaf == "leaf1"
        vni = 10215 if changed else 10210
        tunnels = [{"vlan": 210, "tunid": vni}]
        filters = [{"vni": vni}]
        if vid:
            tunnels.append({"vlan": 4001, "vlanEnd": 4002, "tunid": 50001, "tunidEnd": 50002})
            filters.append({"vni": 50001, "vniEnd": 50002})
            for vlan in (vid, vid + 100):
                tunnels.append({"vlan": vlan, "tunid": 10000 + vlan})
                filters.append({"vni": 10000 + vlan})
        else:
            tunnels.append({"vlan": 4001, "tunid": 50001})
            filters.append({"vni": 50001})
        run.responses[leaf, TUNNELS] = [{"ifname": "vx0", "tunnels": tunnels}]
        run.responses[leaf, FILTERS] = [{"ifname": "vx0", "vnis": filters}]
        run.responses[leaf, irb.FDB] = [
            {"mac": ZERO, "ifname": "vx0", "src_vni": vni, "dst": run.manifest["nodes"][peer]["vtep"],
             "flags": ["self"], "state": "permanent"}
            for peer in (["leaf2"] if changed else LEAVES) if peer != leaf
        ]


def test_wrong_vni_requires_single_flood_destination_then_exact_repair(run):
    mappings(run)
    before = check(run, "vni-mismatch")
    mappings(run, wrong=True)
    check(run, "vni-mismatch", "during", before)
    check(run, "vni-mismatch", "after", before, passes=False)
    rows = run.responses["leaf1", irb.FDB]
    rows.extend(rows)
    check(run, "vni-mismatch", "during", before, passes=False)
    rows.pop()
    rows[0]["dst"] = "10.254.0.13"
    check(run, "vni-mismatch", "during", before, passes=False)
    mappings(run)
    check(run, "vni-mismatch", "after", before)


@pytest.mark.parametrize("leaf", LEAVES)
def test_reject_preexisting_vni_or_fdb_even_without_flood_row(run, leaf):
    mappings(run)
    run.responses[leaf, FILTERS][0]["vnis"].append({"vni": 10215})
    check(run, "vni-mismatch", passes=False)
    mappings(run)
    run.responses[leaf, irb.FDB].append({"mac": MAC, "ifname": "vx0", "src_vni": 10215, "dst": "10.254.0.13"})
    check(run, "vni-mismatch", passes=False)


def test_wrong_mapping_on_receiver_or_overlapping_tenant_fails(run):
    mappings(run)
    before = check(run, "vni-mismatch")
    mappings(run, wrong=True)
    run.responses["leaf2", TUNNELS][0]["tunnels"][0]["tunid"] = 10215
    check(run, "vni-mismatch", "during", before, passes=False)
    mappings(run, wrong=True)
    run.responses["leaf1", TUNNELS][0]["tunnels"][-1]["tunid"] = 10010
    check(run, "vni-mismatch", "during", before, passes=False)
