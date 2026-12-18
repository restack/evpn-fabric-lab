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
            for peer in (["leaf2"] if changed else ["leaf2", "border1"] if wrong else LEAVES) if peer != leaf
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


@pytest.mark.parametrize("leaf", ["leaf2", "border1"])
def test_remaining_vteps_stop_flooding_to_leaf1_but_not_each_other(run, leaf):
    mappings(run)
    original = run.responses[leaf, irb.FDB][0]
    assert original["dst"] == run.manifest["nodes"]["leaf1"]["vtep"]
    mappings(run, wrong=True)
    check(run, "vni-mismatch", "during")
    rows = run.responses[leaf, irb.FDB]
    rows.append(original)
    check(run, "vni-mismatch", "during", passes=False)
    rows.clear()
    check(run, "vni-mismatch", "during", passes=False)


LINKS = ("ip", "-j", "-d", "link", "show")
VLANS = ("bridge", "-j", "vlan", "show")
MACS = tenants.command("show evpn mac vni 10210 json")
PREFIX = f"[2]:[0]:[48]:[{MAC}]"


def test_move_disconnects_before_connecting_and_announces_after_each_switch(run):
    actions = access.actions(run.manifest, "mac-move", "spine1")
    assert [act.node for act in actions] == ["hostf", "hostf"]
    garp = ("arping", "-U", "-I", "brtest", "-c", "1", "-w", "1", "192.168.30.19")
    assert [" ".join(cmd) for action in actions for cmd in action.commands] == [
        "bridge vlan del dev eth8 vid 1",
        "bridge vlan add dev eth3 vid 1 pvid untagged",
        " ".join(garp),
    ]
    assert [" ".join(action.restore) for action in reversed(actions)] == [
        "bridge vlan del dev eth3 vid 1",
        "bridge vlan add dev eth8 vid 1 pvid untagged",
    ]
    assert access.cleanup(run.manifest, "mac-move", "spine1") == (("hostf", garp),)


def mobility(run, moved=False, sequence=0):
    replies, m = run.responses, run.manifest
    origin, active, port = ("border1", "eth3", "eth6") if moved else ("leaf2", "eth8", "eth7")
    link = {"flags": ["UP", "LOWER_UP"], "mtu": 1500}
    replies["hostf", LINKS] = [
        {**link, "ifname": "brtest", "address": MAC,
         "linkinfo": {"info_kind": "bridge", "info_data": {"vlan_filtering": 1, "vlan_default_pvid": 0}}},
        *[{**link, "ifname": name, "master": "brtest",
           "linkinfo": {"info_kind": "veth", "info_slave_kind": "bridge",
                        "info_slave_data": {"state": "forwarding", "learning": True, "vlan_tunnel": False,
                                            "neigh_suppress": False, "neigh_vlan_suppress": False, "flood": True,
                                            "bcast_flood": True}}} for name in ("eth8", "eth3")],
    ]
    replies["hostf", VLANS] = [
        {"ifname": name, "vlans": [{"vlan": 1, "flags": ["PVID", "Egress Untagged"]}]} for name in ("brtest", active)
    ]
    rd = m["convergence"]["rds"][origin]
    communities = ["RT:65530:10210"]
    if sequence:
        communities.append(f"MM:{sequence}")
    routes = [(origin, rd, PREFIX, "10210", communities, ())]
    replies["leaf1", irb.TYPE2] = irb.evpn_table(m, "leaf1", routes)
    best, other = irb.paths_of(replies, "leaf1", irb.TYPE2, rd, PREFIX)
    best["bestpath"] = {"overall": True}
    best["multipath"] = other["multipath"] = True
    for leaf in LEAVES:
        if leaf == origin:
            zebra = {"type": "local", "intf": port, "vlan": 210, "localSequence": sequence}
            fdb = [{"mac": MAC, "ifname": port, "master": "br0", "flags": [], "vlan": 210, "state": ""}]
        else:
            vtep = m["nodes"][origin]["vtep"]
            zebra = {"type": "remote", "remoteVtep": vtep, "remoteSequence": sequence}
            fdb = [{"mac": MAC, "ifname": "vx0", "master": "br0", "vlan": 210, "flags": ["extern_learn"], "state": ""},
                   {"mac": MAC, "ifname": "vx0", "dst": vtep, "src_vni": 10210, "flags": ["self", "extern_learn"], "state": ""}]
        replies[leaf, MACS] = {"macs": {MAC: {**zebra, "isDuplicate": False}}, "numMacs": 1}
        replies[leaf, irb.FDB] = fdb


@pytest.mark.parametrize("phase", ["before", "during", "after", "prune"])
@pytest.mark.parametrize("fault", ["stale", "unused", "no best", "two best", "unselected"])
def test_move_requires_current_selected_paths(run, phase, fault):
    mobility(run)
    before = check(run, "mac-move") if phase != "before" else None
    if phase == "prune":
        phase = "after"
        mobility(run, True, 1)
        orphan = run.responses["leaf2", irb.FDB][1]
        mobility(run, False, 2)
        run.responses["leaf2", irb.FDB].append(orphan)
    else:
        mobility(run, phase == "during", {"before": 0, "during": 1, "after": 2}[phase])
    owner = "border1" if phase == "during" else "leaf2"
    rd = run.manifest["convergence"]["rds"][owner]
    best, other = irb.paths_of(run.responses, "leaf1", irb.TYPE2, rd, PREFIX)
    match fault:
        case "stale":
            other["stale"] = True
        case "unused":
            best["nexthops"][0]["used"] = False
        case "no best":
            del best["bestpath"]
        case "two best":
            other["bestpath"] = {"overall": True}
        case "unselected":
            del other["multipath"]
    with pytest.raises(ValueError):
        access.measure(Session(run, 0), "mac-move", "spine1", phase, before)


@pytest.mark.parametrize("initial", [0, 4])
def test_move_requires_next_sequence_and_restore_increments_again(run, initial):
    mobility(run, sequence=initial)
    before = check(run, "mac-move")
    mobility(run, True, initial + 1)
    check(run, "mac-move", "during", before)
    mobility(run, True, initial + 2)
    check(run, "mac-move", "during", before, passes=False)
    mobility(run, False, initial)
    check(run, "mac-move", "after", before, passes=False)
    mobility(run, False, initial + 2)
    check(run, "mac-move", "after", before)


@pytest.fixture
def moved(run):
    mobility(run)
    before = check(run, "mac-move")
    mobility(run, True, 1)
    return run, before


@pytest.mark.parametrize("fault", ["sequence", "peer", "nexthop", "rd", "stale"])
def test_both_reflectors_must_agree_on_unique_new_location(moved, fault):
    run, before = moved
    table = run.responses["leaf1", irb.TYPE2]
    rd = "10.255.0.13:10210"
    path = table[rd][PREFIX]["paths"][1][0]
    if fault == "sequence":
        path["extendedCommunity"]["string"] = "ET:8 RT:65530:10210"
    elif fault == "peer":
        path["peer"]["peerId"] = "10.255.0.1"
    elif fault == "nexthop":
        path["nexthops"][0]["ip"] = "10.254.0.12"
    elif fault == "rd":
        table["10.255.0.12:10210"] = table.pop(rd)
    else:
        table["10.255.0.12:10210"] = table[rd]
        table.update(numPrefix=2, numPaths=4)
    check(run, "mac-move", "during", before, passes=False)


@pytest.mark.parametrize("leaf", LEAVES)
def test_fdb_and_nonduplicate_zebra_required_on_each_leaf(moved, leaf):
    run, before = moved
    zebra = run.responses[leaf, MACS]["macs"][MAC]
    zebra["isDuplicate"] = True
    check(run, "mac-move", "during", before, passes=False)
    zebra["isDuplicate"] = False
    run.responses[leaf, irb.FDB].pop()
    check(run, "mac-move", "during", before, passes=False)


def test_only_the_old_vxlan_self_row_can_remain_on_local_leaf(moved):
    run, before = moved
    rows = run.responses["border1", irb.FDB]
    rows.append({"mac": MAC, "ifname": "vx0", "dst": "10.254.0.12", "src_vni": 10210,
                 "flags": ["self", "extern_learn"], "state": ""})
    check(run, "mac-move", "during", before)
    rows.append(run.responses["leaf2", irb.FDB][0])
    check(run, "mac-move", "during", before, passes=False)
    rows.pop()
    rows[-1]["dst"] = "10.254.0.11"
    check(run, "mac-move", "during", before, passes=False)


@pytest.mark.parametrize("phase", ["before", "during", "after"])
def test_host_switch_requires_both_members_and_only_one_active_vid(run, phase):
    mobility(run)
    before = check(run, "mac-move") if phase != "before" else None
    mobility(run, phase == "during", {"before": 0, "during": 1, "after": 2}[phase])
    vlans = run.responses["hostf", VLANS]
    vlans.append({**vlans[1], "ifname": "eth8" if phase == "during" else "eth3"})
    check(run, "mac-move", phase, before, passes=False)
    vlans.pop()
    run.responses["hostf", LINKS][1]["master"] = None
    check(run, "mac-move", phase, before, passes=False)


@pytest.mark.parametrize("phase", ["before", "after"])
def test_preflight_and_repair_reject_even_orphaned_self_row(run, phase):
    mobility(run)
    before = None
    if phase == "after":
        before = check(run, "mac-move")
        mobility(run, False, 2)
    run.responses["leaf2", irb.FDB].append({"mac": MAC, "ifname": "vx0", "dst": "10.254.0.13", "src_vni": 10210,
                                           "flags": ["self", "extern_learn"], "state": ""})
    check(run, "mac-move", phase, before, passes=False)


@pytest.mark.parametrize("leaf,conflict", [
    ("border1", {"remoteVtep": "10.254.0.12"}),
    ("leaf2", {"intf": "eth7", "vlan": 210}),
    ("leaf1", {"remoteSequence": True}),
])
def test_zebra_must_show_only_the_current_location_and_numeric_sequence(moved, leaf, conflict):
    run, before = moved
    run.responses[leaf, MACS]["macs"][MAC].update(conflict)
    check(run, "mac-move", "during", before, passes=False)


def test_missing_reflector_in_inventory_cannot_reduce_required_evidence(run):
    mobility(run)
    del run.manifest["nodes"]["spine2"]
    with pytest.raises(ValueError):
        check(run, "mac-move")


@pytest.mark.parametrize("conflict", [
    None, "no orphan", "foreign", "duplicate", "not local", "wrong port",
    "different VLAN", "unmatched sequence", "already present", "standby active",
])
def test_prune_only_the_learned_tunnel_left_by_the_return_move(run, conflict):
    mobility(run)
    before = check(run, "mac-move")
    mobility(run, False, 2)
    rows = run.responses["leaf2", irb.FDB]
    orphan = {"mac": MAC, "ifname": "vx0", "dst": "10.254.0.13", "src_vni": 10210,
              "flags": ["self", "extern_learn"], "state": ""}
    rows.append(orphan)
    match conflict:
        case "no orphan":
            rows.pop()
        case "foreign":
            orphan["dst"] = "10.254.0.11"
        case "duplicate":
            rows.append(orphan)
        case "not local":
            rows.pop(0)
        case "wrong port":
            rows[0]["ifname"] = "eth9"
        case "different VLAN":
            rows[0]["vlan"] = 211
        case "unmatched sequence":
            run.responses["leaf2", MACS]["macs"][MAC]["localSequence"] = 3
        case "already present":
            before["fdb"]["leaf2"].append(orphan)
        case "standby active":
            run.responses["hostf", VLANS].append({"ifname": "eth3", "vlans": [{"vlan": 1, "flags": []}]})
    expected, observed = access.measure(Session(run, 0), "mac-move", "spine1", "after", before)
    original = copy.deepcopy(observed)
    cmd = access.prune_command(run.manifest, before, expected, observed)
    assert observed == original
    if conflict is None:
        assert cmd == ("bridge", "fdb", "del", MAC, "dev", "vx0", "dst", "10.254.0.13", "src_vni", "10210", "self")
    else:
        assert cmd is None
