from types import SimpleNamespace

import pytest

from scripts import convergence_plan as plan, fault, render
from scripts.convergence import link
from scripts.runtime import CORE_CONVERGENCE, OPTIONAL_CONVERGENCE


@pytest.fixture
def lab(tmp_path):
    m = render.render("07-failure-convergence", "plan", tmp_path / "r")
    return fault.FaultRun(SimpleNamespace(path=tmp_path, manifest=m), "active-uplink-down")


@pytest.mark.parametrize("scenario", CORE_CONVERGENCE + OPTIONAL_CONVERGENCE)
def test_actions_bound_to_selected_path_and_lab(lab, scenario):
    m = lab.run.manifest
    link(m, "spine2", "leaf2")["a_if"] = "eth8"
    link(m, "spine2", "leaf1")["a_if"] = "eth9"
    cuts = [fault.Action("leaf1", ("drop",), ("clear",))]
    tc = SimpleNamespace(actions=lambda: cuts)
    actions, cleanup = plan.changes(m, scenario, "spine2", tc)
    assert actions and all(a.restore for a in actions)
    down = [a.apply[4] for a in actions if a.apply[-1] == "down"]
    if scenario == "active-uplink-down":
        assert down == ["eth9"] and actions[0].node == "spine2"
    elif scenario == "spine-down":
        assert set(down) == {"eth3", "eth8", "eth9"} and {a.node for a in actions} == {"spine2"}
    elif scenario == "overlay-peer-down":
        assert actions == [fault.Action("leaf1", fault.vty(65101, "neighbor 10.255.0.2 shutdown"),
                                       fault.vty(65101, "no neighbor 10.255.0.2 shutdown"))]
    elif scenario == "vtep-down":
        assert down == ["eth2", "eth8"]
    elif scenario == "mtu-too-small":
        action, = actions
        assert action.node == "spine2"
        assert action.apply[-3:] == ("eth8", "mtu", "1500")
        assert action.restore[-3:] == ("eth8", "mtu", "1600")
        assert set(cleanup) == {(n, fault.FLUSH_PMTU) for n in ("leaf1", "leaf2", "hosta", "hostb")}
    elif scenario in OPTIONAL_CONVERGENCE:
        assert actions == cuts
    elif scenario == "mac-move":
        assert cleanup[0][0] == "hostf" and cleanup[0][1][0] == "arping"
    else:
        assert not cleanup and len({a.node for a in actions}) == 1


@pytest.mark.parametrize("damage", ["", "early", "missing", "wrong-vtep", "wrong-vni", "extra"])
def test_wait_for_both_remote_mac_entries_on_the_restored_vni(lab, damage):
    m = lab.run.manifest
    link(m, "leaf1", "hoste")["a_if"] = "eth7"
    guard = plan.access.hold_source(m)
    assert guard.apply == ("bridge", "vlan", "set", "dev", "eth7", "vid", "210", "state", "learning")
    assert guard.restore == (*guard.apply[:-1], "forwarding")
    state = "forwarding" if damage == "early" else "learning"
    rows = {}
    for leaf, mac, vtep in (("leaf1", "02:00:00:00:07:12", "10.254.0.12"), ("leaf2", "02:00:00:00:07:11", "10.254.0.11")):
        rows[leaf] = [
            {"mac": mac, "ifname": "vx0", "vlan": 210, "master": "br0", "flags": ["extern_learn"], "state": ""},
            {"mac": mac, "ifname": "vx0", "dst": vtep, "src_vni": 10210, "flags": ["self", "extern_learn"], "state": ""},
        ]
    if damage == "missing":
        rows["leaf1"].pop(0)
    if damage == "wrong-vtep":
        rows["leaf2"][1]["dst"] = "10.254.0.13"
    if damage == "wrong-vni":
        rows["leaf1"][1]["src_vni"] = 10211
    if damage == "extra":
        rows["leaf2"].append(rows["leaf2"][0])

    def show(node, *args):
        if args == ("bridge", "-d", "vlan", "show", "dev", "eth7"):
            assert node == "leaf1"
            return [{"ifname": "eth7", "vlans": [{"vlan": 210, "flags": ["PVID", "Egress Untagged"], "state": state}]}]
        assert args == ("bridge", "fdb", "show")
        return rows[node]

    want, seen = plan.access.relearn(SimpleNamespace(manifest=m, iproute_json=show))
    assert (seen == want) == (not damage)


def test_mtu_probe_requires_only_affected_spine_egress_reduced(lab):
    m = lab.run.manifest
    rows = {s: [{"ifname": a["a_if"], "mtu": a["mtu"]} for a in m["links"] if a["a"] == s]
            for s in ("spine1", "spine2")}
    fake = SimpleNamespace(manifest=m, iproute_json=lambda name, *a: rows[name])
    for during, change, matches in [(False, "", True), (True, "", False), (True, "spine2", True),
                                    (False, "spine2", False), (True, "spine1", False)]:
        for s in rows:
            rows[s][1]["mtu"] = 1500 if s == change else 1600
        want, actual = plan.mtus(fake, "spine2", during)
        assert (want == actual) is matches


@pytest.mark.parametrize("scenario,spine", [("noop", "spine1"), ("spine-down", "leaf1"), ("l3rt-mismatch", "spine3")])
def test_invalid_fault_or_non_spine_cannot_modify_devices(lab, scenario, spine):
    with pytest.raises(ValueError):
        plan.changes(lab.run.manifest, scenario, spine, None)
