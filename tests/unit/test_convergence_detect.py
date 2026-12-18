import json
from unittest.mock import Mock

import pytest

from scripts import convergence_detect as detect
from scripts import render
from scripts.verify import Session
from tests.unit import test_verify_irb_routes as irb
from tests.unit.test_convergence_fabric import IPV4, KERNEL, LINK, snapshot
from tests.unit.test_verify_overlay import FakeRun

BFD = ("vtysh", "-c", "show bfd peers json")
VRF = ("ip", "-j", "route", "show", "vrf", "tenant-a")
ANCHORS = [
    {"type": "unreachable", "dst": "default", "metric": 4278198272, "flags": []},
    {"dst": "192.168.10.0/24", "dev": "vlan10", "protocol": "kernel", "scope": "link",
     "prefsrc": "192.168.10.1", "flags": []},
]
HOST = {"dst": "192.168.20.12", "gateway": "10.254.0.12", "dev": "vlan4001", "protocol": "bgp",
        "metric": 20, "nhid": 43, "flags": ["onlink"]}
CE = dict(HOST, dst="203.0.113.0/24", gateway="10.254.0.13", nhid=45)


@pytest.fixture
def lab(tmp_path):
    return render.render("07-failure-convergence", "plan", tmp_path)


def matches(tmp_path, lab, replies, scenario, goal, spine="spine1"):
    run = FakeRun(tmp_path, replies, lab)
    run.exec = Mock(wraps=run.exec)
    try:
        expected, observed = detect.sample(Session(run, 0), scenario, spine, goal)
    except ValueError:
        return False
    run.exec.assert_called_once()
    return json.dumps(expected, sort_keys=True) == json.dumps(observed, sort_keys=True)


@pytest.mark.parametrize(("scenario", "goals"), [
    ("active-uplink-down", ("carrier", "peer", "route")),
    ("spine-down", ("carrier", "peer", "route")),
    ("overlay-peer-down", ("peer", "route")),
    ("silent-link", ("peer", "route")),
    ("bfd-link", ("bfd", "peer", "route")),
    ("vtep-down", ("peer", "route")),
    ("l3rt-mismatch", ("route",)),
    ("type5-withdraw", ("route",)),
    ("vni-mismatch", ()), ("mtu-too-small", ()), ("mac-move", ()),
])
def test_independent_goals(lab, scenario, goals):
    assert detect.goals(lab, scenario, "spine2") == goals


def test_reject_out_of_scope_samples(tmp_path, lab):
    for scenario, spine in (("unknown", "spine1"), ("silent-link", "leaf1")):
        with pytest.raises(ValueError):
            detect.goals(lab, scenario, spine)
    with pytest.raises(ValueError):
        detect.sample(Session(FakeRun(tmp_path, {}, lab), 0), "silent-link", "spine1", "bfd")


@pytest.mark.parametrize("scenario", ["active-uplink-down", "spine-down", "silent-link", "bfd-link", "overlay-peer-down"])
@pytest.mark.parametrize("spine", ["spine1", "spine2"])
def test_only_the_chosen_path_fails(tmp_path, lab, scenario, spine):
    lab["links"][1]["b_if"] = "eth8"
    before = snapshot(tmp_path).responses
    during = snapshot(tmp_path, scenario, spine).responses
    other = "spine2" if spine == "spine1" else "spine1"
    for goal in ("peer", "route"):
        assert matches(tmp_path, lab, during, scenario, goal, spine)
        assert not matches(tmp_path, lab, before, scenario, goal, spine)
        assert not matches(tmp_path, lab, during, scenario, goal, other)


def test_carrier_requires_leaf_side_signal(tmp_path, lab):
    lab["links"][1]["b_if"] = "eth8"
    row = {"ifname": "eth8", "flags": ["NO-CARRIER", "UP", "BROADCAST", "MULTICAST"], "operstate": "DOWN"}
    reply = {("leaf1", (*LINK, "dev", "eth8")): [row]}
    assert matches(tmp_path, lab, reply, "spine-down", "carrier", "spine2")
    for flags in ([], ["UP"], ["UP", "LOWER_UP"], ["NO-CARRIER"], "NO-CARRIER UP"):
        row["flags"] = flags
        assert not matches(tmp_path, lab, reply, "active-uplink-down", "carrier", "spine2")


def test_bfd_requires_the_correct_leaf_session(tmp_path, lab):
    lab["links"][1]["b_if"] = "eth8"
    down = {"peer": "10.0.0.2", "local": "10.0.0.3", "interface": "eth8", "vrf": "default", "multihop": False,
            "type": "dynamic", "status": "down", "diagnostic": "control detection time expired"}
    assert matches(tmp_path, lab, {("leaf1", BFD): [down]}, "bfd-link", "bfd", "spine2")
    for rows in ([], {}, [down, down], [dict(down, peer="10.0.0.0")], [dict(down, status="up")],
                 [dict(down, local="10.0.0.1")], [dict(down, interface="eth2")], [dict(down, multihop=0)]):
        assert not matches(tmp_path, lab, {("leaf1", BFD): rows}, "bfd-link", "bfd", "spine2")


@pytest.mark.parametrize("diagnostic", ["neighbor signaled session down", "ok", None])
def test_only_a_local_timeout_can_time_bfd_loss(tmp_path, lab, diagnostic):
    peer = {"peer": "10.0.0.0", "local": "10.0.0.1", "interface": "eth1", "vrf": "default", "multihop": False,
            "type": "dynamic", "status": "down", "remote-diagnostic": "control detection time expired"}
    if diagnostic is not None:
        peer["diagnostic"] = diagnostic
    assert not matches(tmp_path, lab, {("leaf1", BFD): [peer]}, "bfd-link", "bfd")


def test_missing_failed_link_cannot_look_like_peer_loss(tmp_path, lab):
    lab["links"] = [row for row in lab["links"] if (row["a"], row["b"]) != ("spine1", "leaf1")]
    summary = snapshot(tmp_path).responses["leaf1", IPV4]
    del summary["peers"]["10.0.0.0"]
    summary["peerCount"] = 1
    assert not matches(tmp_path, lab, {("leaf1", IPV4): summary}, "silent-link", "peer")


def test_vtep_isolation_requires_both_ipv4_sessions_down(tmp_path, lab):
    reply = snapshot(tmp_path, "spine-down").responses
    peers = reply["leaf2", IPV4]["peers"]
    assert not matches(tmp_path, lab, reply, "vtep-down", "peer")
    peers["10.0.0.6"]["state"] = "Idle"
    assert matches(tmp_path, lab, reply, "vtep-down", "peer")
    peers.clear()
    assert not matches(tmp_path, lab, reply, "vtep-down", "peer")


@pytest.mark.parametrize("change", [
    {"weight": 2}, {"nhid": False}, {"flags": ["linkdown"]}, {"dst": "10.254.0.13"}, {"dev": "eth1"}, {"protocol": "kernel"},
    {"gateway": "10.0.0.0"}, {"nexthops": [{"gateway": "10.0.0.0", "dev": "eth1"}]},
])
def test_kernel_must_show_only_usable_survivor(tmp_path, lab, change):
    lab["links"][1]["b_if"] = "eth8"
    reply = snapshot(tmp_path, "silent-link").responses
    assert matches(tmp_path, lab, reply, "silent-link", "route")
    reply["leaf1", KERNEL][0].update(change)
    assert not matches(tmp_path, lab, reply, "silent-link", "route")


def test_overlay_needs_live_host_b_path(tmp_path, lab):
    reply = snapshot(tmp_path, "overlay-peer-down").responses
    table = reply["leaf1", irb.TYPE2]
    path = table["10.255.0.12:10020"][irb.HOSTB]["paths"][0][0]
    path["stale"] = True
    assert not matches(tmp_path, lab, reply, "overlay-peer-down", "route")
    reply["leaf1", irb.TYPE2] = {"numPaths": 0, "numPrefix": 0}
    assert not matches(tmp_path, lab, reply, "overlay-peer-down", "route")


@pytest.mark.parametrize(("scenario", "remaining"), [
    ("vtep-down", [CE]), ("type5-withdraw", [HOST]), ("l3rt-mismatch", []),
])
def test_withdrawal_requires_populated_correct_vrf(tmp_path, lab, scenario, remaining):
    rows = [*ANCHORS, *remaining]
    assert matches(tmp_path, lab, {("leaf1", VRF): rows[::-1]}, scenario, "route")
    for wrong in ([], rows[1:], [*ANCHORS, HOST, CE], [*rows, HOST, HOST],
                  [ANCHORS[0], dict(ANCHORS[1], dev="vlan110"), *remaining]):
        assert not matches(tmp_path, lab, {("leaf1", VRF): wrong}, scenario, "route")
