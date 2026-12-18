import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from scripts import render
from scripts.convergence_tc import Harness
from scripts.fault import FaultRun


@pytest.fixture
def lab(tmp_path):
    m = render.render("07-failure-convergence", "tc", tmp_path)

    def read(node, *args):
        if args[-1] == "show running-config":
            return f"router bgp {m['nodes'][node]['asn']}\n!\nend\n"
        if args[:3] == ("tc", "-j", "qdisc"):
            return '[{"kind":"noqueue","root":true}]'
        return "[]"

    run = SimpleNamespace(path=tmp_path, manifest=m, exec=Mock(side_effect=read))
    return FaultRun(run, "bfd-link")


def changes(lab):
    return [(event["node"], " ".join(event["argv"])) for event in lab.events]


def test_active_link_uses_inventory_at_both_ends(lab):
    lab.run.manifest["links"][1].update(a_if="eth6", b_if="eth9")
    h = Harness(lab)
    h.prepare("spine2")
    apply = [(a.node, " ".join(a.apply)) for a in h.actions()]
    assert len(apply) == 2
    for node, dev, peer, asn in (("leaf1", "eth9", "10.0.0.2", 65101), ("spine2", "eth6", "10.0.0.3", 65000)):
        assert (node, f"tc qdisc add dev {dev} clsact") in changes(lab)
        assert (node, f"vtysh -c configure terminal -c router bgp {asn} -c neighbor {peer} bfd") in changes(lab)
        assert any(n == node and f"filter add dev {dev} ingress" in cmd
                   and cmd.endswith("matchall action drop") for n, cmd in apply)
        assert any(a.node == node and f"filter del dev {dev} ingress" in " ".join(a.restore) for a in h.actions())
    assert h.cleanup()
    assert len(changes(lab)) == 8
    assert ("leaf1", "tc qdisc del dev eth9 clsact") in changes(lab)
    assert any(n == "spine2" and cmd.endswith("no neighbor 10.0.0.3 bfd") for n, cmd in changes(lab))


@pytest.mark.parametrize(("marker", "busy"), [
    ("qdisc", '[{"kind":"noqueue","root":true},{"kind":"clsact"}]'),
    ("ingress", '[{"kind":"matchall"}]'),
    ("egress", '[{"kind":"flower"}]'),
    ("show bfd peers json", '[{"status":"down"}]'),
    ("show running-config", "router bgp 65000\n neighbor 10.0.0.1 bfd\n!\nend\n"),
    ("show bfd peers json", "{}"),
    ("qdisc", "[]"),
])
def test_existing_or_unknown_state_prevents_all_mutations(lab, marker, busy):
    normal = lab.run.exec.side_effect
    lab.run.exec.side_effect = lambda n, *a: busy if n == "spine1" and marker in a else normal(n, *a)
    h = Harness(lab)
    with pytest.raises(ValueError):
        h.prepare("spine1")
    assert h.cleanup()
    assert changes(lab) == []
    assert any(not check["passed"] for check in lab.checks)


def test_partial_setup_never_deletes_a_rejected_qdisc(lab):
    normal = lab.run.exec.side_effect

    def fail(node, *args):
        if node == "spine1" and args[:3] == ("tc", "qdisc", "add"):
            raise RuntimeError("File exists")
        return normal(node, *args)

    lab.run.exec.side_effect = fail
    h = Harness(lab)
    with pytest.raises(RuntimeError):
        h.prepare("spine1")
    assert h.cleanup()
    assert ("leaf1", "tc qdisc del dev eth1 clsact") in changes(lab)
    assert ("spine1", "tc qdisc del dev eth1 clsact") not in changes(lab)


def test_continue_after_failed_reversal(lab):
    h = Harness(lab)
    h.prepare("spine1")
    lab.run.exec.side_effect = RuntimeError("unavailable")
    assert not h.cleanup()
    assert len([e for e in lab.events if e["ok"] is False]) == 4
    assert any(not check["passed"] and "unavailable" in str(check) for check in lab.checks)


def test_mtu_df_only_for_leaf_pair_vxlan_on_all_paths(lab):
    lab.scenario = "mtu-too-small"
    h = Harness(lab)
    h.prepare("")
    assert h.actions() == []
    assert len(changes(lab)) == 8
    for src, dst in (("leaf1", "leaf2"), ("leaf2", "leaf1")):
        nodes = lab.run.manifest["nodes"]
        for dev in ("eth1", "eth2"):
            assert (src, f"tc filter add dev {dev} egress protocol ip flower "
                    f"src_ip {nodes[src]['vtep']} dst_ip {nodes[dst]['vtep']} ip_proto udp dst_port 4789 "
                    "action pedit munge offset 6 u16 set 0x4000 retain 0x4000 pipe action csum ip4h") in changes(lab)
    assert h.cleanup()
    assert sum("qdisc del" in cmd for _, cmd in changes(lab)) == 4


def test_unrelated_scenarios_are_untouched(lab):
    lab.scenario = "spine-down"
    h = Harness(lab)
    h.prepare("spine1")
    assert h.actions() == []
    assert h.cleanup()
    lab.run.exec.assert_not_called()


def sample(lab, phase):
    dark = phase == "during"
    state = {}
    for node, local, peer in (("leaf1", "10.0.0.1", "10.0.0.0"), ("spine1", "10.0.0.0", "10.0.0.1")):
        bfd = {"interface": "eth1", "multihop": False, "vrf": "default", "type": "dynamic",
               "local": local, "peer": peer, "status": "down" if dark else "up",
               "diagnostic": "control detection time expired" if dark else "ok"}
        rule = {"protocol": "all", "pref": 49152, "kind": "matchall", "chain": 0}
        action = {"kind": "gact", "control_action": {"type": "drop"}, "stats": {"drops": 7, "packets": 7}}
        if node == "leaf1":
            action["prob"] = {"random_type": "none", "control_action": {"type": "pass"}, "val": 0}
        state[node] = {
            "bfd": [bfd] if lab.scenario == "bfd-link" else [],
            "tc": [rule, {**rule, "options": {"actions": [action]}}] if dark else [],
            "ip": [{"ifname": "eth1", "flags": ["UP", "LOWER_UP"], "operstate": "UP"}],
        }

    def read(node, tool, *args):
        return json.dumps(state[node]["bfd" if tool == "vtysh" else tool])

    return state, SimpleNamespace(manifest=lab.run.manifest, exec=read,
                                  iproute_json=lambda n, t, *a: json.loads(read(n, t, *a)))


@pytest.mark.parametrize("scenario", ["silent-link", "bfd-link"])
@pytest.mark.parametrize("phase", ["before", "during", "after"])
def test_prove_both_ends_in_each_phase(lab, scenario, phase):
    lab.scenario = scenario
    h = Harness(lab)
    h.prepare("spine1")
    if scenario == "silent-link":
        assert all("vtysh" not in cmd for _, cmd in changes(lab))
    _, session = sample(lab, phase)
    expected, observed = h.measure(session, phase)
    assert expected and observed == expected


@pytest.mark.parametrize("node", ["leaf1", "spine1"])
@pytest.mark.parametrize("error", ["carrier", "unexpected bfd", "status", "peer", "diagnostic",
                                   "extra session", "missing drop", "stale drop", "wrong action"])
def test_reject_incomplete_or_inconsistent_evidence(lab, node, error):
    if error == "unexpected bfd":
        lab.scenario = "silent-link"
    h = Harness(lab)
    h.prepare("spine1")
    phase = "after" if error == "stale drop" else "during"
    state, session = sample(lab, phase)
    endpoint = state[node]
    match error:
        case "carrier":
            endpoint["ip"][0]["flags"].remove("LOWER_UP")
        case "unexpected bfd":
            endpoint["bfd"].append({"status": "down"})
        case "status":
            endpoint["bfd"][0]["status"] = "up"
        case "peer":
            endpoint["bfd"][0]["peer"] = "10.0.0.99"
        case "diagnostic":
            endpoint["bfd"][0]["diagnostic"] = "administratively down"
        case "extra session":
            endpoint["bfd"] *= 2
        case "missing drop":
            endpoint["tc"].clear()
        case "stale drop":
            endpoint["tc"] = sample(lab, "during")[0][node]["tc"]
        case "wrong action":
            endpoint["tc"][1]["options"]["actions"][0]["control_action"]["type"] = "pass"
    expected, observed = h.measure(session, phase)
    assert expected != observed


@pytest.mark.parametrize("drops", [0, True, "7", -1])
def test_invalid_drop_counts_on_either_end_cannot_pass(lab, drops):
    h = Harness(lab)
    h.prepare("spine1")
    for node in ("leaf1", "spine1"):
        state, session = sample(lab, "during")
        state[node]["tc"][1]["options"]["actions"][0]["stats"]["drops"] = drops
        expected, observed = h.measure(session, "during")
        assert expected != observed


@pytest.mark.parametrize("scenario", ["silent-link", "bfd-link"])
@pytest.mark.parametrize("change", [
    {"stats": {"packets": 13, "drops": 6}},
    {"stats": {"packets": 1, "drops": 2}},
    {"stats": {"packets": True, "drops": 1}},
    {"stats": {"packets": 7.0, "drops": 7}},
    {"stats": {"drops": 7}},
    {"prob": {"random_type": "determ", "control_action": {"type": "pass"}, "val": 2}},
    {"prob": {"random_type": "netrand", "val": 0}},
    {"prob": {"random_type": "none", "val": 2}},
])
def test_silent_link_requires_unconditional_loss_of_every_packet(lab, scenario, change):
    lab.scenario = scenario
    h = Harness(lab)
    h.prepare("spine1")
    state, session = sample(lab, "during")
    state["leaf1"]["tc"][1]["options"]["actions"][0].update(change)
    expected, observed = h.measure(session, "during")
    assert expected != observed


def test_cleanup_checks_for_leftovers_even_when_commands_succeed(lab):
    h = Harness(lab)
    h.prepare("spine1")
    normal = lab.run.exec.side_effect
    lab.run.exec.side_effect = lambda n, *a: '[{"kind":"clsact"}]' if "qdisc" in a else normal(n, *a)
    assert not h.cleanup()
    assert all(event["ok"] for event in lab.events)
    assert not lab.checks[-1]["passed"]


@pytest.mark.parametrize("scenario", ["bfd-link", "mtu-too-small"])
def test_partial_setup_only_reverses_installed_resources(lab, scenario):
    lab.scenario = scenario
    h = Harness(lab)
    normal = lab.run.exec.side_effect

    def fail(node, *args):
        if args[-1] == "neighbor 10.0.0.1 bfd" or (node == "leaf2" and "flower" in args):
            raise RuntimeError("setup failed")
        return normal(node, *args)

    lab.run.exec.side_effect = fail
    with pytest.raises(RuntimeError):
        h.prepare("spine1")
    assert h.cleanup()
    undone = changes(lab)
    assert sum("qdisc del" in cmd for _, cmd in undone) == (2 if scenario == "bfd-link" else 3)
    assert [n for n, cmd in undone if "no neighbor" in cmd] == (["leaf1"] if scenario == "bfd-link" else [])
    assert h.cleanup()
    assert changes(lab) == undone


@pytest.mark.parametrize(("resource", "install", "query", "leftover"), [
    ("qdisc", "tc qdisc add dev eth1 clsact", "qdisc", '[{"kind":"noqueue"},{"kind":"clsact"}]'),
    ("bfd", "neighbor 10.0.0.0 bfd", "show bfd peers json", '[{"peer":"10.0.0.0","status":"up"}]'),
])
def test_lost_install_reply_reports_unowned_state_without_deleting_it(lab, resource, install, query, leftover):
    normal = lab.run.exec.side_effect

    def execute(node, *args):
        if node == "leaf1" and " ".join(args).endswith(install):
            raise RuntimeError("lost reply")
        return normal(node, *args)

    lab.run.exec.side_effect = execute
    h = Harness(lab)
    with pytest.raises(RuntimeError, match="lost reply"):
        h.prepare("spine1")
    lab.run.exec.side_effect = lambda n, *a: leftover if n == "leaf1" and query in a else normal(n, *a)
    assert not h.cleanup()
    check = lab.checks[-1]
    assert check["id"] == "fault.tc.cleanup" and not check["passed"]
    assert check["observed"]["leaf1/eth1"][resource] != check["expected"]["leaf1/eth1"][resource]
    assert check["observed"]["spine1/eth1"] == check["expected"]["spine1/eth1"]
    assert not h.cleanup()
    reversals = [(node, cmd) for node, cmd in changes(lab) if " del " in cmd or "no neighbor" in cmd]
    assert reversals == ([] if resource == "qdisc" else [
        ("spine1", "tc qdisc del dev eth1 clsact"), ("leaf1", "tc qdisc del dev eth1 clsact")])
