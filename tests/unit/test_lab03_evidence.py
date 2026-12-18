import copy
import json
from collections import Counter

import pytest
import test_fault_evpn as evpn_fake
import test_fault_imet as imet_pilot
import test_verify_arp as arp_wire
from test_verify_l2 import FDB, ROUTES, ZEBRA, fabric
from test_verify_static import FakeRun

from scripts import fault, fault_evpn, fault_imet, fault_probe
from scripts.lab import write_json
from scripts.render import render
from scripts.runtime import Run
from scripts.verify import Session
from scripts.verify_overlay import ZERO_MAC, _reflected
from tests.integration import lab03

wire = arp_wire.wire
SCENARIOS = ("imet-withdraw", "rt-mismatch", "vtep-withdraw")
REAL_L2, REAL_SVI = (Counter((check, node) for line in block.strip().splitlines() for check, *names in [line.split()]
                             for node in names) for block in ("""
underlay.bgp-sessions leaf1 leaf2 spine1 spine2
underlay.bgp-routes leaf1 leaf2 spine1 spine2
underlay.kernel-routes leaf1 leaf2 spine1 spine2
underlay.bgp-ecmp leaf1 leaf2
underlay.zebra-ecmp leaf1 leaf2
underlay.kernel-ecmp leaf1 leaf2
underlay.route-get leaf1 leaf2
underlay.ping-router leaf1 leaf2
underlay.ping-vtep leaf1 leaf2
overlay.evpn-sessions leaf1 leaf2 spine1 spine2
l2.vxlan-inventory leaf1 leaf2 spine1 spine2
l2.svd leaf1 leaf2
l2.no-svi leaf1 leaf2
l2.local-vni leaf1 leaf2
overlay.type3-paths leaf1 leaf2
overlay.flood-list leaf1 leaf2
l2.routes-before-traffic leaf1 leaf2
l2.tunnels-before-traffic leaf1 leaf2
arp.first-exchange leaf1
overlay.host-ping hosta hostb
overlay.type2-paths leaf1 leaf2
overlay.remote-mac leaf1 leaf2
l2.routes-after-traffic leaf1 leaf2
l2.tunnels-after-traffic leaf1 leaf2
""", """
svi.state-before leaf1 leaf2
svi.macip-absent-before leaf1 leaf2
svi.non-routing leaf1 leaf2
svi.setup leaf1 leaf2
svi.ready leaf1 leaf2
svi.local-ping hosta hostb
svi.local-neighbor leaf1 leaf2
svi.macip-paths leaf1 leaf2
svi.remote-neighbor leaf1 leaf2
arp.svi-exchange leaf1
svi.arp-with-svi leaf1,leaf2
svi.suppress-on leaf1 leaf2
arp.suppressed-exchange leaf1
svi.arp-suppressed leaf1,leaf2
svi.restore leaf1,leaf2
svi.state-after leaf1 leaf2
svi.macip-withdrawn leaf1 leaf2
"""))


@pytest.fixture(scope="module")
def manifest(tmp_path_factory):
    return render(lab03.LAB, "t", tmp_path_factory.mktemp("render"))


def test_layout_is_the_real_l2_only_and_full_verify(manifest):
    assert lab03.layout(manifest, learn=False) == REAL_L2
    assert lab03.layout(manifest, learn=True) == REAL_L2 + REAL_SVI


def test_layout_counts_each_host_behind_its_leaf(manifest):
    m = copy.deepcopy(manifest)
    m["nodes"]["hostc"] = {**m["nodes"]["hostb"], "ip": "192.168.10.13", "mac": "02:00:00:00:10:13"}
    m["links"].append({"a": "leaf2", "a_if": "eth4", "a_ip": None, "b": "hostc", "b_if": "eth1", "b_ip": None, "mtu": 1500})
    grown = lab03.layout(m, learn=True) - lab03.layout(manifest, learn=True)
    assert grown == Counter({("overlay.type2-paths", "leaf1"): 1, ("overlay.remote-mac", "leaf1"): 1,
                             ("overlay.host-ping", "hostc"): 1, ("svi.local-ping", "hostc"): 1,
                             ("svi.local-neighbor", "leaf2"): 1, **{(check, "leaf1"): 1 for check in (
                                 "svi.macip-absent-before", "svi.macip-paths", "svi.remote-neighbor",
                                 "svi.macip-withdrawn")}})


def cold(manifest, learned=False):
    replies = fabric(manifest, learned=learned)
    return {leaf: {"routes": replies[leaf, ROUTES], "zebra": replies[leaf, ZEBRA], "fdb": replies[leaf, FDB]}
            for leaf in ("leaf1", "leaf2")}


def first_verify(routes):
    return {"command": "verify", "checks": [
        {"id": "l2.routes-before-traffic", "observed": {"routes": routes}},
        {"id": "l2.tunnels-before-traffic", "observed": {"destinations": [{"mac": ZERO_MAC}]}},
    ]}


def save_cold(path, manifest, replies):
    commands = {name: " ".join(argv) for name, argv in lab03.cold_commands(manifest).items()}
    write_json(path / lab03.COLD, {"at": "t", "waited_s": 0.5, "commands": commands, "replies": replies})


def test_saved_cold_replies_prove_imet_and_flooding_before_any_mac(tmp_path, manifest):
    save_cold(tmp_path, manifest, cold(manifest))
    imet = [[manifest["nodes"][leaf]["rd"], f"[3]:[0]:[32]:[{manifest['nodes'][leaf]['vtep']}]"] for leaf in ("leaf1", "leaf2")]
    lab03.check_cold(tmp_path, manifest, first_verify(imet))
    seen = lab03.cold_view(manifest, "leaf1", cold(manifest)["leaf1"])["observed"]
    assert seen["imet"] == [["10.255.0.1", "10.254.0.12", True], ["10.255.0.2", "10.254.0.12", True]]
    with pytest.raises(AssertionError):
        lab03.check_cold(tmp_path, manifest, first_verify([*imet, [imet[1][0], "[2]:[0]:[48]:[02:00:00:00:10:12]"]]))


def one_reflector(replies):
    replies["routes"]["10.255.0.12:10010"]["[3]:[0]:[32]:[10.254.0.12]"]["paths"].pop()


def invalid_path(replies):
    replies["routes"]["10.255.0.12:10010"]["[3]:[0]:[32]:[10.254.0.12]"]["paths"][0][0]["valid"] = False


def no_her(replies):
    replies["zebra"].update(numRemoteVteps=0)
    del replies["zebra"]["remoteVteps"]


def flood_wrong_vni(replies):
    next(row for row in replies["fdb"] if row["mac"] == ZERO_MAC)["src_vni"] = 10011


def host_learned(replies):
    replies["fdb"].append({"mac": "02:00:00:00:10:11", "ifname": "eth3", "vlan": 10, "flags": [], "master": "br0"})


@pytest.mark.parametrize("change", [one_reflector, invalid_path, no_her, flood_wrong_vni, host_learned,
                                    lambda replies: replies.update(routes={})])
def test_a_missing_imet_path_flood_row_or_early_mac_is_not_cold(manifest, change):
    replies = cold(manifest)["leaf1"]
    change(replies)
    assert not lab03.cold_view(manifest, "leaf1", replies)["passed"]


def test_a_learned_fabric_is_not_cold(tmp_path, manifest):
    learned = cold(manifest, learned=True)
    assert not any(lab03.cold_view(manifest, leaf, replies)["passed"] for leaf, replies in learned.items())
    save_cold(tmp_path, manifest, learned)
    with pytest.raises(AssertionError):
        lab03.check_cold(tmp_path, manifest, first_verify([]))


def arp_check(tmp_path, manifest, wire, **mode):
    wire["traffic"] = arp_wire.healthy(suppressed=bool(mode.get("suppressed")))
    _, [check] = arp_wire.run_checks(tmp_path, arp_wire.responses(), manifest, **mode)
    assert check["passed"], check["observed"]
    return json.loads(json.dumps(check))


def saved(tmp_path, check, name):
    return tmp_path / next(item for item in check["evidence"].split() if item.endswith(f"/leaf1/{check['id']}/{name}"))


def drop_last_frame(path):
    data, offset, last = path.read_bytes(), 24, 24
    while offset < len(data):
        last, offset = offset, offset + 16 + int.from_bytes(data[offset + 8:offset + 12], "little")
    path.write_bytes(data[:last])


ARP_CHANGES = {
    "wrong listening interface": lambda path, check: saved(path, check, "eth2.log").write_text(
        saved(path, check, "eth2.log").read_text().replace("listening on eth2,", "listening on eth1,")),
    "uplink frame lost": lambda path, check: drop_last_frame(saved(path, check, "eth1.pcap")),
    "kernel drop": lambda path, check: saved(path, check, "eth3.log").write_text(
        saved(path, check, "eth3.log").read_text().replace("0 packets dropped", "2 packets dropped")),
    "decoded rewritten": lambda path, check: saved(path, check, "decoded.json").write_text('{"eth3": []}'),
    "copies rewritten": lambda path, check: check["observed"]["arp"]["request"].update(fabric=2),
    "suppression claimed": lambda path, check: check.update(id="arp.suppressed-exchange"),
}


@pytest.mark.parametrize("suppressed", [False, True])
def test_each_arp_exchange_replays_from_its_saved_pcaps(tmp_path, manifest, wire, suppressed):
    check = arp_check(tmp_path, manifest, wire, **({"suppressed": True} if suppressed else {}))
    lab03.replay_arp(tmp_path, manifest, check)
    check["id"] = "arp.first-exchange" if suppressed else "arp.suppressed-exchange"
    with pytest.raises(AssertionError):
        lab03.replay_arp(tmp_path, manifest, check)


@pytest.mark.parametrize("change", ARP_CHANGES.values(), ids=ARP_CHANGES)
def test_altered_arp_evidence_fails_the_replay(tmp_path, manifest, wire, change):
    check = arp_check(tmp_path, manifest, wire)
    change(tmp_path, check)
    with pytest.raises(AssertionError):
        lab03.replay_arp(tmp_path, manifest, check)


def test_a_missing_tap_fails_the_replay(tmp_path, manifest, wire):
    check = arp_check(tmp_path, manifest, wire)
    check["evidence"] = " ".join(item for item in check["evidence"].split() if not item.endswith("eth2.pcap"))
    with pytest.raises(AssertionError):
        lab03.replay_arp(tmp_path, manifest, check)


def reflected(tmp_path, manifest, check_id, route_type, prefix, svi):
    run = FakeRun(tmp_path, fabric(manifest, learned=True, svi=svi), manifest)
    return _reflected(Session(run, 0), check_id, "leaf1", "leaf2", route_type, prefix)


MAC_ONLY, MAC_IP = "[2]:[0]:[48]:[02:00:00:00:10:12]", "[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.10.12]"


@pytest.mark.parametrize(("check_id", "route_type", "prefix", "svi"), [
    ("overlay.type3-paths", 3, "[3]:[0]:[32]:[10.254.0.12]", False),
    ("overlay.type2-paths", 2, MAC_ONLY, False),
    ("svi.macip-paths", 2, MAC_IP, True),
])
def test_reflected_routes_need_both_reflectors_and_accept_new_path_fields(tmp_path, manifest, check_id, route_type,
                                                                           prefix, svi):
    check = reflected(tmp_path, manifest, check_id, route_type, prefix, svi)
    for path in check["observed"]["paths"]:
        path["accessible"] = True
    lab03.check_reflected(manifest, check)
    for change in ({"originator": "10.255.0.11"}, {"valid": False}, {"rts": ["65530:10011"]}):
        altered = copy.deepcopy(check)
        altered["observed"]["paths"][1].update(change)
        with pytest.raises(AssertionError):
            lab03.check_reflected(manifest, altered)
    check["observed"]["paths"].pop()
    with pytest.raises(AssertionError):
        lab03.check_reflected(manifest, check)


@pytest.mark.parametrize(("check_id", "prefix", "svi"), [("overlay.type2-paths", MAC_ONLY, True),
                                                       ("svi.macip-paths", MAC_IP, False)])
def test_mac_ip_is_reflected_only_while_the_svis_are_up(tmp_path, manifest, check_id, prefix, svi):
    with pytest.raises(AssertionError):
        lab03.check_reflected(manifest, reflected(tmp_path, manifest, check_id, 2, prefix, svi))


@pytest.mark.parametrize("check_id", ["svi.macip-absent-before", "svi.macip-withdrawn"])
def test_mac_ip_must_be_absent_beside_its_mac_only_anchor(tmp_path, manifest, check_id):
    anchor = reflected(tmp_path, manifest, "overlay.type2-paths", 2, MAC_ONLY, False)
    check = {"id": check_id, "node": "leaf1", "expected": anchor["expected"],
             "observed": {"paths": anchor["observed"]["paths"], "macip": []}}
    lab03.check_reflected(manifest, check)
    check["observed"]["macip"].append(f"10.255.0.12:10010 {MAC_IP}")
    with pytest.raises(AssertionError):
        lab03.check_reflected(manifest, check)


RESTORED = [[leaf, *argv] for leaf, argv in (
    ("leaf2", ("bridge", "link", "set", "dev", "vx0", "neigh_suppress", "off")),
    ("leaf1", ("bridge", "link", "set", "dev", "vx0", "neigh_suppress", "off")),
    ("leaf2", ("ip", "link", "del", "dev", "vlan10")), ("leaf2", ("bridge", "vlan", "del", "dev", "br0", "vid", "10", "self")),
    ("leaf1", ("ip", "link", "del", "dev", "vlan10")), ("leaf1", ("bridge", "vlan", "del", "dev", "br0", "vid", "10", "self")),
)]


def svi_event(state=None):
    state = state or {"addresses": [], "bridge_mac": "52:bd:30:0d:b3:f5", "bridge_self_vlan": False, "links": []}
    events = [{"node": node, "argv": argv, "ok": True} for node, *argv in RESTORED]
    return {"command": "verify", "checks": [
        {"id": "svi.restore", "node": "leaf1,leaf2", "expected": {"undone": RESTORED}, "observed": {"events": events}},
        *({"id": f"svi.state-{when}", "node": leaf, "observed": copy.deepcopy(state)}
          for when in ("before", "after") for leaf in ("leaf1", "leaf2")),
    ]}


def skipped(event):
    event["checks"][0]["observed"]["events"][2]["skipped"] = "gone"


def one_leaf_restored(event):
    restore = event["checks"][0]
    restore["expected"]["undone"] = RESTORED[:2] + RESTORED[4:]
    restore["observed"]["events"] = restore["observed"]["events"][:2] + restore["observed"]["events"][4:]


def state_left(event):
    event["checks"][-1]["observed"]["bridge_self_vlan"] = True


@pytest.mark.parametrize("change", [skipped, one_leaf_restored, state_left])
def test_svi_cleanup_needs_every_undo_and_the_recorded_state_back(manifest, change):
    event = svi_event()
    lab03.check_cleanup(manifest, event)
    change(event)
    with pytest.raises(AssertionError):
        lab03.check_cleanup(manifest, event)


def test_a_repeat_starts_from_the_state_the_previous_verify_left():
    first, second = svi_event(), svi_event()
    lab03.check_repeats([first, {"command": "fault", "checks": []}, second])
    second["checks"][1]["observed"]["bridge_mac"] = "aa:c1:ab:0a:35:fa"
    with pytest.raises(AssertionError):
        lab03.check_repeats([first, second])


def fault_event(path, manifest, scenario, monkeypatch):
    lab = evpn_fake.lab(path, manifest, scenario)
    plan = fault.SCENARIOS[scenario](lab)
    lab.run.apply(scenario, fault_evpn.alt_rt(manifest["evpn"]))
    assert fault_evpn.check_state(lab, "during")
    lab.run.__init__(path, manifest)
    assert fault_evpn.check_state(lab, "after")
    applied = [[action.node, *action.apply] for action in plan.actions]
    restored = [[action.node, *action.restore] for action in reversed(plan.actions)]
    outage = plan.expect == "outage"
    tenant = {"dark": {"probes": 30, "replied": 0}} if outage else {"probes": 40, "replied": 40, "lost": 0}
    checks = [*lab.checks,
              {"id": "fault.inject", "node": applied[0][0], "expected": applied, "observed": [{"ok": True}] * len(applied)},
              {"id": "fault.restore", "expected": {"restored": restored}, "observed": {"restored": restored}},
              {"id": "fault.probe.fault", "observed": tenant},
              *({"id": f"fault.control.{window}", "observed": {"probes": 40, "lost": 0}} for window in ("fault", "repair"))]
    if scenario == "vtep-withdraw":
        checks.append({"id": "fault.path.unreachable", "observed": {"value": {"error": "Network unreachable"}}})
    if scenario == "imet-withdraw":
        checks.append(imet_check(path, imet_pilot.DURING, monkeypatch))
    return {"scenario": scenario, "phase": "inject", "checks": checks}


def imet_check(path, window, monkeypatch):
    leaf, run = imet_pilot.Leaf(imet_pilot.build(window, 62957)), Run(path)
    monkeypatch.setattr(run, "exec", leaf.exec)
    monkeypatch.setattr(fault_imet, "Capture", leaf.capture)
    monkeypatch.setattr(fault_probe, "ping", leaf.ping)
    lab = fault.FaultRun(run, "imet-withdraw")
    fault_imet.observe(lab)
    [check] = lab.checks
    return json.loads(json.dumps(check))


@pytest.fixture
def lab_dir(tmp_path):
    return tmp_path, render(lab03.LAB, "t", tmp_path)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_each_fault_passes_on_its_own_state_transition(lab_dir, scenario, monkeypatch):
    path, manifest = lab_dir
    event = fault_event(path, manifest, scenario, monkeypatch)
    lab03.check_fault(path, manifest, event)
    for other in SCENARIOS:
        if other != scenario:
            with pytest.raises(AssertionError):
                lab03.check_fault(path, manifest, {**event, "scenario": other})


def view(path, checks, phase, name="observed"):
    return path / checks[f"fault.state.{phase}"]["expected"]["view"].replace("expected", name)


def copied_views(source, target):
    def change(path, checks):
        for name in ("observed", "expected"):
            view(path, checks, target, name).write_text(view(path, checks, source, name).read_text())
    return change


def first_raw_file_gone(path, checks):
    next(view(path, checks, "during").parent.joinpath("leaf1").iterdir()).unlink()


def stale_imports(path, checks):
    table = "leaf1/show-bgp-vni-10010-json.json"
    old = view(path, checks, "before").parent / table
    current = view(path, checks, "during").parent / table
    assert old.read_bytes() != current.read_bytes()
    current.write_bytes(old.read_bytes())


def foreign_fdb(path, checks):
    target = view(path, checks, "after").parent / "leaf1/bridge-j-fdb-show.json"
    rows = json.loads(target.read_text())
    rows.append({"ifname": "vx0", "mac": "00:00:00:00:00:00", "dst": "192.0.2.1", "src_vni": 10010, "flags": ["self"]})
    target.write_text(json.dumps(rows))


def during_drifted(path, checks):
    data = json.loads(view(path, checks, "during").read_text())
    data["leaf1"]["zebra"]["her"] = [["192.0.2.1", "HER"]]
    view(path, checks, "during").write_text(json.dumps(data))


def config_drifted(path, checks):
    target = view(path, checks, "after").parent / "leaf2/show-running-config.txt"
    text = target.read_text()
    assert "  advertise-all-vni\n" in text
    target.write_text(text.replace("  advertise-all-vni\n", "  advertise-all-vni\n  advertise-svi-ip\n"))


STATE_CHANGES = {"no transition": copied_views("before", "during"), "not restored": copied_views("during", "after"),
                 "raw reply missing": first_raw_file_gone, "view differs from its expectation": during_drifted,
                 "old import table": stale_imports, "unexpected flood destination": foreign_fdb,
                 "running config drifted": config_drifted}


@pytest.mark.parametrize("scenario", SCENARIOS)
@pytest.mark.parametrize("change", STATE_CHANGES.values(), ids=STATE_CHANGES)
def test_altered_state_views_fail(lab_dir, scenario, change, monkeypatch):
    path, manifest = lab_dir
    event = fault_event(path, manifest, scenario, monkeypatch)
    change(path, {check["id"]: check for check in event["checks"]})
    with pytest.raises(AssertionError):
        lab03.check_fault(path, manifest, event)


def without(check_id):
    return lambda event: event["checks"].remove(next(c for c in event["checks"] if c["id"] == check_id))


def edit(check_id, change):
    return lambda event: change(next(c for c in event["checks"] if c["id"] == check_id))


OUTCOME_CHANGES = {
    ("imet-withdraw", "no wire evidence"): without("fault.imet-broadcast"),
    ("imet-withdraw", "tenant lost a probe"): edit("fault.probe.fault", lambda c: c["observed"].update(lost=1)),
    ("imet-withdraw", "arping answered"): edit("fault.imet-broadcast", lambda c: c["observed"]["arping"].update(exit=0)),
    ("rt-mismatch", "tenant replied"): edit("fault.probe.fault", lambda c: c["observed"]["dark"].update(replied=1)),
    ("rt-mismatch", "restore out of order"): edit("fault.restore", lambda c: c["observed"]["restored"].reverse()),
    ("vtep-withdraw", "no kernel route check"): without("fault.path.unreachable"),
    ("vtep-withdraw", "control lost a probe"): edit("fault.control.fault", lambda c: c["observed"].update(lost=1)),
}


@pytest.mark.parametrize(("scenario", "change"), [(scenario, change) for (scenario, _), change in OUTCOME_CHANGES.items()],
                         ids=[name for _, name in OUTCOME_CHANGES])
def test_no_fault_passes_without_its_outcome_and_evidence(lab_dir, scenario, change, monkeypatch):
    path, manifest = lab_dir
    event = fault_event(path, manifest, scenario, monkeypatch)
    change(event)
    with pytest.raises(AssertionError):
        lab03.check_fault(path, manifest, event)


@pytest.mark.parametrize("window", [imet_pilot.BEFORE, imet_pilot.AFTER], ids=["before", "after"])
def test_a_healthy_broadcast_window_is_no_imet_evidence(lab_dir, window, monkeypatch):
    path, manifest = lab_dir
    with pytest.raises(AssertionError):
        lab03.check_imet(path, manifest, imet_check(path, window, monkeypatch))


def test_a_wire_frame_added_after_judging_fails(lab_dir, monkeypatch):
    path, manifest = lab_dir
    check = imet_check(path, imet_pilot.DURING, monkeypatch)
    lab03.check_imet(path, manifest, check)
    uplink = path / check["observed"]["taps"]["eth1"]["pcap"]
    uplink.write_bytes(uplink.read_bytes() + imet_pilot.pcap([imet_pilot.arp(imet_pilot.A, imet_pilot.B)])[24:])
    with pytest.raises(AssertionError):
        lab03.check_imet(path, manifest, check)


@pytest.mark.parametrize("evidence", ["drops", "listener", "arping", "pairs", "counter"])
def test_imet_counts_replay_from_captures_and_logs(lab_dir, monkeypatch, evidence):
    path, manifest = lab_dir
    check = imet_check(path, imet_pilot.DURING, monkeypatch)
    observed = check["observed"]
    tap = observed["taps"]["eth1"]
    log = path / tap["log"]
    match evidence:
        case "drops":
            log.write_text(log.read_text().replace("0 packets dropped", "1 packet dropped"))
        case "listener":
            log.write_text(log.read_text().replace("listening on eth1,", "listening on eth2,"))
        case "arping":
            (path / observed["arping"]["log"]).write_text(imet_pilot.ONE_REPLY[1])
        case "pairs":
            observed["echo_pairs"] -= 1
        case "counter":
            tap["received"] += 1
    with pytest.raises(AssertionError):
        lab03.check_imet(path, manifest, check)
