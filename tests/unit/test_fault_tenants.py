import copy
import json
import signal

import pytest

from scripts import fault, fault_probe, fault_tenants
from tests.unit.test_fault_irb import Irb, Ping, by_id, manifest as irb_manifest

SCENARIO = "tenant-import-withdraw"
LEAVES = ("leaf1", "leaf2")


def manifest():
    m = irb_manifest()
    a = m.pop("irb")
    a.pop("case")
    a.pop("external")
    a["pattern"] = "aa"
    a["l3rds"] = {node: m["nodes"][node].pop("l3rd") for node in LEAVES}
    for node, row in a["access"].items():
        row.update(rd=m["nodes"][node].pop("rd"), port="eth3", host_if="eth1")
    b = copy.deepcopy(a)
    b.update(vrf="tenant-b", table=1002, l3vni=50002, l3vlan=4002, l3svi="vlan4002", l3rt="65530:50002", pattern="cc")
    for leaf, host, suffix in (("leaf1", "hostc", "11"), ("leaf2", "hostd", "12")):
        row = b["access"][leaf]
        m["nodes"][host] = {**m["nodes"][row["host"]], "mac": f"02:00:00:00:11:{suffix}"}
        row.update(host=host, vlan=row["vlan"] + 100, vni=row["vni"] + 100, port="eth4")
        row.update(svi=f"vlan{row['vlan']}", gw_if=f"vlan{row['vlan']}",
                   gateway_mac=f"02:00:00:00:05:0{1 if leaf == 'leaf1' else 2}",
                   rd=f"{m['nodes'][leaf]['router_id']}:{row['vni']}", rt=f"65530:{row['vni']}")
        b["l3rds"][leaf] = f"{m['nodes'][leaf]['router_id']}:50002"
        m["links"].append({"a": leaf, "a_if": "eth4", "b": host, "b_if": "eth1", "a_ip": None, "b_ip": None, "mtu": 1500})
    m.update(lab="05-multi-tenancy", tenancy={"case": "routed", "tenants": [a, b]})
    m.pop("vni")
    for key in ("rt", "vni", "vlan"):
        m["evpn"].pop(key)
    return m


class FabricRun:
    def __init__(self, path, m):
        self.path, self.manifest = path, m
        self.tenants = {}
        for spec in m["tenancy"]["tenants"]:
            one = copy.deepcopy(m)
            one["irb"] = spec | {"case": "routed", "external": None}
            one["evpn"].update(vni=spec["access"]["leaf1"]["vni"], rt=spec["access"]["leaf1"]["rt"])
            for leaf in LEAVES:
                one["nodes"][leaf].update(rd=spec["access"][leaf]["rd"], l3rd=spec["l3rds"][leaf])
            self.tenants[spec["vrf"]] = Irb(path, one)
        self.calls, self.streams, self.garble, self.fail = [], {}, {}, {}
        self.during_fail, self.during_signal, self.signal_on = None, None, None
        self.reach = {}
        self.patterns = []
        self.baseline = {node: self.config(node) for node in LEAVES}

    def container(self, node):
        return f"clab-test-{node}"

    def config(self, node):
        return "".join(t.config(node) for t in self.tenants.values())

    def faulted(self):
        return any(self.config(node) != text for node, text in self.baseline.items())

    def changes(self):
        return [call for call in self.calls if "configure terminal" in call]

    def detail(self, t, node):
        local, remote = t.access()
        origin = remote if node == "leaf1" else local
        if not t.vrf_routes(node):
            return {}
        paths = [t.macip_path(origin, rr) | {"importedFrom": origin.rd, "originatorId": origin.leaf.router_id,
                                          "clusterList": {"list": [rr]}} for rr in t.t.rrs]
        return {"prefix": f"{origin.ip}/32", "pathCount": len(paths), "paths": paths}

    def reply(self, node, argv):
        tenants = list(self.tenants.values())
        if argv == ("vtysh", "-c", "show running-config"):
            return self.config(node)
        if argv == ("vtysh", "-c", "show vrf vni json"):
            return {"vrfs": [row for t in tenants for row in t.vrfs(node)["vrfs"]]}
        if argv == ("vtysh", "-c", "show bgp l2vpn evpn vni json"):
            return {key: value for t in tenants for key, value in t.vni(node).items()}
        if argv == ("vtysh", "-c", "show bgp l2vpn evpn route detail json"):
            tables = [t.evpn(node) for t in tenants]
            return {**{key: value for table in tables for key, value in table.items() if isinstance(value, dict)},
                    **{key: sum(table[key] for table in tables) for key in ("numPrefix", "numPaths")}}
        for vrf, t in self.tenants.items():
            if argv[:2] == ("vtysh", "-c") and argv[2].startswith(f"show bgp vrf {vrf} ipv4 unicast "):
                return t.rib(node) if argv[2].endswith("unicast json") else self.detail(t, node)
            if argv == ("ip", "-j", "route", "show", "vrf", vrf):
                return t.fib(node)
        raise AssertionError((node, argv))

    def exec(self, node, *argv, timeout=10):
        self.calls.append((node, *argv))
        line = f"{node} {' '.join(argv)}"
        if self.signal_on and line == self.signal_on[0]:
            signal.raise_signal(self.signal_on[1])
        for text, exc in self.fail.items():
            if text in line:
                raise exc
        if line in self.garble:
            return self.garble[line]
        if argv[0] in ("vtysh", "ip") and "configure terminal" not in argv and self.faulted():
            if self.during_signal:
                signum, self.during_signal = self.during_signal, None
                signal.raise_signal(signum)
            if self.during_fail:
                raise self.during_fail
        if argv[:2] == ("kill", "-INT"):
            self.streams[int(argv[2])].stopped.set()
            return ""
        if argv[0] == "ping":
            return "2 packets transmitted, 2 received, 0% packet loss\n"
        if "configure terminal" in argv:
            *context, command = argv[4::2]
            vrf = context[0].split()[-1]
            self.tenants[vrf].configure(node, tuple(context), command)
            return ""
        out = self.reply(node, argv)
        return out if isinstance(out, str) else json.dumps(out)

    def answer(self, node, dst):
        if node in self.reach:
            return self.reach[node]()
        t = next(t for t in self.tenants.values() if t.t.local.host == node)
        return bool(t.vrf_routes("leaf1") and t.vrf_routes("leaf2"))


@pytest.fixture
def make(tmp_path, monkeypatch):
    for name, value in dict(INTERVAL_S=0.01, REPLY_DEADLINE_S=0.1, SUSTAINED_REPLIES=5, RECOVERY_BOUND_S=0.5,
                            RESTORE_BOUND_S=1.0, SETTLE_S=0.05).items():
        monkeypatch.setattr(fault_probe, name, value)
    for name, value in dict(OUTAGE_HOLD_S=0.2, POLL_S=0.01, BASELINE_DEADLINE_S=2.0, CONVERGENCE_TIMEOUT_S=0.3,
                            EVPN_WITHDRAW_DEADLINE_S=0.5).items():
        monkeypatch.setattr(fault, name, value)

    def make(m=None):
        run = FabricRun(tmp_path, m or manifest())

        def spawn(argv, **kw):
            run.patterns.append(argv[argv.index("-p") + 1] if "-p" in argv else None)
            return Ping(run, argv, **kw)

        monkeypatch.setattr(fault_probe.subprocess, "Popen", spawn)
        return run

    return make


def measure(lab, phase):
    return fault_tenants.check_state(lab, lab.tenants, phase, 0)


def apply(run):
    for line in ("route-target import 65530:50011", "no route-target import 65530:50001"):
        run.exec("leaf1", *fault.vtyconf("router bgp 65101 vrf tenant-a", "address-family l2vpn evpn", line))


def test_the_expected_state_changes_only_as_import_and_remote_route(make):
    run = make()
    lab = fault.FaultRun(run, SCENARIO)
    assert measure(lab, "before")
    apply(run)
    assert measure(lab, "during")
    for node, *argv in reversed(run.changes()):
        run.exec(node, *argv[:-1], fault.undo(argv[-1]))
    assert measure(lab, "after")
    assert {node: run.config(node) for node in LEAVES} == run.baseline


def test_saved_withdrawal_replays_when_command_keys_are_sorted(make):
    run = make()
    fab = fault_tenants.Fabric.from_manifest(run.manifest)
    apply(run)
    commands = json.loads(json.dumps(fault_tenants.commands_for(fab), sort_keys=True))
    raw = {node: {layer: run.exec(node, *argv) for layer, argv in layers.items()}
           for node, layers in commands.items()}
    observed = fault_tenants.observe(raw, fab, commands)
    assert observed["leaf1"]["tenant-a.rib"]["routes"] == {}
    assert observed["leaf1"]["tenant-a.paths"] == []
    assert observed == fault_tenants.expect(fab, "during")


def test_full_fault_keeps_the_overlapping_control_working_and_restores_configs(make):
    run = make()
    checks = by_id(fault.fault(run, SCENARIO))
    assert all(c["passed"] for c in checks.values()), checks
    assert len(run.changes()) == 4
    assert [call[-1] for call in run.changes()] == [
        "route-target import 65530:50011", "no route-target import 65530:50001",
        "route-target import 65530:50001", "no route-target import 65530:50011",
    ]
    assert [(s.node, s.src, s.dst) for s in run.streams.values()] == [
        ("hosta", "192.168.10.11", "192.168.20.12"), ("hostc", "192.168.10.11", "192.168.20.12"),
    ]
    assert checks["fault.control.fault"]["observed"]["lost"] == 0
    assert checks["fault.probe.fault"]["observed"]["dark"]["replied"] == 0
    assert checks["fault.config.restored"]["passed"]
    for phase in ("before", "restored"):
        evidence = checks[f"fault.config.{phase}"]["evidence"].split()
        assert len(evidence) == 2
        assert all((run.path / name).is_file() for name in evidence)
    assert run.patterns == ["aa", "cc"]
    gateways = [call[0] for call in run.calls if call[1] == "ping"]
    assert gateways == ["hosta", "hostb", "hostc", "hostd"]


def rewrite(run, node, argv, change):
    raw = copy.deepcopy(run.reply(node, argv))
    changed = change(raw)
    run.garble[f"{node} {' '.join(argv)}"] = json.dumps(raw if changed is None else changed)


RIB = ("vtysh", "-c", "show bgp vrf tenant-a ipv4 unicast json")
DETAIL = ("vtysh", "-c", "show bgp vrf tenant-a ipv4 unicast 192.168.20.12/32 json")
GLOBAL = ("vtysh", "-c", "show bgp l2vpn evpn route detail json")


@pytest.mark.parametrize("key,value", [("importedFrom", "10.255.0.12:10120"), ("vni", "10120/50002"),
                                       ("valid", False)])
def test_every_imported_path_is_checked_even_when_the_best_path_is_correct(make, key, value):
    run = make()
    rewrite(run, "leaf1", DETAIL, lambda data: data["paths"][1].update({key: value}))
    checks = by_id(fault.fault(run, SCENARIO))
    assert not checks["fault.state.before"]["passed"] and not run.changes()
    assert checks["fault.config.restored"]["passed"]


def test_two_foreign_non_best_paths_cannot_hide_behind_two_correct_paths(make):
    run = make()
    a = run.reply("leaf1", DETAIL)
    b = run.detail(run.tenants["tenant-b"], "leaf1")
    a["paths"] += b["paths"]
    a["pathCount"] = 4
    run.garble[f"leaf1 {' '.join(DETAIL)}"] = json.dumps(a)
    lab = fault.FaultRun(run, SCENARIO)
    assert not measure(lab, "before")
    observed = json.loads((lab.dir / "fault.state.before/observed.json").read_text())
    assert len(observed["leaf1"]["tenant-a.paths"]) == 4
    assert {p["importedFrom"] for p in observed["leaf1"]["tenant-a.paths"]} == {
        "10.255.0.12:10020", "10.255.0.12:10120",
    }


@pytest.mark.parametrize("phase,argv,replacement", [
    ("before", DETAIL, {}),
    ("during", RIB, {}),
    ("during", ("ip", "-j", "route", "show", "vrf", "tenant-a"), []),
    ("during", ("vtysh", "-c", "show vrf vni json"), {"vrfs": []}),
    ("during", GLOBAL, {"numPrefix": 0, "numPaths": 0}),
])
def test_unsupported_or_unanchored_empty_replies_never_prove_disappearance(make, phase, argv, replacement):
    run = make()
    lab = fault.FaultRun(run, SCENARIO)
    if phase == "during":
        apply(run)
    run.garble[f"leaf1 {' '.join(argv)}"] = json.dumps(replacement)
    assert not measure(lab, phase)


@pytest.mark.parametrize("node,vrf", [("leaf1", "tenant-b"), ("leaf2", "tenant-a"), ("leaf2", "tenant-b")])
def test_disappearance_requires_the_other_tenant_and_other_leaf_to_stay_healthy(make, node, vrf):
    run = make()
    lab = fault.FaultRun(run, SCENARIO)
    apply(run)
    run.tenants[vrf].imports[node] = ["65530:59999"]
    assert not measure(lab, "during")


@pytest.mark.parametrize("vrf", ["tenant-a", "tenant-b"])
def test_both_global_routes_remain_valid_during_the_withdrawal(make, vrf):
    run = make()
    lab = fault.FaultRun(run, SCENARIO)
    apply(run)
    remote = run.tenants[vrf].t.remote
    rewrite(run, "leaf1", GLOBAL, lambda data: data[remote.rd][remote.macip]["paths"][1][0].update(valid=False))
    assert not measure(lab, "during")


@pytest.mark.parametrize("argv,change", [
    (RIB, lambda data: data.update(totalPaths=1)),
    (RIB, lambda data: data.update(totalRoutes=True)),
    (RIB, lambda data: data["routes"]["192.168.20.12/32"][0].update(valid=1)),
    (RIB, lambda data: data.update(vrfName="tenant-b")),
    (DETAIL, lambda data: data.update(pathCount=1)),
    (DETAIL, lambda data: data.update(prefix="198.51.100.9/32")),
    (DETAIL, lambda data: data["paths"][1]["nexthops"][0].update(accessible=False)),
])
def test_malformed_counts_identities_and_unusable_paths_fail_closed(make, argv, change):
    run = make()
    rewrite(run, "leaf1", argv, change)
    lab = fault.FaultRun(run, SCENARIO)
    assert not measure(lab, "before")


def test_boolean_counters_do_not_prove_an_empty_vrf(make):
    run = make()
    lab = fault.FaultRun(run, SCENARIO)
    apply(run)
    rewrite(run, "leaf1", RIB, lambda data: data.update(totalRoutes=False, totalPaths=False))
    assert not measure(lab, "during")


def test_an_ignored_mutation_fails_the_route_state_and_outage(make):
    run = make()
    run.tenants["tenant-a"].ignore = {"route-target import 65530:50011", "no route-target import 65530:50001"}
    checks = by_id(fault.fault(run, SCENARIO))
    assert not checks["fault.state.during"]["passed"] and not checks["fault.probe.fault"]["passed"]
    assert checks["fault.state.after"]["passed"] and checks["fault.config.restored"]["passed"]


def test_a_failed_second_change_repairs_both_attempted_changes_in_reverse(make):
    run = make()
    run.fail["-c no route-target import 65530:50001"] = RuntimeError("partial apply")
    checks = by_id(fault.fault(run, SCENARIO))
    assert not checks["fault.error"]["passed"]
    assert checks["fault.restore"]["passed"] and checks["fault.state.after"]["passed"]
    assert checks["fault.config.restored"]["passed"]
    assert [call[-1] for call in run.changes()] == [
        "route-target import 65530:50011", "no route-target import 65530:50001",
        "route-target import 65530:50001", "no route-target import 65530:50011",
    ]


def test_a_failed_first_change_still_attempts_its_reverse(make):
    run = make()
    run.fail["-c route-target import 65530:50011"] = RuntimeError("first apply")
    checks = by_id(fault.fault(run, SCENARIO))
    assert not checks["fault.error"]["passed"] and checks["fault.config.restored"]["passed"]
    assert [call[-1] for call in run.changes()] == ["route-target import 65530:50011", "no route-target import 65530:50011"]


@pytest.mark.parametrize("line", ["route-target import 65530:50001", "no route-target import 65530:50011"])
def test_a_failed_repair_cannot_pass_even_when_the_remaining_undo_runs(make, line):
    run = make()
    run.fail[f"-c {line}"] = RuntimeError("repair failed")
    checks = by_id(fault.fault(run, SCENARIO))
    assert not checks["fault.restore"]["passed"]
    assert not checks["fault.state.after"]["passed"]
    assert not checks["fault.config.restored"]["passed"]
    assert [call[-1] for call in run.changes()][-2:] == [
        "route-target import 65530:50001", "no route-target import 65530:50011",
    ]
    assert checks["fault.config.restored"]["observed"] == {"leaf1": False, "leaf2": True}


def test_an_observer_exception_repairs_and_records_the_after_state(make):
    run = make()
    run.during_fail = AssertionError("broken observer")
    checks = by_id(fault.fault(run, SCENARIO))
    assert not checks["fault.error"]["passed"]
    assert checks["fault.state.after"]["passed"] and checks["fault.config.restored"]["passed"]


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
@pytest.mark.parametrize("when", ["during", "repair"])
def test_signals_restore_both_changes_and_always_compare_raw_configs(make, signum, when):
    run = make()
    original = signal.getsignal(signum)
    if when == "during":
        run.during_signal = signum
    else:
        argv = fault.vtyconf("router bgp 65101 vrf tenant-a", "address-family l2vpn evpn", "route-target import 65530:50001")
        run.signal_on = (f"leaf1 {' '.join(argv)}", signum)
    with pytest.raises(KeyboardInterrupt) as interrupted:
        fault.fault(run, SCENARIO)
    checks = by_id(interrupted.value.checks)
    assert checks["fault.restore"]["passed"] and checks["fault.config.restored"]["passed"]
    assert {node: run.config(node) for node in LEAVES} == run.baseline
    assert all(s.stopped.is_set() for s in run.streams.values())
    assert signal.getsignal(signum) == original
    saved = next((run.path / "faults" / SCENARIO).glob("*/checks.json"))
    assert json.loads(saved.read_text()) == json.loads(json.dumps(interrupted.value.checks))


def test_a_broken_control_is_reported_even_when_as_outage_is_correct(make):
    run = make()
    run.reach["hostc"] = lambda: not run.faulted()
    checks = by_id(fault.fault(run, SCENARIO))
    assert checks["fault.probe.fault"]["passed"] and not checks["fault.control.fault"]["passed"]
    assert checks["fault.config.restored"]["passed"]


@pytest.mark.parametrize("leaf", LEAVES)
def test_raw_config_drift_outside_the_watched_policy_is_rejected(make, leaf):
    run = make()
    lab = fault.FaultRun(run, SCENARIO)
    assert fault_tenants.check_configs(lab, "before")
    run.garble[f"{leaf} vtysh -c show running-config"] = run.config(leaf) + "\n! changed outside tenant policy\n"
    assert not fault_tenants.check_configs(lab, "restored")
    assert lab.checks[-1]["observed"][leaf] is False


@pytest.mark.parametrize("leaf", LEAVES)
def test_config_read_failures_stop_injection_and_record_failed_final_equality(make, leaf):
    run = make()
    run.fail[f"{leaf} vtysh -c show running-config"] = RuntimeError("config unavailable")
    checks = by_id(fault.fault(run, SCENARIO))
    assert not checks["fault.config.before"]["passed"] and not checks["fault.config.restored"]["passed"]
    assert not run.changes() and not run.streams
    for phase in ("before", "restored"):
        evidence = checks[f"fault.config.{phase}"]["evidence"].split()
        assert len(evidence) == 2
        assert all((run.path / name).is_file() for name in evidence)


def test_a_gateway_failure_stops_injection_but_checks_both_final_configs(make):
    run = make()
    run.fail["hostd ping"] = RuntimeError("gateway unreachable")
    checks = by_id(fault.fault(run, SCENARIO))
    assert not checks["fault.gateway"]["passed"] and not run.changes()
    assert checks["fault.config.restored"]["passed"]


@pytest.mark.parametrize("target", ["b-l3", "b-local", "b-remote"])
def test_alternate_rt_avoids_every_secondary_tenant_vni(target):
    m = manifest()
    b = m["tenancy"]["tenants"][1]
    if target == "b-l3":
        b.update(l3vni=50011, l3rt="65530:50011")
        b["l3rds"] = {leaf: f"{m['nodes'][leaf]['router_id']}:50011" for leaf in LEAVES}
    else:
        leaf = "leaf1" if target == "b-local" else "leaf2"
        b["access"][leaf].update(vni=50011, rt="65530:50011", rd=f"{m['nodes'][leaf]['router_id']}:50011")
    assert fault_tenants.Fabric.from_manifest(m).tenants[0].alternate == "65530:50012"


def test_renamed_vrfs_and_overlapping_addresses_drive_all_probes_and_commands(make):
    m = manifest()
    for t, vrf in zip(m["tenancy"]["tenants"], ("blue", "green")):
        t["vrf"] = vrf
        for leaf, third, last in (("leaf1", 41, 21), ("leaf2", 42, 22)):
            row = t["access"][leaf]
            row.update(subnet=f"172.20.{third}.0/24", gateway=f"172.20.{third}.1")
            m["nodes"][row["host"]]["ip"] = f"172.20.{third}.{last}"
    run = make(m)
    assert all(check["passed"] for check in fault.fault(run, SCENARIO))
    assert all("vrf blue" in call[5] for call in run.changes())
    assert [(s.node, s.src, s.dst) for s in run.streams.values()] == [
        ("hosta", "172.20.41.21", "172.20.42.22"), ("hostc", "172.20.41.21", "172.20.42.22"),
    ]


@pytest.mark.parametrize("lab", ["04-symmetric-irb", "05-multi-tenancy-stretched"])
def test_only_the_routed_tenant_lab_can_run_the_fault(make, lab):
    m = manifest()
    m["lab"] = lab
    run = make(m)
    with pytest.raises(ValueError, match="does not apply"):
        fault.fault(run, SCENARIO)
    assert not run.calls
