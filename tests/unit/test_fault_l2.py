import copy
import json
import shlex
import signal
import sys
import types

import pytest
import yaml

from scripts import fault, fault_probe, render
from scripts.fault import fault as run_fault
from scripts.runtime import LABS, LabSpec
from tests.unit.test_fault_static import FakeStream, simulate_clock

EVPN_L2, LEAVES, L2_FAULTS = "03-evpn-l2", ("leaf1", "leaf2"), ("imet-withdraw", "rt-mismatch", "vtep-withdraw")
HEALTHY = {"route": True, "mac": True, "flood": True}
DURING = {"imet-withdraw": {"route": True, "mac": True, "flood": False},
          "rt-mismatch": {"route": True, "mac": False, "flood": False},
          "vtep-withdraw": {"route": False, "mac": False, "flood": False}}
OBSERVED = {
    "imet-withdraw": (
        "leaf2 vtysh -c 'configure terminal' -c 'router bgp 65102' -c 'address-family l2vpn evpn' -c 'vni 10010' "
        "-c 'flooding disable'",
        "leaf2 vtysh -c 'configure terminal' -c 'router bgp 65102' -c 'address-family l2vpn evpn' -c 'vni 10010' "
        "-c 'no flooding disable'"),
    "rt-mismatch": (
        "leaf1 vtysh -c 'configure terminal' -c 'router bgp 65101' -c 'address-family l2vpn evpn' -c 'vni 10010' "
        "-c 'route-target import 65530:10011' -c 'no route-target import 65530:10010'",
        "leaf1 vtysh -c 'configure terminal' -c 'router bgp 65101' -c 'address-family l2vpn evpn' -c 'vni 10010' "
        "-c 'route-target import 65530:10010' -c 'no route-target import 65530:10011'"),
    "vtep-withdraw": (
        "leaf2 vtysh -c 'configure terminal' -c 'router bgp 65102' -c 'address-family ipv4 unicast' "
        "-c 'no network 10.254.0.12/32'",
        "leaf2 vtysh -c 'configure terminal' -c 'router bgp 65102' -c 'address-family ipv4 unicast' "
        "-c 'network 10.254.0.12/32'"),
}


def vtysh(asn, *args):
    return ("vtysh", "-c", "configure terminal", "-c", f"router bgp {asn}", *args)


VNI = ("-c", "address-family l2vpn evpn", "-c", "vni 10010", "-c")
IPV4 = ("-c", "address-family ipv4 unicast", "-c")
APPLIED = {
    "imet-withdraw": [("leaf2", *vtysh(65102, *VNI, "flooding disable")),
                      ("leaf2", *vtysh(65102, *VNI, "no flooding disable"))],
    "rt-mismatch": [("leaf1", *vtysh(65101, *VNI, "route-target import 65530:10011")),
                    ("leaf1", *vtysh(65101, *VNI, "no route-target import 65530:10010")),
                    ("leaf1", *vtysh(65101, *VNI, "route-target import 65530:10010")),
                    ("leaf1", *vtysh(65101, *VNI, "no route-target import 65530:10011"))],
    "vtep-withdraw": [("leaf2", *vtysh(65102, *IPV4, "no network 10.254.0.12/32")),
                      ("leaf2", *vtysh(65102, *IPV4, "network 10.254.0.12/32"))],
}


class Lab03:
    def __init__(self, path, manifest):
        self.path, self.manifest = path, manifest
        self.nodes, self.rt = manifest["nodes"], manifest["evpn"]["rt"]
        self.bgp = {leaf: {"flooding": False, "imports": {self.rt},
                           "networks": {self.nodes[leaf]["router_id"], self.nodes[leaf]["vtep"]}} for leaf in LEAVES}
        self.baseline = self.config()
        self.calls, self.streams, self.fail, self.signal_on, self.ignore = [], {}, {}, None, set()
        self.phases, self.broadcasts = [], []
        self.exits = lambda node, seq: False
        self.tenant = lambda: self.layers()["mac"]
        self.reaches = lambda dst: dst in self.bgp["leaf2"]["networks"]

    def container(self, node):
        return f"clab-{self.manifest['name']}-{node}"

    def layers(self):
        route = self.nodes["leaf2"]["vtep"] in self.bgp["leaf2"]["networks"]
        mac = route and self.rt in self.bgp["leaf1"]["imports"]
        return {"route": route, "mac": mac, "flood": mac and not self.bgp["leaf2"]["flooding"]}

    def view(self):
        return {"config": self.config(), "layers": self.layers()}

    def expect(self, scenario, phase):
        config, evpn, vtep = copy.deepcopy(self.baseline), self.manifest["evpn"], self.nodes["leaf2"]["vtep"]
        if phase == "during":
            leaf1, leaf2 = config["leaf1"], config["leaf2"]
            {"imet-withdraw": lambda: leaf2.update(flooding=True),
             "rt-mismatch": lambda: leaf1.update(imports=[f"{evpn['asn']}:{evpn['vni'] + 1}"]),
             "vtep-withdraw": lambda: leaf2.update(networks=[ip for ip in leaf2["networks"] if ip != vtep])}[scenario]()
        return {"config": config, "layers": DURING[scenario] if phase == "during" else HEALTHY}

    def answer(self, node, payload):
        return (self.tenant() if node == "hosta" else self.reaches(self.streams[node].dst)), None

    def configure(self, node, context, command):
        if command in self.ignore:
            return
        state, vni = self.bgp[node], f"vni {self.manifest['evpn']['vni']}"
        negate, words = command.startswith("no "), command.removeprefix("no ").split()
        match context, words:
            case (("address-family l2vpn evpn", block), ["flooding", "disable"]) if block == vni:
                state["flooding"] = not negate
            case (("address-family l2vpn evpn", block), ["route-target", "import", rt]) if block == vni:
                (state["imports"].discard if negate else state["imports"].add)(rt)
            case (("address-family ipv4 unicast",), ["network", prefix]) if prefix.endswith("/32"):
                (state["networks"].discard if negate else state["networks"].add)(prefix.removesuffix("/32"))
            case _:
                raise AssertionError(f"unexpected config on {node}: {context} {command}")

    def exec(self, node, *argv, timeout=10):
        self.calls.append((node, *argv))
        line = f"{node} {' '.join(argv)}"
        if self.signal_on and self.signal_on[0] == line:
            signal.raise_signal(self.signal_on[1])
        for text, exc in self.fail.items():
            if text in line:
                raise exc
        match argv:
            case ("kill", "-INT", _):
                self.streams[node].stopped.set()
            case ("vtysh", "-c", "configure terminal", "-c", router, *rest) if rest[::2] == ["-c"] * (len(rest) // 2):
                if router != f"router bgp {self.nodes[node]['asn']}":
                    raise RuntimeError(f"{line} exited 1: % BGP is already running; AS is {self.nodes[node]['asn']}")
                *context, command = rest[1::2]
                self.configure(node, tuple(context), command)
            case ("ip", "-j", "route", "get", dst, "from", src) if node == "leaf1":
                if dst not in self.bgp["leaf2"]["networks"]:
                    raise RuntimeError(f"{line} exited 2: RTNETLINK answers: Network is unreachable")
                return json.dumps([{"dst": dst, "from": src, "gateway": "10.0.0.0", "dev": "eth1"}])
            case _:
                raise AssertionError(f"unexpected command on {node}: {argv}")
        return ""

    def changes(self):
        return [call for call in self.calls if "configure terminal" in call]

    def config(self):
        return {leaf: {key: sorted(value) if isinstance(value, set) else value for key, value in state.items()}
                for leaf, state in self.bgp.items()}


def inventory(**changes):
    data = yaml.safe_load(render.INVENTORY.read_text())
    for path, value in changes.items():
        *parents, key = path.split(".")
        target = data
        for name in parents:
            target = target[name]
        target[key] = value
    return data


@pytest.fixture
def make(tmp_path, monkeypatch):
    for name, value in dict(INTERVAL_S=0.01, REPLY_DEADLINE_S=0.1, SUSTAINED_REPLIES=5, RECOVERY_BOUND_S=0.5,
                            RESTORE_BOUND_S=1.0, SETTLE_S=0.05).items():
        monkeypatch.setattr(fault_probe, name, value)
    for name, value in dict(OUTAGE_HOLD_S=0.2, POLL_S=0.01, BASELINE_DEADLINE_S=2.0, CONVERGENCE_TIMEOUT_S=0.5).items():
        monkeypatch.setattr(fault, name, value)

    def make(data=None):
        manifest, _ = render._build(EVPN_L2, "t", "efl-e3-t", render.parse_inventory(data or inventory()),
                                    {"router": "frr", "host": "host"})
        fabric = Lab03(tmp_path, manifest)
        simulate_clock(monkeypatch, fabric)
        monkeypatch.setattr(fault_probe.subprocess, "Popen", lambda argv, **kw: FakeStream(fabric, argv, **kw))

        def check_state(lab, phase):
            fabric.phases.append((phase, fabric.config()))
            return lab.poll_check(f"fault.state.{phase}", "leaf1,leaf2", fabric.expect(lab.scenario, phase), fabric.view)

        def observe(lab):
            seen = fabric.layers()
            fabric.broadcasts.append(seen)
            lab.add("fault.imet-broadcast", not seen["flood"], "hosta", "no reply to A's broadcast ARP", seen)

        state = types.SimpleNamespace(check_state=check_state, alt_rt=lambda evpn: f"{evpn['asn']}:{evpn['vni'] + 1}")
        monkeypatch.setitem(sys.modules, "scripts.fault_evpn", state)
        monkeypatch.setitem(sys.modules, "scripts.fault_imet", types.SimpleNamespace(observe=observe))
        return fabric

    return make


@pytest.fixture
def lab03(make):
    return make()


def by_id(checks):
    return {c["id"]: c for c in checks}


def failed(checks):
    return sorted(c["id"] for c in checks if not c["passed"])


def saved(fabric, scenario, name):
    return json.loads(next((fabric.path / "faults" / scenario).glob(f"*/{name}")).read_text())


@pytest.mark.parametrize("scenario", L2_FAULTS)
def test_each_fault_changes_only_its_bgp_lines_between_three_state_checks(lab03, scenario):
    before = lab03.config()
    checks = by_id(run_fault(lab03, scenario))
    assert not failed(checks.values())
    assert lab03.changes() == APPLIED[scenario] and lab03.config() == before
    assert [phase for phase, _ in lab03.phases] == ["before", "during", "after"]
    assert lab03.phases[0][1] == lab03.phases[2][1] == before and lab03.phases[1][1] != before
    order = list(checks)
    assert (order.index("fault.state.before") < order.index("fault.inject") < order.index("fault.state.during")
            < order.index("fault.restore") < order.index("fault.state.after"))
    half = len(APPLIED[scenario]) // 2
    assert checks["fault.inject"]["expected"] == [list(call) for call in APPLIED[scenario][:half]]
    assert checks["fault.restore"]["expected"]["restored"] == [list(call) for call in APPLIED[scenario][half:]]
    assert saved(lab03, scenario, "checks.json") == json.loads(json.dumps(list(checks.values())))


@pytest.mark.parametrize("scenario", L2_FAULTS)
def test_changes_and_restores_use_the_cli_seen_on_the_pilot_in_the_same_order(lab03, scenario):
    run_fault(lab03, scenario)
    calls = lab03.changes()
    for done, line in zip((calls[:len(calls) // 2], calls[len(calls) // 2:]), OBSERVED[scenario]):
        node, command, *args = shlex.split(line)
        assert {(call[0], call[1]) for call in done} == {(node, command)}
        assert all(list(call[2::2]) == ["-c"] * (len(call) // 2 - 1) for call in done)
        lines = [list(call[3::2]) for call in done]
        assert all(each[:-1] == lines[0][:-1] for each in lines)
        assert lines[0][:-1] + [each[-1] for each in lines] == args[1::2]


@pytest.mark.parametrize("scenario,expect,control", [
    ("imet-withdraw", "uninterrupted", "vtep"), ("rt-mismatch", "outage", "vtep"), ("vtep-withdraw", "outage", "router_id")])
def test_the_tenant_stream_meets_its_outcome_beside_an_unbroken_leaf_control(lab03, scenario, expect, control):
    checks = by_id(run_fault(lab03, scenario))
    nodes = lab03.manifest["nodes"]
    assert lab03.streams["hosta"].argv[-2:] == ["192.168.10.11", "192.168.10.12"]
    assert lab03.streams["leaf1"].argv[-2:] == [nodes["leaf1"][control], nodes["leaf2"][control]]
    assert all(s.stopped.is_set() for s in lab03.streams.values())
    tenant, vteps = checks["fault.probe.fault"], checks["fault.control.fault"]
    assert tenant["passed"] and vteps["passed"] and checks["fault.control.repair"]["passed"]
    assert saved(lab03, scenario, "probe.json")["timing"]["expect"] == expect
    assert saved(lab03, scenario, "control.json")["timing"]["expect"] == "uninterrupted"
    if expect == "outage":
        assert tenant["observed"]["dark"]["replied"] == 0
        assert tenant["observed"]["dark"]["probes"] >= fault_probe.MIN_OUTAGE_PROBES
    else:
        assert tenant["observed"]["lost"] == 0 and tenant["expected"]["lossless"]
    assert vteps["observed"]["lost"] == 0 and vteps["observed"]["probes"] >= fault_probe.SUSTAINED_REPLIES
    span = [tenant["observed"][key] for key in ("from_s", "to_s")]
    assert [vteps["observed"][key] for key in ("from_s", "to_s")] == pytest.approx(span, abs=0.005)


def test_imet_withdrawal_sends_broadcasts_only_after_the_state_proves_it_and_keeps_unicast(lab03):
    checks = by_id(run_fault(lab03, "imet-withdraw"))
    assert lab03.broadcasts == [DURING["imet-withdraw"]]
    order = list(checks)
    assert order.index("fault.state.during") < order.index("fault.imet-broadcast") < order.index("fault.restore")
    assert checks["fault.imet-broadcast"]["passed"] and checks["fault.probe.fault"]["observed"]["lost"] == 0


def test_an_imet_observer_that_records_nothing_fails_the_fault_and_still_restores(lab03, monkeypatch):
    monkeypatch.setitem(sys.modules, "scripts.fault_imet", types.SimpleNamespace(observe=lambda lab: None))
    checks = by_id(run_fault(lab03, "imet-withdraw"))
    assert failed(checks.values()) == ["fault.observer"]
    assert checks["fault.observer"]["expected"] == "the IMET observer records fault.imet-broadcast* checks"
    assert lab03.changes() == APPLIED["imet-withdraw"] and not lab03.bgp["leaf2"]["flooding"]


def crash(lab):
    raise RuntimeError("tcpdump: eth2: No such device exists")


def break_view(fabric, phase, fail):
    view = fabric.view
    fabric.view = lambda: fail() if fabric.phases[-1][0] == phase else view()


def disk_full():
    raise OSError("No space left on device")


def test_an_imet_observer_that_raises_restores_then_records_the_after_state(lab03, monkeypatch):
    monkeypatch.setitem(sys.modules, "scripts.fault_imet", types.SimpleNamespace(observe=crash))
    before = lab03.config()
    checks = run_fault(lab03, "imet-withdraw")
    order = [c["id"] for c in checks]
    assert order.index("fault.restore") < order.index("fault.error") < order.index("fault.state.after")
    assert by_id(checks)["fault.error"]["observed"] == "RuntimeError: tcpdump: eth2: No such device exists"
    assert by_id(checks)["fault.state.after"]["passed"]
    assert lab03.changes() == APPLIED["imet-withdraw"]
    assert [phase for phase, _ in lab03.phases] == ["before", "during", "after"] and lab03.phases[2][1] == before


@pytest.mark.parametrize("scenario", L2_FAULTS)
def test_a_during_state_that_raises_restores_then_records_the_after_state(lab03, scenario):
    break_view(lab03, "during", disk_full)
    checks = by_id(run_fault(lab03, scenario))
    assert checks["fault.error"]["observed"] == "OSError: No space left on device"
    assert checks["fault.restore"]["passed"] and checks["fault.state.after"]["passed"]
    assert lab03.changes() == APPLIED[scenario] and "fault.state.during" not in checks


def test_an_after_state_that_also_raises_is_reported_beside_the_observer_error(lab03, monkeypatch):
    monkeypatch.setitem(sys.modules, "scripts.fault_imet", types.SimpleNamespace(observe=crash))
    break_view(lab03, "after", disk_full)
    checks = by_id(run_fault(lab03, "imet-withdraw"))
    assert checks["fault.error"]["observed"] == "RuntimeError: tcpdump: eth2: No such device exists"
    assert checks["fault.after.error"]["observed"] == "OSError: No space left on device"
    assert checks["fault.restore"]["passed"] and lab03.changes() == APPLIED["imet-withdraw"]


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_during_the_after_state_of_a_failed_fault_stops_it_and_keeps_the_error(lab03, monkeypatch, signum):
    monkeypatch.setitem(sys.modules, "scripts.fault_imet", types.SimpleNamespace(observe=crash))
    break_view(lab03, "after", lambda: signal.raise_signal(signum))
    with pytest.raises(KeyboardInterrupt) as interrupted:
        run_fault(lab03, "imet-withdraw")
    checks = by_id(interrupted.value.checks)
    assert checks["fault.error"]["observed"] == "RuntimeError: tcpdump: eth2: No such device exists"
    assert "fault.state.after" not in checks and "fault.after.error" not in checks
    assert checks["fault.restore"]["passed"] and lab03.changes() == APPLIED["imet-withdraw"]


def test_vtep_withdrawal_needs_leaf1_to_lose_every_kernel_route_to_the_vtep(lab03):
    path = by_id(run_fault(lab03, "vtep-withdraw"))["fault.path.unreachable"]
    assert path["passed"] and "Network is unreachable" in path["observed"]["value"]["error"]
    assert path["expected"] == "route get 10.254.0.12 from 10.254.0.11 fails"


def test_a_vtep_route_that_survives_the_withdrawal_fails_the_kernel_check(lab03):
    original = lab03.exec

    def stale(node, *argv, **kw):
        if argv[:4] == ("ip", "-j", "route", "get"):
            return json.dumps([{"dst": argv[4], "from": argv[6], "gateway": "10.0.0.0", "dev": "eth1"}])
        return original(node, *argv, **kw)

    lab03.exec = stale
    assert failed(run_fault(lab03, "vtep-withdraw")) == ["fault.path.unreachable"]


@pytest.mark.parametrize("scenario,fails", [
    ("imet-withdraw", ["fault.state.during"]),
    ("rt-mismatch", ["fault.probe.fault", "fault.state.during"]),
    ("vtep-withdraw", ["fault.probe.fault", "fault.state.during"]),
])
def test_an_unproved_fault_skips_live_observers_and_restores_after_the_hold(lab03, scenario, fails):
    lab03.ignore = {APPLIED[scenario][len(APPLIED[scenario]) // 2 - 1][-1]}
    checks = by_id(run_fault(lab03, scenario))
    assert failed(checks.values()) == fails
    assert lab03.broadcasts == [] and "fault.path.unreachable" not in checks and "fault.observer" not in checks
    assert checks["fault.restore"]["passed"] and lab03.changes() == APPLIED[scenario]
    marks = saved(lab03, scenario, "probe.json")["timing"]["marks"]
    if scenario != "imet-withdraw":
        assert marks["repair"] - marks["injected"] >= fault_probe.SETTLE_S + fault.OUTAGE_HOLD_S


@pytest.mark.parametrize("scenario,tenant", [
    ("imet-withdraw", lambda fabric: not fabric.bgp["leaf2"]["flooding"]),
    ("rt-mismatch", lambda fabric: True),
    ("vtep-withdraw", lambda fabric: True),
])
def test_a_tenant_that_breaks_the_expected_outcome_fails_only_its_fault_window(lab03, scenario, tenant):
    lab03.tenant = lambda: tenant(lab03)
    assert failed(run_fault(lab03, scenario)) == ["fault.probe.fault"]


@pytest.mark.parametrize("scenario", L2_FAULTS)
def test_control_loss_during_the_fault_fails_only_the_control(lab03, scenario, paced_streams):
    lab03.reaches = lambda dst: lab03.layers() == HEALTHY
    assert failed(run_fault(lab03, scenario)) == ["fault.control.fault"]


@pytest.mark.parametrize("exits", [lambda node, seq: node == "leaf1", lambda node, seq: node == "leaf1" and seq > 3])
def test_a_control_that_never_holds_blocks_injection(lab03, exits):
    lab03.exits = exits
    checks = by_id(run_fault(lab03, "vtep-withdraw"))
    assert "control baseline did not stabilize" in checks["fault.error"]["observed"]
    assert lab03.changes() == [] and lab03.phases == []
    assert checks["fault.control.baseline"]["observed"]["ping_exit_before_stop"] == 1


@pytest.mark.parametrize("scenario", L2_FAULTS)
@pytest.mark.parametrize("unexpected", [
    lambda f: f.bgp["leaf2"].update(flooding=True),
    lambda f: f.bgp["leaf1"]["imports"].add("65530:10011"),
    lambda f: f.bgp["leaf2"].update(imports={"65530:10011"}),
    lambda f: f.bgp["leaf2"]["networks"].add("10.254.0.99"),
    lambda f: f.bgp["leaf1"].update(flooding=True),
], ids=["imet-off", "extra-import", "peer-import", "extra-network", "local-flooding"])
def test_an_unexpected_state_or_config_refuses_every_change_and_probe(lab03, scenario, unexpected):
    unexpected(lab03)
    checks = by_id(run_fault(lab03, scenario))
    assert not checks["fault.state.before"]["passed"] and [phase for phase, _ in lab03.phases] == ["before"]
    assert lab03.changes() == [] and lab03.broadcasts == [] and not any("route" in call for call in lab03.calls)
    assert "fault.inject" not in checks and "fault.restore" not in checks


@pytest.mark.parametrize("scenario", L2_FAULTS)
def test_a_state_layer_that_raises_refuses_every_change(lab03, monkeypatch, scenario):
    def broken(lab, phase):
        raise ValueError("no `router bgp 65101` block")

    monkeypatch.setattr(sys.modules["scripts.fault_evpn"], "check_state", broken)
    checks = by_id(run_fault(lab03, scenario))
    assert checks["fault.error"]["observed"] == "ValueError: no `router bgp 65101` block"
    assert lab03.changes() == [] and "fault.inject" not in checks


@pytest.mark.parametrize("scenario,module", [(s, "scripts.fault_evpn") for s in L2_FAULTS]
                         + [("imet-withdraw", "scripts.fault_imet")])
def test_a_missing_observation_layer_refuses_every_change(lab03, monkeypatch, scenario, module):
    monkeypatch.setitem(sys.modules, module, None)
    checks = by_id(run_fault(lab03, scenario))
    assert checks["fault.error"]["observed"].startswith("ModuleNotFoundError")
    assert lab03.changes() == [] and lab03.phases == [] and "fault.inject" not in checks


@pytest.mark.parametrize("scenario", ["rt-mismatch", "vtep-withdraw"])
def test_only_the_imet_fault_needs_the_broadcast_observer(lab03, monkeypatch, scenario):
    monkeypatch.setitem(sys.modules, "scripts.fault_imet", None)
    assert not failed(run_fault(lab03, scenario))


def test_an_invalid_alternate_route_target_refuses_the_rt_fault(lab03, monkeypatch):
    def refuse(evpn):
        raise ValueError("alternate import RT 70000:10011 needs a 2-octet ASN")

    monkeypatch.setattr(sys.modules["scripts.fault_evpn"], "alt_rt", refuse)
    checks = by_id(run_fault(lab03, "rt-mismatch"))
    assert "2-octet ASN" in checks["fault.error"]["observed"]
    assert lab03.changes() == [] and lab03.phases == []


@pytest.mark.parametrize("scenario", L2_FAULTS)
def test_lab03_faults_apply_only_to_an_evpn_lab_with_an_svi_plan(lab03, monkeypatch, scenario):
    svi = lab03.manifest.pop("svi")
    with pytest.raises(ValueError, match=f"{scenario} does not apply to lab '03-evpn-l2'"):
        run_fault(lab03, scenario)
    lab03.manifest.update(lab="00-compatibility", name="efl-p0-t")
    with pytest.raises(ValueError, match="does not apply to lab '00-compatibility'"):
        run_fault(lab03, scenario)
    phase0 = LABS["00-compatibility"]
    monkeypatch.setitem(LABS, "00-compatibility", LabSpec(phase0.slug, phase0.overlay, phase0.kernel_modules,
                                                          (*phase0.scenarios, scenario), phase0.kernel_options))
    lab03.manifest["svi"] = svi
    with pytest.raises(ValueError, match="does not apply to lab '00-compatibility'"):
        run_fault(lab03, scenario)
    assert lab03.calls == [] and not (lab03.path / "faults").exists()


def test_an_alternate_inventory_drives_every_command_address_and_route_target(make):
    data = inventory(**{"overlay.asn": 64900, "segment.vni": 20020, "segment.vlan": 20, "segment.subnet": "192.168.20.0/24",
                        "nodes.hosta.ip": "192.168.20.11", "nodes.hostb.ip": "192.168.20.12"})
    data["nodes"]["leaf1"].update(asn=65111)
    data["nodes"]["leaf2"].update(asn=65112, router_id="10.255.0.22", vtep="10.254.0.22")
    fabric = make(data)
    vni = ("-c", "address-family l2vpn evpn", "-c", "vni 20020", "-c")
    for scenario, changes in {
        "rt-mismatch": [("leaf1", *vtysh(65111, *vni, "route-target import 64900:20021")),
                        ("leaf1", *vtysh(65111, *vni, "no route-target import 64900:20020")),
                        ("leaf1", *vtysh(65111, *vni, "route-target import 64900:20020")),
                        ("leaf1", *vtysh(65111, *vni, "no route-target import 64900:20021"))],
        "vtep-withdraw": [("leaf2", *vtysh(65112, *IPV4, "no network 10.254.0.22/32")),
                          ("leaf2", *vtysh(65112, *IPV4, "network 10.254.0.22/32"))],
        "imet-withdraw": [("leaf2", *vtysh(65112, *vni, "flooding disable")),
                          ("leaf2", *vtysh(65112, *vni, "no flooding disable"))],
    }.items():
        fabric.calls = []
        checks = by_id(run_fault(fabric, scenario))
        assert not failed(checks.values()) and fabric.changes() == changes
        control = ["10.255.0.11", "10.255.0.22"] if scenario == "vtep-withdraw" else ["10.254.0.11", "10.254.0.22"]
        assert fabric.streams["leaf1"].argv[-2:] == control
        assert fabric.streams["hosta"].argv[-2:] == ["192.168.20.11", "192.168.20.12"]


def test_a_failed_second_change_restores_both_in_reverse(lab03):
    lab03.fail = {"no route-target import 65530:10010": RuntimeError("leaf1: vtysh exited 1: % Unknown command")}
    before = lab03.config()
    checks = by_id(run_fault(lab03, "rt-mismatch"))
    assert "Unknown command" in checks["fault.error"]["observed"]
    events = saved(lab03, "rt-mismatch", "events.json")
    assert [(e["argv"][-1], e["ok"]) for e in events] == [
        ("route-target import 65530:10011", True), ("no route-target import 65530:10010", False),
        ("route-target import 65530:10010", True), ("no route-target import 65530:10011", True)]
    assert checks["fault.restore"]["passed"] and checks["fault.state.after"]["passed"] and lab03.config() == before


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_an_interrupt_while_the_fault_holds_restores_and_hands_over_the_checks(lab03, signum):
    lab03.signal_on = ("leaf1 ip -j route get 10.254.0.12 from 10.254.0.11", signum)
    before = lab03.config()
    with pytest.raises(KeyboardInterrupt) as interrupted:
        run_fault(lab03, "vtep-withdraw")
    assert lab03.config() == before and all(s.stopped.is_set() for s in lab03.streams.values())
    assert lab03.changes() == APPLIED["vtep-withdraw"]
    checks = by_id(interrupted.value.checks)
    assert checks["fault.restore"]["passed"] and checks["fault.state.during"]["passed"]
    assert saved(lab03, "vtep-withdraw", "checks.json") == json.loads(json.dumps(interrupted.value.checks))


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_during_the_first_restore_cannot_skip_the_second(lab03, signum):
    handlers = signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)
    lab03.signal_on = (" ".join(APPLIED["rt-mismatch"][2]), signum)
    before = lab03.config()
    with pytest.raises(KeyboardInterrupt) as interrupted:
        run_fault(lab03, "rt-mismatch")
    assert lab03.changes() == APPLIED["rt-mismatch"] and lab03.config() == before
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == handlers
    checks = by_id(interrupted.value.checks)
    assert checks["fault.restore"]["passed"] and "fault.state.after" not in checks


@pytest.fixture
def paced_streams(lab03, monkeypatch):
    now = 0.0

    def advance(seconds):
        nonlocal now
        now += seconds
        for stream in lab03.streams.values():
            stream.sample_until(now)

    clock = types.SimpleNamespace(monotonic=lambda: now, sleep=advance, strftime=fault.time.strftime, gmtime=fault.time.gmtime)

    class Paced(fault_probe.Stream):
        def __init__(self, run, node, src, dst, log, *args):
            self.node, self.log, self.dst = node, log, dst
            self.proc = types.SimpleNamespace(poll=lambda: None)
            self.marks, self.wall_minus_monotonic, self.exited_early = {"start": now}, 0, None
            self.period = 0.011 if node == "leaf1" else 0.010
            self.samples = []
            run.streams[node] = self

        def sample_until(self, end):
            while (sent := 0.003 + self.period * len(self.samples)) < end:
                answered, _ = lab03.answer(self.node, fault_probe.PAYLOAD_BYTES)
                self.samples.append(fault_probe.Probe(len(self.samples) + 1, sent, 0.00005 if answered else None))

        def probes(self):
            return self.samples

        def stop(self):
            self.marks.update(stop=now, drift=0)

    monkeypatch.setattr(fault, "time", clock)
    monkeypatch.setattr(fault_probe, "time", clock)
    monkeypatch.setattr(fault_probe, "Stream", Paced)


def test_imet_samples_both_lossless_streams_before_restoring(lab03, paced_streams):
    checks = by_id(run_fault(lab03, "imet-withdraw"))
    control = checks["fault.control.fault"]["observed"]
    assert control["lost"] == 0
    assert control["probes"] >= fault_probe.SUSTAINED_REPLIES
    assert not failed(checks.values())
