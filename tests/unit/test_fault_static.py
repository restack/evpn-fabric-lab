import copy
import json
import re
import signal
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import fault, fault_probe, fault_static, fault_wire
from scripts.fault import fault as run_fault

ZERO = "00:00:00:00:00:00"
VTEP = {"leaf1": "10.254.0.11", "leaf2": "10.254.0.12"}
HOST = {"hosta": "192.168.10.11", "hostb": "192.168.10.12"}
EPOCH_S = 1797723493.0
FABRIC = [("spine1", "eth1", "leaf1", "eth1"), ("spine2", "eth1", "leaf1", "eth2"),
          ("spine1", "eth2", "leaf2", "eth1"), ("spine2", "eth2", "leaf2", "eth2")]


def manifest(lab="02-static-vxlan"):
    links = [{"a": a, "a_if": a_if, "a_ip": f"10.0.0.{2 * i}", "b": b, "b_if": b_if, "b_ip": f"10.0.0.{2 * i + 1}",
              "mtu": 1600} for i, (a, a_if, b, b_if) in enumerate(FABRIC)]
    links += [{"a": leaf, "a_if": "eth3", "a_ip": None, "b": host, "b_if": "eth1", "b_ip": None, "mtu": 1500}
              for leaf, host in (("leaf1", "hosta"), ("leaf2", "hostb"))]
    nodes = {spine: {"role": "spine", "asn": 65000, "router_id": f"10.255.0.{i}", "vtep": None}
             for i, spine in enumerate(("spine1", "spine2"), 1)}
    nodes |= {leaf: {"role": "leaf", "asn": 65100 + i, "router_id": f"10.255.0.1{i}", "vtep": VTEP[leaf]}
              for i, leaf in enumerate(VTEP, 1)}
    nodes |= {host: {"role": "host", "ip": ip, "mac": f"02:00:00:00:10:{ip[-2:]}"} for host, ip in HOST.items()}
    return {"lab": lab, "run_id": "t", "name": "efl-l2-t", "overlay": "static", "vni": 10010, "nodes": nodes,
            "links": links, "static": {"bridge": "br10", "vxlan": "vxlan10010", "port": 4789, "df": "set"}}


def vxlan(leaf, vni, mac):
    return {"kind": "vxlan", "vni": vni, "local": VTEP[leaf], "port": 4789, "df": "set", "mtu": 1500,
            "master": "br10", "up": True, "learning": False, "address": mac}


class Lab02:
    def __init__(self, path):
        self.path, self.manifest = path, manifest()
        self.calls, self.streams, self.fail, self.signal_on = [], {}, {}, None
        self.mtu = {(node, iface): link["mtu"] for link in self.manifest["links"] for node, iface in
                    ((link["a"], link["a_if"]), (link["b"], link["b_if"]))}
        self.devices = {leaf: {"vxlan10010": vxlan(leaf, 10010, f"3a:00:00:00:00:1{i}")} for i, leaf in enumerate(VTEP)}
        self.flood = {("leaf1", "vxlan10010"): {VTEP["leaf2"]}, ("leaf2", "vxlan10010"): {VTEP["leaf1"]}}
        self.pmtu = {}
        self.control_lost = lambda: False
        self.exits = lambda node, seq: False

    def container(self, node):
        return f"clab-{self.manifest['name']}-{node}"

    def tunnel_up(self):
        sender, receiver = self.devices["leaf1"].get("vxlan10010"), self.devices["leaf2"].get("vxlan10010")
        return bool(sender and sender["up"] and receiver and receiver["up"]
                    and VTEP["leaf2"] in self.flood.get(("leaf1", "vxlan10010"), ()))

    def answer(self, node, payload):
        if node == "leaf1":
            return not self.control_lost(), None
        if not self.tunnel_up():
            return False, None
        fabric_mtu = min(self.mtu[node, iface] for link in FABRIC for node, iface in (link[:2], link[2:]))
        if payload + 28 + 50 > fabric_mtu:
            self.pmtu["hosta"] = fabric_mtu - 50
            return False, f"Frag needed and DF set (mtu = {fabric_mtu - 50})"
        return True, None

    def links(self, node, detail):
        ports = [{"ifname": iface, "flags": ["UP", "LOWER_UP"], "mtu": mtu, "address": "aa:c1:ab:00:00:01"}
                 for (owner, iface), mtu in self.mtu.items() if owner == node]
        for name, d in self.devices.get(node, {}).items():
            link = {"ifname": name, "flags": ["BROADCAST", "MULTICAST", *(["UP", "LOWER_UP"] if d["up"] else [])],
                    "mtu": d["mtu"], "address": d["address"], **({"master": d["master"]} if "master" in d else {})}
            if detail and d["kind"] == "vxlan":
                link["linkinfo"] = {"info_kind": "vxlan", "info_data": {
                    "id": d["vni"], "local": d["local"], "port": d["port"], "df": d["df"], "learning": False},
                    "info_slave_kind": "bridge", "info_slave_data": {"learning": d["learning"]}}
            elif detail:
                link["linkinfo"] = {"info_kind": d["kind"]}
            ports.append(link)
        return json.dumps(ports)

    def exec(self, node, *argv, timeout=10):
        self.calls.append((node, *argv))
        line = f"{node} {' '.join(argv)}"
        if self.signal_on and self.signal_on[0] == line:
            signal.raise_signal(self.signal_on[1])
        for text, exc in self.fail.items():
            if text in line:
                raise exc
        devices = self.devices.get(node, {})
        match argv:
            case ("kill", "-INT", _):
                self.streams[node].stopped.set()
            case ("bridge", "fdb", "del", "00:00:00:00:00:00", "dev", dev, "dst", dst):
                if dst not in self.flood.get((node, dev), ()):
                    raise RuntimeError(f"{line} exited 2: RTNETLINK answers: No such file or directory")
                self.flood[node, dev].discard(dst)
            case ("bridge", "fdb", "append", "00:00:00:00:00:00", "dev", dev, "dst", dst):
                if dev not in devices:
                    raise RuntimeError(f"{line} exited 1: Cannot find device {dev!r}")
                self.flood.setdefault((node, dev), set()).add(dst)
            case ("ip", "link", "add", name, "address", mac, "mtu", mtu, "master", bridge, "type", "vxlan", "id", vni,
                  "local", local, "dstport", port, "nolearning", "df", df):
                if name in devices:
                    raise RuntimeError(f"{line} exited 2: RTNETLINK answers: File exists")
                devices[name] = {"kind": "vxlan", "vni": int(vni), "local": local, "port": int(port), "df": df,
                                 "mtu": int(mtu), "master": bridge, "up": False, "learning": True, "address": mac}
            case ("ip", "link", "set", "dev", name, "up", "type", "bridge_slave", "learning", "off"):
                devices[name].update(up=True, learning=False)
            case ("ip", "link", "set", "dev", name, "up" | "down" as state):
                devices[name]["up"] = state == "up"
            case ("ip", "link", "set", "dev", iface, "mtu", mtu):
                self.mtu[node, iface] = int(mtu)
            case ("ip", "link", "del", "dev", name):
                if name not in devices:
                    raise RuntimeError(f"{line} exited 1: Cannot find device {name!r}")
                del devices[name]
                self.flood.pop((node, name), None)
            case ("ip", "route", "flush", "cache"):
                self.pmtu = {key: mtu for key, mtu in self.pmtu.items() if key.split(":")[0] != node}
            case ("ip", "-j", "link", "show"):
                return self.links(node, detail=False)
            case ("ip", "-d", "-j", "link", "show"):
                return self.links(node, detail=True)
            case ("bridge", "-j", "fdb", "show"):
                return json.dumps([{"mac": ZERO, "ifname": dev, "dst": dst, "flags": ["self"], "state": "permanent"}
                                   for (owner, dev), dsts in self.flood.items() if owner == node for dst in sorted(dsts)])
            case ("ip", "-j", "route", "get", dst, "from", src, "oif", dev):
                return self.route(f"{node}:{dev}", dst, src, dev)
            case ("ip", "-j", "route", "get", dst, "from", src):
                return self.route(node, dst, src, "eth1")
            case _:
                raise AssertionError(f"unexpected command on {node}: {argv}")
        return ""

    def route(self, key, dst, src, dev):
        mtu = self.pmtu.get(key)
        return json.dumps([{"dst": dst, "from": src, "dev": dev, "flags": [], "uid": 0, "cache": [],
                            **({"expires": 599, "metrics": [{"mtu": mtu}]} if mtu else {})}])

    def changes(self):
        return [call for call in self.calls if not ({"-j", "kill"} & set(call))]

    def state(self):
        return copy.deepcopy((self.mtu, self.devices, self.flood, self.pmtu))


class FakeStream:
    def __init__(self, fabric, argv, stdout=None, **_):
        assert "-D" in argv, argv
        self.fabric, self.node, self.dst = fabric, argv[2].rsplit("-", 1)[1], argv[-1]
        self.payload, self.log = int(argv[argv.index("-s") + 1]), Path(stdout.name)
        self.argv, self.returncode, self.stopped = argv, None, threading.Event()
        fabric.streams[self.node] = self
        self.pid = len(fabric.streams)
        self.log.write_text(f"pid {self.pid}\n")
        self.seq, self.answered = 0, True
        self.start = fault_probe.time.monotonic()
        self.wall_minus_monotonic = fault_probe.time.time() - self.start

    def sample_until(self, end):
        if self.returncode is not None or self.stopped.is_set():
            return
        with self.log.open("a") as out:
            while (sent := self.start + (self.seq + 0.5) * fault_probe.INTERVAL_S) < end:
                if self.fabric.exits(self.node, self.seq + 1):
                    self.exit(out, 1)
                    return
                now = sent + self.wall_minus_monotonic
                if not self.answered:
                    out.write(f"[{now:.6f}] no answer yet for icmp_seq={self.seq}\n")
                self.seq += 1
                self.answered, error = self.fabric.answer(self.node, self.payload)
                if self.answered:
                    out.write(f"[{now + 0.00005:.6f}] {self.payload + 8} bytes from {self.dst}: "
                              f"icmp_seq={self.seq} ttl=63 time=0.05 ms\n")
                elif error:
                    out.write(f"[{now:.6f}] From {self.dst} icmp_seq={self.seq} {error}\n")

    def exit(self, out, code):
        out.write(f"\n{self.seq} packets transmitted\n")
        self.returncode = code

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None and self.stopped.is_set():
            with self.log.open("a") as out:
                self.exit(out, 0)
        return self.returncode

    def kill(self):
        self.stopped.set()


def simulate_clock(monkeypatch, fabric):
    now = 0.0

    def advance(seconds):
        nonlocal now
        now += seconds
        for stream in fabric.streams.values():
            stream.sample_until(now)

    clock = SimpleNamespace(time=lambda: EPOCH_S + now, monotonic=lambda: now, sleep=advance,
                            strftime=time.strftime, gmtime=time.gmtime)
    monkeypatch.setattr(fault, "time", clock)
    monkeypatch.setattr(fault_probe, "time", clock)


@pytest.fixture
def lab02(tmp_path, monkeypatch):
    for name, value in dict(INTERVAL_S=0.01, REPLY_DEADLINE_S=0.1, SUSTAINED_REPLIES=5, RECOVERY_BOUND_S=0.5,
                            RESTORE_BOUND_S=1.0, SETTLE_S=0.05).items():
        monkeypatch.setattr(fault_probe, name, value)
    for name, value in dict(OUTAGE_HOLD_S=0.2, POLL_S=0.01, BASELINE_DEADLINE_S=2.0, CONVERGENCE_TIMEOUT_S=0.5).items():
        monkeypatch.setattr(fault, name, value)
    fabric = Lab02(tmp_path)
    simulate_clock(monkeypatch, fabric)
    monkeypatch.setattr(fault_probe.subprocess, "Popen", lambda argv, **kw: FakeStream(fabric, argv, **kw))
    return fabric


ROW = ("00:00:00:00:00:00", "dev", "vxlan10010", "dst", VTEP["leaf2"])


def drop_flood(lab):
    return fault.Plan("outage", [fault.Action("leaf1", ("bridge", "fdb", "del", *ROW), ("bridge", "fdb", "append", *ROW))],
                      lambda: None, lambda: None)


@pytest.fixture
def stub(monkeypatch):
    monkeypatch.setitem(fault.SCENARIOS, "flood-entry-down", drop_flood)
    return lambda plan: monkeypatch.setitem(fault.SCENARIOS, "flood-entry-down", plan)


def by_id(checks):
    return {c["id"]: c for c in checks}


def failed(checks):
    return sorted(c["id"] for c in checks if not c["passed"])


def saved(fabric, name, scenario="flood-entry-down"):
    return json.loads(next((fabric.path / "faults" / scenario).glob(f"*/{name}")).read_text())


DST = {"probe": HOST["hostb"], "control": VTEP["leaf2"]}


def assert_replays(fabric):
    for name, dst in DST.items():
        data = saved(fabric, f"{name}.json")
        timing = data["timing"]
        probes = fault_probe.parse_ping((fabric.path / data["log"]).read_text(), dst, timing["wall_minus_monotonic_s"])
        assert json.loads(json.dumps(fault_probe.assess(probes, timing["marks"], timing["expect"]))) == data["result"]


class Stopped(fault_probe.Stream):
    def __init__(self, lab, name, node, wall_minus_monotonic, marks):
        self.node, self.dst, self.log, self.exited_early = node, DST[name], lab.dir / f"{name}.log", None
        self.wall_minus_monotonic, self.marks = wall_minus_monotonic, marks

    def write(self, sends, replied):
        stamp = self.wall_minus_monotonic + 0.00005
        self.log.write_text("".join(f"[{t + stamp:.6f}] 128 bytes from {self.dst}: icmp_seq={seq} ttl=63 time=0.050 ms\n"
                                    for seq, t in enumerate(sends, 1) if replied(t)) + f"\n{len(sends)} packets transmitted\n")

    def stop(self):
        pass


def test_each_stream_saves_its_own_clock_and_the_shared_phases_that_replay_sub_millisecond_boundaries(tmp_path):
    lab = fault.FaultRun(Lab02(tmp_path), "flood-entry-down")
    t0, wall = 7000.0, 1797558136.974125
    phases = {"inject": t0 + 2.0, "injected": t0 + 2.03, "repair": t0 + 6.0, "repaired": t0 + 6.03}
    tenant = Stopped(lab, "probe", "hosta", wall, {"start": t0, **phases, "stop": t0 + 9.0, "drift": 1e-06})
    vtep = Stopped(lab, "control", "leaf1", wall - 0.0004, {"start": t0 + 0.0006, "stop": t0 + 9.0313, "drift": 0.0})
    tenant.write([t0 + 0.024 + 0.1 * i for i in range(90)], lambda t: not phases["inject"] <= t < phases["repair"])
    vtep.write([phases["repair"] - 0.0002 - 0.1 * i for i in range(59, -1, -1)]
               + [vtep.marks["stop"] + 0.0001 - 0.1 * i for i in range(29, -1, -1)], lambda t: True)
    fault._record(lab, {"probe": tenant, "control": vtep}, drop_flood(lab))
    timing = {name: saved(lab.run, f"{name}.json")["timing"] for name in DST}
    assert timing == {"probe": {"wall_minus_monotonic_s": wall, "marks": tenant.marks, "expect": "outage"},
                      "control": {"wall_minus_monotonic_s": wall - 0.0004, "marks": {**vtep.marks, **phases},
                                  "expect": "uninterrupted"}}
    assert_replays(lab.run)
    windows = saved(lab.run, "control.json")["result"]
    assert [windows[w][2]["probes"] for w in ("baseline", "fault", "repair")] == [20, 40, 29]


def test_the_vtep_control_runs_beside_the_tenant_outage_on_the_same_marks(lab02, stub):
    checks = by_id(run_fault(lab02, "flood-entry-down"))
    assert not failed(checks.values())
    windows = ("clock", "baseline", "fault", "repair")
    assert {f"fault.control.{w}" for w in windows} | {f"fault.probe.{w}" for w in windows} <= set(checks)
    tenant, control = checks["fault.probe.fault"]["observed"], checks["fault.control.fault"]["observed"]
    assert tenant["dark"]["replied"] == 0 and tenant["dark"]["probes"] >= fault_probe.MIN_OUTAGE_PROBES
    assert control["lost"] == 0 and control["probes"] >= fault_probe.SUSTAINED_REPLIES
    assert control["to_s"] - control["from_s"] == pytest.approx(tenant["to_s"] - tenant["from_s"], abs=0.002)
    assert checks["fault.control.repair"]["observed"]["ping_exit_before_stop"] is None
    assert checks["fault.control.repair"]["expected"]["lossless"]
    assert [s.argv[-2:] for s in lab02.streams.values()] == [[HOST["hosta"], HOST["hostb"]], [VTEP["leaf1"], VTEP["leaf2"]]]
    assert all(s.stopped.is_set() for s in lab02.streams.values())
    assert saved(lab02, "control.json")["log"].endswith("control.log")
    assert_replays(lab02)


def test_control_loss_during_the_fault_fails_only_the_control(lab02, stub):
    lab02.control_lost = lambda: not lab02.tunnel_up()
    checks = run_fault(lab02, "flood-entry-down")
    assert failed(checks) == ["fault.control.fault"]
    assert by_id(checks)["fault.control.fault"]["observed"]["lost"] > 0


def test_an_unstable_control_blocks_injection(lab02, stub):
    lab02.control_lost = lambda: True
    checks = by_id(run_fault(lab02, "flood-entry-down"))
    assert "control baseline did not stabilize" in checks["fault.error"]["observed"]
    assert lab02.changes() == [] and not checks["fault.control.baseline"]["passed"]
    assert checks["fault.probe.baseline"]["passed"] and "fault.probe.fault" not in checks


def test_a_control_that_exits_after_its_baseline_blocks_injection(lab02, stub):
    lab02.exits = lambda node, seq: node == "leaf1" and seq > 10

    def late(lab):
        while lab02.streams["leaf1"].poll() is None:
            fault.time.sleep(0.01)
        return drop_flood(lab)

    stub(late)
    checks = by_id(run_fault(lab02, "flood-entry-down"))
    assert checks["fault.error"]["observed"] == "RuntimeError: the control stream exited before injection"
    assert lab02.changes() == [] and "fault.restore" not in checks
    assert [w for w in ("clock", "baseline") if checks[f"fault.control.{w}"]["passed"]] == []
    assert checks["fault.control.baseline"]["observed"]["ping_exit_before_stop"] == 1


@pytest.mark.parametrize("node,name", [("leaf1", "control"), ("hosta", "probe")])
def test_a_stream_that_exits_during_the_fault_cannot_pass_any_window(lab02, stub, node, name):
    lab02.exits = lambda stream, seq: stream == node and not lab02.tunnel_up()
    checks = by_id(run_fault(lab02, "flood-entry-down"))
    assert failed(checks.values()) == [f"fault.{name}.{w}" for w in ("baseline", "clock", "fault", "repair")]
    assert {checks[f"fault.{name}.{w}"]["observed"]["ping_exit_before_stop"] for w in ("clock", "repair")} == {1}
    assert checks["fault.restore"]["passed"] and lab02.tunnel_up()


def test_a_failed_stop_still_stops_the_other_stream_and_records_both(lab02, stub):
    lab02.fail = {"hosta kill": OSError("docker CLI vanished")}
    try:
        checks = by_id(run_fault(lab02, "flood-entry-down"))
    finally:
        lab02.streams["hosta"].stopped.set()
    assert checks["fault.probe.stopped"]["observed"] == "OSError: docker CLI vanished"
    assert lab02.streams["leaf1"].stopped.is_set() and ("leaf1", "kill", "-INT", "2") in lab02.calls
    assert checks["fault.control.repair"]["passed"] and not checks["fault.probe.clock"]["passed"]
    assert by_id(saved(lab02, "checks.json")).keys() == checks.keys()


def test_a_signal_while_stopping_the_tenant_stream_still_stops_the_control(lab02, stub):
    lab02.signal_on = ("hosta kill -INT 1", signal.SIGTERM)
    with pytest.raises(KeyboardInterrupt):
        run_fault(lab02, "flood-entry-down")
    assert all(s.stopped.is_set() for s in lab02.streams.values()) and lab02.tunnel_up()
    checks = by_id(saved(lab02, "checks.json"))
    assert checks["fault.restore"]["passed"] and "fault.control.repair" in checks
    assert_replays(lab02)


FLUSH = ("ip", "route", "flush", "cache")


def unowned():
    raise RuntimeError("leaf2: `ip -j link show` exited 1")


@pytest.mark.parametrize("owned,detail", [(lambda: False, {"skipped": "not created by this fault"}),
                                          (unowned, {"error": "leaf2: `ip -j link show` exited 1"})])
def test_a_restore_without_proven_ownership_is_never_run_nor_counted(lab02, stub, owned, detail):
    remove = ("ip", "link", "del", "dev", "vxlan10010")
    stub(lambda lab: fault.Plan("outage", [fault.Action("leaf2", ("ip", "link", "set", "dev", "vxlan10010", "down"),
                                                        remove, owned=owned)],
                                lambda: None, lambda: None, cleanup=(("hosta", FLUSH),)))
    restore = by_id(run_fault(lab02, "flood-entry-down"))["fault.restore"]
    assert not restore["passed"] and restore["observed"]["restored"] == [["hosta", *FLUSH]]
    assert restore["expected"]["restored"] == [["leaf2", *remove], ["hosta", *FLUSH]]
    skipped = restore["observed"]["events"][0]
    assert {k: skipped[k] for k in ("ok", *detail)} == {"ok": False, **detail} and "vxlan10010" in lab02.devices["leaf2"]
    assert ("leaf2", *remove) not in lab02.calls


def test_a_failed_apply_is_restored_with_the_rest_before_cleanup(lab02, stub):
    link, mtu = ("ip", "link", "set", "dev", "vxlan10010"), ("ip", "link", "set", "dev", "eth1", "mtu")
    actions = [fault.Action("leaf2", (*link, "down"), (*link, "up")), fault.Action("leaf2", (*mtu, "1400"), (*mtu, "1600"))]
    stub(lambda lab: fault.Plan("outage", [*actions, *drop_flood(lab).actions], lambda: None, lambda: None,
                                cleanup=(("hosta", FLUSH), ("hostb", FLUSH))))
    lab02.fail = {"leaf1 bridge fdb del": RuntimeError("leaf1: `bridge fdb del` exited 2")}
    before = lab02.state()
    checks = by_id(run_fault(lab02, "flood-entry-down"))
    assert checks["fault.error"]["observed"] == "RuntimeError: leaf1: `bridge fdb del` exited 2"
    assert "fault.inject" not in checks and checks["fault.restore"]["passed"]
    assert lab02.changes() == [("leaf2", *link, "down"), ("leaf2", *mtu, "1400"), ("leaf1", "bridge", "fdb", "del", *ROW),
                               ("leaf1", "bridge", "fdb", "append", *ROW), ("leaf2", *mtu, "1600"), ("leaf2", *link, "up"),
                               ("hosta", *FLUSH), ("hostb", *FLUSH)]
    assert lab02.state() == before


def test_static_and_link_faults_stay_in_their_labs(lab02, stub):
    for lab, overlay, scenario in (("02-static-vxlan", "static", "active-uplink-down"),
                                   ("02-static-vxlan", "static", "overlay-peer-down"),
                                   ("01-l3-clos", "none", "flood-entry-down"),
                                   ("00-compatibility", "ibgp", "vni-mismatch"),
                                   ("02-static-vxlan", "ibgp", "flood-entry-down"),
                                   ("02-static-vxlan", "none", "flood-entry-down")):
        lab02.manifest.update(lab=lab, overlay=overlay)
        with pytest.raises(ValueError):
            run_fault(lab02, scenario)
    assert lab02.calls == [] and lab02.streams == {} and not (lab02.path / "faults").exists()


class Observer:
    def __init__(self, fabric, monkeypatch):
        self.fabric, self.calls, self.monkeypatch = fabric, [], monkeypatch
        self.replace(self.observe)

    def observe(self, lab, scenario):
        self.calls.append({"scenario": scenario, "tunnel_up": self.fabric.tunnel_up(), "pmtu": dict(self.fabric.pmtu)})
        lab.add("fault.wire.seen", True, "leaf1", "observed", "observed")

    def replace(self, observe):
        self.monkeypatch.setattr(fault_wire, "observe", observe)


@pytest.fixture
def wire(lab02, monkeypatch):
    return Observer(lab02, monkeypatch)


FLOOD_ROW = {"dst": VTEP["leaf2"], "flags": ["self"], "state": "permanent"}
VNI_SEQUENCE = [
    ("bridge", "fdb", "append", ZERO, "dev", "vxlan10011", "dst", VTEP["leaf1"]),
    ("ip", "link", "set", "dev", "vxlan10011", "up", "type", "bridge_slave", "learning", "off"),
    ("ip", "link", "set", "dev", "vxlan10010", "down"),
    ("ip", "link", "set", "dev", "vxlan10010", "up"),
    ("ip", "link", "del", "dev", "vxlan10011"),
]


def states(checks, *path):
    out = {}
    for phase in ("before", "during", "after"):
        value = checks[f"fault.state.{phase}"]["observed"]["value"]
        for key in path:
            value = value[key]
        out[phase] = value
    return out


def test_flood_entry_down_removes_only_leaf1s_flood_row_while_observed(lab02, wire):
    checks = by_id(run_fault(lab02, "flood-entry-down"))
    assert not failed(checks.values())
    row = (ZERO, "dev", "vxlan10010", "dst", VTEP["leaf2"])
    assert lab02.changes() == [("leaf1", "bridge", "fdb", "del", *row), ("leaf1", "bridge", "fdb", "append", *row)]
    assert states(checks, "vxlan10010", "flood") == {"before": [FLOOD_ROW], "during": [], "after": [FLOOD_ROW]}
    assert states(checks, "vxlan10011") == dict.fromkeys(("before", "during", "after"))
    assert [(c["scenario"], c["tunnel_up"]) for c in wire.calls] == [("flood-entry-down", False)]
    assert lab02.flood["leaf2", "vxlan10010"] == {VTEP["leaf1"]} and lab02.tunnel_up()
    assert checks["fault.probe.fault"]["observed"]["dark"]["replied"] == 0 and checks["fault.control.fault"]["passed"]


def test_vni_mismatch_moves_the_bridge_to_an_owned_next_vni_device_and_removes_only_it(lab02, wire):
    checks = by_id(run_fault(lab02, "vni-mismatch"))
    assert not failed(checks.values())
    add, *rest = lab02.changes()
    mac = add[add.index("address") + 1]
    assert re.fullmatch("02(:[0-9a-f]{2}){5}", mac)
    assert add == ("leaf2", "ip", "link", "add", "vxlan10011", "address", mac, "mtu", "1500", "master", "br10", "type",
                   "vxlan", "id", "10011", "local", VTEP["leaf2"], "dstport", "4789", "nolearning", "df", "set")
    assert rest == [("leaf2", *argv) for argv in VNI_SEQUENCE]
    inject = checks["fault.inject"]
    assert inject["expected"] == [[e["node"], *e["argv"]] for e in inject["observed"]] == [
        list(c) for c in lab02.changes()[:4]]
    during = checks["fault.state.during"]["observed"]["value"]
    assert during["vxlan10010"]["up"] is False and during["vxlan10011"] == {**during["vxlan10010"], "vni": 10011, "up": True}
    assert states(checks, "vxlan10011") == {"before": None, "during": during["vxlan10011"], "after": None}
    assert set(lab02.devices["leaf2"]) == {"vxlan10010"} and lab02.tunnel_up()
    assert [c["tunnel_up"] for c in wire.calls] == [False]


def test_a_failure_while_configuring_the_temporary_device_deletes_it_and_touches_nothing_else(lab02, wire):
    before = lab02.state()
    lab02.fail = {"leaf2 ip link set dev vxlan10011 up": RuntimeError("leaf2: `ip link set` exited 2")}
    checks = by_id(run_fault(lab02, "vni-mismatch"))
    assert checks["fault.error"]["observed"] == "RuntimeError: leaf2: `ip link set` exited 2"
    add, *rest = lab02.changes()
    assert add[:5] == ("leaf2", "ip", "link", "add", "vxlan10011")
    assert rest == [("leaf2", *argv) for argv in (*VNI_SEQUENCE[:2], VNI_SEQUENCE[-1])]
    events = saved(lab02, "events.json", "vni-mismatch")
    assert [(e["node"], *e["argv"]) for e in events] == lab02.changes()
    assert [e["ok"] for e in events] == [True, True, False, True]
    restore = checks["fault.restore"]
    assert restore["passed"] and restore["observed"]["restored"] == [["leaf2", "ip", "link", "del", "dev", "vxlan10011"]]
    assert lab02.state() == before and wire.calls == [] and "fault.inject" not in checks


@pytest.mark.parametrize("kind", ["dummy", "vxlan"])
def test_vni_mismatch_refuses_an_existing_next_vni_name_of_any_kind(lab02, wire, kind):
    lab02.devices["leaf2"]["vxlan10011"] = present = {**vxlan("leaf2", 10011, "02:00:00:00:00:99"), "kind": kind}
    checks = by_id(run_fault(lab02, "vni-mismatch"))
    assert failed(checks.values()) == ["fault.state.before"]
    assert checks["fault.state.before"]["observed"]["value"]["vxlan10011"]["kind"] == kind
    assert lab02.changes() == [] and lab02.devices["leaf2"]["vxlan10011"] is present and wire.calls == []


def test_a_failed_create_never_deletes_the_device_that_took_its_name(lab02, wire):
    foreign = {**vxlan("leaf2", 10011, "02:00:00:00:00:99"), "kind": "dummy"}
    create = lab02.exec

    def racing(node, *argv, **kwargs):
        if argv[:3] == ("ip", "link", "add"):
            lab02.devices["leaf2"]["vxlan10011"] = foreign
        return create(node, *argv, **kwargs)

    lab02.exec = racing
    checks = by_id(run_fault(lab02, "vni-mismatch"))
    assert "File exists" in checks["fault.error"]["observed"]
    restore = checks["fault.restore"]
    assert not restore["passed"] and restore["observed"]["restored"] == []
    assert restore["observed"]["events"][0]["skipped"] == "not created by this fault"
    assert [c[1:4] for c in lab02.changes()] == [("ip", "link", "add")]
    assert lab02.devices["leaf2"]["vxlan10011"] is foreign and lab02.tunnel_up()


@pytest.mark.parametrize("error", [RuntimeError("leaf2: `ip link add` timed out after 10s"), KeyboardInterrupt()])
def test_an_uncertain_create_is_removed_once_its_address_proves_it_is_ours(lab02, wire, error):
    create = lab02.exec

    def lost(node, *argv, **kwargs):
        out = create(node, *argv, **kwargs)
        if argv[:3] == ("ip", "link", "add"):
            raise error
        return out

    lab02.exec = lost
    if isinstance(error, KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt):
            run_fault(lab02, "vni-mismatch")
    else:
        run_fault(lab02, "vni-mismatch")
    restore = by_id(saved(lab02, "checks.json", "vni-mismatch"))["fault.restore"]
    assert restore["passed"] and restore["observed"]["restored"] == [["leaf2", "ip", "link", "del", "dev", "vxlan10011"]]
    assert set(lab02.devices["leaf2"]) == {"vxlan10010"} and lab02.tunnel_up() and wire.calls == []


def test_a_vni_change_that_does_not_take_effect_fails_the_state_and_the_outage(lab02, wire):
    apply = lab02.exec
    lab02.exec = lambda node, *argv, **kw: "" if argv[-2:] == ("vxlan10010", "down") else apply(node, *argv, **kw)
    checks = run_fault(lab02, "vni-mismatch")
    assert failed(checks) == ["fault.probe.fault", "fault.state.during"]


CLEAN_PMTU = dict.fromkeys(("leaf1:eth1", "leaf1:eth2", "leaf2:eth1", "leaf2:eth2", "hosta", "hostb"))


def test_mtu_too_small_lowers_eight_ends_leaves_first_and_restores_spines_first_then_flushes(lab02, wire):
    checks = by_id(run_fault(lab02, "mtu-too-small"))
    assert not failed(checks.values())
    ends = [(node, iface) for node in ("leaf1", "leaf2", "spine1", "spine2") for iface in ("eth1", "eth2")]
    assert lab02.changes() == [(n, "ip", "link", "set", "dev", i, "mtu", "1500") for n, i in ends] + [
        (n, "ip", "link", "set", "dev", i, "mtu", "1600") for n, i in reversed(ends)] + [
        (n, "ip", "route", "flush", "cache") for n in ("leaf1", "leaf2", "hosta", "hostb")]
    sizes = {}
    for node, stream in lab02.streams.items():
        start = stream.argv.index("-s", stream.argv.index("ping"))
        sizes[node] = stream.argv[start:stream.argv.index("-c", start)]
    assert sizes == {"hosta": ["-s", "1472", "-M", "probe"], "leaf1": ["-s", "120"]}
    pmtu = states(checks, "pmtu")
    assert pmtu["during"]["hosta"] in (None, 1450) and pmtu["during"] | {"hosta": None} == dict.fromkeys(pmtu["during"])
    assert checks["fault.state.during"]["expected"]["pmtu"] == {"hosta": [None, 1450], "others": "recorded"}
    assert pmtu["before"] == pmtu["after"] == CLEAN_PMTU
    assert set(states(checks, "mtu")["during"].values()) == {1500} and len(states(checks, "mtu")["during"]) == 8
    assert checks["fault.probe.fault"]["observed"]["errors"] > 0 and lab02.pmtu == {}


@pytest.mark.parametrize("phase", ["before", "after"])
def test_a_cached_pmtu_on_only_the_second_uplink_fails_the_state_before_or_after_the_fault(lab02, wire, phase):
    flush = lab02.exec

    def late(node, *argv, **kwargs):
        out = flush(node, *argv, **kwargs)
        if (node, argv) == ("hostb", FLUSH):
            lab02.pmtu["leaf2:eth2"] = 1500
        return out

    if phase == "before":
        lab02.pmtu["leaf2:eth2"] = 1500
    lab02.exec = late
    checks = by_id(run_fault(lab02, "mtu-too-small"))
    assert failed(checks.values()) == [f"fault.state.{phase}"]
    assert checks[f"fault.state.{phase}"]["observed"]["value"]["pmtu"] == {**CLEAN_PMTU, "leaf2:eth2": 1500}
    assert (lab02.changes() == []) is (phase == "before")


def test_empty_route_output_for_one_uplink_is_not_evidence_of_a_clean_pmtu(lab02, wire):
    read = lab02.exec
    lab02.exec = lambda node, *argv, **kw: "" if (node, argv[-2:]) == ("leaf2", ("oif", "eth2")) else read(
        node, *argv, **kw)
    before = by_id(run_fault(lab02, "mtu-too-small"))["fault.state.before"]
    assert not before["passed"] and "oif eth2" in before["observed"]["value"]["error"] and lab02.changes() == []


def test_pmtu_reads_pin_every_manifest_uplink_of_both_leaves(tmp_path):
    custom, fabric = {"eth1": "eth7", "eth2": "eth9"}, Lab02(tmp_path)
    for link in fabric.manifest["links"]:
        if link["b"] in VTEP:
            fabric.mtu[link["b"], custom[link["b_if"]]] = fabric.mtu.pop((link["b"], link["b_if"]))
            link["b_if"] = custom[link["b_if"]]
    lab = fault.FaultRun(fabric, "mtu-too-small")
    assert fault.plan_mtu_too_small(lab)
    legs = [(leaf, VTEP[peer], VTEP[leaf], iface) for leaf, peer in (("leaf1", "leaf2"), ("leaf2", "leaf1"))
            for iface in ("eth7", "eth9")]
    clean = dict.fromkeys([f"{leaf}:{iface}" for leaf, _, _, iface in legs] + ["hosta", "hostb"])
    assert lab.checks[0]["passed"] and lab.checks[0]["expected"]["pmtu"] == clean
    assert [call for call in fabric.calls if call[0] in VTEP and "get" in call] == [
        (leaf, "ip", "-j", "route", "get", dst, "from", src, "oif", iface) for leaf, dst, src, iface in legs]
    fabric.pmtu["leaf1:eth9"] = 1450
    assert lab.mtus()["pmtu"] == {**clean, "leaf1:eth9": 1450}


def test_a_signal_during_the_mtu_restore_still_restores_every_end_and_flushes(lab02, wire):
    lab02.signal_on = ("spine1 ip link set dev eth1 mtu 1600", signal.SIGINT)
    with pytest.raises(KeyboardInterrupt):
        run_fault(lab02, "mtu-too-small")
    assert set(lab02.mtu.values()) == {1500, 1600} and all(
        lab02.mtu[n, i] == 1600 for link in FABRIC for n, i in (link[:2], link[2:]))
    events = saved(lab02, "events.json", "mtu-too-small")
    assert [e["node"] for e in events[-4:]] == ["leaf1", "leaf2", "hosta", "hostb"] and all(e["ok"] for e in events)
    assert by_id(saved(lab02, "checks.json", "mtu-too-small"))["fault.restore"]["passed"]


def test_a_failed_restore_fails_restore_state_and_recovery(lab02, wire):
    lab02.fail = {"leaf1 bridge fdb append": RuntimeError("leaf1: `bridge fdb append` exited 2")}
    checks = run_fault(lab02, "flood-entry-down")
    assert failed(checks) == ["fault.probe.repair", "fault.restore", "fault.state.after"]


def test_an_observer_failure_restores_and_fails_the_fault(lab02, wire):
    def broken(lab, scenario):
        raise RuntimeError("leaf1 eth3 capture never listened")

    wire.replace(broken)
    checks = by_id(run_fault(lab02, "flood-entry-down"))
    assert checks["fault.error"]["observed"] == "RuntimeError: leaf1 eth3 capture never listened"
    assert checks["fault.restore"]["passed"] and lab02.tunnel_up()


def test_an_observer_that_records_no_wire_check_fails(lab02, wire):
    wire.replace(lambda lab, scenario: None)
    assert failed(run_fault(lab02, "flood-entry-down")) == ["fault.observer"]


LEAF2_LINK = {
    "ifindex": 3, "ifname": "vxlan10010", "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"], "mtu": 1500,
    "master": "br10", "operstate": "UNKNOWN", "address": "3a:bd:45:42:db:b0",
    "linkinfo": {"info_kind": "vxlan", "info_data": {
        "id": 10010, "local": "10.254.0.12", "port": 4789, "ttl": 0, "df": "set", "ageing": 300, "external": False,
        "learning": False, "proxy": False, "l2miss": False, "l3miss": False, "udp_csum": True},
        "info_slave_kind": "bridge", "info_slave_data": {"state": "forwarding", "learning": False, "flood": True}}}


def test_tunnels_reads_a_rendered_leaf_as_its_baseline():
    fdb = [{"mac": "3a:bd:45:42:db:b0", "ifname": "vxlan10010", "vlan": 1, "flags": [], "master": "br10",
            "state": "permanent"},
           {"mac": ZERO, "ifname": "vxlan10010", "dst": VTEP["leaf1"], "flags": ["self"], "state": "permanent"},
           {"mac": ZERO, "ifname": "eth9", "dst": VTEP["leaf1"], "flags": ["self"], "state": "permanent"}]
    m = manifest()
    assert fault_static.tunnels(m, [LEAF2_LINK], fdb) == fault_static.baseline_tunnels(m, "leaf2")
    down = {**LEAF2_LINK, "flags": ["BROADCAST", "MULTICAST"]}
    assert fault_static.tunnels(m, [down], [])["vxlan10010"] | {"up": True, "flood": fdb[1:2]} != (
        fault_static.baseline_tunnels(m, "leaf2")["vxlan10010"])
    assert fault_static.tunnels(m, [down], [])["vxlan10010"]["up"] is False


def test_static_helpers_derive_ends_names_and_cached_mtu_from_the_manifest():
    m = manifest()
    assert fault_static.fabric_ends(m) == [(n, i, 1600) for n in ("leaf1", "leaf2", "spine1", "spine2")
                                           for i in ("eth1", "eth2")]
    assert fault_static.tunnel_names(m) == ("vxlan10010", "vxlan10011")
    assert fault_static.access_mtu(m, "leaf2") == fault_static.access_mtu(m, "hosta") == 1500
    assert all(re.fullmatch("02(:[0-9a-f]{2}){5}", fault_static.spare_mac()) for _ in range(20))
    route = {"dst": "192.168.10.12", "from": "192.168.10.11", "dev": "eth1", "flags": [], "uid": 0, "cache": []}
    assert fault_static.cached_mtu([{**route, "expires": 599, "metrics": [{"mtu": 1450}]}]) == 1450
    assert fault_static.cached_mtu([route]) is None


ROUTE = {"dst": VTEP["leaf2"], "from": VTEP["leaf1"], "gateway": "10.0.0.2", "dev": "eth2", "flags": [], "uid": 0,
         "cache": []}


@pytest.mark.parametrize("rows,dev,mtu", [
    ([ROUTE], "eth2", None),
    ([{**ROUTE, "expires": 599, "metrics": [{"mtu": 1500}]}], "eth2", 1500),
    ([{key: value for key, value in ROUTE.items() if key != "dev"}], None, None),
])
def test_route_mtu_reads_the_cached_mtu_of_the_one_route_asked_for(rows, dev, mtu):
    assert fault_static.route_mtu(rows, VTEP["leaf2"], VTEP["leaf1"], dev) == mtu


@pytest.mark.parametrize("rows,dev", [
    (None, None), ([], None), ([ROUTE, ROUTE], "eth2"), (["eth2"], "eth2"), ([{}], None), (ROUTE, "eth2"),
    ([{**ROUTE, "dst": VTEP["leaf1"]}], "eth2"), ([{**ROUTE, "from": "10.0.0.3"}], "eth2"),
    ([ROUTE], "eth1"), ([{key: value for key, value in ROUTE.items() if key != "dev"}], "eth2"),
])
def test_route_mtu_rejects_output_that_is_not_the_one_route_asked_for(rows, dev):
    with pytest.raises(ValueError, match=VTEP["leaf2"]):
        fault_static.route_mtu(rows, VTEP["leaf2"], VTEP["leaf1"], dev)


@pytest.mark.parametrize("cached,passed", [(None, True), (1450, True), (1400, False), (1500, False)])
def test_mtu_during_state_needs_eight_lowered_ends_and_accepts_a_silent_drop_or_the_reduced_pmtu(
        lab02, wire, cached, passed):
    answer, lower = lab02.answer, lab02.exec

    def lowered(node, *argv, **kwargs):
        out = lower(node, *argv, **kwargs)
        if argv[-2:] == ("mtu", "1500"):
            lab02.pmtu.update({"hosta": cached} if cached else {})
        return out

    lab02.exec = lowered
    lab02.answer = lambda node, payload: (False, None) if node == "hosta" and 1500 in lab02.mtu.values() and (
        lab02.mtu["leaf1", "eth1"] == 1500) else answer(node, payload)
    during = by_id(run_fault(lab02, "mtu-too-small"))["fault.state.during"]
    assert during["passed"] is passed and during["observed"]["value"]["pmtu"]["hosta"] == cached


def test_an_unreadable_mtu_state_fails_during_without_aborting_the_fault(lab02, wire):
    read = lab02.exec

    def flaky(node, *argv, **kwargs):
        if node == "hostb" and "route" in argv and lab02.mtu["leaf1", "eth1"] == 1500:
            raise RuntimeError("hostb: `ip -j route get` exited 1")
        return read(node, *argv, **kwargs)

    lab02.exec = flaky
    checks = by_id(run_fault(lab02, "mtu-too-small"))
    assert failed(checks.values()) == ["fault.state.during"] and "error" in checks["fault.state.during"]["observed"]["value"]


def test_mtu_during_state_fails_when_one_end_keeps_its_mtu(lab02, wire):
    lower = lab02.exec
    lab02.exec = lambda node, *argv, **kw: "" if (node, argv[-3:]) == ("spine2", ("eth2", "mtu", "1500")) else lower(
        node, *argv, **kw)
    during = by_id(run_fault(lab02, "mtu-too-small"))["fault.state.during"]
    assert not during["passed"] and during["observed"]["value"]["mtu"]["spine2:eth2"] == 1600
