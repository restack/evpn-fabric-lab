import json
import signal
import threading
import time
from pathlib import Path

import pytest

from scripts import fault, fault_probe
from scripts.fault import fault as run_fault

ZERO = "00:00:00:00:00:00"
VTEP = {"leaf1": "10.254.0.11", "leaf2": "10.254.0.12"}
HOST = {"hosta": "192.168.10.11", "hostb": "192.168.10.12"}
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
    """Kernel state of the six Lab 02 namespaces that the static faults change and read."""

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
                self.pmtu.pop(node, None)
            case ("ip", "-j", "link", "show"):
                return self.links(node, detail=False)
            case ("ip", "-d", "-j", "link", "show"):
                return self.links(node, detail=True)
            case ("bridge", "-j", "fdb", "show"):
                return json.dumps([{"mac": ZERO, "ifname": dev, "dst": dst, "flags": ["self"], "state": "permanent"}
                                   for (owner, dev), dsts in self.flood.items() if owner == node for dst in sorted(dsts)])
            case ("ip", "-j", "route", "get", dst, "from", src):
                mtu = self.pmtu.get(node)
                return json.dumps([{"dst": dst, "from": src, "flags": [], "cache": [],
                                    **({"expires": 599, "metrics": [{"mtu": mtu}]} if mtu else {})}])
            case _:
                raise AssertionError(f"unexpected command on {node}: {argv}")
        return ""

    def changes(self):
        return [call for call in self.calls if not ({"-j", "kill"} & set(call))]


class FakeStream:
    def __init__(self, fabric, argv, stdout=None, **_):
        assert "-D" in argv, argv
        self.fabric, self.node, self.dst = fabric, argv[2].rsplit("-", 1)[1], argv[-1]
        self.payload, self.log = int(argv[argv.index("-s") + 1]), Path(stdout.name)
        self.argv, self.returncode, self.stopped = argv, None, threading.Event()
        fabric.streams[self.node] = self
        self.pid = len(fabric.streams)
        self.thread = threading.Thread(target=self.ping, daemon=True)
        self.thread.start()

    def ping(self):
        code = 0
        with self.log.open("a") as out:
            out.write(f"pid {self.pid}\n")
            seq, answered = 0, True
            while not self.stopped.is_set():
                if self.fabric.exits(self.node, seq + 1):
                    code = 1
                    break
                seq += 1
                now = time.time()
                if not answered:
                    out.write(f"[{now:.6f}] no answer yet for icmp_seq={seq - 1}\n")
                answered, error = self.fabric.answer(self.node, self.payload)
                if answered:
                    out.write(f"[{now + 0.00005:.6f}] {self.payload + 8} bytes from {self.dst}: icmp_seq={seq} ttl=63 "
                              "time=0.05 ms\n")
                elif error:
                    out.write(f"[{now:.6f}] From {self.dst} icmp_seq={seq} {error}\n")
                out.flush()
                time.sleep(fault_probe.INTERVAL_S)
            out.write(f"\n{seq} packets transmitted\n")
        self.returncode = code

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.thread.join(timeout)
        return self.returncode

    def kill(self):
        self.stopped.set()


@pytest.fixture
def lab02(tmp_path, monkeypatch):
    for name, value in dict(INTERVAL_S=0.01, REPLY_DEADLINE_S=0.1, SUSTAINED_REPLIES=5, RECOVERY_BOUND_S=0.5,
                            RESTORE_BOUND_S=1.0, SETTLE_S=0.05).items():
        monkeypatch.setattr(fault_probe, name, value)
    for name, value in dict(OUTAGE_HOLD_S=0.2, POLL_S=0.01, BASELINE_DEADLINE_S=2.0, CONVERGENCE_TIMEOUT_S=0.5).items():
        monkeypatch.setattr(fault, name, value)
    fabric = Lab02(tmp_path)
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


def saved(fabric, name):
    return json.loads(next((fabric.path / "faults" / "flood-entry-down").glob(f"*/{name}")).read_text())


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
            time.sleep(0.01)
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
    stub(lambda lab: fault.Plan("outage", [
        fault.Action("leaf2", ("ip", "link", "set", "dev", "vxlan10010", "down"),
                     ("ip", "link", "set", "dev", "vxlan10010", "up")),
        fault.Action("leaf2", ("ip", "link", "set", "dev", "vxlan10010", "mtu", "1400")),
        *drop_flood(lab).actions], lambda: None, lambda: None, cleanup=(("hosta", FLUSH), ("hostb", FLUSH))))
    lab02.fail = {"leaf1 bridge fdb del": RuntimeError("leaf1: `bridge fdb del` exited 2")}
    checks = by_id(run_fault(lab02, "flood-entry-down"))
    assert checks["fault.error"]["observed"] == "RuntimeError: leaf1: `bridge fdb del` exited 2"
    assert "fault.inject" not in checks and checks["fault.restore"]["passed"]
    assert [(n, *argv[-2:]) for n, *argv in lab02.changes()] == [
        ("leaf2", "vxlan10010", "down"), ("leaf2", "mtu", "1400"), ("leaf1", "dst", VTEP["leaf2"]),
        ("leaf1", "dst", VTEP["leaf2"]), ("leaf2", "vxlan10010", "up"), ("hosta", "flush", "cache"),
        ("hostb", "flush", "cache")]
    assert lab02.tunnel_up() and lab02.mtu["leaf1", "eth1"] == 1600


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
