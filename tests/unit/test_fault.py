import json
import subprocess
import threading
import time
from pathlib import Path

import pytest

from scripts import fault, fault_probe
from scripts.fault import fault as run_fault

UPLINKS = {"eth1": ("spine1", "eth1", "10.0.0.0"), "eth2": ("spine2", "eth1", "10.0.0.2")}


def manifest(overlay="none"):
    host = {"role": "host", "ip": None, "mac": None}
    links = [{"a": s, "a_if": sif, "a_ip": via, "b": "leaf1", "b_if": lif, "b_ip": None, "mtu": 1600}
             for lif, (s, sif, via) in UPLINKS.items()]
    links += [{"a": "spine1", "a_if": "eth2", "a_ip": "10.0.0.4", "b": "leaf2", "b_if": "eth1", "b_ip": "10.0.0.5"},
              {"a": "spine2", "a_if": "eth2", "a_ip": "10.0.0.6", "b": "leaf2", "b_if": "eth2", "b_ip": "10.0.0.7"},
              {"a": "leaf1", "a_if": "eth3", "a_ip": None, "b": "hosta", "b_if": "eth1", "b_ip": None}]
    return {"lab": "01-l3-clos", "run_id": "t", "name": "efl-l1-t", "overlay": overlay, "vni": 10010, "links": links,
            "nodes": {"spine1": {"role": "spine", "asn": 65000, "router_id": "10.255.0.1"},
                      "spine2": {"role": "spine", "asn": 65000, "router_id": "10.255.0.2"},
                      "leaf1": {"role": "leaf", "asn": 65101, "router_id": "10.255.0.11", "vtep": "10.254.0.11"},
                      "leaf2": {"role": "leaf", "asn": 65102, "router_id": "10.255.0.12", "vtep": "10.254.0.12"},
                      "hosta": host, "hostb": host}}


class Fabric:
    """A Lab 01 run whose leaf1 forwards over whichever uplinks still have their spine end up."""

    def __init__(self, path):
        self.path, self.manifest = path, manifest()
        self.down, self.calls = set(), []
        self.stale_frr, self.raise_on, self.deaf = False, None, set()
        self.stopped = threading.Event()

    def container(self, node):
        return f"clab-efl-l1-t-{node}"

    def up(self):
        return [lif for lif, (s, sif, _) in UPLINKS.items() if (s, sif) not in self.down]

    def exec(self, node, *argv, timeout=10):
        self.calls.append((node, *argv))
        if self.raise_on and self.raise_on[0] in " ".join(argv):
            raise self.raise_on[1]
        up = self.up()
        hops = [{"gateway": UPLINKS[i][2], "dev": i, "flags": []} for i in up]
        match argv:
            case ("ip", "link", "set", "dev", iface, state):
                (self.down.add if state == "down" else self.down.discard)((node, iface))
                return ""
            case ("ip", "-j", "link", "show", "dev", iface):
                return json.dumps([{"ifname": iface, "operstate": "UP" if iface in up else "DOWN"}])
            case ("vtysh", "-c", "show ip route 10.254.0.12/32 json"):
                legs = UPLINKS if self.stale_frr else up
                return json.dumps({"10.254.0.12/32": [{"selected": True, "installed": True, "nexthops": [
                    {"ip": UPLINKS[i][2], "interfaceName": i, "fib": True, "active": True} for i in legs]}]} if up else {})
            case ("ip", "-j", "route", "show", "10.254.0.12/32"):
                return json.dumps([{"dst": "10.254.0.12", "nexthops": hops}] if up else [])
            case ("ip", "-j", "nexthop", "show"):
                return "[]"
            case ("ip", "-j", "route", "get", "10.254.0.12", "from", "10.254.0.11"):
                if not up:
                    raise RuntimeError(f"{node}: `ip ...` exited 2: RTNETLINK answers: Network unreachable")
                return json.dumps([{"dst": "10.254.0.12", "gateway": hops[0]["gateway"]}])
            case ("ping", *_):
                return "5 packets transmitted, 5 received, 0% packet loss\n"
            case ("kill", "-INT", _):
                self.stopped.set()
                return ""
        raise AssertionError(f"unexpected command on {node}: {argv}")


class FakePopen:
    """`docker exec` of ping or tcpdump inside the fake fabric, writing what the real tools print."""

    def __init__(self, fabric, argv, stdout=None, stderr=None, **_):
        self.fabric, self.returncode, self.thread = fabric, None, None
        if "ping" in argv:
            self.log = Path(stdout.name)
            self.thread = threading.Thread(target=self.ping, daemon=True)
            self.thread.start()
            return
        iface = argv[argv.index("-i") + 1]
        carrier = fabric.up()[0] if fabric.up() else None
        lines = [f"{time.time():.6f} IP 10.254.0.{a} > 10.254.0.{b}: ICMP echo {kind}, id 7, seq {seq}, length 128"
                 for seq in range(1, 6) for a, b, kind in ((11, 12, "request"), (12, 11, "reply"))] if iface == carrier else []
        Path(stdout.name).write_text("".join(line + "\n" for line in lines))
        Path(stderr.name).write_text("" if iface in fabric.deaf else
                                     f"listening on {iface}, link-type EN10MB (Ethernet)\n{len(lines)} packets captured\n")
        self.returncode = 0

    def ping(self):
        with self.log.open("a") as out:
            out.write("pid 4242\n")
            seq, answered = 0, True
            while not self.fabric.stopped.is_set():
                seq += 1
                now = time.time()
                if not answered:
                    out.write(f"[{now:.6f}] no answer yet for icmp_seq={seq - 1}\n")
                answered = bool(self.fabric.up())
                if answered:
                    out.write(f"[{now + 0.00005:.6f}] 128 bytes from 10.254.0.12: icmp_seq={seq} ttl=63 time=0.05 ms\n")
                out.flush()
                time.sleep(fault_probe.INTERVAL)
            out.write(f"\n{seq} packets transmitted\n")
        self.returncode = 0

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if self.thread:
            self.thread.join(timeout)
            if self.thread.is_alive():
                raise subprocess.TimeoutExpired("ping", timeout)
        return self.returncode

    def kill(self):
        self.fabric.stopped.set()


@pytest.fixture
def fabric(tmp_path, monkeypatch):
    for name, value in dict(INTERVAL=0.01, REPLY_DEADLINE=0.1, SUSTAIN=5, RECOVERY_BOUND=0.5,
                            RESTORE_BOUND=1.0, SETTLE=0.05).items():
        monkeypatch.setattr(fault_probe, name, value)
    for name, value in dict(CAPTURE=0.01, OUTAGE_HOLD=0.2, POLL=0.01, BASELINE_DEADLINE=2.0).items():
        monkeypatch.setattr(fault, name, value)
    lab = Fabric(tmp_path)
    monkeypatch.setattr(fault_probe.subprocess, "Popen", lambda argv, **kw: FakePopen(lab, argv, **kw))
    return lab


def by_id(checks):
    return {c["id"]: c for c in checks}


def assert_recorded(fabric, checks, scenario):
    for c in checks:
        assert set(c) >= {"id", "passed", "node", "expected", "observed", "evidence"}
        assert (fabric.path / c["evidence"]).is_file(), c
    saved = json.loads(next((fabric.path / "faults" / scenario).glob("*/checks.json")).read_text())
    assert saved == json.loads(json.dumps(checks))


def test_active_uplink_down_fails_the_carrying_link_until_restored(fabric):
    checks = run_fault(fabric, "active-uplink-down")
    failed = [c["id"] for c in checks if not c["passed"]]
    assert not failed, failed
    links = [call for call in fabric.calls if call[1:4] == ("ip", "link", "set")]
    assert links == [("spine1", "ip", "link", "set", "dev", "eth1", "down"),
                     ("spine1", "ip", "link", "set", "dev", "eth1", "up")]
    checks = by_id(checks)
    assert checks["fault.uplink.in-use"]["observed"]["carrier"] == "eth1"
    assert checks["fault.ecmp.survivor"]["observed"]["value"]["kernel"] == [["10.0.0.2", "eth2"]]
    assert checks["fault.uplink.survivor"]["observed"]["carrier"] == "eth2"
    assert checks["fault.probe.fault"]["observed"]["lost"] == 0
    assert_recorded(fabric, list(checks.values()), "active-uplink-down")


def test_both_uplinks_down_proves_isolation_then_recovery_after_repair(fabric):
    checks = by_id(run_fault(fabric, "both-uplinks-down"))
    assert all(c["passed"] for c in checks.values()), [c for c in checks.values() if not c["passed"]]
    assert {"fault.path.unreachable", "fault.path.no-leak", "fault.control", "fault.ecmp.restored"} <= set(checks)
    assert checks["fault.probe.fault"]["observed"]["dark"]["replied"] == 0
    assert checks["fault.probe.repair"]["observed"]["recovered"] is not None
    assert not fabric.down


def test_unconverged_survivor_fails_the_check_but_still_restores(fabric):
    fabric.stale_frr = True
    checks = by_id(run_fault(fabric, "active-uplink-down"))
    assert not checks["fault.ecmp.survivor"]["passed"]
    assert checks["fault.restore"]["passed"] and not fabric.down


def test_failed_restore_command_fails_the_restore_check(fabric):
    fabric.raise_on = ("eth1 up", RuntimeError("spine1: `ip link set dev eth1 up` exited 1: Cannot find device"))
    checks = by_id(run_fault(fabric, "active-uplink-down"))
    assert not checks["fault.restore"]["passed"] and checks["fault.restore"]["observed"]["succeeded"] == 0
    assert not checks["fault.ecmp.restored"]["passed"]


def test_a_capture_that_never_listened_blocks_the_fault(fabric):
    fabric.deaf = {"eth2"}
    checks = by_id(run_fault(fabric, "active-uplink-down"))
    assert not checks["fault.uplink.in-use"]["passed"]
    assert not [call for call in fabric.calls if call[1:4] == ("ip", "link", "set")]
    assert "fault.restore" not in checks


def test_interrupt_during_the_fault_restores_and_keeps_evidence(fabric):
    fabric.raise_on = ("show ip route", KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        run_fault(fabric, "active-uplink-down")
    assert not fabric.down and fabric.stopped.is_set()
    saved = json.loads(next((fabric.path / "faults" / "active-uplink-down").glob("*/checks.json")).read_text())
    assert by_id(saved)["fault.restore"]["passed"]


def test_rejects_unknown_or_unsupported_scenarios_before_touching_the_lab(fabric):
    for scenario in ("link-flap", "overlay-peer-down"):
        with pytest.raises(ValueError):
            run_fault(fabric, scenario)
    assert fabric.calls == [] and not (fabric.path / "faults").exists()
