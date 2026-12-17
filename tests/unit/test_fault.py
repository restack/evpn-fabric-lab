import json
import signal
import subprocess
import threading
import time
from pathlib import Path

import pytest

from scripts import fault, fault_probe
from scripts.fault import fault as run_fault

UPLINKS = {"eth1": ("spine1", "eth1", "10.0.0.0"), "eth2": ("spine2", "eth1", "10.0.0.2")}
RRS = ("10.255.0.1", "10.255.0.2")
HOSTB_MAC = "02:00:00:00:10:12"


def manifest(overlay="none"):
    lab, name = ("01-l3-clos", "efl-l1-t") if overlay == "none" else ("00-compatibility", "efl-p0-t")
    hosts = [{"role": "host", "ip": None, "mac": None}] * 2 if overlay == "none" else [
        {"role": "host", "ip": "192.168.10.11", "mac": "02:00:00:00:10:11"},
        {"role": "host", "ip": "192.168.10.12", "mac": HOSTB_MAC}]
    links = [{"a": s, "a_if": sif, "a_ip": via, "b": "leaf1", "b_if": lif,
              "b_ip": "10.0.0.1" if s == "spine1" else "10.0.0.3", "mtu": 1600}
             for lif, (s, sif, via) in UPLINKS.items()]
    links += [{"a": "spine1", "a_if": "eth2", "a_ip": "10.0.0.4", "b": "leaf2", "b_if": "eth1", "b_ip": "10.0.0.5"},
              {"a": "spine2", "a_if": "eth2", "a_ip": "10.0.0.6", "b": "leaf2", "b_if": "eth2", "b_ip": "10.0.0.7"},
              {"a": "leaf1", "a_if": "eth3", "a_ip": None, "b": "hosta", "b_if": "eth1", "b_ip": None}]
    return {"lab": lab, "run_id": "t", "name": name, "overlay": overlay, "vni": 10010, "links": links,
            "nodes": {"spine1": {"role": "spine", "asn": 65000, "router_id": "10.255.0.1"},
                      "spine2": {"role": "spine", "asn": 65000, "router_id": "10.255.0.2"},
                      "leaf1": {"role": "leaf", "asn": 65101, "router_id": "10.255.0.11", "vtep": "10.254.0.11"},
                      "leaf2": {"role": "leaf", "asn": 65102, "router_id": "10.255.0.12", "vtep": "10.254.0.12"},
                      "hosta": hosts[0], "hostb": hosts[1]}}


class Fabric:
    """A run whose leaf1 forwards over whichever uplinks still have their spine end up."""

    def __init__(self, path):
        self.path, self.manifest = path, manifest()
        self.down, self.shut, self.calls = set(), set(), []
        self.stale_frr, self.raise_on, self.signal_on, self.deaf, self.stuck = False, None, None, set(), set()
        self.summary, self.cut_at, self.withdraw_s = {}, {}, 0.0
        self.stopped = threading.Event()

    def container(self, node):
        return f"clab-{self.manifest['name']}-{node}"

    def up(self):
        return [lif for lif, (s, sif, _) in UPLINKS.items() if (s, sif) not in self.down]

    def reflects(self, rr, spine):
        isolated = all((spine, link["a_if"]) in self.down for link in self.manifest["links"] if link["a"] == spine)
        return rr not in self.shut and not (isolated and time.monotonic() - self.cut_at[spine] >= self.withdraw_s)

    def echoes(self, iface):
        up = self.up()
        return [(kind, 7, seq) for seq in range(1, 6) for kind in ("request", "reply")] if up and iface == up[0] else []

    def exec(self, node, *argv, timeout=10):
        self.calls.append((node, *argv))
        if self.signal_on and self.signal_on[:2] == (node, " ".join(argv)):
            signal.raise_signal(self.signal_on[2])
        if self.raise_on and self.raise_on[0] == node and self.raise_on[1] in " ".join(argv):
            raise self.raise_on[2]
        up = self.up()
        hops = [{"gateway": UPLINKS[i][2], "dev": i, "flags": []} for i in up]
        match argv:
            case ("ip", "link", "set", "dev", iface, state) if (node, iface) not in self.stuck:
                (self.down.add if state == "down" else self.down.discard)((node, iface))
                self.cut_at[node] = time.monotonic()
                return ""
            case ("ip", "link", "set", "dev", _, _):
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
            case ("vtysh", "-c", "configure terminal", "-c", "router bgp 65101", "-c", command):
                (self.shut.discard if command.startswith("no ") else self.shut.add)(command.split()[-2])
                return ""
            case ("vtysh", "-c", "show bgp l2vpn evpn summary json"):
                return json.dumps({"peers": {rr: {"state": "Idle (Admin)" if rr in self.shut else "Established"}
                                             for rr in RRS}})
            case ("vtysh", "-c", "show bgp ipv4 unicast summary json"):
                peers = ({via: lif in up for lif, (_, _, via) in UPLINKS.items()} if node == "leaf1" else
                         {link["b_ip"]: (node, link["a_if"]) not in self.down for link in self.manifest["links"]
                          if link["a"] == node})
                return json.dumps({"peers": {p: {"state": "Established" if ok else "Active"} for p, ok in peers.items()}})
            case ("vtysh", "-c", "show bgp l2vpn evpn route type 2 json"):
                prefix = f"[2]:[0]:[48]:[{HOSTB_MAC}]"
                paths = [[{"valid": True, "peerId": rr, "nexthops": [{"ip": "10.254.0.12"}]}]
                         for rr, spine in zip(RRS, ("spine1", "spine2")) if self.reflects(rr, spine)]
                return json.dumps({"10.255.0.12:10010": {prefix: {"prefix": prefix, "paths": paths}}})
            case ("bridge", "-j", "fdb", "show"):
                return json.dumps([{"mac": HOSTB_MAC, "ifname": "vx0", "vlan": 10, "master": "br0"},
                                   {"mac": HOSTB_MAC, "ifname": "vx0", "dst": "10.254.0.12", "src_vni": 10010}])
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
            self.log, self.dst = Path(stdout.name), argv[-1]
            self.thread = threading.Thread(target=self.ping, daemon=True)
            self.thread.start()
            return
        iface = argv[argv.index("-i") + 1]
        net = "10.254.0" if fabric.manifest["overlay"] == "none" else "192.168.10"
        lines = [f"{time.time():.6f} " + ("" if net == "10.254.0" else
                                          f"IP 10.254.0.{a}.59996 > 10.254.0.{b}.4789: VXLAN, flags [I] (0x08), vni 10010\n")
                 + f"IP {net}.{a} > {net}.{b}: ICMP echo {kind}, id {icmp_id}, seq {seq}, length 128"
                 for kind, icmp_id, seq in fabric.echoes(iface)
                 for a, b in [(11, 12) if kind == "request" else (12, 11)]]
        Path(stdout.name).write_text("".join(line + "\n" for line in lines))
        counts = {"captured": len(lines), "received by filter": len(lines), "dropped by kernel": 0,
                  **fabric.summary.get(iface, {})}
        Path(stderr.name).write_text("" if iface in fabric.deaf else f"listening on {iface}, link-type EN10MB (Ethernet)\n"
                                     + "".join(f"{n} packets {what}\n" for what, n in counts.items()))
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
                    out.write(f"[{now + 0.00005:.6f}] 128 bytes from {self.dst}: icmp_seq={seq} ttl=63 time=0.05 ms\n")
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
    for name, value in dict(CAPTURE=0.01, REROUTE_CAPTURE=0.01, OUTAGE_HOLD=0.2, POLL=0.01, BASELINE_DEADLINE=2.0,
                            EVPN_WITHDRAW_DEADLINE=1.5).items():
        monkeypatch.setattr(fault, name, value)
    lab = Fabric(tmp_path)
    monkeypatch.setattr(fault_probe.subprocess, "Popen", lambda argv, **kw: FakePopen(lab, argv, **kw))
    return lab


def by_id(checks):
    return {c["id"]: c for c in checks}


def saved(fabric, scenario, name):
    return json.loads(next((fabric.path / "faults" / scenario).glob(f"*/{name}")).read_text())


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


def test_a_late_baseline_cannot_pass_a_run_that_never_injected(fabric, monkeypatch):
    wait = fault_probe.Stream.wait_streak

    def late(stream, *args):
        assert wait(stream, *args)
        return False

    monkeypatch.setattr(fault_probe.Stream, "wait_streak", late)
    checks = by_id(run_fault(fabric, "active-uplink-down"))
    assert checks["fault.probe.baseline"]["passed"]
    assert not checks["fault.error"]["passed"]
    assert not link_changes(fabric)


def test_both_uplinks_down_proves_isolation_then_recovery_after_repair(fabric):
    checks = by_id(run_fault(fabric, "both-uplinks-down"))
    assert all(c["passed"] for c in checks.values()), [c for c in checks.values() if not c["passed"]]
    assert {"fault.path.unreachable", "fault.path.no-leak", "fault.control", "fault.ecmp.restored"} <= set(checks)
    assert checks["fault.probe.fault"]["observed"]["dark"]["replied"] == 0
    assert checks["fault.probe.repair"]["observed"]["recovered"] is not None
    assert not fabric.down


def test_spine_down_isolates_the_carrying_spine_and_keeps_it_running(fabric):
    checks = by_id(run_fault(fabric, "spine-down"))
    assert all(c["passed"] for c in checks.values()), [c for c in checks.values() if not c["passed"]]
    links = [call for call in fabric.calls if call[1:4] == ("ip", "link", "set")]
    assert [(n, args[-2], args[-1]) for n, *args in links] == [
        ("spine1", "eth1", "down"), ("spine1", "eth2", "down"), ("spine1", "eth2", "up"), ("spine1", "eth1", "up")]
    assert checks["fault.spine.isolated"]["observed"]["value"] == {"10.0.0.1": "Active", "10.0.0.5": "Active"}
    assert checks["fault.ecmp.survivor"]["observed"]["value"]["frr"] == [["10.0.0.2", "eth2"]]


def test_spine_down_fails_when_the_spine_keeps_a_session(fabric):
    fabric.stuck = {("spine1", "eth2")}
    checks = by_id(run_fault(fabric, "spine-down"))
    assert not checks["fault.spine.isolated"]["passed"]
    assert checks["fault.spine.isolated"]["observed"]["value"] == {"10.0.0.1": "Active", "10.0.0.5": "Established"}


@pytest.mark.parametrize("scenario,check,peers", [
    ("spine-down", "fault.spine.isolated", {"10.0.0.1": {"state": "Active"}}),
    ("spine-down", "fault.spine.isolated", {"10.0.0.1": {"state": "Active"}, "10.0.0.5": {}}),
    ("overlay-peer-down", "fault.bgp.overlay-down", {RRS[0]: {}, RRS[1]: {"state": "Established"}}),
])
def test_a_missing_peer_or_state_cannot_prove_session_shutdown(fabric, scenario, check, peers):
    fabric.manifest = manifest("ibgp")
    original = fabric.exec

    def incomplete(node, *argv, **kwargs):
        if (node == "spine1" and "show bgp ipv4 unicast summary json" in argv or
                fabric.shut and "show bgp l2vpn evpn summary json" in argv):
            return json.dumps({"peers": peers})
        return original(node, *argv, **kwargs)

    fabric.exec = incomplete
    checks = by_id(run_fault(fabric, scenario))
    assert not checks[check]["passed"]
    assert checks["fault.restore"]["passed"] and not fabric.down and not fabric.shut


@pytest.mark.parametrize("withdraw_s", [0.0, 0.8, float("inf")])
def test_phase0_spine_down_needs_only_the_other_reflector_path_before_repair(fabric, withdraw_s):
    fabric.manifest, fabric.withdraw_s = manifest("ibgp"), withdraw_s
    checks = by_id(run_fault(fabric, "spine-down"))
    path, recovery = checks["fault.evpn.surviving-path"], checks["fault.probe.fault"]
    assert path["expected"] == [["10.255.0.2", "10.254.0.12"]]
    assert path["passed"] == (withdraw_s < fault.EVPN_WITHDRAW_DEADLINE)
    assert path["observed"]["value"] == (path["expected"] if path["passed"] else
                                         [["10.255.0.1", "10.254.0.12"], ["10.255.0.2", "10.254.0.12"]])
    assert path["observed"]["after_s"] >= min(withdraw_s, fault.EVPN_WITHDRAW_DEADLINE)
    assert recovery["passed"] and recovery["expected"]["recovery_bound_s"] == fault_probe.RECOVERY_BOUND
    others = [c for c in checks.values() if c["id"] != "fault.evpn.surviving-path" and not c["passed"]]
    assert not others and not fabric.down


def test_overlay_peer_down_shuts_one_reflector_session_and_keeps_traffic(fabric):
    fabric.manifest = manifest("ibgp")
    checks = by_id(run_fault(fabric, "overlay-peer-down"))
    assert all(c["passed"] for c in checks.values()), [c for c in checks.values() if not c["passed"]]
    sessions = [call[-1] for call in fabric.calls if "configure terminal" in call]
    assert sessions == ["neighbor 10.255.0.1 shutdown", "no neighbor 10.255.0.1 shutdown"] and not fabric.shut
    assert checks["fault.evpn.surviving-path"]["observed"]["value"] == [["10.255.0.2", "10.254.0.12"]]
    assert checks["fault.fdb.unchanged"]["observed"]["value"] == [["vx0", "10.254.0.12", 10010]]
    assert checks["fault.probe.fault"]["observed"]["lost"] == 0
    assert_recorded(fabric, list(checks.values()), "overlay-peer-down")


@pytest.mark.parametrize("summary", [{"captured": 4, "received by filter": 4}, {"received by filter": 1},
                                     {"dropped by kernel": 2}])
def test_no_leak_needs_a_zero_tcpdump_summary_even_when_its_output_is_empty(fabric, summary):
    fabric.summary = {"any": summary}
    checks = by_id(run_fault(fabric, "both-uplinks-down"))
    leak = checks["fault.path.no-leak"]
    assert not leak["passed"] and leak["observed"]["count"] == 0
    assert leak["observed"]["tcpdump"] == {"captured": 0, "received by filter": 0, "dropped by kernel": 0, **summary}
    assert checks["fault.restore"]["passed"] and not fabric.down


def requests(seqs, icmp_id=7):
    return [("request", icmp_id, seq) for seq in seqs]


def replies(seqs, icmp_id=7):
    return [("reply", icmp_id, seq) for seq in seqs]


def link_changes(fabric):
    return [call for call in fabric.calls if call[1:4] == ("ip", "link", "set")]


@pytest.mark.parametrize("answers", [[], replies(range(1, 6), icmp_id=8), replies(range(6, 11)), replies([1, 2])])
def test_in_use_trace_needs_three_replies_that_match_its_requests(fabric, answers):
    fabric.echoes = lambda iface: requests(range(1, 6)) + answers if iface == "eth1" else []
    trace = by_id(run_fault(fabric, "active-uplink-down"))["fault.uplink.in-use"]
    assert not trace["passed"] and trace["observed"]["carrier"] is None
    assert trace["observed"]["unanswered_seqs"] == sorted(set(range(1, 6)) - {seq for _, i, seq in answers if i == 7})
    assert not link_changes(fabric)


def test_in_use_trace_needs_requests_on_exactly_one_uplink(fabric):
    fabric.echoes = lambda iface: requests(range(1, 6)) + replies(range(1, 6))
    assert not by_id(run_fault(fabric, "active-uplink-down"))["fault.uplink.in-use"]["passed"]
    assert not link_changes(fabric)


def test_replies_return_on_any_uplink_and_requests_move_between_uplinks_only_after_repair(fabric):
    def echoes(iface):
        up = fabric.up()
        repaired = ("spine1", "ip", "link", "set", "dev", "eth1", "up") in fabric.calls
        sent = {"eth1": range(1, 4), "eth2": range(4, 8)} if repaired else {up[0]: range(1, 6)}
        return requests(sent.get(iface, ())) + (replies(seq for r in sent.values() for seq in r) if iface == up[-1] else [])

    fabric.echoes = echoes
    checks = by_id(run_fault(fabric, "active-uplink-down"))
    assert all(c["passed"] for c in checks.values()), [c for c in checks.values() if not c["passed"]]
    in_use, survivor, after = (checks[f"fault.uplink.{name}"]["observed"] for name in ("in-use", "survivor", "after-repair"))
    assert (in_use["carrier"], in_use["uplinks"]["eth1"]["replies"], in_use["uplinks"]["eth2"]["replies"]) == ("eth1", 0, 5)
    assert (survivor["carrier"], survivor["answered"]) == ("eth2", 5)
    assert (after["carrier"], after["answered"], after["unanswered_seqs"]) == (None, 7, [])
    assert [after["uplinks"][i]["requests"] for i in ("eth1", "eth2")] == [3, 4]


def test_after_repair_trace_fails_without_matching_replies(fabric):
    repaired = ("spine1", "ip", "link", "set", "dev", "eth1", "up")
    fabric.echoes = lambda iface: (requests(range(1, 6)) if iface == "eth1" else []) if repaired in fabric.calls else (
        Fabric.echoes(fabric, iface))
    checks = by_id(run_fault(fabric, "active-uplink-down"))
    after = checks["fault.uplink.after-repair"]
    assert not after["passed"] and after["observed"]["unanswered_seqs"] == [1, 2, 3, 4, 5]
    assert checks["fault.restore"]["passed"] and not fabric.down


def test_unconverged_survivor_fails_the_check_but_still_restores(fabric):
    fabric.stale_frr = True
    checks = by_id(run_fault(fabric, "active-uplink-down"))
    assert not checks["fault.ecmp.survivor"]["passed"]
    assert checks["fault.restore"]["passed"] and not fabric.down


def test_failed_restore_command_fails_the_restore_check(fabric):
    fabric.raise_on = ("spine1", "eth1 up", RuntimeError("spine1: `ip link set dev eth1 up` exited 1: Cannot find device"))
    checks = by_id(run_fault(fabric, "active-uplink-down"))
    assert not checks["fault.restore"]["passed"] and checks["fault.restore"]["observed"]["restored"] == []
    assert not checks["fault.ecmp.restored"]["passed"]


def test_a_capture_that_never_listened_blocks_the_fault(fabric):
    fabric.deaf = {"eth2"}
    checks = by_id(run_fault(fabric, "active-uplink-down"))
    assert not checks["fault.uplink.in-use"]["passed"]
    assert not [call for call in fabric.calls if call[1:4] == ("ip", "link", "set")]
    assert "fault.restore" not in checks


def test_interrupt_during_the_fault_restores_and_keeps_evidence(fabric):
    fabric.raise_on = ("leaf1", "show ip route", KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        run_fault(fabric, "active-uplink-down")
    assert not fabric.down and fabric.stopped.is_set()
    saved = json.loads(next((fabric.path / "faults" / "active-uplink-down").glob("*/checks.json")).read_text())
    assert by_id(saved)["fault.restore"]["passed"]


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_during_the_first_restore_cannot_skip_the_second(fabric, signum):
    handlers = signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)
    fabric.signal_on = ("spine2", "ip link set dev eth1 up", signum)
    with pytest.raises(KeyboardInterrupt):
        run_fault(fabric, "both-uplinks-down")
    links = [call for call in fabric.calls if call[1:4] == ("ip", "link", "set")]
    assert [(n, args[-2], args[-1]) for n, *args in links] == [
        ("spine1", "eth1", "down"), ("spine2", "eth1", "down"), ("spine2", "eth1", "up"), ("spine1", "eth1", "up")]
    assert not fabric.down and fabric.stopped.is_set()
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == handlers
    restore = by_id(saved(fabric, "both-uplinks-down", "checks.json"))["fault.restore"]
    up = ["ip", "link", "set", "dev", "eth1", "up"]
    assert restore["passed"] and restore["observed"]["restored"] == restore["expected"]["restored"] == [
        ["spine2", *up], ["spine1", *up]]


def test_a_failed_and_interrupted_restore_still_restores_the_rest_and_records_both(fabric):
    fabric.signal_on = ("spine2", "ip link set dev eth1 up", signal.SIGTERM)
    fabric.raise_on = ("spine2", "eth1 up", RuntimeError("spine2: `ip link set dev eth1 up` exited 1: Cannot find device"))
    with pytest.raises(KeyboardInterrupt):
        run_fault(fabric, "both-uplinks-down")
    assert fabric.down == {("spine2", "eth1")}
    events = saved(fabric, "both-uplinks-down", "events.json")
    assert [(e["node"], e["argv"][-1], e["ok"]) for e in events] == [
        ("spine1", "down", True), ("spine2", "down", True), ("spine2", "up", False), ("spine1", "up", True)]
    assert "Cannot find device" in events[2]["error"]
    restore = by_id(saved(fabric, "both-uplinks-down", "checks.json"))["fault.restore"]
    assert not restore["passed"] and restore["observed"]["restored"] == [["spine1", "ip", "link", "set", "dev", "eth1", "up"]]


def test_rejects_unknown_or_unsupported_scenarios_before_touching_the_lab(fabric):
    for scenario in ("link-flap", "overlay-peer-down"):
        with pytest.raises(ValueError):
            run_fault(fabric, scenario)
    assert fabric.calls == [] and not (fabric.path / "faults").exists()
