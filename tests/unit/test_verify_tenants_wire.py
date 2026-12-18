import copy
import ipaddress
import signal
import struct
from types import SimpleNamespace

import pytest
from test_verify_arp import arp
from test_verify_capture import echo, pcap, tunnel
from test_verify_irb_wire import lab04, link, mac, patch
from test_verify_static import FakeRun, tcpdump_log

from scripts import verify_tenants_wire as wire
from scripts.runtime import Interrupted
from scripts.verify import Session
from scripts.verify_irb_wire import Tap


def manifest(case="routed"):
    result = lab04(case)
    a = result.pop("irb")
    a.pop("external")
    a.pop("case")
    a["pattern"] = "aa"
    b = copy.deepcopy(a)
    b.update(vrf="tenant-b", table=1002, l3vni=50002, pattern="cc")
    for leaf, host, suffix in (("leaf1", "hostc", "11"), ("leaf2", "hostd", "12")):
        old = a["access"][leaf]["host"]
        result["nodes"][host] = {**result["nodes"][old], "mac": f"02:00:00:00:11:{suffix}"}
        result["links"].append(link(leaf, "eth4", host, "eth1"))
        a["access"][leaf].update(port="eth3", host_if="eth1")
        row = b["access"][leaf]
        row.update(host=host, vni=row["vni"] + 100, vlan=row["vlan"] + 100, port="eth4", host_if="eth1",
                   gateway_mac="02:00:00:00:00:0b" if case == "stretched" else f"02:00:00:00:05:0{leaf[-1]}")
    result["tenancy"] = {"case": case, "tenants": [a, b]}
    return result


def traffic(m):
    frames = {Tap(leaf, row["port"]): [] for tenant in m["tenancy"]["tenants"]
              for leaf, row in tenant["access"].items()}
    frames.update({Tap("leaf1", port, True): [] for port in ("eth1", "eth2")})
    near, far = (m["nodes"][leaf] for leaf in ("leaf1", "leaf2"))
    for tenant in m["tenancy"]["tenants"]:
        a, b = (tenant["access"][leaf] for leaf in ("leaf1", "leaf2"))
        src, dst = (m["nodes"][side["host"]] for side in (a, b))
        stretched = m["tenancy"]["case"] == "stretched"
        for broadcast in (False, True) if stretched else (False,):
            target = {**dst, "ip": str(ipaddress.ip_network(a["subnet"]).broadcast_address),
                      "mac": wire.BROADCAST} if broadcast else dst
            for seq in (1, 2, 3):
                payload = struct.pack("<QQ", 12345 + broadcast, seq) + bytes.fromhex(tenant["pattern"]) * 40
                for reply in (False,) if broadcast else (False, True):
                    sender, receiver = (target, src) if reply else (src, target)
                    for index, tap in enumerate((Tap("leaf1", a["port"]), Tap("leaf1", "eth1", True),
                                                 Tap("leaf2", b["port"]))):
                        if stretched:
                            source_mac, dest_mac, ttl = sender["mac"], receiver["mac"], 64
                        else:
                            source_mac, dest_mac = [(src["mac"], a["gateway_mac"]), (near["rmac"], far["rmac"]),
                                                    (b["gateway_mac"], dst["mac"])][index]
                            if reply:
                                source_mac, dest_mac = dest_mac, source_mac
                            ttl = (62 + index) if reply else (64 - index)
                        frame = echo({**sender, "mac": source_mac}, {**receiver, "mac": dest_mac}, 0 if reply else 8,
                                     seq=seq, data=payload, ttl=ttl, flags=0 if reply else 0x4000)
                        if tap.uplink:
                            frame = tunnel(frame, far["vtep"] if reply else near["vtep"],
                                           near["vtep"] if reply else far["vtep"],
                                           vni=a["vni"] if stretched else tenant["l3vni"])
                        frames[tap].append(frame)
    for index, port in enumerate(("eth1", "eth2")):
        frame = echo({"ip": near["vtep"], "mac": "aa:c1:ab:00:00:01"},
                     {"ip": far["vtep"], "mac": "aa:c1:ab:00:00:02"},
                     data=struct.pack("<QQ", 12345, index) + b"\xee" * 40)
        frames[Tap("leaf1", port, True)].append(frame)
    return frames


def evidence(m, frames):
    seen = {tap: [wire.decode(frame, tap) for frame in packets] for tap, packets in frames.items()}
    counts = {tap.name: {"listening": True, "complete": True, "malformed": packets.count(None),
                         "frames": len(packets), "captured": len(packets), "received": len(packets),
                         "dropped": 0, "error": None} for tap, packets in seen.items()}
    stimuli = {stream.name: {"ran": True, "exit": 0 if stream.flow.answered else 1,
                             "transmitted": 3, "received": 3 if stream.flow.answered else 0}
               for stream in wire.window(m).streams}
    stimuli.update({f"{pin.tap.name} pin": {"ran": True, "exit": 0, "transmitted": 1, "received": 1}
                    for pin in wire.window(m).pins})
    return seen, {"taps": counts, "stimuli": stimuli, "timely": True, "stimuli_s": 3.5}


@pytest.mark.parametrize("case", ["routed", "stretched"])
def test_joint_evidence_passes_with_equal_addresses_and_equal_echo_ids(case):
    m = manifest(case)
    seen, status = evidence(m, traffic(m))

    passed, observed = wire.judge(m, seen, status)

    assert passed
    assert len(observed["taps"]) == 6
    assert {stream["echo_id"] for stream in observed["streams"].values()} == {9881}
    assert observed["unpinned"] == [] and observed["stray"] == []
    assert all(stream["echoes"] == {hop: {"request": [1, 2, 3], "reply": [] if name.endswith("broadcast")
                                         else [1, 2, 3]} for hop in stream["echoes"]}
               for name, stream in observed["streams"].items())


@pytest.mark.parametrize("case,source,vni,allowed", [
    ("stretched", "10.254.0.11", 10010, True), ("stretched", "10.254.0.11", 10110, False),
    ("stretched", "10.254.0.1", 10010, False), ("routed", "10.254.0.11", 10010, False),
    ("routed", "10.254.0.11", 50001, False),
])
def test_only_stretched_segments_carry_their_hosts_arp_between_vteps(case, source, vni, allowed):
    m = manifest(case)
    frames = traffic(m)
    nodes = m["nodes"]
    request = arp(1, nodes["hosta"], nodes["hostb"])
    packet = tunnel(request, source, nodes["leaf2"]["vtep"], vni=vni)
    frames[Tap("leaf1", "eth2", True)].append(packet)
    passed, report = wire.judge(m, *evidence(m, frames))
    assert passed is allowed
    assert len(report["stray"]) == (0 if allowed else 1)


@pytest.mark.parametrize("case", ["routed", "stretched"])
@pytest.mark.parametrize("fault", ["extra", "wrong-port", "swap-tenants", "missing-request", "missing-reply",
                                  "wrong-vni", "wrong-vtep", "wrong-mac", "wrong-ttl", "wrong-id", "wrong-seq",
                                  "timestamp", "pattern", "short-data", "long-data", "plain", "fragment",
                                  "inner-fragment", "malformed", "no-pin"])
def test_isolation_rejects_corrupt_missing_or_foreign_packets_even_with_equal_ids(case, fault):
    m = manifest(case)
    frames = traffic(m)
    receiver, wrong = Tap("leaf2", "eth3"), Tap("leaf2", "eth4")
    uplink, idle = Tap("leaf1", "eth1", True), Tap("leaf1", "eth2", True)
    original = frames[receiver][0]
    if fault == "extra":
        frames[receiver].append(original)
    elif fault == "wrong-port":
        frames[wrong].append(original)
    elif fault == "swap-tenants":
        frames[receiver], frames[wrong] = frames[wrong], frames[receiver]
    elif fault.startswith("missing-"):
        frames[receiver].pop(0 if fault == "missing-request" else 1)
    elif fault == "wrong-vni":
        frames[uplink][0] = patch(frames[uplink][0], 46, (50002 if case == "routed" else 10110).to_bytes(3, "big"))
    elif fault == "wrong-vtep":
        frames[uplink][0] = patch(frames[uplink][0], 30, b"\x0a\xfe\x00\x0d")
    elif fault == "plain":
        frames[idle].append(original)
    elif fault == "fragment":
        frames[uplink][0] = patch(frames[uplink][0], 20, b"\x20\x00")
    elif fault == "inner-fragment":
        frames[receiver][0] = patch(original, 20, b"\x20\x00")
    elif fault == "malformed":
        frames[receiver].append(b"broken")
    elif fault == "no-pin":
        frames[idle].clear()
    else:
        offset, value = {
            "wrong-mac": (0, mac("02:00:00:00:11:12")), "wrong-ttl": (22, b"\x3d"),
            "wrong-id": (38, b"\x00\x01"), "wrong-seq": (40, b"\x00\x04"), "timestamp": (42, b"\xff"),
            "pattern": (97, b"\xab"), "short-data": (16, b"\x00\x53"), "long-data": (16, b"\x00\x55"),
        }[fault]
        frames[receiver][0] = patch(original, offset, value)

    assert not wire.judge(m, *evidence(m, frames))[0]


@pytest.mark.parametrize("fault", ["other-port", "extra", "missing", "vni", "timestamp", "reply"])
def test_numbered_broadcasts_have_only_the_intended_ingress_tunnel_and_receiver(fault):
    m = manifest("stretched")
    frames = traffic(m)
    receiver, wrong, uplink = Tap("leaf2", "eth3"), Tap("leaf2", "eth4"), Tap("leaf1", "eth1", True)
    original = frames[receiver][6]
    if fault == "other-port":
        frames[wrong].append(original)
    elif fault == "extra":
        frames[receiver].append(original)
    elif fault == "missing":
        frames[receiver].pop(6)
    elif fault == "vni":
        frames[uplink][6] = patch(frames[uplink][6], 46, (10110).to_bytes(3, "big"))
    elif fault == "timestamp":
        frames[receiver][6] = patch(original, 42, b"\xff")
    elif fault == "reply":
        frames[receiver].append(patch(original, 34, b"\x00"))

    assert not wire.judge(m, *evidence(m, frames))[0]


@pytest.mark.parametrize("fault", ["dropped", "deaf", "missing-tap", "missing-status", "null-status", "late",
                                  "at-deadline", "absent-stimulus", "short-ping", "lost-reply", "failed-pin",
                                  "inconsistent-exit"])
def test_gate_requires_complete_capture_and_stimulus_evidence(fault):
    m = manifest()
    seen, status = evidence(m, traffic(m))
    if fault == "dropped":
        status["taps"]["leaf2 eth4"].update(dropped=1, complete=False)
    elif fault == "deaf":
        status["taps"]["leaf2 eth4"].update(listening=False, complete=False)
    elif fault == "missing-tap":
        del seen[Tap("leaf2", "eth4")]
    elif fault == "missing-status":
        del status["taps"]["leaf2 eth4"]
    elif fault == "null-status":
        status["taps"]["leaf2 eth4"] = None
    elif fault == "at-deadline":
        status["stimuli_s"] = wire.WINDOW_S
    elif fault == "late":
        status["timely"] = False
    elif fault == "absent-stimulus":
        del status["stimuli"]["tenant-b unicast"]
    elif fault == "short-ping":
        status["stimuli"]["tenant-b unicast"].update(transmitted=2, ran=False)
    elif fault == "lost-reply":
        status["stimuli"]["tenant-b unicast"].update(received=2)
    elif fault == "inconsistent-exit":
        status["stimuli"]["tenant-b unicast"].update(exit=1)
    elif fault == "failed-pin":
        status["stimuli"]["leaf1 eth2 pin"].update(ran=False)

    assert not wire.judge(m, seen, status)[0]


def test_packets_can_use_either_uplink_but_duplicates_across_uplinks_fail():
    m = manifest()
    frames = traffic(m)
    first, second = Tap("leaf1", "eth1", True), Tap("leaf1", "eth2", True)
    moved = frames[first].pop(1)
    frames[second].append(moved)
    assert wire.judge(m, *evidence(m, frames))[0]
    frames[first].append(moved)
    assert not wire.judge(m, *evidence(m, frames))[0]


@pytest.mark.parametrize("case", ["routed", "stretched"])
def test_manifest_overrides_control_host_identity_bindings_vnis_and_broadcast(case):
    m = manifest(case)
    for index, tenant in enumerate(m["tenancy"]["tenants"]):
        tenant["vrf"] = ("red", "blue")[index]
        tenant["l3vni"] += 700
        for leaf, row in tenant["access"].items():
            network = f"172.20.{1 if case == 'stretched' else int(leaf[-1])}"
            host = m["nodes"][row["host"]]
            host["ip"] = network + (".21" if leaf == "leaf1" else ".22")
            row.update(subnet=network + ".0/24", gateway=network + ".1", vni=row["vni"] + 700,
                       port=f"lan{index}")
            for binding in m["links"]:
                if binding["b"] == row["host"]:
                    binding.update(a_if=row["port"], b_if="host0")
                    row["host_if"] = "host0"
    for leaf, node in m["nodes"].items():
        if node["role"] == "leaf":
            node.update(vtep=f"192.0.2.{leaf[-1]}", rmac=f"02:00:00:00:aa:0{leaf[-1]}")
    frames = traffic(m)
    for binding in m["links"]:
        if binding["b"] == "leaf1" and binding["a"].startswith("spine"):
            old = binding["b_if"]
            binding["b_if"] = "uplink" + old[-1]
            frames[Tap("leaf1", binding["b_if"], True)] = frames.pop(Tap("leaf1", old, True))

    passed, observed = wire.judge(m, *evidence(m, frames))

    assert passed
    assert set(observed["streams"]) == {f"{vrf} {kind}" for vrf in ("red", "blue")
                                        for kind in (("unicast", "broadcast") if case == "stretched" else ("unicast",))}
    assert set(observed["pinned"]) == {"leaf1 uplink1", "leaf1 uplink2"}


@pytest.fixture
def lab(monkeypatch):
    state = SimpleNamespace(frames={}, started=[], finished=[], pings=[], deaf=set(), logs={}, interrupt=False)

    class FakeCapture:
        def __init__(self, container, iface, seconds, *, bpf, own_process_group):
            assert own_process_group
            self.tap = next(t for t in state.frames if t.node == container.rsplit("-", 1)[1] and t.iface == iface)
            self.listening = self.tap not in state.deaf
            state.started.append(self.tap)

        def finish(self):
            state.finished.append(self.tap)
            return pcap(state.frames[self.tap]), state.logs.get(
                self.tap, tcpdump_log(self.tap.iface, len(state.frames[self.tap])))

    def ping(run, node, argv, log):
        assert len(state.started) == 6 and not state.finished
        state.pings.append((node, argv))
        if state.interrupt:
            signal.raise_signal(signal.SIGTERM)
        count = int(argv[argv.index("-c") + 1])
        log.write_text("ping evidence\n")
        return {"exit": 1 if "-b" in argv else 0, "transmitted": count, "received": 0 if "-b" in argv else count}

    monkeypatch.setattr(wire.irb_wire, "Capture", FakeCapture)
    monkeypatch.setattr(wire.fault_probe, "ping", ping)
    return state


@pytest.mark.parametrize("case", ["routed", "stretched"])
def test_checks_run_every_probe_inside_one_joint_window_and_save_payloads(lab, tmp_path, case):
    m = manifest(case)
    lab.frames = traffic(m)

    (check,) = wire.checks(Session(FakeRun(tmp_path, {}, m), 0))

    assert check["passed"] and check["id"] == "tenants.wire.isolation" and check["attempts"] == 1
    assert set(lab.started) == set(lab.finished) == set(lab.frames)
    assert {argv[argv.index("-p") + 1] for node, argv in lab.pings if node.startswith("host")} == {"aa", "cc"}
    assert len([argv for _, argv in lab.pings if "-b" in argv]) == (2 if case == "stretched" else 0)
    for node, argv in lab.pings:
        assert "-I" in argv and argv[argv.index("-W") + 1] == "1"
        if node.startswith("host"):
            assert argv[argv.index("-s") + 1] == "56" and argv[argv.index("-c") + 1] == "3"
            assert argv[argv.index("-i") + 1] == "0.2"
    saved = [tmp_path / name for name in check["evidence"].split()]
    assert sum(path.suffix == ".pcap" for path in saved) == 6
    assert any('"icmp_payload"' in path.read_text() for path in saved if path.suffix == ".json")


def test_deaf_capture_stops_before_probes(lab, tmp_path):
    m = manifest()
    lab.frames = traffic(m)
    lab.deaf.add(Tap("leaf2", "eth4"))
    (check,) = wire.checks(Session(FakeRun(tmp_path, {}, m), 0))
    assert not check["passed"] and lab.pings == []
    assert set(lab.finished) == set(lab.started)


def test_interruption_drains_every_capture(lab, tmp_path):
    m = manifest()
    lab.frames = traffic(m)
    lab.interrupt = True
    with pytest.raises(Interrupted):
        wire.checks(Session(FakeRun(tmp_path, {}, m), 0))
    assert set(lab.finished) == set(lab.started) == set(lab.frames)


def test_deadline_stops_later_probes_and_rejects_late_evidence(lab, tmp_path, monkeypatch):
    m = manifest()
    lab.frames = traffic(m)
    now = [0.0]
    ping = wire.fault_probe.ping

    def slow_ping(*args):
        result = ping(*args)
        now[0] = wire.WINDOW_S
        return result

    monkeypatch.setattr(wire.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(wire.fault_probe, "ping", slow_ping)

    (check,) = wire.checks(Session(FakeRun(tmp_path, {}, m), 0))

    assert not check["passed"] and not check["observed"]["timely"]
    assert len(lab.pings) == 1 and set(lab.finished) == set(lab.started)
    assert check["observed"]["stimuli"]["tenant-b unicast"]["error"] == "capture deadline"
