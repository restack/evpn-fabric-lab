import ipaddress
import json
import struct
from collections import defaultdict

import pytest

from scripts import fault_probe, fault_wire
from scripts.fault import FaultRun
from scripts.render import render
from scripts.runtime import Run
from scripts.verify_capture import frames

A = {"mac": "02:00:00:00:10:11", "ip": "192.168.10.11"}
B = {"mac": "02:00:00:00:10:12", "ip": "192.168.10.12"}
L1, L2 = "10.254.0.11", "10.254.0.12"
VNI = 10010
DF, MF = 0x4000, 0x2000
WIRE = f"ip and host {L1} and host {L2}"
FLUSH = ["ip", "neigh", "flush", "to", B["ip"], "dev", "eth1"]


def ipv4(src, dst, proto, payload, flags=DF):
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 1, flags, 64, proto, 0)
    return header + ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed + payload


def ether(dst, src, payload, ethertype=0x0800):
    return bytes.fromhex(dst.replace(":", "") + src.replace(":", "")) + ethertype.to_bytes(2, "big") + payload


def echo(src, dst, kind=8, *, ident=7, seq=1, payload=120):
    icmp = struct.pack("!BBHHH", kind, 0, 0, ident, seq) + bytes(payload)
    return ether(dst["mac"], src["mac"], ipv4(src["ip"], dst["ip"], 1, icmp, DF if kind == 8 else 0))


def arp(src, dst, op=1):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + bytes.fromhex(src["mac"].replace(":", ""))
    body += ipaddress.IPv4Address(src["ip"]).packed + bytes(6) + ipaddress.IPv4Address(dst["ip"]).packed
    return ether("ff:ff:ff:ff:ff:ff" if op == 1 else dst["mac"], src["mac"], body, 0x0806)


def ipv6(src):
    return ether("33:33:00:00:00:16", src["mac"], bytes(60), 0x86DD)


def frag_needed(request, mtu=1450):
    icmp = struct.pack("!BBHHH", 3, 4, 0, 0, mtu) + request[14:42]
    return ether(A["mac"], B["mac"], ipv4(B["ip"], A["ip"], 1, icmp))


def vxlan(inner, src=L1, dst=L2, *, vni=VNI, flags=DF, vxlan_flags=0x08):
    body = bytes([vxlan_flags, 0, 0, 0]) + vni.to_bytes(3, "big") + b"\0" + inner
    udp = struct.pack("!HHHH", 49152, 4789, 8 + len(body), 0) + body
    return ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", ipv4(src, dst, 17, udp, flags))


def underlay(src, dst, payload=120, *, proto=1, flags=0):
    return ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", ipv4(src, dst, proto, bytes(8 + payload), flags))


def pcap(records):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 256, 1)
    for frame in records:
        out += struct.pack("<IIII", 0, 0, min(len(frame), 256), len(frame)) + frame[:256]
    return out


PINNED_OUT, PINNED_BACK = [underlay(L1, L2, 200)] * 4, [underlay(L2, L1, 200)] * 4


class Fabric:
    """Ports of a fake Lab 02 fabric. Each holds the frames already on it plus those each stimulus adds."""

    def __init__(self):
        self.frames = defaultdict(list)
        self.reactions = defaultdict(list)
        self.results = {}
        self.deaf, self.counts, self.raise_on = set(), {}, {}
        self.order = []

    def carry(self, node, iface, *added):
        self.frames[node, iface] += added

    def react(self, stimulus, node, iface, *added):
        self.reactions[stimulus].append((node, iface, added))

    def fire(self, stimulus):
        if stimulus in self.raise_on:
            raise self.raise_on[stimulus]
        for node, iface, added in self.reactions[stimulus]:
            self.carry(node, iface, *added)

    def exec(self, node, *argv, timeout=10):
        self.order.append(("exec", node, list(argv)))
        self.fire("flush" if list(argv[:3]) == ["ip", "neigh", "flush"] else argv)
        return ""

    def ping(self, run, node, argv, log):
        stimulus = (node, argv[argv.index("-I") + 1])
        self.order.append(("ping", node, argv))
        self.fire(stimulus)
        result = self.results.get(stimulus, {"exit": 1, "transmitted": 4, "received": 0})
        log.write_text(f"{result['transmitted']} packets transmitted, {result['received']} received\n")
        return result

    def capture(self, container, iface, seconds, *, bpf):
        return FakeCapture(self, container.rsplit("-", 1)[1], iface, seconds, bpf)


class FakeCapture:
    def __init__(self, fabric, node, iface, seconds, bpf):
        self.fabric, self.key, self.iface = fabric, (node, iface), iface
        self.listening = iface not in fabric.deaf
        fabric.order.append(("capture", node, iface, seconds, bpf))

    def finish(self):
        self.fabric.order.append(("finish", *self.key))
        if not self.listening:
            return b"", f"tcpdump: {self.iface}: That device is not up\n"
        held = self.fabric.frames[self.key]
        captured, received, dropped = self.fabric.counts.get(self.key, (len(held), len(held), 0))
        banner = f"tcpdump: listening on {self.iface}, link-type EN10MB (Ethernet), snapshot length 256 bytes\n"
        return pcap(held), (f"{banner}{captured} packets captured\n{received} packets received by filter\n"
                            f"{dropped} packets dropped by kernel\n")


def pinned(fabric):
    fabric.react(("leaf1", "eth1"), "leaf1", "eth1", *PINNED_OUT, *PINNED_BACK)
    fabric.react(("leaf1", "eth2"), "leaf1", "eth2", *PINNED_OUT)
    fabric.react(("leaf1", "eth2"), "leaf1", "eth1", *PINNED_BACK)


def flood():
    """leaf1 without its flood entry. A's ARP retries stop at the bridge while leaf2's own BUM frames still arrive."""
    fabric = Fabric()
    fabric.carry("leaf1", "eth3", echo(A, B))
    fabric.carry("leaf1", "eth2", underlay(L1, L2), underlay(L2, L1), vxlan(ipv6(B), L2, L1))
    fabric.react("flush", "leaf1", "eth3", *[arp(A, B)] * 3)
    pinned(fabric)
    return fabric


def reverse(vni, seqs=range(1, 5)):
    requests = [echo(B, A, ident=77, seq=seq) for seq in seqs]
    return [("leaf2", "eth3", tuple(requests)), ("leaf2", "eth2", tuple(vxlan(f, L2, L1, vni=vni) for f in requests))]


def mismatch():
    """leaf2 bridges B into VNI 10011. A's stream still arrives in 10010, on one uplink only."""
    fabric = Fabric()
    fabric.carry("leaf2", "eth2", *[vxlan(echo(A, B, seq=seq)) for seq in range(1, 6)], underlay(L1, L2),
                 underlay(L2, L1), vxlan(ipv6(B), L2, L1, vni=VNI + 1), vxlan(arp(B, A), L2, L1, vni=VNI + 1))
    fabric.reactions["hostb", B["ip"]] = reverse(VNI + 1)
    return fabric


LARGE = [echo(A, B, ident=5, seq=seq, payload=1472) for seq in range(1, 6)]
SMALL = ("hosta", A["ip"])


def mtu():
    """Fabric links at 1500. Leaf1 answers each 1500-byte DF request with frag-needed. Small echoes, ND and ARP cross."""
    fabric = Fabric()
    fabric.carry("leaf1", "eth3", *LARGE, *map(frag_needed, LARGE),
                 frag_needed(echo(A, B, ident=5, seq=99, payload=1472)))
    fabric.carry("leaf1", "eth1", underlay(L1, L2), underlay(L2, L1), vxlan(ipv6(B), L2, L1), vxlan(arp(B, A), L2, L1))
    requests = [echo(A, B, ident=9, seq=seq) for seq in range(1, 5)]
    replies = [echo(B, A, 0, ident=9, seq=seq) for seq in range(1, 5)]
    fabric.react(SMALL, "leaf1", "eth3", *requests, *replies)
    fabric.react(SMALL, "leaf1", "eth2", vxlan(arp(A, B)), vxlan(ipv6(A)), *map(vxlan, requests))
    fabric.react(SMALL, "leaf1", "eth1", *[vxlan(frame, L2, L1) for frame in replies])
    fabric.results[SMALL] = {"exit": 0, "transmitted": 4, "received": 4}
    pinned(fabric)
    return fabric


@pytest.fixture(scope="module")
def rendered(tmp_path_factory):
    path = tmp_path_factory.mktemp("lab02")
    render("02-static-vxlan", "wire", path)
    return path


@pytest.fixture
def lab_for(rendered, monkeypatch):
    def make(scenario, fabric):
        target = Run(rendered)
        monkeypatch.setattr(target, "exec", fabric.exec)
        monkeypatch.setattr(fault_wire, "Capture", fabric.capture)
        monkeypatch.setattr(fault_probe, "ping", fabric.ping)
        return FaultRun(target, scenario)

    return make


@pytest.fixture
def observe(lab_for):
    def run(scenario, fabric):
        lab = lab_for(scenario, fabric)
        fault_wire.observe(lab, scenario)
        return lab, {check["id"]: check for check in lab.checks}

    return run


def failed(checks):
    return sorted(check_id for check_id, check in checks.items() if not check["passed"])


def pings(fabric):
    return [step[1:] for step in fabric.order if step[0] == "ping"]


def ping(src, dst, payload, *via):
    return ["ping", "-n", "-c", "4", "-i", "0.2", "-W", "1", "-s", str(payload), *via, "-I", src, dst]


def test_edges_come_from_the_manifest(rendered):
    manifest = Run(rendered).manifest

    assert fault_wire.edge(manifest, "hosta") == fault_wire.Edge(
        "hosta", A["ip"], A["mac"], "eth1", "leaf1", L1, "eth3", 1500, ("eth1", "eth2"))
    assert fault_wire.edge(manifest, "hostb") == fault_wire.Edge(
        "hostb", B["ip"], B["mac"], "eth1", "leaf2", L2, "eth3", 1500, ("eth1", "eth2"))


def test_flood_proves_the_arp_stays_on_leaf1(observe):
    fabric = flood()

    lab, checks = observe("flood-entry-down", fabric)

    assert list(checks) == ["fault.wire.window", "fault.wire.uplinks-live", "fault.wire.arp-unanswered",
                            "fault.wire.no-vxlan-from-host"]
    assert failed(checks) == []
    assert [event["argv"] for event in lab.events] == [FLUSH]
    assert [step[:3] for step in fabric.order] == [
        ("capture", "leaf1", "eth3"), ("capture", "leaf1", "eth1"), ("capture", "leaf1", "eth2"),
        ("exec", "hosta", FLUSH),
        ("ping", "leaf1", ping(L1, L2, 200, "-I", "eth1")), ("ping", "leaf1", ping(L1, L2, 200, "-I", "eth2")),
        ("finish", "leaf1", "eth3"), ("finish", "leaf1", "eth1"), ("finish", "leaf1", "eth2")]
    assert {step[3:] for step in fabric.order if step[0] == "capture"} == {
        (fault_wire.WINDOW_S, "arp or icmp"), (fault_wire.WINDOW_S, WIRE)}
    assert checks["fault.wire.uplinks-live"]["observed"] == {"requests": {"eth1": 4, "eth2": 4}}
    assert checks["fault.wire.arp-unanswered"]["observed"] == {"arp_requests": 3, "replies": 0}
    assert checks["fault.wire.no-vxlan-from-host"]["observed"] == {"frames": 0, "unreadable": 0, "uplinks_live": True}
    for iface in ("eth1", "eth2", "eth3"):
        assert lab.dir.joinpath(f"wire-leaf1-{iface}.pcap").read_bytes()[:4] == b"\xd4\xc3\xb2\xa1"
        assert "packets captured" in lab.dir.joinpath(f"wire-leaf1-{iface}.log").read_text()
    decoded = json.loads(lab.dir.joinpath("wire-leaf1-eth3.json").read_text())
    assert [packet["kind"] for packet in decoded] == ["icmp-echo-request", *["arp-request"] * 3]


@pytest.mark.parametrize("leak", [
    vxlan(arp(A, B)),
    vxlan(ipv6(A), vni=VNI + 1),
    underlay(L1, L2, 64, proto=17, flags=185),
    vxlan(arp(A, B), vxlan_flags=0),
], ids=["arp-in-vxlan", "ipv6-from-a-in-another-vni", "non-first-fragment", "udp-4789-without-vxlan-flag"])
def test_flood_fails_when_anything_from_a_may_leave_leaf1(observe, leak):
    fabric = flood()
    fabric.react("flush", "leaf1", "eth1", leak)

    _, checks = observe("flood-entry-down", fabric)

    assert failed(checks) == ["fault.wire.no-vxlan-from-host"]


@pytest.mark.parametrize("answer", [arp(B, A, op=2), echo(B, A, 0)], ids=["arp-reply", "echo-reply"])
def test_flood_fails_when_a_gets_an_answer(observe, answer):
    fabric = flood()
    fabric.react("flush", "leaf1", "eth3", answer)

    _, checks = observe("flood-entry-down", fabric)

    assert failed(checks) == ["fault.wire.arp-unanswered"]


def test_flood_needs_the_arp_request_at_the_access_port(observe):
    fabric = flood()
    fabric.reactions.pop("flush")

    _, checks = observe("flood-entry-down", fabric)

    assert failed(checks) == ["fault.wire.arp-unanswered"]


def test_an_uplink_without_its_pinned_echo_cannot_prove_absence(observe):
    fabric = flood()
    fabric.reactions["leaf1", "eth2"] = [("leaf1", "eth1", (*PINNED_OUT, *PINNED_BACK))]

    _, checks = observe("flood-entry-down", fabric)

    assert failed(checks) == ["fault.wire.no-vxlan-from-host", "fault.wire.uplinks-live"]
    assert checks["fault.wire.uplinks-live"]["observed"] == {"requests": {"eth1": 8, "eth2": 0}}


EVERY_FLOOD_CHECK = ["fault.wire.arp-unanswered", "fault.wire.no-vxlan-from-host", "fault.wire.uplinks-live",
                     "fault.wire.window"]


@pytest.mark.parametrize("spoil", [
    lambda fabric: fabric.counts.update({("leaf1", "eth2"): (3, 5, 0)}),
    lambda fabric: fabric.counts.update({("leaf1", "eth1"): (8, 8, 1)}),
    lambda fabric: fabric.carry("leaf1", "eth3", b"\x00" * 10),
    lambda fabric: fabric.carry("leaf1", "eth1", ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", b"\x45")),
], ids=["filter-received-more-than-captured", "kernel-dropped", "runt-access-frame", "broken-ipv4"])
def test_an_incomplete_tap_voids_every_claim(observe, spoil):
    fabric = flood()
    spoil(fabric)

    _, checks = observe("flood-entry-down", fabric)

    assert failed(checks) == EVERY_FLOOD_CHECK


def test_no_stimulus_runs_until_every_tap_listens(observe):
    fabric = flood()
    fabric.deaf.add("eth2")

    lab, checks = observe("flood-entry-down", fabric)

    assert failed(checks) == EVERY_FLOOD_CHECK
    assert lab.events == [] and pings(fabric) == []
    assert checks["fault.wire.window"]["observed"]["taps"]["eth2"]["listening"] is False
    assert lab.dir.joinpath("wire-leaf1-eth2.log").read_text() == "tcpdump: eth2: That device is not up\n"


def test_stimuli_that_outlast_the_first_tap_prove_nothing(observe, monkeypatch):
    monkeypatch.setattr(fault_wire, "WINDOW_S", 0)

    _, checks = observe("flood-entry-down", flood())

    assert failed(checks) == EVERY_FLOOD_CHECK
    assert checks["fault.wire.window"]["observed"]["timely"] is False


@pytest.mark.parametrize("spoil", [
    lambda fabric: fabric.raise_on.update(flush=RuntimeError("hosta: `ip neigh flush` exited 1")),
    lambda fabric: fabric.results.update({("leaf1", "eth1"): {"exit": None, "transmitted": None, "received": None}}),
    lambda fabric: fabric.results.update({("leaf1", "eth2"): {"exit": 1, "transmitted": 3, "received": 0}}),
], ids=["flush-failed", "ping-timed-out", "ping-sent-too-few"])
def test_an_incomplete_command_voids_the_window(observe, spoil):
    fabric = flood()
    spoil(fabric)

    _, checks = observe("flood-entry-down", fabric)

    assert "fault.wire.window" in failed(checks)
    assert not checks["fault.wire.no-vxlan-from-host"]["passed"]


def test_captures_survive_an_aborted_stimulus(lab_for):
    fabric = flood()
    fabric.raise_on["leaf1", "eth2"] = KeyboardInterrupt()
    lab = lab_for("flood-entry-down", fabric)

    with pytest.raises(KeyboardInterrupt):
        fault_wire.observe(lab, "flood-entry-down")

    assert [step[1:] for step in fabric.order if step[0] == "finish"] == [
        ("leaf1", "eth3"), ("leaf1", "eth1"), ("leaf1", "eth2")]
    assert len(frames(lab.dir.joinpath("wire-leaf1-eth3.pcap").read_bytes())) == 4
    assert {path.name for path in lab.dir.glob("wire-leaf1-eth?.*")} == {
        f"wire-leaf1-{iface}.{kind}" for iface in ("eth1", "eth2", "eth3") for kind in ("pcap", "log")}
    assert lab.checks == []


def test_mismatch_shows_both_vnis_on_leaf2(observe):
    fabric = mismatch()

    lab, checks = observe("vni-mismatch", fabric)

    assert list(checks) == ["fault.wire.window", "fault.wire.baseline-vni-arrives", "fault.wire.not-delivered",
                            "fault.wire.reverse-vni"]
    assert failed(checks) == []
    assert lab.events == []
    assert pings(fabric) == [("hostb", ping(B["ip"], A["ip"], 120))]
    assert [step[1:3] for step in fabric.order if step[0] == "capture"] == [
        ("leaf2", "eth3"), ("leaf2", "eth1"), ("leaf2", "eth2")]
    assert checks["fault.wire.baseline-vni-arrives"]["observed"] == {"echo_requests": 5}
    assert checks["fault.wire.reverse-vni"]["observed"]["missing"] == []


@pytest.mark.parametrize(("change", "fails"), [
    (lambda fabric: fabric.reactions.update({("hostb", B["ip"]): reverse(VNI)}), ["fault.wire.reverse-vni"]),
    (lambda fabric: fabric.reactions.update({("hostb", B["ip"]): reverse(VNI + 1, [1])}),
     ["fault.wire.not-delivered", "fault.wire.reverse-vni"]),
    (lambda fabric: fabric.reactions.update({("hostb", B["ip"]): reverse(VNI + 1)[1:]}),
     ["fault.wire.not-delivered", "fault.wire.reverse-vni"]),
    (lambda fabric: fabric.carry("leaf2", "eth3", echo(A, B)), ["fault.wire.not-delivered"]),
    (lambda fabric: fabric.carry("leaf2", "eth3", arp(A, B)), ["fault.wire.not-delivered"]),
    (lambda fabric: fabric.frames.update({("leaf2", "eth2"): [vxlan(arp(A, B))]}),
     ["fault.wire.baseline-vni-arrives"]),
    (lambda fabric: fabric.frames.update({("leaf2", "eth2"): [vxlan(echo(A, B), vni=VNI + 1)]}),
     ["fault.wire.baseline-vni-arrives"]),
], ids=["leaf2-still-in-baseline-vni", "one-probe-only", "access-tap-idle", "a-reaches-b", "a-arp-reaches-b",
        "a-arrives-only-as-arp", "a-sent-in-wrong-vni"])
def test_mismatch_fails_without_its_evidence(observe, change, fails):
    fabric = mismatch()
    change(fabric)

    _, checks = observe("vni-mismatch", fabric)

    assert failed(checks) == fails


def test_mtu_proves_large_requests_stop_while_small_ones_cross(observe):
    fabric = mtu()

    lab, checks = observe("mtu-too-small", fabric)

    assert list(checks) == ["fault.wire.window", "fault.wire.uplinks-live", "fault.wire.large-requests",
                            "fault.wire.nothing-large-crosses", "fault.wire.small-delivered"]
    assert failed(checks) == []
    assert lab.events == []
    assert pings(fabric)[0] == ("hosta", ping(A["ip"], B["ip"], 120))
    assert checks["fault.wire.large-requests"]["observed"] == {
        "requests": 5,
        "frag_needed": [{"next_hop_mtu": 1450, "quoted_id": 5, "quoted_seq": seq} for seq in range(1, 6)],
        "frag_needed_unmatched": 1,
    }
    probes = [(9, seq) for seq in range(1, 5)]
    assert checks["fault.wire.small-delivered"]["observed"] == {
        "received": 4, "requests": probes, "replies": probes, "without_outer_df": 0}


def test_mtu_accepts_a_silent_drop(observe):
    fabric = mtu()
    fabric.frames["leaf1", "eth3"] = list(LARGE)

    _, checks = observe("mtu-too-small", fabric)

    assert failed(checks) == []
    assert checks["fault.wire.large-requests"]["observed"]["frag_needed"] == []


@pytest.mark.parametrize(("change", "fails"), [
    (lambda fabric: fabric.carry("leaf1", "eth2", underlay(L1, L2, 64, proto=17, flags=MF | DF)),
     ["fault.wire.nothing-large-crosses"]),
    (lambda fabric: fabric.carry("leaf1", "eth1", vxlan(LARGE[0])), ["fault.wire.nothing-large-crosses"]),
    (lambda fabric: fabric.react(SMALL, "leaf1", "eth2", vxlan(echo(A, B, ident=9, seq=4), flags=0)),
     ["fault.wire.small-delivered"]),
    (lambda fabric: fabric.results.update({SMALL: {"exit": 1, "transmitted": 4, "received": 3}}),
     ["fault.wire.small-delivered"]),
    (lambda fabric: fabric.reactions[SMALL].pop(), ["fault.wire.small-delivered"]),
    (lambda fabric: fabric.frames.update({("leaf1", "eth3"): [echo(A, B, ident=5, payload=1400)]}),
     ["fault.wire.large-requests"]),
], ids=["fragment", "large-vxlan", "small-vxlan-without-df", "small-ping-lost-one", "no-small-reply-on-wire",
        "no-full-size-request"])
def test_mtu_fails_without_its_evidence(observe, change, fails):
    fabric = mtu()
    change(fabric)

    _, checks = observe("mtu-too-small", fabric)

    assert failed(checks) == fails


@pytest.mark.parametrize(("scenario", "lab"), [("spine-down", "02-static-vxlan"), ("flood-entry-down", "01-l3-clos")])
def test_only_static_scenarios_are_observed(tmp_path, monkeypatch, scenario, lab):
    render(lab, "wire", tmp_path)
    fabric = Fabric()
    monkeypatch.setattr(fault_wire, "Capture", fabric.capture)

    with pytest.raises(ValueError):
        fault_wire.observe(FaultRun(Run(tmp_path), scenario), scenario)

    assert fabric.order == []
