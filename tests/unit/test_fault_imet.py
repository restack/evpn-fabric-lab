import ipaddress
import json
import struct

import pytest

from scripts import fault_imet, fault_probe
from scripts.fault import FaultRun
from scripts.render import render
from scripts.runtime import Run
from scripts.verify_capture import decode_access, decode_wire, frames

BROADCAST, ZERO = "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"
LAB = {"a": {"mac": "02:00:00:00:10:11", "ip": "192.168.10.11"}, "b": {"mac": "02:00:00:00:10:12", "ip": "192.168.10.12"},
       "vteps": ("10.254.0.11", "10.254.0.12"), "vni": 10010, "access": "eth3"}
ALT = {"a": {"mac": "02:aa:bb:cc:dd:11", "ip": "172.16.40.11"}, "b": {"mac": "02:aa:bb:cc:dd:12", "ip": "172.16.40.12"},
       "vteps": ("172.31.9.11", "172.31.9.12"), "vni": 20020, "access": "eth7"}
ALT_SWAPS = (("192.168.10.", "172.16.40."), ("02:00:00:00:10:", "02:aa:bb:cc:dd:"), ("10.254.0.", "172.31.9."),
             ("10010", "20020"), ('"eth3"', '"eth7"'))
A, B, (L1, L2) = LAB["a"], LAB["b"], LAB["vteps"]
WIRE = "ip and host 10.254.0.11 and host 10.254.0.12"
ARPING = ["arping", "-b", "-s", A["ip"], "-c", "3", "-w", "4", "-I", "eth1", B["ip"]]
CONTAINER = "clab-efl-e3-t-leaf1"


def echo_pairs(first, last):
    return range(first, last + 1)


DURING = {"eth3": ("arping", echo_pairs(1, 10), "arping", echo_pairs(11, 20), "arping", echo_pairs(21, 35)),
          "eth1": (), "eth2": (echo_pairs(1, 35),)}
BEFORE = {"eth3": ("arping", "reply", "kernel-broadcast", "reply", echo_pairs(1, 10),
                   "arping", "reply", echo_pairs(11, 35)),
          "eth1": (),
          "eth2": ("arping", "reply", "kernel-broadcast", "reply", echo_pairs(1, 10),
                   "arping", "reply", echo_pairs(11, 35))}
AFTER = {"eth3": (echo_pairs(1, 1), "arping", "reply", echo_pairs(2, 10), "arping", "reply", echo_pairs(11, 20),
                  "arping", "reply", echo_pairs(21, 35)),
         "eth1": (),
         "eth2": (echo_pairs(1, 1), "arping", "reply", echo_pairs(2, 10), "arping", "reply", echo_pairs(11, 20),
                  "arping", "reply", echo_pairs(21, 35))}
HEAD = "ARPING 192.168.10.12 from 192.168.10.11 eth1\n"
REPLY = "Unicast reply from 192.168.10.12 [02:00:00:00:10:12]  {}ms\n"
ISOLATED = (1, HEAD + "Sent 3 probes (3 broadcast(s))\nReceived 0 response(s)\n")
ANSWERED_BEFORE = (0, HEAD + "".join(map(REPLY.format, ("0.633", "0.774", "0.666")))
                   + "Sent 2 probes (2 broadcast(s))\nReceived 3 response(s)\n")
ANSWERED_AFTER = (0, HEAD + "".join(map(REPLY.format, ("0.549", "0.579", "0.621")))
                  + "Sent 3 probes (3 broadcast(s))\nReceived 3 response(s)\n")
ONE_REPLY = (1, HEAD + REPLY.format("0.701") + "Sent 3 probes (3 broadcast(s))\nReceived 1 response(s)\n")


def mac(value):
    return bytes.fromhex(value.replace(":", ""))


def ether(dst, src, ethertype, payload):
    return mac(dst) + mac(src) + ethertype.to_bytes(2, "big") + payload


def ipv4(src, dst, proto, payload, flags=0):
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 1, flags, 64, proto, 0)
    return header + ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed + payload


def arp(src, dst, op=1, *, to=BROADCAST, tha=BROADCAST):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + mac(src["mac"]) + ipaddress.IPv4Address(src["ip"]).packed
    return ether(to, src["mac"], 0x0806, body + mac(tha) + ipaddress.IPv4Address(dst["ip"]).packed)


def echo(src, dst, seq, kind=8, *, ident, to=None):
    icmp = struct.pack("!BBHHH", kind, 0, 0, ident, seq) + bytes(56)
    return ether(to or dst["mac"], src["mac"], 0x0800, ipv4(src["ip"], dst["ip"], 1, icmp, 0x4000 if kind == 8 else 0))


def vxlan(inner, src, dst, vni, *, flags=0, vxlan_flags=0x08):
    body = bytes([vxlan_flags, 0, 0, 0]) + vni.to_bytes(3, "big") + b"\0" + inner
    udp = struct.pack("!HHHH", 49152, 4789, 8 + len(body), 0) + body
    return ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", 0x0800, ipv4(src, dst, 17, udp, flags))


def pcap(records):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 256, 1)
    for frame in records:
        out += struct.pack("<IIII", 0, 0, min(len(frame), 256), len(frame)) + frame[:256]
    return out


def build(window, ident, ends=LAB, **echo_args):
    a, b, (va, vb), vni = ends["a"], ends["b"], ends["vteps"], ends["vni"]
    arps = {"arping": arp(a, b), "kernel-broadcast": arp(a, b, tha=ZERO), "unicast": arp(a, b, to=b["mac"], tha=ZERO),
            "reply": arp(b, a, 2, to=a["mac"], tha=a["mac"])}

    def frames_of(sequence):
        out = []
        for item in sequence:
            if item in arps:
                out.append(arps[item])
                continue
            for seq in item:
                out += [echo(a, b, seq, ident=ident, **echo_args), echo(b, a, seq, 0, ident=ident, **echo_args)]
        return out

    held = {}
    for iface, sequence in window.items():
        inner = frames_of(sequence)
        held[iface] = inner if iface == ends["access"] else [
            vxlan(frame, *((va, vb) if frame[6:12] == mac(a["mac"]) else (vb, va)), vni) for frame in inner]
    return held


class Leaf:
    def __init__(self, held, arping=ISOLATED):
        self.held, self.arping = held, arping
        self.counts, self.deaf, self.order, self.raises = {}, set(), [], None

    def capture(self, container, iface, seconds, *, bpf):
        self.order.append(("capture", container, iface, seconds, bpf))
        return Tap(self, iface)

    def ping(self, run, node, argv, log):
        self.order.append(("arping", node, argv))
        if self.raises:
            raise self.raises
        code, text = self.arping
        log.write_text(text)
        return {"exit": code, "transmitted": None, "received": None}

    def exec(self, node, *argv, timeout=10):
        self.order.append(("exec", node, list(argv)))
        return ""


class Tap:
    def __init__(self, leaf, iface):
        self.leaf, self.iface = leaf, iface
        self.listening = iface not in leaf.deaf

    def finish(self):
        self.leaf.order.append(("finish", self.iface))
        if not self.listening:
            return b"", f"tcpdump: {self.iface}: That device is not up\n"
        held = self.leaf.held.get(self.iface, [])
        banner = f"tcpdump: listening on {self.iface}, link-type EN10MB (Ethernet), snapshot length 256 bytes\n"
        counts = self.leaf.counts.get(self.iface, (len(held), len(held), 0))
        if counts is None:
            return pcap(held), banner
        captured, received, dropped = counts
        return pcap(held), (f"{banner}{captured} packets captured\n{received} packets received by filter\n"
                            f"{dropped} packets dropped by kernel\n")


@pytest.fixture(scope="module")
def rendered(tmp_path_factory):
    path = tmp_path_factory.mktemp("lab03")
    render("03-evpn-l2", "t", path)
    return path


@pytest.fixture(scope="module")
def alternative(rendered, tmp_path_factory):
    text = (rendered / "manifest.json").read_text()
    for old, new in ALT_SWAPS:
        text = text.replace(old, new)
    manifest = json.loads(text)
    (host_link,) = [link for link in manifest["links"] if link["b"] == "hosta"]
    host_link["b_if"] = "eth5"
    path = tmp_path_factory.mktemp("alt")
    (path / "manifest.json").write_text(json.dumps(manifest))
    return path


@pytest.fixture
def lab_for(rendered, monkeypatch):
    def make(leaf, path=rendered):
        target = Run(path)
        monkeypatch.setattr(target, "exec", leaf.exec)
        monkeypatch.setattr(fault_imet, "Capture", leaf.capture)
        monkeypatch.setattr(fault_probe, "ping", leaf.ping)
        return FaultRun(target, "imet-withdraw")

    return make


@pytest.fixture
def observe(lab_for):
    def run(leaf, path=None):
        lab = lab_for(leaf, *([path] if path else []))
        fault_imet.observe(lab)
        (check,) = lab.checks
        assert check["id"] == "fault.imet-broadcast"
        return lab, check

    return run


def counts(check):
    keys = ("broadcasts", "unicast_requests", "replies", "crossed", "unreadable", "echo_pairs")
    return {key: check["observed"][key] for key in keys}


def arping(check):
    return {key: check["observed"]["arping"][key] for key in ("exit", "sent", "received")}


def test_the_pilot_isolation_window_passes_and_keeps_its_evidence(observe):
    held = build(DURING, 62957)
    leaf = Leaf(held)

    lab, check = observe(leaf)

    assert check["passed"], check["observed"]
    assert check["node"] == "leaf1"
    assert counts(check) == {"broadcasts": 3, "unicast_requests": 0, "replies": 0, "crossed": 0, "unreadable": 0,
                             "echo_pairs": 35}
    assert arping(check) == {"exit": 1, "sent": 3, "received": 0}
    assert check["observed"]["timely"] is True
    assert leaf.order == [
        ("capture", CONTAINER, "eth3", fault_imet.WINDOW_S, "arp or icmp"),
        ("capture", CONTAINER, "eth1", fault_imet.WINDOW_S, WIRE),
        ("capture", CONTAINER, "eth2", fault_imet.WINDOW_S, WIRE),
        ("arping", "hosta", ARPING), ("finish", "eth3"), ("finish", "eth1"), ("finish", "eth2")]
    assert check["expected"]["arping"]["argv"] == ARPING
    assert check["expected"]["taps"] == {"eth3": "arp or icmp", "eth1": WIRE, "eth2": WIRE}
    for iface in ("eth3", "eth1", "eth2"):
        tap = check["observed"]["taps"][iface]
        assert (tap["listening"], tap["complete"], tap["malformed"], tap["frames"]) == (True, True, 0, len(held[iface]))
        assert lab.dir.joinpath(f"imet-leaf1-{iface}.pcap").read_bytes() == pcap(held[iface])
        assert "packets dropped by kernel" in lab.dir.joinpath(f"imet-leaf1-{iface}.log").read_text()
        decoder = decode_access if iface == "eth3" else decode_wire
        assert json.loads(lab.dir.joinpath(f"imet-leaf1-{iface}.json").read_text()) == [
            decoder(frame) for frame in frames(pcap(held[iface]))]
        assert tap["pcap"] == lab.rel(f"imet-leaf1-{iface}.pcap") and tap["log"] == lab.rel(f"imet-leaf1-{iface}.log")
    assert lab.dir.joinpath("imet-hosta-arping.txt").read_text() == ISOLATED[1]
    assert check["observed"]["arping"]["log"] == lab.rel("imet-hosta-arping.txt")
    saved = json.loads(lab.dir.joinpath("fault.imet-broadcast.json").read_text())
    assert saved == {"expected": check["expected"], "observed": check["observed"]}
    assert check["evidence"] == lab.rel("fault.imet-broadcast.json")


@pytest.mark.parametrize(("window", "ident", "output", "seen", "ran"), [
    (BEFORE, 62956, ANSWERED_BEFORE, {"broadcasts": 3, "unicast_requests": 0, "replies": 3, "crossed": 3,
                                       "unreadable": 0, "echo_pairs": 35}, {"exit": 0, "sent": 2, "received": 3}),
    (AFTER, 62958, ANSWERED_AFTER, {"broadcasts": 3, "unicast_requests": 0, "replies": 3, "crossed": 3,
                                     "unreadable": 0, "echo_pairs": 35}, {"exit": 0, "sent": 3, "received": 3}),
], ids=["before", "after"])
def test_the_pilot_healthy_windows_fail(observe, window, ident, output, seen, ran):
    _, check = observe(Leaf(build(window, ident), output))

    assert not check["passed"]
    assert counts(check) == seen
    assert arping(check) == ran


def test_b_still_answering_a_kernel_unicast_probe_is_no_reply_to_the_broadcast(observe):
    window = {"eth3": ("arping", echo_pairs(1, 10), "unicast", "reply", "arping", echo_pairs(11, 20),
                       "arping", echo_pairs(21, 35)),
              "eth1": ("unicast", "reply"), "eth2": (echo_pairs(1, 35),)}

    _, check = observe(Leaf(build(window, 62957), ONE_REPLY))

    assert check["passed"], check["observed"]
    assert counts(check) | arping(check) == {"broadcasts": 3, "unicast_requests": 1, "replies": 1, "crossed": 0,
                                             "unreadable": 0, "echo_pairs": 35, "exit": 1, "sent": 3, "received": 1}


@pytest.mark.parametrize(("access", "seen"), [
    (("arping", echo_pairs(1, 10), "unicast", "reply", echo_pairs(11, 20), "arping", echo_pairs(21, 35)),
     {"broadcasts": 2, "unicast_requests": 1}),
    (("arping", echo_pairs(1, 10), "kernel-broadcast", echo_pairs(11, 20), "arping", echo_pairs(21, 35)),
     {"broadcasts": 3, "unicast_requests": 0}),
    ((echo_pairs(1, 35),), {"broadcasts": 0, "unicast_requests": 0}),
], ids=["unicast-probe-is-not-a-broadcast", "kernel-broadcast-counts", "no-broadcast"])
def test_only_ethernet_broadcasts_from_a_for_b_count(observe, access, seen):
    _, check = observe(Leaf(build({**DURING, "eth3": access}, 62957)))

    assert check["passed"] is (seen["broadcasts"] >= 3)
    assert {key: check["observed"][key] for key in seen} == seen


@pytest.mark.parametrize(("access", "output", "seen"), [
    (("arping", echo_pairs(1, 10), "reply", "arping", echo_pairs(11, 20), "arping", echo_pairs(21, 35)), ISOLATED,
     {"replies": 1, "received": 0}),
    (DURING["eth3"], ONE_REPLY, {"replies": 0, "received": 1}),
], ids=["reply-on-the-access-port", "arping-heard-a-reply"])
def test_any_answer_beyond_the_unicast_probes_fails(observe, access, output, seen):
    _, check = observe(Leaf(build({**DURING, "eth3": access}, 62957), output))

    assert not check["passed"]
    assert {"replies": check["observed"]["replies"], "received": check["observed"]["arping"]["received"]} == seen



@pytest.mark.parametrize("iface", ["eth1", "eth2"])
@pytest.mark.parametrize(("frame", "seen"), [
    (vxlan(arp(A, B), L1, L2, LAB["vni"]), {"crossed": 1, "unreadable": 0}),
    (vxlan(arp(A, B), L1, L2, LAB["vni"] + 1), {"crossed": 1, "unreadable": 0}),
    (ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", 0x0800, ipv4(L1, L2, 17, bytes(64), 185)),
     {"crossed": 0, "unreadable": 1}),
    (vxlan(arp(A, B), L1, L2, LAB["vni"], vxlan_flags=0), {"crossed": 0, "unreadable": 1}),
], ids=["arp-broadcast", "arp-broadcast-in-another-vni", "non-first-fragment", "udp-4789-without-vxlan-flag"])
def test_anything_that_may_carry_the_broadcast_over_either_uplink_fails(observe, iface, frame, seen):
    held = build(DURING, 62957)
    held[iface].append(frame)

    _, check = observe(Leaf(held))

    assert not check["passed"]
    assert {key: check["observed"][key] for key in seen} == seen


@pytest.mark.parametrize("frame", [
    vxlan(arp(B, A), L2, L1, LAB["vni"]),
    ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", 0x0800, ipv4(L2, L1, 17, bytes(64), 185)),
], ids=["b-broadcast", "fragment-from-b"])
def test_traffic_from_b_toward_a_is_not_judged(observe, frame):
    held = build(DURING, 62957)
    held["eth2"].append(frame)

    _, check = observe(Leaf(held))

    assert check["passed"], check["observed"]


@pytest.mark.parametrize(("window", "echo_args", "pairs"), [
    ({"eth3": ("arping", "arping", "arping"), "eth1": (), "eth2": ()}, {}, 0),
    ({**DURING, "eth2": ()}, {}, 0),
    ({"eth3": ("arping", echo_pairs(1, 1), "arping", echo_pairs(2, 2), "arping"), "eth1": (),
      "eth2": (echo_pairs(1, 2),)}, {}, 2),
    (DURING, {"to": BROADCAST}, 0),
], ids=["no-stream", "stream-only-at-the-access-port", "two-pairs", "inner-broadcast-echoes"])
def test_the_taps_must_see_matched_vxlan_unicast_echo_pairs(observe, window, echo_args, pairs):
    _, check = observe(Leaf(build(window, 62957, **echo_args)))

    assert not check["passed"]
    assert check["observed"]["echo_pairs"] == pairs


@pytest.mark.parametrize("spoil", [
    lambda held: held.update(eth2=build(DURING, 62957, {**LAB, "vni": LAB["vni"] + 1})["eth2"]),
    lambda held: held.update(eth2=build(DURING, 62957, {**LAB, "vteps": (L2, L1)})["eth2"]),
    lambda held: held.update(eth2=[frame for frame in held["eth2"] if decode_wire(frame)["kind"].endswith("request")]),
    lambda held: held.update(eth2=[frame for frame in held["eth2"] if decode_wire(frame)["kind"].endswith("reply")]),
    lambda held: held.update(eth3=[frame for frame in held["eth3"]
                                   if decode_access(frame)["kind"] != "icmp-echo-reply"]),
    lambda held: held.update(eth3=[frame for frame in held["eth3"] if frame[12:14] == b"\x08\x06"]
                             + build({"eth3": (echo_pairs(1, 35),)}, 4242)["eth3"]),
], ids=["another-vni", "swapped-vteps", "requests-only", "replies-only", "no-reply-at-the-access-port",
         "another-stream-at-the-access-port"])
def test_echoes_that_do_not_match_end_to_end_are_no_pairs(observe, spoil):
    held = build(DURING, 62957)
    spoil(held)

    _, check = observe(Leaf(held))

    assert not check["passed"]
    assert check["observed"]["echo_pairs"] == 0


def test_three_pairs_are_enough(observe):
    window = {"eth3": ("arping", echo_pairs(1, 1), "arping", echo_pairs(2, 2), "arping", echo_pairs(3, 3)), "eth1": (),
              "eth2": (echo_pairs(1, 3),)}

    _, check = observe(Leaf(build(window, 62957)))

    assert check["passed"], check["observed"]
    assert check["observed"]["echo_pairs"] == fault_imet.MIN_PAIRS == 3


@pytest.mark.parametrize("spoil", [
    lambda leaf: leaf.counts.update(eth2=(70, 72, 0)),
    lambda leaf: leaf.counts.update(eth1=(0, 0, 1)),
    lambda leaf: leaf.counts.update(eth1=None),
    lambda leaf: leaf.held["eth3"].append(b"\x00" * 10),
    lambda leaf: leaf.held["eth1"].append(ether("aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02", 0x86DD, bytes(40))),
], ids=["filter-received-more-than-captured", "idle-uplink-dropped", "idle-uplink-without-counters",
        "runt-access-frame", "non-ipv4-on-an-uplink"])
def test_an_unaccounted_tap_voids_the_observation(observe, spoil):
    leaf = Leaf(build(DURING, 62957))
    spoil(leaf)

    _, check = observe(leaf)

    assert not check["passed"]
    assert not all(tap["complete"] and not tap["malformed"] for tap in check["observed"]["taps"].values())


def test_arping_waits_for_every_tap_and_each_capture_is_still_saved(observe):
    leaf = Leaf(build(DURING, 62957))
    leaf.deaf.add("eth1")

    lab, check = observe(leaf)

    assert not check["passed"]
    assert check["observed"]["arping"] is None and check["observed"]["timely"] is False
    assert [step[0] for step in leaf.order] == ["capture"] * 3 + ["finish"] * 3
    assert check["observed"]["taps"]["eth1"]["listening"] is False
    assert lab.dir.joinpath("imet-leaf1-eth1.log").read_text() == "tcpdump: eth1: That device is not up\n"
    assert lab.dir.joinpath("imet-leaf1-eth2.pcap").read_bytes() == pcap(leaf.held["eth2"])


def test_captures_are_saved_when_arping_raises(lab_for):
    leaf = Leaf(build(DURING, 62957))
    leaf.raises = RuntimeError("docker exec died")
    lab = lab_for(leaf)

    with pytest.raises(RuntimeError, match="docker exec died"):
        fault_imet.observe(lab)

    assert [step for step in leaf.order if step[0] == "finish"] == [("finish", "eth3"), ("finish", "eth1"),
                                                                   ("finish", "eth2")]
    for iface in ("eth3", "eth1", "eth2"):
        assert lab.dir.joinpath(f"imet-leaf1-{iface}.pcap").read_bytes() == pcap(leaf.held[iface])
        assert "listening on" in lab.dir.joinpath(f"imet-leaf1-{iface}.log").read_text()


@pytest.mark.parametrize("output", [
    (None, HEAD + "Sent 3 probes (3 broadcast(s))\n"),
    (2, "arping: Device eth1 not available.\n"),
    (127, "OCI runtime exec failed: exec: \"arping\": executable file not found in $PATH\n"),
    (1, HEAD),
    (0, ISOLATED[1]),
], ids=["timed-out", "bad-interface", "not-installed", "no-summary", "exit-0-without-replies"])
def test_arping_must_end_bounded_with_exit_1(observe, output):
    _, check = observe(Leaf(build(DURING, 62957), output))

    assert not check["passed"]
    assert check["observed"]["arping"]["exit"] == output[0]


def test_arping_that_outlasts_the_first_tap_proves_nothing(observe, monkeypatch):
    monkeypatch.setattr(fault_imet, "WINDOW_S", 0)

    _, check = observe(Leaf(build(DURING, 62957)))

    assert not check["passed"]
    assert check["observed"]["timely"] is False


def test_no_cache_is_flushed_and_nothing_but_arping_runs(observe):
    leaf = Leaf(build(DURING, 62957))

    lab, _ = observe(leaf)

    assert [step for step in leaf.order if step[0] == "exec"] == [] and lab.events == []


def test_every_value_comes_from_the_manifest(observe, alternative):
    alt = Leaf(build({ALT["access"] if iface == "eth3" else iface: sequence for iface, sequence in DURING.items()},
                     62957, ALT))
    wire = "ip and host 172.31.9.11 and host 172.31.9.12"

    _, check = observe(alt, alternative)

    assert check["passed"], check["observed"]
    assert check["expected"]["arping"]["argv"] == ["arping", "-b", "-s", "172.16.40.11", "-c", "3", "-w", "4", "-I",
                                                   "eth5", "172.16.40.12"]
    assert check["expected"]["taps"] == {"eth7": "arp or icmp", "eth1": wire, "eth2": wire}
    assert counts(check)["echo_pairs"] == 35

    _, stale = observe(Leaf({**build(DURING, 62957), "eth7": build(DURING, 62957)["eth3"]}), alternative)

    assert not stale["passed"]
    assert counts(stale) == {"broadcasts": 0, "unicast_requests": 0, "replies": 0, "crossed": 0, "unreadable": 0,
                             "echo_pairs": 0}
