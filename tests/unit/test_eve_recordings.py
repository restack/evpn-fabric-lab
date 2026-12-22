from pathlib import Path

import pytest

from scripts import eve_verify
from scripts.render import render
from scripts.runtime import Run
from scripts.verify import Session
from scripts.verify_capture import decode_access, decode_wire, frames

EVE = Path(__file__).resolve().parents[1] / "fixtures" / "eve"
LAB, RUN_ID = "03-evpn-l2", "e71797915111"
HOSTA = {"mac": "02:00:00:00:10:11", "ip": "192.168.10.11"}
VPCS = {"mac": "00:50:79:66:68:01", "ip": "192.168.10.31"}
LEAF1, LEAF2 = "10.254.0.11", "10.254.0.12"
PING = ("ping", "-n", "-c", "5", "-i", "0.2", "-w", "3", "-M", "do", "-s", "56", "-I", HOSTA["ip"], VPCS["ip"])
VXLAN_HEADERS = 50
PORTS = ("eth4", "eth1", "eth2")


def records(data):
    out, offset = [], 24
    while offset < len(data):
        length = int.from_bytes(data[offset + 8:offset + 12], "little")
        out.append((data[offset:offset + 16], data[offset + 16:offset + 16 + length]))
        offset += 16 + length
    return out


def pack(data, rows):
    return data[:24] + b"".join(head + frame for head, frame in rows)


def recorded():
    return {port: [(EVE / f"{port}.pcap").read_bytes(), (EVE / f"{port}.log").read_text()] for port in PORTS}


def judge(tmp_path, monkeypatch, captures):
    render(LAB, RUN_ID, tmp_path)
    run = Run(tmp_path)

    def execute(node, *argv, timeout):
        assert (node, argv) == ("hosta", PING)
        return (EVE / "hosta-ping.txt").read_text()

    class Replay:
        def __init__(self, container, iface, seconds, *, bpf):
            assert container == f"clab-efl-e3-{RUN_ID}-leaf2"
            self.iface, self.listening = iface, True

        def finish(self):
            pcap, log = captures[self.iface]
            return pcap, log

    monkeypatch.setattr(run, "exec", execute)
    monkeypatch.setattr(eve_verify, "Capture", Replay)
    return eve_verify._capture(Session(run, 0), VPCS["mac"])


def hosta_echoes(tap):
    found = [frame for frame in tap if decode_access(frame).get("icmp_id") == 2750]
    return found if found == tap[-10:] else []


def correspond(tap, eth4, eth1):
    echoes = hosta_echoes(tap)
    return len(echoes) == 10 and eth4 == echoes and [frame[VXLAN_HEADERS:] for frame in eth1] == echoes


def test_recorded_eve_capture_passes_the_verifier_judge(tmp_path, monkeypatch):
    check = judge(tmp_path, monkeypatch, recorded())

    assert check["passed"], check
    observed = check["observed"]
    assert {port: status["frames"] for port, status in observed["captures"].items()} == {"eth4": 10, "eth1": 10, "eth2": 0}
    assert all(status["complete"] for status in observed["captures"].values())
    assert observed["ping"] == {"src": HOSTA["ip"], "dst": VPCS["ip"], "size": 56, "transmitted": 5, "received": 5}
    assert (observed["echo_id"], observed["paired"], observed["vnis"]) == (2750, [1, 2, 3, 4, 5], [10010])
    both = {"request": [1, 2, 3, 4, 5], "reply": [1, 2, 3, 4, 5]}
    assert observed["echoes"] == {"eth4": both, "eth1": both, "eth2": {"request": [], "reply": []}}


def test_the_same_ten_frames_cross_the_vpcs_tap_leaf2_access_and_uplink():
    tap = frames((EVE / "vpcs-tap.pcap").read_bytes())
    eth4, eth1 = (frames((EVE / f"{port}.pcap").read_bytes()) for port in ("eth4", "eth1"))
    assert correspond(tap, eth4, eth1)

    flows = [(packet["kind"], packet["inner_src_mac"], packet["inner_dst_mac"], packet["inner_src"],
              packet["inner_dst"], packet["icmp_seq"], packet["inner_vlan"]) for packet in map(decode_access, eth4)]
    request = ("icmp-echo-request", HOSTA["mac"], VPCS["mac"], HOSTA["ip"], VPCS["ip"])
    reply = ("icmp-echo-reply", VPCS["mac"], HOSTA["mac"], VPCS["ip"], HOSTA["ip"])
    assert flows == [(*leg, seq, None) for seq in range(1, 6) for leg in (request, reply)]
    outer = [(p["outer_src"], p["outer_dst"], p["dport"], p["vni"], p["kind"]) for p in map(decode_wire, eth1)]
    assert outer == [hop for _ in range(5) for hop in ((LEAF1, LEAF2, 4789, 10010, "icmp-echo-request"),
                                                        (LEAF2, LEAF1, 4789, 10010, "icmp-echo-reply"))]


def test_the_vpcs_tap_separates_vpcs_first_pings_and_arp_from_the_verifier_echoes():
    tap = [decode_access(frame) for frame in frames((EVE / "vpcs-tap.pcap").read_bytes())]
    arp = [(p["kind"], p["inner_src_mac"], p["inner_dst_mac"], p["inner_src"], p["inner_dst"])
           for p in tap if p["kind"].startswith("arp")]
    assert arp == [
        *[("arp-request", VPCS["mac"], "ff:ff:ff:ff:ff:ff", VPCS["ip"], VPCS["ip"])] * 3,
        ("arp-request", VPCS["mac"], "ff:ff:ff:ff:ff:ff", VPCS["ip"], HOSTA["ip"]),
        ("arp-reply", HOSTA["mac"], VPCS["mac"], HOSTA["ip"], VPCS["ip"]),
        ("arp-request", HOSTA["mac"], VPCS["mac"], HOSTA["ip"], VPCS["ip"]),
        ("arp-reply", VPCS["mac"], HOSTA["mac"], VPCS["ip"], HOSTA["ip"]),
    ]
    first = [(p["kind"], p["inner_src"], p["icmp_id"], p["icmp_seq"], p["inner_df"]) for p in tap[5:15]]
    assert first == [(kind, src, 17410 + 256 * (seq - 1), seq, False) for seq in range(1, 6)
                     for kind, src in (("icmp-echo-request", VPCS["ip"]), ("icmp-echo-reply", HOSTA["ip"]))]
    assert [p["kind"] for p in tap[15:17]] == ["arp-request", "arp-reply"]
    assert {p["icmp_id"] for p in tap[17:]} == {2750}
    seen = {decode_access(frame).get("icmp_id") for frame in frames((EVE / "eth4.pcap").read_bytes())}
    assert seen == {2750}


def mutate(port, change, log=None):
    def apply(captures):
        pcap, text = captures[port]
        captures[port] = [pack(pcap, change(records(pcap))), text.replace(*log) if log else text]
    return apply


def swap_outer(rows):
    head, frame = rows[5]
    rows[5] = (head, frame[:26] + frame[30:34] + frame[26:30] + frame[34:])
    return rows


def swap_inner_macs(rows):
    head, frame = rows[2]
    rows[2] = (head, frame[6:12] + frame[:6] + frame[12:])
    return rows


FEWER = ("10 packets", "9 packets")


@pytest.mark.parametrize("change", [
    mutate("eth1", lambda rows: rows[:-1], FEWER),
    mutate("eth4", lambda rows: rows[:-1], FEWER),
    mutate("eth1", lambda rows: rows[:-1]),
    mutate("eth1", swap_outer),
    mutate("eth4", swap_inner_macs),
], ids=["uplink-reply-dropped", "access-reply-dropped", "uncounted-drop", "uplink-direction-swapped",
        "access-macs-swapped"])
def test_the_judge_rejects_a_dropped_or_swapped_recorded_frame(tmp_path, monkeypatch, change):
    captures = recorded()
    change(captures)
    check = judge(tmp_path, monkeypatch, captures)
    assert not check["passed"]
    assert check["observed"]["paired"] != [1, 2, 3, 4, 5] or check["observed"]["mismatched"] or not all(
        status["complete"] for status in check["observed"]["captures"].values())


@pytest.mark.parametrize("change", [
    lambda tap, eth4, eth1: (tap, eth4[:-1], eth1),
    lambda tap, eth4, eth1: (tap, eth4, eth1[:-1]),
    lambda tap, eth4, eth1: (tap[:-1], eth4, eth1),
    lambda tap, eth4, eth1: (tap, [eth4[1], eth4[0], *eth4[2:]], eth1),
    lambda tap, eth4, eth1: (tap, eth4, [eth1[2], eth1[1], eth1[0], *eth1[3:]]),
    lambda tap, eth4, eth1: ([*tap[:-2], tap[-1], tap[-2]], eth4, eth1),
], ids=["access-reply-dropped", "uplink-reply-dropped", "tap-reply-dropped", "access-swapped", "uplink-swapped",
        "tap-swapped"])
def test_the_tap_correspondence_rejects_a_dropped_or_swapped_frame(change):
    found = [frames((EVE / name).read_bytes()) for name in ("vpcs-tap.pcap", "eth4.pcap", "eth1.pcap")]
    assert not correspond(*change(*found))
