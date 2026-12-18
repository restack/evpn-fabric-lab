import struct
from collections import defaultdict

import pytest

from scripts import convergence, convergence_paths as paths, render
from tests.unit.test_convergence_capture import header
from tests.unit.test_fault_wire import A, L1, L2, ether, ipv4, vxlan

B = {"mac": "02:00:00:00:10:12", "ip": "192.168.20.12"}
SOURCE, TARGET = "leaf1-eth3", "leaf2-eth3"
G1, G2 = "02:00:00:00:04:01", "02:00:00:00:04:02"


def echo(seq, src, dst, ttl, reply=False, pattern="aa"):
    data = struct.pack("!BBHHH", 0 if reply else 8, 0, 0, 11, seq) + bytes(16) + bytes.fromhex(pattern) * 104
    a, b = (B, A) if reply else (A, B)
    packet = bytearray(ipv4(a["ip"], b["ip"], 1, data, 0 if reply else 0x4000))
    packet[8] = ttl
    return ether(dst, src, packet)


def exchange(seq, forward=1, backward=2):
    request = vxlan(echo(seq, G1, G2, 63), vni=50001)
    reply = vxlan(echo(seq, G2, G1, 63, True), L2, L1, vni=50001)
    return [
        (SOURCE, echo(seq, A["mac"], G1, 64)),
        (f"leaf1-eth{forward}", request),
        (f"leaf2-eth{forward}", request),
        (TARGET, echo(seq, G2, B["mac"], 62)),
        (TARGET, echo(seq, B["mac"], G2, 64, True)),
        (f"leaf2-eth{backward}", reply),
        (f"leaf1-eth{backward}", reply),
        (SOURCE, echo(seq, G1, A["mac"], 62, True)),
    ]


def capture(m, directory, exchanges):
    pcaps = defaultdict(lambda: bytearray(header()))
    for t, packets in enumerate(exchanges, 1):
        for i, (tap, data) in enumerate(packets):
            pcaps[tap] += struct.pack("<IIII", 1000 + t, 100 * i, len(data), len(data)) + data
    for node, iface in paths.taps(m):
        name = f"{node}-{iface}"
        (directory / f"{name}.pcap").write_bytes(pcaps[name])


@pytest.fixture
def manifest(tmp_path):
    return render.render("07-failure-convergence", "plan", tmp_path)


def test_taps_follow_vtep_ends_of_inventory_links(manifest):
    manifest["links"][0]["b_if"] = "fabric0"
    taps = paths.taps(manifest)
    assert len(set(taps)) == len(taps) == 14
    assert ("leaf1", "fabric0") in taps
    assert ("border1", "eth4") in taps
    assert all(manifest["nodes"][node]["role"] == "leaf" for node, _ in taps)


def test_active_uses_recent_forward_requests_only(manifest, tmp_path):
    flow = convergence.flows(manifest, "active-uplink-down")["probe"]
    capture(manifest, tmp_path, [exchange(i, forward=2 if i == 1 else 1) for i in range(1, 7)])
    with (tmp_path / "leaf1-eth1.pcap").open("ab") as output:
        output.write(b"partial")
    assert paths.active(manifest, tmp_path, flow) == "spine1"


@pytest.mark.parametrize("trial", [
    [], [exchange(i, forward=i % 2 + 1) for i in range(1, 7)],
    [exchange(i)[1:] for i in range(1, 7)],
    [exchange(i)[:1] for i in range(1, 7)],
])
def test_no_stable_active_path(manifest, tmp_path, trial):
    flow = convergence.flows(manifest, "active-uplink-down")["probe"]
    capture(manifest, tmp_path, trial)
    with pytest.raises(ValueError):
        paths.active(manifest, tmp_path, flow)
