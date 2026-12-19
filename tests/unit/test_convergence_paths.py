import struct
from collections import defaultdict

import pytest

from scripts import convergence, convergence_paths as paths, render
from tests.unit.test_convergence_capture import header
from tests.unit.test_fault_wire import A, L1, L2, ether, ipv4, vxlan

B = {"mac": "02:00:00:00:10:12", "ip": "192.168.20.12"}
SOURCE, TARGET = "leaf1-eth3", "leaf2-eth3"
G1, G2 = "02:00:00:00:04:01", "02:00:00:00:04:02"


def echo(seq, src, dst, ttl, reply=False, pattern="aa", ips=(A["ip"], B["ip"])):
    data = struct.pack("!BBHHH", 0 if reply else 8, 0, 0, 11, seq) + bytes(16) + bytes.fromhex(pattern) * 104
    a, b = ips[::-1] if reply else ips
    packet = bytearray(ipv4(a, b, 1, data, 0 if reply else 0x4000))
    packet[8] = ttl
    return ether(dst, src, packet)


def exchange(seq, forward=1, backward=2, *, tenant_b=False):
    if tenant_b:
        a, b = "02:00:00:00:11:11", "02:00:00:00:11:12"
        g1, g2 = "02:00:00:00:05:01", "02:00:00:00:05:02"
        src, dst, pattern, vni = "leaf1-eth4", "leaf2-eth4", "cc", 50002
    else:
        a, b, g1, g2 = A["mac"], B["mac"], G1, G2
        src, dst, pattern, vni = SOURCE, TARGET, "aa", 50001
    request = vxlan(echo(seq, G1, G2, 63, False, pattern), vni=vni)
    reply = vxlan(echo(seq, G2, G1, 63, True, pattern), L2, L1, vni=vni)
    return [
        (src, echo(seq, a, g1, 64, False, pattern)),
        (f"leaf1-eth{forward}", request),
        (f"leaf2-eth{forward}", request),
        (dst, echo(seq, g2, b, 62, False, pattern)),
        (dst, echo(seq, b, g2, 64, True, pattern)),
        (f"leaf2-eth{backward}", reply),
        (f"leaf1-eth{backward}", reply),
        (src, echo(seq, g1, a, 62, True, pattern)),
    ]


def capture(m, directory, exchanges):
    pcaps = defaultdict(lambda: bytearray(header()))
    for t, packets in enumerate(exchanges, 1):
        for i, (tap, data, *slot) in enumerate(packets):
            usec = 100 * (slot[0] if slot else i)
            pcaps[tap] += struct.pack("<IIII", 1000 + t, usec, len(data), len(data)) + data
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


TIMING = {
    "wall_minus_monotonic_s": 1000,
    "marks": {"start": 0, "inject": 1.5, "injected": 1.6, "repair": 3.5, "repaired": 3.6, "stop": 4.5},
}


def trial():
    return [exchange(1), exchange(2)[:6], exchange(3, 2, 2), exchange(4)]


def replay(m, directory, exchanges, scenario="active-uplink-down", spine="spine1", name="probe"):
    capture(m, directory, exchanges)
    return paths.replay(m, scenario, spine, directory, name, TIMING)


def test_asymmetric_paths_and_unanswered_return_leg(manifest, tmp_path):
    rows, errors = replay(manifest, tmp_path, trial())
    assert errors == []
    assert [r["sent_s"] for r in rows] == [1, 2, 3, 4]
    assert [r["seq"] for r in rows] == [1, 2, 3, 4]
    assert rows[0]["id"] == 11
    assert rows[0]["request"] == [SOURCE, "leaf1-eth1", "leaf2-eth1", TARGET]
    assert rows[0]["reply"] == [TARGET, "leaf2-eth2", "leaf1-eth2", SOURCE]
    assert rows[0]["replies_s"] == pytest.approx([1.0007])
    assert rows[0]["req_spine"] == "spine1"
    assert rows[0]["reply_spine"] == "spine2"
    assert rows[1]["delivered"]
    assert rows[1]["reply"] == [TARGET, "leaf2-eth2"]
    assert rows[1]["replies_s"] == []


def test_no_path_invented_for_local_drop(manifest, tmp_path):
    packets = trial()
    packets[1] = packets[1][:1]
    rows, errors = replay(manifest, tmp_path, packets)
    assert errors == []
    assert rows[1]["request"] == [SOURCE]
    assert not rows[1]["reply"] and not rows[1]["delivered"]
    assert rows[1]["req_spine"] is rows[1]["reply_spine"] is None


@pytest.mark.parametrize("index", range(8))
def test_each_endpoint_and_uplink_is_required_for_success(manifest, tmp_path, index):
    packets = trial()
    packets[0].pop(index)
    assert replay(manifest, tmp_path, packets)[1]


@pytest.mark.parametrize("index,offset", [
    (3, 0), (4, 6), (3, 22), (1, 26), (2, 48), (6, 48), (4, 38), (4, 40), (4, 42), (5, -1),
], ids=["dst", "src", "ttl", "vtep", "vni", "reply-vni", "id", "seq", "timestamp", "pattern"])
def test_reject_field_or_payload_drift(manifest, tmp_path, index, offset):
    packets = trial()
    tap, frame = packets[2][index]
    bad = bytearray(frame)
    bad[offset] ^= 1
    packets[2][index] = tap, bytes(bad)
    assert replay(manifest, tmp_path, packets)[1]


@pytest.mark.parametrize("bad", ["access", "uplink", "duplicate", "split-spine", "wrong-target"])
def test_reject_additional_copies_and_crossed_paths(manifest, tmp_path, bad):
    packets = trial()
    if bad == "split-spine":
        packets[0][2] = "leaf2-eth2", packets[0][2][1]
    elif bad == "wrong-target":
        packets[1][3] = "leaf2-eth4", packets[1][3][1]
    elif bad == "duplicate":
        packets[0].append(packets[0][-1])
    elif bad == "uplink":
        packets[1].append(("border1-eth1", packets[1][1][1]))
    else:
        packets[1].append(("leaf2-eth4", packets[1][3][1]))
    assert replay(manifest, tmp_path, packets)[1]


def tie(trace, index):
    trace[index] = *trace[index], index - 1


@pytest.mark.parametrize("index", range(1, 8))
def test_a_stamp_shared_by_distinct_taps_follows_the_expected_path_on_both_legs(manifest, tmp_path, index):
    packets = trial()
    tie(packets[0], index)
    rows, errors = replay(manifest, tmp_path, packets)
    assert errors == []
    assert rows[0]["request"] == [SOURCE, "leaf1-eth1", "leaf2-eth1", TARGET]
    assert rows[0]["reply"] == [TARGET, "leaf2-eth2", "leaf1-eth2", SOURCE]


@pytest.mark.parametrize("index", range(1, 8))
def test_a_stamp_shared_by_distinct_taps_follows_the_moved_path(manifest, tmp_path, index):
    packets = [stretched(1), stretched(2)[:4], stretched(3, moved=True), stretched(4)]
    tie(packets[2], index)
    rows, errors = replay(manifest, tmp_path, packets, "mac-move")
    assert errors == []
    assert rows[2]["request"] == ["leaf1-eth5", "leaf1-eth1", "border1-eth1", "border1-eth4"]
    assert rows[2]["reply"] == ["border1-eth4", "border1-eth1", "leaf1-eth1", "leaf1-eth5"]


def flipped(entry, offset):
    tap, frame, *slot = entry
    bad = bytearray(frame)
    bad[offset] ^= 1
    return tap, bytes(bad), *slot


@pytest.mark.parametrize("bad,error", [
    ("reversed", "leaf1-eth2 frame 1 expected reply on ['leaf2-eth1', 'leaf2-eth2']"),
    ("split-spine", "leaf1-eth1 frame 2 reply crossed different spines"),
    ("field", "leaf1-eth2 frame 1 unexpected reply fields {'vni': 50000}"),
    ("identity", "leaf1-eth2 frame 1 echo identifier or payload differs from access request"),
    ("duplicate", "extra copies on"),
    ("frame-order", "leaf2-eth3 frame 1 unexpected request fields"),
])
def test_a_shared_stamp_never_excuses_a_wrong_order_field_identity_copy_or_spine(manifest, tmp_path, bad, error):
    packets = trial()
    trace = packets[0]
    if bad == "reversed":
        trace[5], trace[6] = (*trace[5], 6), (*trace[6], 5)
    elif bad == "split-spine":
        trace[6] = "leaf1-eth1", trace[6][1]
        tie(trace, 6)
    elif bad == "duplicate":
        tie(trace, 6)
        trace.insert(7, trace[6])
    elif bad == "frame-order":
        trace[3], trace[4] = trace[4], trace[3]
        tie(trace, 4)
    else:
        tie(trace, 6)
        trace[6] = flipped(trace[6], 48 if bad == "field" else -120)
    errors = replay(manifest, tmp_path, packets)[1]
    assert any(e.startswith(f"seq 1 {error}") for e in errors), errors


@pytest.mark.parametrize("scenario", ["active-uplink-down", "spine-down", "silent-link", "bfd-link"])
def test_failure_must_hit_real_path_and_settle_on_survivor(manifest, tmp_path, scenario):
    assert replay(manifest, tmp_path, trial(), scenario, spine="spine2")[1]
    for forward, backward in [(1, 2), (2, 1)]:
        packets = trial()
        packets[2] = exchange(3, forward, backward)
        assert replay(manifest, tmp_path, packets, scenario)[1]


def test_overlay_can_remain_lossless(manifest, tmp_path):
    assert replay(manifest, tmp_path, [exchange(i) for i in range(1, 5)], "overlay-peer-down")[1] == []


def test_matching_addresses_and_ids_in_both_tenants(manifest, tmp_path):
    packets = []
    for i in range(1, 5):
        second = exchange(i, tenant_b=True)
        packets.append((exchange(i)[:1] if i in (2, 3) else exchange(i)) + second)
    for name, receiver in [("probe", TARGET), ("control", "leaf2-eth4")]:
        rows, errors = replay(manifest, tmp_path, packets, "l3rt-mismatch", name=name)
        assert errors == []
        assert rows[0]["request"][-1] == receiver
    tap, frame = packets[0][3]
    packets[0][3] = tap, frame[:-104] + bytes.fromhex("cc" * 104)
    assert replay(manifest, tmp_path, packets, "l3rt-mismatch")[1]


def stretched(seq, *, moved=False, vni=10210):
    e, f = "02:00:00:00:07:11", "02:00:00:00:07:12"
    ips = "192.168.30.11", "192.168.30.12"
    near = "leaf1-eth5"
    remote, wire, far = ("10.254.0.13", "border1-eth1", "border1-eth4") if moved else (L2, "leaf2-eth1", "leaf2-eth5")
    req = echo(seq, e, f, 64, False, "ee", ips)
    ret = echo(seq, f, e, 64, True, "ee", ips)
    forward = vxlan(req, L1, remote, vni=vni)
    backward = vxlan(ret, remote, L1, vni=vni)
    return [
        (near, req), ("leaf1-eth1", forward), (wire, forward), (far, req),
        (far, ret), (wire, backward), ("leaf1-eth1", backward), (near, ret),
    ]


def test_move_requires_actual_delivery_and_return_at_border(manifest, tmp_path):
    packets = [stretched(1), stretched(2)[:4], stretched(3, moved=True), stretched(4)]
    rows, errors = replay(manifest, tmp_path, packets, "mac-move")
    assert errors == []
    assert rows[2]["request"][-1] == rows[2]["reply"][0] == "border1-eth4"
    for wrong in (stretched(3), stretched(3, moved=True)[:4]):
        packets[2] = wrong
        assert replay(manifest, tmp_path, packets, "mac-move")[1]


def test_mismatch_requires_bad_vni_at_both_uplinks_without_delivery(manifest, tmp_path):
    fault = stretched(3, vni=10211)
    packets = [stretched(1), stretched(2)[:1], fault[:3], stretched(4)]
    rows, errors = replay(manifest, tmp_path, packets, "vni-mismatch")
    assert errors == []
    assert rows[2]["vni"] == 10211 and not rows[2]["delivered"]
    for wrong in (fault[:2], fault[:4], stretched(3)[:3]):
        packets[2] = wrong
        assert replay(manifest, tmp_path, packets, "vni-mismatch")[1]


def test_unanswered_stale_vni_can_clear_during_recovery(manifest, tmp_path):
    timing = {**TIMING, "marks": {**TIMING["marks"], "stop": 5.5}}
    capture(manifest, tmp_path, [stretched(1), stretched(2)[:1], stretched(3, vni=10211)[:3],
                                 stretched(4, vni=10211)[:3], stretched(5)])
    rows, errors = paths.replay(manifest, "vni-mismatch", "spine1", tmp_path, "probe", timing)
    assert errors == []
    assert rows[-2]["vni"] == 10211 and not rows[-2]["replies_s"]
    assert rows[-1]["vni"] == 10210 and rows[-1]["replies_s"]


def test_control_requires_bidirectional_evidence_during_fault(manifest, tmp_path):
    packets = [exchange(1), exchange(2)[:1], exchange(3)[:1], exchange(4)]
    assert replay(manifest, tmp_path, packets, "mac-move", name="control")[1]


def test_settled_path_cannot_revert_to_failed_uplink(manifest, tmp_path):
    timing = {**TIMING, "marks": {**TIMING["marks"], "repair": 4.5, "repaired": 4.6, "stop": 5.5}}
    capture(manifest, tmp_path, [exchange(1), exchange(2)[:2], exchange(3, 2, 2), exchange(4)[:2], exchange(5)])
    assert paths.replay(manifest, "silent-link", "spine1", tmp_path, "probe", timing)[1]
