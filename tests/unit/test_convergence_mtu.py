import struct

import pytest

from scripts import convergence_mtu, render
from tests.unit.test_convergence_capture import header
from tests.unit.test_fault_wire import A, L1, L2, MF, echo, ether, frag_needed, ipv4, vxlan

B = {"mac": "02:00:00:00:20:12", "ip": "192.168.20.12"}
NEAR, FAR = "leaf1-eth1", "leaf2-eth1"
SOURCE, TARGET = "leaf1-eth3", "leaf2-eth3"
TIMING = {
    "wall_minus_monotonic_s": 1000,
    "marks": {"start": 1, "inject": 3, "injected": 3.08, "repair": 5, "repaired": 5.1, "stop": 7},
}


def large(seq, ident=7, payload=1472):
    return echo(A, B, seq=seq, ident=ident, payload=payload)


def error(request, mtu=1500, src="10.0.0.0", dst=L1, code=4, size=548):
    icmp = struct.pack("!BBHHH", 3, code, 0, 0, mtu) + request[14:14 + size]
    return ether(A["mac"], B["mac"], ipv4(src, dst, 1, icmp))


def trial(mtu=1500):
    taps = {name: {} for name in (SOURCE, NEAR, "leaf1-eth2", TARGET, FAR, "leaf2-eth2")}
    for seq, t, payload, ident in [(1, 2, mtu - 28, 7), (1, 4, 120, 8), (4, 6, mtu - 28, 7)]:
        req = large(seq, ident, payload)
        taps[SOURCE][t] = taps[TARGET][t] = req
        taps[NEAR][t] = taps[FAR][t] = vxlan(req, vni=50001)
        taps[SOURCE][t + .01] = echo(B, A, kind=0, seq=seq, ident=ident, payload=payload)
    taps[SOURCE][3.04] = large(2, payload=mtu - 28)
    taps[NEAR][3.04] = vxlan(taps[SOURCE][3.04], vni=50001)
    taps[NEAR][3.05] = error(taps[NEAR][3.04], mtu)
    taps[SOURCE][4.1] = large(3, payload=mtu - 28)
    taps[SOURCE][4.11] = frag_needed(taps[SOURCE][4.1], mtu - 50)
    return taps


def judge(path, taps, spine="spine1", mtu=1500):
    m = render.render("07-failure-convergence", "plan", path)
    for row in m["links"]:
        if row["b"] in ("hosta", "hostb"):
            row["mtu"] = mtu
        row["b_if"] = row["b_if"].replace("eth", "port")
        row["a_if"] = row["a_if"].replace("eth", "port")
    for tenant in m["tenancy"]["tenants"]:
        for access in tenant["access"].values():
            for key in ("port", "host_if"):
                access[key] = access[key].replace("eth", "port")
    for name, frames in taps.items():
        with (path / (name.replace("eth", "port") + ".pcap")).open("wb") as f:
            f.write(header())
            for t, frame in sorted(frames.items()):
                f.write(struct.pack("<IIII", 1000 + int(t), round(t % 1 * 1e6), len(frame), len(frame)))
                f.write(frame)
    return convergence_mtu.judge(m, path, spine, TIMING)


@pytest.mark.parametrize("mtu", [1500, 1280])
def test_first_drop_can_precede_injected_mark_and_cache_rejects_later_requests(tmp_path, mtu):
    expected, seen = judge(tmp_path, trial(mtu), mtu=mtu)
    assert seen == expected
    assert seen["inner_mtu"] == [mtu - 50]
    assert seen["outer_mtu"] == [mtu]
    assert seen["quoted_drops"] == 1
    assert seen["inner_outer_bytes"] == [[148, 198], [mtu, mtu + 50]]


def test_no_cached_error_required(tmp_path):
    taps = trial()
    del taps[SOURCE][4.11]
    expected, seen = judge(tmp_path, taps)
    assert seen == expected
    assert seen["inner_mtu"] == []


def test_only_small_requests_on_the_reduced_path_can_prove_the_mtu_contrast(tmp_path):
    taps = trial()
    taps["leaf1-eth2"][4] = taps[NEAR].pop(4)
    taps["leaf2-eth2"][4] = taps[FAR].pop(4)
    expected, seen = judge(tmp_path, taps)
    assert seen != expected
    assert seen["control"] == 0


@pytest.mark.parametrize("bad", [
    error(vxlan(large(2), vni=50001), **change)
    for change in ({"mtu": 1450}, {"code": 3}, {"size": 76}, {"src": "10.0.0.2"}, {"dst": L2})
] + [
    error(vxlan(large(2), vni=50002)), error(vxlan(large(2), vni=50001, flags=0)),
    error(vxlan(large(2), src=L2, dst=L1, vni=50001)), error(vxlan(large(2, 8), vni=50001)),
    error(vxlan(large(1), vni=50001)), error(vxlan(large(2, payload=120), vni=50001)),
], ids=["mtu", "code", "short", "source", "destination", "tenant", "df", "vteps", "id", "sequence", "size"])
def test_outer_error_must_quote_the_observed_df_request(tmp_path, bad):
    taps = trial()
    taps[NEAR][3.05] = bad
    expected, seen = judge(tmp_path, taps)
    assert seen != expected


@pytest.mark.parametrize("tap,t", [
    (NEAR, 2), (FAR, 2), (NEAR, 3.04), (NEAR, 3.05), (NEAR, 4), (FAR, 4), (NEAR, 6), (FAR, 6),
])
def test_each_phase_needs_packet_evidence(tmp_path, tap, t):
    taps = trial()
    del taps[tap][t]
    expected, seen = judge(tmp_path, taps)
    assert seen != expected


@pytest.mark.parametrize("tap,t,frame", [
    (FAR, 2, vxlan(large(1), vni=50001, flags=0)),
    (NEAR, 2, vxlan(large(1), vni=50001, flags=0)),
    (NEAR, 3.04, vxlan(large(2), vni=50001, flags=0)),
    ("leaf2-eth2", 4.2, vxlan(large(3), vni=50001, flags=MF)),
    ("leaf2-eth2", 4.2, vxlan(large(3), vni=50001)),
    (FAR, 3.06, vxlan(large(2), vni=50001)),
    (TARGET, 4.2, large(3)),
    (TARGET, 4.2, ether(B["mac"], A["mac"], ipv4(A["ip"], B["ip"], 1, bytes(512), MF))),
    (SOURCE, 4.2, echo(B, A, kind=0, seq=3, payload=1472)),
    (SOURCE, 4.11, frag_needed(large(3), 1500)),
    (FAR, 4, vxlan(large(1, 8, 120), vni=50002)),
    (FAR, 6, vxlan(large(5), vni=50001)),
], ids=["far-df", "near-df", "drop-df", "fragment", "bypass", "quoted-delivered", "target", "inner-fragment", "reply",
        "inner-mtu", "wrong-tenant", "recovery-seq"])
def test_wrong_path_size_feedback_fragment_or_delivery_fails(tmp_path, tap, t, frame):
    taps = trial()
    taps[tap][t] = frame
    expected, seen = judge(tmp_path, taps)
    assert seen != expected


@pytest.mark.parametrize("t", [2.99, 3.03, 5.2])
def test_error_must_follow_request_during_injection_or_outage(tmp_path, t):
    taps = trial()
    taps[NEAR][t] = taps[NEAR].pop(3.05)
    expected, seen = judge(tmp_path, taps)
    assert seen != expected


def test_boundary_traffic_does_not_count_as_a_leak(tmp_path):
    taps = trial()
    taps[FAR][3.09] = vxlan(large(1), vni=50001)
    taps[FAR][5.04] = vxlan(large(8), vni=50001)
    expected, seen = judge(tmp_path, taps)
    assert seen == expected


def test_quote_of_a_shortened_datagram_cannot_prove_the_oversize_drop(tmp_path):
    taps = trial()
    frame = taps[NEAR][3.04]
    taps[NEAR][3.04] = frame[:16] + (1500).to_bytes(2, "big") + frame[18:]
    taps[NEAR][3.05] = error(taps[NEAR][3.04])
    expected, seen = judge(tmp_path, taps)
    assert seen != expected
    assert [1500, 1500] in seen["inner_outer_bytes"]


def test_selected_path_needs_evidence(tmp_path):
    expected, seen = judge(tmp_path, trial(), spine="spine2")
    assert seen != expected
