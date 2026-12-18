import copy
import tarfile

import pytest

from scripts import verify_mh_wire as wire
from scripts.multihoming import Segment
from tests.unit.mh_samples import FIXTURES, SCENARIOS, manifest


@pytest.fixture(scope="module")
def fabric(tmp_path_factory):
    return manifest(tmp_path_factory.mktemp("mh"))


def load(directory, phase):
    with tarfile.open(FIXTURES / "windows.tar.xz") as archive:
        for row in archive:
            parent, name = row.name.split("/")
            if parent == phase:
                (directory / name).write_bytes(archive.extractfile(row).read())


@pytest.fixture(scope="module")
def baseline(tmp_path_factory, fabric):
    directory = tmp_path_factory.mktemp("pcap")
    load(directory, "steady")
    return wire.packets(Segment(fabric), directory)


@pytest.mark.parametrize("phase", SCENARIOS)
def test_four_recorded_fabrics(tmp_path, fabric, phase):
    load(tmp_path, phase)
    s = Segment(fabric, SCENARIOS[phase])
    assert len(wire.taps(s)) == 10
    result = wire.replay(s, tmp_path)
    assert result["udp_by_member"] == {
        "down1": {"eth2": 40}, "down2": {"eth1": 40},
    }.get(phase, {"eth1": 17, "eth2": 23})
    assert result["df_member"] == ("eth2" if phase in {"down1", "prefer2"} else "eth1")
    assert result["broadcasts_to_bond"] == 3 and result["broadcasts_from_bond"] == 12
    assert result["echo_replies"] == 3
    for other in SCENARIOS.keys() - {phase}:
        with pytest.raises(ValueError):
            wire.replay(Segment(fabric, SCENARIOS[other]), tmp_path)


def find(rows, identifier, node, dev=None, kind=None):
    return next((tap, p) for tap, p in rows if p.get("icmp_id", p.get("udp_src")) == identifier
                and (not kind or kind in p["kind"]) and tap[0] == node and (not dev or tap[1] == dev))


@pytest.mark.parametrize("identifier,node,dev", [
    (1104, "hosta", "bond0"), (1104, "hosta", "eth1"), (1104, "leaf2", None),
    (1104, "leaf1", None), (1104, "hostb", None), (1101, "leaf2", None),
    (1100, "leaf3", None), (1103, "hostb", None), (1102, "hosta", "eth2"),
    (1105, "hostb", None), (1105, "hosta", "bond0"), (46001, "hosta", "bond0"), (46040, "leaf3", None),
])
@pytest.mark.parametrize("operation", ["drop", "duplicate"])
def test_every_copy_is_required_exactly_once(fabric, baseline, identifier, node, dev, operation):
    rows = list(baseline)
    item = find(rows, identifier, node, dev)
    if operation == "duplicate":
        rows.append(item)
    else:
        rows.remove(item)
    with pytest.raises(ValueError):
        wire.judge(Segment(fabric), rows)


@pytest.mark.parametrize("identifier,node,attribute,wrong", [
    (1104, "leaf2", "outer_dst", "10.254.0.11"),
    (1100, "leaf1", "outer_src", "10.254.0.14"),
    (1100, "leaf3", "vni", 10020),
    (1101, "leaf1", "inner_vlan", 10),
    (1102, "hostb", "icmp_seq", 2),
    (1104, "hosta", "icmp_id", 1103),
    (1104, "hosta", "inner_dst_mac", "02:00:00:00:10:11"),
    (1104, "leaf3", "inner_src", "192.168.10.11"),
    (1104, "leaf3", "inner_ttl", 63),
    (1104, "hosta", "icmp_payload", "00" * 56),
    (1105, "hostb", "inner_dst", "192.168.10.12"),
    (46009, "hosta", "udp_payload", "6d682d756e69636173742d3436303031"),
    (46020, "leaf3", "udp_dst", 45000),
    (46027, "hostb", "udp_src", 46022),
])
def test_corrupt_packet_or_wrong_tunnel(fabric, baseline, identifier, node, attribute, wrong):
    rows = copy.deepcopy(baseline)
    _, p = find(rows, identifier, node)
    assert p[attribute] != wrong
    p[attribute] = wrong
    with pytest.raises(ValueError):
        wire.judge(Segment(fabric), rows)


def test_a_reflection_on_the_other_slave_is_not_hidden_by_the_bond(fabric, baseline):
    _, frame = find(baseline, 1100, "hosta", "eth1")
    with pytest.raises(ValueError):
        wire.judge(Segment(fabric), baseline + [(("hosta", "eth2"), frame)])


def test_unicast_payload_must_match_the_request_in_both_directions(fabric, baseline):
    rows = copy.deepcopy(baseline)
    for _, row in rows:
        if row["kind"] == "icmp-echo-reply":
            row["icmp_payload"] = "ee" * 16 + row["icmp_payload"][32:]
    with pytest.raises(ValueError):
        wire.judge(Segment(fabric), rows)


@pytest.mark.parametrize("name", ["hosta-eth2.log", "leaf3-eth1.log", "hostb-eth1.pcap", "ping-1103.log"])
def test_even_a_quiet_tap_or_one_missing_broadcast_sender_is_required(tmp_path, fabric, name):
    load(tmp_path, "steady")
    (tmp_path / name).unlink()
    with pytest.raises((ValueError, FileNotFoundError)):
        wire.replay(Segment(fabric), tmp_path)


def test_replayed_log_must_have_the_right_destination_and_counts(tmp_path, fabric):
    load(tmp_path, "steady")
    for f, old, new in [("ping-1103.log", "255.255.255.255", "192.168.10.11"), ("ping-1105.log", "3 received", "2 received")]:
        path = tmp_path / f
        text = path.read_text()
        path.write_text(text.replace(old, new))
        with pytest.raises(ValueError):
            wire.replay(Segment(fabric), tmp_path)
        path.write_text(text)


def test_packets_must_actually_be_sent_while_the_fault_is_held(tmp_path, fabric):
    load(tmp_path, "down1")
    s = Segment(fabric, "member1-down")
    times = [t for t, _ in wire.capture.records(tmp_path / "hostb-eth1.pcap")]
    assert wire.replay(s, tmp_path, interval=(min(times) - 1, max(times) + 1))["df_member"] == "eth2"
    for window in [(0, 1), (min(times) + .5, max(times) + 1), (min(times) - 1, max(times) - .5)]:
        with pytest.raises(ValueError, match="outside"):
            wire.replay(s, tmp_path, interval=window)
