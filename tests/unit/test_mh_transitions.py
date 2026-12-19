import json
import tarfile
from collections import Counter, defaultdict
from statistics import median

import pytest

from scripts import convergence_capture as capture, verify_mh_wire as wire
from scripts.multihoming import PES, Segment
from scripts.verify_capture import decode_access
from tests.unit.mh_samples import FIXTURES


def broadcasts(s: Segment, directory):
    taps = tuple(t for t in wire.taps(s) if t[0] in ("hosta", "hostb"))
    assert len(taps) == 4
    assert all(row["complete"] for row in capture.status(directory, taps).values())
    echoes = defaultdict(list)
    for host, dev in taps:
        for stamp, frame in capture.records(directory / f"{host}-{dev}.pcap"):
            if frame[12:14] == b"\x88\x09":
                continue
            packet = decode_access(frame, with_payload=True)
            assert packet["kind"] == "icmp-echo-request"
            assert (packet["inner_dst"], packet["inner_dst_mac"]) == (
                wire.BROADCAST_IP,
                wire.BROADCAST_MAC,
            )
            identifier = packet["icmp_id"]
            source = s.nodes["hostb" if identifier == wire.FROM_B else "hosta"]
            assert (packet["inner_src"], packet["inner_src_mac"]) == (
                source["ip"],
                source["mac"],
            )
            assert len(packet["icmp_payload"]) == 112
            echoes[identifier, packet["icmp_seq"]].append(
                (stamp, (host, dev), packet["icmp_payload"])
            )
    assert set(echoes) == {
        (i, seq) for i in (1100, 1102, 1104) for seq in range(1, 751)
    }
    for identifier in (1100, 1102, 1104):
        assert (
            "750 packets transmitted, 0 received,"
            in (directory / f"ping-{identifier}.txt").read_text()
        )
    marks = json.loads((directory / "marks.json").read_bytes())
    bond, *members, host = taps
    issues = Counter()
    for (identifier, _), copies in echoes.items():
        assert len({payload for _, _, payload in copies}) == 1
        hits = Counter(tap for _, tap, _ in copies)
        remote = identifier == wire.FROM_B
        source, target = (host, bond) if remote else (bond, host)
        assert hits[source] and hits[host] <= 1
        assert all(hits[member] <= 1 for member in members)
        both = all(hits[member] for member in members)
        if remote or hits[host]:
            assert hits[bond] <= sum(hits[member] for member in members)
        if hits[bond] > 1:
            assert hits[bond] == 2 and both
        sent = min(t for t, tap, _ in copies if tap == source)
        if hits[source] == hits[target] == 1 and not both:
            continue
        assert sent >= marks["inject"]
        if hits[target] == 0:
            issues["missed_from_b" if remote else "missed_from_a"] += 1
        if both:
            issues["both_members" if remote else "returned_on_member"] += 1
        if hits[bond] == 2:
            issues["duplicate" if remote else "reflection"] += 1
    return issues


def flood_changes(directory, leaf):
    ready, *lines = (directory / f"{leaf}-netlink.log").read_text().splitlines()
    assert ready == "listening"
    flags = int(leaf == "leaf1")
    for event in map(json.loads, lines):
        if "flood" in event:
            assert event["dev"] == "bond0" and len(event["flood"]) == 3
            [value] = set(event["flood"])
            assert value in (0, 1)
            if value != flags:
                flags = value
                yield event["stamp"]


@pytest.fixture(scope="module")
def traces(tmp_path_factory):
    root = tmp_path_factory.mktemp("transitions")
    with tarfile.open(FIXTURES / "transitions.tar.xz") as archive:
        archive.extractall(root, filter="data")
    return root


@pytest.mark.parametrize(
    "profile,scenario,expected,repair_ms",
    [
        (
            "original",
            "member1-down",
            dict(
                both_members=26,
                duplicate=18,
                returned_on_member=20,
                reflection=20,
                missed_from_b=40,
                missed_from_a=6,
            ),
            111.527,
        ),
        (
            "original",
            "member2-down",
            dict(returned_on_member=10, reflection=10, missed_from_a=3),
            None,
        ),
        (
            "original",
            "df-preference",
            dict(both_members=27, duplicate=27, missed_from_b=25),
            111.433,
        ),
        ("events", "member1-down", dict(missed_from_b=13, missed_from_a=8), 0.844),
        ("events", "member2-down", dict(missed_from_a=17), None),
        ("events", "df-preference", dict(missed_from_b=1), 0.317),
    ],
)
def test_transition_broadcasts(traces, profile, scenario, expected, repair_ms):
    totals = Counter()
    intervals = []
    runs = sorted((traces / profile).iterdir())
    assert len(runs) == 5
    for run in runs:
        manifest = json.loads((run / "manifest.json").read_bytes())
        assert manifest["run_id"] == run.name
        assert ("queue_hold_ms" in manifest["multihoming"]) == (profile == "events")
        directory = run / "transitions" / scenario
        totals.update(broadcasts(Segment(manifest, scenario), directory))
        first, second = (list(flood_changes(directory, leaf)) for leaf in PES)
        if scenario == "member2-down":
            assert not first and not second
        else:
            marks = json.loads((directory / "marks.json").read_bytes())
            for changes in (first, second):
                assert (
                    len(changes) == 2
                    and marks["inject"] <= changes[0] < marks["repair"] <= changes[1]
                )
            intervals.append((second[1] - first[1]) * 1000)
    assert totals == expected
    assert (round(median(intervals), 3) if intervals else None) == repair_ms
