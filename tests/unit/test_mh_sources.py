import json
from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace

import pytest

from scripts import convergence_capture, mh_paths, mh_sources
from scripts.multihoming import Segment
from tests.unit.mh_samples import manifest
from tests.unit.test_mh_paths import trace
from tests.unit.test_verify_capture import B, pcap, tcpdump_log


@pytest.fixture
def segment(tmp_path):
    data = manifest(tmp_path, dataplane="native")
    data["multihoming"].update(control_ip="192.168.10.24", control_alternates=["192.168.10.28", "192.168.10.25"])
    return Segment(data, "member1-down")


def captures(folder, routes, damage=None):
    packets = {"eth1": [], "eth2": []}
    for source, (request, reply) in routes.items():
        remote = {**B, "ip": f"192.168.10.{source}"}
        for seq in (1, 2, 3):
            for tap, (_, raw) in trace(seq, seq / 10, request, reply, ident=1110 if source == 12 else 1112, remote=remote):
                if tap in ("hosta-eth1", "hosta-eth2"):
                    packets[tap.split("-")[1]].append(raw)
    for dev, frames in packets.items():
        if dev == "eth1" and damage == "duplicate":
            frames.append(frames[0])
        if dev == "eth1" and damage == "missing":
            frames.pop()
        if dev == "eth1" and damage in ("MAC", "identifier", "timestamp"):
            raw = bytearray(frames[0])
            raw[{"MAC": 6, "identifier": 38, "timestamp": 42}[damage]] ^= 1
            frames[0] = bytes(raw)
        if dev == "eth1" and damage == "unstable":
            packets["eth2"].append(frames.pop())
        lost = int(damage == "drop" and dev == "eth2")
        log = tcpdump_log(len(frames), len(frames), f"{lost} packets dropped by kernel\n")
        (folder / f"hosta-{dev}.pcap").write_bytes(pcap(frames))
        (folder / f"hosta-{dev}.log").write_text(log.replace("eth1", dev))


def test_select_first_pair_covering_both_directions_in_inventory_order(tmp_path, segment):
    original = json.dumps(segment.manifest)
    captures(tmp_path, {12: (2, 1), 24: (2, 2), 25: (1, 2), 28: (1, 2)})
    selected, evidence = mh_sources.replay(segment, tmp_path)
    assert evidence["control_ip"] == "192.168.10.28"
    assert evidence["paths"]["192.168.10.24"] == {"request": "eth2", "reply": "eth2"}
    assert mh_paths.flows(selected)["control"].src == "192.168.10.28"
    assert mh_paths.flows(segment)["control"].src == "192.168.10.24"
    assert json.dumps(segment.manifest) == original


def test_preferred_address_wins_and_unlisted_sources_are_rejected(tmp_path, segment):
    captures(tmp_path, {12: (2, 1), 24: (1, 2), 25: (1, 2), 28: (1, 2)})
    selected, _ = mh_sources.replay(segment, tmp_path)
    assert mh_paths.flows(selected)["control"].src == "192.168.10.24"
    with pytest.raises(ValueError):
        replace(segment, control_source="192.168.10.77")


@pytest.mark.parametrize("damage", ["duplicate", "missing", "drop", "MAC", "identifier", "timestamp", "unstable"])
def test_preparation_needs_complete_member_captures(tmp_path, segment, damage):
    captures(tmp_path, {12: (2, 1), 24: (1, 2), 25: (1, 2), 28: (1, 2)}, damage)
    with pytest.raises(ValueError):
        mh_sources.replay(segment, tmp_path)


def test_both_directions_must_split_for_the_same_candidate(tmp_path, segment):
    captures(tmp_path, {12: (2, 1), 24: (2, 2), 25: (1, 1), 28: (2, 1)})
    with pytest.raises(ValueError, match="control_alternates"):
        mh_sources.replay(segment, tmp_path)


def test_each_candidate_uses_the_timed_identifier_and_its_own_source(monkeypatch, tmp_path, segment):
    calls = []
    run = SimpleNamespace(exec=lambda *args: calls.append(args))
    monkeypatch.setattr(convergence_capture, "Capture", lambda *args: nullcontext())
    mh_sources.capture(run, segment, tmp_path)
    assert [(cmd[0], cmd[cmd.index("-I") + 1], cmd[cmd.index("-e") + 1]) for cmd in calls] == [
        ("hostb", "192.168.10.12", "1110"), ("hostb", "192.168.10.24", "1112"),
        ("hostb", "192.168.10.28", "1112"), ("hostb", "192.168.10.25", "1112"),
    ]
