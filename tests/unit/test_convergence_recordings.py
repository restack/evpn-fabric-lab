import json
import shutil
import tarfile
from pathlib import Path

import pytest

from scripts import convergence, convergence_capture, convergence_mtu, convergence_paths, fault_probe, render
from scripts.runtime import CORE_CONVERGENCE, OPTIONAL_CONVERGENCE
from scripts.verify_capture import decode_access

FIXTURES = Path(__file__).parents[1] / "fixtures" / "convergence"


@pytest.fixture(scope="module")
def pilots(tmp_path_factory):
    root = tmp_path_factory.mktemp("pilots")
    with tarfile.open(FIXTURES / "pilots.tar.xz") as archive:
        archive.extractall(root, filter="data")
    return root


@pytest.fixture(scope="module")
def manifest(tmp_path_factory):
    return render.render("07-failure-convergence", "plan", tmp_path_factory.mktemp("render"))


@pytest.mark.parametrize("scenario", CORE_CONVERGENCE + OPTIONAL_CONVERGENCE)
@pytest.mark.parametrize("name", ["probe", "control"])
def test_wire_paths_match_ping_sequences(manifest, pilots, scenario, name):
    case = pilots / scenario
    timing = json.loads((case / f"{name}.json").read_text())
    flow = convergence.flows(manifest, scenario)[name]
    log = (case / f"{name}.log").read_text()
    probes = fault_probe.parse_ping(log, flow.dst, timing["wall_minus_monotonic_s"])
    rows, errors = convergence_paths.replay(manifest, scenario, "spine1", case / "wire", name, timing)

    assert errors == []
    assert timing["expect"] == flow.expect
    assert [(r["seq"], len(r["replies_s"])) for r in rows] == [
        (p.seq, int(p.rtt_s is not None) + p.dups) for p in probes
    ]
    for row, probe in zip(rows, probes, strict=True):
        if probe.rtt_s is not None:
            assert abs(row["replies_s"][0] - (probe.sent_monotonic + probe.rtt_s)) <= fault_probe.CLOCK_DRIFT_S


def test_hostf_replies_follow_observed_mac_owners(manifest, pilots):
    case = pilots / "mac-move"
    timing = json.loads((case / "probe.json").read_text())
    rows, errors = convergence_paths.replay(manifest, case.name, "spine1", case / "wire", "probe", timing)
    assert errors == []
    mac = manifest["nodes"]["hostf"]["mac"]
    for sequence, (phase, echo) in enumerate([("old", 1), ("moved", 22), ("back", 52)]):
        entry = json.loads((FIXTURES / f"{phase}.json").read_text())["macs"][mac]
        row = rows[echo - 1]
        assert row["seq"] == echo and row["replies_s"]
        assert row["vni"] == 10210
        assert (row["remote_vtep"], sequence) == (entry["remoteVtep"], entry["remoteSequence"])


def test_mtu_drop_requires_matching_icmp_quote(manifest, pilots, tmp_path):
    case = pilots / "mtu-too-small"
    timing = json.loads((case / "probe.json").read_text())
    wire = shutil.copytree(case / "wire", tmp_path / "wire")
    expected, observed = convergence_mtu.judge(manifest, wire, "spine1", timing)
    assert expected == observed
    assert observed["quoted_drops"] == 1
    assert observed["inner_mtu"] == [1450]
    assert observed["outer_mtu"] == [1500]

    tap = wire / "leaf1-eth1.pcap"
    error, = (frame for _, frame in convergence_capture.records(tap)
              if (decode_access(frame) or {}).get("kind") == "icmp-frag-needed")
    assert error[34:36] == bytes([3, 4])
    changed = error[:-1] + bytes([error[-1] ^ 1])
    tap.write_bytes(tap.read_bytes().replace(error, changed))
    expected, observed = convergence_mtu.judge(manifest, wire, "spine1", timing)
    assert observed["quoted_drops"] == 0
    assert expected != observed


def test_missing_border_access_frames_break_move_path(manifest, pilots, tmp_path):
    case = pilots / "mac-move"
    timing = json.loads((case / "probe.json").read_text())
    wire = shutil.copytree(case / "wire", tmp_path / "wire")
    tap = wire / "border1-eth4.pcap"
    tap.write_bytes(tap.read_bytes()[:24])  # Keep the classic pcap header.
    _, errors = convergence_paths.replay(manifest, case.name, "spine1", wire, "probe", timing)
    assert errors
