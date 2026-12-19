import json
import shutil
import tarfile
from pathlib import Path

import pytest

from scripts import convergence, convergence_capture, convergence_mtu, convergence_paths, convergence_timing
from scripts import fault_probe, render, verify_capture
from scripts.runtime import CORE_CONVERGENCE, OPTIONAL_CONVERGENCE
from scripts.verify_capture import decode_access
from tests.integration import convergence_paths as path_evidence
from tests.integration import convergence_states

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


def replay_attempt(tmp_path, manifest, filename, scenario):
    with tarfile.open(FIXTURES / filename) as archive:
        archive.extractall(tmp_path, filter="data")
    folder, = (tmp_path / "faults" / scenario).iterdir()
    checks = json.loads((folder / "checks.json").read_bytes())
    event = {"phase": "inject", "passed": True, "scenario": scenario, "checks": checks}
    path_evidence.check_paths(tmp_path, manifest, event)
    convergence_states.check_states(tmp_path, manifest, event)
    return folder


@pytest.mark.parametrize(("scenario", "losses", "first_reply"), [
    ("silent-link", 76, 105),
    ("bfd-link", 9, 46),
])
def test_silent_cut_keeps_carrier_up_at_both_ends(tmp_path, manifest, scenario, losses, first_reply):
    folder = replay_attempt(tmp_path, manifest, "silent.tar.xz", scenario)
    last = json.loads((folder / "fault.state.during.json").read_bytes())[-1]
    link = json.loads((tmp_path / last["view"]).read_bytes())["link"]
    assert set(link) == {"leaf1/eth1", "spine1/eth1"}
    for endpoint in link.values():
        assert endpoint["carrier"] is True and endpoint["ingress"] == "matchall drop counted"
        if scenario == "bfd-link":
            peer, = endpoint["bfd"]
            assert peer["diagnostic"] == "control detection time expired"
        else:
            assert endpoint["bfd"] == []
    measured = json.loads((folder / "probe.json").read_bytes())["result"]["fault"][2]
    assert measured["lost"] == losses
    assert measured["recovered"]["seq"] == first_reply


def test_move_changes_the_destination_before_the_first_reply_on_each_attachment(tmp_path, manifest):
    folder = replay_attempt(tmp_path, manifest, "move.tar.xz", "mac-move")
    for phase, sequence in (("before", 0), ("during", 1), ("after", 2)):
        last = json.loads((folder / f"fault.state.{phase}.json").read_bytes())[-1]
        state = json.loads((tmp_path / last["view"]).read_bytes())
        assert state["zebra"]["leaf1"]["remoteSequence"] == sequence
    rows = json.loads((folder / "probe.paths.json").read_bytes())
    for missed, first, old, new in ((24, 25, "leaf2-eth5", "border1-eth4"), (45, 46, "border1-eth4", "leaf2-eth5")):
        lost, recovered = rows[missed - 1:first]
        assert lost["seq"] == missed and lost["request"][-1] == old and not lost["reply"]
        assert recovered["seq"] == first and recovered["request"][-1] == new
        assert recovered["reply"][0] == new and recovered["replies_s"]
    assert all(r["request"][-1] == "leaf2-eth3" and r["replies_s"]
               for r in json.loads((folder / "control.paths.json").read_bytes()))


def test_cut_uplink_loses_the_reply_on_the_old_path(tmp_path, manifest):
    folder = replay_attempt(tmp_path, manifest, "uplink.tar.xz", "active-uplink-down")
    before, lost, recovered = json.loads((folder / "probe.paths.json").read_bytes())[22:25]
    assert [(r["seq"], r["req_spine"], r["reply_spine"]) for r in (before, lost, recovered)] == [
        (23, "spine1", "spine1"), (24, "spine2", "spine1"), (25, "spine2", "spine2"),
    ]
    assert lost["delivered"] and lost["reply"] == ["leaf2-eth3", "leaf2-eth1"] and not lost["replies_s"]
    measured = json.loads((folder / "probe.json").read_bytes())["result"]["fault"][2]
    assert measured["lost_seqs"] == [[24, 24]]
    assert measured["recovered"]["seq"] == 25
    assert measured["recovery_s"] == pytest.approx(0.169075, abs=1e-6)


def test_spine_repair_loses_requests_then_an_encapsulated_reply(tmp_path, manifest):
    folder = replay_attempt(tmp_path, manifest, "spine.tar.xz", "spine-down")
    result = json.loads((folder / "probe.json").read_bytes())["result"]
    assert result["fault"][2]["lost"] == 0
    repair = result["repair"][2]
    assert repair["lost_seqs"] == [[118, 130]] and repair["recovered"]["seq"] == 131
    assert repair["recovery_s"] == pytest.approx(1.471738, abs=1e-6)
    paths = json.loads((folder / "probe.paths.json").read_bytes())
    assert paths[116]["reply_spine"] == "spine2"
    assert all(row["request"] == ["leaf1-eth3", "leaf1-eth1"] and not row["reply"] for row in paths[117:129])
    last = paths[129]
    assert last["delivered"] and last["reply"] == ["leaf2-eth3", "leaf2-eth1"]
    assert not last["replies_s"] and paths[130]["reply_spine"] == "spine1"
    frames = verify_capture.frames((folder / "wire/leaf2-eth1.pcap").read_bytes())
    index = last["reply_frames"][-1] - 1
    reply = verify_capture._ethernet(frames[index]).payload
    error = verify_capture._ipv4(verify_capture._ethernet(frames[index + 1]).payload)
    assert (error.src, error.dst, error.proto) == ("10.0.0.4", "10.254.0.12", 1)
    assert error.payload[:2] == bytes([3, 0]) and error.payload[8:] == reply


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


@pytest.mark.parametrize("name", ["probe", "control"])
def test_vni_repair_rejects_a_misdirected_reply_despite_timely_recovery(manifest, tmp_path, name):
    with tarfile.open(FIXTURES / "vni-repair.tar.xz") as archive:
        archive.extractall(tmp_path, filter="data")
    wire = tmp_path / "wire"
    taps = convergence_capture.status(wire, convergence_paths.taps(manifest))
    assert len(taps) == 14 and all(tap["complete"] for tap in taps.values())
    scenario = "vni-mismatch"
    flow = convergence.flows(manifest, scenario)[name]
    timing = json.loads((tmp_path / f"{name}.json").read_bytes())["timing"]
    log = (tmp_path / f"{name}.log").read_text()
    rows, errors = convergence_paths.replay(manifest, scenario, "spine1", wire, name, timing)
    result, issues = convergence_timing.assess(log, rows, timing, flow, scenario)
    assert len(rows) == 92 and not issues and all(passed for passed, _, _ in result.values())
    if name == "control":
        assert not errors and all(r["replies_s"] for r in rows)
        return
    missed, recovered = rows[70:72]
    assert timing["marks"]["repair"] < missed["sent_s"] < timing["marks"]["repaired"]
    assert missed["vni"] == 10210 and missed["delivered"] and not missed["replies_s"]
    assert missed["reply"] == ["leaf2-eth5", "leaf2-eth2", "border1-eth2", "border1-eth4"]
    assert errors and all(error.startswith("seq 71 ") for error in errors)
    assert any("outer_dst" in error and "10.254.0.13" in error for error in errors)
    assert recovered["reply"][-1] == "leaf1-eth5" and recovered["replies_s"]
    assert result["repair"][2]["recovered"]["seq"] == 72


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
