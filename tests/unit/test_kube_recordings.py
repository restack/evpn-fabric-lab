import json
import shutil
import tarfile
from pathlib import Path

import pytest

from scripts import render
from scripts.runtime import Run
from tests.integration import lab08


@pytest.fixture(scope="module")
def recording(tmp_path_factory):
    root = tmp_path_factory.mktemp("cilium")
    render.render(lab08.LAB, "ita86f7c3a1b", root)
    archive = Path(__file__).parents[1] / "fixtures/kubernetes/experiments.tar.xz"
    with tarfile.open(archive) as source:
        source.extractall(root, filter="data")
    directory, = (root / "faults/service-withdraw").iterdir()
    return root, directory


def replay(root, directory):
    rows = lab08.read(directory / "checks.json")
    lab08.check_event(root, {"phase": "inject", "scenario": directory.parent.name, "checks": rows})
    return rows


@pytest.mark.parametrize("scenario", ["pod-cidr", "session-down", "worker-down", "active-uplink-down"])
def test_replay_other_faults_after_moving_the_run(recording, scenario):
    root, _ = recording
    directory, = (root / "faults" / scenario).iterdir()
    rows = replay(root, directory)
    states = {c["id"]: c["observed"] for c in rows if c["id"].startswith("fault.state.")}
    assert states["fault.state.during"]["failed"] == states["fault.state.after"]["failed"] == []


def test_relocation_does_not_authorize_a_different_pod_cidr_source(recording):
    root, _ = recording
    directory, = (root / "faults/pod-cidr").iterdir()
    file = root / "run.json"
    original = file.read_text()
    data = json.loads(original)
    data["topology"] = "/other" + data["topology"]
    try:
        file.write_text(json.dumps(data))
        with pytest.raises(AssertionError):
            replay(root, directory)
    finally:
        file.write_text(original)


def test_replay_withdrawal_and_switch_to_cluster_from_the_original_outputs(recording):
    rows = replay(*recording)
    endpoints = [c["observed"] for c in rows if c["id"] == "kube.service"]
    assert len({(s["uid"], s["vip"]) for s in endpoints}) == 1
    assert [s["policy"] for s in endpoints] == ["Local", "Local", "Local", "Cluster", "Cluster", "Local"]
    assert endpoints[1]["backend"] is None
    remote, = (c for c in rows if c["id"] == "kube.wire" and c["observed"]["remote_backend"])
    assert remote["stage"] == "cluster-leaf1" and remote["observed"]["ingress"] == "leaf2"


def test_replay_requires_both_raw_epoch_readings_even_when_the_difference_is_rounding(recording, tmp_path):
    root, directory = recording
    run = Run(root)
    for name in ("counters-before", "counters-after"):
        shutil.copytree(directory / name, tmp_path / name)
    path, = (tmp_path / "counters-after/leaf1/adhoc").glob("*.json")
    data = lab08.read(path)
    data["192.168.10.11"]["bgpTimerUpEstablishedEpoch"] -= 1
    path.write_text(json.dumps(data))
    saved = tmp_path / "kube.cluster-steady.json"
    check = lab08.read(directory / saved.name)
    saved.write_text(json.dumps(check))
    with pytest.raises(AssertionError):
        lab08.steady(run, tmp_path, check)
    check["observed"]["leaf1"]["up"] -= 1
    with pytest.raises(AssertionError):
        lab08.steady(run, tmp_path, check)
    saved.write_text(json.dumps(check))
    lab08.steady(run, tmp_path, check)


@pytest.mark.parametrize("damage", ["reannouncement", "missing-control", "healthy-outage", "incomplete-capture", "stale-vip"])
def test_replay_rejects_changed_raw_evidence_even_with_all_checks_marked_passed(recording, damage):
    root, directory = recording
    if damage == "reannouncement":
        path, = (directory / "counters-after/leaf1/adhoc").glob("*.json")
        data = lab08.read(path)
        data["192.168.10.11"]["messageStats"]["updatesRecv"] += 1
        replacement = json.dumps(data)
    elif damage == "missing-control":
        path = directory / "control.log"
        replacement = ""
    elif damage == "healthy-outage":
        path = directory / "local-zero-http.json"
        data = lab08.read(path)
        lost = [r for r in data["samples"] if r["exit"]]
        lost[4].update(status=200, exit=0, src="203.0.113.2", body=data["samples"][0]["body"])
        replacement = json.dumps(data)
    elif damage == "incomplete-capture":
        path = directory / "cluster-leaf1/wire/kube.wire/leaf1-management.log"
        replacement = path.read_text().replace("0 packets dropped", "1 packet dropped")
    else:
        path, = (directory / "local-zero/ce1").glob("*/show-bgp-ipv4-unicast-json.json")
        data = lab08.read(path)
        data["routes"]["172.30.80.10/32"] = []
        replacement = json.dumps(data)
    original = path.read_text()
    try:
        path.write_text(replacement)
        with pytest.raises((AssertionError, ValueError)):
            replay(root, directory)
    finally:
        path.write_text(original)
