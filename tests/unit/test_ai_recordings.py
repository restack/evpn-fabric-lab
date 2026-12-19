import json
import tarfile
from pathlib import Path

import pytest

from scripts import render
from tests.integration import lab09
from tests.unit.test_render_ai import LAB


@pytest.fixture
def recording(tmp_path):
    manifest = render.render(LAB, "ai6241524928", tmp_path)
    archive = Path(__file__).parents[1] / "fixtures/ai/backend-link-down.tar.xz"
    with tarfile.open(archive) as source:
        source.extractall(tmp_path, filter="data")
    trial, = (tmp_path / "faults/backend-link-down").iterdir()
    return manifest, trial


def replay(root, manifest, trial):
    rows = json.loads((trial / "checks.json").read_text())
    lab09.check_fault(root, manifest, {"checks": rows})
    return next(r["observed"]["flows"] for r in rows if r["id"] == "ai.wire")


def test_only_backend_loses_probes_until_repair(tmp_path, recording):
    flows = replay(tmp_path, *recording)
    assert {name: flow["lost"] for name, flow in flows.items()} == {
        "api": [], "control": [], "backend": [4, 5, 6], "management": [],
    }
    assert flows["backend"]["recovered"] == 7
    assert flows["backend"]["recovery_s"] == pytest.approx(0.593, abs=0.001)


@pytest.mark.parametrize("damage", ["counters", "carrier", "binding", "ping", "tenant", "loss", "clock", "tap"])
def test_replay_rejects_inconsistent_evidence_even_if_all_checks_say_passed(tmp_path, recording, damage):
    manifest, trial = recording
    if damage == "counters":
        log = trial / "wire/leaf1-eth1.log"
        log.write_text(log.read_text().replace("180 packets received", "182 packets received"))
    elif damage == "tap":
        file = trial / "wire/hostb-eth2.pcap"
        file.write_bytes((trial / "wire/hostb-eth3.pcap").read_bytes())
    elif damage == "carrier":
        link, = (trial / "actions/backend/fault.state.after").glob("*link-show*.json")
        data = json.loads(link.read_text())
        data[0]["flags"].remove("LOWER_UP")
        link.write_text(json.dumps(data))
    elif damage in ("binding", "ping", "tenant"):
        flow = {"binding": "api", "ping": "backend", "tenant": "control"}[damage]
        file = trial / flow / "ai.wire/4.json"
        row = json.loads(file.read_text())
        if damage == "binding":
            row["command"][row["command"].index("--interface") + 1] = "eth3"
        elif damage == "ping":
            row["stdout"] = "1 packets transmitted, 1 received"
        else:
            row["stdout"] = row["stdout"].replace("hostd", "hostb")
        file.write_text(json.dumps(row))
    else:
        file = trial / "checks.json"
        rows = json.loads(file.read_text())
        observed = next(r["observed"] for r in rows if r["id"] == "ai.wire")
        if damage == "loss":
            observed["flows"]["backend"]["lost"] = []
        else:
            observed["clock_drift_s"] = 0.051
        file.write_text(json.dumps(rows))
    with pytest.raises(AssertionError):
        replay(tmp_path, manifest, trial)
