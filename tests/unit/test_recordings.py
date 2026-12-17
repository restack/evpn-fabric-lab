"""Replay captured FRR and Linux responses against the rendered lab inventory."""

import json
import shlex
from pathlib import Path

from scripts import verify_underlay
from scripts.render import render
from scripts.runtime import Run
from scripts.verify import Session

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def replay(path, lab, node, recording, monkeypatch):
    render(lab, "replay", path)
    run = Run(path)
    responses = json.loads((FIXTURES / recording).read_text())

    def execute(actual_node, *argv, timeout):
        assert actual_node == node
        return json.dumps(responses[shlex.join(argv)])

    monkeypatch.setattr(run, "exec", execute)
    return Session(run, timeout=0)


def test_leaf1_ecmp_recording(tmp_path, monkeypatch):
    session = replay(tmp_path, "01-l3-clos", "leaf1", "leaf1-ecmp.json", monkeypatch)
    checks = verify_underlay._ecmp(session, "leaf1", "leaf2")
    assert len(checks) == 4
    assert all(check["passed"] for check in checks), checks
