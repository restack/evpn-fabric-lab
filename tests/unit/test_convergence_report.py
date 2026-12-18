import json

import pytest

from scripts import convergence_report as report
from scripts.runtime import CORE_CONVERGENCE


def trial(attempt, scenario="spine-down", recovery=None):
    checks = []

    def add(name, observed, **expected):
        checks.append({"id": "fault." + name, "passed": True, "observed": observed, "expected": expected})

    add("path-selection", {"spine": "spine1"})
    for key in ("detect.peer", "detect.carrier", "detect.route", "state.during"):
        add(key, {"after_s": 0.2})
    for flow in ("control", "probe"):
        add(flow + ".clock", {"marks_s": {"inject": 2}})
        add(flow + ".baseline", {"probes": 10})
        for phase in ("fault", "repair"):
            obs = dict(probes=10, lost=0, duplicates=0, gap_seqs=None, recovery_s=None)
            add(flow + "." + phase, obs, outcome="recover", recovery_bound_s=3, interval_s=0.1)
            if flow == "probe" and recovery and phase == "fault":
                obs.update(lost=2, gap_seqs=[11, 12], last_ok_before_gap={"seq": 10},
                           recovered={"seq": 13}, recovery_s=recovery,
                           first_error_by_source={"gw": {"seq": 11, "at_s": 2.125}})
    return [dict(command="fault", scenario=scenario, phase=p, attempt=attempt, passed=True,
                 checks=checks if p == "inject" else []) for p in ("pre", "inject", "post")]


def save(path, events, lab="07-failure-convergence"):
    path.mkdir(exist_ok=True)
    (path / "results.json").write_text(json.dumps(dict(lab=lab, run_id=path.name, events=events)))
    return str(path)


def test_paired_results_and_conditional_median(tmp_path, capsys):
    events = trial("3", recovery=0.5) + trial("1") + trial("2", recovery=0.25)
    path = save(tmp_path, events + events + [{"command": "verify"}])
    assert report.main([path, path, "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    rows = result["attempts"]
    assert [r["attempt"] for r in rows] == ["1", "2", "3"]
    assert rows[0]["probe"]["fault"]["status"] == "zero observed loss"
    assert rows[1]["polls_s"]["route"] == 0.2
    assert rows[1]["probe"]["fault"]["icmp_s"] == {"gw": 0.125}
    stats = result["summary"]["spine-down"]
    assert stats["n"] == 3
    assert stats["metrics"]["probe.fault.recovery_s"] == dict(n=2, median=0.375, min=0.25, max=0.5)
    assert report.main([path, "--require-complete"]) == 1
    md = capsys.readouterr().out
    for value in ("#10", "#13", "spine1", "gw", "upper bound", "zero observed loss"):
        assert value in md


def test_outage_repair(tmp_path, capsys):
    events = trial("1", "type5-withdraw", 0.5)
    fault, repair = events[1]["checks"][-2:]
    fault["expected"] = {"outcome": "no reply while the fault holds", "interval_s": 0.1}
    fault["observed"].update(recovery_s=None, recovered=None)
    repair["observed"].update(gap_seqs=[11, 12], recovered={"seq": 13}, recovery_s=0.4)
    report.main([save(tmp_path, events), "--json"])
    row = json.loads(capsys.readouterr().out)["attempts"][0]["probe"]
    assert row["fault"]["status"] == "outage"
    assert row["repair"]["last_seq"] == 10
    assert row["repair"]["recovery_s"] == 0.4


def test_require_complete_keeps_exclusions(tmp_path, capsys):
    events = [event for s in CORE_CONVERGENCE for i in range(3) for event in trial(f"{s}{i}", s)]
    path = save(tmp_path, events)
    assert report.main([path, "--require-complete"]) == 0
    capsys.readouterr()
    failed = trial("failed", recovery=1)
    failed[1]["passed"] = False
    failed[1]["checks"][-2].update(passed=False, observed=dict(probes=5, lost=5, gap_seqs=[11, 15]))
    failed[1]["checks"][-1]["observed"]["probes"] = 0
    save(tmp_path, events + failed + trial("partial")[:1])
    assert report.main([path, "--require-complete", "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["summary"]["spine-down"]["excluded"] == 2
    assert result["summary"]["spine-down"]["metrics"]["probe.fault.lost"]["max"] == 0
    row, partial = [r for r in result["attempts"] if not r["passed"]]
    assert row["probe"]["fault"]["status"] == "timeout"
    assert row["probe"]["repair"]["status"] == "no observations"
    assert partial["phases"]["post"] == "missing"


def test_wrong_lab(tmp_path):
    with pytest.raises(SystemExit):
        report.main([save(tmp_path, [], "05-tenants")])


def test_missing_control_and_failed_poll_do_not_count(tmp_path, capsys):
    events = trial("b") + trial("a")
    checks = events[1]["checks"]
    checks.remove(next(c for c in checks if c["id"] == "fault.control.repair"))
    events[4]["checks"][1]["passed"] = False
    events[4]["passed"] = False
    report.main([save(tmp_path, events), "--json"])
    result = json.loads(capsys.readouterr().out)
    first, second = result["attempts"]
    assert "peer" not in first["polls_s"]
    assert second["control"]["repair"]["status"] == "no observations"
    assert result["summary"]["spine-down"] == dict(n=0, excluded=2, metrics={})
