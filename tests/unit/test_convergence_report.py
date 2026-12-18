import json
import tarfile
from pathlib import Path

import pytest

from scripts import fault_probe
from scripts import convergence_report as report
from scripts.runtime import CONVERGENCE_POLLS, CORE_CONVERGENCE


def trial(attempt, scenario="spine-down", recovery=None):
    checks = []

    def add(name, observed, **expected):
        checks.append({"id": "fault." + name, "passed": True, "observed": observed, "expected": expected})

    add("path-selection", {"spine": "spine1"})
    for key in CONVERGENCE_POLLS[scenario]:
        add("detect." + key, {"after_s": 0.2}, deadline_s=15)
    for phase in ("before", "during", "after"):
        add("state." + phase, {"after_s": 0.2}, deadline_s=30)
    add("path-confirmation", {"spine": "spine1"}, spine="spine1")
    for key in ("config.before", "inject", "restore", "config.restored", "capture"):
        add(key, {"ok": True})
    if scenario in ("mtu-too-small", "silent-link", "bfd-link"):
        add("tc.preflight", {"ok": True})
        add("tc.cleanup", {"ok": True})
    if scenario == "mtu-too-small":
        add("outer-df", {"ok": True})
    marks = dict(start=100, inject=102, injected=102.1, repair=105, repaired=105.1, stop=108, drift=0)
    for flow in ("control", "probe"):
        outcome = "uninterrupted"
        probes = [fault_probe.Probe(i + 1, 100 + i / 10, 0.01) for i in range(80)]
        if flow == "probe":
            if scenario in ("vtep-down", "vni-mismatch", "mtu-too-small", "l3rt-mismatch", "type5-withdraw"):
                outcome = "outage"
                for probe in probes[20:50]:
                    probe.rtt_s = None
            elif scenario != "overlay-peer-down":
                outcome = "recover"
                if recovery:
                    probes[20].rtt_s = probes[21].rtt_s = None
                    probes[22].rtt_s = recovery - 0.2
                    probes[20].first_error_by_source["gw"] = (102.125, "unreachable")
        add("paths." + flow, {"sequences": len(probes), "errors": []})
        for key, (passed, rule, seen) in fault_probe.assess(probes, marks, outcome).items():
            assert passed
            add(flow + "." + key, seen, **rule)
    baseline = [{"id": "irb.vni", "node": leaf, "passed": True} for leaf in ("leaf1", "leaf2")]
    return [dict(command="fault", scenario=scenario, phase=p, attempt=attempt, passed=True,
                 checks=checks if p == "inject" else baseline) for p in ("pre", "inject", "post")]


def check(events, name):
    return next(c for c in events[1]["checks"] if c["id"] == "fault." + name)


def save(path, events, lab="07-failure-convergence"):
    path.mkdir(exist_ok=True)
    (path / "results.json").write_text(json.dumps(dict(lab=lab, run_id=path.name, events=events)))
    return str(path)


def test_published_report_retains_timeouts_and_certifies_the_repeat(tmp_path, capsys):
    root = Path(__file__).resolve().parents[2]
    with tarfile.open(root / "tests/fixtures/convergence/results.tar.xz") as archive:
        archive.extractall(tmp_path, filter="data")
    runs = sorted(p.parent for p in tmp_path.glob("release*/*/results.json"))
    assert report.main([*map(str, runs), "--require-complete"]) == 1
    published = root / "labs/07-failure-convergence/results.md"
    assert capsys.readouterr().out.encode() == published.read_bytes()

    repeat = [str(run) for run in runs if run.parent.name == "releaseB"]
    assert report.main([*repeat, "--require-complete", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert len(result["attempts"]) == 37
    assert {name: row["n"] for name, row in result["summary"].items()} == {
        **dict.fromkeys(CORE_CONVERGENCE, 3), "silent-link": 5, "bfd-link": 5,
    }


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
    assert stats["metrics"]["probe.fault.recovery_s"] == pytest.approx(dict(n=2, median=0.375, min=0.25, max=0.5))
    assert report.main([path, "--require-complete"]) == 1
    md = capsys.readouterr().out
    for value in ("#20", "#23", "spine1", "gw", "upper bound", "zero observed loss"):
        assert value in md


@pytest.mark.parametrize("change", [
    {"recovery_s": 0},
    {"recovery_s": 0.2489},
    {"recovered": {"seq": 23, "sent_s": 2.2, "reply_s": 2.26}},
    {"recovered": {"seq": 23, "sent_s": 2.26, "reply_s": 2.25}},
    {"recovered": {"seq": 23, "sent_s": 2.2}},
    {"recovered": "23"},
    {"from_s": 1.999},
    {"to_s": 5.001},
    {"lost_seqs": [[43, 44]]},
    {"lost_seqs": [[21, 21]]},
    {"lost_seqs": [[21, 22], [22, 22]]},
    {"lost_seqs": [[21, 22.0]]},
    {"lost_seqs": [[21]]},
    {"lost_seqs": None},
])
def test_report_rejects_a_recovery_that_disagrees_with_the_stream(tmp_path, capsys, change):
    events = trial("1", recovery=0.25)
    check(events, "probe.fault")["observed"].update(change)
    report.main([save(tmp_path, events), "--json"])
    result = json.loads(capsys.readouterr().out)
    assert not result["attempts"][0]["passed"]
    assert result["summary"]["spine-down"]["metrics"] == {}


def test_recovery_allows_rounding_of_both_timestamps(tmp_path, capsys):
    events = trial("1", recovery=0.25)
    check(events, "probe.fault")["observed"]["recovery_s"] = 0.249001
    report.main([save(tmp_path, events), "--json"])
    row, = json.loads(capsys.readouterr().out)["attempts"]
    assert row["passed"]
    assert row["probe"]["fault"]["recovery_s"] == 0.249001


def test_outage_losses_include_every_sequence_after_settling(tmp_path, capsys):
    events = trial("1", "type5-withdraw")
    dark = check(events, "probe.fault")["observed"]["dark"]
    dark["lost_seqs"] = [[21, 20 + dark["probes"]]]
    report.main([save(tmp_path, events), "--json"])
    assert not json.loads(capsys.readouterr().out)["attempts"][0]["passed"]


@pytest.mark.parametrize(("name", "change"), [
    ("probe.fault", {"lost_seqs": [[20, 49]]}),
    ("probe.repair", {"recovery_s": 0}),
    ("probe.repair", {"lost_seqs": [[51, 51]]}),
    ("control.fault", {"lost_seqs": [[21, 21]]}),
])
def test_report_checks_both_streams_and_the_repair_clock(tmp_path, capsys, name, change):
    events = trial("1", "type5-withdraw")
    check(events, name)["observed"].update(change)
    report.main([save(tmp_path, events), "--json"])
    assert not json.loads(capsys.readouterr().out)["attempts"][0]["passed"]


def test_outage_repair_without_additional_loss(tmp_path, capsys):
    events = trial("1", "type5-withdraw")
    repair = check(events, "probe.repair")["observed"]
    repair.update(gap_seqs=None, last_ok_before_gap=None)
    repair["first_error_by_source"] = {"gw": {"at_s": 5.125}}
    path = save(tmp_path, events)
    report.main([path, "--json"])
    result = json.loads(capsys.readouterr().out)
    row = result["attempts"][0]["probe"]
    assert row["fault"]["status"] == "outage"
    assert row["repair"]["lost"] == 0
    assert row["repair"]["last_seq"] == 20
    assert row["repair"]["streak_seq"] == 51
    assert row["repair"]["recovery_s"] == pytest.approx(0.01)
    assert row["repair"]["icmp_s"] == {"gw": 3.125}
    metrics = result["summary"]["type5-withdraw"]["metrics"]
    assert metrics["probe.repair.recovery_s"]["median"] == pytest.approx(0.01)
    assert "control.repair.recovery_s" not in metrics
    report.main([path])
    md = capsys.readouterr().out
    assert "#20 → #51" in md and "0.01 / 60 s" in md
    assert "zero observed loss, — / 3 s" in md
    assert "leaf2" in md and "full fabric" not in md


def test_no_gap_suppresses_streak_and_elapsed(tmp_path, capsys):
    events = trial("1")
    check(events, "probe.fault")["observed"].update(recovered={"seq": 21}, recovery_s=0.01)
    report.main([save(tmp_path, events), "--json"])
    window = json.loads(capsys.readouterr().out)["attempts"][0]["probe"]["fault"]
    assert window["status"] == "zero observed loss"
    assert window["streak_seq"] is None and window["recovery_s"] is None
    assert window["bound_s"] == 3


def initial(events):
    return {"command": "verify", "phase": "baseline", "passed": True, "checks": events[0]["checks"]}


def full_cycle():
    return [event for s in CORE_CONVERGENCE for i in range(3) for event in trial(f"{s}{i}", s)]


def test_strict_needs_the_initial_verification_before_the_first_cut(tmp_path, capsys):
    events = full_cycle()
    verify = initial(events)
    for batch in (events, events + [verify], [dict(verify, phase="post"), *events], [dict(verify, command="collect"), *events]):
        assert report.main([save(tmp_path, batch), "--require-complete", "--json"]) == 1
        result = json.loads(capsys.readouterr().out)
        assert result["run_issues"] == {tmp_path.name: ["missing initial verification"]}
        assert all(row["passed"] for row in result["attempts"])


@pytest.mark.parametrize("phase", ["pre", "post"])
@pytest.mark.parametrize("change", ["missing", "duplicate", "renamed", "wrong node", "absent node"])
def test_incomplete_verification_cannot_certify_a_trial(tmp_path, capsys, phase, change):
    events = trial("first")
    baseline = initial(events)
    phase_event = next(e for e in events if e["phase"] == phase)
    checks = phase_event["checks"] = [dict(c) for c in phase_event["checks"]]
    if change == "missing":
        checks.pop()
    elif change == "duplicate":
        checks.append(checks[0])
    elif change == "renamed":
        checks[0]["id"] = "unrelated"
    elif change == "wrong node":
        checks[0]["node"] = "border1"
    else:
        del checks[0]["node"]
    report.main([save(tmp_path, [baseline, *events]), "--json"])
    result = json.loads(capsys.readouterr().out)
    assert result["summary"]["spine-down"]["excluded"] == 1
    assert phase in " ".join(result["attempts"][0]["failures"])


def test_standalone_checks_must_agree_on_the_inventory(tmp_path, capsys):
    events = full_cycle()
    extra = dict(initial(events), checks=events[0]["checks"][:1])
    path = save(tmp_path, [initial(events), *events, extra])
    assert report.main([path, "--json", "--require-complete"]) == 1
    assert "verify 2" in json.loads(capsys.readouterr().out)["run_issues"][tmp_path.name][0]


@pytest.mark.parametrize("change", ["missing", "short", "unsuccessful", "different ping", "duplicate host"])
def test_gateway_measurements_are_consistent_within_a_deployment(tmp_path, capsys, change):
    events = trial("first") + trial("second")
    hosts = ("hosta", "hostb", "hostc", "hostd")
    for event in (events[1], events[4]):
        event["checks"].append({
            "id": "fault.gateway", "passed": True,
            "expected": {"exit": 0, "pings": [[host, "ping", "gw"] for host in hosts]},
            "observed": [{"node": host, "argv": ["ping", "gw"], "ok": True} for host in hosts],
        })
    second = check(events[3:], "gateway")
    if change == "missing":
        events[4]["checks"].remove(second)
    elif change == "short":
        second["observed"].pop()
    elif change == "unsuccessful":
        second["observed"][0]["ok"] = False
    elif change == "duplicate host":
        second["observed"][0]["node"] = second["expected"]["pings"][0][0] = "hostb"
    else:
        second["observed"][0]["argv"] = ["ping", "peer"]
    report.main([save(tmp_path, [initial(events), *events]), "--json"])
    rows = json.loads(capsys.readouterr().out)["attempts"]
    assert rows[0]["passed"] and not rows[1]["passed"]
    assert "gateway" in " ".join(rows[1]["failures"])


def test_require_complete_keeps_exclusions(tmp_path, capsys):
    events = full_cycle()
    events.insert(0, initial(events))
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


def test_failed_and_aborted_deployments_stay_visible_beside_complete_trials(tmp_path, capsys):
    events = full_cycle()
    failure = {"command": "verify", "passed": False, "error": "timeout", "checks": []}
    full = save(tmp_path / "full", [failure, *events])
    baseline = save(tmp_path / "baseline", [dict(failure, error=None, checks=[{"id": "irb.vni", "passed": False}])])
    empty = save(tmp_path / "empty", [{"command": "verify", "passed": True, "checks": events[0]["checks"]}])
    args = [full, baseline, empty, baseline, "--require-complete"]
    assert report.main([*args, "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert not result["complete"]
    assert len(result["attempts"]) == 27
    assert all(row["passed"] for row in result["attempts"])
    assert result["run_issues"] == {
        "baseline": ["verify 1 failed (irb.vni)", "no fault attempts"],
        "empty": ["no fault attempts"],
        "full": ["verify 1 failed (timeout)"],
    }
    assert report.main(args) == 1
    text = capsys.readouterr().out
    assert "verify 1 failed (timeout)" in text and "irb.vni" in text and "no fault attempts" in text


def test_contradictory_standalone_checks_cannot_certify_a_complete_batch(tmp_path, capsys):
    events = full_cycle()
    good = initial(events)
    verifies = [good, dict(good, passed=None), dict(good, checks=[]), dict(good, error="interrupted"),
                dict(good, checks=[{"id": "ce.return", "passed": False}]),
                dict(good, checks=[{"passed": True}]), dict(good, checks=[None])]
    path = save(tmp_path, verifies + events)
    assert report.main([path, "--require-complete", "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert all(row["passed"] for row in result["attempts"])
    assert result["run_issues"][tmp_path.name] == [
        "verify 2 failed (missing pass verdict)",
        "verify 3 failed (no checks)",
        "verify 4 failed (interrupted)",
        "verify 5 failed (ce.return)",
        "verify 6 failed (invalid check)",
        "verify 7 failed (invalid check)",
    ]


def test_deployment_without_results_has_no_invented_attempt(tmp_path, capsys):
    (tmp_path / "run.json").write_text(json.dumps({"lab": report.LAB, "run_id": "aborted"}))
    assert report.main([str(tmp_path), "--require-complete", "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["attempts"] == []
    assert result["run_issues"] == {"aborted": ["missing results.json"]}


def test_missing_control_and_failed_poll_do_not_count(tmp_path, capsys):
    events = trial("b") + trial("a")
    checks = events[1]["checks"]
    checks.remove(next(c for c in checks if c["id"] == "fault.control.repair"))
    check(events[3:], "detect.peer")["passed"] = False
    events[4]["passed"] = False
    report.main([save(tmp_path, events), "--json"])
    result = json.loads(capsys.readouterr().out)
    first, second = result["attempts"]
    assert "peer" not in first["polls_s"]
    assert second["control"]["repair"]["status"] == "no observations"
    assert result["summary"]["spine-down"] == dict(n=0, excluded=2, metrics={})


@pytest.mark.parametrize(("scenario", "name"), [
    ("spine-down", "detect.carrier"), ("vtep-down", "detect.peer"), ("l3rt-mismatch", "detect.route"),
    ("bfd-link", "detect.bfd"), ("mtu-too-small", "outer-df"), ("mtu-too-small", "tc.cleanup"),
    *[("mac-move", key) for key in ("path-confirmation", "capture", "inject", "restore", "state.before",
                                  "state.during", "state.after", "config.before", "config.restored",
                                  "paths.probe", "paths.control", "control.clock", "probe.baseline",
                                  "control.fault", "probe.repair")],
])
def test_strict_rejects_missing_evidence(tmp_path, capsys, scenario, name):
    events = trial("broken", scenario)
    events[1]["checks"].remove(check(events, name))
    events.extend(event for s in CORE_CONVERGENCE for i in range(3) for event in trial(f"{s}{i}", s))
    assert report.main([save(tmp_path, events), "--require-complete", "--json"]) == 1
    row = next(r for r in json.loads(capsys.readouterr().out)["attempts"] if r["attempt"] == "broken")
    assert not row["passed"] and name in " ".join(row["failures"])


@pytest.mark.parametrize(("name", "section", "change"), [
    ("path-confirmation", "observed", {"spine": "spine2"}),
    ("path-confirmation", "expected", {"spine": "spine2"}),
    ("detect.route", "observed", {"after_s": 16}),
    ("state.after", "observed", {"after_s": 31}),
    ("state.before", "observed", {"after_s": None}),
    ("detect.route", "observed", {"after_s": None}),
    ("control.clock", "observed", {"marks_s": {}}),
    ("paths.probe", "observed", {"sequences": 1}),
    ("paths.control", "observed", {"sequences": 81}),
    ("probe.baseline", "observed", {"tail_streak": 0}),
    ("control.fault", "observed", {"replied": 0}),
    ("control.fault", "observed", {"estimated_sends": 1}),
    ("control.repair", "observed", {"duplicates": 1}),
    ("control.repair", "observed", {"lost": 1, "replied": 29, "tail_streak": 29,
                                     "gap_seqs": [51, 51], "last_ok_before_gap": {"seq": 50},
                                     "recovered": {"seq": 52}, "recovery_s": 0.11}),
    ("probe.fault", "observed", {"dark": {}}),
    ("probe.fault", "observed", {"dark": {"probes": 20, "replied": 1, "lost": 19}}),
    ("probe.fault", "observed", {"dark": {"probes": 20, "replied": 0, "lost": 20, "late_before_repair": 1}}),
    ("probe.fault", "observed", {"dark": {"probes": 31, "replied": 0, "lost": 31}}),
    ("probe.repair", "observed", {"tail_streak": 2}),
    ("control.fault", "observed", {"tail_streak": 1}),
    ("probe.repair", "expected", {"streak": None}),
    ("probe.repair", "expected", {"outcome": "recover"}),
    ("probe.fault", "observed", {"marks_s": {"inject": 3}}),
    ("probe.baseline", "observed", {"probes": 0}),
    ("probe.repair", "observed", {"lost": None}),
    ("probe.repair", "expected", {"recovery_bound_s": None}),
    ("probe.repair", "observed", {"recovery_s": 61}),
    ("probe.repair", "observed", {"recovered": None}),
    ("probe.repair", "observed", {"recovered": {"seq": 53}}),
    ("probe.fault", "observed", {"last_ok_before_gap": {"seq": 18}}),
    ("probe.repair", "observed", {"gap_seqs": None, "recovered": None, "recovery_s": None}),
])
def test_invalid_measurements_excluded(tmp_path, capsys, name, section, change):
    events = trial("1", "type5-withdraw")
    check(events, name)[section].update(change)
    report.main([save(tmp_path, events), "--json"])
    result = json.loads(capsys.readouterr().out)
    assert not result["attempts"][0]["passed"]
    assert result["summary"]["type5-withdraw"] == dict(n=0, excluded=1, metrics={})


def test_conflicting_checks_and_missing_verification(tmp_path, capsys):
    duplicate, invalid, empty = trial("1"), trial("2"), trial("3")
    confirmation = check(duplicate, "path-confirmation")
    duplicate[1]["checks"].insert(0, dict(confirmation, observed={"spine": "spine2"}))
    check(invalid, "path-selection")["observed"]["spine"] = "spine3"
    confirmation = check(invalid, "path-confirmation")
    confirmation["observed"]["spine"] = confirmation["expected"]["spine"] = "spine3"
    empty[2]["checks"] = []
    report.main([save(tmp_path, duplicate + invalid + empty), "--json"])
    assert json.loads(capsys.readouterr().out)["summary"]["spine-down"]["excluded"] == 3


def test_preserves_runner_timeout_and_missing_capture(tmp_path, capsys):
    late, missing = trial("1"), trial("2")
    key = "fault.probe.repair.timeout"
    late[1]["checks"].append({"id": key, "passed": False, "observed": "TimeoutError"})
    check(missing, "capture").pop("observed")
    report.main([save(tmp_path, late + missing), "--json"])
    result = json.loads(capsys.readouterr().out)
    assert result["summary"]["spine-down"]["excluded"] == 2
    assert key in " ".join(result["attempts"][0]["failures"])
