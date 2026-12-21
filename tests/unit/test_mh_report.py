import json
import shutil
import tarfile

import pytest

from scripts import mh_report as report
from scripts.lab import digest, input_files
from scripts.runtime import MH_FAULTS
from tests.unit.mh_samples import FIXTURES, LAB
from tests.unit.mh_samples import manifest as render_manifest

WINDOWS = ("baseline", "fault", "repair")


@pytest.fixture(scope="module")
def archives(tmp_path_factory):
    root = tmp_path_factory.mktemp("archives")
    for name in ("trials", "native"):
        with tarfile.open(FIXTURES / f"{name}.tar.xz") as archive:
            archive.extractall(root / name, filter="data")
    return root


def read(path):
    return json.loads(path.read_bytes())


def save(path, obj):
    path.write_text(json.dumps(obj))


def deploy(run, evidence, dataplane="linux-assist"):
    render_manifest(run, run.name, dataplane)
    inputs = input_files(run)
    save(run / "run.json", {"lab": LAB, "run_id": run.name, "inputs": inputs, "input_hash": digest(inputs)})
    shutil.copytree(evidence, run, dirs_exist_ok=True)
    return run


def step(scenario, phase, checks, **fields):
    return {"command": "fault", "scenario": scenario, "attempt": scenario, "phase": phase,
            "passed": True, "error": None, "checks": checks, **fields}


def recorded(run):
    [pre] = (run / "verify").iterdir()
    events = [step("member1-down", "pre", read(pre / "checks.json"))]
    for scenario in MH_FAULTS:
        [folder] = (run / "faults" / scenario).iterdir()
        events.append(step(scenario, "inject", read(folder / "checks.json")))
    return events


@pytest.fixture
def complete(tmp_path):
    run = tmp_path / "mhda66c086"
    with tarfile.open(FIXTURES / "report.tar.xz") as archive:
        archive.extractall(run, filter="data")
    return run


def test_complete_recording_satisfies_strict_report_and_preserves_measurements(complete, capsys):
    code, out, rows = judge(capsys, str(complete), "--strict", "--repetitions", "1")
    assert code == 0 and out["complete"] and not out["incomplete"]
    assert all(row["counted"] and all(row["restoration"].values()) for row in rows.values())
    for scenario, group in out["summary"].items():
        assert (group["n"], group["excluded"]) == (1, 0)
        for flow in ("probe", "control"):
            for window in ("fault", "repair"):
                observed = rows[scenario][flow][window]
                key = f"{flow}.{window}.lost"
                assert group["metrics"][key] == dict(n=1, median=observed["lost"], min=observed["lost"], max=observed["lost"])
    assert report.main([str(complete), "--strict", "--repetitions", "1"]) == 0
    assert "Complete. Every scenario has at least 1 counted pass and" in capsys.readouterr().out


@pytest.fixture
def zebra(tmp_path):
    with tarfile.open(FIXTURES / "zebra-report.tar.xz") as archive:
        archive.extractall(tmp_path, filter="data")
    return tmp_path


def test_native_report_requires_zebra_and_observed_peer_filters(zebra, capsys):
    args = (str(zebra), "--strict", "--repetitions", "1")
    code, out, rows = judge(capsys, *args)
    assert code == 0 and out["complete"] and out["dataplane"] == "native"
    [metadata] = (zebra / "collect").glob("*/metadata.json")
    stack = out["runs"][0]["stack"]
    assert stack["leaf_image_id"] == read(metadata)["nodes"]["leaf1"]["image_id"]
    assert stack["kernel"] == read(metadata)["host"]["kernel"]
    assert stack["source"] == "collect"
    assert set(rows) == set(MH_FAULTS)
    assert all(row["counted"] and all(row["restoration"].values()) for row in rows.values())
    assert all(group["n"] == 1 for group in out["summary"].values())
    baseline = sorted((zebra / "verify").iterdir())[0]
    [path] = (baseline / "leaf1/mh.forwarding").glob("tc-*-egress.json")
    filters = read(path)
    filters[1]["options"]["keys"]["l2_miss"] = 1
    save(path, filters)
    code, out, _ = judge(capsys, *args, "--dataplane", "native")
    assert code == 1 and not out["complete"]
    assert "verify 1 failed" in out["incomplete"][0]


def test_native_report_before_collect_uses_the_preflight_image(zebra, capsys):
    shutil.rmtree(zebra / "collect")
    code, result, _ = judge(capsys, str(zebra), "--strict", "--repetitions", "1")
    assert code == 0
    assert result["runs"][0]["stack"]["source"] == "preflight"


@pytest.mark.parametrize("damage", ["metadata", "outputs", "command"])
def test_partial_collection_cannot_pass_as_an_older_native_recording(zebra, capsys, damage):
    [snapshot] = (zebra / "collect").iterdir()
    index = [{"file": f"{node}/zebra-dplane.txt", "returncode": 0} for node in ("leaf1", "leaf2", "leaf3")]
    if damage == "metadata":
        (snapshot / "metadata.json").unlink()
    if damage == "command":
        index[1]["returncode"] = 1
        for row in index:
            (snapshot / row["file"]).parent.mkdir(exist_ok=True)
            (snapshot / row["file"]).write_text(
                "EVPN MAC updates: 2\nEVPN MAC errors: 0\nBridge port updates: 1\nBridge port errors: 0\n"
            )
    save(snapshot / "index.json", index)
    code, result, rows = judge(capsys, str(zebra), "--strict", "--repetitions", "1")
    assert code == 1 and "native stack" in result["incomplete"][0]
    assert all(not row["counted"] for row in rows.values())


@pytest.fixture
def dual(zebra):
    current = zebra / "dual"
    with tarfile.open(FIXTURES / "zebra-dual.tar.xz") as archive:
        archive.extractall(current, filter="data")
    return current


def test_two_source_report_checks_each_direction_and_separates_prior_builds(zebra, dual, capsys):
    code, out, rows = judge(capsys, str(dual), "--strict", "--repetitions", "1")
    assert code == 0 and out["complete"]
    for trial in rows.values():
        for direction in ("requests", "replies"):
            for flow, member in (("probe", "eth1"), ("control", "eth2")):
                baseline = trial[flow]["baseline"]
                assert baseline[direction] == {member: baseline["probes"]}
    code, out, _ = judge(capsys, str(zebra), str(dual), "--strict", "--repetitions", "2")
    assert code == 1 and "leaf_image_id" in out["incomplete"][0] and "multihoming" in out["incomplete"][0]
    assert len(out["attempts"]) == 6 and all(row["passed"] and not row["counted"] for row in out["attempts"])
    assert all(group == {"n": 0, "excluded": 2, "metrics": {}} for group in out["summary"].values())


def assert_no_native_trials(run, capsys):
    code, result, rows = judge(capsys, str(run), "--strict", "--repetitions", "1")
    assert code == 1 and "native stack" in result["incomplete"][0]
    assert len(rows) == 3 and not any(row["counted"] for row in rows.values())


@pytest.mark.parametrize("stamp", [
    "2026-12-19T17:11:26+00:00",
    "2026-12-19T17:13:15+00:00",
    "2026-12-19T18:13:15+01:00",
    "2026-12-19T17:13:17",
    "unknown",
    None,
])
def test_queue_snapshot_must_cover_the_last_post_check(dual, capsys, stamp):
    [file] = (dual / "collect").glob("*/metadata.json")
    metadata = read(file)
    if stamp is None:
        del metadata["collected_at"]
    else:
        metadata["collected_at"] = stamp
    save(file, metadata)
    assert_no_native_trials(dual, capsys)


def test_queue_snapshot_needs_a_dated_post_check(dual, capsys):
    results = dual / "results.json"
    data = read(results)
    del data["events"][-1]["finished_at"]
    save(results, data)
    assert_no_native_trials(dual, capsys)


@pytest.mark.parametrize("running", [False, True])
def test_only_a_running_snapshot_can_cover_the_final_second(dual, capsys, running):
    [snapshot] = (dual / "collect").iterdir()
    fresh = shutil.copytree(snapshot, snapshot.with_name("another"))
    file = snapshot / "metadata.json"
    save(file, {**read(file), "collected_at": "2026-12-19T17:13:15+00:00"})
    file = fresh / "metadata.json"
    save(file, {**read(file), "collected_at": "2026-12-19T12:13:16-05:00",
                "not_running": [] if running else ["spine1"]})
    if running:
        code, result, _ = judge(capsys, str(dual), "--strict", "--repetitions", "1")
        assert code == 0 and result["complete"]
    else:
        assert_no_native_trials(dual, capsys)


@pytest.mark.parametrize("damage", ["missing", "misdirected", "duplicate"])
def test_router_queue_commands_must_cover_every_router_once(dual, capsys, damage):
    [snapshot] = (dual / "collect").iterdir()
    index = read(snapshot / "index.json")
    [command] = [c for c in index if c["file"] == "spine1/work-queues.txt"]
    if damage == "missing":
        index.remove(command)
        (snapshot / command["file"]).unlink()
    elif damage == "misdirected":
        command["argv"][2] = command["argv"][2].replace("spine1", "leaf1")
    else:
        index.append(command)
    save(snapshot / "index.json", index)
    assert_no_native_trials(dual, capsys)


@pytest.mark.parametrize("damage", ["absent", "stopped", "stock"])
def test_queue_profile_requires_a_running_collection_with_the_patched_spines(dual, capsys, damage):
    [snapshot] = (dual / "collect").iterdir()
    if damage == "absent":
        shutil.rmtree(snapshot)
    else:
        metadata = read(snapshot / "metadata.json")
        if damage == "stopped":
            metadata["not_running"] = ["spine1"]
        else:
            preflight = read(dual / "preflight.json")
            metadata["nodes"]["spine1"]["image_id"] = check(preflight, "preflight.image.FRR_IMAGE")["observed"]
            metadata["nodes"]["spine1"]["image"] = preflight["pins"]["FRR_IMAGE"]
        save(snapshot / "metadata.json", metadata)
    assert_no_native_trials(dual, capsys)


def test_unchanged_pin_cannot_hide_a_default_bgp_hold(dual, capsys):
    [path] = (dual / "collect").glob("*/spine1/work-queues.txt")
    rows = path.read_text().splitlines()
    [row] = [line for line in rows if "process_queue" in line]
    cells = row.split()
    cells[1] = "50"
    rows[rows.index(row)] = " ".join(cells)
    path.write_text("\n".join(rows))
    assert_no_native_trials(dual, capsys)


@pytest.mark.parametrize("change", ["stock", "kernel", "run", "deployment", "current"])
def test_native_report_excludes_inconsistent_build_evidence(zebra, capsys, change):
    [path] = (zebra / "collect").glob("*/metadata.json")
    data = read(path)
    if change == "stock":
        data["nodes"]["leaf2"]["image_id"] = data["nodes"]["spine1"]["image_id"]
    elif change == "kernel":
        data["host"]["kernel"] = "another kernel"
    elif change == "run":
        data["run_id"] = "another"
    elif change == "current":
        data["input_hash_now"] = "another"
    else:
        data["input_hash"] = "another"
    save(path, data)
    code, out, rows = judge(capsys, str(zebra), "--strict", "--repetitions", "1")
    assert code == 1 and "native stack" in out["incomplete"][0]
    assert len(rows) == 3 and not any(row["counted"] for row in rows.values())
    assert all(not group["metrics"] for group in out["summary"].values())


def test_native_preflight_cannot_claim_the_stock_image_as_the_leaf_build(zebra, capsys):
    shutil.rmtree(zebra / "collect")
    path = zebra / "preflight.json"
    data = read(path)
    check(data, "preflight.image.FRR_MH_IMAGE")["observed"] = check(data, "preflight.image.FRR_IMAGE")["observed"]
    save(path, data)
    code, out, _ = judge(capsys, str(zebra), "--strict", "--repetitions", "1")
    assert code == 1 and "native stack" in out["incomplete"][0]
    assert all(group["n"] == 0 for group in out["summary"].values())


@pytest.mark.parametrize("phase", ["pre", "post"])
def test_a_complete_trial_loses_its_count_without_either_verification(complete, capsys, phase):
    doc = read(complete / "results.json")
    doc["events"] = [e for e in doc["events"] if not (e["scenario"] == "member1-down" and e["phase"] == phase)]
    save(complete / "results.json", doc)
    code, out, rows = judge(capsys, str(complete), "--strict", "--repetitions", "1")
    assert code == 1 and not out["complete"]
    assert not rows["member1-down"]["counted"] and f"{phase} missing" in rows["member1-down"]["failures"]
    assert rows["member2-down"]["counted"] and rows["df-preference"]["counted"]


def publish(run, events):
    save(run / "results.json", {"lab": LAB, "run_id": run.name, "name": f"efl-m6-{run.name}", "events": events})
    return str(run)


def judge(capsys, *args):
    code = report.main([*args, "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    return code, out, {row["scenario"]: row for row in out["attempts"]}


def check(event, name):
    return next(c for c in event["checks"] if c["id"] == name)


@pytest.fixture
def assisted(tmp_path, archives):
    return deploy(tmp_path / "assist1", archives / "trials")


def test_replayed_injection_reports_loss_recovery_polls_and_members(assisted, capsys):
    code, out, rows = judge(capsys, publish(assisted, recorded(assisted)))
    assert code == 0
    assert (out["status"], out["dataplane"], out["repetitions"]) == ("experimental", "linux-assist", 3)
    row = rows["member1-down"]
    assert row["phases"] == {"pre": "pass", "inject": "pass", "post": "missing"}
    assert row["members"] == {"probe": "eth1", "control": "eth2"}
    probe, control = row["probe"], row["control"]
    assert [probe[w]["probes"] for w in WINDOWS] == [29, 38, 45]
    assert [probe[w]["lost"] for w in WINDOWS] == [0, 1, 24]
    assert [control[w]["lost"] for w in WINDOWS] == [0, 2, 23]
    assert (probe["fault"]["status"], probe["repair"]["status"]) == ("recovered", "recovered")
    assert probe["fault"]["recovery_s"] == pytest.approx(0.2077, abs=1e-4) and probe["fault"]["bound_s"] == 3.0
    assert probe["repair"]["recovery_s"] == pytest.approx(2.6578, abs=1e-4)
    assert control["repair"]["recovery_s"] == pytest.approx(2.6105, abs=1e-4)
    assert probe["baseline"]["requests"] == probe["baseline"]["replies"] == {"eth1": 29}
    assert probe["fault"]["requests"] == probe["fault"]["replies"] == {"eth2": 37, "none": 1}
    assert probe["repair"]["requests"] == {"eth1": 42, "eth2": 1, "none": 2}
    assert probe["repair"]["replies"] == {"eth1": 20, "eth2": 1, "none": 24}
    assert (control["baseline"]["requests"], control["baseline"]["replies"]) == ({"eth1": 28}, {"eth2": 28})
    assert row["poll_number"] == {"carrier": 1, "ead": 2, "group": 2, "state": 1, "restored": 12}
    assert row["polls_s"] == pytest.approx(
        {"carrier": 0.0563, "ead": 0.4271, "group": 0.5166, "state": 1.3628, "restored": 3.7617}, abs=1e-4)

    handoff = rows["df-preference"]
    assert handoff["poll_number"] == {"df": 2, "state": 1, "restored": 1}
    assert handoff["polls_s"]["df"] == pytest.approx(0.3798, abs=1e-4)
    assert all(handoff[flow][w]["lost"] == 0 for flow in ("probe", "control") for w in WINDOWS)
    assert handoff["control"]["fault"]["replies"] == {"eth2": 37}


def test_attempt_without_its_verifications_is_reported_and_not_counted(assisted, capsys):
    path = publish(assisted, recorded(assisted))
    code, out, rows = judge(capsys, path, "--strict")
    assert code == 1 and out["complete"] is False
    assert rows["member1-down"]["failures"] == ["post missing"]
    assert rows["member1-down"]["restoration"] == {"undo": True, "state": True, "config": True, "post": False}
    assert rows["member2-down"]["phases"] == {"pre": "missing", "inject": "pass", "post": "missing"}
    assert rows["member2-down"]["failures"] == ["pre missing", "post missing"]
    assert not any(row["passed"] or row["counted"] for row in rows.values())
    assert out["summary"] == {name: {"n": 0, "excluded": 1, "metrics": {}} for name in MH_FAULTS}
    assert "assist1 member2-down member2-down: pre missing; post missing" in out["incomplete"]
    assert "member2-down: 0 of 3 required passes" in out["incomplete"]

    assert report.main([path, "--strict"]) == 1
    text = capsys.readouterr().out
    for value in ("Experimental", "linux-assist", "Incomplete", "post missing", "pass / pass / missing",
                  "1/38 lost", "0.2077 / 3 s", "#68 → #93", "eth1 20, eth2 1, — 24", "0.4271 s on poll 2"):
        assert value in text, value
    note = "has no timed probe. The times then cover reply-side failover only."
    assert note in out["coverage"] and "each member separately" in out["coverage"]
    assert text.index("| ID | carrier |") < text.index(out["coverage"]) < text.index("| ID | Flow |")


@pytest.mark.parametrize("scope", ["recorded value", "consistent summary"])
def test_edited_recovery_fails_the_capture_replay(assisted, capsys, scope):
    events = recorded(assisted)
    seen = check(events[1], "fault.probe.fault")["observed"]
    seen["recovery_s"] = 0.107
    if scope == "consistent summary":
        seen["recovered"] = {"seq": 31, "sent_s": 3.043, "reply_s": 3.043}
        [folder] = (assisted / "faults/member1-down").iterdir()
        stream = read(folder / "probe.json")
        stream["result"]["fault"][2].update(recovery_s=0.107, recovered=seen["recovered"])
        save(folder / "probe.json", stream)
        save(folder / "checks.json", events[1]["checks"])
    _, out, rows = judge(capsys, publish(assisted, events))
    row = rows["member1-down"]
    assert row["phases"] == {"pre": "pass", "inject": "rejected", "post": "missing"}
    if scope == "consistent summary":
        assert row["probe"]["fault"]["status"] == "recovered"
    assert [f.partition(":")[0] for f in row["failures"]] == ["inject replay rejected", "post missing"]
    assert rows["member2-down"]["failures"] == ["pre missing", "post missing"]


@pytest.mark.parametrize("order", ["inject pre", "pre post inject", "pre other inject"])
def test_attempt_events_must_be_consecutive_and_in_order(assisted, capsys, order):
    pre, inject, other, _ = recorded(assisted)
    late = step("member1-down", "post", [], passed=False, error="RuntimeError: no reply")
    events = {"pre": pre, "inject": inject, "post": late, "other": other}
    _, _, rows = judge(capsys, publish(assisted, [events[name] for name in order.split()]))
    assert "events are not consecutive and in order in results.json" in rows["member1-down"]["failures"]
    assert rows["member1-down"]["phases"]["inject"] == "pass" and not rows["member1-down"]["counted"]


def test_recorded_failures_stay_in_the_report(assisted, capsys):
    pre, cut, _, handoff = recorded(assisted)
    checks = [dict(c, passed=c["id"] != "mh.control") for c in pre["checks"]]
    reason = "RuntimeError: baseline verification failed, so the fault was not injected"
    check(handoff, "fault.control.repair")["passed"] = False
    handoff["passed"] = False
    path = publish(assisted, [
        step("member2-down", "pre", checks, passed=False),
        step("member2-down", "inject", [], passed=False, error=reason),
        cut, handoff,
    ])
    code, out, rows = judge(capsys, path, "--strict")
    assert code == 1
    assert rows["member2-down"]["phases"] == {"pre": "fail", "inject": "fail", "post": "missing"}
    assert rows["member2-down"]["failures"] == ["pre failed (mh.control)", f"inject failed ({reason})", "post missing"]
    assert rows["member2-down"]["probe"]["fault"]["status"] == "no observations"
    assert rows["df-preference"]["failures"] == ["pre missing", "inject failed (fault.control.repair)", "post missing"]
    assert rows["df-preference"]["control"]["repair"]["probes"] == 21
    assert out["summary"]["member2-down"] == {"n": 0, "excluded": 1, "metrics": {}}

    report.main([path])
    text = capsys.readouterr().out
    assert "mh.control" in text and "not injected" in text and "fault.control.repair" in text


def test_scenario_without_attempts_is_named_as_incomplete(assisted, capsys):
    events = [e for e in recorded(assisted) if e["scenario"] != "df-preference"]
    path = publish(assisted, events)
    code, out, rows = judge(capsys, path, "--strict", "--repetitions", "1")
    assert code == 1 and set(rows) == {"member1-down", "member2-down"}
    assert out["summary"]["df-preference"] == {"n": 0, "excluded": 0, "metrics": {}}
    assert "df-preference: 0 of 1 required passes" in out["incomplete"]
    report.main([path])
    assert "| df-preference | 0 | 3 | 0 |" in capsys.readouterr().out


@pytest.fixture
def stock(tmp_path, archives):
    native = deploy(tmp_path / "native1", archives / "native", "native")
    [folder] = (native / "verify").iterdir()
    failed = {"command": "verify", "phase": "baseline", "passed": False, "error": None,
              "checks": read(folder / "checks.json")}
    return publish(native, [failed])


def test_stock_verify_is_a_control_for_assisted_trials(stock, assisted, capsys):
    paths = [publish(assisted, recorded(assisted)), stock]
    alone = judge(capsys, paths[0])[1]
    _, out, _ = judge(capsys, *paths)
    assert out["incomplete"] == alone["incomplete"] and out["summary"] == alone["summary"]
    assert out["runs"][1] == {
        "run_id": "native1", "dataplane": "native", "attempts": 0, "counted": 0, "issues": [], "stack": None,
        "controls": ["verify 1 failed (l2.svd, mh.forwarding, mh.forwarding, mh.wire)"],
    }
    report.main(paths)
    text = capsys.readouterr().out
    assert text.index("## Attempts") < text.index("## Supporting controls, not counted") < text.index("mh.forwarding")


def test_native_verification_failure_blocks_selected_report(stock, complete, capsys):
    for args in ([stock], [stock, str(complete), "--dataplane", "native"]):
        code, out, rows = judge(capsys, *args, "--strict", "--repetitions", "1")
        assert code == 1 and out["dataplane"] == "native"
        assert out["runs"][0]["controls"] == []
        assert any(reason.startswith("native1: verify 1 failed (l2.svd") for reason in out["incomplete"])
        assert all(row["kind"] == "linux-assist" and not row["counted"] for row in rows.values())
        assert out["summary"] == {name: {"n": 0, "excluded": 0, "metrics": {}} for name in MH_FAULTS}
    report.main([stock])
    assert "Only attempts on the `native` dataplane count" in capsys.readouterr().out


def test_failed_native_experiment_takes_precedence_over_assisted_passes(stock, complete, capsys):
    native = complete.parent / "native1"
    failed = step("member1-down", "pre", [], passed=False, error="baseline failed")
    publish(native, [*read(native / "results.json")["events"], failed])
    args = [str(complete), stock, "--strict", "--repetitions", "1"]
    code, out, rows = judge(capsys, *args)
    assert code == 1 and out["dataplane"] == "native"
    assert out["summary"]["member1-down"] == {"n": 0, "excluded": 1, "metrics": {}}
    assert any("pre failed (baseline failed)" in reason for reason in out["incomplete"])
    code, out, rows = judge(capsys, *args, "--dataplane", "linux-assist")
    assert code == 0 and out["dataplane"] == "linux-assist"
    assert rows["member1-down"]["kind"] == "native"
    assert all((group["n"], group["excluded"]) == (1, 0) for group in out["summary"].values())


def test_assisted_captures_cannot_be_relabelled_native(complete, capsys):
    manifest = read(complete / "manifest.json")
    manifest["multihoming"]["dataplane"] = "native"
    save(complete / "manifest.json", manifest)
    state = read(complete / "run.json")
    state["inputs"] = input_files(complete)
    state["input_hash"] = digest(state["inputs"])
    save(complete / "run.json", state)
    code, out, rows = judge(capsys, str(complete), "--strict", "--repetitions", "1")
    assert code == 1 and out["dataplane"] == "native"
    assert all(row["phases"]["pre"] == "rejected" and not row["counted"] for row in rows.values())
    assert out["summary"] == {name: {"n": 0, "excluded": 1, "metrics": {}} for name in MH_FAULTS}


def test_interrupted_attempt_is_a_control_with_its_cleanup_and_not_a_repetition(assisted, capsys):
    events = recorded(assisted)
    alone = judge(capsys, publish(assisted, events))[1]
    saved = [check(events[2], "fault." + name) for name in ("config.before", "restore", "config.restored")]
    stopped = step("member2-down", "inject", saved, attempt="signal", passed=False, error="interrupted")
    path = publish(assisted, [*events[:2], *events[3:], stopped])
    _, out, _ = judge(capsys, path)
    row = next(r for r in out["attempts"] if r["attempt"] == "signal")
    assert (row["kind"], row["passed"], row["counted"]) == ("interrupted", False, False)
    assert row["failures"] == ["pre missing", "inject failed (interrupted)", "post missing"]
    assert row["restoration"] == {"undo": True, "state": False, "config": True, "post": False}
    assert out["summary"]["member2-down"] == {"n": 0, "excluded": 0, "metrics": {}}
    assert out["incomplete"] == [r for r in alone["incomplete"] if not r.startswith("assist1 member2-down")]
    report.main([path])
    text = capsys.readouterr().out
    assert text.index("## Supporting controls, not counted") < text.index("interrupted control, pre missing")


def test_dataplane_claim_must_match_the_deployed_manifest(tmp_path, archives, capsys):
    run = deploy(tmp_path / "claimed", archives / "trials", "native")
    fabric = read(run / "manifest.json")
    fabric["multihoming"]["dataplane"] = "linux-assist"
    save(run / "manifest.json", fabric)
    code, out, rows = judge(capsys, publish(run, recorded(run)), "--strict")
    issue = "manifest.json differs from the inputs recorded at deployment"
    assert code == 1
    assert out["runs"] == [
        {"run_id": "claimed", "dataplane": None, "attempts": 3, "counted": 0, "issues": [issue], "controls": [], "stack": None}]
    assert "claimed: " + issue in out["incomplete"]
    assert not any(row["counted"] for row in rows.values())


def test_deployment_without_results_has_no_invented_attempt(assisted, capsys):
    code, out, rows = judge(capsys, str(assisted), "--strict")
    assert code == 1 and rows == {}
    assert out["runs"][0]["issues"] == ["missing results.json"]


@pytest.mark.parametrize(("repeat", "refusal"), [
    ("same path", "repeats run assist1"), ("copied directory", "repeats run assist1"),
    ("evidence under a new run", "more than one event, in assist1 and assist2"),
    ("evidence in one run", "more than one event, in assist1 and assist1"),
])
def test_one_trial_cannot_be_reported_twice(tmp_path, archives, assisted, capsys, repeat, refusal):
    events = recorded(assisted)
    paths = [publish(assisted, events)] * 2
    if repeat == "copied directory":
        paths[1] = str(tmp_path / "copy")
        shutil.copytree(assisted, paths[1])
    elif repeat == "evidence under a new run":
        other = deploy(tmp_path / "assist2", archives / "trials")
        paths[1] = publish(other, recorded(other))
    elif repeat == "evidence in one run":
        paths = [publish(assisted, [*events, dict(events[1], attempt="again")])]
    with pytest.raises(SystemExit):
        report.main(paths)
    assert refusal in capsys.readouterr().err


def test_other_labs_are_refused(assisted):
    save(assisted / "results.json", {"lab": "07-failure-convergence", "run_id": "assist1", "events": []})
    with pytest.raises(SystemExit):
        report.main([str(assisted)])
