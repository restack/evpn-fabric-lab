import json

import pytest

from scripts.fault_probe import INTERVAL_S, assess, parse_ping
from scripts.render import render
from tests.integration import lab03
from tests.integration import test_labs as labs
from tests.unit.test_fault_probe import DST, ping_log

CLOCKS = {"probe": 1797557000.1246, "control": 1797557000.1236}
STARTS = {"probe": 4000.0, "control": 4000.0031}
STOPS = {"probe": 12.4716, "control": 12.5016}
LOST = {"probe": range(27, 82), "control": ()}
PHASES = {"inject": 3.0738, "injected": 3.0991, "repair": 8.2829, "repaired": 8.3104}
LAST_SEQ, LAST_SENT_AFTER_STOP_S = 120, 0.0003
L2_SCENARIOS = ("imet-withdraw", "rt-mismatch", "vtep-withdraw")


@pytest.fixture(scope="module")
def manifest(tmp_path_factory):
    return render("02-static-vxlan", "t", tmp_path_factory.mktemp("render"))


def marks():
    shared = {name: STARTS["probe"] + at for name, at in PHASES.items()}
    return {flow: {"start": start, **shared, "stop": start + STOPS[flow], "drift": 1e-06} for flow, start in STARTS.items()}


def record(path, targets, measured, expect=None):
    expect = expect or {flow: outcome for flow, (_, outcome) in targets.items()}
    checks = {}
    for flow, (dst, outcome) in targets.items():
        first_sent = STARTS[flow] + STOPS[flow] + LAST_SENT_AFTER_STOP_S - (LAST_SEQ - 1) * INTERVAL_S
        lost = LOST["probe"] if outcome == "outage" else ()
        log = ping_log(LAST_SEQ, lost=lost, t0=CLOCKS[flow] + first_sent).replace(DST, dst)
        result = assess(parse_ping(log, dst, CLOCKS[flow]), measured[flow], expect[flow])
        timing = {"wall_minus_monotonic_s": CLOCKS[flow], "marks": measured[flow], "expect": expect[flow]}
        (path / f"{flow}.log").write_text(log)
        (path / f"{flow}.json").write_text(
            json.dumps({"log": f"{flow}.log", "exited_early": None, "result": result, "timing": timing})
        )
        for window, (passed, expected, observed) in result.items():
            checks[f"fault.{flow}.{window}"] = {
                "passed": passed, "expected": {**expected, "ping_exit_before_stop": None},
                "observed": {**observed, "ping_exit_before_stop": None}, "evidence": f"{flow}.json",
            }
    return checks


def test_each_stream_replays_from_its_own_clock_and_exact_marks(tmp_path, manifest):
    checks = record(tmp_path, labs.targets(manifest), marks())
    labs.replay_streams(tmp_path, checks, labs.targets(manifest))
    assert all(check["passed"] for check in checks.values())


def stop_to_ms(stream):
    at = stream["timing"]["marks"]
    at["stop"] = at["start"] + round(at["stop"] - at["start"], 3)


def clock_to_ms(stream):
    stream["timing"]["wall_minus_monotonic_s"] = round(stream["timing"]["wall_minus_monotonic_s"], 3)


def other_stream_clock(stream):
    own = stream["timing"]["wall_minus_monotonic_s"]
    stream["timing"]["wall_minus_monotonic_s"] = next(clock for clock in CLOCKS.values() if clock != own)


def last_reply_counted(stream):
    repair = stream["result"]["repair"][2]
    repair.update({key: repair[key] + 1 for key in ("probes", "replied", "tail_streak")})


def early_exit_hidden(stream):
    stream["exited_early"] = 2


@pytest.mark.parametrize("flow", list(labs.STREAMS))
@pytest.mark.parametrize("tamper", [stop_to_ms, clock_to_ms, other_stream_clock, last_reply_counted, early_exit_hidden])
def test_rounded_misclocked_or_rewritten_stream_evidence_fails(tmp_path, manifest, flow, tamper):
    checks = record(tmp_path, labs.targets(manifest), marks())
    saved = tmp_path / f"{flow}.json"
    stream = json.loads(saved.read_text())
    tamper(stream)
    saved.write_text(json.dumps(stream))
    with pytest.raises(AssertionError):
        labs.replay_streams(tmp_path, checks, labs.targets(manifest))


@pytest.mark.parametrize("flow", list(labs.STREAMS))
def test_a_cli_check_that_differs_from_the_replay_fails(tmp_path, manifest, flow):
    checks = record(tmp_path, labs.targets(manifest), marks())
    checks[f"fault.{flow}.repair"]["observed"]["replied"] += 1
    with pytest.raises(AssertionError):
        labs.replay_streams(tmp_path, checks, labs.targets(manifest))


def own_repair(at):
    at["control"]["repair"] += 0.0002


def no_repaired(at):
    del at["control"]["repaired"]


@pytest.mark.parametrize("diverge", [own_repair, no_repaired])
def test_streams_replayed_with_different_phases_fail(tmp_path, manifest, diverge):
    measured = marks()
    diverge(measured)
    checks = record(tmp_path, labs.targets(manifest), measured)
    with pytest.raises(AssertionError):
        labs.replay_streams(tmp_path, checks, labs.targets(manifest))


@pytest.mark.parametrize("expect", [{"probe": "uninterrupted", "control": "uninterrupted"}, {"probe": "outage", "control": "recover"}])
def test_a_stream_judged_by_another_outcome_fails(tmp_path, manifest, expect):
    checks = record(tmp_path, labs.targets(manifest), marks(), expect)
    with pytest.raises(AssertionError):
        labs.replay_streams(tmp_path, checks, labs.targets(manifest))


@pytest.fixture(scope="module")
def evpn_manifest(tmp_path_factory):
    return render(lab03.LAB, "t", tmp_path_factory.mktemp("render"))


@pytest.mark.parametrize("scenario", L2_SCENARIOS)
def test_lab03_streams_replay_against_their_own_control_and_outcome(tmp_path, evpn_manifest, scenario):
    targets = labs.targets(evpn_manifest, lab03.streams(scenario))
    checks = record(tmp_path, targets, marks())
    labs.replay_streams(tmp_path, checks, targets)
    for other in set(L2_SCENARIOS) - {scenario}:
        with pytest.raises(AssertionError):
            labs.replay_streams(tmp_path, checks, labs.targets(evpn_manifest, lab03.streams(other)))
