import json
from types import SimpleNamespace

import pytest

from scripts import convergence_state as state, fault, render


@pytest.fixture
def lab(tmp_path, monkeypatch):
    m = render.render("07-failure-convergence", "state", tmp_path / "render")
    run = SimpleNamespace(manifest=m, path=tmp_path / "evidence", exec=None)
    clock = SimpleNamespace(now=10.0)
    clock.monotonic = lambda: clock.now
    clock.sleep = lambda seconds: setattr(clock, "now", clock.now + seconds)
    monkeypatch.setattr(state, "time", clock)
    case = fault.FaultRun(run, "mac-move")
    case.origin = case.since = clock.now
    return case


def test_poll_preserves_individual_command_replies_and_last_timing(lab):
    replies = iter([RuntimeError("no reply"), "[]", '{"good":1}', '{"good":true}'])

    def query(node, *args, timeout):
        state.time.sleep(0.03)
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply

    lab.run.exec = query
    view = state.poll(lab, "fault.state.during", lambda s: ({"good": True}, s.vtysh("leaf1", "show test json")),
                      since=10.0, timeout=2.0)
    assert view["good"] is True
    check, = lab.checks
    assert check["passed"] and check["observed"]["attempts"] == 4
    assert "previous_mismatch" not in check["observed"]
    assert check["observed"]["after_s"] == pytest.approx(0.72)
    assert check["observed"]["first_at_s"] == pytest.approx(0.03)
    history = json.loads((lab.run.path / check["evidence"]).read_text())
    assert [sample["passed"] for sample in history] == [False, False, False, True]
    assert "no reply" in history[0]["error"]
    assert "list" in history[1]["error"]
    for attempt, raw in zip(history, ["no reply\n", "[]", '{"good":1}', '{"good":true}'], strict=True):
        cmd, = attempt["commands"]
        assert cmd["argv"] == ["vtysh", "-c", "show test json"]
        assert cmd["node"] == "leaf1" and cmd["end_s"] >= cmd["start_s"]
        assert (lab.run.path / cmd["file"]).read_text() == raw
    assert json.loads((lab.run.path / check["observed"]["value"]["view"]).read_text()) == view


def test_deadline_error_keeps_latest_completed_mismatch(lab):
    replies = iter(['{"fdb":true}', '{"routes":true}'])

    def query(node, *args, timeout):
        if reply := next(replies, None):
            return reply
        raise TimeoutError("read timed out")

    lab.run.exec = query
    assert state.poll(lab, "fault.state.before",
                      lambda s: ({"routes": True, "fdb": True}, s.vtysh("leaf1", "show test json")),
                      since=10.0, timeout=0.75) is None
    check, = lab.checks
    result = check["observed"]
    assert not check["passed"] and result["attempts"] == 4
    assert "read timed out" in result["value"]["error"]
    previous = result["previous_mismatch"]
    assert previous["attempt"] == 2 and previous["mismatch"] == ["fdb"]
    assert json.loads((lab.run.path / previous["view"]).read_text()) == {"routes": True}
    assert json.loads((lab.run.path / previous["expected"]).read_text()) == {"routes": True, "fdb": True}


@pytest.mark.parametrize("timeout", [state.STATE_TIMEOUT_S, fault.EVPN_WITHDRAW_DEADLINE_S])
def test_saved_timeout_stays_exact_across_a_monotonic_clock_power_of_two(lab, timeout):
    start = state.time.now = lab.origin = 2047.145972253
    assert (start + timeout) - start != timeout
    lab.run.exec = lambda *args, **kwargs: '{"ok":true}'
    assert state.poll(lab, "fault.state.before", lambda s: ({"ok": True}, s.vtysh("leaf1", "show test json")),
                      since=start, timeout=timeout)
    check, = lab.checks
    assert check["expected"]["deadline_s"] == timeout


def test_a_late_positive_sample_does_not_extend_the_deadline(lab):
    def slow(node, *args, timeout):
        assert 0 < timeout <= 0.5
        state.time.sleep(0.51)
        return '{"ok":true}'

    lab.run.exec = slow
    assert state.poll(lab, "fault.state.after", lambda s: ({"ok": True}, s.vtysh("leaf1", "show test json")),
                      since=10.0, timeout=0.5) is None
    check, = lab.checks
    assert not check["passed"] and check["observed"]["attempts"] == 1
    assert check["observed"]["after_s"] > check["expected"]["deadline_s"]


def test_record_a_failed_prune_and_never_retry_the_mutation(lab):
    attempts = []
    lab.run.exec = lambda *a, **kw: '{"ok":false}'

    def prune(expected, observed):
        attempts.append(observed)
        return ("leaf2", ("bridge", "fdb", "del"))

    def execute(node, argv, **kwargs):
        raise RuntimeError("cannot delete")

    lab.act = execute
    assert state.poll(lab, "fault.state.after", lambda s: ({"ok": True}, s.vtysh("leaf2", "show test json")),
                      since=10.0, timeout=1.0, repair=prune) is None
    assert attempts == [{"ok": False}]
    assert "cannot delete" in json.dumps(lab.checks)


@pytest.mark.parametrize("drift", ["", "leaf1", "spine2", "ce1", "border1", "unreadable"])
def test_all_six_router_configurations_must_match_raw_bytes(lab, drift):
    def show(node, *argv, timeout=10):
        assert argv == ("vtysh", "-c", "show running-config")
        if restored and drift == "unreadable" and node == "leaf2":
            raise RuntimeError("read failed")
        return f"hostname {node}\nrouter bgp 65000\nend" + ("" if restored and drift == node else "\n")

    restored = False
    lab.run.exec = show
    assert state.configs(lab, "before")
    restored = True
    assert state.configs(lab, "restored") is (drift == "")
    for check in lab.checks:
        paths = check["evidence"].split()
        assert len(paths) == 6 and all((lab.run.path / p).is_file() for p in paths)
    if drift == "unreadable":
        assert "read failed" in json.dumps(lab.checks)


def test_no_empty_baseline_or_cross_router_replies(lab):
    lab.run.exec = lambda *a, **kw: "hostname leaf1\nrouter bgp 65000\nend\n"
    assert not state.configs(lab, "before")


def test_route_detection_does_not_wait_for_an_unrelated_slow_peer(lab):
    reads = []

    def query(node, *argv, timeout):
        goal = argv[-1]
        reads.append(goal)
        return json.dumps({"down": goal == "route" or reads.count(goal) == 3})

    lab.run.exec = query
    checks = {goal: (lambda s, name=goal: ({"down": True}, s.vtysh("leaf1", name))) for goal in ("peer", "route")}
    result = state.poll_many(lab, checks, since=10.0, timeout=1.0)
    assert reads == ["peer", "route", "peer", "peer"]
    assert result == {"peer": {"down": True}, "route": {"down": True}}
    durations = {c["id"]: c["observed"]["after_s"] for c in lab.checks}
    assert durations["route"] < durations["peer"]
