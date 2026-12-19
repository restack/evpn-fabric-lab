import json
from types import SimpleNamespace

import pytest

from scripts import fault, fault_convergence as runner, render, runtime


@pytest.fixture
def trial(tmp_path, monkeypatch):
    manifest = render.render("07-failure-convergence", "trial", tmp_path / "render")
    seen = []
    run = SimpleNamespace(manifest=manifest, path=tmp_path / "evidence", seen=seen, streams=[],
                          fail="", during=None, change_error=None, before=True, fail_restore=False)

    def execute(node, *cmd, **kwargs):
        seen.append((node, *cmd))
        if cmd[0] == "ping" and node == getattr(run, "unreachable", None):
            raise RuntimeError("gateway unreachable")
        if cmd == ("vtysh", "-c", "show running-config"):
            return f"hostname {node}\nrouter bgp 65100\nend\n"
        if cmd[-1] == "down" and run.change_error:
            raise run.change_error
        if cmd[-1] == "up" and run.fail_restore:
            raise RuntimeError("restore failed")
        return ""

    run.exec = execute

    class Stream:
        def __init__(self, client, node, src, dst, log, payload, pmtu, pattern):
            run.streams.append(self)
            self.marks = {"start": 1.0}
            self.node, self.dst, self.pattern = node, dst, pattern
            self.proc = SimpleNamespace(poll=lambda: None)
            self.exited_early = None
            self.wall_minus_monotonic = 1000.0
            self.log = log
            log.write_text("ping")
            self.closed = False

        def mark(self, key):
            self.marks[key] = len(self.marks) + 1
            return self.marks[key]

        def wait_streak(self, since, need, deadline):
            return self.node != run.fail and (self.node, since) != getattr(run, "timeout", None)

        def stop(self):
            self.mark("stop")
            self.marks["drift"] = 0
            self.closed = True

    class Capture:
        def __init__(self, client, folder, taps):
            folder.mkdir()
            self.taps = taps
            self.status = {f"{n}-{dev}": {"complete": True} for n, dev in taps}

        def __enter__(self):
            run.opened_after = len(seen)
            return self

        def __exit__(self, *args):
            seen.append("close")

    def measure(lab, key, *args, **kwargs):
        seen.append(key)
        if key.endswith(".during") and run.during:
            raise run.during
        ok = run.before or not key.endswith(".before")
        lab.add(key, ok, "leaf1", {"ok": True}, {"ok": ok})
        return {"ok": True} if ok else None

    def replay(m, scenario, spine, directory, name, timing):
        return [{"seq": 1, "sent_s": 1.1, "replies_s": [1.2], "req_spine": spine, "reply_spine": spine}], []

    monkeypatch.setattr(runner.ping, "Stream", Stream)
    monkeypatch.setattr(runner.capture, "Capture", Capture)
    monkeypatch.setattr(runner.paths, "active", lambda *args: "spine2")
    monkeypatch.setattr(runner.paths, "replay", replay)
    monkeypatch.setattr(runner.timing, "assess", lambda *args: ({"clock": (True, {}, {})}, []))
    monkeypatch.setattr(runner.state, "poll", measure)
    monkeypatch.setattr(runner.state, "poll_many", lambda *args, **kwargs: {})
    return run


@pytest.mark.parametrize("scenario", ["mtu-too-small", "l3rt-mismatch", "type5-withdraw"])
def test_only_simultaneous_pings_from_one_host_to_one_destination_are_staggered(trial, monkeypatch, scenario):
    lab = fault.FaultRun(trial, scenario)
    streams, waits = {}, []
    monkeypatch.setattr(runner, "time", SimpleNamespace(sleep=lambda delay: waits.append((tuple(streams), delay))))
    flows = runner.convergence.flows(trial.manifest, scenario)
    runner._start(lab, streams, flows)
    assert tuple(streams) == ("probe", "control")
    if scenario == "mtu-too-small":
        contract = runner.timing.contract(flows["control"], scenario)
        assert waits == [(("probe",), contract["interval_s"] / 2)]
        assert contract["launch_delay_s"] == waits[0][1]
    else:
        assert waits == []


def loaded(run, scenario="active-uplink-down"):
    directory, = (run.path / "faults" / scenario).iterdir()
    return directory, {r["id"]: r for r in json.loads((directory / "checks.json").read_text())}


@pytest.mark.parametrize("stream, host", [("probe", "hosta"), ("control", "hostc")])
@pytest.mark.parametrize("phase, since", [("fault", 3), ("repair", 4)])
def test_deadline_expiry_is_not_erased_by_subsequent_forwarding(trial, stream, host, phase, since):
    trial.timeout = host, since
    checks = fault.fault(trial, "active-uplink-down")
    _, by_id = loaded(trial)
    failed, = [item for item in checks if not item["passed"]]
    assert failed["id"] == f"fault.{stream}.{phase}.timeout"
    assert "TimeoutError" in failed["observed"]
    assert all(by_id[key]["passed"] for key in ("fault.restore", "fault.state.after", "fault.config.restored"))
    assert all(s.closed for s in trial.streams)


@pytest.mark.parametrize("problem", ["none", "missing", "error", "interrupt"])
def test_vni_repair_waits_for_both_mac_paths_and_always_releases_host_e(trial, monkeypatch, problem):
    poll = runner.state.poll

    def observe(lab, key, *args, **kwargs):
        if key == "fault.state.relearn" and problem != "none":
            trial.seen.append(key)
            if problem == "interrupt":
                raise KeyboardInterrupt
            if problem == "error":
                raise RuntimeError("cannot read FDB")
            lab.add(key, False, "leaf1,leaf2", {"macs": 2}, {"macs": 1})
            return None
        return poll(lab, key, *args, **kwargs)

    monkeypatch.setattr(runner.state, "poll", observe)
    if problem == "interrupt":
        with pytest.raises(runtime.Interrupted):
            fault.fault(trial, "vni-mismatch")
    else:
        checks = fault.fault(trial, "vni-mismatch")
        assert all(c["passed"] for c in checks) == (problem == "none")
    port = ("leaf1", "bridge", "vlan", "set", "dev", "eth5", "vid", "210", "state")
    hold, release = trial.seen.index((*port, "learning")), trial.seen.index((*port, "forwarding"))
    assert trial.seen.index("fault.state.during") < hold
    assert trial.seen[hold + 1][:4] == ("leaf1", "bridge", "fdb", "del")
    assert trial.seen[release - 2] == ("leaf1", "bridge", "vni", "del", "dev", "vx0", "vni", "10211")
    assert trial.seen[release - 1] == "fault.state.relearn"
    assert all(s.closed for s in trial.streams)


def test_real_dispatch_orders_evidence_around_the_selected_link(trial):
    checks = fault.fault(trial, "active-uplink-down")
    folder, by_id = loaded(trial)
    assert all(x["passed"] for x in checks) and checks == list(by_id.values())
    assert all(s.closed for s in trial.streams)
    assert [(s.node, s.pattern) for s in trial.streams] == [("hosta", "aa"), ("hostc", "cc")]
    assert by_id["fault.path-selection"]["observed"]["spine"] == "spine2"
    assert [x for x in trial.seen if isinstance(x, str) or x[-1] in ("up", "down")] == [
        "fault.state.before", ("spine2", "ip", "link", "set", "dev", "eth1", "down"),
        "fault.state.during", ("spine2", "ip", "link", "set", "dev", "eth1", "up"), "fault.state.after", "close"]
    for name in ("probe", "control"):
        assert (folder / f"{name}.paths.json").is_file()
        assert json.loads((folder / f"{name}.json").read_text())["timing"]["marks"]["stop"] > 0
    assert (folder / "events.json").is_file()
    assert all((trial.path / p).is_file() for c in checks for p in c["evidence"].split())


def test_refresh_both_tenants_before_starting_wire_capture(trial):
    for tenant in [trial.manifest["irb"], *trial.manifest["tenancy"]["tenants"]]:
        tenant["access"]["leaf2"]["gateway"] = "192.168.20.2"
    fault.fault(trial, "spine-down")
    folder, checks = loaded(trial, "spine-down")
    commands = [(host, *fault.GATEWAY_PING, "-I", src, dst) for host, src, dst in (
        ("hosta", "192.168.10.11", "192.168.10.1"),
        ("hostb", "192.168.20.12", "192.168.20.2"),
        ("hostc", "192.168.10.11", "192.168.10.1"),
        ("hostd", "192.168.20.12", "192.168.20.2"),
    )]
    assert [cmd for cmd in trial.seen[:trial.opened_after] if cmd[1] == "ping"] == commands
    refreshed = checks["fault.gateway"]
    assert refreshed["passed"] and refreshed["expected"]["pings"] == list(map(list, commands))
    assert refreshed["observed"] == json.loads((folder / "events.json").read_text())[:4]


@pytest.mark.parametrize("host", ["hosta", "hostb", "hostc", "hostd"])
def test_unreachable_gateway_stops_before_streams_or_changes(trial, host):
    trial.unreachable = host
    fault.fault(trial, "active-uplink-down")
    _, checks = loaded(trial)
    assert not checks["fault.gateway"]["passed"]
    assert [row["node"] for row in checks["fault.gateway"]["observed"] if not row["ok"]] == [host]
    assert "fault.inject" not in checks and "fault.state.before" not in checks
    assert "fault.capture" not in checks
    assert not trial.streams and not hasattr(trial, "opened_after")
    assert checks["fault.config.restored"]["passed"]


@pytest.mark.parametrize("stage", ["change", "during"])
@pytest.mark.parametrize("interrupt", [True, False])
def test_every_attempted_fault_restores_even_when_interrupted(trial, stage, interrupt):
    exc = KeyboardInterrupt() if interrupt else RuntimeError("test exception")
    if stage == "change":
        trial.change_error = exc
    else:
        trial.during = exc
    if interrupt:
        with pytest.raises(runtime.Interrupted):
            fault.fault(trial, "active-uplink-down")
    else:
        assert not all(c["passed"] for c in fault.fault(trial, "active-uplink-down"))
    _, by_id = loaded(trial)
    assert by_id["fault.restore"]["passed"]
    assert by_id["fault.state.after"]["passed"]
    assert by_id["fault.config.restored"]["passed"]
    assert all(s.closed for s in trial.streams) and "close" in trial.seen


def test_failed_restore_survives_post_measurement(trial):
    trial.fail_restore = True
    fault.fault(trial, "active-uplink-down")
    _, by_id = loaded(trial)
    assert not by_id["fault.restore"]["passed"]
    assert "restore failed" in str(by_id["fault.restore"])
    assert "fault.state.after" in by_id


@pytest.mark.parametrize("fail", ["hosta", "hostc", "state", "path"])
def test_no_cut_without_two_stable_streams_active_path_and_state(trial, fail, monkeypatch):
    trial.fail = fail
    trial.before = fail != "state"
    if fail == "path":
        def broken(*args):
            raise ValueError("ambiguous path")

        monkeypatch.setattr(runner.paths, "active", broken)
    checks = fault.fault(trial, "active-uplink-down")
    assert not all(c["passed"] for c in checks)
    assert not any(cmd[-1] == "down" for cmd in trial.seen)
    assert len(trial.streams) == 2 and all(s.closed for s in trial.streams)


@pytest.mark.parametrize("name, host", [("probe", "hosta"), ("control", "hostc")])
def test_stalled_baseline_preserves_transient_forwarding_state(trial, name, host):
    trial.fail = host
    execute = trial.exec

    def read(node, *cmd, timeout=10):
        if cmd[0] in ("bridge", "ip") or "detail type" in cmd[-1]:
            assert 0 < timeout <= fault.BASELINE_DEADLINE_S
            if node == "leaf2" and cmd[0] == "bridge":
                raise RuntimeError("bridge read refused")
            return json.dumps([node, *cmd])
        return execute(node, *cmd)

    trial.exec = read
    fault.fault(trial, "active-uplink-down")
    _, checks = loaded(trial)
    check = checks[f"fault.{name}.baseline.timeout"]
    assert check["node"] == host and not check["passed"]
    assert check["expected"]["deadline_s"] == fault.BASELINE_DEADLINE_S
    assert check["expected"]["replies"] == runner.ping.SUSTAINED_REPLIES
    assert check["observed"]["read_errors"] == ["bridge read refused"]
    commands = json.loads((trial.path / check["observed"]["snapshot"]).read_text())
    assert {(c["node"], tuple(c["argv"])) for c in commands} == {
        (node, cmd) for node in ("leaf1", "leaf2", "border1") for cmd in (
            ("ip", "-j", "neigh", "show"), ("ip", "-j", "route", "show", "table", "all"),
            ("bridge", "-j", "fdb", "show"),
            ("vtysh", "-c", "show bgp l2vpn evpn route detail type 2 json"),
            ("vtysh", "-c", "show bgp l2vpn evpn route detail type 5 json"),
        )
    }
    for cmd in commands:
        raw = (trial.path / cmd["file"]).read_text()
        if cmd["node"] == "leaf2" and cmd["argv"][0] == "bridge":
            assert "bridge read refused" in raw and cmd["file"].endswith(".err")
        else:
            assert json.loads(raw) == [cmd["node"], *cmd["argv"]]
    assert all(s.closed for s in trial.streams) and checks["fault.config.restored"]["passed"]
    assert "fault.inject" not in checks and "fault.path-selection" not in checks


def test_baseline_snapshot_shares_one_read_budget(trial, monkeypatch):
    trial.fail = "hosta"
    clock = SimpleNamespace(monotonic=lambda: clock.now, now=1.0)
    monkeypatch.setattr(runner.state, "time", clock)
    original = trial.exec

    def slow(node, *cmd, timeout=10):
        if cmd[0] == "ip":
            clock.now += timeout
            raise RuntimeError("read timed out")
        return original(node, *cmd)

    trial.exec = slow
    fault.fault(trial, "active-uplink-down")
    _, checks = loaded(trial)
    result = checks["fault.probe.baseline.timeout"]["observed"]
    assert len(json.loads((trial.path / result["snapshot"]).read_bytes())) == 1
    assert clock.now == 1 + fault.BASELINE_DEADLINE_S
    assert checks["fault.config.restored"]["passed"]


def test_earlier_fault_name_cannot_select_the_legacy_plan(trial):
    del trial.manifest["convergence"]
    with pytest.raises(ValueError):
        fault.fault(trial, "type5-withdraw")
    assert not trial.seen


def test_ecmp_shift_during_the_baseline_skips_the_cut(trial, monkeypatch):
    samples = iter(["spine2", "spine1"])
    monkeypatch.setattr(runner.paths, "active", lambda *args: next(samples))
    fault.fault(trial, "active-uplink-down")
    _, checks = loaded(trial)
    assert "fault.inject" not in checks
    assert checks["fault.path-confirmation"]["passed"] is False
    assert checks["fault.path-confirmation"]["observed"] == {"spine": "spine1"}
    assert all(event[-1] != "down" for event in trial.seen)
