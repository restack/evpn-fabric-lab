import json
from types import SimpleNamespace

import pytest

from scripts import convergence, convergence_plan as plan, convergence_state as state, fault, render
from scripts.convergence_tc import Harness
from tests.integration.convergence_states import check_states
from tests.unit import test_convergence_access as access, test_convergence_fabric as fabric, test_convergence_tc as tc


def trial(tmp_path, monkeypatch, scenario):
    m = render.render("07-failure-convergence", "states", tmp_path / "render")
    m["links"][1]["b_if"] = "eth8"
    if scenario == "mac-move":
        m["convergence"]["move_bridge"] = "brtest"
        convergence.link(m, "border1", "hostf").update(a_if="eth6", b_if="eth3")
        convergence.link(m, "leaf2", "hostf").update(a_if="eth7", b_if="eth8")
    run = SimpleNamespace(path=tmp_path, manifest=m, responses={})
    lab = fault.FaultRun(run, scenario)
    clock = SimpleNamespace(now=lab.origin)
    clock.monotonic = lambda: clock.now
    clock.sleep = lambda seconds: setattr(clock, "now", clock.now + seconds)
    for module in (fault, plan, state):
        monkeypatch.setattr(module, "time", clock)
    stream = SimpleNamespace(marks={}, proc=SimpleNamespace(poll=lambda: None), wait_streak=lambda *a: True)
    stale = []

    def load(phase):
        if scenario == "mac-move":
            access.mobility(run, phase == "during", ("before", "during", "after").index(phase))
            if phase == "after":
                rows = run.responses["leaf2", access.irb.FDB]
                rows.append({"mac": access.MAC, "ifname": "vx0", "dst": "10.254.0.13", "src_vni": 10210,
                             "flags": ["self", "extern_learn"], "state": ""})
            return
        run.responses = fabric.snapshot(tmp_path, scenario if phase == "during" else None).responses
        links, _ = tc.sample(lab, phase)
        for node, port in links.items():
            run.responses[node, ("vtysh", "-c", "show bfd peers json")] = port["bfd"]
            run.responses[node, ("tc", "-s", "-j", "filter", "show", "dev", "eth1", "ingress")] = port["tc"]
        if phase == "during":
            stale.append(tc.sample(lab, "before")[0]["leaf1"]["bfd"])

    def mark(key):
        stream.marks[key] = clock.now
        if key == "injected":
            load("during")
        elif key == "repaired":
            load("after")
        return clock.now

    def execute(node, *argv, timeout=10):
        clock.sleep(0.025)
        if argv[-1] == "show running-config":
            return f"hostname {node}\nrouter bgp {m['nodes'][node]['asn']}\nend\n"
        if argv[:3] == ("tc", "-j", "qdisc"):
            return '[{"kind":"noqueue"}]'
        if argv[:3] == ("bridge", "fdb", "del"):
            run.responses[node, access.irb.FDB].pop()
        if stale and argv[-1] == "show bfd peers json":
            return json.dumps(stale.pop())
        return json.dumps(run.responses.get((node, argv), []))

    run.exec = execute
    stream.mark = mark
    lab.save("contract.json", {"origin_monotonic_s": lab.origin, "scenario": scenario,
                               "phase_timeout_s": 20.0, "detection_timeout_s": 15.0})
    state.configs(lab, "before")
    assert lab.warm_gateways()
    mark("start")
    lab.add("fault.path-selection", True, "leaf1", "stable forward VXLAN path", {"spine": "spine1"})
    harness = Harness(lab)
    harness.prepare("spine1")
    load("before")
    experiment = plan.prepare(lab, harness, "spine1", convergence.flows(m, scenario)["probe"], stream)
    assert experiment, lab.checks
    fault._inject(lab, {"probe": stream}, experiment)
    mark("stop_requested")
    mark("stop")
    run.responses.clear()
    assert harness.cleanup()
    state.configs(lab, "restored")
    assert all(c["passed"] for c in lab.checks), [c for c in lab.checks if not c["passed"]]
    lab.save("probe.json", {"timing": {"marks": stream.marks}})
    lab.save("events.json", lab.events)
    return lab


def replay(lab):
    event = dict(command="fault", phase="inject", passed=True, scenario=lab.scenario, checks=lab.checks, error=None)
    check_states(lab.run.path, lab.run.manifest, event)


@pytest.fixture
def bfd(tmp_path, monkeypatch):
    return trial(tmp_path, monkeypatch, "bfd-link")


def test_bfd_replays_until_first_down(bfd):
    replay(bfd)
    first, last = json.loads((bfd.dir / "fault.detect.bfd.json").read_text())
    root = bfd.run.path
    for key in ("expected", "view"):
        (root / first[key]).write_bytes((root / last[key]).read_bytes())
    (root / first["commands"][0]["file"]).write_bytes((root / last["commands"][0]["file"]).read_bytes())
    first["mismatch"] = []
    bfd.save("fault.detect.bfd.json", [first, last])
    with pytest.raises(AssertionError):
        replay(bfd)


def test_late_first_positive_cannot_pass_with_a_matching_reported_deadline(bfd, monkeypatch):
    monkeypatch.setattr(fault, "EVPN_WITHDRAW_DEADLINE_S", 0.2)
    for check in bfd.checks:
        if check["id"].startswith("fault.detect."):
            check["expected"]["deadline_s"] = 0.2
        if check["id"] == "fault.detect.bfd":
            assert check["observed"]["first_at_s"] < check["observed"]["at_s"]
            assert check["observed"]["after_s"] > 0.2
    with pytest.raises(AssertionError):
        replay(bfd)


@pytest.mark.parametrize("change", ["setup", "cleanup", "order", "signal", "early", "skipped", "extra"])
def test_exact_bfd_actions(bfd, change):
    events = bfd.events[4:]
    if change == "setup":
        events[2]["argv"][-1] = "neighbor 10.0.0.2 bfd"
    elif change == "cleanup":
        events.pop()
    elif change == "order":
        events[0]["node"], events[1]["node"] = events[1]["node"], events[0]["node"]
    elif change == "signal":
        events[4]["signal"] = 15
    elif change == "early":
        events[4]["start_s"] -= 0.1
    elif change == "skipped":
        events[5]["ok"] = False
    else:
        events.append(events[-1])
    bfd.save("events.json", bfd.events[:4] + events)
    for check in bfd.checks:
        if check["id"] == "fault.inject":
            bfd.save("fault.inject.json", {"expected": check["expected"], "observed": check["observed"]})
    with pytest.raises(AssertionError):
        replay(bfd)


@pytest.mark.parametrize("edit", ["target", "missing", "during", "evidence", "exit"])
def test_gateway_commands_match_both_tenants_before_measurement(bfd, edit):
    rows = bfd.events
    if edit == "target":
        rows[3]["argv"][-1] = "192.168.10.1"
    elif edit == "missing":
        rows.pop(2)
    elif edit == "during":
        rows[3]["end_s"] += 1
    elif edit == "evidence":
        (bfd.dir / "fault.gateway.json").write_text("{}")
    else:
        rows[3]["ok"] = False
    bfd.save("events.json", rows)
    with pytest.raises(AssertionError):
        replay(bfd)


@pytest.mark.parametrize("change", ["raw", "view", "file", "argv", "overlap", "at", "deadline", "config", "neighbor", "tc"])
def test_reject_inconsistent_state(bfd, change):
    checks = {c["id"]: c for c in bfd.checks}
    history = json.loads((bfd.dir / "fault.state.during.json").read_text())
    sample = history[-1]
    cmd = sample["commands"][0]
    root = bfd.run.path
    if change == "raw":
        (root / cmd["file"]).write_text("[]")
    elif change == "view":
        for key in ("expected", "view"):
            (root / sample[key]).write_text('{"ok":true}')
    elif change == "file":
        cmd["file"] = sample["commands"][1]["file"]
    elif change == "argv":
        cmd["argv"].append("extra")
    elif change == "overlap":
        cmd["end_s"] = sample["end_s"]
    elif change == "at":
        checks["fault.detect.route"]["observed"]["after_s"] += 0.01
    elif change == "deadline":
        checks["fault.state.after"]["expected"]["deadline_s"] = 60.0
    elif change == "config":
        with (bfd.dir / "fault.config.restored/ce1.txt").open("ab") as f:
            f.write(b"\n")
    elif change == "neighbor":
        for stage in ("before", "restored"):
            file = bfd.dir / f"fault.config.{stage}/leaf1.txt"
            file.write_text(file.read_text().replace("end", " neighbor 10.0.0.0 bfd\nend"))
    else:
        check = checks["fault.tc.cleanup"]
        check["observed"]["leaf1/eth1"]["bfd"] = [{"status": "up"}]
        bfd.save("fault.tc.cleanup.json", {"expected": check["expected"], "observed": check["observed"]})
    bfd.save("fault.state.during.json", history)
    with pytest.raises(AssertionError):
        replay(bfd)


def test_move_can_only_prune_after_confirming_the_stale_fdb_entry(tmp_path, monkeypatch):
    lab = trial(tmp_path, monkeypatch, "mac-move")
    replay(lab)
    assert lab.events[-1]["argv"][:3] == ["bridge", "fdb", "del"]
    lab.events[-1]["start_s"] = lab.events[-2]["end_s"]
    lab.save("events.json", lab.events)
    with pytest.raises(AssertionError):
        replay(lab)
