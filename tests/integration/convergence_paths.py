import json
import math
import re
from pathlib import Path

from scripts import convergence, convergence_capture, convergence_mtu, convergence_paths, convergence_state
from scripts import convergence_timing, fault, fault_probe, mh_paths, mh_sources, verify_mh_wire
from scripts.convergence import matches
from scripts.multihoming import Segment


def _read(path: Path):
    return json.loads(path.read_text())


def _clocks(streams: dict, origin: float) -> None:
    probe, control = streams["probe"]["timing"], streams["control"]["timing"]
    for timing in (probe, control):
        assert set(timing) == {"marks", "expect", "wall_minus_monotonic_s"}
    assert abs(probe["wall_minus_monotonic_s"] - control["wall_minus_monotonic_s"]) <= fault_probe.CLOCK_DRIFT_S
    p, c = probe["marks"], control["marks"]
    for marks in (p, c):
        assert set(marks) == {"start", *fault.PHASES, "stop_requested", "stop", "drift"}
        assert all(type(t) in (int, float) and math.isfinite(t) for t in marks.values())
    assert all(p[k] == c[k] for k in fault.PHASES)
    assert 0 <= origin <= p["start"] <= c["start"] < p["inject"] < p["injected"]
    assert p["injected"] < p["repair"] < p["repaired"] < p["stop_requested"]
    assert p["stop_requested"] <= p["stop"] <= c["stop_requested"] <= c["stop"]


def _ping(log: Path, flow: convergence.Flow) -> str:
    text = log.read_text()
    lines = text.splitlines()
    assert len(lines) > 6 and re.fullmatch(r"pid [1-9]\d*", lines[0]), log
    assert lines[-3] == f"--- {flow.dst} ping statistics ---", log
    assert re.fullmatch(r"rtt min/avg/max/mdev = [\d.]+(/[\d.]+){3} ms(, .+)?", lines[-1]), log
    return text


def check_paths(path: Path, manifest: dict, event: dict, *, segment: Segment | None = None) -> None:
    scenario = event["scenario"]
    checks = {c["id"]: c for c in event["checks"]}
    assert len(checks) == len(event["checks"])
    attempt = Path(checks["fault.capture"]["evidence"]).parent
    assert attempt.parent == Path("faults") / scenario and attempt.name != ".."
    folder = path / attempt
    wire = folder / "wire"
    assert matches(_read(folder / "checks.json"), event["checks"]), attempt

    def check(key, node, expected, observed, filename=None):
        result = {"expected": expected, "observed": observed}
        if filename is None:
            filename = f"{key}.json"
            assert matches(_read(folder / filename), result), key
        assert matches(checks[key], {**result, "id": key, "node": node, "passed": True,
                                     "evidence": str(attempt / filename)}), key

    if segment and segment.mh.get("control_alternates"):
        segment, selection = mh_sources.replay(segment, folder / "sources")
        check("fault.source-selection", "hosta", mh_sources.RULE, selection)
    flows = mh_paths.flows(segment) if segment else convergence.flows(manifest, scenario)
    contract = _read(folder / "contract.json")
    origin = contract["origin_monotonic_s"]
    expected = {
        "scenario": scenario, "origin_monotonic_s": origin,
        "flows": {k: convergence_timing.contract(v, scenario) for k, v in flows.items()},
        "phase_timeout_s": convergence_state.STATE_TIMEOUT_S, "detection_timeout_s": fault.EVPN_WITHDRAW_DEADLINE_S,
    }
    if segment:
        expected["identifiers"] = mh_paths.IDENTIFIERS
    assert matches(contract, expected), scenario
    streams = {name: _read(folder / f"{name}.json") for name in flows}
    _clocks(streams, origin)

    taps = verify_mh_wire.taps(segment) if segment else convergence_paths.taps(manifest)
    status = convergence_capture.status(wire, taps)
    incomplete = {k: s["error"] for k, s in status.items() if not s["complete"]}
    assert not incomplete, incomplete
    assert matches(status, _read(folder / "capture.json")), attempt
    complete = {key: True for key in status}
    owners = "hosta,hostb,leaf1,leaf2,leaf3" if segment else "leaf1,leaf2,border1"
    check("fault.capture", owners, complete, complete, "capture.json")

    paths = {}
    if not segment:
        spine = checks["fault.path-selection"]["observed"]["spine"]
        check("fault.path-selection", "leaf1", "stable forward VXLAN path", {"spine": spine})
    for name, flow in flows.items():
        stream = streams[name]
        timing = stream["timing"]
        if segment:
            rows = paths[name] = mh_paths.replay(segment, wire, name, timing)
        else:
            rows, errors = convergence_paths.replay(manifest, scenario, spine, wire, name, timing)
            assert rows and not errors, (name, errors)
        assert matches(rows, _read(folder / f"{name}.paths.json")), name
        if not segment and name == "probe":
            before = [r["req_spine"] for r in rows if r["sent_s"] < timing["marks"]["inject"]]
            assert before[-fault_probe.RECOVERY_STREAK:] == [spine] * fault_probe.RECOVERY_STREAK, before

        text = _ping(folder / f"{name}.log", flow)
        result, problems = convergence_timing.assess(text, rows, timing, flow, scenario)
        assert not problems, (name, problems)
        assert result.keys() == {"clock", "baseline", "fault", "repair"}
        assert matches(stream, {
            "timing": timing, "result": result, "exited_early": None,
            "log": str(attempt / f"{name}.log"), "paths": str(attempt / f"{name}.paths.json"),
        }), name
        check(f"fault.paths.{name}", flow.node, {"errors": []},
              {"sequences": len(rows), "errors": []}, f"{name}.paths.json")
        for key, (passed, rule, observed) in result.items():
            assert passed, (name, key, observed)
            check(f"fault.{name}.{key}", flow.node, {**rule, "ping_exit_before_stop": None},
                  {**observed, "ping_exit_before_stop": None}, f"{name}.json")

    if segment:
        timing = streams["probe"]["timing"]
        marks, offset = timing["marks"], timing["wall_minus_monotonic_s"]
        members = mh_paths.coverage(segment, paths, timing)
        used = {name: [r["reply"] for r in rows if r["replies_s"] and r["replies_s"][0] < marks["inject"]][-1]
                for name, rows in paths.items()}
        check("fault.path-confirmation", "hosta", {"members": members["before"]}, used)
        check("fault.members", "hosta", mh_paths.coverage_rule(segment), members)
        interval = (marks["injected"] + offset, marks["repair"] + offset)
        observed = verify_mh_wire.replay(segment, wire, interval=interval)
        check("fault.wire", "hosta,hostb", verify_mh_wire.expected(segment), observed)
    elif scenario == "mtu-too-small":
        expected, observed = convergence_mtu.judge(manifest, wire, spine, streams["probe"]["timing"])
        assert matches(expected, observed), observed
        check("fault.outer-df", spine, expected, observed)
    else:
        assert "fault.outer-df" not in checks
