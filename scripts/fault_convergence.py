from __future__ import annotations

import time

from scripts import convergence, fault
from scripts import convergence_capture as capture
from scripts import convergence_mtu as mtu
from scripts import convergence_paths as paths
from scripts import convergence_plan as plan
from scripts import convergence_state as state
from scripts import convergence_timing as timing
from scripts import fault_probe as ping
from scripts.convergence_tc import Harness
from scripts.runtime import OPTIONAL_CONVERGENCE, Interrupted, Run, handle_termination


def _start(lab: fault.FaultRun, streams: dict, flows: dict, *, identifiers: dict | None = None) -> bool:
    for name, flow in flows.items():
        if flow.launch_delay_s:
            time.sleep(flow.launch_delay_s)
        with handle_termination(defer=True):
            options = {"identifier": identifiers[name]} if identifiers else {}
            streams[name] = ping.Stream(lab.run, flow.node, flow.src, flow.dst, lab.dir / (name + ".log"),
                                        flow.payload, flow.pmtu, flow.pattern, **options)
    start = streams["probe"].marks["start"]
    for name, stream in streams.items():
        if not stream.wait_streak(start, ping.SUSTAINED_REPLIES, start + fault.BASELINE_DEADLINE_S):
            state.baseline_timeout(lab, name, flows[name])
            return False
    return True


def _stop(lab: fault.FaultRun, streams: dict) -> None:
    for name, stream in streams.items():
        try:
            stream.stop()
            stream.marks["stop_requested"] = stream.marks["stop"]
            stream.marks["stop"] = time.monotonic()
        except Exception as exc:
            lab.error(exc, f"fault.{name}.stop")


def stream_record(lab: fault.FaultRun, name: str, flow: convergence.Flow, stream: ping.Stream, shared: dict) -> dict:
    evidence = {"expect": flow.expect, "wall_minus_monotonic_s": stream.wall_minus_monotonic,
                "marks": {**stream.marks, **shared}}
    record = {"log": lab.rel(name + ".log"), "timing": evidence, "exited_early": stream.exited_early}
    lab.save(name + ".json", record)
    return record


def assess_stream(lab, name, flow, stream, record, rows, errors):
    evidence = record["timing"]
    path = lab.save(name + ".paths.json", rows)
    result, problems = timing.assess(stream.log.read_text(), rows, evidence, flow, lab.scenario)
    errors.extend(problems)
    verdict = {"sequences": len(rows), "errors": errors}
    lab.add(f"fault.paths.{name}", not errors and rows, flow.node, {"errors": []}, verdict, path)
    ref = lab.save(name + ".json", {**record, "result": result, "paths": path})
    for key, (ok, rule, observed) in result.items():
        lab.add(f"fault.{name}.{key}", ok and stream.exited_early is None, flow.node,
                {**rule, "ping_exit_before_stop": None}, {**observed, "ping_exit_before_stop": stream.exited_early}, ref)


def _stream(lab: fault.FaultRun, name: str, flow: convergence.Flow, stream: ping.Stream, spine: str | None,
            shared: dict) -> None:
    record = stream_record(lab, name, flow, stream, shared)
    if not spine or not set(fault.PHASES).issubset(shared):
        return
    wire = lab.dir / "wire"
    evidence = record["timing"]
    rows, errors = paths.replay(lab.run.manifest, lab.scenario, spine, wire, name, evidence)
    assess_stream(lab, name, flow, stream, record, rows, errors)
    if lab.scenario == "mtu-too-small" and name == "probe":
        expected, actual = mtu.judge(lab.run.manifest, wire, spine, evidence)
        lab.add("fault.outer-df", convergence.matches(expected, actual), spine, expected, actual)


def capture_check(lab, cap, nodes):
    if cap is not None and cap.status:
        expected = {f"{n}-{iface}": True for n, iface in cap.taps}
        complete = {key: value["complete"] for key, value in cap.status.items()}
        lab.add("fault.capture", convergence.matches(expected, complete), nodes, expected,
                complete, lab.save("capture.json", cap.status))
    elif cap is not None:
        lab.add("fault.capture", False, nodes, "complete capture", "capture did not finish")


def _record(lab, cap, streams, flows, spine):
    capture_check(lab, cap, "leaf1,leaf2,border1")
    shared = {k: v for k, v in streams["probe"].marks.items() if k in fault.PHASES} if streams else {}
    for name, stream in streams.items():
        try:
            _stream(lab, name, flows[name], stream, spine, shared)
        except Exception as exc:
            lab.error(exc, f"fault.{name}.error")
    lab.save("events.json", lab.events)
    lab.save("checks.json", lab.checks)


def run(client: Run, scenario: str) -> list[dict]:
    m = client.manifest
    flows = convergence.flows(m, scenario)
    lab = fault.FaultRun(client, scenario)
    tc = Harness(lab)
    streams: dict[str, ping.Stream] = {}
    spine = None
    cap = None
    settings = {name: timing.contract(flow, scenario) for name, flow in flows.items()}
    lab.save("contract.json", {"scenario": scenario, "origin_monotonic_s": lab.origin, "flows": settings,
                               "phase_timeout_s": state.STATE_TIMEOUT_S, "detection_timeout_s": fault.EVPN_WITHDRAW_DEADLINE_S})
    try:
        with handle_termination():
            try:
                if not state.configs(lab, "before"):
                    raise RuntimeError("incomplete baseline running configurations")
                if not lab.warm_gateways():
                    return lab.checks
                if scenario == "mtu-too-small":
                    tc.prepare("")
                cap = capture.Capture(client, lab.dir / "wire", paths.taps(m))
                with cap:
                    try:
                        if not _start(lab, streams, flows):
                            return lab.checks
                        flow = flows["probe"]
                        spine = paths.active(m, lab.dir / "wire", flow)
                        lab.add("fault.path-selection", True, "leaf1", "stable forward VXLAN path", {"spine": spine})
                        if scenario in OPTIONAL_CONVERGENCE:
                            tc.prepare(spine)
                        experiment = plan.prepare(lab, tc, spine, flow, streams["probe"])
                        if experiment:
                            current = paths.active(m, lab.dir / "wire", flow)
                            if lab.add("fault.path-confirmation", current == spine, "leaf1",
                                       {"spine": spine}, {"spine": current}):
                                fault._inject(lab, streams, experiment, recovery_bound_s=settings["probe"]["fault_bound_s"])
                    finally:
                        with handle_termination(defer=True):
                            _stop(lab, streams)
            except Exception as exc:
                lab.error(exc)
            finally:
                with handle_termination(defer=True):
                    for key, check in (("tc", tc.cleanup), ("config", lambda: state.configs(lab, "restored"))):
                        try:
                            check()
                        except Exception as exc:
                            lab.error(exc, f"fault.{key}.error")
                    _record(lab, cap, streams, flows, spine)
    except KeyboardInterrupt as exc:
        raise Interrupted(lab.checks) from exc
    return lab.checks
