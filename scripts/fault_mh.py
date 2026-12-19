from __future__ import annotations

import time

from scripts import convergence_capture as capture
from scripts import convergence_state as state
from scripts import convergence_timing as timing
from scripts import fault, mh_paths, mh_plan, mh_sources, verify_mh
from scripts import fault_convergence as runner
from scripts import verify_mh_wire as wire
from scripts.multihoming import PES, Segment
from scripts.runtime import Interrupted, Run, handle_termination


def contract(s: Segment, origin: float) -> dict:
    return {
        "scenario": s.scenario, "origin_monotonic_s": origin,
        "flows": {k: timing.contract(flow, s.scenario) for k, flow in mh_paths.flows(s).items()},
        "identifiers": mh_paths.IDENTIFIERS, "phase_timeout_s": state.STATE_TIMEOUT_S,
        "detection_timeout_s": fault.EVPN_WITHDRAW_DEADLINE_S,
    }


def _exercise(lab, s, action, primary):
    baseline = Segment(s.manifest)
    directory = lab.dir / "wire"

    def phase(name, start):
        target = s if name == "during" else baseline
        return state.poll(lab, "fault.state." + name, lambda session: verify_mh.state(session, target),
                          since=start, deadline=start + state.STATE_TIMEOUT_S)

    def during():
        start = primary.marks["inject"]
        goals = {"fault.detect." + name: read for name, read in mh_plan.observations(s).items()}
        state.poll_many(lab, goals, since=start, deadline=start + fault.EVPN_WITHDRAW_DEADLINE_S)
        if phase("during", start):
            wire.send(lab.run, s, directory)

    if not phase("before", time.monotonic()):
        return None
    seen = mh_paths.selection(s, directory)
    members = sorted(s.ports[n]["member"] for n in PES)
    if not lab.add("fault.path-confirmation", sorted(seen.values()) == members, "hosta",
                   {"members": members}, seen):
        return None
    expect = mh_paths.flows(s)["probe"].expect
    return fault.Plan(expect, [action], during, lambda: phase("after", primary.marks["repair"]))


def _record(lab, s, cap, streams):
    runner.capture_check(lab, cap, "hosta,hostb,leaf1,leaf2,leaf3")
    directory = lab.dir / "wire"
    flows = mh_paths.flows(s)
    phases = {k: v for k, v in streams["probe"].marks.items() if k in fault.PHASES} if streams else {}
    paths = {}
    for name, stream in streams.items():
        try:
            record = runner.stream_record(lab, name, flows[name], stream, phases)
            if set(fault.PHASES).issubset(phases):
                paths[name] = mh_paths.replay(s, directory, name, record["timing"])
                runner.assess_stream(lab, name, flows[name], stream, record, paths[name], [])
        except Exception as exc:
            lab.error(exc, f"fault.{name}.error")
    if paths.keys() == flows.keys():
        try:
            observed = mh_paths.coverage(s, paths, {"marks": streams["probe"].marks})
            lab.add("fault.members", True, "hosta", mh_paths.coverage_rule(s), observed)
        except Exception as exc:
            lab.error(exc, "fault.members")
    if set(fault.PHASES).issubset(phases):
        offset = streams["probe"].wall_minus_monotonic
        try:
            observed = wire.replay(s, directory, interval=(phases["injected"] + offset, phases["repair"] + offset))
            lab.add("fault.wire", True, "hosta,hostb", wire.expected(s), observed)
        except Exception as exc:
            lab.error(exc, "fault.wire")
    lab.save("events.json", lab.events)
    lab.save("checks.json", lab.checks)


def run(client: Run, scenario: str) -> list[dict]:
    s = Segment(client.manifest, scenario)
    action = mh_plan.change(s)
    lab = fault.FaultRun(client, scenario)
    streams, cap = {}, None
    try:
        with handle_termination():
            try:
                if not state.configs(lab, "before"):
                    return lab.checks
                if s.mh.get("control_alternates"):
                    mh_sources.capture(client, s, lab.dir / "sources")
                    s, selection = mh_sources.replay(s, lab.dir / "sources")
                    lab.add("fault.source-selection", True, "hosta", mh_sources.RULE, selection)
                lab.save("contract.json", contract(s, lab.origin))
                cap = capture.Capture(client, lab.dir / "wire", wire.taps(s), udp_port=wire.DEST_PORT)
                with cap:
                    try:
                        if runner._start(lab, streams, mh_paths.flows(s), identifiers=mh_paths.IDENTIFIERS):
                            plan = _exercise(lab, s, action, streams["probe"])
                            if plan:
                                fault._inject(lab, streams, plan)
                    finally:
                        with handle_termination(defer=True):
                            runner._stop(lab, streams)
            except Exception as exc:
                lab.error(exc)
            finally:
                with handle_termination(defer=True):
                    try:
                        state.configs(lab, "restored")
                    except Exception as exc:
                        lab.error(exc, "fault.config.error")
                    _record(lab, s, cap, streams)
    except KeyboardInterrupt as exc:
        raise Interrupted(lab.checks) from exc
    return lab.checks
