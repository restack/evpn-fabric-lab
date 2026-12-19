from __future__ import annotations

import time
from functools import partial

from scripts import convergence_access as access
from scripts import convergence_detect as detection
from scripts import convergence_fabric as fabric
from scripts import convergence_routing as routing
from scripts import convergence_state as state
from scripts import fault
from scripts import fault_probe as ping
from scripts.convergence import Flow, link, validate
from scripts.convergence_tc import Harness
from scripts.fault_wire import edge
from scripts.runtime import LABS, OPTIONAL_CONVERGENCE
from scripts.verify_underlay import fabric_links, nodes

ACCESS = ("mac-move", "vni-mismatch")
ROUTING = (routing.VTEP, routing.RT, routing.CE)


def changes(m: dict, scenario: str, spine: str, tc: Harness):
    validate(m)
    if scenario not in LABS[m["lab"]].scenarios or spine not in nodes(m, "spine"):
        raise ValueError(f"invalid Lab 07 fault or selected path: {scenario}, {spine}")
    if scenario in ACCESS:
        return access.actions(m, scenario, spine), access.cleanup(m, scenario, spine)
    if scenario in ROUTING:
        return routing.actions(m, scenario, spine), ()
    if scenario in OPTIONAL_CONVERGENCE:
        return tc.actions(), ()
    if scenario == "mtu-too-small":
        hop = link(m, spine, "leaf2")
        cmd = ("ip", "link", "set", "dev", hop["a_if"], "mtu")
        cut = fault.Action(spine, (*cmd, str(edge(m, "hosta").mtu)), (*cmd, str(hop["mtu"])))
        return [cut], tuple((node, fault.FLUSH_PMTU) for node in ("leaf1", "leaf2", "hosta", "hostb"))
    if scenario == "overlay-peer-down":
        asn = m["nodes"]["leaf1"]["asn"]
        line = f"neighbor {m['nodes'][spine]['router_id']} shutdown"
        return [fault.Action("leaf1", fault.vty(asn, line), fault.vty(asn, fault.undo(line)))], ()
    if scenario in ("active-uplink-down", "spine-down"):
        cuts = [port.interface for port in fabric_links(m, spine) if scenario == "spine-down" or port.peer == "leaf1"]
        if len(cuts) != (3 if scenario == "spine-down" else 1):
            raise ValueError(f"unexpected fabric ports on {spine}: {cuts}")
        return [fault.cut_link(spine, port) for port in cuts], ()
    raise ValueError(f"unimplemented fault: {scenario}")


def mtus(session, spine: str, during: bool) -> tuple[dict, dict]:
    m = session.manifest
    expected, observed = {}, {}
    for router in nodes(m, "spine"):
        rows = session.iproute_json(router, "ip", "link", "show")
        for port in fabric_links(m, router):
            row, = (r for r in rows if r["ifname"] == port.interface)
            key = f"{router}/{port.interface}"
            changed = during and router == spine and port.peer == "leaf2"
            expected[key] = edge(m, "hosta").mtu if changed else link(m, router, port.peer)["mtu"]
            observed[key] = row["mtu"]
    return expected, observed


def measure(session, scenario: str, spine: str, phase: str, before: dict | None, tc: Harness):
    if scenario in ROUTING:
        return routing.measure(session, scenario, spine, phase, before)
    if scenario == "mac-move":
        return access.measure(session, scenario, spine, phase, before)
    if scenario in ("mtu-too-small", "vni-mismatch"):
        want, seen = fabric._ecmp(session, set(nodes(session.manifest, "spine")))
        if scenario == "mtu-too-small":
            expected, observed = mtus(session, spine, phase == "during")
        else:
            expected, observed = access.measure(session, scenario, spine, phase, before)
            expected["hoste"] = "forwarding"
            observed["hoste"] = access.source_state(session)
        return {**expected, "leaf1.ecmp": want}, {**observed, "leaf1.ecmp": seen}
    expected, observed = fabric.measure(session, scenario, spine, phase, before)
    if scenario in OPTIONAL_CONVERGENCE:
        expected["link"], observed["link"] = tc.measure(session, phase)
    return expected, observed


def prepare(lab: fault.FaultRun, tc: Harness, spine: str, flow: Flow, stream: ping.Stream) -> fault.Plan | None:
    scenario, m = lab.scenario, lab.run.manifest
    actions, cleanup = changes(m, scenario, spine, tc)
    before = None

    def prune(want, seen):
        if command := access.prune_command(m, before, want, seen):
            return "leaf2", command
        return None

    def check(phase, start):
        sample = partial(measure, scenario=scenario, spine=spine, phase=phase, before=before, tc=tc)
        repair = prune if phase == "after" and scenario == "mac-move" else None
        return state.poll(lab, "fault.state." + phase, sample, since=start,
                          deadline=start + state.STATE_TIMEOUT_S, repair=repair)

    def during():
        start = stream.marks["inject"]
        samples = {"fault.detect." + k: partial(detection.sample, scenario=scenario, spine=spine, goal=k)
                   for k in detection.goals(m, scenario, spine)}
        state.poll_many(lab, samples, since=start, deadline=start + fault.EVPN_WITHDRAW_DEADLINE_S)
        check("during", start)

    before = check("before", time.monotonic())
    if before is None:
        return None
    def wait_for_macs():
        start = stream.marks["repair"]
        return state.poll(lab, "fault.state.relearn", access.relearn, since=start, deadline=start + state.STATE_TIMEOUT_S)

    guard = fault.RepairGuard(access.hold_source(m), wait_for_macs) if scenario == "vni-mismatch" else None
    return fault.Plan(flow.expect, actions, during, lambda: check("after", stream.marks["repair"]), cleanup, guard)
