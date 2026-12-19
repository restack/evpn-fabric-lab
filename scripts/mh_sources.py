"""Choose the Lab 06 control source before starting either measured stream."""

from dataclasses import replace
from pathlib import Path

from scripts import convergence_capture, fault_probe, mh_paths
from scripts.convergence import Flow
from scripts.convergence_paths import _echoes
from scripts.multihoming import PES, Segment
from scripts.runtime import Run
from scripts.verify_irb_wire import Tap

RULE = "first configured control source on the other member for both requests and replies"


def _taps(s: Segment) -> convergence_capture.Taps:
    return tuple(("hosta", s.ports[pe]["member"]) for pe in PES)


def _probes(s: Segment) -> dict[str, tuple[Flow, int]]:
    flows = mh_paths.flows(s)
    return {
        flows["probe"].src: (flows["probe"], mh_paths.IDENTIFIERS["probe"]),
        **{ip: (replace(flows["control"], src=ip), mh_paths.IDENTIFIERS["control"]) for ip in s.control_addresses},
    }


def capture(run: Run, s: Segment, directory: Path) -> None:
    with convergence_capture.Capture(run, directory, _taps(s)):
        for flow, identifier in _probes(s).values():
            run.exec(flow.node, "ping", "-n", "-q", "-c", str(fault_probe.RECOVERY_STREAK),
                     "-i", str(fault_probe.INTERVAL_S), "-W", "1", "-s", str(flow.payload),
                     "-p", flow.pattern, "-e", str(identifier), "-I", flow.src, flow.dst)


def replay(s: Segment, directory: Path) -> tuple[Segment, dict]:
    taps = _taps(s)
    for name, status in convergence_capture.status(directory, taps).items():
        if not status["complete"]:
            raise ValueError(f"{name} source probes: {status['error']}")

    probes = _probes(s)
    seen = {ip: {"request": [], "reply": []} for ip in probes}
    for node, port in taps:
        for echo in _echoes(directory, Tap(node, port)):
            p = echo.packet
            leg = p["kind"].removeprefix("icmp-echo-")
            source = p["inner_src"] if leg == "request" else p["inner_dst"]
            if source not in probes or leg not in seen[source]:
                raise ValueError(f"unexpected source probe at {port} frame {echo.frame}")
            flow, identifier = probes[source]
            if "vni" in p or p["icmp_id"] != identifier:
                raise ValueError(f"wrong source probe at {port} frame {echo.frame}")
            mh_paths.check_echo(s, flow, echo, leg == "reply")
            seen[source][leg].append(echo)

    paths = {}
    expected = list(range(1, fault_probe.RECOVERY_STREAK + 1))
    for source, directions in seen.items():
        paths[source] = {}
        for leg, echoes in directions.items():
            packets = [(e.packet["icmp_seq"], e.tap.iface) for e in echoes]
            if [seq for seq, _ in packets] != expected or len({port for _, port in packets}) != 1:
                raise ValueError(f"incomplete or unstable {source} {leg} probes: {packets}")
            paths[source][leg] = packets[0][1]
        if [e.identity for e in directions["request"]] != [e.identity for e in directions["reply"]]:
            raise ValueError(f"mismatched source probe replies for {source}")

    primary = paths[s.nodes["hostb"]["ip"]]
    for ip in s.control_addresses:
        if all(paths[ip][leg] != port for leg, port in primary.items()):
            return replace(s, control_source=ip), {"control_ip": ip, "paths": paths}
    raise ValueError(f"no source covers both members in both directions: {paths}. Check multihoming.control_alternates")
