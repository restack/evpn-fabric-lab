from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime, timezone
from ipaddress import IPv4Network

from scripts import ai_wire, convergence_capture
from scripts.ai_wire import Flow
from scripts.fault_probe import CLOCK_DRIFT_S
from scripts.runtime import LABS, Interrupted, Run, docker, handle_termination
from scripts.verify import Session

INTERVAL = 0.6
DEADLINE = 0.5
STREAK = 3
BOUND = 2.0
PHASES = ("before", "during", "after")


def routes(session: Session, flow: Flow) -> dict:
    expected = {}
    for port, src, dst, gateway in ((flow.client, flow.src, flow.dst, flow.gateway),
                                    (flow.server, flow.dst, flow.src, flow.reverse_gateway)):
        expected[port.node] = {"dev": port.iface, "prefsrc": src, "dst": dst}
        if gateway:
            expected[port.node]["gateway"] = gateway
        if not flow.port:
            expected[port.node]["table"] = str(session.manifest["ai"][flow.name])

    def probe():
        observed = {}
        for node, target in expected.items():
            vrf = [] if flow.port else ["vrf", flow.name]
            (row,) = session.iproute_json(node, "ip", "route", "get", *vrf, target["dst"])
            observed[node] = {key: row[key] for key in ("dev", "prefsrc", "dst", "gateway", "table") if key in row}
        return observed == expected, observed

    return session.check(f"ai.route.{flow.name}", flow.client.node, expected, probe)


def sample(run: Run, flow: Flow, seq: int) -> dict:
    client = flow.client
    if flow.port:
        command = ["curl", "--noproxy", "*", "--interface", client.iface, "-sS", "--max-time", "0.35",
                   "-w", "%{response_code}", f"http://{flow.dst}:{flow.port}{flow.marker(seq)}"]
    else:
        command = ["ping", "-n", "-c", "1", "-W", "0.25", "-e", str(flow.identifier(seq)), "-I", client.iface, flow.dst]
    argv = ["exec", run.container(client.node), *command]
    start = time.monotonic()
    result = docker(*argv, timeout=2)
    end = time.monotonic()
    out = result.stdout
    if flow.port:
        replied = out == f"{flow.server.node} {flow.marker(seq)}\n200"
        lost = False
    else:
        replied = f"bytes from {flow.dst}: icmp_seq=1 " in out and "1 packets transmitted, 1 received" in out
        lost = result.returncode == 1 and "1 packets transmitted, 0 received" in out
    return {
        "seq": seq, "start": start, "end": end, "command": ["docker", *argv], "exit": result.returncode,
        "stdout": out, "stderr": result.stderr, "duplicates": out.count("(DUP!)"),
        "reply": replied and result.returncode == 0 and end - start <= DEADLINE, "loss": lost,
    }


def assess(rows: list[dict], timeline: list[dict], outage: bool, repair: float | None) -> tuple[bool, dict]:
    lost = [r["seq"] for r in rows if not r["reply"]]
    duplicates = sum(r["duplicates"] for r in rows)
    observed = {"lost": lost, "duplicates": duplicates, "probes": len(rows)}
    expected = list(range(STREAK + 1, 2 * STREAK + 1)) if outage else []
    count = STREAK if repair is None else STREAK * len(PHASES)
    ok = (lost == expected and not duplicates and [r["seq"] for r in rows] == list(range(1, count + 1))
          and all(r["loss"] == (r["seq"] in expected) for r in rows))
    observed["timeline"] = timeline
    ok &= len(timeline) == len(rows)
    for row, stamp in zip(rows, timeline):
        sent, reply = stamp["send"], stamp["reply"]
        ok &= row["end"] - row["start"] <= DEADLINE
        ok &= row["seq"] == stamp["seq"] and sent is not None and row["start"] <= sent <= row["end"]
        if row["reply"]:
            ok &= reply is not None and sent is not None and sent <= reply <= row["end"] and reply - sent <= DEADLINE
        else:
            ok &= reply is None
    if outage and ok:
        first = timeline[2 * STREAK]
        delay = first["reply"] - repair
        observed.update(last_success=rows[STREAK - 1]["seq"], recovered=first["seq"], recovery_s=delay)
        ok = 0 <= delay <= BOUND and first["send"] >= repair
    return ok, observed


def state(session: Session, dev: str, phase: str) -> dict:
    up = phase != "during"
    links = [ai_wire.attachment(session.manifest, host) for host in ("hosta", "hostb")]
    routes = {link["b_if"]: str(IPv4Network(link["a_ip"] + "/31")) for link in links if up or link["b_if"] != dev}
    expected = {"dev": dev, "admin": up, "carrier": up, "connected": routes}

    def probe():
        (row,) = session.iproute_json("backend", "ip", "link", "show", "dev", dev)
        table = session.iproute_json("backend", "ip", "route", "show")
        observed = {"dev": row["ifname"], "admin": "UP" in row["flags"], "carrier": "LOWER_UP" in row["flags"]}
        observed["connected"] = {r["dev"]: r["dst"] for r in table}
        return observed == expected, observed

    return session.check(f"fault.state.{phase}", "backend", expected, probe, retry=False)


def change(session: Session, dev: str, up: bool) -> dict:
    argv = ["ip", "link", "set", "dev", dev, "up" if up else "down"]
    times = {}

    def probe():
        times["start"] = time.monotonic()
        try:
            session.exec("backend", *argv)
        finally:
            times["end"] = time.monotonic()
            session.save("backend", "command.json", json.dumps({"argv": argv, **times}) + "\n")
        return True, times

    action = "fault.restore" if up else "fault.inject"
    return session.cleanup(action, "backend", {"argv": argv}, probe)


def measure(session: Session, paths: tuple[Flow, ...], fault: Session | None = None) -> list[dict]:
    checks = []
    taps = ai_wire.taps(session.manifest, paths)
    phases = PHASES if fault else ("before",)
    rounds = {i * STREAK + j + 1: phase for i, phase in enumerate(phases) for j in range(STREAK)}
    expected = {"flows": [asdict(flow) for flow in paths], "interval_s": INTERVAL, "deadline_s": DEADLINE,
                "streak": STREAK, "recovery_bound_s": BOUND, "rounds": rounds,
                "outage": "backend during link loss" if fault else None, "taps": [tap.name for tap in taps]}
    samples = {flow.name: [] for flow in paths}
    dev = ai_wire.attachment(session.manifest, "hostb")["b_if"]

    def send(pool, start, phase):
        for seq, label in rounds.items():
            if phase != label:
                continue
            time.sleep(max(0, start + INTERVAL * (seq - 1) - time.monotonic()))
            futures = {flow.name: pool.submit(sample, session.run, flow, seq) for flow in paths}
            for name, future in futures.items():
                row = future.result()
                samples[name].append(row)
                session.save(name, f"{seq}.json", json.dumps(row, indent=2) + "\n")

    def stimulate():
        with ThreadPoolExecutor(max_workers=len(paths)) as pool:
            start = time.monotonic()
            send(pool, start, "before")
            if not fault or not all(row["reply"] and not row["duplicates"] for rows in samples.values() for row in rows):
                return
            try:
                checks.append(change(fault, dev, False))
                checks.append(state(fault, dev, "during"))
                if all(c["passed"] for c in checks):
                    send(pool, start, "during")
            finally:
                with handle_termination(defer=True):
                    checks.append(change(fault, dev, True))
                    checks.append(state(fault, dev, "after"))
            send(pool, start, "after")

    def probe():
        session.save("hosta", "plan.json", json.dumps(expected, indent=2) + "\n")
        directory = session.dir / "wire"
        ports = tuple((tap.node, tap.iface) for tap in taps)
        offset = time.time() - time.monotonic()
        try:
            port = session.manifest["ai"]["api_port"]
            with convergence_capture.Capture(session.run, directory, ports, tcp_port=port) as capture:
                stimulate()
                last_deadline = max(rows[-1]["start"] for rows in samples.values()) + DEADLINE
                time.sleep(max(0, last_deadline - time.monotonic()))
        finally:
            for path in sorted(directory.glob("*")):
                session.evidence(path)
        drift = abs(time.time() - time.monotonic() - offset)
        observed = {"taps": capture.status, "wall_minus_monotonic": offset, "clock_drift_s": drift}
        seen = ai_wire.read(directory, taps, offset)
        restore = next((c["observed"] for c in checks if c["id"] == "fault.restore"), None)
        repair = restore["start"] if restore else None
        errors = ai_wire.trace(paths, seen, rounds)
        observed.update(errors=errors, flows={})
        ok = (not errors and drift <= CLOCK_DRIFT_S and len(capture.status) == len(taps) and (not fault or repair is not None)
              and all(t["complete"] for t in capture.status.values()))
        for flow in paths:
            rows = samples[flow.name]
            timeline = ai_wire.timeline(flow, seen, rows)
            passed, summary = assess(rows, timeline, bool(fault and flow.name == "backend"), repair)
            observed["flows"][flow.name] = summary
            ok &= passed
        return ok, observed

    try:
        with handle_termination():
            if fault:
                checks.append(state(fault, dev, "before"))
                if not checks[-1]["passed"]:
                    return checks
            checks.append(session.check("ai.wire", "hosta,hostc", expected, probe, retry=False))
    except KeyboardInterrupt as exc:
        raise Interrupted(checks) from exc
    return checks


def verify(session: Session) -> list[dict]:
    paths = ai_wire.flows(session.manifest)
    results = [routes(session, flow) for flow in paths]
    if all(c["passed"] for c in results):
        results.extend(measure(session, paths))
    return results


def fault(run: Run, scenario: str) -> list[dict]:
    if scenario not in LABS[run.lab].scenarios:
        raise ValueError(f"{scenario} does not apply to {run.lab}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    directory = run.path / "faults" / scenario / stamp
    session = Session(run, 0, directory=directory)
    actions = Session(run, 0, directory=directory / "actions")
    results = measure(session, ai_wire.flows(run.manifest), actions)
    (directory / "checks.json").write_text(json.dumps(results, indent=2) + "\n")
    return results
