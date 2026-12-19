from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from scripts import fault
from scripts.convergence import Flow, matches
from scripts.fault_probe import SUSTAINED_REPLIES
from scripts.verify import PROBE_ERRORS, Session
from scripts.verify_underlay import nodes

STATE_TIMEOUT_S = 20.0
Observation = Callable[[Session], tuple[dict, dict]]
Repair = Callable[[dict, dict], tuple[str, tuple[str, ...]] | None]


class Sample(Session):
    def __init__(self, lab: fault.FaultRun, directory: Path, deadline: float):
        super().__init__(lab.run, 0, directory=directory)
        self.origin, self.deadline = lab.origin, deadline
        self.commands: list[dict] = []

    def exec(self, node: str, *argv: str, timeout: float = 10) -> str:
        start = time.monotonic()
        if start >= self.deadline:
            raise TimeoutError(f"deadline reached before {node} {' '.join(argv)}")
        entry = {"node": node, "argv": list(argv), "start_s": start - self.origin}
        self.commands.append(entry)
        self._check_id = str(len(self.commands))
        try:
            return super().exec(node, *argv, timeout=min(timeout, self.deadline - start))
        finally:
            entry["end_s"] = time.monotonic() - self.origin
            if len(self._evidence) == len(self.commands):
                entry["file"] = self._evidence[-1]


def baseline_timeout(lab: fault.FaultRun, name: str, flow: Flow) -> None:
    key = f"fault.{name}.baseline.timeout"
    deadline = time.monotonic() + fault.BASELINE_DEADLINE_S
    sample = Sample(lab, lab.dir / key, deadline)
    errors = []
    for node in nodes(lab.run.manifest, "leaf"):
        for command in (
            ("ip", "-j", "neigh", "show"),
            ("ip", "-j", "route", "show", "table", "all"),
            ("bridge", "-j", "fdb", "show"),
            ("vtysh", "-c", "show bgp l2vpn evpn route detail type 2 json"),
            ("vtysh", "-c", "show bgp l2vpn evpn route detail type 5 json"),
        ):
            try:
                sample.exec(node, *command)
            except PROBE_ERRORS as exc:
                errors.append(str(exc))
    lab.add(key, False, flow.node, {"deadline_s": fault.BASELINE_DEADLINE_S, "replies": SUSTAINED_REPLIES},
            {"error": f"{name} did not establish a stable baseline to {flow.dst}", "read_errors": errors,
             "snapshot": lab.save(key + "/commands.json", sample.commands)})


def _observe(lab: fault.FaultRun, check_id: str, measure: Observation, history: list, deadline: float):
    name = f"{check_id}/{len(history) + 1}"
    sample = Sample(lab, lab.dir / name, deadline)
    entry = {"commands": sample.commands, "start_s": time.monotonic() - lab.origin, "passed": False}
    history.append(entry)
    try:
        expected, observed = measure(sample)
        entry["expected"] = lab.save(name + "/expected.json", expected)
        entry["view"] = lab.save(name + "/observed.json", observed)
        entry["passed"] = bool(sample.commands and expected) and matches(expected, observed)
        if not entry["passed"]:
            entry["mismatch"] = sorted(k for k in expected.keys() | observed.keys()
                                       if k not in expected or k not in observed or not matches(expected[k], observed[k]))
        return expected, observed
    except PROBE_ERRORS as exc:
        entry["error"] = f"{type(exc).__name__}: {exc}"
        return None, None
    finally:
        now = time.monotonic()
        entry["end_s"] = now - lab.origin
        entry["passed"] &= now <= deadline
        lab.save(check_id + ".json", history)


def poll_many(lab: fault.FaultRun, checks: dict[str, Observation], *, since: float, timeout: float,
              repair: Repair | None = None) -> dict:
    deadline = since + timeout
    history: dict[str, list] = {}
    for key in checks:
        (lab.dir / key).mkdir()
        history[key] = []
    completed = {}
    while len(completed) < len(checks):
        for key, measure in checks.items():
            if key in completed:
                continue
            expected, observed = _observe(lab, key, measure, history[key], deadline)
            entry = history[key][-1]
            if entry["passed"]:
                completed[key] = observed
            elif repair and expected and time.monotonic() < deadline:
                cmd = repair(expected, observed)
                if cmd is not None:
                    repair = None
                    try:
                        lab.act(*cmd)
                    except RuntimeError as exc:
                        entry["error"] = str(exc)
                        lab.save(key + ".json", history[key])
                        completed[key] = None
        if len(completed) == len(checks) or deadline - time.monotonic() <= fault.POLL_S:
            break
        time.sleep(fault.POLL_S)
    for key, samples in history.items():
        entry = samples[-1]
        routers = sorted({cmd["node"] for attempt in samples for cmd in attempt["commands"]})
        rule = {"deadline_s": timeout, "view": entry.get("expected"), "mismatch": []}
        result = {"value": {k: entry[k] for k in ("view", "mismatch", "error") if k in entry},
                  "attempts": len(samples), "first_at_s": samples[0]["end_s"],
                  "at_s": entry["end_s"], "after_s": entry["end_s"] - (since - lab.origin)}
        if "error" in entry and "mismatch" not in entry:
            for attempt in range(len(samples) - 1, 0, -1):
                previous = samples[attempt - 1]
                if previous.get("mismatch"):
                    result["previous_mismatch"] = {
                        "attempt": attempt, "mismatch": previous["mismatch"],
                        "expected": previous["expected"], "view": previous["view"],
                    }
                    break
        lab.add(key, entry["passed"], ",".join(routers) or "leaf1", rule, result, lab.rel(key + ".json"))
    return completed


def poll(lab: fault.FaultRun, check_id: str, measure: Observation, *, since: float, timeout: float,
         repair: Repair | None = None) -> dict | None:
    return poll_many(lab, {check_id: measure}, since=since, timeout=timeout, repair=repair).get(check_id)


def configs(lab: fault.FaultRun, phase: Literal["before", "restored"]) -> bool:
    routers = nodes(lab.run.manifest, "leaf", "spine", "ce")
    check_id = "fault.config." + phase
    directory = lab.dir / check_id
    directory.mkdir()
    results, evidence = {}, []
    for node in routers:
        path = directory / (node + ".txt")
        try:
            text = lab.run.exec(node, "vtysh", "-c", "show running-config")
            path.write_text(text)
            results[node] = (f"hostname {node}" in text.splitlines()
                             and (phase == "before" or (lab.dir / "fault.config.before" / path.name).read_bytes() == text.encode()))
        except (OSError, RuntimeError) as exc:
            path = path.with_suffix(".err")
            path.write_text(str(exc))
            results[node] = {"error": str(exc)}
        evidence.append(lab.rel(str(path.relative_to(lab.dir))))
    expected = dict.fromkeys(routers, True)
    return lab.add(check_id, results == expected, ",".join(routers), expected, results, " ".join(evidence))
