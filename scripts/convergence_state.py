from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from scripts import fault
from scripts.convergence import matches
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


def poll(lab: fault.FaultRun, check_id: str, measure: Observation, *, since: float, deadline: float,
         repair: Repair | None = None) -> dict | None:
    history: list[dict] = []
    folder = lab.dir / check_id
    folder.mkdir()
    while True:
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
        except PROBE_ERRORS as exc:
            entry["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            now = time.monotonic()
            entry["end_s"] = now - lab.origin
            entry["passed"] &= now <= deadline
            evidence = lab.save(check_id + ".json", history)
        if entry["passed"] or now >= deadline:
            break
        if repair and "mismatch" in entry:
            cmd = repair(expected, observed)
            if cmd is not None:
                repair = None
                try:
                    lab.act(*cmd)
                except RuntimeError as exc:
                    entry["error"] = str(exc)
                    lab.save(check_id + ".json", history)
                    break
        remaining = deadline - time.monotonic()
        if remaining <= fault.POLL_S:
            break
        time.sleep(fault.POLL_S)
    routers = sorted({cmd["node"] for poll in history for cmd in poll["commands"]})
    expected_state = {"deadline_s": deadline - since, "view": entry.get("expected"), "mismatch": []}
    result = {"value": {k: entry[k] for k in ("view", "mismatch", "error") if k in entry},
              "attempts": len(history), "first_at_s": history[0]["end_s"],
              "at_s": entry["end_s"], "after_s": now - since}
    lab.add(check_id, entry["passed"], ",".join(routers) or "leaf1", expected_state, result, evidence)
    return observed if entry["passed"] else None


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
