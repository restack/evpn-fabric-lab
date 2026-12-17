"""Bounded verification of a running lab: FRR state, kernel state and forwarding."""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable

from scripts import verify_overlay, verify_underlay

if TYPE_CHECKING:
    from scripts.runtime import Run

POLL_INTERVAL = 1.0
PROBE_ERRORS = (OSError, RuntimeError, LookupError, ValueError, TypeError)

Probe = Callable[[], "tuple[bool, Any]"]


class Session:
    """One verification pass: a shared deadline and timestamped command snapshots."""

    def __init__(self, run: Run, timeout: float) -> None:
        self.run = run
        self.manifest = run.manifest
        self.deadline = time.monotonic() + timeout
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        self.dir = run.path / "verify" / stamp
        self.dir.mkdir(parents=True)
        self._check_id = "adhoc"
        self._evidence: list[str] = []

    def save(self, node: str, name: str, data: str | bytes) -> str:
        path = self.dir / node / self._check_id / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data)
        rel = path.relative_to(self.run.path).as_posix()
        if rel not in self._evidence:
            self._evidence.append(rel)
        return rel

    def exec(self, node: str, *argv: str, timeout: float = 10) -> str:
        """Run argv on node and keep its raw output (or error) as evidence."""
        words = argv[2:] if argv[:2] == ("vtysh", "-c") else argv
        name = re.sub(r"[^A-Za-z0-9.]+", "-", " ".join(words)).strip("-")[:120]
        try:
            out = self.run.exec(node, *argv, timeout=timeout)
        except RuntimeError as exc:
            self.save(node, name + ".err", f"{exc}\n")
            raise
        self.save(node, name + (".json" if "json" in words[-1].split() or "-j" in words else ".txt"), out)
        return out

    def vtysh(self, node: str, command: str) -> Any:
        return json.loads(self.exec(node, "vtysh", "-c", command))

    def ip_json(self, node: str, tool: str, *args: str) -> list:
        """`ip -j ...` or `bridge -j ...`, which print a JSON list, `[]` when nothing matches."""
        out = self.exec(node, tool, "-j", *args)
        reply = json.loads(out) if out.strip() else None
        if not isinstance(reply, list):
            raise ValueError(f"`{tool} -j {' '.join(args)}` printed {out.strip()[:80]!r}, not a JSON list")
        return reply

    def check(self, check_id: str, node: str, expected: Any, probe: Probe, *, retry: bool = True) -> dict:
        """Run probe until it passes or the deadline expires; an error is a failed attempt."""
        attempts = 0
        while True:
            attempts += 1
            self._check_id, self._evidence = check_id, []
            error = None
            try:
                passed, observed = probe()
            except PROBE_ERRORS as exc:
                passed, observed, error = False, None, f"{type(exc).__name__}: {exc}"
            remaining = self.deadline - time.monotonic()
            if passed or not retry or remaining <= 0:
                break
            time.sleep(min(POLL_INTERVAL, remaining))
        result = {
            "id": check_id,
            "passed": bool(passed),
            "node": node,
            "expected": expected,
            "observed": observed,
            "evidence": " ".join(self._evidence),
            "attempts": attempts,
        }
        if error:
            result["error"] = error
        return result


def verify(run: Run, *, timeout: float = 45) -> list[dict]:
    """Check the lab against its manifest, polling each condition until the shared deadline."""
    session = Session(run, timeout)
    checks = verify_underlay.checks(session)
    if run.manifest["overlay"] == "none":
        checks += verify_underlay.overlay_absent(session)
    else:
        checks += verify_overlay.checks(session)
    (session.dir / "checks.json").write_text(json.dumps(checks, indent=2) + "\n")
    return checks
