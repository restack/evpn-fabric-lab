from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from scripts import verify_irb, verify_l2, verify_mh, verify_overlay, verify_static, verify_tenants, verify_underlay
from scripts.runtime import LABS, Interrupted, Run

POLL_INTERVAL = 1.0
PROBE_ERRORS = (OSError, RuntimeError, LookupError, ValueError, TypeError, AttributeError)

Probe = Callable[[], "tuple[bool, Any]"]


class Session:
    def __init__(self, run: Run, timeout: float, *, directory: Path | None = None) -> None:
        self.run = run
        self.manifest = run.manifest
        self.deadline = time.monotonic() + timeout
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        self.dir = directory if directory is not None else run.path / "verify" / stamp
        self.dir.mkdir(parents=True)
        self._check_id = "adhoc"
        self._evidence: list[str] = []
        self._cleanup_errors: list[str] | None = None

    def save(self, node: str, name: str, data: str | bytes) -> str:
        path = self.dir / node / self._check_id / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data)
        return self.evidence(path)

    def evidence(self, path: Path) -> str:
        rel = path.relative_to(self.run.path).as_posix()
        if rel not in self._evidence:
            self._evidence.append(rel)
        return rel

    def cleanup(self, check_id: str, node: str, expected: Any, probe: Probe) -> dict:
        self._cleanup_errors = []
        try:
            result = self.check(check_id, node, expected, probe, retry=False)
            if self._cleanup_errors:
                result["passed"] = False
                result["error"] = "\n".join(filter(None, [result.get("error"), *self._cleanup_errors]))
            return result
        finally:
            self._cleanup_errors = None

    def _save_command(self, node: str, name: str, data: str) -> None:
        try:
            self.save(node, name, data)
        except OSError as exc:
            if self._cleanup_errors is None:
                raise
            self._cleanup_errors.append(f"Could not save {node}/{name}: {exc}")

    def exec(self, node: str, *argv: str, timeout: float = 10) -> str:
        words = argv[2:] if argv[:2] == ("vtysh", "-c") else argv
        name = re.sub(r"[^A-Za-z0-9.]+", "-", " ".join(words)).strip("-")[:120]
        try:
            out = self.run.exec(node, *argv, timeout=timeout)
        except RuntimeError as exc:
            self._save_command(node, name + ".err", f"{exc}\n")
            raise
        self._save_command(node, name + (".json" if "json" in words[-1].split() or "-j" in words else ".txt"), out)
        return out

    def vtysh(self, node: str, command: str) -> dict:
        reply = json.loads(self.exec(node, "vtysh", "-c", command))
        if not isinstance(reply, dict):
            raise TypeError(f"`{command}` printed a JSON {type(reply).__name__}, not an object")
        return reply

    def iproute_json(self, node: str, tool: str, *args: str) -> list[dict]:
        out = self.exec(node, tool, "-j", *args)
        reply = json.loads(out) if out.strip() else None
        if not isinstance(reply, list) or not all(isinstance(row, dict) for row in reply):
            raise ValueError(f"`{tool} -j {' '.join(args)}` printed {out.strip()[:80]!r}, not a JSON list of objects")
        return reply

    def check(self, check_id: str, node: str, expected: Any, probe: Probe, *, retry: bool = True) -> dict:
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


def verify(run: Run, *, timeout: float = 45, learn: bool = True) -> list[dict]:
    session = Session(run, timeout)
    try:
        checks = _checks(session, learn)
    except Interrupted as exc:
        _record(session, exc.checks)
        raise
    _record(session, checks)
    return checks


def _record(session: Session, checks: list[dict]) -> None:
    (session.dir / "checks.json").write_text(json.dumps(checks, indent=2) + "\n")


def _checks(session: Session, learn: bool) -> list[dict]:
    manifest = session.manifest
    spec = LABS[manifest["lab"]]
    if spec.kubernetes:
        from scripts import verify_kube

        return verify_kube.checks(session)
    if spec.multihoming:
        return verify_mh.checks(session)
    if spec.tenant_case:
        return verify_tenants.checks(session)
    if spec.case:
        return verify_irb.checks(session)
    if spec.svi:
        return verify_l2.checks(session, learn=learn)
    checks = list(verify_underlay.checks(session))
    if manifest["overlay"] == "none":
        return checks + verify_underlay.overlay_absent(session)
    if manifest["overlay"] == "static":
        return checks + verify_static.checks(session)
    return checks + verify_overlay.checks(session)
