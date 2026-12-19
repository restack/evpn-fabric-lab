from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass

from scripts import kube, verify_kube_wire
from scripts.runtime import Run

INTERVAL_S = 0.5
DEADLINE_S = 2
STREAK = 3
BOUND_S = 45
CONTRACT = {
    "minimum_interval_s": INTERVAL_S, "reply_deadline_s": DEADLINE_S, "streak": STREAK, "bound_s": BOUND_S,
    "clock": "host monotonic seconds, from curl dispatch to docker exec completion, one request at a time",
}


def backend(run: Run, sample: dict) -> str | None:
    if sample["end_s"] < sample["start_s"]:
        raise ValueError("invalid request timestamps")
    if sample["exit"] in (7, 28) and sample["status"] == 0 and not sample["body"]:
        return None
    if (sample["exit"] or sample["status"] != 200 or sample["src"] != run.manifest["nodes"]["client"]["ip"]
            or sample["body"] not in kube.workers(run.name).values()):
        raise ValueError(f"unexpected reply to request {sample['seq']}: {sample}")
    if sample["end_s"] - sample["start_s"] > DEADLINE_S:
        raise ValueError(f"late reply to request {sample['seq']}")
    return sample["body"]


def assess(run: Run, samples: list[dict], changes: list[dict]) -> list[dict]:
    if not changes or not samples or len({s["nonce"] for s in samples}) != len(samples):
        raise ValueError("missing or repeated HTTP requests")
    if [s["seq"] for s in samples] != list(range(1, len(samples) + 1)):
        raise ValueError("missing or duplicate sequence number")
    for a, b in zip(samples, samples[1:]):
        if b["start_s"] < max(a["end_s"], a["start_s"] + INTERVAL_S - 0.001):
            raise ValueError("invalid probe cadence")
    replies = {s["seq"]: backend(run, s) for s in samples}
    summary = []
    for index, change in enumerate(changes):
        start, end = change["start_s"], change["end_s"]
        stop = changes[index + 1]["start_s"] if index + 1 < len(changes) else float("inf")
        if not 0 <= start <= end <= stop:
            raise ValueError("invalid change timestamps")
        window = [s for s in samples if start <= s["start_s"] < stop]
        wanted = change["backend"]
        stable = []
        misses = []
        for s in window:
            got = replies[s["seq"]]
            if got is None:
                misses.append(s["seq"])
            if s["start_s"] < end:
                continue
            if got == wanted:
                stable.append(s)
            else:
                if wanted is None and len(stable) >= STREAK:
                    raise ValueError("VIP responded while the outage persisted")
                stable.clear()
        if len(stable) < STREAK or stable[STREAK - 1]["end_s"] > start + BOUND_S:
            raise ValueError(f"{change['name']} did not settle on {wanted} within {BOUND_S}s")
        if change["uninterrupted"] and any(replies[s["seq"]] != wanted for s in window):
            raise ValueError(f"{change['name']} changed or lost a reply")
        last = [s for s in samples if misses and s["seq"] < misses[0] and replies[s["seq"]]]
        summary.append({
            "name": change["name"], "backend": wanted, "requests": len(window), "lost": misses, "duplicates": 0,
            "last_before_gap": last[-1]["seq"] if last else None, "first_stable": stable[0]["seq"],
            "first_stable_s": stable[0]["end_s"] - start,
        })
    return summary


@dataclass(frozen=True)
class Target:
    name: str
    backend: str | None
    uninterrupted: bool = False


class Series:
    def __init__(self, run: Run, origin: float):
        self.run, self.origin = run, origin
        self.samples: list[dict] = []
        self.changes: list[dict] = []
        self.done = threading.Event()
        self.error: Exception | None = None
        self.thread = threading.Thread(target=self._record)

    def _record(self) -> None:
        vip = self.run.manifest["kubernetes"]["vip"]
        try:
            while not self.done.is_set():
                start = time.monotonic()
                result = verify_kube_wire.request(self.run, "client", vip, secrets.token_hex(6))
                result.update(seq=len(self.samples) + 1, start_s=start - self.origin, end_s=time.monotonic() - self.origin)
                self.samples.append(result)
                self.done.wait(max(0, start + INTERVAL_S - time.monotonic()))
        except Exception as exc:
            self.error = exc

    def begin(self, target: Target) -> None:
        self.changes.append({
            "name": target.name, "backend": target.backend, "uninterrupted": target.uninterrupted,
            "start_s": time.monotonic() - self.origin,
        })

    def settle(self) -> None:
        change = self.changes[-1]
        change["end_s"] = time.monotonic() - self.origin
        while time.monotonic() - self.origin <= change["start_s"] + BOUND_S:
            if self.error:
                raise self.error
            tail = self.samples[-STREAK:]
            if (len(tail) == STREAK and tail[0]["start_s"] >= change["end_s"]
                    and all(backend(self.run, s) == change["backend"] for s in tail)):
                return
            time.sleep(0.1)
        raise TimeoutError(f"{change['name']} did not settle on {change['backend']}")

    def start(self, name: str) -> None:
        self.begin(Target("baseline", name, uninterrupted=True))
        self.thread.start()
        self.settle()

    def stop(self) -> None:
        self.done.set()
        if self.thread.ident is not None:
            self.thread.join()
