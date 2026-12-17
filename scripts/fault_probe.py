"""Numbered ping streams and bounded tcpdump captures inside lab nodes, plus pure loss analysis.

Every time is on the host monotonic clock. ping -D stamps lines with the shared kernel wall
clock; the stream converts them with the wall/monotonic offset taken at start and reports how
far that offset drifted by the end.
"""
from __future__ import annotations

import bisect
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal, get_args

if TYPE_CHECKING:
    from scripts.runtime import Run

INTERVAL = 0.1        # seconds between probes
REPLY_DEADLINE = 1.0  # a reply later than this after its send counts as lost
PAYLOAD = 120         # ICMP payload bytes; ICMP length 128 tags probe packets in captures
STREAK = 3            # consecutive replies that confirm recovery
SUSTAIN = 20          # consecutive replies that define a stable or sustained stream
RECOVERY_BOUND = 3.0  # injection or repair start -> first reply of recovery, unless the fault is a deliberate outage
RESTORE_BOUND = 60.0  # repair start -> first reply of recovery after a deliberate outage, and control-plane return
SETTLE = 1.0          # seconds after injection before an outage must be total
CLOCK_DRIFT = 0.05    # allowed change of the wall/monotonic offset across one stream
MAX_STREAM = 300.0    # the ping exits on its own after this many seconds of probes

_STAMP = r"^\[(?P<ts>\d+\.\d+)\] "
_REPLY = re.compile(_STAMP + r"\d+ bytes from (?P<src>[\d.]+): icmp_seq=(?P<seq>\d+) .*time=(?P<ms>[\d.]+) ms(?P<dup> \(DUP!\))?")
_PENDING = re.compile(_STAMP + r"no answer yet for icmp_seq=(?P<seq>\d+)")
_ERROR = re.compile(_STAMP + r"From [\d.]+ icmp_seq=(?P<seq>\d+) (?P<msg>.+)")
_TRANSMITTED = re.compile(r"^(?P<n>\d+) packets transmitted")
_PID = re.compile(r"^pid (?P<pid>\d+)$", re.M)

Outcome = Literal["uninterrupted", "recover", "outage"]


@dataclass
class Probe:
    seq: int
    sent: float | None = None  # monotonic send time
    rtt: float | None = None   # seconds until the first reply
    dups: int = 0
    error: str = ""
    estimated: bool = False    # send time interpolated between measured neighbours

    @property
    def ok(self) -> bool:
        return self.rtt is not None and self.rtt <= REPLY_DEADLINE


def parse_ping(text: str, dst: str, offset: float) -> list[Probe]:
    """Probes 1..N from `ping -n -D -O` output; `offset` is wall minus monotonic time."""
    probes: dict[int, Probe] = {}
    transmitted = 0
    for line in text.splitlines():
        if m := _REPLY.match(line):
            if m["src"] != dst:
                continue
            p = probes.setdefault(int(m["seq"]), Probe(int(m["seq"])))
            if p.rtt is not None or m["dup"]:
                p.dups += 1
                continue
            p.rtt = float(m["ms"]) / 1000
            p.sent = float(m["ts"]) - offset - p.rtt
        elif m := _PENDING.match(line):
            # -O prints this for seq N just before it sends N+1.
            probes.setdefault(int(m["seq"]), Probe(int(m["seq"])))
            nxt = probes.setdefault(int(m["seq"]) + 1, Probe(int(m["seq"]) + 1))
            if nxt.sent is None:
                nxt.sent = float(m["ts"]) - offset
        elif m := _ERROR.match(line):
            probes.setdefault(int(m["seq"]), Probe(int(m["seq"]))).error = m["msg"]
        elif m := _TRANSMITTED.match(line):
            transmitted = int(m["n"])
    last = max([transmitted, *probes])
    ordered = [probes.get(seq) or Probe(seq) for seq in range(1, last + 1)]
    _estimate_sends(ordered)
    return ordered


def _estimate_sends(probes: list[Probe]) -> None:
    known = [p for p in probes if p.sent is not None]
    seqs = [p.seq for p in known]
    for p in probes:
        if p.sent is not None or not known:
            continue
        i = bisect.bisect(seqs, p.seq)
        lo, hi = (known[i - 1] if i else None), (known[i] if i < len(known) else None)
        if lo and hi:
            p.sent = lo.sent + (hi.sent - lo.sent) * (p.seq - lo.seq) / (hi.seq - lo.seq)
        else:
            ref = lo or hi
            p.sent = ref.sent + (p.seq - ref.seq) * INTERVAL
        p.estimated = True


def tail_streak(probes: list[Probe], since: float, now: float) -> int:
    """Consecutive answered probes sent at or after `since`, ending at the newest answer."""
    n = 0
    for p in reversed(probes):
        if p.sent is None or p.sent < since:
            break
        if p.ok:
            n += 1
        elif n or p.sent <= now - REPLY_DEADLINE:
            break
    return n


def _trailing(probes: list[Probe], ok: bool) -> list[Probe]:
    run: list[Probe] = []
    for p in reversed(probes):
        if p.ok != ok:
            break
        run.insert(0, p)
    return run


def window(done: list[Probe], lo: float, hi: float, origin: float) -> dict:
    """Loss, duplicates and recovery points of the probes sent in [lo, hi), times relative to origin.

    The gap spans the window's lost probes plus any loss run that reaches the window start, so a
    window opening inside an outage still reports the last reply before it and the first reply
    of the recovery streak.
    """
    earlier = [p for p in done if p.sent < lo]
    ps = [p for p in done if lo <= p.sent < hi]
    lost = [p for p in ps if not p.ok]
    gap = _trailing(earlier, ok=False) + lost
    before = [p for p in earlier + ps if p.ok and gap and p.seq < gap[0].seq]
    after = [p for p in ps if gap and p.seq > gap[-1].seq]

    def at(p: Probe) -> dict:
        return {"seq": p.seq, "sent_s": round(p.sent - origin, 3), "reply_s": round(p.sent + p.rtt - origin, 3)}

    return {
        "from_s": round(lo - origin, 3), "to_s": round(hi - origin, 3),
        "probes": len(ps), "replied": len(ps) - len(lost), "lost": len(lost),
        "lost_seqs": _ranges([p.seq for p in lost]),
        "late": sum(p.rtt is not None and not p.ok for p in ps),
        "errors": sum(bool(p.error) for p in ps),
        "duplicates": sum(p.dups for p in ps),
        "estimated_sends": sum(p.estimated for p in ps),
        "gap_seqs": [gap[0].seq, gap[-1].seq] if gap else None,
        "last_ok_before_gap": at(before[-1]) if before else None,
        "recovered": at(after[0]) if len(after) >= STREAK else None,
        "tail_streak": len(_trailing(ps, ok=True)),
    }


def _ranges(seqs: list[int]) -> list[list[int]]:
    out: list[list[int]] = []
    for s in seqs:
        if out and out[-1][1] == s - 1:
            out[-1][1] = s
        else:
            out.append([s, s])
    return out


def _judge(win: dict, ref: float, bound: float, lossless: bool) -> tuple[bool, float | None]:
    """(passed, recovery_s): the window ends in SUSTAIN replies, loses nothing if lossless, and a gap, if any,
    ends in a recovery streak whose first reply comes within `bound` seconds of `ref`. No gap, no recovery_s."""
    rec = round(win["recovered"]["reply_s"] - ref, 3) if win["recovered"] else None
    within = win["gap_seqs"] is None or rec is not None and rec <= bound
    return win["tail_streak"] >= SUSTAIN and within and not (lossless and win["lost"]), rec


def assess(probes: list[Probe], marks: dict[str, float], expect: Outcome) -> dict[str, tuple[bool, dict, dict]]:
    """Judge a finished stream against its expected outcome.

    uninterrupted: no probe lost after injection or after repair. recover: loss caused by the injection and
    loss caused by the repair each end within RECOVERY_BOUND. outage: no reply from SETTLE after injection
    until repair, then recovery within RESTORE_BOUND of repair.
    marks: start, stop, drift and, once a fault ran, inject, injected, repair. Probes still within the
    reply deadline at stop are incomplete and left out.
    """
    if expect not in get_args(Outcome):
        raise ValueError(f"unknown outcome {expect!r}; expected one of: {', '.join(get_args(Outcome))}")
    start, stop = marks["start"], marks["stop"]
    done = [p for p in probes if p.sent is not None and (p.ok or p.sent <= stop - REPLY_DEADLINE)]
    params = {"interval_s": INTERVAL, "reply_deadline_s": REPLY_DEADLINE, "streak": STREAK, "sustain": SUSTAIN,
              "send_times": "reconstructed as reply stamp minus RTT, else the ping -O stamp printed just before "
                            "the next send; estimated_sends counts the interpolated rest"}
    rel = {k: round(v - start, 3) for k, v in marks.items() if k not in ("start", "drift")}
    out = {
        "clock": (marks.get("drift", 1e9) <= CLOCK_DRIFT, {"max_offset_drift_s": CLOCK_DRIFT},
                  {"offset_drift_s": marks.get("drift"), "marks_s": rel}),
    }
    base = window(done, start, marks.get("inject", stop), start)
    out["baseline"] = (base["tail_streak"] >= SUSTAIN, {**params, "tail_streak_min": SUSTAIN}, base)
    if "repair" not in marks:
        return out

    inject, repair = marks["inject"] - start, marks["repair"] - start
    lossless = expect == "uninterrupted"
    rule = {**params, "outcome": expect, "tail_streak_min": SUSTAIN, "lossless": lossless}
    fault = window(done, marks["inject"], marks["repair"], start)
    if expect == "outage":
        dark = window(done, marks.get("injected", marks["repair"]) + SETTLE, marks["repair"], start)
        ok = dark["probes"] >= STREAK and dark["replied"] == 0
        out["fault"] = (ok, {**params, "outcome": "no reply while the fault holds", "settle_s": SETTLE},
                        {**fault, "dark": dark, "marks_s": rel})
    else:
        ok, rec = _judge(fault, inject, RECOVERY_BOUND, lossless)
        out["fault"] = (ok, {**rule, "recovery_bound_s": RECOVERY_BOUND}, {**fault, "recovery_s": rec, "marks_s": rel})

    bound = RESTORE_BOUND if expect == "outage" else RECOVERY_BOUND
    after = window(done, marks["repair"], stop, start)
    ok, rec = _judge(after, repair, bound, lossless)
    out["repair"] = (ok, {**rule, "recovery_bound_s": bound}, {**after, "recovery_s": rec})
    return out


class Stream:
    """A numbered ping from `src` to `dst` inside `node`, logged raw to `log` and parsed on demand."""

    def __init__(self, run: Run, node: str, src: str, dst: str, log: Path):
        self.run, self.node, self.dst, self.log = run, node, dst, log
        argv = ["docker", "exec", run.container(node), "sh", "-c", 'echo "pid $$"; exec "$@"', "sh",
                "ping", "-n", "-D", "-O", "-i", f"{INTERVAL:g}", "-W", f"{REPLY_DEADLINE:g}",
                "-s", str(PAYLOAD), "-c", str(int(MAX_STREAM / INTERVAL)), "-I", src, dst]
        self.offset = time.time() - time.monotonic()
        self.marks = {"start": time.monotonic()}
        with log.open("wb") as out:
            self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, process_group=0)

    def mark(self, name: str) -> float:
        self.marks[name] = time.monotonic()
        return self.marks[name]

    def probes(self) -> list[Probe]:
        return parse_ping(self.log.read_text(errors="replace"), self.dst, self.offset)

    def wait_streak(self, since: float, need: int, deadline: float) -> bool:
        while True:
            if tail_streak(self.probes(), since, time.monotonic()) >= need:
                return True
            if time.monotonic() >= deadline or self.proc.poll() is not None:
                return False
            time.sleep(INTERVAL)

    def stop(self) -> None:
        self.mark("stop")
        pid = _PID.search(self.log.read_text(errors="replace"))
        if pid and self.proc.poll() is None:
            try:
                self.run.exec(self.node, "kill", "-INT", pid["pid"])
            except RuntimeError:
                pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.marks["drift"] = round(abs(time.time() - time.monotonic() - self.offset), 6)


def capture(run: Run, node: str, ifaces: list[str], bpf: str, seconds: float, out_dir: Path,
            prefix: str = "capture") -> dict[str, tuple[str, str]]:
    """Run one bounded tcpdump per interface concurrently; return {iface: (stdout, stderr)}, also saved in out_dir."""
    files = {i: (out_dir / f"{prefix}-{node}-{i}.txt", out_dir / f"{prefix}-{node}-{i}.err") for i in ifaces}
    procs = []
    for iface, (out, err) in files.items():
        argv = ["docker", "exec", run.container(node), "timeout", f"{seconds:g}",
                "tcpdump", "-n", "-l", "-tt", "-i", iface, bpf]
        with out.open("wb") as o, err.open("wb") as e:
            procs.append(subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=o, stderr=e))
    for p in procs:
        try:
            p.wait(timeout=seconds + 10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    return {i: (out.read_text(errors="replace"), err.read_text(errors="replace")) for i, (out, err) in files.items()}
