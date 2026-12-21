from __future__ import annotations

import bisect
import re
import subprocess
import time
from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Required, TypedDict, get_args

if TYPE_CHECKING:
    from scripts.runtime import Run

INTERVAL_S = 0.1
REPLY_DEADLINE_S = 1.0
PAYLOAD_BYTES = 120
ICMP_LENGTH = 8 + PAYLOAD_BYTES
RECOVERY_STREAK = 3
MIN_OUTAGE_PROBES = 3
SUSTAINED_REPLIES = 20
RECOVERY_BOUND_S = 3.0
RESTORE_BOUND_S = 60.0
SETTLE_S = 1.0
CLOCK_DRIFT_S = 0.05
MAX_STREAM_S = 300.0
READY_S = 5.0
PING_TIMEOUT_S = 10.0

_STAMP = r"^\[(?P<wall>\d+\.\d+)\] "
_REPLY = re.compile(_STAMP + r"\d+ bytes from (?P<src>[\d.]+): icmp_seq=(?P<seq>\d+) .*time=(?P<ms>[\d.]+) ms(?P<dup> \(DUP!\))?")
_PENDING = re.compile(_STAMP + r"no answer yet for icmp_seq=(?P<seq>\d+)")
_ERROR = re.compile(_STAMP + r"From (?P<src>[\d.]+) icmp_seq=(?P<seq>\d+) (?P<msg>.+)")
_TRANSMITTED = re.compile(r"^(?P<n>\d+) packets transmitted")
_PID = re.compile(r"^pid (?P<pid>\d+)$", re.M)
_STATS = re.compile(r"^(?P<sent>\d+) packets transmitted, (?P<got>\d+) received", re.M)

Outcome = Literal["uninterrupted", "recover", "outage"]


class Marks(TypedDict, total=False):
    start: Required[float]
    inject: float
    injected: float
    repair: float
    repaired: float
    stop: float
    drift: float


@dataclass
class Probe:
    seq: int
    sent_monotonic: float | None = None
    rtt_s: float | None = None
    dups: int = 0
    error: str = ""
    sent_interpolated: bool = False
    first_error_by_source: dict[str, tuple[float, str]] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.rtt_s is not None and self.rtt_s <= REPLY_DEADLINE_S


def parse_ping(text: str, dst: str, wall_minus_monotonic: float) -> list[Probe]:
    probes: dict[int, Probe] = {}
    pending: dict[int, list[float]] = {}
    transmitted = 0
    for line in text.splitlines():
        if m := _REPLY.match(line):
            if m["src"] != dst:
                continue
            p = probes.setdefault(int(m["seq"]), Probe(int(m["seq"])))
            if p.rtt_s is not None or m["dup"]:
                p.dups += 1
                continue
            p.rtt_s = float(m["ms"]) / 1000
            p.sent_monotonic = float(m["wall"]) - wall_minus_monotonic - p.rtt_s
        elif m := _PENDING.match(line):
            # -O prints this for seq N before every attempt to send N+1; ping counts N+1 as sent only after the last copy.
            pending.setdefault(int(m["seq"]), []).append(float(m["wall"]) - wall_minus_monotonic)
        elif m := _ERROR.match(line):
            p = probes.setdefault(int(m["seq"]), Probe(int(m["seq"])))
            p.error = m["msg"]
            p.first_error_by_source.setdefault(m["src"], (float(m["wall"]) - wall_minus_monotonic, m["msg"]))
        elif m := _TRANSMITTED.match(line):
            transmitted = int(m["n"])
    for seq, stamps in pending.items():
        nxt = probes.setdefault(seq + 1, Probe(seq + 1))
        if nxt.sent_monotonic is None:
            nxt.sent_monotonic, nxt.sent_interpolated = stamps[-1], len(stamps) > 1
    last = transmitted or max(probes, default=0)
    ordered = [probes.get(seq) or Probe(seq) for seq in range(1, last + 1)]
    _estimate_sends(ordered)
    return ordered


def _estimate_sends(probes: list[Probe]) -> None:
    known = [p for p in probes if p.sent_monotonic is not None]
    seqs = [p.seq for p in known]
    for p in probes:
        if p.sent_monotonic is not None or not known:
            continue
        i = bisect.bisect(seqs, p.seq)
        lo, hi = (known[i - 1] if i else None), (known[i] if i < len(known) else None)
        if lo and hi:
            p.sent_monotonic = lo.sent_monotonic + (hi.sent_monotonic - lo.sent_monotonic) * (p.seq - lo.seq) / (hi.seq - lo.seq)
        else:
            ref = lo or hi
            p.sent_monotonic = ref.sent_monotonic + (p.seq - ref.seq) * INTERVAL_S
        p.sent_interpolated = True


def tail_streak(probes: list[Probe], since: float, now: float) -> int:
    n = 0
    for p in reversed(probes):
        if p.sent_monotonic is None or p.sent_monotonic < since:
            break
        if p.ok:
            n += 1
        elif n or p.sent_monotonic <= now - REPLY_DEADLINE_S:
            break
    return n


def _trailing(probes: list[Probe], ok: bool) -> list[Probe]:
    run: list[Probe] = []
    for p in reversed(probes):
        if p.ok != ok:
            break
        run.insert(0, p)
    return run


def window(done: list[Probe], lo: float, hi: float, origin: float, *,
           measure_recovery: bool = False, check_spacing: bool = False) -> dict:
    earlier = [p for p in done if p.sent_monotonic < lo]
    ps = [p for p in done if lo <= p.sent_monotonic < hi]
    lost = [p for p in ps if not p.ok]
    gap = _trailing(earlier, ok=False) + lost
    before = [p for p in earlier + ps if p.ok and gap and p.seq < gap[0].seq]
    after = [p for p in ps if gap and p.seq > gap[-1].seq]
    recovered = after[0] if len(after) >= RECOVERY_STREAK else None

    def at(p: Probe) -> dict:
        return {"seq": p.seq, "sent_s": round(p.sent_monotonic - origin, 3), "reply_s": round(p.sent_monotonic + p.rtt_s - origin, 3)}

    arrivals = sorted(((t, src, msg, p) for p in ps for src, (t, msg) in p.first_error_by_source.items()), key=lambda e: e[0])
    first: dict[str, dict] = {}
    for t, src, msg, p in arrivals:
        first.setdefault(src, {"seq": p.seq, "sent_s": round(p.sent_monotonic - origin, 3), "at_s": round(t - origin, 3), "msg": msg})

    result = {
        "from_s": round(lo - origin, 3), "to_s": round(hi - origin, 3),
        "probes": len(ps), "replied": len(ps) - len(lost), "lost": len(lost),
        "lost_seqs": _ranges([p.seq for p in lost]),
        "late": sum(p.rtt_s is not None and not p.ok for p in ps),
        "errors": sum(bool(p.error) for p in ps),
        **({"first_error_by_source": first} if first else {}),
        "duplicates": sum(p.dups for p in ps),
        "estimated_sends": sum(p.sent_interpolated for p in ps),
        "gap_seqs": [gap[0].seq, gap[-1].seq] if gap else None,
        "last_ok_before_gap": at(before[-1]) if before else None,
        "recovered": at(recovered) if recovered else None,
        "tail_streak": len(_trailing(ps, ok=True)),
    }
    if measure_recovery:
        result["recovery_s"] = recovered.sent_monotonic + recovered.rtt_s - lo if recovered else None
    if check_spacing:
        previous = next((p.sent_monotonic for p in reversed(earlier) if not p.sent_interpolated), lo)
        sends = [previous, *(p.sent_monotonic for p in ps if not p.sent_interpolated), hi]
        for left, right in pairwise(sends):
            if right < left or right > left + REPLY_DEADLINE_S:
                result["probe_gap"] = {"from_s": left - origin, "to_s": right - origin, "duration_s": right - left}
                break
    return result


def _ranges(seqs: list[int]) -> list[list[int]]:
    out: list[list[int]] = []
    for s in seqs:
        if out and out[-1][1] == s - 1:
            out[-1][1] = s
        else:
            out.append([s, s])
    return out


def _judge(win: dict, bound: float, lossless: bool) -> bool:
    rec = win["recovery_s"]
    within = win["gap_seqs"] is None or rec is not None and rec <= bound
    return "probe_gap" not in win and win["tail_streak"] >= SUSTAINED_REPLIES and within and not (lossless and win["lost"])


def assess(probes: list[Probe], marks: Marks, expect: Outcome, *,
           recovery_bound_s: float | None = None, source_capture: bool = False) -> dict[str, tuple[bool, dict, dict]]:
    if expect not in get_args(Outcome):
        raise ValueError(f"unknown outcome {expect!r}; expected one of: {', '.join(get_args(Outcome))}")
    start, stop = marks["start"], marks["stop"]
    done = [p for p in probes if p.sent_monotonic is not None and (p.ok or p.sent_monotonic <= stop - REPLY_DEADLINE_S)]
    params = {"interval_s": INTERVAL_S, "reply_deadline_s": REPLY_DEADLINE_S, "streak": RECOVERY_STREAK, "sustain": SUSTAINED_REPLIES,
              "send_times": "reconstructed as reply stamp minus RTT, else the last ping -O stamp printed before "
                            "the send; estimated_sends counts sends after a repeated -O stamp and the interpolated rest"}
    rel = {k: round(v - start, 3) for k, v in marks.items() if k not in ("start", "drift")}
    drift = marks.get("drift")
    out = {
        "clock": (drift is not None and 0 <= drift <= CLOCK_DRIFT_S, {"max_offset_drift_s": CLOCK_DRIFT_S},
                  {"offset_drift_s": drift, "marks_s": rel}),
    }
    base = window(done, start, marks.get("inject", stop), start)
    out["baseline"] = (base["tail_streak"] >= SUSTAINED_REPLIES, {**params, "tail_streak_min": SUSTAINED_REPLIES}, base)
    if "repair" not in marks:
        return out

    lossless = expect == "uninterrupted"
    bound = RECOVERY_BOUND_S if recovery_bound_s is None else recovery_bound_s
    rule = {**params, "outcome": expect, "tail_streak_min": SUSTAINED_REPLIES, "lossless": lossless}
    continuous = expect != "outage" and not source_capture
    fault = window(done, marks["inject"], marks["repair"], start, measure_recovery=expect != "outage",
                   check_spacing=continuous)
    if expect == "outage":
        lo = marks.get("injected", marks["repair"]) + SETTLE_S
        if not source_capture:
            deferred = [p.seq for p in done if p.ok and lo <= p.sent_monotonic < marks["repair"] <= p.sent_monotonic + p.rtt_s]
            if deferred:
                fault["replied_after_repair"] = _ranges(deferred)
                fault["recovered"] = None
                done = [p for p in done if p.seq not in deferred]
        dark = window(done, lo, marks["repair"], start)
        leaked = sum(lo <= p.sent_monotonic and p.rtt_s is not None and not p.ok and p.sent_monotonic + p.rtt_s < marks["repair"]
                     for p in done)
        if dark["late"]:
            dark["late_before_repair"] = leaked
        ok = dark["probes"] >= MIN_OUTAGE_PROBES and dark["replied"] == 0 and not leaked
        out["fault"] = (ok, {**params, "outcome": "no reply while the fault holds", "settle_s": SETTLE_S},
                        {**fault, "dark": dark, "marks_s": rel})
    else:
        ok = _judge(fault, bound, lossless)
        out["fault"] = (ok, {**rule, "recovery_bound_s": bound}, {**fault, "marks_s": rel})

    if expect == "outage":
        bound = RESTORE_BOUND_S
    after = window(done, marks["repair"], stop, start, measure_recovery=True, check_spacing=continuous)
    out["repair"] = (_judge(after, bound, lossless), {**rule, "recovery_bound_s": bound}, after)
    return out


class Stream:
    def __init__(self, run: Run, node: str, src: str, dst: str, log: Path, payload: int = PAYLOAD_BYTES,
                 pmtu: str | None = None, pattern: str | None = None, *, identifier: int | None = None):
        self.run, self.node, self.dst, self.log = run, node, dst, log
        argv = ["docker", "exec", run.container(node), "sh", "-c", 'echo "pid $$"; exec "$@"', "sh",
                "ping", "-n", "-D", "-O", "-i", f"{INTERVAL_S:g}", "-W", f"{REPLY_DEADLINE_S:g}",
                "-s", str(payload), *(["-M", pmtu] if pmtu else []), *(["-p", pattern] if pattern else []),
                *(["-e", str(identifier)] if identifier is not None else []),
                "-c", str(int(MAX_STREAM_S / INTERVAL_S)), "-I", src, dst]
        self.wall_minus_monotonic = time.time() - time.monotonic()
        self.marks: Marks = {"start": time.monotonic()}
        self.exited_early: int | None = None
        with log.open("wb") as out:
            self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, process_group=0)

    def mark(self, name: Literal["inject", "injected", "repair", "repaired", "stop"]) -> float:
        self.marks[name] = time.monotonic()
        return self.marks[name]

    def probes(self) -> list[Probe]:
        return parse_ping(self.log.read_text(errors="replace"), self.dst, self.wall_minus_monotonic)

    def wait_streak(self, since: float, need: int, deadline: float) -> bool:
        while True:
            if tail_streak(self.probes(), since, time.monotonic()) >= need:
                return True
            if time.monotonic() >= deadline or self.proc.poll() is not None:
                return False
            time.sleep(INTERVAL_S)

    def stop(self) -> None:
        self.mark("stop")
        self.exited_early = self.proc.poll()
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
        self.marks["drift"] = round(abs(time.time() - time.monotonic() - self.wall_minus_monotonic), 6)


def capture(run: Run, node: str, ifaces: list[str], bpf: str, seconds: float, out_dir: Path,
            prefix: str = "capture") -> dict[str, tuple[str, str]]:
    files = {i: (out_dir / f"{prefix}-{node}-{i}.txt", out_dir / f"{prefix}-{node}-{i}.err") for i in ifaces}
    procs = []
    for iface, (out, err) in files.items():
        argv = ["docker", "exec", run.container(node), "timeout", f"{seconds:g}",
                "tcpdump", "-n", "-l", "-tt", "-i", iface, bpf]
        with out.open("wb") as o, err.open("wb") as e:
            procs.append(subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=o, stderr=e))
    for p in procs:
        _finish(p, seconds + 10)
    return {i: (out.read_text(errors="replace"), err.read_text(errors="replace")) for i, (out, err) in files.items()}


def capture_pings(run: Run, node: str, bpf: str, pings: dict[str, list[str]], seconds: float, out_dir: Path,
                  prefix: str) -> dict:
    out, err = out_dir / f"{prefix}-{node}-any.txt", out_dir / f"{prefix}-{node}-any.err"
    argv = ["docker", "exec", run.container(node), "timeout", "-s", "INT", f"{seconds:g}",
            "tcpdump", "-n", "-l", "-tt", "-i", "any", bpf]
    start = time.monotonic()
    with out.open("wb") as o, err.open("wb") as e:
        cap = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=o, stderr=e)
    results: dict[str, dict] = {}
    try:
        while not (ready := "listening on any," in err.read_text(errors="replace")):
            if cap.poll() is not None or time.monotonic() - start >= READY_S:
                break
            time.sleep(0.05)
        ready_s = round(time.monotonic() - start, 3)
        for key, argv in pings.items() if ready else ():
            results[key] = ping(run, node, argv, out_dir / f"{prefix}-{node}-{key}.txt")
        pings_s = round(time.monotonic() - start, 3)
    finally:
        _finish(cap, seconds + 10)
    return {"ready": ready, "ready_s": ready_s, "pings_s": pings_s, "pings": results,
            "stdout": out.read_text(errors="replace"), "stderr": err.read_text(errors="replace")}


def ping(run: Run, node: str, argv: list[str], log: Path) -> dict:
    with log.open("wb") as out:
        proc = subprocess.Popen(["docker", "exec", run.container(node), *argv], stdin=subprocess.DEVNULL,
                                stdout=out, stderr=subprocess.STDOUT)
    code = _finish(proc, PING_TIMEOUT_S)
    m = _STATS.search(log.read_text(errors="replace"))
    return {"exit": code, "transmitted": int(m["sent"]) if m else None, "received": int(m["got"]) if m else None}


def _finish(proc: subprocess.Popen, timeout: float) -> int | None:
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
