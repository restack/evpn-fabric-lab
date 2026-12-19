from __future__ import annotations

import re
from dataclasses import asdict

from scripts import fault_probe as ping
from scripts.convergence import Flow
from scripts.fault_wire import ICMP_IPV4_HEADERS
from scripts.runtime import OPTIONAL_CONVERGENCE

SILENT_BOUND_S = 15.0


def contract(flow: Flow, scenario: str) -> dict:
    bound = SILENT_BOUND_S if scenario in OPTIONAL_CONVERGENCE else ping.RECOVERY_BOUND_S
    outage = flow.expect == "outage"
    return {**asdict(flow), "interval_s": ping.INTERVAL_S, "reply_deadline_s": ping.REPLY_DEADLINE_S,
            "streak": ping.RECOVERY_STREAK, "sustain": ping.SUSTAINED_REPLIES,
            "fault_bound_s": None if outage else bound, "settle_s": ping.SETTLE_S if outage else None,
            "repair_bound_s": ping.RESTORE_BOUND_S if outage else bound}


def assess(text: str, paths: list[dict], timing: dict, flow: Flow, scenario: str) -> tuple[dict, list[str]]:
    marks = timing["marks"]
    errors = []
    keys = ("start", "inject", "injected", "repair", "repaired", "stop")
    if any(k not in marks for k in keys) or any(marks[x] > marks[y] for x, y in zip(keys, keys[1:])):
        return {}, ["incomplete or out-of-order fault timestamps"]
    if timing["expect"] != flow.expect:
        errors.append("recorded outcome differs from the planned flow")
    header = (f"PING {flow.dst} ({flow.dst}) from {flow.src} : "
              f"{flow.payload}({flow.payload + ICMP_IPV4_HEADERS}) bytes of data.")
    if [s for s in text.splitlines() if s.startswith(("PING ", "PATTERN:"))] != [f"PATTERN: 0x{flow.pattern}", header]:
        errors.append("ping header does not match source, destination, size or payload pattern")
    if any(int(n) != flow.payload + 8 for n in re.findall(r"^\[[\d.]+\] (\d+) bytes from ", text, re.M)):
        errors.append("wrong ICMP echo reply size")
    probes = ping.parse_ping(text, flow.dst, timing["wall_minus_monotonic_s"])
    stats = ping._STATS.findall(text)
    if stats != [(str(len(paths)), str(sum(bool(row["replies_s"]) for row in paths)))]:
        errors.append(f"ping totals {stats} differ from the capture or are missing")
    if not probes or len(paths) != len(probes):
        return {}, [*errors, f"{len(probes)} ping sequences but {len(paths)} source requests"]
    previous = marks["start"]
    for p, row in zip(probes, paths, strict=True):
        sent, replies = row["sent_s"], row["replies_s"]
        if not previous < sent <= min(previous + ping.REPLY_DEADLINE_S, marks["stop"]):
            errors.append(f"send {p.seq} outside the stream or a probe deadline apart")
        previous = sent
        if p.seq != row["seq"] or len(replies) != int(p.rtt_s is not None) + p.dups:
            errors.append(f"sequence {p.seq} or its replies differ between ping and the capture")
        if p.dups:
            errors.append(f"duplicate replies to {p.seq}")
        if replies:
            if (replies[0] < sent or p.rtt_s is None or abs(p.sent_monotonic - sent) > ping.CLOCK_DRIFT_S
                    or p.ok != (replies[0] - sent <= ping.REPLY_DEADLINE_S)
                    or abs(p.sent_monotonic + p.rtt_s - replies[0]) > ping.CLOCK_DRIFT_S):
                errors.append(f"reply {p.seq} does not match the ping timestamp")
        elif sent > marks["stop"] - ping.REPLY_DEADLINE_S:
            errors.append(f"sequence {p.seq} still pending at stop")
        p.sent_monotonic, p.sent_interpolated = sent, False
        p.rtt_s = replies[0] - sent if replies else None
    if marks["stop"] - previous > ping.REPLY_DEADLINE_S:
        errors.append("no probes in the final reply interval")
    result = ping.assess(probes, marks, flow.expect, source_capture=True,
                         recovery_bound_s=contract(flow, scenario)["fault_bound_s"])
    for key, boundary in (("baseline", "inject"), ("fault", "repair"), ("repair", "stop")):
        passed, rule, seen = result[key]
        if "tail_streak_min" not in rule:
            continue
        tail = [p for p in probes if p.sent_monotonic < marks[boundary]]
        for i, p in enumerate(tail[len(tail) - seen["tail_streak"]:]):
            if not p.ok or p.sent_monotonic + p.rtt_s >= marks[boundary]:
                seen["tail_streak"] = i
                if i < ping.RECOVERY_STREAK and "recovery_s" in seen:
                    seen.update(recovered=None, recovery_s=None)
                result[key] = (passed and i >= rule["tail_streak_min"], rule, seen)
                break
    for _, rule, _ in result.values():
        if "send_times" in rule:
            rule["send_times"] = "requests and replies at the source access port, pcap timestamps converted to monotonic seconds"
    return result, errors
