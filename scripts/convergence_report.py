"""Summarize Lab 07 results.json files offline."""

import argparse
import json
from collections import defaultdict
from math import isfinite
from pathlib import Path
from statistics import median

from scripts.fault_probe import MIN_OUTAGE_PROBES
from scripts.runtime import CONVERGENCE_POLLS, CORE_CONVERGENCE, OPTIONAL_CONVERGENCE

LAB = "07-failure-convergence"
PHASES = ("pre", "inject", "post")
FLOWS = ("probe", "control")
WINDOWS = ("fault", "repair")
POLLS = {"carrier": "detect.carrier", "bfd": "detect.bfd", "peer": "detect.peer",
         "route": "detect.route", "state": "state.during"}
OUTAGE = "no reply while the fault holds"
TIMESTAMP_RESOLUTION_S = 0.001


def valid_seconds(value):
    return type(value) in (float, int) and isfinite(value) and value >= 0


def observed(check):
    value = check.get("observed")
    return value if isinstance(value, dict) else {}


def consistent_recovery(data, recovered):
    start, end = data.get("from_s"), data.get("to_s")
    sent, reply = recovered.get("sent_s"), recovered.get("reply_s")
    if not all(map(valid_seconds, (start, end, sent, reply))) or not start <= sent <= reply <= end:
        return False
    return abs((reply - start) - data["recovery_s"]) <= TIMESTAMP_RESOLUTION_S


def window(check, marks, previous):
    data = observed(check)
    rule = check.get("expected", {})
    outage = previous.get("status") in ("outage", "outage failed")
    gap = data.get("gap_seqs") or (previous.get("gap_seqs") if outage else None)
    before, recovered = data.get("last_ok_before_gap"), data.get("recovered")
    last = before.get("seq") if isinstance(before, dict) else None
    if last is None and outage:
        last = previous.get("last_seq")
    streak = recovered.get("seq") if isinstance(recovered, dict) else None
    elapsed = data.get("recovery_s")
    bound = rule.get("recovery_bound_s")
    if not data.get("probes"):
        status = "no observations"
    elif rule.get("outcome") == OUTAGE:
        status = "outage" if check.get("passed") else "outage failed"
    elif (data.get("tail_streak") or 0) < (rule.get("tail_streak_min") or 0):
        status = "timeout"
    elif not outage and not gap and data.get("lost") == 0:
        status = "zero observed loss"
        last = streak = elapsed = None
    elif not valid_seconds(elapsed) or not streak or (valid_seconds(bound) and elapsed > bound):
        status = "timeout"
    elif not consistent_recovery(data, recovered):
        status = "inconsistent recovery time"
    else:
        status = "recovered"
    # Both ICMP arrival times and clock marks are relative to this stream's start.
    errors = {src: round(error["at_s"] - marks["inject"], 6)
              for src, error in data.get("first_error_by_source", {}).items() if valid_seconds(marks.get("inject"))}
    return {
        "status": status, "probes": data.get("probes"), "lost": data.get("lost"),
        "duplicates": data.get("duplicates"), "gap_seqs": gap,
        "last_seq": last, "streak_seq": streak,
        "recovery_s": elapsed if status in ("recovered", "timeout") else None,
        "bound_s": bound, "icmp_s": errors,
    }


def valid_window(win):
    if win["status"] not in ("outage", "recovered", "zero observed loss"):
        return False
    if win["status"] != "outage" and not (valid_seconds(win["bound_s"]) and win["bound_s"] > 0):
        return False
    if win["status"] == "zero observed loss":
        return True
    gap = win["gap_seqs"]
    return (isinstance(gap, list) and len(gap) == 2 and all(type(n) is int for n in gap)
            and 1 < gap[0] <= gap[1] and win["last_seq"] == gap[0] - 1
            and (win["status"] == "outage" or win["streak_seq"] == gap[1] + 1))


def consistent_losses(data, offset, carry):
    ranges = data.get("lost_seqs")
    if not isinstance(ranges, list):
        return False
    end = offset + data["probes"]
    cursor, lost = offset + 1, 0
    for span in ranges:
        if not isinstance(span, list) or len(span) != 2 or any(type(n) is not int for n in span):
            return False
        first, last = span
        if not cursor <= first <= last <= end:
            return False
        lost += last - first + 1
        cursor = last + 2
    if lost != data["lost"]:
        return False
    gap = data.get("gap_seqs")
    if not ranges:
        return gap is None or (carry is not None and gap == [carry, offset])
    return gap == [carry or ranges[0][0], ranges[-1][1]] and data["tail_streak"] <= end - ranges[-1][1]


def consistent_windows(parts, paths, flow, marks):
    total = 0
    start, carry = 0, None
    for phase, boundary in (("baseline", "inject"), ("fault", "repair"), ("repair", "stop")):
        data = observed(parts[phase])
        rule = parts[phase].get("expected", {})
        counts = ("probes", "lost", "replied", "duplicates", "estimated_sends", "tail_streak")
        if any(type(data.get(k)) is not int or data[k] < 0 for k in counts):
            return False
        if (not data["probes"] or data["lost"] + data["replied"] != data["probes"]
                or data["duplicates"] or data["estimated_sends"] or data["tail_streak"] > data["replied"]):
            return False
        if data.get("from_s") != start or data.get("to_s") != marks.get(boundary):
            return False
        if not consistent_losses(data, total, carry):
            return False
        start = marks.get(boundary)
        total += data["probes"]
        ranges = data["lost_seqs"]
        carry = ranges[-1][0] if ranges and ranges[-1][1] == total else None
        if phase != "baseline" and (flow == "control" or rule.get("lossless")) and data["lost"]:
            return False
        if rule.get("outcome") == OUTAGE:
            dark = data.get("dark")
            if (not isinstance(dark, dict) or type(dark.get("probes")) is not int
                    or not MIN_OUTAGE_PROBES <= dark["probes"] <= data["lost"]
                    or dark.get("lost") != dark["probes"] or dark.get("replied") != 0
                    or dark.get("lost_seqs") != [[total - dark["probes"] + 1, total]]
                    or dark.get("late_before_repair", 0) != 0):
                return False
        elif type(rule.get("tail_streak_min")) is not int or not 0 < rule["tail_streak_min"] <= data["tail_streak"]:
            return False
    return type(paths.get("sequences")) is int and paths["sequences"] == total and paths.get("errors") == []


def stream_result(flow, checks, issues):
    parts = {p: checks.get(f"{flow}.{p}", {}) for p in ("clock", "baseline", *WINDOWS)}
    marks = observed(parts["clock"]).get("marks_s") or {}
    times = [marks.get(k) for k in ("inject", "injected", "repair", "repaired", "stop")]
    if (not all(map(valid_seconds, times)) or times != sorted(times) or times[0] >= times[2]
            or marks != observed(parts["fault"]).get("marks_s", marks)):
        issues.append(f"{flow}.clock invalid marks")
    paths = observed(checks.get(f"paths.{flow}", {}))
    if not consistent_windows(parts, paths, flow, marks):
        issues.append(f"{flow} windows disagree with timestamps, counts or sequence ranges")
    fault_rule = parts["fault"].get("expected", {})
    interval = fault_rule.get("interval_s")
    outcome = fault_rule.get("outcome")
    repair_outcome = "outage" if outcome == OUTAGE else outcome
    stream = {"interval_s": interval}
    for part in WINDOWS:
        rule = parts[part].get("expected", {})
        win = window(parts[part], marks, stream.get("fault", {}))
        stream[part] = win
        if (not valid_window(win) or not valid_seconds(interval) or not interval
                or rule.get("interval_s") != interval or not rule.get("streak")
                or not outcome or (part == "repair" and rule.get("outcome") != repair_outcome)):
            reason = "timeout" if win["status"] == "timeout" else "incomplete"
            issues.append(f"{flow}.{part} {reason}")
    return stream


def required_checks(scenario):
    required = {"config.before", "path-selection", "path-confirmation", "state.before", "inject",
                "state.during", "restore", "state.after", "config.restored", "capture"}
    required.update(POLLS[k] for k in CONVERGENCE_POLLS[scenario])
    if scenario in (*OPTIONAL_CONVERGENCE, "mtu-too-small"):
        required.update(("tc.preflight", "tc.cleanup"))
    if scenario == "mtu-too-small":
        required.add("outer-df")
    for flow in FLOWS:
        required.add("paths." + flow)
        required.update(f"{flow}.{key}" for key in ("clock", "baseline", *WINDOWS))
    return required


def poll_times(checks, issues):
    polls = {}
    for key in (*POLLS.values(), "state.before", "state.after"):
        check = checks.get(key, {})
        if check.get("passed") is not True:
            continue
        elapsed = observed(check).get("after_s")
        deadline = check.get("expected", {}).get("deadline_s")
        if not valid_seconds(elapsed) or not valid_seconds(deadline):
            issues.append(f"{key} missing time")
        elif elapsed > deadline:
            issues.append(f"{key} timeout")
        else:
            polls[key] = elapsed
    return {label: polls[key] for label, key in POLLS.items() if key in polls}


def verification_keys(event):
    keys = set()
    checks = event.get("checks")
    if not isinstance(checks, list):
        return None
    for check in checks:
        if not isinstance(check, dict):
            return None
        key = (check.get("id"), check.get("node"))
        if not all(isinstance(s, str) and s for s in key) or key in keys:
            return None
        keys.add(key)
    return keys


def gateway_pings(check):
    replies = check.get("observed")
    if not isinstance(replies, list):
        return False
    pings = []
    hosts = set()
    for entry in replies:
        if not isinstance(entry, dict) or entry.get("ok") is not True or not isinstance(entry.get("argv"), list):
            return False
        host = entry.get("node")
        if not isinstance(host, str) or not host or host in hosts:
            return False
        hosts.add(host)
        pings.append([host, *entry["argv"]])
    return len(hosts) == 4 and check.get("expected") == {"exit": 0, "pings": pings}


def attempt(run_id, stamp, events, baseline, gateways):
    scenario = next(iter(events.values()))["scenario"]
    phases = {p: "missing" if p not in events else "pass" if events[p].get("passed") is True else "fail" for p in PHASES}
    failures = []
    checks = {}
    for phase, event in events.items():
        if event.get("error"):
            failures.append(f"{phase} {event['error']}")
        if not event.get("checks") or not isinstance(event["checks"], list):
            failures.append(f"{phase} missing checks")
            continue
        if phase != "inject" and event.get("passed") is True:
            keys = verification_keys(event)
            if not keys or (baseline and keys != baseline):
                failures.append(f"{phase} checks differ from baseline")
            elif not baseline:
                baseline = keys
        for check in event["checks"]:
            if not isinstance(check, dict) or not isinstance(check.get("id"), str):
                failures.append(f"{phase} invalid check")
                continue
            name = check["id"]
            if phase == "inject" and name.startswith("fault."):
                key = name.removeprefix("fault.")
                if key in checks:
                    failures.append(f"duplicate {name}")
                checks[key] = check
            if check.get("passed") is not True or name.endswith(".timeout"):
                reason = str(check.get("observed", "")).lower()
                if not name.endswith(".timeout") and any(t in reason for t in ("timeout", "timed out", "deadline exceeded")):
                    name += " timeout"
                failures.append(f"{phase} {name}")

    missing = {key for key in required_checks(scenario) if not checks.get(key, {}).get("observed")}
    issues = []
    if gateways and not gateway_pings(checks.get("gateway", {})):
        issues.append("gateway pings missing or inconsistent")
    spine = observed(checks.get("path-selection", {})).get("spine")
    confirmation = checks.get("path-confirmation", {})
    if (spine not in ("spine1", "spine2") or observed(confirmation) != {"spine": spine}
            or confirmation.get("expected") != {"spine": spine}):
        issues.append("path-selection and path-confirmation disagree")
    row = dict(run_id=run_id, attempt=stamp, scenario=scenario, phases=phases, spine=spine,
               polls_s=poll_times(checks, issues))
    for flow in FLOWS:
        row[flow] = stream_result(flow, checks, issues)
    if not failures and "inject" in events:
        failures = ["missing " + ", ".join(sorted(missing))] if missing else issues
    row["failures"] = failures
    row["passed"] = all(v == "pass" for v in phases.values()) and not failures
    return row


def verification_issue(event):
    if event.get("error"):
        return event["error"]
    checks = event.get("checks")
    if not isinstance(checks, list) or not checks:
        return "no checks"
    if any(not isinstance(c, dict) or not isinstance(c.get("id"), str) for c in checks):
        return "invalid check"
    failed = [c["id"] for c in checks if c.get("passed") is not True]
    if failed:
        return ", ".join(failed)
    if event.get("passed") is not True:
        return "missing pass verdict"
    return None


def read_runs(paths):
    grouped = defaultdict(dict)
    issues = {}
    baselines = {}
    gateways = set()
    for path in dict.fromkeys(paths):
        results = path / "results.json"
        source = results if results.exists() else path / "run.json"
        run = json.loads(source.read_text())
        if run["lab"] != LAB:
            raise ValueError(f"{path} requires {LAB} results")
        run_id = run["run_id"]
        if source != results:
            issues[run_id] = ["missing results.json"]
            continue
        errors = []
        verifications = (e for e in run["events"] if e["command"] == "verify")
        for index, event in enumerate(verifications, 1):
            if reason := verification_issue(event):
                errors.append(f"verify {index} failed ({reason})")
            else:
                keys = verification_keys(event)
                if not keys or keys != baselines.setdefault(run_id, keys):
                    errors.append(f"verify {index} has invalid or inconsistent checks")
        if not any(e["command"] == "fault" for e in run["events"]):
            errors.append("no fault attempts")
        elif not errors:
            first = run["events"][0]
            if first["command"] != "verify" or first.get("phase") != "baseline":
                errors.append("missing initial verification")
        if errors:
            issues[run_id] = errors
        for event in run["events"]:
            if event["command"] != "fault":
                continue
            key = run_id, event["attempt"]
            phases = grouped[key]
            phase = event["phase"]
            if phase == "inject" and any(isinstance(c, dict) and c.get("id") == "fault.gateway"
                                         for c in event.get("checks") or []):
                gateways.add(run_id)
            if event["scenario"] not in CORE_CONVERGENCE + OPTIONAL_CONVERGENCE or phase not in PHASES:
                raise ValueError(f"unknown scenario or phase for {key}")
            if phases.setdefault(phase, event) != event or any(e["scenario"] != event["scenario"] for e in phases.values()):
                raise ValueError(f"conflicting results for {key} {phase}")
    rows = [attempt(run_id, stamp, grouped[run_id, stamp], baselines.get(run_id), run_id in gateways)
            for run_id, stamp in sorted(grouped)]
    return rows, issues


def summarize(rows):
    passed = [r for r in rows if r["passed"]]
    samples = defaultdict(list)
    for row in passed:
        for label, value in row["polls_s"].items():
            if value is not None:
                samples[label + "_s"].append(value)
        for flow in FLOWS:
            for phase in WINDOWS:
                win = row[flow][phase]
                prefix = f"{flow}.{phase}."
                for field in ("lost", "duplicates", "recovery_s"):
                    if win[field] is not None:
                        samples[prefix + field].append(win[field])
                for src, value in win["icmp_s"].items():
                    samples[prefix + "icmp_s." + src].append(value)
    metrics = {key: dict(n=len(v), median=median(v), min=min(v), max=max(v)) for key, v in samples.items()}
    return dict(n=len(passed), excluded=len(rows) - len(passed), metrics=metrics)


def fmt(value):
    if value is None:
        return "—"
    return f"{value:.4g}" if isinstance(value, float) else str(value)


def line(*cells):
    print("| " + " | ".join(fmt(v).replace("|", r"\|").replace("\n", " ") for v in cells) + " |")


def table(*labels):
    print()
    line(*labels)
    line(*["---"] * len(labels))


def describe(win):
    if win["status"] == "no observations":
        return win["status"] if win["bound_s"] is None else f"no observations, — / {fmt(win['bound_s'])} s"
    count = f"{win['lost']}/{win['probes']} lost" if win["lost"] else f"{win['probes']} sent"
    details = [f"{count}, {win['duplicates']} dup", win["status"]]
    if win["gap_seqs"]:
        last = f"#{win['last_seq']}" if win["last_seq"] is not None else "—"
        details.append(last + " → " + (f"#{win['streak_seq']}" if win["streak_seq"] else "—"))
    if win["bound_s"] is not None:
        details.append(f"{fmt(win['recovery_s'])} / {fmt(win['bound_s'])} s")
    details.extend(f"ICMP {src} {fmt(t)} s" for src, t in win["icmp_s"].items())
    return ", ".join(details)


def markdown(rows, summary, issues):
    print("# Lab 07 convergence")
    print("\nPoll times are upper bounds from injection. The vtep-down peer poll runs on leaf2.")
    print("Other detection polls run on leaf1. State covers the nodes checked for each scenario.")
    print("ICMP times start at injection. Recovery shows elapsed / bound from injection or repair,")
    print("with the last success → first reply of the recovery streak. All times are in seconds.")
    print("A dash means no measurement. Dup counts duplicate replies.")
    print("For deliberate outages, recovery starts at repair even if every subsequent probe succeeds.")
    print("Without a gap, only the bound appears. Only complete passing attempts contribute to summaries.")
    if issues:
        print("\n## Run issues")
        table("Run", "Issue")
        for run_id, errors in sorted(issues.items()):
            for error in errors:
                line(run_id, error)
    print("\n## Attempts")
    table("ID", "Run", "Attempt", "Scenario", "Spine", "Pre / inject / post", "Result")
    for i, row in enumerate(rows, 1):
        result = "pass" if row["passed"] else ", ".join(row["failures"]) or "incomplete"
        line(i, row["run_id"], row["attempt"], row["scenario"], row["spine"], " / ".join(row["phases"].values()), result)
    print("\n## Polls and forwarding")
    table("ID", *POLLS, "Flow", "Interval", "Injection", "Repair")
    for i, row in enumerate(rows, 1):
        for flow in FLOWS:
            polls = [row["polls_s"].get(k) for k in POLLS] if flow == "probe" else [""] * len(POLLS)
            line(i, *polls, flow, row[flow]["interval_s"], *(describe(row[flow][p]) for p in WINDOWS))
    print("\n## Scenario medians and ranges")
    print("\nEach metric shows median [min–max]. A separate n marks smaller samples.")
    table("Scenario", "n", "Excluded", "Polls", "Probe", "Control")
    for scenario, group in summary.items():
        cells = defaultdict(list)
        for key, metric in sorted(group["metrics"].items()):
            flow, _, name = key.partition(".")
            suffix = f" n={metric['n']}" if metric["n"] != group["n"] else ""
            values = [fmt(metric[k]) for k in ("median", "min", "max")]
            label = (name or key).replace("fault.", "inject ").replace("repair.", "repair ").replace("_s", "")
            cells[flow if name else "polls"].append(f"{label} {values[0]} [{values[1]}–{values[2]}]{suffix}")
        line(scenario, group["n"], group["excluded"], *("<br>".join(cells[k]) for k in ("polls", *FLOWS)))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", nargs="+", type=Path)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--require-complete", action="store_true",
                        help="require initial verification, three passes per core scenario and no exclusions")
    args = parser.parse_args(argv)
    try:
        rows, issues = read_runs(args.runs)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))
    summary = {}
    for scenario in CORE_CONVERGENCE + OPTIONAL_CONVERGENCE:
        trials = [r for r in rows if r["scenario"] == scenario]
        if trials or scenario in CORE_CONVERGENCE:
            summary[scenario] = summarize(trials)
    complete = not issues and all(summary[s]["n"] >= 3 for s in CORE_CONVERGENCE) and all(r["passed"] for r in rows)
    if args.json:
        print(json.dumps(dict(attempts=rows, summary=summary, complete=complete, run_issues=issues), indent=2))
    else:
        markdown(rows, summary, issues)
    return int(args.require_complete and not complete)


if __name__ == "__main__":
    raise SystemExit(main())
