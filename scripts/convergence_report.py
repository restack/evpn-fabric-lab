"""Summarize Lab 07 results.json files offline."""

import argparse
import json
from collections import defaultdict
from pathlib import Path
from statistics import median

from scripts.runtime import CORE_CONVERGENCE, OPTIONAL_CONVERGENCE

LAB = "07-failure-convergence"
PHASES = ("pre", "inject", "post")
FLOWS = ("probe", "control")
WINDOWS = ("fault", "repair")
POLLS = {"carrier": "detect.carrier", "bfd": "detect.bfd", "peer": "detect.peer",
         "route": "detect.route", "state": "state.during"}


def observed(check):
    value = check.get("observed")
    return value if isinstance(value, dict) else {}


def window(check, marks, previous):
    data = observed(check)
    rule = check.get("expected", {})
    gap = data.get("gap_seqs")
    last = data.get("last_ok_before_gap")
    recovered = data.get("recovered")
    elapsed = data.get("recovery_s")
    bound = rule.get("recovery_bound_s")
    if not data.get("probes"):
        status = "no observations"
    elif rule.get("outcome") == "no reply while the fault holds":
        status = "outage" if check["passed"] else "outage failed"
    elif not gap and not data.get("lost"):
        status = "zero observed loss"
    elif elapsed is None or (bound is not None and elapsed > bound):
        status = "timeout"
    else:
        status = "recovered"
    errors = {src: round(error["at_s"] - marks["inject"], 6)
              for src, error in data.get("first_error_by_source", {}).items() if "inject" in marks}
    return {
        "status": status, "probes": data.get("probes"), "lost": data.get("lost"),
        "duplicates": data.get("duplicates"), "gap_seqs": gap,
        "last_seq": last["seq"] if last else previous.get("last_seq") if gap else None,
        "streak_seq": recovered["seq"] if recovered else None,
        "recovery_s": elapsed if status in ("recovered", "timeout") else None,
        "bound_s": bound, "icmp_s": errors,
    }


def attempt(run_id, stamp, events):
    scenario = next(iter(events.values()))["scenario"]
    phases = {p: "missing" if p not in events else "pass" if events[p]["passed"] else "fail" for p in PHASES}
    failures = []
    for phase, event in events.items():
        if event.get("error"):
            failures.append(f"{phase} {event['error']}")
        for check in event["checks"]:
            if isinstance(check, dict) and not check.get("passed"):
                name = check.get("id", "unknown")
                reason = str(check.get("observed", "")).lower()
                if "timeout" in reason or "timed out" in reason or "deadline exceeded" in reason:
                    name += " timeout"
                failures.append(f"{phase} {name}")
    checks = {c["id"].removeprefix("fault."): c for c in events.get("inject", {}).get("checks", [])
              if isinstance(c, dict) and isinstance(c.get("id"), str)}
    polls = {label: observed(checks[key]).get("after_s") for label, key in POLLS.items()
             if key in checks and checks[key]["passed"]}
    row = dict(run_id=run_id, attempt=stamp, scenario=scenario, phases=phases, failures=failures,
               spine=observed(checks.get("path-selection", {})).get("spine"), polls_s=polls)
    complete = all(v == "pass" for v in phases.values()) and not failures
    if polls.get("state") is None or not row["spine"]:
        complete = False
    for flow in FLOWS:
        parts = {p: checks.get(f"{flow}.{p}", {}) for p in ("clock", "baseline", *WINDOWS)}
        marks = observed(parts["fault"]).get("marks_s", observed(parts["clock"]).get("marks_s", {}))
        interval = parts["fault"].get("expected", {}).get("interval_s")
        stream = {"interval_s": interval}
        if not all(c.get("passed") for c in parts.values()) or not interval:
            complete = False
        for part in WINDOWS:
            stream[part] = window(parts[part], marks, stream.get("fault", {}))
            if stream[part]["status"] in ("no observations", "timeout"):
                complete = False
        row[flow] = stream
    row["passed"] = complete
    return row


def read_runs(paths):
    grouped = defaultdict(dict)
    for path in paths:
        run = json.loads((path / "results.json").read_text())
        if run["lab"] != LAB:
            raise ValueError(f"{path} requires {LAB} results")
        for event in run["events"]:
            if event["command"] != "fault":
                continue
            key = run["run_id"], event["attempt"]
            phases = grouped[key]
            phase = event["phase"]
            if event["scenario"] not in CORE_CONVERGENCE + OPTIONAL_CONVERGENCE or phase not in PHASES:
                raise ValueError(f"unknown scenario or phase for {key}")
            if phases.setdefault(phase, event) != event or any(e["scenario"] != event["scenario"] for e in phases.values()):
                raise ValueError(f"conflicting results for {key} {phase}")
    return [attempt(*key, grouped[key]) for key in sorted(grouped)]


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
        return win["status"]
    count = f"{win['lost']}/{win['probes']} lost" if win["lost"] else f"{win['probes']} sent"
    details = [f"{count}, {win['duplicates']} dup", win["status"]]
    if win["gap_seqs"]:
        last = f"#{win['last_seq']}" if win["last_seq"] is not None else "—"
        details.append(last + " → " + (f"#{win['streak_seq']}" if win["streak_seq"] else "—"))
    if win["bound_s"] is not None:
        details.append(f"{fmt(win['recovery_s'])} / {fmt(win['bound_s'])} s")
    details.extend(f"ICMP {src} {fmt(t)} s" for src, t in win["icmp_s"].items())
    return ", ".join(details)


def markdown(rows, summary):
    print("# Lab 07 convergence")
    print("\nLeaf 1 polls give first observation upper bounds from injection. State covers the full fabric.")
    print("ICMP times start at injection. Recovery shows elapsed / bound from injection or repair,")
    print("with the last success → first reply of the recovery streak. All times are in seconds.")
    print("A dash means no measurement. Dup counts duplicate replies.")
    print("Only complete passing attempts contribute. Lossless windows contribute no recovery time.")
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
    parser.add_argument("--require-complete", action="store_true", help="require three passes per core scenario and no exclusions")
    args = parser.parse_args(argv)
    try:
        rows = read_runs(args.runs)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))
    summary = {}
    for scenario in CORE_CONVERGENCE + OPTIONAL_CONVERGENCE:
        trials = [r for r in rows if r["scenario"] == scenario]
        if trials or scenario in CORE_CONVERGENCE:
            summary[scenario] = summarize(trials)
    complete = all(summary[s]["n"] >= 3 for s in CORE_CONVERGENCE) and all(r["passed"] for r in rows)
    if args.json:
        print(json.dumps(dict(attempts=rows, summary=summary, complete=complete), indent=2))
    else:
        markdown(rows, summary)
    return int(args.require_complete and not complete)


if __name__ == "__main__":
    raise SystemExit(main())
