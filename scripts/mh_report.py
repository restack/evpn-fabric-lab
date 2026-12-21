"""Report Lab 06 fault attempts after replaying their raw evidence offline."""

import argparse
import hashlib
import json
import traceback
from collections import Counter
from datetime import datetime
from pathlib import Path

from scripts import convergence_report as report, mh_paths, mh_sources
from scripts.lab import multihoming_state
from scripts.multihoming import LEAVES, Segment
from scripts.runtime import MH_FAULTS
from tests.integration import lab06

LAB = "06-evpn-multihoming"
NATIVE = "native"
ASSIST = "linux-assist"
PHASES = report.PHASES
FLOWS = report.FLOWS
WINDOWS = ("baseline", *report.WINDOWS)
POLLS = {"carrier": "detect.carrier", "ead": "detect.ead", "group": "detect.group", "df": "detect.df",
         "state": "state.during", "restored": "state.after"}
IDENTITY = ("run_id", "name")
COVERAGE = (
    "With `control_ip`, stable requests and replies must cover every active member before, during and "
    "after the change. Read each time only for the members that `req` and `reply` list. In older runs, "
    "when both baseline flows send their "
    "requests through one member, the traffic that the remote leaf hashes to the other member has no timed "
    "probe. The times then cover reply-side failover only. The UDP windows of `mh.wire` and `fault.wire` "
    "prove settled forwarding on each member separately. They carry no time."
)


def load(path):
    return json.loads(path.read_text()) if path.is_file() else None


def folder(event):
    try:
        parts = Path(event["checks"][0]["evidence"].split()[0]).parts
        return Path(*parts[:3 if parts[0] == "faults" else 2])
    except (LookupError, TypeError, AttributeError):
        return None


def rejected(path, manifest, event):
    judge = lab06.check_fault if event["phase"] == "inject" else lab06.check_verify
    try:
        judge(path, manifest, event)
    except Exception as exc:
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        return f"{type(exc).__name__} in {frame.name}: {str(exc) or frame.line}"[:160]
    return None


def usage(path, manifest, event, flow):
    directory = path / folder(event)
    timing = load(directory / f"{flow}.json")["timing"]
    marks = timing["marks"]
    counts = {name: {"requests": Counter(), "replies": Counter()} for name in WINDOWS}
    segment = Segment(manifest, event["scenario"])
    if segment.mh.get("control_alternates"):
        segment, _ = mh_sources.replay(segment, directory / "sources")
    for row in mh_paths.replay(segment, directory / "wire", flow, timing):
        sent = row["sent_s"]
        name = "baseline" if sent < marks["inject"] else "fault" if sent < marks["repair"] else "repair"
        counts[name]["requests"][row["request"] or "none"] += 1
        counts[name]["replies"][row["reply"] or "none"] += 1
    return {name: {leg: dict(sorted(seen.items())) for leg, seen in legs.items()} for name, legs in counts.items()}


def stream(flow, checks, members):
    parts = {name: checks.get(f"{flow}.{name}", {}) for name in ("clock", *WINDOWS)}
    marks = report.observed(parts["clock"]).get("marks_s") or {}
    before = report.observed(parts["baseline"])
    row = {"interval_s": parts["fault"].get("expected", {}).get("interval_s"),
           "baseline": {key: before.get(key) for key in ("probes", "lost", "duplicates")}}
    for name in report.WINDOWS:
        row[name] = report.window(parts[name], marks, row.get("fault", {}))
    for name in WINDOWS:
        row[name].update(members.get(name, {}))
    return row


def attempt(run, stamp, events, positions):
    path, manifest = run["path"], run["manifest"]
    phases, failures = {}, []
    if list(events) != [p for p in PHASES if p in events] or positions[-1] - positions[0] != len(positions) - 1:
        failures.append("events are not consecutive and in order in results.json")
    for phase in PHASES:
        event = events.get(phase)
        if event is None:
            phases[phase] = "missing"
            failures.append(f"{phase} missing")
        elif issue := report.verification_issue(event):
            phases[phase] = "fail"
            failures.append(f"{phase} failed ({issue})")
        elif issue := rejected(path, manifest, event):
            phases[phase] = "rejected"
            failures.append(f"{phase} replay rejected: {issue}")
        else:
            phases[phase] = "pass"
    stamps = [folder(events[phase]).name[:15] for phase in PHASES if phases[phase] == "pass"]
    if stamps != sorted(stamps):
        failures.append("pre, inject and post evidence is out of order")

    inject = events.get("inject", {})
    checks = {c["id"].removeprefix("fault."): c for c in inject.get("checks") or []
              if isinstance(c, dict) and isinstance(c.get("id"), str)}
    try:
        members = {flow: usage(path, manifest, inject, flow) for flow in FLOWS}
    except Exception:
        members = {}
    polls = {label: report.observed(checks[key]) for label, key in POLLS.items()
             if checks.get(key, {}).get("passed") is True}
    interrupted = any(event.get("error") == "interrupted" for event in events.values())
    row = dict(
        run_id=run["run_id"], attempt=stamp, scenario=next(iter(events.values()))["scenario"],
        kind="interrupted" if interrupted else "repetition",
        phases=phases, members=report.observed(checks.get("path-confirmation", {})),
        polls_s={label: seen.get("after_s") for label, seen in polls.items()},
        poll_number={label: seen.get("attempts") for label, seen in polls.items()},
        restoration={"undo": checks.get("restore", {}).get("passed") is True, "state": "restored" in polls,
                     "config": checks.get("config.restored", {}).get("passed") is True,
                     "post": phases["post"] == "pass"},
        failures=failures, passed=not failures,
    )
    for flow in FLOWS:
        row[flow] = stream(flow, checks, members.get(flow, {}))
    return row


def read_run(path, runs, claims):
    names = ("results.json", "run.json", "manifest.json")
    results, state, manifest = docs = [load(path / name) for name in names]
    found = [doc for doc in docs if doc is not None]
    if not found or any(doc.get("lab") != LAB for doc in found):
        raise ValueError(f"{path} requires {LAB} results")
    run_id = found[0]["run_id"]
    if run_id in runs:
        raise ValueError(f"{path} repeats run {run_id}")
    issues = [f"missing {name}" for name, doc in zip(names, docs) if doc is None]
    if any(doc.get("run_id") != run_id for doc in found):
        issues.append("run_id differs between " + ", ".join(names))
    dataplane = None
    if manifest and state:
        deployed = (state.get("inputs") or {}).get("manifest.json")
        if deployed == hashlib.sha256((path / "manifest.json").read_bytes()).hexdigest():
            dataplane = manifest["multihoming"]["dataplane"]
            if dataplane not in (NATIVE, ASSIST):
                raise ValueError(f"{path} has unknown dataplane {dataplane}")
        else:
            issues.append("manifest.json differs from the inputs recorded at deployment")
    run = dict(run_id=run_id, path=path, manifest=manifest, dataplane=dataplane,
               issues=issues, controls=[], failed_verifies=[])
    grouped, positions, verifications = {}, {}, 0
    for index, event in enumerate((results or {}).get("events", [])):
        directory = folder(event)
        if directory and claims.setdefault(directory, (run_id, index)) != (run_id, index):
            raise ValueError(f"{directory} backs more than one event, in {claims[directory][0]} and {run_id}")
        if event["command"] == "verify":
            verifications += 1
            issue = report.verification_issue(event)
            if issue is None and (issue := rejected(path, manifest, event)):
                issue = "replay rejected: " + issue
            control = event.get("error") == "interrupted"
            if issue:
                run["controls" if control else "failed_verifies"].append(f"verify {verifications} failed ({issue})")
        elif event["command"] == "fault":
            phases = grouped.setdefault(event["attempt"], {})
            if event["scenario"] not in MH_FAULTS or event["phase"] not in PHASES:
                raise ValueError(f"unknown scenario or phase for {run_id} {event['attempt']}")
            if event["phase"] in phases or any(e["scenario"] != event["scenario"] for e in phases.values()):
                raise ValueError(f"conflicting results for {run_id} {event['attempt']} {event['phase']}")
            phases[event["phase"]] = event
            positions.setdefault(event["attempt"], []).append(index)
    run["rows"] = [attempt(run, stamp, grouped[stamp], positions[stamp]) for stamp in sorted(grouped)]
    run["post_finishes"] = [phases["post"].get("finished_at") for phases in grouped.values() if "post" in phases]
    return run


def check_diagnostics(snapshot, manifest):
    index = load(snapshot / "index.json") or []
    if "queue_hold_ms" in manifest["multihoming"]:
        files = {"zebra-dplane.txt", "work-queues.txt"}
        observed = [c for c in index if Path(c["file"]).name in files]
        expected = {}
        for node in manifest["nodes"]:
            for name, args in multihoming_state(manifest, node):
                if name in files:
                    expected[f"{node}/{name}"] = (node, ["docker", "exec", f"clab-{manifest['name']}-{node}", *args], 0)
        actual = {c["file"]: (c["node"], c["argv"], c["returncode"]) for c in observed}
        if len(observed) != len(expected) or actual != expected:
            raise ValueError(f"{snapshot} has inconsistent queue or Zebra commands")
        lab06.check_updates(snapshot)
        lab06.check_queues(snapshot, manifest)
        return
    commands = [(c["file"], c["returncode"]) for c in index if Path(c["file"]).name == "zebra-dplane.txt"]
    if commands and sorted(commands) != sorted((f"{leaf}/zebra-dplane.txt", 0) for leaf in LEAVES):
        raise ValueError(f"{snapshot} has incomplete Zebra commands")
    if commands or any(snapshot.glob("*/zebra-dplane.txt")):
        lab06.check_updates(snapshot)


def timestamp(value, field):
    try:
        stamp = datetime.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"missing or invalid {field}") from exc
    if stamp.tzinfo is None:
        raise ValueError(f"{field} requires a time zone")
    return stamp


def native_stack(run):
    path, manifest = run["path"], run["manifest"]
    preflight = load(path / "preflight.json")
    ids = lab06.image_ids(preflight, manifest)
    stack = dict(leaf_image_id=ids["preflight.image.FRR_MH_IMAGE"], kernel=preflight["host"]["kernel"],
                 source="preflight")
    inputs = load(path / "run.json")["input_hash"]
    last_post = None
    if "queue_hold_ms" in manifest["multihoming"]:
        last_post = max(timestamp(value, "post finished_at") for value in run["post_finishes"])
    covered = False
    for snapshot in sorted(path.glob("collect/*/")):
        file = snapshot / "metadata.json"
        metadata = load(file)
        if metadata is None:
            raise ValueError(f"missing {file}")
        if metadata["not_running"]:
            continue
        if metadata["inputs_changed"] or metadata["input_hash_now"] != inputs:
            raise ValueError(f"{file} reports changed inputs")
        if (metadata["lab"], metadata["run_id"], metadata["input_hash"], metadata["host"]["kernel"]) != (
                LAB, run["run_id"], inputs, stack["kernel"]):
            raise ValueError(f"{file} differs from the deployed run or kernel")
        lab06.check_images(path, manifest, metadata)
        check_diagnostics(snapshot, manifest)
        if last_post is not None and timestamp(metadata.get("collected_at"), f"{file} collected_at") >= last_post:
            covered = True
        stack["source"] = "collect"
    if last_post is not None and not covered:
        raise ValueError("missing router queue evidence. Run make collect after the final post check with all routers up")
    return stack


def conditions(run):
    settings = {key: value for key, value in run["manifest"].items() if key not in IDENTITY}
    if "stack" in run:
        settings.update({key: run["stack"][key] for key in ("leaf_image_id", "kernel")})
    return settings


def judge(paths, repetitions, dataplane=None):
    if not __debug__:
        raise ValueError("replay requires Python assertions. Run without -O or PYTHONOPTIMIZE")
    runs, claims = {}, {}
    for path in paths:
        run = read_run(path, runs, claims)
        runs[run["run_id"]] = run
    if dataplane is None:
        planes = {run["dataplane"] for run in runs.values() if run["dataplane"]}
        experiments = {run["dataplane"] for run in runs.values() for row in run["rows"] if row["kind"] == "repetition"}
        dataplane = NATIVE if NATIVE in experiments or planes == {NATIVE} else ASSIST

    rows = []
    for run in runs.values():
        plane = run["dataplane"]
        control = plane is not None and plane != dataplane
        run["controls" if control else "issues"].extend(run["failed_verifies"])
        if plane == dataplane == NATIVE and any(row["passed"] and row["kind"] == "repetition" for row in run["rows"]):
            try:
                run["stack"] = native_stack(run)
            except (AssertionError, KeyError, TypeError, ValueError, OSError) as exc:
                run["issues"].append(f"cannot verify native stack ({str(exc) or 'inconsistent images'})")
        for row in run["rows"]:
            if control:
                row["kind"] = plane
            row["counted"] = (plane == dataplane and row["kind"] == "repetition" and row["passed"]
                              and (plane != NATIVE or "stack" in run))
            rows.append(row)
    trials = [row for row in rows if row["kind"] == "repetition"]
    reasons = [f"{run['run_id']}: {issue}" for run in runs.values() for issue in run["issues"]]
    reasons += [f"{row['run_id']} {row['attempt']} {row['scenario']}: " + "; ".join(row["failures"])
                for row in trials if not row["passed"]]
    counted_runs = [run for run in runs.values() if any(row["counted"] for row in run["rows"])]
    incompatible = []
    for run in counted_runs[1:]:
        first, other = conditions(counted_runs[0]), conditions(run)
        changed = sorted(k for k in first.keys() | other.keys() if first.get(k) != other.get(k))
        if changed:
            incompatible.append(f"{run['run_id']} and {counted_runs[0]['run_id']} differ in {', '.join(changed)}")
    if incompatible:
        reasons.extend(incompatible)
        for row in trials:
            row["counted"] = False
    summary = {scenario: report.summarize([dict(row, passed=row["counted"]) for row in trials
                                           if row["scenario"] == scenario]) for scenario in MH_FAULTS}
    reasons += [f"{scenario}: {group['n']} of {repetitions} required passes"
                for scenario, group in summary.items() if group["n"] < repetitions]
    return {
        "lab": LAB, "status": "experimental", "dataplane": dataplane, "repetitions": repetitions,
        "complete": not reasons, "incomplete": reasons, "coverage": COVERAGE,
        "runs": [dict(run_id=run["run_id"], dataplane=run["dataplane"], attempts=len(run["rows"]),
                      counted=sum(row["counted"] for row in run["rows"]), issues=run["issues"],
                      controls=run["controls"], stack=run.get("stack")) for run in runs.values()],
        "attempts": rows, "summary": summary,
    }


def carried(win):
    return "; ".join(
        f"{label} " + ", ".join(f"{'—' if member == 'none' else member} {n}" for member, n in win[leg].items())
        for leg, label in (("requests", "req"), ("replies", "reply")) if win.get(leg))


def forwarding(name, win):
    if name != "baseline":
        text = report.describe(win)
    elif win["probes"] is None:
        text = "no observations"
    else:
        text = f"{win['lost']}/{win['probes']} lost" if win["lost"] else f"{win['probes']} sent"
    return "; ".join(filter(None, (text, carried(win))))


def tables(rows):
    if not rows:
        print("\nNone.")
        return
    report.table("ID", "Run", "Attempt", "Scenario", "Pre / inject / post", "Result")
    for i, row in rows:
        result = "pass" if row["passed"] else "; ".join(row["failures"])
        if row["kind"] != "repetition":
            result = f"{row['kind']} control, {result}"
        elif row["passed"] and not row["counted"]:
            result = "pass, excluded"
        report.line(i, row["run_id"], row["attempt"], row["scenario"], " / ".join(row["phases"].values()), result)
    report.table("ID", *POLLS, "Undo / state / config / post")
    for i, row in rows:
        polls = [f"{report.fmt(row['polls_s'][k])} s on poll {row['poll_number'][k]}" if k in row["polls_s"] else None
                 for k in POLLS]
        report.line(i, *polls, " / ".join("yes" if done else "no" for done in row["restoration"].values()))
    print("\n" + COVERAGE)
    report.table("ID", "Flow", "Baseline reply", "Interval", "Baseline", "Injection", "Repair")
    for i, row in rows:
        for flow in FLOWS:
            report.line(i, flow, row["members"].get(flow), row[flow]["interval_s"],
                        *(forwarding(name, row[flow][name]) for name in WINDOWS))


def ranges(group):
    cells = {key: [] for key in ("polls", *FLOWS)}
    for key, metric in group["metrics"].items():
        flow, _, name = key.partition(".")
        if name and not name.endswith(("lost", "recovery_s")):
            continue
        label = (name or key).replace("fault.", "inject ").replace("repair.", "repair ").replace("_s", "")
        low, high = report.fmt(metric["min"]), report.fmt(metric["max"])
        suffix = f" n={metric['n']}" if metric["n"] != group["n"] else ""
        cells[flow if name else "polls"].append(f"{label} {report.fmt(metric['median'])} [{low}–{high}]{suffix}")
    return ("<br>".join(cell) or None for cell in cells.values())


def markdown(result):
    print("# Lab 06 multihoming faults")
    print(f"\nExperimental. Only attempts on the `{result['dataplane']}` dataplane count. An attempt counts when its")
    print("pre-verification, injection and post-verification passed and the saved captures, ping logs and")
    print("router replies reproduce each recorded pass. Poll times are upper bounds, taken when the first")
    print("matching poll completed. They start at injection, and `restored` starts at repair. Recovery shows")
    print("elapsed / bound from injection or repair, with the last success → first reply of the recovery")
    print("streak. `req` and `reply` count the bond members that carried each echo in the captures.")
    print("A dash means no measurement or no member. All times are in seconds. Other dataplanes and")
    print("interrupted commands are supporting controls. They never count, and their failures do not block")
    print("completeness.")
    need = result["repetitions"]
    passes = "pass" if need == 1 else "passes"
    if result["complete"]:
        print(f"\nComplete. Every scenario has at least {need} counted {passes} and no repetition is excluded.")
    else:
        print(f"\nIncomplete against {need} counted {passes} per scenario.\n")
        for reason in result["incomplete"]:
            print("- " + reason.replace("\n", " "))
    print("\n## Runs")
    report.table("Run", "Dataplane", "Native leaf image / kernel / source", "Attempts", "Counted", "Issue")
    for run in result["runs"]:
        stack = run.get("stack")
        build = None
        if stack:
            build = " / ".join((stack["leaf_image_id"].removeprefix("sha256:")[:12], stack["kernel"], stack["source"]))
        report.line(run["run_id"], run["dataplane"] or "unverified", build, run["attempts"], run["counted"],
                    "<br>".join(run["issues"]) or None)
    print("\n## Scenarios")
    print("\nEach metric shows median [min–max] over the counted passes. A separate n marks a metric that")
    print("fewer passes measured. A window without loss has no recovery time.")
    report.table("Scenario", "Passes", "Required", "Excluded", "Polls", "Probe", "Control")
    for scenario, group in result["summary"].items():
        report.line(scenario, group["n"], need, group["excluded"], *ranges(group))
    rows = list(enumerate(result["attempts"], 1))
    print("\n## Attempts")
    tables([(i, row) for i, row in rows if row["kind"] == "repetition"])
    print("\n## Supporting controls, not counted")
    notes = [(run["run_id"], run["dataplane"], note) for run in result["runs"] for note in run["controls"]]
    if notes:
        report.table("Run", "Dataplane", "Observation")
        for note in notes:
            report.line(*note)
    controls = [(i, row) for i, row in rows if row["kind"] != "repetition"]
    if controls or not notes:
        tables(controls)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", nargs="+", type=Path, metavar="PATH", help="run directory with results.json")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--dataplane", choices=(NATIVE, ASSIST),
                        help="count native by default for native-only runs or native fault attempts, otherwise linux-assist")
    parser.add_argument("--strict", action="store_true",
                        help="exit 1 unless every scenario has the required passes and nothing is excluded")
    parser.add_argument("--repetitions", type=int, default=3, help="counted passes required per scenario")
    args = parser.parse_args(argv)
    if args.repetitions < 1:
        parser.error("--repetitions must be at least 1")
    try:
        result = judge(args.runs, args.repetitions, args.dataplane)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        markdown(result)
    return int(args.strict and not result["complete"])


if __name__ == "__main__":
    raise SystemExit(main())
