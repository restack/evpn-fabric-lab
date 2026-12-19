import json

from scripts import ai_wire, convergence_capture, verify_ai
from tests.integration import lab05


def check_verify(path, manifest, event):
    fabric = [c for c in event["checks"] if not c["id"].startswith("ai.")]
    lab05.check_verify(path, manifest, {"checks": fabric})
    checks = {(c["id"], c["node"]): c for c in event["checks"]}
    replay = lab05.Replay(path, manifest, checks)
    for flow in ai_wire.flows(manifest):
        verify_ai.routes(replay, flow)
    replay_wire(path, manifest, checks["ai.wire", "hosta,hostc"], None)


def check_fault(path, manifest, event):
    checks = {c["id"]: c for c in event["checks"]}
    dev = ai_wire.attachment(manifest, "hostb")["b_if"]
    for phase in ("before", "during", "after"):
        check = checks[f"fault.state.{phase}"]
        assert check["expected"] == check["observed"]
        saved = [path / item for item in check["evidence"].split()]
        link = next(file for file in saved if "link-show" in file.name)
        row, = json.loads(link.read_text())
        assert row["ifname"] == dev and ("UP" in row["flags"]) == (phase != "during")
        routes = next(file for file in saved if "route-show" in file.name)
        assert {r["dev"]: r["dst"] for r in json.loads(routes.read_text())} == check["expected"]["connected"]
    assert checks["fault.state.before"]["observed"] == checks["fault.state.after"]["observed"]
    marks = {}
    for action, direction in (("inject", "down"), ("restore", "up")):
        check = checks[f"fault.{action}"]
        file, = (path / item for item in check["evidence"].split() if item.endswith("command.json"))
        assert json.loads(file.read_text()) == {"argv": ["ip", "link", "set", "dev", dev, direction], **check["observed"]}
        marks[action] = check["observed"]
    replay_wire(path, manifest, checks["ai.wire"], marks)


def replay_wire(path, manifest, check, marks):
    plan, = (path / item for item in check["evidence"].split() if item.endswith("/plan.json"))
    assert json.loads(plan.read_text()) == check["expected"]
    root = plan.parents[2]
    observed = check["observed"]
    paths = ai_wire.flows(manifest)
    taps = ai_wire.taps(manifest, paths)
    assert len(taps) == 10
    statuses = convergence_capture.status(root / "wire", tuple((t.node, t.iface) for t in taps))
    assert observed["taps"] == statuses and all(t["complete"] for t in statuses.values())
    seen = ai_wire.read(root / "wire", taps, observed["wall_minus_monotonic"])
    phases = ["before"] * 3 + (["during"] * 3 + ["after"] * 3 if marks else [])
    rounds = dict(enumerate(phases, 1))
    assert observed["errors"] == ai_wire.trace(paths, seen, rounds) == []
    for flow in paths:
        rows = [json.loads((root / flow.name / "ai.wire" / f"{seq}.json").read_text()) for seq in rounds]
        timeline = ai_wire.timeline(flow, seen, rows)
        assert observed["flows"][flow.name]["timeline"] == timeline
        for seq, row in enumerate(rows, 1):
            dark = flow.name == "backend" and rounds[seq] == "during"
            assert row["seq"] == seq and row["reply"] == (not dark) and row["exit"] == int(dark)
            assert flow.client.iface in row["command"] and row["end"] - row["start"] <= 0.5
            if flow.port:
                assert row["stdout"] == f"{flow.server.node} /health/{flow.name}/{seq}\n200"
        if marks:
            down, up = marks["inject"], marks["restore"]
            assert rows[2]["end"] <= down["start"] <= down["end"] <= rows[3]["start"]
            assert rows[5]["end"] <= up["start"] <= up["end"] <= rows[6]["start"]
            if flow.name == "backend":
                delay = timeline[6]["reply"] - up["start"]
                assert observed["flows"][flow.name]["recovery_s"] == delay <= 2
