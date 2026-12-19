import json
from dataclasses import asdict
from ipaddress import IPv4Network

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
    assert len(checks) == len(event["checks"]) == 6 and all(c["passed"] for c in checks.values())
    links = [ai_wire.attachment(manifest, host) for host in ("hosta", "hostb")]
    dev = links[1]["b_if"]
    for phase in ("before", "during", "after"):
        check = checks[f"fault.state.{phase}"]
        up = phase != "during"
        routes = {link["b_if"]: str(IPv4Network(link["a_ip"] + "/31")) for link in links if up or link["b_if"] != dev}
        assert check["expected"] == check["observed"] == {"dev": dev, "admin": up, "carrier": up, "connected": routes}
        saved = [path / item for item in check["evidence"].split()]
        link = next(file for file in saved if "link-show" in file.name)
        row, = json.loads(link.read_text())
        assert row["ifname"] == dev and ("UP" in row["flags"]) == ("LOWER_UP" in row["flags"]) == up
        table = next(file for file in saved if "route-show" in file.name)
        assert {r["dev"]: r["dst"] for r in json.loads(table.read_text())} == routes
    marks = {}
    for action, direction in (("inject", "down"), ("restore", "up")):
        check = checks[f"fault.{action}"]
        file, = (path / item for item in check["evidence"].split() if item.endswith("command.json"))
        assert check["expected"] == {"argv": ["ip", "link", "set", "dev", dev, direction]}
        assert json.loads(file.read_text()) == {**check["expected"], **check["observed"]}
        marks[action] = check["observed"]
    root = replay_wire(path, manifest, checks["ai.wire"], marks)
    assert json.loads((root / "checks.json").read_text()) == event["checks"]


def replay_wire(path, manifest, check, marks):
    plan, = (path / item for item in check["evidence"].split() if item.endswith("/plan.json"))
    contract = json.loads(plan.read_text())
    assert contract == check["expected"]
    root = plan.parents[2]
    observed = check["observed"]
    assert 0 <= observed["clock_drift_s"] <= 0.05
    paths = ai_wire.flows(manifest)
    taps = ai_wire.taps(manifest, paths)
    assert len(taps) == 10 and contract["taps"] == [t.name for t in taps]
    assert contract["flows"] == json.loads(json.dumps([asdict(flow) for flow in paths]))
    statuses = convergence_capture.status(root / "wire", tuple((t.node, t.iface) for t in taps))
    assert observed["taps"] == statuses and all(t["complete"] for t in statuses.values())
    seen = ai_wire.read(root / "wire", taps, observed["wall_minus_monotonic"])
    phases = ["before"] * 3 + (["during"] * 3 + ["after"] * 3 if marks else [])
    rounds = dict(enumerate(phases, 1))
    assert contract["rounds"] == {str(seq): phase for seq, phase in rounds.items()}
    assert (contract["interval_s"], contract["deadline_s"], contract["streak"], contract["recovery_bound_s"]) == (0.6, 0.5, 3, 2)
    assert contract["outage"] == ("backend during link loss" if marks else None)
    assert observed["errors"] == ai_wire.trace(paths, seen, rounds) == []
    assert set(observed["flows"]) == {flow.name for flow in paths}
    for flow in paths:
        rows = [json.loads((root / flow.name / "ai.wire" / f"{seq}.json").read_text()) for seq in rounds]
        timeline = ai_wire.timeline(flow, seen, rows)
        repair = marks["restore"]["start"] if marks else None
        passed, summary = verify_ai.assess(rows, timeline, bool(marks and flow.name == "backend"), repair)
        assert passed and observed["flows"][flow.name] == summary
        for seq, row in enumerate(rows, 1):
            dark = flow.name == "backend" and rounds[seq] == "during"
            assert row["seq"] == seq and row["reply"] == (not dark) and row["exit"] == int(dark)
            assert row["command"][:3] == ["docker", "exec", f"clab-{manifest['name']}-{flow.client.node}"]
            assert row["end"] - row["start"] <= 0.5
            argv = row["command"][3:]
            if flow.port:
                assert argv[0] == "curl" and argv[argv.index("--interface") + 1] == flow.client.iface
                assert argv[-1] == f"http://{flow.dst}:{flow.port}/health/{flow.name}/{seq}"
                assert row["stdout"] == f"{flow.server.node} /health/{flow.name}/{seq}\n200"
            else:
                assert argv[0] == "ping" and argv[-3:] == ["-I", flow.client.iface, flow.dst]
                assert argv[argv.index("-e") + 1] == str(flow.identifier(seq))
                assert f"1 packets transmitted, {int(not dark)} received" in row["stdout"]
                assert "(DUP!)" not in row["stdout"]
        if marks:
            down, up = marks["inject"], marks["restore"]
            assert rows[2]["end"] <= down["start"] <= down["end"] <= rows[3]["start"]
            assert rows[5]["end"] <= up["start"] <= up["end"] <= rows[6]["start"]
            if flow.name == "backend":
                delay = timeline[6]["reply"] - up["start"]
                assert observed["flows"][flow.name]["recovery_s"] == delay <= 2
    return root
