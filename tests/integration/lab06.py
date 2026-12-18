from pathlib import Path

from scripts import convergence_capture as capture, verify_mh, verify_mh_wire as wire
from scripts.convergence import matches
from scripts.multihoming import Segment
from tests.integration import convergence_paths, convergence_states, lab05
from tests.integration.convergence_states import read


class Replay(lab05.Replay):
    def check(self, kind, node, expected, probe, *, retry=True):
        row = self.checks[kind, node]
        attempts = row["attempts"]
        assert type(attempts) is int and attempts > 0 and (retry or attempts == 1)
        self.saved = lab05.files(self.path, row)
        if kind == "mh.wire":
            segment = Segment(self.manifest)
            file = self.saved.pop(("hosta", "captures.json"))
            assert matches(read(file), capture.status(file.parent, wire.taps(segment)))
            observed = wire.replay(segment, file.parent)
        else:
            passed, observed = probe()
            assert passed, (kind, node, observed)
        assert not self.saved, self.saved
        assert matches(row, {
            "node": node, "id": kind, "passed": True, "attempts": attempts,
            "evidence": row["evidence"], "expected": expected, "observed": observed,
        }), (kind, node)
        return row


def check_verify(path: Path, manifest: dict, event: dict) -> None:
    assert event["passed"] is True and event["phase"] != "inject" and not event.get("error")
    rows = event["checks"]
    checks = {(row["id"], row["node"]): row for row in rows}
    assert len(checks) == len(rows) == 87
    items = [item for row in rows for item in row["evidence"].split()]
    assert len(items) == len(set(items))
    [directory] = {Path(item).parents[2] for item in items}
    assert directory.parent == Path("verify") and directory.name != ".."
    assert matches(read(path / directory / "checks.json"), rows)
    session = Replay(path, manifest, checks)
    session.dir = path / directory
    actual = verify_mh.checks(session)
    assert len(actual) == len(rows) and {(row["id"], row["node"]) for row in actual} == checks.keys()


def check_fault(path: Path, manifest: dict, event: dict) -> None:
    segment = Segment(manifest, event["scenario"])
    states = ("config.before", "state.before", "path-confirmation", "inject", "state.during",
              "restore", "state.after", "config.restored", "capture", "members", "wire")
    detections = ("df",) if segment.scenario == "df-preference" else ("carrier", "ead", "group")
    wanted = {*states, *("detect." + name for name in detections)}
    for flow in ("probe", "control"):
        wanted.add("paths." + flow)
        wanted.update(flow + "." + name for name in ("clock", "baseline", "fault", "repair"))
    assert {row["id"] for row in event["checks"]} == {"fault." + name for name in wanted}
    convergence_paths.check_paths(path, manifest, event, segment=segment)
    convergence_states.check_states(path, manifest, event)
