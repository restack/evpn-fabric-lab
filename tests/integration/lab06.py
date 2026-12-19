from pathlib import Path

from scripts import convergence_capture as capture, verify_mh, verify_mh_wire as wire
from scripts.convergence import matches
from scripts.multihoming import LEAVES, PES, Segment
from tests.integration import convergence_paths, convergence_states, lab05
from tests.integration.convergence_states import read


def image_ids(preflight: dict, manifest: dict) -> dict:
    ids = {c["id"]: c["observed"] for c in preflight["checks"] if c["passed"]}
    if manifest["multihoming"]["dataplane"] == "native":
        assert isinstance(ids["preflight.image.FRR_MH_IMAGE"], str) and ids["preflight.image.FRR_MH_IMAGE"]
        assert ids["preflight.image.FRR_MH_IMAGE"] != ids["preflight.image.FRR_IMAGE"]
    return ids


def check_images(path: Path, manifest: dict, metadata: dict) -> None:
    preflight = read(path / "preflight.json")
    ids = image_ids(preflight, manifest)
    mh = manifest["multihoming"]
    native_roles = {"leaf", "spine"} if "queue_hold_ms" in mh else {"leaf"}
    for name, node in manifest["nodes"].items():
        key = "HOST_IMAGE" if node["role"] == "host" else "FRR_IMAGE"
        if mh["dataplane"] == "native" and node["role"] in native_roles:
            key = "FRR_MH_IMAGE"
        actual = metadata["nodes"][name]
        assert actual["image_id"] == ids[f"preflight.image.{key}"]
        assert actual["image"] == preflight["pins"][key]


def check_queues(snapshot: Path, manifest: dict) -> None:
    hold = manifest["multihoming"]["queue_hold_ms"]
    assert type(hold) is int and hold == 0
    for name, node in manifest["nodes"].items():
        if node["role"] == "host":
            continue
        expected = {
            ("bgpd", "process_queue (null)"): hold,
            ("zebra", "route_node processing"): hold if name in PES else 10,
        }
        observed = {}
        daemon = None
        for line in (snapshot / name / "work-queues.txt").read_text().splitlines():
            if line.startswith("Work queue statistics for "):
                daemon = line.removeprefix("Work queue statistics for ").removesuffix(":")
            fields = line.split(maxsplit=8)
            if len(fields) == 9 and (daemon, fields[-1]) in expected:
                key = daemon, fields[-1]
                assert key not in observed and all(value.isdecimal() for value in fields[:8]), (name, line)
                observed[key] = int(fields[1])
        assert observed == expected, (name, observed, expected)


def check_updates(snapshot: Path) -> None:
    for leaf in LEAVES:
        counters = {}
        for line in (snapshot / leaf / "zebra-dplane.txt").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in ("EVPN MAC updates", "EVPN MAC errors", "Bridge port updates", "Bridge port errors"):
                assert key not in counters, (leaf, key)
                counters[key] = int(value)
        assert len(counters) == 4, (leaf, counters)
        assert counters["EVPN MAC updates"] > 0, (leaf, counters)
        assert counters["EVPN MAC errors"] == counters["Bridge port errors"] == 0, (leaf, counters)
        if leaf in PES:
            assert counters["Bridge port updates"] > 0, (leaf, counters)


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
    if segment.mh.get("control_alternates"):
        wanted.add("source-selection")
    for flow in ("probe", "control"):
        wanted.add("paths." + flow)
        wanted.update(flow + "." + name for name in ("clock", "baseline", "fault", "repair"))
    assert {row["id"] for row in event["checks"]} == {"fault." + name for name in wanted}
    convergence_paths.check_paths(path, manifest, event, segment=segment)
    convergence_states.check_states(path, manifest, event)
