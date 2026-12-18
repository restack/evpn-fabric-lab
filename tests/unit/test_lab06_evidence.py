import json
import shutil
import tarfile

import pytest

from tests.integration import convergence_states, lab06
from tests.unit.mh_samples import FIXTURES, manifest


@pytest.fixture(scope="module")
def trials(tmp_path_factory):
    source = tmp_path_factory.mktemp("measured")
    with tarfile.open(FIXTURES / "trials.tar.xz") as archive:
        archive.extractall(source, filter="data")
    return source


@pytest.fixture(scope="module")
def fabric(tmp_path_factory):
    return manifest(tmp_path_factory.mktemp("fabric"))


def read(path):
    return json.loads(path.read_bytes())


def save(path, obj):
    path.write_text(json.dumps(obj))


def baseline(root):
    [base] = (root / "verify").iterdir()
    return base, {"phase": "pre", "passed": True, "checks": read(base / "checks.json")}


def test_recorded_verification_replays_every_check(trials, fabric):
    _, event = baseline(trials)
    assert len(event["checks"]) == 87
    lab06.check_verify(trials, fabric, event)


@pytest.mark.parametrize("damage", [
    "member", "omitted", "duplicated", "wrong peer", "attempt", "foreign evidence",
    "ES", "actor", "DF", "broadcast", "capture", "counters", "next hop",
])
def test_verification_rejects_changed_records(tmp_path, trials, fabric, damage):
    shutil.copytree(trials / "verify", tmp_path / "verify")
    base, event = baseline(tmp_path)
    rows = event["checks"]
    wire = base / "hosta/mh.wire"
    if damage == "member":
        rows[-1]["observed"]["udp_by_member"] = {"eth2": 40}
    elif damage == "omitted":
        rows.pop(3)
    elif damage == "duplicated":
        rows.append(rows[0])
    elif damage == "wrong peer":
        rows[0]["node"] = "leaf2"
    elif damage == "attempt":
        rows[-1]["attempts"] = 2
    elif damage == "foreign evidence":
        other = base.with_name("foreign")
        source = tmp_path / rows[0]["evidence"]
        other = other / source.relative_to(base)
        other.parent.mkdir(parents=True)
        shutil.copyfile(source, other)
        rows[0]["evidence"] = str(other.relative_to(tmp_path))
    elif damage == "ES":
        save(base / "leaf1/mh.control/show-evpn-es-detail-json.json", [])
    elif damage == "actor":
        [bond] = (base / "hosta/mh.lacp").glob("*.txt")
        bond.write_text("")
    elif damage == "DF":
        rows[-1]["observed"]["df_member"] = "eth2"
    elif damage == "broadcast":
        (wire / "ping-1104.log").write_text("")
    elif damage == "capture":
        shutil.copyfile(wire / "hosta-eth1.pcap", wire / "hosta-eth2.pcap")
    elif damage == "counters":
        save(wire / "captures.json", {})
    else:
        save(base / "leaf3/mh.forwarding/ip-j-nexthop-show.json", [])
    save(base / "checks.json", rows)
    with pytest.raises((AssertionError, KeyError, ValueError)):
        lab06.check_verify(tmp_path, fabric, event)


def injected(root, scenario):
    [folder] = (root / "faults" / scenario).iterdir()
    checks = read(folder / "checks.json")
    return folder, {"phase": "inject", "scenario": scenario, "passed": True, "checks": checks}


@pytest.mark.parametrize("name", ["member1-down", "member2-down", "df-preference"])
def test_measured_state_transitions_and_exact_repair(trials, fabric, name):
    _, event = injected(trials, name)
    convergence_states.check_states(trials, fabric, event)


@pytest.mark.parametrize("damage", [
    "extra event", "wrong command", "early undo", "withdrawal time", "stale sample", "goal order",
    "target group", "repair diff", "both configs", "missing history", "wrong leaf", "restored",
])
def test_state_replay_rejects_inconsistent_evidence(tmp_path, trials, fabric, damage):
    name = "member1-down"
    path = "faults/" + name
    shutil.copytree(trials / path, tmp_path / path)
    folder, event = injected(tmp_path, name)
    checks = {c["id"]: c for c in event["checks"]}

    def edit(filename, change):
        obj = read(folder / filename)
        change(obj)
        save(folder / filename, obj)

    if damage == "extra event":
        edit("events.json", lambda rows: rows.append(rows[-1]))
    elif damage == "wrong command":
        edit("events.json", lambda rows: rows[0].update(node="leaf2"))
    elif damage == "early undo":
        edit("events.json", lambda rows: rows[-1].update(start_s=0.5))
    elif damage == "withdrawal time":
        checks["fault.detect.ead"]["observed"]["after_s"] = 0.0
    elif damage == "stale sample":
        edit("fault.detect.ead.json", lambda rows: rows[0].update(passed=True))
    elif damage == "goal order":
        edit("fault.detect.carrier.json", lambda rows: rows[0].update(start_s=0.1))
    elif damage == "target group":
        edit("fault.detect.group/2/observed.json", lambda row: row.update(gateways=["10.254.0.11"]))
    elif damage == "repair diff":
        f = folder / "fault.config.restored/leaf3.txt"
        f.write_bytes(f.read_bytes() + b"\n")
    elif damage == "both configs":
        for stage in ("before", "restored"):
            (folder / f"fault.config.{stage}/leaf1.txt").write_text("end\n")
    elif damage == "missing history":
        edit("fault.state.after.json", lambda rows: rows.pop(0))
    elif damage == "wrong leaf":
        edit("fault.state.before.json", lambda rows: rows[0]["commands"][0].update(node="spine1"))
    else:
        checks["fault.restore"]["observed"]["restored"] = []
    save(folder / "checks.json", event["checks"])
    with pytest.raises((AssertionError, KeyError, ValueError)):
        convergence_states.check_states(tmp_path, fabric, event)


@pytest.mark.parametrize("name", ["member1-down", "member2-down", "df-preference"])
def test_measured_packet_paths_and_clock(trials, fabric, name):
    _, event = injected(trials, name)
    lab06.check_fault(trials, fabric, event)


@pytest.mark.parametrize("damage", [
    "recovery", "selection", "contract", "clock", "log", "paths", "wrong member", "broadcast",
    "duplicate", "unrecognized", "missing control", "capture", "reflected", "incomplete",
])
def test_path_replay_rejects_an_edited_trial(tmp_path, trials, fabric, damage):
    name = "member1-down"
    path = "faults/" + name
    shutil.copytree(trials / path, tmp_path / path)
    folder, event = injected(tmp_path, name)
    checks = {c["id"]: c for c in event["checks"]}

    def change_check(key, **changes):
        check = checks[key]
        check["observed"].update(changes)
        save(tmp_path / check["evidence"], {k: check[k] for k in ("expected", "observed")})

    if damage == "recovery":
        stream = read(folder / "probe.json")
        stream["result"]["fault"][2]["recovery_s"] = 0.0
        checks["fault.probe.fault"]["observed"]["recovery_s"] = 0.0
        save(folder / "probe.json", stream)
    elif damage == "selection":
        change_check("fault.path-confirmation", probe="eth2", control="eth1")
    elif damage == "contract":
        rules = read(folder / "contract.json")
        rules["flows"]["control"]["interval_s"] = 1.0
        save(folder / "contract.json", rules)
    elif damage == "clock":
        stream = read(folder / "control.json")
        stream["timing"]["marks"]["inject"] += 0.01
        save(folder / "control.json", stream)
    elif damage == "log":
        p = folder / "probe.log"
        p.write_text(p.read_text().replace("0xa6", "0xb6"))
    elif damage == "paths":
        p = folder / "probe.paths.json"
        rows = read(p)
        rows[0]["reply"] = "eth2"
        save(p, rows)
    elif damage == "wrong member":
        change_check("fault.members", during=["eth1"])
    elif damage == "broadcast":
        change_check("fault.wire", df_member="eth1")
    elif damage == "duplicate":
        event["checks"].append(event["checks"][0])
    elif damage == "unrecognized":
        event["checks"].append(dict(event["checks"][0], id="fault.unknown"))
    elif damage == "missing control":
        event["checks"].remove(checks["fault.control.repair"])
    elif damage == "capture":
        save(folder / "capture.json", {})
    elif damage == "reflected":
        change_check("fault.wire", reflections=1)
    else:
        p = folder / "wire/hosta-eth2.pcap"
        p.write_bytes(p.read_bytes()[:-1])
    save(folder / "checks.json", event["checks"])
    with pytest.raises((AssertionError, KeyError, ValueError)):
        lab06.check_fault(tmp_path, fabric, event)


@pytest.mark.parametrize("damage", ["missing", "wrong node", "duplicate"])
def test_collection_requires_both_protocol_and_linux_evidence(fabric, damage):
    from scripts.lab import multihoming_state
    from tests.integration.test_labs import check_collection

    commands = [
        {"node": n, "file": f"{n}/{file}", "argv": ["docker", "exec", f"clab-{fabric['name']}-{n}", *args], "returncode": 0}
        for n in fabric["nodes"] for file, args in multihoming_state(fabric, n)
    ]
    check_collection(fabric, commands)
    [row] = [c for c in commands if c["file"] == "leaf3/frr-evpn-es.json"]
    if damage == "missing":
        commands.remove(row)
    elif damage == "wrong node":
        row["argv"][2] = f"clab-{fabric['name']}-leaf1"
    else:
        commands.append(row)
    with pytest.raises(AssertionError):
        check_collection(fabric, commands)
