import json
import shutil
import tarfile
from types import SimpleNamespace

import pytest

from scripts import convergence, convergence_capture as capture, convergence_paths as paths
from scripts import convergence_state, convergence_timing, fault, fault_convergence, fault_probe, render
from scripts.verify_capture import decode_access
from tests.integration.convergence_paths import check_paths
from tests.unit.test_convergence_recordings import FIXTURES


@pytest.fixture(scope="module")
def samples(tmp_path_factory):
    root = tmp_path_factory.mktemp("samples")
    with tarfile.open(FIXTURES / "pilots.tar.xz") as archive:
        archive.extractall(root, filter="data")
    return render.render("07-failure-convergence", "plan", root / "render"), root


def pilot_marks(timing, log, dst):
    marks = timing["marks"]
    probes = fault_probe.parse_ping(log.read_text(), dst, timing["wall_minus_monotonic_s"])
    last_reply = max(p.sent_monotonic + p.rtt_s for p in probes if p.rtt_s is not None)
    return {**marks, "stop_requested": marks["stop"], "stop": max(marks["stop"], last_reply)}


def recording(root, manifest, case):
    lab = fault.FaultRun(SimpleNamespace(manifest=manifest, path=root), case.name)
    wire = shutil.copytree(case / "wire", lab.dir / "wire")
    taps = paths.taps(manifest)
    for node, iface in taps:
        tap = wire / f"{node}-{iface}.pcap"
        n = len(list(capture.records(tap)))
        tap.with_suffix(".log").write_text(
            f"tcpdump: listening on {iface}, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n"
            f"{n} packets captured\n{n} packets received by filter\n0 packets dropped by kernel\n"
        )
    cap = SimpleNamespace(taps=taps, status=capture.status(wire, taps))
    streams = {}
    flows = convergence.flows(manifest, case.name)
    for name in flows:
        timing = json.loads((case / f"{name}.json").read_text())
        log = lab.dir / f"{name}.log"
        shutil.copy(case / log.name, log)
        marks = pilot_marks(timing, log, flows[name].dst)
        streams[name] = SimpleNamespace(log=log, marks=marks, exited_early=None,
                                        wall_minus_monotonic=timing["wall_minus_monotonic_s"])
    lab.save("contract.json", {
        "scenario": case.name, "origin_monotonic_s": streams["probe"].marks["start"] - 1,
        "flows": {k: convergence_timing.contract(v, case.name) for k, v in flows.items()},
        "phase_timeout_s": convergence_state.STATE_TIMEOUT_S, "detection_timeout_s": fault.EVPN_WITHDRAW_DEADLINE_S,
    })
    lab.add("fault.path-selection", True, "leaf1", "stable forward VXLAN path", {"spine": "spine1"})
    fault_convergence._record(lab, cap, streams, flows, "spine1")
    assert all(c["passed"] for c in lab.checks), [c for c in lab.checks if not c["passed"]]
    event = {"phase": "inject", "scenario": case.name, "passed": True, "checks": lab.checks}
    return lab.dir, event


@pytest.fixture(scope="module")
def overlapping(tmp_path_factory, samples):
    manifest, pilots = samples
    root = tmp_path_factory.mktemp("tenant")
    folder, event = recording(root, manifest, pilots / "l3rt-mismatch")
    check_paths(root, manifest, event)
    return manifest, root, folder.relative_to(root)


@pytest.mark.parametrize("damage", [
    "truncated pcap", "changed packet", "drops", "ping totals", "ping pattern", "ping reply",
    "contract", "capture", "paths", "stream", "exited", "phases", "stop", "drift", "offset",
    "footer", "spine", "check", "reference",
])
def test_reject_changed_tenant_evidence(overlapping, tmp_path, damage):
    manifest, root, relative = overlapping
    folder = shutil.copytree(root / relative, tmp_path / relative)

    def edit(filename, *keys, value):
        path = folder / filename
        data = cursor = json.loads(path.read_text())
        for key in keys[:-1]:
            cursor = cursor[key]
        cursor[keys[-1]] = value
        path.write_text(json.dumps(data))

    tap = folder / "wire/leaf1-eth4.pcap"
    log = folder / "control.log"
    checks = json.loads((folder / "checks.json").read_text())
    by_id = {c["id"]: c for c in checks}
    match damage:
        case "truncated pcap":
            tap.write_bytes(tap.read_bytes()[:-1])
        case "changed packet":
            data = tap.read_bytes()
            tap.write_bytes(data.replace(b"\xcc" * 104, b"\xaa" * 104, 1))
        case "drops":
            counters = tap.with_suffix(".log")
            counters.write_text(counters.read_text().replace("0 packets dropped", "1 packet dropped"))
        case "ping totals":
            log.write_text(log.read_text().split("packets transmitted")[0])
        case "ping pattern":
            log.write_text(log.read_text().replace("PATTERN: 0xcc", "PATTERN: 0xaa"))
        case "ping reply":
            log.write_text(log.read_text().replace("icmp_seq=25 ", "icmp_seq=26 "))
        case "contract":
            edit("contract.json", "flows", "control", "node", value="hosta")
        case "capture":
            edit("capture.json", "leaf1-eth4", "frames", value=42)
        case "paths":
            edit("probe.paths.json", 0, "request_frames", value=[1])
        case "stream":
            edit("control.json", "result", "repair", 2, "lost", value=1)
        case "exited":
            edit("control.json", "exited_early", value=0)
        case "phases":
            marks = json.loads((folder / "control.json").read_text())["timing"]["marks"]
            edit("control.json", "timing", "marks", "inject", value=marks["inject"] + 0.000001)
        case "stop":
            edit("probe.json", "timing", "marks", "stop_requested", value=0.0)
        case "drift":
            edit("probe.json", "timing", "marks", "drift", value=0.5)
        case "offset":
            edit("control.json", "timing", "wall_minus_monotonic_s", value=1.0)
        case "footer":
            log.write_text(log.read_text().split("rtt min")[0])
        case "spine":
            by_id["fault.path-selection"]["observed"]["spine"] = "spine2"
            edit("fault.path-selection.json", "observed", "spine", value="spine2")
        case "check":
            by_id["fault.probe.fault"]["observed"]["dark"]["lost"] = 0
        case "reference":
            by_id["fault.control.clock"]["evidence"] = by_id["fault.probe.clock"]["evidence"]
    (folder / "checks.json").write_text(json.dumps(checks))
    event = {"phase": "inject", "scenario": "l3rt-mismatch", "passed": True, "checks": checks}
    with pytest.raises(AssertionError):
        check_paths(tmp_path, manifest, event)


def test_mtu_replays_the_quoted_packet_even_when_all_echoes_match(tmp_path, samples):
    manifest, pilots = samples
    folder, event = recording(tmp_path, manifest, pilots / "mtu-too-small")
    check_paths(tmp_path, manifest, event)
    tap = folder / "wire/leaf1-eth1.pcap"
    error, = (frame for _, frame in capture.records(tap) if (decode_access(frame) or {}).get("kind") == "icmp-frag-needed")
    tap.write_bytes(tap.read_bytes().replace(error, error[:-1] + bytes([error[-1] ^ 1])))
    with pytest.raises(AssertionError):
        check_paths(tmp_path, manifest, event)
