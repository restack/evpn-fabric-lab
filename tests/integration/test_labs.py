import json
import os
import secrets
import subprocess
import time
from pathlib import Path

import pytest

from scripts import kube
from scripts.fault import PHASES
from scripts.fault_probe import assess, parse_ping
from scripts.lab import (
    check_identity, convergence_state, digest, input_files, kubernetes_state, multihoming_state, now, open_run, optional_diagnostics,
    require_running, tenants_state, write_json,
)
from scripts.multihoming import Segment
from scripts.runtime import CORE_CONVERGENCE, LABS, MH_FAULTS, OPTIONAL_CONVERGENCE
from scripts.verify_capture import frames
from tests.integration import (
    convergence_paths, convergence_states, fault_states, irb_export, lab03, lab04, lab05, lab06, lab07, lab08, lab09,
    mh_peer, tenant_import,
)

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(
    os.environ.get("EFL_INTEGRATION") != "1",
    reason="use make test-integration on a privileged lab host",
)

LINK_FAULTS = ("active-uplink-down", "both-uplinks-down", "spine-down")
CYCLES = [
    ("00-compatibility", "p0", ("overlay-peer-down", *LINK_FAULTS)),
    ("01-l3-clos", "l1", LINK_FAULTS),
    ("02-static-vxlan", "l2", ("flood-entry-down", "vni-mismatch", "mtu-too-small")),
    ("03-evpn-l2", "e3", ("imet-withdraw", "rt-mismatch", "vtep-withdraw")),
    ("04-symmetric-irb", "i4a", ("l3vni-unbind", "l3rt-mismatch")),
    ("04-irb-external", "i4b", ("type5-withdraw",)),
    ("04-irb-stretched", "i4c", ()),
    ("05-multi-tenancy", "t5r", ("tenant-import-withdraw",)),
    ("05-multi-tenancy-stretched", "t5s", ()),
    ("06-evpn-multihoming", "m6", MH_FAULTS),
    ("07-failure-convergence", "f7", CORE_CONVERGENCE + OPTIONAL_CONVERGENCE),
    (lab08.LAB, "k8", ("service-withdraw", "pod-cidr", "session-down", "worker-down", "active-uplink-down")),
    ("09-ai-datacenter-fabric", "ai9", ("backend-link-down",)),
]
NODES = {
    "04-irb-external": 8, "05-multi-tenancy": 8, "05-multi-tenancy-stretched": 8,
    "06-evpn-multihoming": 7, "07-failure-convergence": 12, lab08.LAB: 11,
    "09-ai-datacenter-fabric": 9,
}
VETHS = ("ip", "-j", "link", "show", "type", "veth")
FDB = ("bridge", "-j", "fdb", "show")
ZERO_MAC = "00:00:00:00:00:00"
ECHOES = [1, 2, 3, 4, 5]
ICMP_IPV4_HEADERS = 28
STATIC_LEAF_CHECKS = ("static.bridge", "static.vxlan-device", "static.fdb-before-traffic", "static.fdb-after-traffic")
WIRE_CHECKS = {
    "flood-entry-down": {"uplinks-live", "arp-unanswered", "no-vxlan-from-host"},
    "vni-mismatch": {"baseline-vni-arrives", "not-delivered", "reverse-vni"},
    "mtu-too-small": {"uplinks-live", "large-requests", "nothing-large-crosses", "small-delivered"},
}
STREAMS = {"probe": ("hostb", "ip", "outage"), "control": ("leaf2", "vtep", "uninterrupted")}
WINDOWS = ("clock", "baseline", "fault", "repair")


def resources(name):
    containers = subprocess.check_output(
        ["docker", "ps", "-aq", "--filter", f"label=containerlab={name}"], text=True
    )
    networks = subprocess.check_output(
        ["docker", "network", "ls", "--format", "{{.Name}}"], text=True
    )
    return (
        set(containers.split()),
        {n for n in networks.split() if n == f"{name}-mgmt"},
        {p.name for p in Path("/run/netns").glob(f"clab-{name}-*")},
    )


def host_veths():
    links = json.loads(subprocess.check_output(VETHS, text=True))
    if not isinstance(links, list) or not all(isinstance(link, dict) and isinstance(link.get("ifindex"), int) for link in links):
        raise ValueError(f"{' '.join(VETHS)} did not return a list of links with an ifindex: {links!r:.300}")
    fields = ("ifindex", "ifname", "link_netnsid", "master")
    return {"at": now(), "links": [{key: link[key] for key in fields if key in link} for link in links]}


def record_host_veths(path, before, timeout=5):
    known = {link["ifindex"] for link in before["links"]}
    deadline = time.monotonic() + timeout
    while True:
        after = host_veths()
        added = [link for link in after["links"] if link["ifindex"] not in known]
        if not added or time.monotonic() >= deadline:
            break
        time.sleep(0.25)
    present = {link["ifindex"] for link in after["links"]}
    removed = [link for link in before["links"] if link["ifindex"] not in present]
    write_json(path / "host-veths.json", {
        "command": " ".join(VETHS), "before": before, "after": after, "added": added, "removed": removed,
    })
    return added


def check_origin_withdrawal(path, make):
    run = open_run(path, "00-compatibility")
    check_identity(run)
    require_running(run)
    leaf = run.manifest["nodes"]["leaf1"]
    mac = run.manifest["nodes"]["hosta"]["mac"]
    vlan = str(run.manifest["evpn"]["vlan"])
    port = next(link["a_if"] for link in run.manifest["links"] if link["b"] == "hosta")
    type2 = f"[2]:[0]:[48]:[{mac}]"
    type3 = f"[3]:[0]:[32]:[{leaf['vtep']}]"
    directory = path / "origin"
    directory.mkdir()

    def wait_for(stage, learned):
        deadline = time.monotonic() + 45
        while True:
            snapshot, states = {}, {}
            for node, paths in (("spine1", 1), ("spine2", 1), ("leaf2", 2)):
                routes = json.loads(run.exec(node, "vtysh", "-c", "show bgp l2vpn evpn route detail json"))
                summary = json.loads(run.exec(node, "vtysh", "-c", "show bgp l2vpn evpn summary json"))
                snapshot[node] = {"routes": routes, "summary": summary}
                rd = routes.get(leaf["rd"], {})
                peers = summary["peers"]
                states[node] = (
                    len(peers) == 2 and all(peer["state"] == "Established" for peer in peers.values())
                    and rd.get(type3, {}).get("pathCount") == paths
                    and (rd.get(type2, {}).get("pathCount") == paths if learned else type2 not in rd)
                )
            fdb = json.loads(run.exec("leaf2", "bridge", "-j", "fdb", "show"))
            snapshot["fdb"] = fdb
            states["fdb"] = isinstance(fdb, list) and sum(row["mac"] == mac for row in fdb) == (2 if learned else 0)
            if all(states.values()) or time.monotonic() >= deadline:
                write_json(directory / f"{stage}.json", {**snapshot, "checks": states})
                assert all(states.values()), (stage, states)
                return
            time.sleep(0.5)

    wait_for("01-initial", False)
    make("verify")
    wait_for("02-learned", True)
    try:
        run.exec("leaf1", "bridge", "link", "set", "dev", port, "learning", "off")
        run.exec("leaf1", "bridge", "fdb", "del", mac, "dev", port, "master", "vlan", vlan)
        wait_for("03-withdrawn", False)
    finally:
        run.exec("leaf1", "bridge", "link", "set", "dev", port, "learning", "on")
    make("verify")
    wait_for("04-relearned", True)


def access_ports(manifest):
    roles = {node: spec["role"] for node, spec in manifest["nodes"].items()}
    return {
        link[leaf]: (link[f"{leaf}_if"], link[host], link["mtu"])
        for link in manifest["links"]
        for leaf, host in (("a", "b"), ("b", "a"))
        if roles[link[leaf]] == "leaf" and roles[link[host]] == "host"
    }


def fdb_view(manifest, leaf, rows, after_traffic):
    nodes, static, access = manifest["nodes"], manifest["static"], access_ports(manifest)
    port, host, _ = access[leaf]
    [(other, (_, far, _))] = [item for item in access.items() if item[0] != leaf]
    flood = [row for row in rows if row["mac"] == ZERO_MAC]
    expected = [{"mac": ZERO_MAC, "ifname": static["vxlan"], "dst": nodes[other]["vtep"], "flags": ["self"], "state": "permanent"}]
    remote = [
        row for row in rows
        if row["mac"] == nodes[far]["mac"]
        or (row.get("ifname") == static["vxlan"] and row["mac"] != ZERO_MAC and ("dst" in row or row.get("state") != "permanent"))
    ]
    local = [
        row for row in rows
        if (row["mac"], row.get("ifname"), row.get("master")) == (nodes[host]["mac"], port, static["bridge"])
        and row.get("state") != "permanent"
    ]
    passed = flood == expected and not remote and (len(local) == 1 or not after_traffic)
    return {"flood": flood, "expected_flood": expected, "remote": remote, "local": local, "passed": passed}


def check_static_fdb(path, make):
    run = open_run(path, "02-static-vxlan")
    check_identity(run)
    require_running(run)
    directory = path / "fdb"
    directory.mkdir()

    def observe(stage, after_traffic):
        leaves = {}
        for leaf in sorted(access_ports(run.manifest)):
            rows = json.loads(run.exec(leaf, *FDB))
            leaves[leaf] = {"fdb": rows, **fdb_view(run.manifest, leaf, rows, after_traffic)}
        write_json(directory / f"{stage}.json", {"at": now(), "command": " ".join(FDB), "leaves": leaves})
        assert all(view["passed"] for view in leaves.values()), (stage, leaves)

    observe("01-bootstrap", after_traffic=False)
    make("verify")
    observe("02-verified", after_traffic=True)


def check_static_verify(path, manifest, event):
    nodes, access = manifest["nodes"], access_ports(manifest)
    hosts = sorted(host for _, host, _ in access.values())
    wanted = (
        {("static.no-evpn", node) for node, spec in nodes.items() if spec["role"] != "host"}
        | {("static.link-mtu", node) for node in nodes}
        | {(check, leaf) for check in STATIC_LEAF_CHECKS for leaf in access}
        | {("static.host-ping", host) for host in hosts}
    )
    missing = wanted - {(check["id"], check["node"]) for check in event["checks"]}
    assert not missing, sorted(missing)
    devices = {c["node"]: c["observed"]["vxlan"] for c in event["checks"] if c["id"] == "static.vxlan-inventory"}
    assert devices == {
        node: [manifest["static"]["vxlan"]] if node in access else []
        for node, spec in nodes.items() if spec["role"] != "host"
    }
    [capture] = [check for check in event["checks"] if check["id"] == "static.vxlan-capture"]
    leaf, observed = capture["node"], capture["observed"]
    _, src, mtu = access[leaf]
    [dst] = [host for host in hosts if host != src]
    assert observed["ping"] == {
        "src": nodes[src]["ip"], "dst": nodes[dst]["ip"], "size": mtu - ICMP_IPV4_HEADERS, "transmitted": len(ECHOES), "received": len(ECHOES),
    }
    assert observed["paired"] == ECHOES and observed["vnis"] == [manifest["vni"]] and observed["fragments"] == []
    ports = {link[f"{end}_if"] for link in manifest["links"] for end in "ab" if link[end] == leaf}
    assert set(observed["captures"]) == ports
    saved = {Path(item).name: path / item for item in capture["evidence"].split()}
    for port, status in observed["captures"].items():
        assert status["complete"] and len(frames(saved[f"{port}.pcap"].read_bytes())) == status["frames"], (port, status)


def targets(manifest, streams=STREAMS):
    return {flow: (manifest["nodes"][peer][field], outcome) for flow, (peer, field, outcome) in streams.items()}


def replay_streams(path, checks, streams):
    phases, stopped = [], {"ping_exit_before_stop": None}
    for flow, (dst, outcome) in streams.items():
        evidence = checks[f"fault.{flow}.clock"]["evidence"]
        stream = json.loads((path / evidence).read_text())
        log, timing = (path / stream["log"]).read_text(errors="replace"), stream["timing"]
        assert log and stream["exited_early"] is None and timing["expect"] == outcome, flow
        probes = parse_ping(log, dst, timing["wall_minus_monotonic_s"])
        result = json.loads(json.dumps(assess(probes, timing["marks"], timing["expect"])))
        assert result == stream["result"] and result["baseline"][2]["tail_streak"] >= 20, flow
        recorded = {window: [checks[f"fault.{flow}.{window}"][key] for key in ("passed", "expected", "observed", "evidence")]
                    for window in WINDOWS}
        assert recorded == {window: [passed, {**expected, **stopped}, {**observed, **stopped}, evidence]
                            for window, (passed, expected, observed) in result.items()}, flow
        phases.append({phase: timing["marks"].get(phase) for phase in PHASES})
    assert None not in phases[0].values() and phases[0] == phases[1], phases


def check_static_fault(path, manifest, event):
    checks = {c["id"]: c for c in event["checks"]}
    required = {f"fault.wire.{name}" for name in WIRE_CHECKS[event["scenario"]] | {"window"}}
    required.update({"fault.state.before", "fault.state.during", "fault.state.after"})
    required.update(f"fault.{flow}.{window}" for flow in STREAMS for window in WINDOWS)
    assert required <= checks.keys(), sorted(required - checks.keys())
    replay_streams(path, checks, targets(manifest))
    before, during, after = (checks[f"fault.state.{phase}"]["observed"]["value"] for phase in ("before", "during", "after"))
    assert before == after and during != before
    outage = checks["fault.probe.fault"]["observed"]["dark"]
    assert outage["probes"] >= 3 and outage["replied"] == 0
    repair = checks["fault.probe.repair"]["observed"]
    assert repair["tail_streak"] >= 20 and 0 <= repair["recovery_s"] <= 60
    for phase in ("fault", "repair"):
        control = checks[f"fault.control.{phase}"]["observed"]
        assert control["probes"] >= 20 and control["lost"] == 0 and control["ping_exit_before_stop"] is None

    window = checks["fault.wire.window"]
    leaf = "leaf2" if event["scenario"] == "vni-mismatch" else "leaf1"
    assert window["node"] == leaf
    ports = {link[f"{end}_if"] for link in manifest["links"] for end in "ab" if link[end] == leaf}
    taps = window["observed"]["taps"]
    assert set(taps) == ports
    for port, status in taps.items():
        decoded = path / status["decoded"]
        trace = decoded.with_suffix(".pcap")
        assert trace.stem == f"wire-{leaf}-{port}" and trace.with_suffix(".log").stat().st_size > 0
        assert status["complete"] and len(frames(trace.read_bytes())) == len(json.loads(decoded.read_text())) == status["frames"]


def check_collection(manifest, commands):
    spec = LABS[manifest["lab"]]
    assert commands
    optional = set()
    if spec.tenant_case or spec.multihoming:
        index = {c["file"]: c for c in commands}
        assert len(index) == len(commands)
        state = multihoming_state if spec.multihoming else convergence_state if spec.convergence else tenants_state
        if spec.kubernetes:
            state = kubernetes_state
        for node in manifest["nodes"]:
            queries = state(manifest, node)
            if spec.convergence:
                extra = optional_diagnostics(manifest, node)
                optional.update(f"{node}/{file}" for file in extra)
                queries.extend(extra.items())
            for file, argv in queries:
                name = f"{node}/{file}"
                assert name in index
                item = index[name]
                assert item["node"] == node and item["argv"] == ["docker", "exec", f"clab-{manifest['name']}-{node}", *argv]
    assert {c["file"] for c in commands if c.get("optional")} == optional
    assert all(c["returncode"] == 0 or c["file"] in optional for c in commands)


def check_evidence(path, scenarios, verify_count):
    events = json.loads((path / "results.json").read_text())["events"]
    manifest = json.loads((path / "manifest.json").read_text())
    assert [event["command"] for event in events[:verify_count]] == ["verify"] * verify_count
    assert all(event["passed"] and event["checks"] for event in events)
    spec = LABS[manifest["lab"]]
    evpn, irb = manifest["lab"] == lab03.LAB, spec.case
    if evpn:
        lab03.check_cold(path, manifest, events[0])
    if irb:
        lab04.check_case(manifest)
    if irb == "external" and verify_count == 2:
        irb_export.replay(path, manifest)
    if manifest["lab"] == "05-multi-tenancy" and verify_count == 2:
        tenant_import.replay(path, manifest)
    if spec.multihoming and verify_count == 2 and manifest["multihoming"]["dataplane"] == "native":
        mh_peer.replay(Segment(manifest), path / "mh-peer")
    assert [(event["scenario"], event["phase"]) for event in events[verify_count:]] == [
        (scenario, phase) for scenario in scenarios for phase in ("pre", "inject", "post")
    ]
    for event in events:
        for check in event["checks"]:
            assert check["passed"], check
            assert check["evidence"] and all((path / item).is_file() for item in check["evidence"].split())
        if spec.kubernetes:
            lab08.check_event(path, event)
            continue
        if event["phase"] == "inject":
            checks = {check["id"]: check for check in event["checks"]}
            assert {"fault.inject", "fault.restore"} <= checks.keys(), event["scenario"]
            if manifest["overlay"] == "static":
                check_static_fault(path, manifest, event)
            elif evpn:
                replay_streams(path, checks, targets(manifest, lab03.streams(event["scenario"])))
                lab03.check_fault(path, manifest, event)
            elif irb:
                streams = lab04.streams(manifest, event["scenario"])
                replay_streams(path, checks, {flow: (dst, outcome) for flow, (_, _, dst, outcome) in streams.items()})
                lab04.check_fault(path, manifest, event)
                fault_states.check_irb(path, manifest, event)
            elif spec.convergence:
                assert "fault.gateway" in checks
                selected = checks["fault.path-selection"]["observed"]
                assert selected == checks["fault.path-confirmation"]["observed"]
                assert selected == checks["fault.path-confirmation"]["expected"]
                convergence_paths.check_paths(path, manifest, event)
                convergence_states.check_states(path, manifest, event)
            elif spec.ai:
                lab09.check_fault(path, manifest, event)
            elif spec.tenant_case:
                replay_streams(path, checks, fault_states.check_tenants(path, manifest, event))
            elif spec.multihoming:
                lab06.check_fault(path, manifest, event)
        elif manifest["overlay"] == "static":
            check_static_verify(path, manifest, event)
        elif evpn:
            lab03.check_verify(path, manifest, event, learn=event["command"] == "verify")
        elif irb:
            lab04.check_verify(path, manifest, event)
        elif spec.convergence:
            lab07.check_verify(path, manifest, event)
        elif spec.ai:
            lab09.check_verify(path, manifest, event)
        elif spec.tenant_case:
            lab05.check_verify(path, manifest, event)
        elif spec.multihoming:
            lab06.check_verify(path, manifest, event)
    if evpn:
        lab03.check_repeats(events)
    [snapshot] = (path / "collect").iterdir()
    if spec.kubernetes:
        lab08.check_collection(path, snapshot)
    metadata = json.loads((snapshot / "metadata.json").read_text())
    if spec.multihoming:
        lab06.check_images(path, manifest, metadata)
        if manifest["multihoming"]["dataplane"] == "native":
            lab06.check_updates(snapshot)
            if "queue_hold_ms" in manifest["multihoming"]:
                lab06.check_queues(snapshot, manifest)
    assert metadata["input_hash"] == metadata["input_hash_now"]
    assert not metadata["inputs_changed"] and not metadata["not_running"]
    assert sorted(metadata["nodes"]) == sorted(manifest["nodes"]) and len(manifest["nodes"]) == NODES.get(manifest["lab"], 6)
    commands = json.loads((snapshot / "index.json").read_text())
    check_collection(manifest, commands)
    for command in commands:
        output = snapshot / command["file"]
        assert output.is_file()
        if output.suffix == ".json" and command["returncode"] == 0:
            json.loads(output.read_text())


def deployments(bfd):
    for lab, slug, scenarios in CYCLES:
        spec = LABS[lab]
        if not (spec.convergence or spec.multihoming):
            yield pytest.param(lab, slug, scenarios, id=lab)
            continue
        for repetition in range(1, 4):
            core = CORE_CONVERGENCE if spec.convergence else scenarios
            yield pytest.param(lab, slug, core, id=f"{lab}-round-{repetition}")
        if spec.convergence and bfd:
            pairs = (OPTIONAL_CONVERGENCE + OPTIONAL_CONVERGENCE[::-1]) * 2 + OPTIONAL_CONVERGENCE
            yield pytest.param(lab, slug, pairs, id=f"{lab}-bfd")


@pytest.mark.parametrize("lab,slug,scenarios", list(deployments(os.environ.get("EFL_BFD") == "1")))
def test_deploy_faults_and_clean_redeploy(lab, slug, scenarios):
    if LABS[lab].kubernetes and os.environ.get("EFL_KUBERNETES") != "1":
        pytest.skip("set EFL_KUBERNETES=1 to include the kind and Cilium experiment")
    cycles = []
    batches = (scenarios,) if LABS[lab].convergence else (scenarios, ())
    for index, faults in enumerate(batches):
        run_id = "it" + secrets.token_hex(5)
        name = f"efl-{slug}-{run_id}"
        path = ROOT / "artifacts" / lab / run_id
        assert not path.exists() and not any(resources(name))
        if lab == lab08.LAB:
            kube.ensure_free(name)
        veths = host_veths()
        leftover = None

        def make(target, *args, reject=False):
            command = ["make", "--no-print-directory", target, f"LAB={lab}", f"RUN_ID={run_id}", *args]
            print(" ".join(command), flush=True)
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
            assert (result.returncode != 0) == reject, result.stdout + result.stderr

        make("preflight")
        make("render")
        try:
            make("up")
            assert digest(input_files(ROOT / "build" / lab)) == json.loads((path / "run.json").read_text())["input_hash"]
            nodes, networks, _ = resources(name)
            assert len(nodes) == NODES.get(lab, 6) and not networks
            if lab == lab08.LAB:
                cluster = lab08.cluster(path)
            make("up", reject=True)
            assert resources(name)[0] == nodes
            if lab == lab08.LAB:
                assert lab08.cluster(path) == cluster
            origin_trial = lab == "00-compatibility" and index == 1
            spec = LABS[lab]
            repeat = index == 1 and (spec.svi or spec.case is not None or spec.tenant_case is not None or spec.multihoming)
            if origin_trial:
                check_origin_withdrawal(path, make)
            elif lab == "02-static-vxlan" and index == 1:
                check_static_fdb(path, make)
            else:
                if lab == lab03.LAB:
                    lab03.record_cold(path)
                make("verify")
                if repeat:
                    if spec.case == "external" or lab == "05-multi-tenancy" or spec.multihoming:
                        run = open_run(path, lab)
                        check_identity(run)
                        require_running(run)
                        if spec.multihoming:
                            if run.manifest["multihoming"]["dataplane"] == "native":
                                mh_peer.exercise(run)
                        elif spec.tenant_case == "routed":
                            tenant_import.exercise(run)
                        else:
                            irb_export.exercise(run)
                    make("verify")
            for scenario in faults:
                make("fault", f"SCENARIO={scenario}")
                assert any((path / "faults" / scenario).glob("*"))
            make("collect")
        finally:
            if (path / "run.json").exists():
                make("down")
                leftover = record_host_veths(path, veths)
        assert leftover == [], f"host veths absent before deployment remain after teardown, maybe another process's: {leftover}"
        assert not any(resources(name))
        if lab == lab08.LAB:
            kube.ensure_free(name)
        assert not (path / f"clab-{name}").exists()
        assert not Path(f"/etc/ssh/ssh_config.d/clab-{name}.conf").exists()
        make("down")
        assert not any(resources(name))
        if lab == lab08.LAB:
            kube.ensure_free(name)
        cycles.append((path, faults, 2 if origin_trial or repeat else 1))
        for cycle in cycles:
            check_evidence(*cycle)
