import copy
import hashlib
import os
import re
import secrets

import pytest
import yaml

from scripts import lab, render
from scripts.lab import write_json
from scripts.runtime import ARTIFACTS, Run, topology_name
from scripts.verify import Session
from scripts.verify_capture import VXLAN_PORT, Capture, capture_frames_and_status, decode
from scripts.verify_overlay import _flood, _reflected
from scripts.verify_underlay import fabric_links, host_ping, node_links, nodes
from tests.integration.test_labs import host_veths, record_host_veths, resources

pytestmark = pytest.mark.skipif(
    os.environ.get("EFL_INTEGRATION") != "1",
    reason="use make test-integration on a privileged lab host",
)

LAB = "03-evpn-l2"
NEW = "leaf3"
SUBNETS = {"spine1": "10.0.0.12/31", "spine2": "10.0.0.14/31"}
READY_S = 120
CONVERGE_S = 60
ARPING_COUNT = 3
CAPTURE_S = ARPING_COUNT + 5
BROADCAST = "ff:ff:ff:ff:ff:ff"
SENT = re.compile(r"^Sent \d+ probes? \((\d+) broadcast", re.M)
REJECTED = "choose another RUN_ID"


def with_leaf3(inventory: dict) -> dict:
    grown = copy.deepcopy(inventory)
    grown["nodes"][NEW] = {"role": "leaf", **grown["reserved"]["nodes"].pop(NEW)}
    for port, (spine, subnet) in enumerate(SUBNETS.items(), 1):
        grown["reserved"]["subnets"].remove(subnet)
        used = sum(spine in (link["a"], link["b"]) for link in grown["links"])
        grown["links"].append({"a": spine, "a_if": f"eth{used + 1}", "b": NEW, "b_if": f"eth{port}", "subnet": subnet})
    return grown


def imet(node: dict) -> str:
    return f"[3]:[0]:[32]:[{node['vtep']}]"


def members_only(manifest: dict, members: list[str]) -> dict:
    kept = {node: spec for node, spec in manifest["nodes"].items() if spec["role"] != "leaf" or node in members}
    return {**manifest, "nodes": kept}


def membership(session: Session, members: list[str], configs: dict[str, str]) -> list[dict]:
    session.manifest = members_only(session.run.manifest, members)
    checks = []
    for leaf in members:
        for remote in members:
            if remote != leaf:
                checks.append(_reflected(session, "overlay.type3-paths", leaf, remote, 3, imet(session.manifest["nodes"][remote])))
        checks.append(_flood(session, leaf))
        if NEW not in members:
            checks.append(withdrawn(session, leaf))
        if leaf != NEW:
            checks.append(same_config(session, leaf, configs.get(leaf)))
    return checks


def withdrawn(session: Session, leaf: str) -> dict:
    gone = session.run.manifest["nodes"][NEW]
    survivors = {spec["rd"]: imet(spec) for spec in session.manifest["nodes"].values() if spec["role"] == "leaf"}
    expected = {"survivors": survivors, "prefixes_under_rd": [], "rds_with_imet": []}

    def probe():
        table = session.vtysh(leaf, "show bgp l2vpn evpn route detail type 3 json")
        observed = {
            "survivors": {rd: prefix for rd, prefix in survivors.items() if prefix in table.get(rd, {})},
            "prefixes_under_rd": sorted(key for key in table.get(gone["rd"], {}) if key.startswith("[")),
            "rds_with_imet": sorted(rd for rd, routes in table.items() if isinstance(routes, dict) and imet(gone) in routes),
        }
        return observed == expected, observed

    return session.check("join.type3-withdrawn", leaf, {"rd": gone["rd"], "prefix": imet(gone), **expected}, probe)


def same_config(session: Session, leaf: str, before: str | None) -> dict:
    def probe():
        digest = hashlib.sha256(session.exec(leaf, "vtysh", "-c", "show running-config").encode()).hexdigest()
        return before in (None, digest), {"sha256": digest}

    return session.check("join.frr-config", leaf, {"sha256": before or "first reading"}, probe, retry=False)


def broadcast(session: Session) -> dict:
    manifest = session.run.manifest
    hosta, hostb = nodes(manifest, "host")
    [access] = node_links(manifest, hosta)
    src, dst = manifest["nodes"][hosta], manifest["nodes"][hostb]
    frame = {
        "outer_src": manifest["nodes"][access.peer]["vtep"], "outer_dst": manifest["nodes"][NEW]["vtep"],
        "dport": VXLAN_PORT, "vni": manifest["evpn"]["vni"], "inner_src_mac": src["mac"], "inner_dst_mac": BROADCAST,
        "inner_vlan": None, "kind": "arp-request", "inner_src": src["ip"], "inner_dst": dst["ip"],
    }
    uplinks = [link.interface for link in fabric_links(manifest, NEW)]
    bpf = f"udp port {VXLAN_PORT} and src host {frame['outer_src']} and dst host {frame['outer_dst']}"
    argv = ("arping", "-b", "-s", src["ip"], "-c", str(ARPING_COUNT), "-w", str(ARPING_COUNT + 1), "-I", access.interface, dst["ip"])

    def probe():
        captures = [Capture(session.run.container(NEW), iface, CAPTURE_S, bpf=bpf) for iface in uplinks]
        out = None
        try:
            if all(capture.listening for capture in captures):
                out = session.exec(hosta, *argv)
        finally:
            taps = {}
            for capture in captures:
                pcap, log = capture.finish()
                session.save(NEW, f"broadcast-{capture.iface}.pcap", pcap)
                session.save(NEW, f"broadcast-{capture.iface}.log", log)
                records, status = capture_frames_and_status(capture.listening, pcap, log)
                packets = [decode(record) for record in records]
                taps[capture.iface] = {**status, "matched": packets.count(frame), "other": [p for p in packets if p != frame]}
        sent = int(match[1]) if out and (match := SENT.search(out)) else None
        matched = sum(tap["matched"] for tap in taps.values())
        passed = sent == matched == ARPING_COUNT and all(tap["complete"] and not tap["other"] for tap in taps.values())
        return passed, {"broadcasts_sent": sent, "matched": matched, "taps": taps}

    expected = {"argv": list(argv), "uplinks": uplinks, "bpf": bpf, "frame": frame, "matched": ARPING_COUNT,
                "each_tap": {"complete": True, "other": []}}
    return session.check("join.broadcast", NEW, expected, probe, retry=False)


def experiment(run: Run) -> None:
    manifest = run.manifest
    vxlan = manifest["evpn"]["vxlan"]
    existing = [leaf for leaf in nodes(manifest, "leaf") if leaf != NEW]
    hosta, hostb = nodes(manifest, "host")
    configs: dict[str, str] = {}
    summary = {"name": manifest["name"], "leaf": NEW, "vtep": manifest["nodes"][NEW]["vtep"], "vni": manifest["vni"], "phases": {}}

    def phase(name: str, state: str, members: list[str], *extra) -> None:
        run.exec(NEW, "ip", "link", "set", "dev", vxlan, state)
        session = Session(run, CONVERGE_S)
        checks = membership(session, members, configs) + [check(session) for check in extra]
        write_json(session.dir / "checks.json", checks)
        failed = [(check["id"], check["node"]) for check in checks if not check["passed"]]
        summary["phases"][name] = {
            "action": f"ip link set dev {vxlan} {state} on {NEW}", "members": members, "evidence": session.dir.relative_to(run.path).as_posix(),
            "checks": [{key: check.get(key) for key in ("id", "node", "passed", "attempts")} for check in checks],
            "failed": failed,
        }
        print(f"{name}: {len(checks) - len(failed)}/{len(checks)} checks passed", flush=True)
        assert not failed, (name, failed)
        configs.update((check["node"], check["observed"]["sha256"]) for check in checks if check["id"] == "join.frr-config")

    try:
        phase("before", "down", existing)
        phase("joined", "up", [*existing, NEW], broadcast)
        phase("left", "down", existing, lambda session: host_ping(session, "join.host-ping", hosta, hostb))
    finally:
        write_json(run.path / "join.json", summary)


def test_a_third_vtep_joins_and_leaves_the_vni(tmp_path, monkeypatch):
    original = yaml.safe_load(render.INVENTORY.read_text())
    render.parse_inventory(original)
    inventory = tmp_path / "fabric.yaml"
    inventory.write_text(yaml.safe_dump(with_leaf3(original), sort_keys=False))
    monkeypatch.setattr(render, "INVENTORY", inventory)
    monkeypatch.setitem(render.SHAPE, NEW, "leaf")

    run_id = "j3" + secrets.token_hex(5)
    name, path = topology_name(LAB, run_id), ARTIFACTS / LAB / run_id
    assert not path.exists() and not any(resources(name))
    veths, leftover, owned = host_veths(), None, True
    try:
        try:
            run = lab.up(LAB, run_id, ARTIFACTS, READY_S)
        except RuntimeError as exc:
            owned = REJECTED not in str(exc)
            raise
        assert sorted(run.manifest["nodes"]) == sorted(render.SHAPE)
        try:
            experiment(run)
        except Exception as exc:
            print(f"diagnostics: {lab.diagnose(run, 'join', [f'{type(exc).__name__}: {exc}'])}", flush=True)
            raise
    finally:
        if owned and (path / "run.json").exists():
            print(lab.down(LAB, run_id, ARTIFACTS), flush=True)
            leftover = record_host_veths(path, veths)
    assert leftover == [], f"host veths absent before deployment remain after teardown, maybe another process's: {leftover}"
    assert not any(resources(name))
