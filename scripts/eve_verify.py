from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scripts.fault_wire import ACCESS_BPF
from scripts.runtime import Run
from scripts.verify import Session, _record
from scripts.verify_capture import VXLAN_PORT, Capture, capture_frames_and_status, decode_access, decode_wire
from scripts.verify_irb_routes import _counted
from scripts.verify_l2 import _between, _hosts, _passed, _skipped, _type3
from scripts.verify_overlay import ZERO_MAC, _fdb, _flood, _reflected
from scripts.verify_static import ECHOES, ICMP_IPV4_HEADERS, VXLAN_IPV4_OVERHEAD, _echo, _inner, _pair
from scripts.verify_underlay import fabric_links, nodes

LAB = "03-evpn-l2"
LEAF, REMOTE, SOURCE = "leaf2", "leaf1", "hosta"
PORT = "eth4"
VPCS_IP = "192.168.10.31"
PING_SIZE = 56
CAPTURE_SECONDS = 4
TIMEOUTS = {"baseline": 45.0, "attached": 45.0, "detached": 60.0}
STATIC = ("permanent", "static")
NOT_VERIFIED = ["EVE-side ARP capture", "VPCS-initiated ping to hosta"]
_MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")


class EveError(RuntimeError):
    pass


def canonical_mac(mac: str) -> str:
    value = mac.lower() if isinstance(mac, str) else ""
    if not _MAC.fullmatch(value):
        raise EveError(f"EVE_MAC {mac!r} is not six colon-separated hexadecimal octets")
    if int(value[:2], 16) & 1 or value == ZERO_MAC:
        raise EveError(f"EVE_MAC {mac!r} is not a unicast address")
    return value


def baseline(run: Run, directory: Path) -> None:
    _phase(run, Path(directory), "baseline", None)


def attached(run: Run, directory: Path, mac: str) -> None:
    _phase(run, Path(directory), "attached", canonical_mac(mac))


def detached(run: Run, directory: Path, mac: str | None) -> None:
    _phase(run, Path(directory), "detached", None if mac is None else canonical_mac(mac))


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def _phase(run: Run, directory: Path, phase: str, mac: str | None) -> None:
    if run.lab != LAB:
        raise EveError(f"the EVE experiment supports {LAB} only, not {run.lab}")
    if not directory.resolve().is_relative_to(run.path):
        raise EveError(f"{directory} is outside the run directory {run.path}")
    started = _now()
    session = Session(run, TIMEOUTS[phase], directory=directory / phase / started)
    record: dict[str, Any] = {
        "phase": phase, "run": run.name, "mac": mac, "started": started,
        "session": session.dir.relative_to(run.path).as_posix(), "complete": False,
    }
    results: list[dict] = []
    try:
        _sequence(session, directory, phase, mac, results)
        record["complete"] = True
    finally:
        _record(session, results)
        _write(session, directory, record, results)
    if not record["passed"]:
        failed = ", ".join(f"{row['id']}@{row['node']}" for row in record["failed"]) or "no checks ran"
        raise EveError(f"EVE {phase} failed: {failed}; see {directory / (phase + '.json')}")


def _sequence(session: Session, directory: Path, phase: str, mac: str | None, results: list[dict]) -> None:
    manifest = session.manifest
    vpcs = mac if phase == "attached" else None
    prior = None
    if phase != "baseline":
        check, prior = _baseline_record(session, directory, phase)
        results.append(check)
    if vpcs:
        results.append(_new_mac(session, vpcs, prior))
    for leaf, remote in ((REMOTE, LEAF), (LEAF, REMOTE)):
        imet = _reflected(session, "eve.imet", leaf, remote, 3, _type3(manifest, remote))
        results.append(_unchanged(imet, prior))
    results.extend(_flood(session, leaf) for leaf in (REMOTE, LEAF))
    results.extend(_routes(session, leaf, vpcs) for leaf in (REMOTE, LEAF))
    results.extend(_learned(session, leaf, vpcs) for leaf in (REMOTE, LEAF))
    if vpcs:
        results.append(_reflected(session, "eve.type2-paths", REMOTE, LEAF, 2, _prefix(vpcs)))
        results.append(_remote_mac(session, vpcs))
        results.append(_local_mac(session, vpcs))
        if _passed(results):
            results.append(_capture(session, vpcs))
        else:
            results.append(_skipped("eve.vpcs-capture", LEAF, f"{SOURCE} sent no echo to the VPCS", results))
    elif mac:
        results.extend(_absent(session, leaf, mac) for leaf in (REMOTE, LEAF))


def _write(session: Session, directory: Path, record: dict, results: list[dict]) -> None:
    failed = [check for check in results if check.get("passed") is not True]
    record.update(
        finished=_now(),
        passed=record["complete"] and bool(results) and not failed,
        failed=[{"id": c.get("id"), "node": c.get("node"), "error": c.get("error")} for c in failed],
        summary=_summary(results),
    )
    if record["phase"] == "attached":
        record["claims"] = {"verified": sorted({c["id"] for c in results if c.get("passed") is True}),
                            "not_verified": NOT_VERIFIED}
    text = json.dumps(record, indent=2) + "\n"
    (session.dir / "record.json").write_text(text)
    target = directory / f"{record['phase']}.json"
    partial = target.with_name(target.name + ".partial")
    partial.write_text(text)
    os.replace(partial, target)


def _summary(results: list[dict]) -> dict:
    summary: dict[str, Any] = {"imet": {}, "imet_paths": {}, "remote_vteps": {}, "macs": []}
    macs: set[str] = set()
    for check in results:
        observed, node = check.get("observed"), check.get("node")
        if not isinstance(observed, dict):
            continue
        if check["id"] == "eve.imet":
            summary["imet"][node] = observed
            summary["imet_paths"][node] = [[path.get("peer"), path.get("nexthop")] for path in observed["paths"]]
        elif check["id"] == "overlay.flood-list":
            summary["remote_vteps"][node] = [vtep.get("ip") for vtep in observed["zebra"]]
        elif check["id"] == "eve.learned-macs":
            macs.update(observed["all"])
    summary["macs"] = sorted(macs)
    return summary


def _baseline_record(session: Session, directory: Path, phase: str) -> tuple[dict, dict | None]:
    path = directory / "baseline.json"
    expected = {"run": session.run.name, "passed": True, "complete": True}
    if phase == "attached":
        expected["detached_since"] = False
    found: dict = {}

    def probe() -> tuple[bool, Any]:
        found.clear()
        record = json.loads(path.read_text())
        session.evidence(path)
        observed = {key: record.get(key) for key in ("run", "passed", "complete")}
        summary = record["summary"]
        if not isinstance(summary["imet"], dict) or not isinstance(summary["macs"], list):
            raise TypeError(f"{path.name} has no IMET and MAC summary")
        if phase == "attached":
            later = directory / "detached.json"
            ended = json.loads(later.read_text()).get("started", "") if later.exists() else ""
            observed["detached_since"] = ended > record["started"]
        found.update(record)
        return observed == expected, observed

    check = session.check("eve.baseline-record", LEAF, expected, probe, retry=False)
    return check, found if check["passed"] else None


def _unchanged(check: dict, prior: dict | None) -> dict:
    if prior is None or not check["passed"]:
        return check
    before = prior["summary"]["imet"].get(check["node"])
    if check["observed"] != before:
        check["passed"] = False
        check["error"] = f"IMET evidence differs from the baseline {before!r}"
    return check


def _new_mac(session: Session, mac: str, prior: dict | None) -> dict:
    hosts = {session.manifest["nodes"][host]["mac"] for host in nodes(session.manifest, "host")}
    expected = {"mac": mac, "seen_at_baseline": False, "host_mac": False}

    def probe() -> tuple[bool, Any]:
        if prior is None:
            raise LookupError("no passing baseline record, so the MAC cannot be shown to be new")
        observed = {"mac": mac, "seen_at_baseline": mac in prior["summary"]["macs"], "host_mac": mac in hosts}
        return observed == expected, observed

    return session.check("eve.mac-new", LEAF, expected, probe, retry=False)


def _prefix(mac: str) -> str:
    return f"[2]:[0]:[48]:[{mac}]"


def _macs(reply: dict) -> dict:
    if reply == {}:
        return {}
    _counted(reply, {"numMacs": len(reply["macs"])}, "EVPN MAC table")
    return reply["macs"]


def _device(session: Session, leaf: str) -> list[dict]:
    vxlan = session.manifest["evpn"]["vxlan"]
    rows = session.iproute_json(leaf, "bridge", "fdb", "show", "dev", vxlan)
    return [{**row, "ifname": row.get("ifname", vxlan)} for row in rows]


def _routes(session: Session, leaf: str, mac: str | None) -> dict:
    manifest = session.manifest
    vni = manifest["evpn"]["vni"]
    required, allowed = [], []
    for origin in nodes(manifest, "leaf"):
        rd = manifest["nodes"][origin]["rd"]
        required.append([rd, _type3(manifest, origin)])
        allowed += [[rd, _type3(manifest, origin)]]
        allowed += [[rd, _prefix(manifest["nodes"][host]["mac"])] for host in _hosts(manifest, origin)]
    if mac:
        required.append([manifest["nodes"][LEAF]["rd"], _prefix(mac)])
        allowed.append(required[-1])
    expected = {"required": sorted(required), "allowed": sorted(allowed), "zebra_neighbors": 0}

    def probe() -> tuple[bool, Any]:
        table = session.vtysh(leaf, "show bgp l2vpn evpn route detail json")
        routes = sorted(
            [rd, key] for rd, value in table.items() if isinstance(value, dict) for key in value if key.startswith("[")
        )
        neighbors = session.vtysh(leaf, f"show evpn vni {vni} json")["numArpNd"]
        clean = type(neighbors) is int and neighbors == 0
        return clean and _between(routes, required, allowed), {"routes": routes, "zebra_neighbors": neighbors}

    return session.check("eve.routes", leaf, expected, probe)


def _learned(session: Session, leaf: str, mac: str | None) -> dict:
    manifest = session.manifest
    evpn = manifest["evpn"]
    allowed = sorted({manifest["nodes"][host]["mac"] for host in nodes(manifest, "host")} | ({mac} if mac else set()))
    expected = {"allowed": allowed}

    def probe() -> tuple[bool, Any]:
        entries = session.iproute_json(leaf, "bridge", "fdb", "show")
        tunnel = _device(session, leaf)
        zebra = _macs(session.vtysh(leaf, f"show evpn mac vni {evpn['vni']} json"))
        observed = {
            "fdb": sorted({entry["mac"] for entry in entries if entry.get("state") not in STATIC}),
            "vx0": sorted({entry["mac"] for entry in tunnel if entry.get("state") not in STATIC}),
            "zebra": sorted(zebra),
            "all": sorted({entry["mac"] for entry in entries}),
        }
        return all(set(observed[key]) <= set(allowed) for key in ("fdb", "vx0", "zebra")), observed

    return session.check("eve.learned-macs", leaf, expected, probe)


def _remote_mac(session: Session, mac: str) -> dict:
    evpn = session.manifest["evpn"]
    vtep = session.manifest["nodes"][LEAF]["vtep"]
    tunnel = {"mac": mac, "ifname": evpn["vxlan"]}
    entries = [
        {**tunnel, "vlan": evpn["vlan"], "master": evpn["bridge"], "flags": ["extern_learn"]},
        {**tunnel, "dst": vtep, "src_vni": evpn["vni"], "flags": ["self", "extern_learn"]},
    ]
    rows = _fdb(entries, mac)
    expected = {"zebra": {"type": "remote", "remoteVtep": vtep, "isDuplicate": False}, "fdb": rows, "vx0": rows}

    def probe() -> tuple[bool, Any]:
        entry = _macs(session.vtysh(REMOTE, f"show evpn mac vni {evpn['vni']} json")).get(mac, {})
        observed = {
            "zebra": {key: entry.get(key) for key in expected["zebra"]},
            "fdb": _fdb(session.iproute_json(REMOTE, "bridge", "fdb", "show"), mac),
            "vx0": _fdb(_device(session, REMOTE), mac),
        }
        return observed == expected and entry.get("isDuplicate") is False, observed

    return session.check("eve.remote-mac", REMOTE, {"mac": mac, **expected}, probe)


def _local_mac(session: Session, mac: str) -> dict:
    evpn = session.manifest["evpn"]
    expected = {
        "zebra": {"type": "local", "intf": PORT, "vlan": evpn["vlan"], "isDuplicate": False},
        "fdb": [{"ifname": PORT, "vlan": evpn["vlan"], "master": evpn["bridge"], "dst": None, "src_vni": None,
                 "flags": [], "state": ""}],
    }

    def probe() -> tuple[bool, Any]:
        entry = _macs(session.vtysh(LEAF, f"show evpn mac vni {evpn['vni']} json")).get(mac, {})
        fdb = [
            {**{key: row.get(key) for key in ("ifname", "vlan", "master", "dst", "src_vni")},
             "flags": sorted(row["flags"]), "state": row.get("state")}
            for row in session.iproute_json(LEAF, "bridge", "fdb", "show")
            if row["mac"] == mac
        ]
        observed = {"zebra": {key: entry.get(key) for key in expected["zebra"]}, "fdb": fdb}
        return observed == expected and entry.get("isDuplicate") is False, observed

    return session.check("eve.local-mac", LEAF, {"mac": mac, **expected}, probe)


def _absent(session: Session, leaf: str, mac: str) -> dict:
    vni = session.manifest["evpn"]["vni"]
    expected = {"mac": mac, "fdb": [], "zebra": None, "routes": []}

    def probe() -> tuple[bool, Any]:
        table = session.vtysh(leaf, "show bgp l2vpn evpn route detail json")
        observed = {
            "mac": mac,
            "fdb": [row for row in session.iproute_json(leaf, "bridge", "fdb", "show") if row["mac"] == mac],
            "zebra": _macs(session.vtysh(leaf, f"show evpn mac vni {vni} json")).get(mac),
            "routes": sorted(f"{rd} {key}" for rd, value in table.items() if isinstance(value, dict)
                             for key in value if mac in key),
        }
        return observed == expected, observed

    return session.check("eve.mac-absent", leaf, expected, probe)


def _capture(session: Session, mac: str) -> dict:
    manifest = session.manifest
    hosts, vni = manifest["nodes"], manifest["evpn"]["vni"]
    source, vpcs = hosts[SOURCE], {"mac": mac, "ip": VPCS_IP}
    local, far = hosts[LEAF]["vtep"], hosts[REMOTE]["vtep"]
    filters = {PORT: ACCESS_BPF}
    filters.update((link.interface, f"ip and host {local} and host {far}") for link in fabric_links(manifest, LEAF))
    length = PING_SIZE + ICMP_IPV4_HEADERS
    request = {**_inner(source, vpcs, "icmp-echo-request", length), "inner_df": True}
    reply = _inner(vpcs, source, "icmp-echo-reply", length)
    outer = {"outer_len": length + VXLAN_IPV4_OVERHEAD, "fragmented": False, "proto": 17, "dport": VXLAN_PORT, "vni": vni}
    legs = {
        "request": (request, {**request, **outer, "outer_src": far, "outer_dst": local}),
        "reply": (reply, {**reply, **outer, "outer_src": local, "outer_dst": far}),
    }
    expected = {
        "captures": filters,
        "ping": {"src": source["ip"], "dst": VPCS_IP, "size": PING_SIZE, "transmitted": ECHOES, "received": ECHOES},
        "access": {"request": request, "reply": reply},
        "request": legs["request"][1],
        "reply": legs["reply"][1],
        "paired": list(range(1, ECHOES + 1)),
        "vnis": [vni],
        "fragments": [],
        "mismatched": [],
        "malformed": [],
    }
    exact = ("ping", "paired", "vnis", "fragments", "mismatched", "malformed")

    def probe() -> tuple[bool, Any]:
        container = session.run.container(LEAF)
        captures: list[Capture] = []
        ping: dict = {"error": "a capture was not listening, so no echo was sent"}
        statuses, decoded = {}, {}
        try:
            for iface, bpf in filters.items():
                captures.append(Capture(container, iface, CAPTURE_SECONDS, bpf=bpf))
            if all(capture.listening for capture in captures):
                ping = _echo(session, SOURCE, source["ip"], VPCS_IP, PING_SIZE)
        finally:
            for capture in captures:
                pcap, log = capture.finish()
                session.save(LEAF, f"{capture.iface}.pcap", pcap)
                session.save(LEAF, f"{capture.iface}.log", log)
                records, statuses[capture.iface] = capture_frames_and_status(capture.listening, pcap, log)
                decoder = decode_access if capture.iface == PORT else decode_wire
                decoded[capture.iface] = [decoder(record) for record in records]
            session.save(LEAF, "decoded.json", json.dumps(decoded, indent=2) + "\n")
        observed = {"captures": statuses, "ping": ping, **_pair(decoded, PORT, legs)}
        complete = set(statuses) == set(filters) and all(status["complete"] for status in statuses.values())
        return complete and all(observed[key] == expected[key] for key in exact), observed

    return session.check("eve.vpcs-capture", LEAF, expected, probe, retry=False)
