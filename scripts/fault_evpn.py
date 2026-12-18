from __future__ import annotations

import copy
import difflib
import json
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from scripts import fault_parse as parse
from scripts import fault_probe as probe
from scripts.runtime import handle_termination
from scripts.verify_overlay import ZERO_MAC, remote_vteps, vxlan_path
from scripts.verify_underlay import fabric_links, node_links, nodes

if TYPE_CHECKING:
    from pathlib import Path

    from scripts.fault import FaultRun
    from scripts.runtime import Run

Phase = Literal["before", "during", "after"]
View = dict[str, dict[str, object]]
FDB_FIELDS = ("ifname", "dst", "src_vni", "vlan", "master")
ORIGINATION = ("network", "redistribute", "aggregate-address")
SHAPE_ERRORS = (KeyError, TypeError, IndexError, AttributeError, ValueError)
WORKERS = 8


@dataclass(frozen=True)
class Leaf:
    router_id: str
    vtep: str
    rd: str
    asn: int
    hosts: dict[str, str]

    @property
    def prefixes(self) -> list[str]:
        return [f"[3]:[0]:[32]:[{self.vtep}]", *(f"[2]:[0]:[48]:[{mac}]" for mac in self.hosts)]


@dataclass(frozen=True)
class Fabric:
    evpn: dict
    svi: str
    leaves: dict[str, Leaf]
    rrs: dict[str, str]
    local: str
    remote: str
    legs: list[list[str]]

    @classmethod
    def from_manifest(cls, m: dict, local: str, remote: str) -> Fabric:
        leaves = {}
        for name in nodes(m, "leaf"):
            info = m["nodes"][name]
            hosts = {m["nodes"][link.peer]["mac"]: link.interface for link in node_links(m, name)
                     if m["nodes"][link.peer]["role"] == "host"}
            leaves[name] = Leaf(info["router_id"], info["vtep"], info["rd"], info["asn"], hosts)
        legs = sorted(([link.peer_ip, link.interface] for link in fabric_links(m, local)), key=str)
        return cls(m["evpn"], m["svi"]["ifname"], leaves, {s: m["nodes"][s]["router_id"] for s in nodes(m, "spine")},
                   local, remote, legs)


def alt_rt(evpn: dict) -> str:
    asn, assigned = evpn["asn"], evpn["vni"] + 1
    alt = f"{asn}:{assigned}"
    if not 0 < asn <= 0xFFFF or assigned > 0xFFFFFFFF or alt == evpn["rt"]:
        raise ValueError(f"alternate import RT {alt} needs a 2-octet ASN, a 32-bit assigned number and to differ "
                         f"from {evpn['rt']}")
    return alt


def _sorted(rows: list[dict]) -> list[dict]:
    return sorted(rows, key=lambda row: json.dumps(row, sort_keys=True))


def _path(peer: str, nexthop: str, rt: str, detail: bool) -> dict:
    return {"peer": peer, "nexthop": nexthop, "valid": True, "rts": [rt], **({"accessible": True} if detail else {})}


def _fdb_row(ifname: str, dst: str | None = None, src_vni: int | None = None, vlan: int | None = None,
             master: str | None = None, flags: tuple[str, ...] = ()) -> dict:
    return {"ifname": ifname, "dst": dst, "src_vni": src_vni, "vlan": vlan, "master": master, "flags": sorted(flags)}


def baseline(fab: Fabric, spines: bool) -> View:
    e, rrs = fab.evpn, sorted(fab.rrs.values())
    vni, vlan, vx, br, rt = e["vni"], e["vlan"], e["vxlan"], e["bridge"], e["rt"]
    view: View = {}
    for name, leaf in fab.leaves.items():
        others = [o for x, o in fab.leaves.items() if x != name]

        def paths(origin: Leaf, local_peer: str, detail: bool) -> list[dict]:
            peers = [local_peer] if origin is leaf else rrs
            return _sorted([_path(peer, origin.vtep, rt, detail) for peer in peers])

        fdb = {ZERO_MAC: _sorted([_fdb_row(vx, o.vtep, vni, flags=("self",)) for o in others])}
        fdb |= {mac: [_fdb_row(port, vlan=vlan, master=br)] for mac, port in leaf.hosts.items()}
        fdb |= {mac: _sorted([_fdb_row(vx, vlan=vlan, master=br, flags=("extern_learn",)),
                              _fdb_row(vx, o.vtep, vni, flags=("extern_learn", "self"))])
                for o in others for mac in o.hosts}
        view[name] = {
            "sessions": dict.fromkeys(rrs, "Established"),
            "rt": {"vni": vni, "rd": leaf.rd, "import": [rt], "export": [rt]},
            "evpn": {o.rd: {p: paths(o, "0.0.0.0", True) for p in o.prefixes} for o in fab.leaves.values()},
            "vni": {p: paths(o, "(unspec)", False) for o in fab.leaves.values() for p in o.prefixes},
            "zebra": {"vni": vni, "vtep": leaf.vtep, "vxlan": vx, "bridge": br, "vlan": vlan,
                      "macs": sum(len(o.hosts) for o in fab.leaves.values()), "arp_nd": 0,
                      "her": sorted([o.vtep, "HER"] for o in others)},
            "macs": {mac: {"type": "local", "intf": port, "vlan": vlan} for mac, port in leaf.hosts.items()}
            | {mac: {"type": "remote", "vtep": o.vtep} for o in others for mac in o.hosts},
            "fdb": fdb,
            "links": sorted([br, vx]),
            "vlans": {port: [vlan] for port in leaf.hosts.values()} | {vx: [vlan]},
            "config": {"flooding": [],
                       "vni": sorted([f"rd {leaf.rd}", f"route-target export {rt}", f"route-target import {rt}"]),
                       "origination": sorted([f"network {leaf.router_id}/32", f"network {leaf.vtep}/32"])},
        }
    remote = fab.leaves[fab.remote]
    hops = sorted(hop for hop, _ in fab.legs)
    view[fab.local]["underlay"] = {f"{remote.vtep}/32": hops, f"{remote.router_id}/32": hops}
    view[fab.local]["routes"] = {f"{remote.vtep}/32": fab.legs, f"{remote.router_id}/32": fab.legs}
    if spines:
        for spine in fab.rrs:
            view[spine] = {"evpn": {o.rd: {p: [_path(o.router_id, o.vtep, rt, True)] for p in o.prefixes}
                                    for o in fab.leaves.values()}}
    return view


def _unflood(leaf: dict, vtep: str) -> None:
    leaf["zebra"]["her"] = [row for row in leaf["zebra"]["her"] if row[0] != vtep]
    leaf["fdb"][ZERO_MAC] = [row for row in leaf["fdb"][ZERO_MAC] if row["dst"] != vtep]


def _forget(leaf: dict, origin: Leaf) -> None:
    for prefix in origin.prefixes:
        del leaf["vni"][prefix]
    _unflood(leaf, origin.vtep)
    leaf["zebra"]["macs"] -= len(origin.hosts)
    for mac in origin.hosts:
        del leaf["macs"][mac]
        leaf["fdb"][mac] = []


def _imet_withdrawn(view: View, fab: Fabric) -> View:
    remote = fab.leaves[fab.remote]
    imet = remote.prefixes[0]
    for name in (fab.local, fab.remote):
        del view[name]["evpn"][remote.rd][imet]
        del view[name]["vni"][imet]
    _unflood(view[fab.local], remote.vtep)
    view[fab.remote]["fdb"][ZERO_MAC] = []
    config = view[fab.remote]["config"]
    config["vni"] = sorted([*config["vni"], "flooding disable"])
    return view


def _rt_mismatched(view: View, fab: Fabric) -> View:
    rt, alt = fab.evpn["rt"], alt_rt(fab.evpn)
    local = view[fab.local]
    local["rt"]["import"] = [alt]
    config = local["config"]
    config["vni"] = sorted(f"route-target import {alt}" if line == f"route-target import {rt}" else line
                           for line in config["vni"])
    _forget(local, fab.leaves[fab.remote])
    return view


def _vtep_withdrawn(view: View, fab: Fabric) -> View:
    remote = fab.leaves[fab.remote]
    local = view[fab.local]
    del local["evpn"][remote.rd]
    _forget(local, remote)
    local["underlay"][f"{remote.vtep}/32"] = local["routes"][f"{remote.vtep}/32"] = None
    view[fab.remote]["config"]["origination"].remove(f"network {remote.vtep}/32")
    for spine in fab.rrs:
        for rows in view[spine]["evpn"][remote.rd].values():
            for row in rows:
                row.update(valid=False, accessible=False)
    return view


DURING: dict[str, Callable[[View, Fabric], View]] = {
    "imet-withdraw": _imet_withdrawn,
    "rt-mismatch": _rt_mismatched,
    "vtep-withdraw": _vtep_withdrawn,
}


def expect(fab: Fabric, scenario: str, phase: Phase) -> View:
    if scenario not in DURING:
        raise ValueError(f"{scenario!r} is not an EVPN state scenario; expected one of: {', '.join(DURING)}")
    view = baseline(fab, spines=scenario == "vtep-withdraw")
    during = DURING[scenario](copy.deepcopy(view), fab)
    return during if phase == "during" else view


def command(layer: str, vni: int) -> tuple[str, ...]:
    vtysh = {"sessions": "show bgp l2vpn evpn summary json", "rt": f"show bgp l2vpn evpn vni {vni} json",
             "evpn": "show bgp l2vpn evpn route detail json", "vni": f"show bgp vni {vni} json",
             "zebra": f"show evpn vni {vni} json", "macs": f"show evpn mac vni {vni} json",
             "underlay": "show bgp ipv4 unicast json", "config": "show running-config"}
    if layer in vtysh:
        return "vtysh", "-c", vtysh[layer]
    return {"fdb": ("bridge", "-j", "fdb", "show"), "links": ("ip", "-j", "link", "show"),
            "vlans": ("bridge", "-j", "vlan", "show"), "routes": ("ip", "-j", "route", "show")}[layer]


def _rows(route: dict, detail: bool) -> list[dict]:
    rows = []
    for group in route["paths"]:
        for path in group if isinstance(group, list) else [group]:
            rows.append(vxlan_path(path, detail=detail))
    return _sorted(rows)


def _counted(level: dict, tables: list[dict]) -> None:
    found = (sum(map(len, tables)), sum(len(rows) for table in tables for rows in table.values()))
    if (level["numPrefix"], level["numPaths"]) != found:
        raise ValueError(f"numPrefix {level['numPrefix']} and numPaths {level['numPaths']} disagree with "
                         f"{found[0]} prefixes and {found[1]} paths")


def _prefixes(level: dict, detail: bool) -> dict:
    return {prefix: _rows(route, detail) for prefix, route in level.items() if prefix.startswith("[")}


def _evpn(data: dict, fab: Fabric, node: str) -> dict:
    tables = {rd: _prefixes(routes, True) for rd, routes in data.items() if isinstance(routes, dict)}
    _counted(data, list(tables.values()))
    return {rd: table for rd, table in tables.items() if table}


def _vni(data: dict, fab: Fabric, node: str) -> dict:
    found = {}
    for level in (data, data["macTable"]):
        table = _prefixes(level, False)
        _counted(level, [table])
        found |= table
    return found


def _zebra(data: dict, fab: Fabric, node: str) -> dict:
    vteps = remote_vteps(data)
    return {"vni": data["vni"], "vtep": data["vtepIp"], "vxlan": data["vxlanInterface"], "bridge": data["bridge"],
            "vlan": data["vlan"], "macs": data["numMacs"], "arp_nd": data["numArpNd"],
            "her": sorted([vtep["ip"], vtep["flood"]] for vtep in vteps)}


def _mac(entry: dict) -> dict:
    match entry["type"]:
        case "local":
            return {"type": "local", "intf": entry["intf"], "vlan": entry["vlan"]}
        case "remote":
            return {"type": "remote", "vtep": entry["remoteVtep"]}
    return {"type": entry["type"]}


def _macs(data: dict, fab: Fabric, node: str) -> dict:
    if data == {}:
        return {}
    macs = {mac: _mac(entry) for mac, entry in data["macs"].items()}
    if data["numMacs"] != len(macs):
        raise ValueError(f"numMacs {data['numMacs']} disagrees with {len(macs)} MAC entries")
    return macs


def _fdb(entries: list, fab: Fabric, node: str) -> dict:
    found: dict[str, list] = {ZERO_MAC: []} | {mac: [] for leaf in fab.leaves.values() for mac in leaf.hosts}
    for entry in entries:
        if entry["mac"] in found or (entry.get("ifname") == fab.evpn["vxlan"] and "dst" in entry):
            row = {**{field: entry.get(field) for field in FDB_FIELDS}, "flags": sorted(entry["flags"])}
            found.setdefault(entry["mac"], []).append(row)
    return {mac: _sorted(rows) for mac, rows in found.items()}


def _links(links: list, fab: Fabric, node: str) -> list[str]:
    watched = (fab.evpn["bridge"], fab.evpn["vxlan"], fab.svi)
    return sorted(link["ifname"] for link in links if link["ifname"] in watched)


def _vlans(ports: list, fab: Fabric, node: str) -> dict:
    watched = (fab.evpn["bridge"], fab.evpn["vxlan"], *fab.leaves[node].hosts.values())
    return {port["ifname"]: sorted(v["vlan"] for v in port.get("vlans", [])) for port in ports
            if port["ifname"] in watched}


def _watched(fab: Fabric) -> list[str]:
    remote = fab.leaves[fab.remote]
    return [f"{remote.vtep}/32", f"{remote.router_id}/32"]


def _underlay(data: dict, fab: Fabric, node: str) -> dict:
    routes = data["routes"]
    return {prefix: None if prefix not in routes else
            sorted(hop["ip"] for path in routes[prefix] if path.get("valid") and (path.get("bestpath") or path.get("multipath"))
                   for hop in path["nexthops"])
            for prefix in _watched(fab)}


def _routes(routes: list, fab: Fabric, node: str) -> dict:
    found = {}
    for prefix in _watched(fab):
        mine = [r for r in routes if r["dst"] in (prefix, prefix.removesuffix("/32"))]
        found[prefix] = parse.kernel_nexthops(mine, None) if mine else None
    return found


def _sections(text: str, asn: int) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    inside, scope = False, "router"
    for raw in text.splitlines():
        line = raw.strip()
        if raw[:1] not in ("", " "):
            inside, scope = line == f"router bgp {asn}", "router"
            if inside:
                sections["router"] = []
        elif not inside or line in ("", "!"):
            continue
        elif line.startswith("address-family "):
            scope = line.removeprefix("address-family ")
        elif line == "exit-address-family":
            scope = "router"
        elif scope == "l2vpn evpn" and line.startswith("vni "):
            scope = line
        elif line == "exit-vni":
            scope = "l2vpn evpn"
        else:
            sections.setdefault(scope, []).append(line)
    if "router" not in sections:
        raise ValueError(f"no `router bgp {asn}` block")
    return sections


def _config(text: str, fab: Fabric, node: str) -> dict:
    sections = _sections(text, fab.leaves[node].asn)
    return {"flooding": sorted(line for line in sections.get("l2vpn evpn", []) if line.startswith("flooding")),
            "vni": sorted(sections[f"vni {fab.evpn['vni']}"]),
            "origination": sorted(line for line in sections.get("ipv4 unicast", []) if line.split()[0] in ORIGINATION)}


PARSERS: dict[str, Callable[[object, Fabric, str], object]] = {
    "sessions": lambda data, fab, node: {peer: info["state"] for peer, info in data["peers"].items()},
    "rt": lambda data, fab, node: {"vni": data["vni"], "rd": data["rd"], "import": sorted(data["importRts"]),
                                   "export": sorted(data["exportRts"])},
    "evpn": _evpn, "vni": _vni, "zebra": _zebra, "macs": _macs, "fdb": _fdb, "links": _links, "vlans": _vlans,
    "underlay": _underlay, "routes": _routes, "config": _config,
}


def fetch(run: Run, commands: dict[str, dict[str, tuple[str, ...]]]) -> dict[str, dict[str, str | RuntimeError]]:
    jobs = [(node, layer, argv) for node, layers in commands.items() for layer, argv in layers.items()]

    def one(job: tuple[str, str, tuple[str, ...]]) -> str | RuntimeError:
        if pending:
            raise InterruptedError("state collection interrupted")
        node, _, argv = job
        try:
            return run.exec(node, *argv)
        except RuntimeError as exc:
            return exc

    with handle_termination(defer=True) as pending, ThreadPoolExecutor(WORKERS) as pool:
        reads = [pool.submit(one, job) for job in jobs]
    raw: dict[str, dict[str, str | RuntimeError]] = {}
    for (node, layer, _), read in zip(jobs, reads, strict=True):
        raw.setdefault(node, {})[layer] = read.result()
    return raw


def observe(raw: dict[str, dict[str, str | RuntimeError]], fab: Fabric,
            commands: dict[str, dict[str, tuple[str, ...]]]) -> View:
    for layers in raw.values():
        for out in layers.values():
            if isinstance(out, RuntimeError):
                raise out
    view: View = {}
    for node, layers in raw.items():
        for layer, out in layers.items():
            try:
                data = out if layer == "config" else json.loads(out)
                view.setdefault(node, {})[layer] = PARSERS[layer](data, fab, node)
            except SHAPE_ERRORS as exc:
                argv = commands[node][layer]
                raise ValueError(f"{node} `{' '.join(argv[2:] if argv[0] == 'vtysh' else argv)}`: "
                                 f"{type(exc).__name__}: {exc}") from exc
    return view


def diff(expected: object, observed: object, path: str = "") -> dict[str, dict]:
    if not (isinstance(expected, dict) and isinstance(observed, dict)):
        return {} if expected == observed else {path: {"expected": expected, "observed": observed}}
    found = {}
    for key in sorted(expected.keys() | observed.keys(), key=str):
        where = f"{path}/{key}" if path else str(key)
        if key not in observed:
            found[where] = {"expected": expected[key]}
        elif key not in expected:
            found[where] = {"observed": observed[key]}
        else:
            found |= diff(expected[key], observed[key], where)
    return found


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True) + "\n")


def response_file(layer: str, argv: tuple[str, ...], *, failed: bool = False) -> str:
    words = argv[2:] if argv[0] == "vtysh" else argv
    name = re.sub(r"[^A-Za-z0-9.]+", "-", " ".join(words)).strip("-")
    return name + (".err" if failed else ".txt" if layer == "config" else ".json")


def commands_for(view: View, vni: int) -> dict[str, dict[str, tuple[str, ...]]]:
    return {node: {layer: command(layer, vni) for layer in layers} for node, layers in view.items()}


def _save_raw(folder: Path, raw: dict, commands: dict) -> None:
    for node, layers in raw.items():
        for layer, out in layers.items():
            name = response_file(layer, commands[node][layer], failed=isinstance(out, RuntimeError))
            _write(folder / node / name, out if isinstance(out, str) else f"{out}\n")


def _drift(lab: FaultRun, raw: dict, commands: dict, leaves: dict) -> dict[str, list[str]]:
    found = {}
    for leaf in leaves:
        name = f"{leaf}/{response_file('config', commands[leaf]['config'])}"
        try:
            before = (lab.dir / "fault.state.before" / name).read_bytes().decode()
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError(f"{leaf} has no readable running config saved before the fault: {exc}") from exc
        lines = list(difflib.unified_diff(before.split("\n"), raw[leaf]["config"].split("\n"),
                                          lab.rel(f"fault.state.before/{name}"), lab.rel(f"fault.state.after/{name}"),
                                          lineterm="", n=0))
        if lines:
            found[name] = lines
    return found


def check_state(lab: FaultRun, phase: Phase) -> bool:
    from scripts.fault import EVPN_WITHDRAW_DEADLINE_S, LEAF, REMOTE

    check_id, fab = f"fault.state.{phase}", Fabric.from_manifest(lab.run.manifest, LEAF, REMOTE)
    folder = lab.dir / check_id
    try:
        folder.mkdir()
    except FileExistsError:
        return lab.add(check_id, False, fab.local, "one measurement of each phase per fault run",
                       {"error": f"{lab.rel(check_id)} already exists"}, evidence=lab.rel(check_id))
    try:
        expected = expect(fab, lab.scenario, phase)
    except ValueError as exc:
        return lab.add(check_id, False, fab.local, "a reversible Lab 03 fault", {"error": str(exc)})
    commands = commands_for(expected, fab.evpn["vni"])
    _write(folder / "expected.json", expected)
    last: dict = {}

    def look() -> dict:
        last.clear()
        last["raw"] = fetch(lab.run, commands)
        last["view"] = observe(last["raw"], fab, commands)
        mismatch = diff(expected, last["view"])
        if phase == "after":
            mismatch |= _drift(lab, last["raw"], commands, fab.leaves)
        return {"view": lab.rel(f"{check_id}/observed.json"), "mismatch": mismatch}

    deadline = {"before": None, "during": EVPN_WITHDRAW_DEADLINE_S, "after": probe.RESTORE_BOUND_S}[phase]
    passed = lab.poll_check(check_id, ",".join(commands), {"view": lab.rel(f"{check_id}/expected.json"), "mismatch": {}},
                            look, ok=lambda seen: seen.get("mismatch") == {}, deadline=deadline)
    _save_raw(folder, last.get("raw", {}), commands)
    _write(folder / "observed.json", last.get("view"))
    return passed
