from __future__ import annotations

from typing import TYPE_CHECKING

from scripts.convergence import link, matches
from scripts.convergence_fabric import _selected
from scripts.verify_irb_routes import _counted, _evpn_table, _flag, _sorted
from scripts.verify_overlay import ZERO_MAC, _path, reflected_paths
from scripts.verify_tenants_links import _membership, _ranges, _unique
from scripts.verify_tenants_routes import _remote_fdb
from scripts.verify_underlay import nodes
from scripts.verify_vrf import _bridge_port, _device

if TYPE_CHECKING:
    from scripts.fault import Action


def _attachments(m: dict) -> dict[str, dict]:
    return _unique([link for link in m["links"] if link["b"] == "hostf"], "a")


def _garp(m: dict) -> tuple[str, ...]:
    return ("arping", "-U", "-I", m["convergence"]["move_bridge"], "-c", "1", "-w", "1", m["nodes"]["hostf"]["ip"])


def actions(m: dict, scenario: str, spine: str) -> list[Action]:
    from scripts.fault import Action

    if scenario == "mac-move":
        links = _attachments(m)
        old = ("dev", links["leaf2"]["b_if"], "vid", "1")
        new = ("dev", links[m["irb"]["external"]["border"]]["b_if"], "vid", "1")
        add, delete = ("bridge", "vlan", "add"), ("bridge", "vlan", "del")
        return [
            Action("hostf", (*delete, *old), (*add, *old, "pvid", "untagged")),
            Action("hostf", (*add, *new, "pvid", "untagged"), (*delete, *new), configure=(_garp(m),)),
        ]
    if scenario != "vni-mismatch":
        raise ValueError(f"unknown access fault {scenario}")
    segment, vxlan = m["convergence"], m["evpn"]["vxlan"]
    good, bad = str(segment["vni"]), str(segment["bad_vni"])
    tunnel = ("dev", vxlan, "vid", str(segment["vlan"]), "tunnel_info", "id")
    flood = (ZERO_MAC, "dev", vxlan, "dst", m["nodes"]["leaf2"]["vtep"], "src_vni", bad, "self")

    def change(table, op, *args):
        undo = "add" if op == "del" else "del"
        return Action("leaf1", ("bridge", table, op, *args), ("bridge", table, undo, *args))

    return [
        change("vni", "add", "dev", vxlan, "vni", bad),
        change("vlan", "del", *tunnel, good),
        change("vlan", "add", *tunnel, bad),
        change("vni", "del", "dev", vxlan, "vni", good),
        change("fdb", "append", *flood),
    ]


def cleanup(m: dict, scenario: str, spine: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if scenario == "mac-move":
        return (("hostf", _garp(m)),)
    if scenario == "vni-mismatch":
        return ()
    raise ValueError(f"unknown access fault {scenario}")


def hold_source(m: dict) -> Action:
    from scripts.fault import Action

    port = link(m, "leaf1", "hoste")["a_if"]
    cmd = ("bridge", "vlan", "set", "dev", port, "vid", str(m["convergence"]["vlan"]), "state")
    return Action("leaf1", (*cmd, "learning"), (*cmd, "forwarding"))


def source_state(session) -> str:
    m = session.manifest
    port = link(m, "leaf1", "hoste")["a_if"]
    row, = session.iproute_json("leaf1", "bridge", "-d", "vlan", "show", "dev", port)
    vlan, = row["vlans"]
    if row["ifname"] != port or vlan["vlan"] != m["convergence"]["vlan"] or "PVID" not in vlan["flags"]:
        raise ValueError(f"unexpected hoste VLAN membership on leaf1/{port}")
    return vlan["state"]


def relearn(session) -> tuple[dict, dict]:
    m = session.manifest
    segment = m["convergence"]
    expected, observed = {"hoste": "learning"}, {"hoste": source_state(session)}
    for leaf, remote, host in (("leaf1", "leaf2", "hostf"), ("leaf2", "leaf1", "hoste")):
        mac, vtep = m["nodes"][host]["mac"], m["nodes"][remote]["vtep"]
        entries = _remote_fdb(m, mac, vtep, segment["vlan"], segment["vni"])
        expected[leaf] = _sorted({**entry, "state": ""} for entry in entries)
        rows = session.iproute_json(leaf, "bridge", "fdb", "show")
        observed[leaf] = _sorted(row for row in rows if row["mac"] == mac)
    return expected, observed


def _mappings(m: dict, leaf: str, vni: int) -> dict[int, int]:
    vlans = {m["convergence"]["vlan"]: vni}
    if leaf == m["irb"]["external"]["border"]:
        vlans[m["irb"]["l3vlan"]] = m["irb"]["l3vni"]
    else:
        for tenant in m["tenancy"]["tenants"]:
            segment = tenant["access"][leaf]
            vlans[segment["vlan"]] = segment["vni"]
            vlans[tenant["l3vlan"]] = tenant["l3vni"]
    return vlans


def _vni(session, during: bool) -> tuple[dict, dict]:
    m = session.manifest
    segment, vxlan = m["convergence"], m["evpn"]["vxlan"]
    leaves = nodes(m, "leaf")
    expected, observed = {}, {}
    for leaf in leaves:
        changed = during and leaf == "leaf1"
        vni = segment["bad_vni"] if changed else segment["vni"]
        vlans = _mappings(m, leaf, vni)
        members = [peer for peer in leaves if not during or peer != "leaf1"]
        peers = ["leaf2"] if changed else [peer for peer in members if peer != leaf]
        expected[leaf] = {
            "tunnels": {vxlan: [{"vlan": vid, "tunid": vlans[vid]} for vid in sorted(vlans)]},
            "vnis": {vxlan: [{"vni": value} for value in sorted(vlans.values())]},
            "fdb": _sorted({"mac": ZERO_MAC, "ifname": vxlan, "dst": m["nodes"][peer]["vtep"], "src_vni": vni,
                            "flags": ["self"], "state": "permanent"} for peer in peers),
        }
        actual = observed[leaf] = {}
        for field, command, keys in (("vnis", ("vni", "show"), ("vni",)),
                                     ("tunnels", ("vlan", "tunnelshow"), ("vlan", "tunid"))):
            rows = _unique(session.iproute_json(leaf, "bridge", *command), "ifname")
            actual[field] = {name: _ranges(row[field], len(vlans), *keys) for name, row in rows.items()}
        forbidden = {segment["bad_vni"]}
        if changed:
            forbidden.add(segment["vni"])
        actual["fdb"] = _sorted(row for row in session.iproute_json(leaf, "bridge", "fdb", "show")
                                if row["mac"] == ZERO_MAC or row.get("src_vni") in forbidden or row.get("vni") in forbidden)
    return expected, observed


def _hostf(session, links: dict, owner: str) -> tuple[dict, dict]:
    m = session.manifest
    bridge, active = m["convergence"]["move_bridge"], links[owner]["b_if"]
    devices = {
        link["b_if"]: {"kind": "veth", "master": bridge, "mtu": link["mtu"], "up": True,
                       "port_state": _bridge_port(False)} for link in links.values()
    }
    devices[bridge] = {"kind": "bridge", "master": None, "mac": m["nodes"]["hostf"]["mac"], "up": True,
                       "mtu": links[owner]["mtu"], "vlan_filtering": 1, "vlan_default_pvid": 0}
    vlans = {name: [{"vlan": 1, "flags": ["Egress Untagged", "PVID"]}] for name in (bridge, active)}
    ports = _unique(session.iproute_json("hostf", "ip", "-d", "link", "show"), "ifname")
    membership = _unique(session.iproute_json("hostf", "bridge", "vlan", "show"), "ifname")
    return {"devices": devices, "vlans": vlans}, {
        "devices": {name: _device(row) for name, row in ports.items() if name != "lo"},
        "vlans": {name: _membership(row["vlans"]) for name, row in membership.items()},
    }


def _type2(session, owner: str, sequence: int) -> tuple[dict, dict]:
    m = session.manifest
    segment, mac = m["convergence"], m["nodes"]["hostf"]["mac"]
    label = {"vni": str(segment["vni"])}
    prefix = f"[2]:[0]:[48]:[{mac}]"
    paths = reflected_paths(m, owner, rts=[segment["rt"]])
    mm = [f"MM:{sequence}"] if sequence else []
    expected = {segment["rds"][owner]: {prefix: _sorted({**path, **label, "mobility": mm} for path in paths)}}
    observed = {}
    for rd, entries in _evpn_table(session, "leaf1", 2).items():
        for key, routes in entries.items():
            if f"[{mac}]" not in key:
                continue
            _selected(routes)
            found = []
            for path in routes:
                if _flag(path, "stale"):
                    raise ValueError(f"Stale MAC path for {key} from {path['peer']['peerId']}")
                communities = path["extendedCommunity"]["string"].split()
                found.append({**_path(path, label), "vni": path["vni"],
                              "mobility": [c for c in communities if c.startswith("MM:")]})
            observed.setdefault(rd, {})[key] = _sorted(found)
    return expected, observed


def _placement(session, mac: str, vni: int) -> tuple[dict, dict]:
    m = session.manifest
    zebra, kernel = {}, {}
    for leaf in nodes(m, "leaf"):
        table = session.vtysh(leaf, f"show evpn mac vni {vni} json")
        _counted(table, {"numMacs": len(table["macs"])}, "EVPN MAC table")
        row = table["macs"][mac]
        sequence = "localSequence" if row["type"] == "local" else "remoteSequence"
        fields = ("type", "isDuplicate", "intf", "vlan", "remoteVtep", sequence)
        zebra[leaf] = {key: row[key] for key in fields if key in row}
        rows = session.iproute_json(leaf, "bridge", "fdb", "show")
        kernel[leaf] = _sorted(entry for entry in rows if entry["mac"] == mac)
    return zebra, kernel


def _move(session, phase: str, before: dict | None) -> tuple[dict, dict]:
    m = session.manifest
    segment, mac = m["convergence"], m["nodes"]["hostf"]["mac"]
    vlan, vni = segment["vlan"], segment["vni"]
    links = _attachments(m)
    owner = m["irb"]["external"]["border"] if phase == "during" else "leaf2"
    port, vtep = links[owner]["a_if"], m["nodes"][owner]["vtep"]
    expected, observed = {}, {}
    expected["hostf"], observed["hostf"] = _hostf(session, links, owner)
    zebra, kernel = _placement(session, mac, vni)
    observed.update(zebra=zebra, fdb=kernel)
    baseline = observed if phase == "before" else before
    if baseline is None:
        raise ValueError("missing baseline MAC mobility observation")
    sequence = baseline["zebra"]["leaf1"]["remoteSequence"]
    if type(sequence) is not int or sequence < 0:
        raise ValueError(f"invalid MAC mobility sequence {sequence!r}")
    sequence += {"before": 0, "during": 1, "after": 2}[phase]
    expected["type2"], observed["type2"] = _type2(session, owner, sequence)
    remote = _sorted({**entry, "state": ""} for entry in _remote_fdb(m, mac, vtep, vlan, vni))
    local = [{"mac": mac, "ifname": port, "vlan": vlan, "master": m["evpn"]["bridge"], "flags": [], "state": ""}]
    if phase == "during":
        # The new owner can retain the old tunnel's self row without a bridge entry pointing at it.
        old = _remote_fdb(m, mac, m["nodes"]["leaf2"]["vtep"], vlan, vni)
        orphan = {**old[1], "state": ""}
        if orphan in kernel[owner]:
            local.append(orphan)
    expected["fdb"] = {leaf: _sorted(local) if leaf == owner else remote for leaf in kernel}
    expected["zebra"] = {
        leaf: {"type": "remote", "remoteVtep": vtep, "remoteSequence": sequence, "isDuplicate": False}
        for leaf in zebra
    }
    expected["zebra"][owner] = {"type": "local", "intf": port, "vlan": vlan, "localSequence": sequence, "isDuplicate": False}
    return expected, observed


def prune_command(m: dict, before: dict, expected: dict, observed: dict) -> tuple[str, ...] | None:
    segment, mac = m["convergence"], m["nodes"]["hostf"]["mac"]
    border = m["nodes"][m["irb"]["external"]["border"]]["vtep"]
    rows = expected["fdb"]
    if not matches(rows["leaf2"], before["fdb"]["leaf2"]):
        return None
    tunnel = _remote_fdb(m, mac, border, segment["vlan"], segment["vni"])[1]
    local = _sorted([*rows["leaf2"], {**tunnel, "state": ""}])
    if not matches({**expected, "fdb": {**rows, "leaf2": local}}, observed):
        return None
    return ("bridge", "fdb", "del", mac, "dev", tunnel["ifname"], "dst", border, "src_vni", str(segment["vni"]), "self")


def measure(session, scenario: str, spine: str, phase: str, before: dict | None) -> tuple[dict, dict]:
    try:
        spines = nodes(session.manifest, "spine")
        if phase not in ("before", "during", "after") or spine not in spines or len(spines) != 2:
            raise ValueError(f"invalid phase or spine: {phase}, {spine}")
        if scenario == "vni-mismatch":
            return _vni(session, phase == "during")
        if scenario == "mac-move":
            return _move(session, phase, before)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"incomplete {scenario} observation: {exc}") from exc
    raise ValueError(f"unknown access fault {scenario}")
