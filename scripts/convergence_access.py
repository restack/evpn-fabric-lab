from __future__ import annotations

from typing import TYPE_CHECKING

from scripts.verify_irb_routes import _sorted
from scripts.verify_overlay import ZERO_MAC
from scripts.verify_tenants_links import _ranges, _unique
from scripts.verify_underlay import nodes

if TYPE_CHECKING:
    from scripts.fault import Action


def actions(m: dict, scenario: str, spine: str) -> list[Action]:
    from scripts.fault import Action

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
    if scenario != "vni-mismatch":
        raise ValueError(f"unknown access fault {scenario}")
    return ()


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
        peers = ["leaf2"] if changed else [peer for peer in leaves if peer != leaf]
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


def measure(session, scenario: str, spine: str, phase: str, before: dict | None) -> tuple[dict, dict]:
    if phase not in ("before", "during", "after"):
        raise ValueError(f"unknown phase {phase}")
    if scenario == "vni-mismatch":
        return _vni(session, phase == "during")
    raise ValueError(f"unknown access fault {scenario}")
