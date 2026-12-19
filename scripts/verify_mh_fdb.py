from __future__ import annotations

import json
from typing import TYPE_CHECKING

from scripts.convergence import matches
from scripts.multihoming import PES, REMOTE, Segment
from scripts.verify_mh_routes import ZEBRA_ES

if TYPE_CHECKING:
    from scripts.verify import Session


def _same(expected, actual, where: str) -> None:
    if not matches(expected, actual):
        raise ValueError(f"{where} expected {expected}, got {actual}")


def _ip_nh(rows: list, group: int) -> dict:
    by_id = {row["id"]: row for row in rows}
    if len(by_id) != len(rows):
        raise ValueError("ambiguous kernel nexthop ID")

    def fdb(nhid):
        if type(nhid) is not int or nhid <= 0:
            raise ValueError(f"invalid FDB nexthop ID {nhid}")
        row = by_id[nhid]
        if "fdb" not in row or row["flags"] != [] or row["protocol"] != "zebra":
            raise ValueError(f"unusable Zebra FDB nexthop {row}")
        return row

    members = fdb(group)["group"]
    gateways = {}
    for member in members:
        nhid = member["id"]
        _same({"id": nhid}, member, "ECMP member")
        gateways[fdb(nhid)["gateway"]] = nhid
    if not gateways or len(gateways) != len(members):
        raise ValueError(f"empty or repeated FDB gateway in {members}")
    return gateways


def group_gateways(s: Segment, es: list, rows: list, nh: list) -> list[str]:
    [segment] = es
    mac = s.nodes["hosta"]["mac"]
    [binding] = [r for r in rows if r["mac"] == mac and "self" in r["flags"]]
    group = segment["nexthopGroup"]
    if segment["esi"] != s.mh["esi"] or "nexthopGroupActive" not in segment["flags"]:
        raise ValueError(f"no active FDB group for {s.mh['esi']}")
    _same(group, binding["nhid"], f"{mac} self nexthop")
    gateways = _ip_nh(nh, group)
    peers = sorted([p["vtep"], p["nexthopId"]] for p in segment["vteps"])
    _same(peers, sorted([k, v] for k, v in gateways.items()), "Zebra and kernel FDB group")
    return sorted(gateways)


def _macs(s: Segment, leaf: str, table: dict) -> None:
    local, remote = (("hostb", "hosta") if leaf == REMOTE else ("hosta", "hostb"))
    port = s.remote_link["a_if"] if leaf == REMOTE else s.mh["bond"]
    dest = {"remoteEs": s.mh["esi"]} if leaf == REMOTE else {"remoteVtep": s.nodes[REMOTE]["vtep"]}
    expected = {
        s.nodes[local]["mac"]: {"type": "local", "intf": port, "vlan": s.evpn["vlan"], "isDuplicate": False},
        s.nodes[remote]["mac"]: {"type": "remote", **dest, "isDuplicate": False},
    }
    keys = {"type", "intf", "vlan", "remoteEs", "remoteVtep", "isDuplicate"}
    seen = {mac: {k: v for k, v in data.items() if k in keys} for mac, data in table["macs"].items()}
    _same(2, table["numMacs"], f"{leaf} MAC count")
    _same(expected, seen, f"{leaf} Zebra MACs")


def _bridge(s: Segment, leaf: str, rows: list, es: list) -> None:
    a, b = s.nodes["hosta"]["mac"], s.nodes["hostb"]["mac"]
    vlan, vni, vxlan = s.evpn["vlan"], s.evpn["vni"], s.evpn["vxlan"]
    master = {"vlan": vlan, "master": s.evpn["bridge"]}
    tunnel = {"ifname": vxlan, "src_vni": vni}
    remote = {"ifname": vxlan, "flags": ["extern_learn"], "state": "", **master}
    native = s.mh["dataplane"] == "native"
    if leaf == REMOTE:
        wanted = [
            {"mac": b, "ifname": s.remote_link["a_if"], "state": "", "flags": [], **master},
            {"mac": a, **remote},
        ]
    else:
        local = leaf in s.active
        wanted = [
            {"mac": a, "ifname": s.mh["bond"] if local else vxlan, **master,
             "flags": [] if local else ["extern_learn"], "state": "static"},
            {"mac": b, **remote},
            {"mac": b, **tunnel, "flags": ["extern_learn", "self"], "dst": s.nodes[REMOTE]["vtep"], "state": ""},
        ]
    if leaf == REMOTE or s.uses_peer_fallback(leaf):
        wanted.append({"mac": a, **tunnel, "flags": ["extern_learn", "self"] if native else ["self"],
                       "nhid": es[0]["nexthopGroup"], "state": "" if native else "static"})
    seen = []
    for row in rows:
        if row["mac"] not in (a, b):
            continue
        flags = sorted(row["flags"])
        if leaf in s.active and row["mac"] == a and flags == ["extern_learn"]:
            flags = []
        if native and row["mac"] == a and flags == ["extern_learn", "self"] and row["state"] == "static":
            row = {**row, "state": ""}
        seen.append({**row, "flags": flags})
    _same(sorted(wanted, key=_entry_key), sorted(seen, key=_entry_key), f"{leaf} bridge MACs")


def _entry_key(row: dict) -> tuple:
    return row["mac"], "self" in row["flags"]


def expected(s: Segment, leaf: str) -> dict:
    if leaf == REMOTE:
        return {"remote": s.nodes["hosta"]["mac"], "esi": s.mh["esi"], "gateways": s.vteps(s.active)}
    result = {"remote": s.nodes["hostb"]["mac"], "gateways": [s.nodes[REMOTE]["vtep"]], "flood": leaf == s.df}
    if s.uses_peer_fallback(leaf):
        result["failover"] = s.vteps(s.active)
    return result


def forwarding(s: Segment, leaf: str, table: dict, rows: list, ports=(), es=(), nh=()) -> dict:
    _macs(s, leaf, table)
    _bridge(s, leaf, rows, es)
    macs = table["macs"]
    if leaf == REMOTE:
        mac = s.nodes["hosta"]["mac"]
        return {"remote": mac, "esi": macs[mac]["remoteEs"], "gateways": group_gateways(s, es, rows, nh)}
    mac = s.nodes["hostb"]["mac"]
    [bond] = [p for p in ports if p["ifname"] == s.mh["bond"]]
    _same("forwarding" if leaf in s.active else "disabled", bond["state"], f"{leaf} bond state")
    _same(s.evpn["bridge"], bond["master"], f"{leaf} bond master")
    _same(False, bond["hairpin"], f"{leaf} hairpin")
    _same([bond["flood"]] * 2, [bond["bcast_flood"], bond["mcast_flood"]], f"{leaf} BUM flags")
    result = {"remote": mac, "gateways": [macs[mac]["remoteVtep"]], "flood": bond["flood"]}
    if s.uses_peer_fallback(leaf):
        result["failover"] = group_gateways(s, es, rows, nh)
    return result


def _rule(rows: list, priority: int, kind: str, control: str, *, edit: bool = False) -> dict:
    header, rule = rows
    classifier = {"protocol": "all", "pref": priority, "kind": kind, "chain": 0}
    _same(classifier, header, "tc header")
    _same(classifier, {k: v for k, v in rule.items() if k != "options"}, "tc classifier")
    opts = rule["options"]
    [action] = opts["actions"]
    _same(["skbedit" if edit else "gact", {"type": control}], [action["kind"], action["control_action"]], "tc action")
    if edit:
        _same([1 << 30, "40000000"], [action["mark"], action["mask"]], "peer mark")
    if "prob" in action:
        prob = action["prob"]
        _same(["none", 0], [prob["random_type"], prob["val"]], "tc probability")
    stats = action["stats"]
    if type(stats["packets"]) is not int or stats["packets"] < 0:
        raise ValueError(f"invalid tc counts {stats}")
    _same(stats["packets"] if control == "drop" else 0, stats["drops"], "split horizon drops")
    return opts


def split_horizon(s: Segment, leaf: str, rows: list) -> str:
    [peer] = s.vteps(set(PES) - {leaf})
    opts = _rule(rows, 6, "flower", "drop")
    _same({"enc_src_ip": peer, "enc_key_id": s.evpn["vni"]}, opts["keys"], "split horizon")
    return opts["keys"]["enc_src_ip"]


def native_filters(s: Segment, leaf: str, ingress: list, egress: list) -> None:
    peers = s.vteps(set(s.active) - {leaf})
    if not peers:
        _same([[], []], [ingress, egress], f"{leaf} peer withdrawal")
        return
    [peer] = peers
    mark = _rule(ingress, 100, "flower", "pass", edit=True)
    known = _rule(egress[:2], 101, "flower", "pass")
    drop = _rule(egress[2:], 102, "fw", "drop")
    _same({"enc_src_ip": peer, "enc_key_id": s.evpn["vni"]}, mark["keys"], "peer tunnel")
    _same([s.evpn["vxlan"]] * 2, [known["indev"], drop["indev"]], "bond input")
    _same({"dst_mac": "00:00:00:00:00:00/01:00:00:00:00:00", "l2_miss": 0}, known["keys"], "known unicast")
    _same({"mark": "0x40000000", "mask": "0x40000000"}, drop["fw"], "peer BUM")


def measure(session: Session, s: Segment, leaf: str) -> dict:
    table = session.vtysh(leaf, f"show evpn mac vni {s.evpn['vni']} json")
    rows = session.iproute_json(leaf, "bridge", "-d", "fdb", "show")
    es = nh = ()
    if leaf == REMOTE or s.uses_peer_fallback(leaf):
        es = json.loads(session.exec(leaf, "vtysh", "-c", ZEBRA_ES))
        nh = session.iproute_json(leaf, "ip", "nexthop", "show")
    if leaf == REMOTE:
        return forwarding(s, leaf, table, rows, es=es, nh=nh)
    filters = session.iproute_json(leaf, "tc", "-s", "filter", "show", "dev", s.evpn["vxlan"], "ingress")
    if s.mh["dataplane"] == "linux-assist":
        split_horizon(s, leaf, filters)
    else:
        egress = session.iproute_json(leaf, "tc", "-s", "filter", "show", "dev", s.mh["bond"], "egress")
        native_filters(s, leaf, filters, egress)
    ports = session.iproute_json(leaf, "bridge", "-d", "link", "show")
    return forwarding(s, leaf, table, rows, ports=ports, es=es, nh=nh)
