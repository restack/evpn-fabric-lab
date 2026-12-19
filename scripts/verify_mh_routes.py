from __future__ import annotations

import json
from collections import defaultdict
from typing import TYPE_CHECKING

from scripts.convergence import matches
from scripts.multihoming import LEAVES, PES, REMOTE, Segment
from scripts.verify_overlay import advertised, vxlan_path
from scripts.verify_underlay import nodes

if TYPE_CHECKING:
    from scripts.verify import Session

BGP_ES = "show bgp l2vpn evpn es detail json"
ZEBRA_ES = "show evpn es detail json"
TABLE = "show bgp l2vpn evpn route detail json"
MAX_ET = 0xFFFFFFFF


def expected_routes(s: Segment) -> dict:
    return {
        "ead_per_es": s.vteps(s.active), "ead_per_evi": s.vteps(PES),
        "esr": {s.nodes[pe]["vtep"]: s.preference(pe) for pe in s.active},
        "macs": {s.nodes["hosta"]["mac"]: s.vteps(PES), s.nodes["hostb"]["mac"]: s.vteps([REMOTE])},
        "imet": s.vteps(LEAVES),
    }


def _prefixes(s: Segment, origin: str) -> dict:
    esi, ip = s.mh["esi"], s.nodes[origin]["vtep"]
    mac = s.nodes["hosta" if origin in PES else "hostb"]["mac"]
    prefixes = {f"[2]:[0]:[48]:[{mac}]": (2, "macs"), f"[3]:[0]:[32]:[{ip}]": (3, "imet")}
    if origin in PES:
        prefixes[f"[1]:[0]:[{esi}]:[32]:[0.0.0.0]:[0]"] = (1, "ead_per_evi")
        prefixes[f"[1]:[{MAX_ET}]:[{esi}]:[32]:[0.0.0.0]:[0]"] = (1, "ead_per_es")
        prefixes[f"[4]:[{esi}]:[32]:[{ip}]"] = (4, "esr")
    return prefixes


def _attributes(s: Segment, origin: str, kind: str) -> tuple[dict, list[str]]:
    rt = "RT:" + s.evpn["rt"]
    if kind == "esr":
        return {}, f"ET:8 ES-Import-Rt:{s.mh['system_mac']} DF: (alg: 2, pref: {s.preference(origin)})".split()
    if kind == "ead_per_es":
        return {"vni": "0"}, ["ET:8", rt, "ESI-label-Rt:AA"]
    if kind == "imet":
        return advertised(s.manifest, origin, 3), ["ET:8", rt]
    attrs = {"vni": str(s.evpn["vni"])}
    if kind == "macs":
        attrs["esi"] = s.mh["esi"] if origin in PES else None
    return attrs, ["ET:8", rt]


def _require(obj: dict, expected: dict, where: str) -> None:
    observed = {key: obj.get(key) for key in expected}
    if not matches(expected, observed):
        raise ValueError(f"{where} expected {expected}, got {observed}")


def _paths(s: Segment, leaf: str, origin: str, data: dict, kind: str) -> int:
    local = origin == leaf
    peers = ["0.0.0.0"] if local else sorted(s.nodes[n]["router_id"] for n in nodes(s.manifest, "spine"))
    attrs, communities = _attributes(s, origin, kind)
    where = f"{leaf} {data['rd']} {kind}"
    seen, best = [], 0
    for group in data["paths"]:
        [path] = group
        row = vxlan_path(path, detail=True)
        seen.append(row["peer"])
        hop = path["nexthops"][0]
        if (not row["valid"] or not row["accessible"] or hop.get("used") is not True
                or row["nexthop"] != s.nodes[origin]["vtep"] or path.get("removed") or path.get("stale")):
            raise ValueError(f"{where} has an unusable path via {row}")
        best += path.get("bestpath", {}).get("overall") is True
        _require(path, attrs, where)
        actual = path["extendedCommunity"]["string"].split()
        if kind == "macs" and origin in PES and "ND:Proxy" in actual:
            actual.remove("ND:Proxy")
        if sorted(actual) != sorted(communities):
            raise ValueError(f"{where} expected {communities}, got {actual}")
        if not local:
            _require(path, {"originatorId": s.nodes[origin]["router_id"], "locPrf": s.evpn["local_preference"]}, where)
            _require(path["clusterList"], {"list": [row["peer"]]}, where)
    if sorted(seen) != peers or best != 1:
        raise ValueError(f"{where} expected peers {peers} with one best path, got {seen} with {best} best")
    _require(data, {"pathCount": len(seen)}, where)
    _require(data["flags"], {"bestPathExists": True}, where)
    return len(seen)


def routes(s: Segment, leaf: str, table: dict, local_rds: dict | None = None) -> dict:
    origins = {s.nodes[n]["router_id"]: n for n in LEAVES}
    summary = {"ead_per_es": [], "ead_per_evi": [], "esr": {}, "macs": defaultdict(list), "imet": []}
    es_rds = dict(local_rds or {})
    count = paths = 0
    learned_origin = False
    for rd, entry in table.items():
        if rd in ("numPrefix", "numPaths") or entry == {}:
            continue
        router, _, number = rd.partition(":")
        if router not in origins or not number.isdigit() or not 0 < int(number) <= 65535:
            raise ValueError(f"{leaf} unexpected route distinguisher {rd}")
        origin = origins[router]
        vtep = s.nodes[origin]["vtep"]
        allowed = _prefixes(s, origin)
        prefixes = set(entry) - {"rd", "numRoutes"}
        _require(entry, {"rd": rd, "numRoutes": len(prefixes)}, leaf)
        for prefix in prefixes:
            if prefix not in allowed:
                raise ValueError(f"{leaf} unexpected EVPN route {rd} {prefix}")
            route_type, kind = allowed[prefix]
            data = entry[prefix]
            _require(data, {"rd": rd, "prefix": prefix, "routeType": route_type}, leaf)
            segment_rd = kind in ("esr", "ead_per_es")
            if segment_rd and es_rds.setdefault(origin, rd) != rd:
                raise ValueError(f"{leaf} has different per-ES and ESR RDs for {origin}")
            if segment_rd == (rd == s.nodes[origin]["rd"]):
                raise ValueError(f"{leaf} unexpected RD for {prefix}: {rd}")
            paths += _paths(s, leaf, origin, data, kind)
            count += 1
            if kind == "esr":
                summary[kind][vtep] = s.preference(origin)
            elif kind == "macs":
                mac = s.nodes["hosta" if origin in PES else "hostb"]["mac"]
                summary[kind][mac].append(vtep)
                if origin in PES:
                    proxies = {"ND:Proxy" in group[0]["extendedCommunity"]["string"].split() for group in data["paths"]}
                    if len(proxies) != 1:
                        raise ValueError(f"{leaf} reflectors disagree on the proxy flag for {origin}")
                    learned_origin |= proxies == {False}
            else:
                summary[kind].append(vtep)
    _require(table, {"numPrefix": count, "numPaths": paths}, leaf)
    if not learned_origin:
        raise ValueError(f"{leaf} has no non-proxy origin for the shared MAC")
    for group in (summary["ead_per_es"], summary["ead_per_evi"], summary["imet"], *summary["macs"].values()):
        group.sort()
    return summary


def expected_segment(s: Segment, leaf: str) -> dict:
    local = leaf in PES
    others = [pe for pe in s.active if pe != leaf]
    df = leaf == s.df
    bgp_flags = (["advertiseEVI"] + (["up"] if leaf in s.active else [])) if local else []
    flags = ["remote", "nexthopGroupActive"] if others else []
    if local:
        flags.extend(["local", "bridgePort", "readyForBgp", "df" if df else "nonDF"])
        if leaf in s.active:
            flags.append("operUp")
    active = s.vteps(others)
    preferences = {s.nodes[n]["vtep"]: ["preference", s.preference(n)] for n in others} if local else {}
    esi = s.mh["esi"]
    return {
        "esi": esi, "df": df, "active": active, "flags": sorted(flags), "peer_preferences": preferences,
        "accessPort": s.mh["bond"] if local else None, "vniCount": int(local),
        "dfPreference": s.preference(leaf) if local else 0,
        "bgp": {
            "esi": esi, "type": ["local", "remote"] if local else ["remote"], "flags": bgp_flags,
            "originator_ip": s.nodes[leaf]["vtep"] if local else "(null)",
            "localEsDfPreference": s.preference(leaf) if local else None, "vniCount": 1, "remoteVniCount": 1,
            "inconsistentVniVtepCount": 0, "peer_preferences": preferences,
            "peers": {ip: ["active", "esr"] if local else ["active"] for ip in active},
        },
    }


def ethernet_segment(leaf: str, bgp: list, zebra: list) -> dict:
    [b], [z] = bgp, zebra
    bp, zp = b.get("vteps", []), z.get("vteps", [])
    peers = {p["vtep_ip"]: sorted(p["flags"]) for p in bp}
    if len(peers) != len(bp):
        raise ValueError(f"{leaf} repeated BGP ES peer")

    def prefs(rows, field):
        return {row[field]: [row.get("dfAlgorithm"), row.get("dfPreference")] for row in rows} if leaf in PES else {}

    return {
        **{key: z.get(key) for key in ("esi", "accessPort", "vniCount", "dfPreference")},
        "flags": sorted(z["flags"]), "df": "df" in z["flags"], "active": sorted(p["vtep"] for p in zp),
        "peer_preferences": prefs(zp, "vtep"),
        "bgp": {
            **{key: b.get(key) for key in ("esi", "originator_ip", "localEsDfPreference", "vniCount", "remoteVniCount",
                                          "inconsistentVniVtepCount")},
            "flags": sorted(b.get("flags", [])), "type": sorted(b["type"]),
            "peers": peers, "peer_preferences": prefs(bp, "vtep_ip"),
        },
    }


def expected(s: Segment) -> dict:
    return {n: {"routes": expected_routes(s), "segment": expected_segment(s, n)} for n in LEAVES}


def control(s: Segment, tables: dict, bgp: dict, zebra: dict) -> dict:
    local_rds = {}
    for pe in PES:
        [es] = bgp[pe]
        rd = es["rd"]
        if not rd.startswith(s.nodes[pe]["router_id"] + ":") or rd == s.nodes[pe]["rd"]:
            raise ValueError(f"{pe} has an unexpected ES RD {rd}")
        _require(es, {"fragments": [{"rd": rd, "eviCount": 1}]}, f"{pe} ES fragment")
        local_rds[pe] = rd
    return {
        n: {"routes": routes(s, n, tables[n], local_rds), "segment": ethernet_segment(n, bgp[n], zebra[n])}
        for n in LEAVES
    }


def measure(session: Session, s: Segment) -> dict:
    def es(command):
        return {n: json.loads(session.exec(n, "vtysh", "-c", command)) for n in LEAVES}

    tables = {n: session.vtysh(n, TABLE) for n in LEAVES}
    return control(s, tables, es(BGP_ES), es(ZEBRA_ES))
