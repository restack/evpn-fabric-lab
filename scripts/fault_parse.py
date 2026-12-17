from __future__ import annotations

import re
from collections import Counter

_NO_ROUTE = re.compile(r"RTNETLINK answers: (?:Network (?:is )?unreachable|Host is unreachable|No route to host)")
_SUMMARY = re.compile(r"^(?P<n>\d+) packets? (?P<what>captured|received by filter|dropped by \w+)$", re.M)
_RECORD = re.compile(r"^(?P<t>\d+\.\d+) (?:(?P<ifname>\S+)\s+(?P<dir>In|Out|B|M|P)\s+)?")
_ECHO = re.compile(r"IP (?P<src>[\d.]+) > (?P<dst>[\d.]+): ICMP echo (?P<kind>request|reply), "
                   r"id (?P<id>\d+), seq (?P<seq>\d+), length (?P<length>\d+)")


def packets(text: str) -> list[dict]:
    """Records of `tcpdump -n -l -tt` output; a VXLAN inner frame continues on the next line."""
    records: list[dict] = []
    for line in text.splitlines():
        if m := _RECORD.match(line):
            records.append({"t": float(m["t"]), "ifname": m["ifname"], "dir": m["dir"], "text": line})
        elif records and line.strip():
            records[-1]["text"] += "\n" + line
    return records


def no_route(message: str) -> bool:
    return bool(_NO_ROUTE.search(message))


def capture_ran(stderr: str, iface: str) -> bool:
    return f"listening on {iface}," in stderr and "captured" in capture_counts(stderr)


def capture_counts(stderr: str) -> dict[str, int]:
    return {m["what"]: int(m["n"]) for m in _SUMMARY.finditer(stderr)}


def echoes(text: str) -> list[dict]:
    return [{"t": r["t"], "ifname": r["ifname"], "dir": r["dir"], "src": m["src"], "dst": m["dst"],
             "kind": m["kind"], "id": int(m["id"]), "seq": int(m["seq"]), "length": int(m["length"])}
            for r in packets(text) for m in _ECHO.finditer(r["text"])]


def pinned(text: str, tags: dict[str, int], src: str, dst: str) -> dict[str, dict]:
    found = echoes(text)
    out = {}
    for iface, length in tags.items():
        mine = [e for e in found if e["length"] == length]
        requests = [e for e in mine if e["kind"] == "request" and (e["src"], e["dst"]) == (src, dst)]
        sent = {(e["id"], e["seq"]) for e in requests if (e["ifname"], e["dir"]) == (iface, "Out")}
        replies = [e for e in mine if e["kind"] == "reply" and (e["src"], e["dst"]) == (dst, src)
                   and e["dir"] == "In" and (e["id"], e["seq"]) in sent]
        answered = {(e["id"], e["seq"]) for e in replies if e["ifname"] in tags}
        out[iface] = {"icmp_length": length, "requests_out": len(sent), "answered": len(answered),
                      "unanswered": sorted([i, seq] for i, seq in sent - answered),
                      "misrouted": [f"{e['ifname']} {e['dir']} id {e['id']} seq {e['seq']}" for e in requests
                                    if (e["ifname"], e["dir"]) != (iface, "Out")],
                      "replies_in": dict(Counter(e["ifname"] for e in replies))}
    return out


def frr_nexthops(routes: dict | None, prefix: str) -> list[list[str]]:
    hops = {(h["ip"], h.get("interfaceName")) for r in (routes or {}).get(prefix, [])
            if r.get("selected") and r.get("installed")
            for h in r.get("nexthops", []) if h.get("fib") and h.get("active") and "ip" in h}
    return sorted((list(h) for h in hops), key=str)


def kernel_nexthops(routes: list | None, nexthop_objects: list | None) -> list[list[str]]:
    by_id = {o["id"]: o for o in nexthop_objects or []}
    hops = set()
    for r in routes or []:
        if r.get("type", "unicast") != "unicast":
            continue
        legs = r.get("nexthops") or ([r] if "gateway" in r else [])
        if not legs and r.get("nhid") in by_id:
            nh = by_id[r["nhid"]]
            legs = [by_id.get(g["id"], {}) for g in nh.get("group", [])] or [nh]
        hops |= {(h["gateway"], h.get("dev")) for h in legs
                 if "gateway" in h and not {"dead", "linkdown"} & set(h.get("flags", []))}
    return sorted((list(h) for h in hops), key=str)


def evpn_paths(table: dict | None, mac: str) -> list[list[str]]:
    found = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            if "paths" in node and mac.lower() in str(node.get("prefix", "")).lower():
                found.extend(q for p in node["paths"] for q in (p if isinstance(p, list) else [p]))
            else:
                for value in node.values():
                    walk(value)

    walk(table)
    return sorted(([p.get("peerId"), (p.get("nexthops") or [{}])[0].get("ip")] for p in found if p.get("valid")), key=str)


def remote_fdb(entries: list | None, mac: str) -> list[list]:
    return sorted(([e.get("ifname"), e["dst"], e.get("src_vni")] for e in entries or []
                   if e.get("mac", "").lower() == mac.lower() and "dst" in e), key=str)


def peer_states(summary: dict | None) -> dict[str, str]:
    return {peer: info.get("state", "") for peer, info in (summary or {}).get("peers", {}).items()}
