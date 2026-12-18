from __future__ import annotations

import json
import re
from ipaddress import IPv4Address

from scripts import fault
from scripts import verify_mh_fdb as fdb
from scripts import verify_mh_routes as routes
from scripts.convergence import link
from scripts.multihoming import LEAVES, MEMBER_LOSS, PES, REMOTE, Segment


def _validate(s: Segment) -> None:
    if not s.scenario or s.manifest["overlay"] != "ibgp" or s.mh["bond"] != "bond0":
        raise ValueError("expected a Lab 06 fault on the EVPN bond")
    if any(s.nodes[pe]["role"] != "leaf" for pe in LEAVES):
        raise ValueError("expected three VTEPs")
    ips = {IPv4Address(s.nodes[h]["ip"]) for h in ("hosta", "hostb") if s.nodes[h]["role"] == "host"}
    if len(ips) != 2 or any(ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved for ip in ips):
        raise ValueError("expected two distinct host IPs")
    prefs = [s.mh["lower_preference"], s.ports["leaf2"]["preference"], s.ports["leaf1"]["preference"]]
    if not all(type(pref) is int for pref in prefs) or not 0 < prefs[0] < prefs[1] < prefs[2] <= 65535:
        raise ValueError(f"invalid DF preferences {prefs}")
    used = set()
    for row in s.manifest["links"]:
        for end in ("a", "b"):
            pair = row[end], row[end + "_if"]
            if pair in used or not re.fullmatch(r"eth[1-9][0-9]?", pair[1]):
                raise ValueError(f"invalid or repeated link endpoint {pair}")
            used.add(pair)
    for pe, entry in s.ports.items():
        wire = link(s.manifest, pe, "hosta")
        if (wire["a_if"], wire["b_if"]) != (entry["port"], entry["member"]):
            raise ValueError(f"{pe} does not own its proposed hosta attachment")
    link(s.manifest, REMOTE, "hostb")


def change(s: Segment) -> fault.Action:
    try:
        _validate(s)
    except (LookupError, TypeError) as exc:
        raise ValueError(f"incomplete multihoming manifest: {exc}") from exc
    if s.scenario in MEMBER_LOSS:
        pe = MEMBER_LOSS[s.scenario]
        return fault.cut_link(pe, s.ports[pe]["port"])

    def preference(value):
        return fault.vtyconf(f"interface {s.mh['bond']}", f"evpn mh es-df-pref {value}")

    return fault.Action("leaf1", preference(s.mh["lower_preference"]), preference(s.ports["leaf1"]["preference"]))


def observations(s: Segment) -> dict:
    def election(session):
        expected, observed = {}, {}
        for pe in PES:
            [es] = json.loads(session.exec(pe, "vtysh", "-c", routes.ZEBRA_ES))
            flag = "df" if pe == s.df else "nonDF"
            expected[pe] = [s.mh["esi"], s.preference(pe), [flag]]
            observed[pe] = [es["esi"], es["dfPreference"], [f for f in es["flags"] if f in ("df", "nonDF")]]
        return expected, observed

    if s.scenario == "df-preference":
        return {"df": election}

    def carrier(session):
        port = s.ports[MEMBER_LOSS[s.scenario]]["member"]
        [iface] = [r for r in session.iproute_json("hosta", "ip", "-d", "link", "show") if r["ifname"] == port]
        return {port: [True, False, "DOWN"]}, {port: [
            "UP" in iface["flags"], "LOWER_UP" in iface["flags"], iface["operstate"]
        ]}

    def ead(session):
        table = session.vtysh(REMOTE, routes.TABLE)
        observed = routes.routes(s, REMOTE, table)
        expected = routes.expected_routes(s)
        keys = ("ead_per_es", "ead_per_evi")
        return {k: expected[k] for k in keys}, {k: observed[k] for k in keys}

    def group(session):
        es = json.loads(session.exec(REMOTE, "vtysh", "-c", routes.ZEBRA_ES))
        rows = session.iproute_json(REMOTE, "bridge", "-d", "fdb", "show")
        nh = session.iproute_json(REMOTE, "ip", "nexthop", "show")
        return {"gateways": s.vteps(s.active)}, {"gateways": fdb.group_gateways(s, es, rows, nh)}

    return {"carrier": carrier, "ead": ead, "group": group}
