from __future__ import annotations

from typing import TYPE_CHECKING

from scripts import verify_l2, verify_mh_wire, verify_overlay, verify_static, verify_underlay
from scripts import verify_mh_fdb as fdb
from scripts import verify_mh_lacp as lacp
from scripts import verify_mh_routes as routes
from scripts.convergence import matches
from scripts.multihoming import LEAVES, PES, Segment
from scripts.runtime import Interrupted, handle_termination

if TYPE_CHECKING:
    from scripts.verify import Session


def _prime(session: Session, s: Segment, host: str, dev: str) -> dict:
    ip = s.nodes[host]["ip"]
    expected = {"interface": dev, "ip": ip, "sent": 1}

    def probe():
        reply = session.exec(host, "arping", "-U", "-I", dev, "-c", "1", ip)
        sent = int("Sent 1 probes (1 broadcast(s))" in reply)
        return sent == 1, {"interface": dev, "ip": ip, "sent": sent}

    return session.check("mh.prime", host, expected, probe)


def _check(session, name, s, module, node=None):
    args = (s, node) if node else (s,)
    expected = module.expected(*args)

    def probe():
        observed = module.measure(session, *args)
        return matches(expected, observed), observed

    return session.check(name, node or ",".join(LEAVES), expected, probe)


def state(session: Session, s: Segment) -> tuple[dict, dict]:
    expected = {
        "bonds": {n: lacp.expected(s, n) for n in lacp.BONDS},
        "control": routes.expected(s),
        "forwarding": {n: fdb.expected(s, n) for n in LEAVES},
    }
    observed = {
        "bonds": {n: lacp.measure(session, s, n) for n in lacp.BONDS},
        "control": routes.measure(session, s),
        "forwarding": {n: fdb.measure(session, s, n) for n in LEAVES},
    }
    return expected, observed


def checks(session: Session) -> list[dict]:
    s = Segment(session.manifest)
    results = []
    try:
        with handle_termination():
            results.extend(verify_underlay.checks(session))
            for node in s.nodes:
                results.append(verify_static.link_mtu(session, "mh.link-mtu", node))
                if s.nodes[node]["role"] != "host":
                    results.append(verify_overlay._sessions(session, node))
                    results.append(verify_l2._vxlan_inventory(session, node))
            for node in lacp.BONDS:
                results.append(_check(session, "mh.lacp", s, lacp, node))
            results.append(_prime(session, s, "hosta", s.mh["bond"]))
            results.append(_prime(session, s, "hostb", s.remote_link["b_if"]))
            results.append(_check(session, "mh.control", s, routes))
            for leaf in LEAVES:
                bond = s.mh["bond"] if leaf in PES else None
                results.append(verify_l2._svd(session, leaf, bond=bond, flood=not bond or leaf == s.df))
                results.append(verify_l2._local_vni(session, leaf))
                results.append(verify_overlay._flood(session, leaf))
            for leaf in LEAVES:
                results.append(_check(session, "mh.forwarding", s, fdb, leaf))
            results.append(verify_mh_wire.check(session, s))
    except KeyboardInterrupt as exc:
        raise Interrupted(results + getattr(exc, "checks", [])) from exc
    return results
