from __future__ import annotations

from typing import TYPE_CHECKING

from scripts import convergence, verify_ce, verify_convergence, verify_irb, verify_irb_wire
from scripts import verify_overlay, verify_static, verify_underlay
from scripts import verify_tenants_links as links
from scripts import verify_tenants_routes as routes
from scripts import verify_tenants_wire as wire
from scripts.runtime import LABS, Interrupted, handle_termination
from scripts.tenants import LEAVES, pair
from scripts.verify_irb_wire import BROADCAST, Tap

if TYPE_CHECKING:
    from scripts.verify import Session


def checks(session: Session) -> list[dict]:
    combined = LABS[session.manifest["lab"]].convergence
    if combined:
        convergence.validate(session.manifest)
    tenants = pair(session.manifest)
    results = []
    try:
        with handle_termination():
            results.extend(verify_underlay.checks(session))
            for node in verify_underlay.nodes(session.manifest, "spine", "ce"):
                results.append(verify_static.link_mtu(session, "tenants.link-mtu", node))
            for node in verify_underlay.nodes(session.manifest, "spine", "leaf"):
                results.append(verify_overlay._sessions(session, node))
            for leaf in verify_underlay.nodes(session.manifest, "leaf"):
                results.extend(links.checks(session, leaf))
            if combined:
                results.append(verify_convergence.mobility_host(session))
            if not all(c["passed"] for c in results):
                results.extend(routes.vrf_bgp(session, leaf) for leaf in LEAVES)
                return results

            results.append(gateways(session))
            for tenant in tenants:
                for leaf in LEAVES:
                    results.append(verify_irb.gateway(session, tenant["access"][leaf], check_id="tenants.gateway"))
            if combined:
                results.append(verify_underlay.host_ping(session, "convergence.stretched-ping", "hoste", "hostf"))
                results.extend(verify_ce.checks(session))
            results.extend(routes.checks(session))
            if all(c["passed"] for c in results):
                results.extend(wire.checks(session))
                if combined:
                    results.extend(verify_convergence.captures(session))
                if LABS[session.manifest["lab"]].ai:
                    from scripts import verify_ai

                    results.extend(verify_ai.verify(session))
    except KeyboardInterrupt as exc:
        raise Interrupted(results + getattr(exc, "checks", [])) from exc
    return results


def gateway_frames(packets: list, addresses: set[str]) -> list[dict]:
    return [
        {"kind": p["kind"], "src": p["inner_src"], "dst": p["inner_dst"], "src_mac": p["inner_src_mac"],
         "dst_mac": p["inner_dst_mac"], "vlan": p["inner_vlan"]}
        for p in packets if p and (
            p["kind"] == "arp-request" and p["inner_dst"] in addresses
            or p["kind"] == "arp-reply" and p["inner_src"] in addresses
        )
    ]


def gateway_echoes(packets: list, node: dict, row: dict) -> bool:
    echoes = [p for p in packets if p and p["kind"] not in wire.ARP]
    host, gateway = (node["ip"], node["mac"]), (row["gateway"], row["gateway_mac"])
    expected = {(kind, src, dst, seq) for seq in range(1, verify_underlay.PING_COUNT + 1)
                for kind, src, dst in (("icmp-echo-request", host, gateway), ("icmp-echo-reply", gateway, host))}
    observed = {(p["kind"], (p["inner_src"], p["inner_src_mac"]), (p["inner_dst"], p["inner_dst_mac"]),
                 p.get("icmp_seq")) for p in echoes if p["inner_vlan"] is None}
    return len(echoes) == len(expected) and observed == expected and len({p["icmp_id"] for p in echoes}) == 1


def gateway_ping(src: str, gateway: str, iface: str) -> tuple[str, ...]:
    return (
        "sh", "-ec", 'ip neigh flush to "$1" dev "$2" && shift 2 && exec "$@"',
        "gateway", gateway, iface, *verify_underlay.PING, "-I", src, gateway,
    )


def gateways(session: Session) -> dict:
    m = session.manifest
    ports = {Tap(leaf, row["port"]): row for tenant in m["tenancy"]["tenants"] for leaf, row in tenant["access"].items()}
    addresses = {row["gateway"] for row in ports.values()}
    resolution, pings = {}, {}
    for row in ports.values():
        host, gw, mac = row["host"], row["gateway"], row["gateway_mac"]
        node = m["nodes"][host]
        resolution[host] = [
            {"kind": "arp-request", "src": node["ip"], "dst": gw, "src_mac": node["mac"], "dst_mac": BROADCAST, "vlan": None},
            {"kind": "arp-reply", "src": gw, "dst": node["ip"], "src_mac": mac, "dst_mac": node["mac"], "vlan": None},
        ]
        pings[host] = {"src": node["ip"], "dst": gw, "transmitted": verify_underlay.PING_COUNT, "received": verify_underlay.PING_COUNT}
    expected = {"resolution": resolution, "stimuli": pings, "timely": True, "window_s": verify_irb_wire.WINDOW_S}

    def stimulate():
        results = {}
        for row in ports.values():
            host, gateway = row["host"], row["gateway"]
            src = m["nodes"][host]["ip"]
            output = session.exec(host, *gateway_ping(src, gateway, row["host_if"]))
            sent, received = verify_underlay.ping_counts(output)
            results[host] = {"src": src, "dst": gateway, "transmitted": sent, "received": received}
        return results

    def probe():
        for row in ports.values():
            session.exec(row["host"], "ip", "neigh", "flush", "to", row["gateway"], "dev", row["host_if"])
        seen, observed = verify_irb_wire._capture(session, tuple(ports), stimulate)
        observed["resolution"] = {row["host"]: gateway_frames(seen.get(tap, []), addresses) for tap, row in ports.items()}
        if stray := wire.stray_arp(m, seen):
            observed["stray"] = stray
            return False, observed
        invalid = [row["host"] for tap, row in ports.items()
                   if not gateway_echoes(seen.get(tap, []), m["nodes"][row["host"]], row)]
        if invalid:
            observed["invalid_echoes"] = invalid
            return False, observed
        complete = all(t["complete"] and not t["malformed"] for t in observed["taps"].values())
        passed = complete and observed["timely"] and observed["stimuli"] == pings and observed["resolution"] == resolution
        return passed, observed

    return session.check("tenants.gateway-arp", "leaf1,leaf2", expected, probe, retry=False)
