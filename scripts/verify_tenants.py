from __future__ import annotations

from typing import TYPE_CHECKING

from scripts import verify_irb_wire, verify_underlay
from scripts.verify_irb_wire import BROADCAST, Tap

if TYPE_CHECKING:
    from scripts.verify import Session


def gateway_frames(packets: list, addresses: set[str]) -> list[dict]:
    return [
        {"kind": p["kind"], "src": p["inner_src"], "dst": p["inner_dst"], "src_mac": p["inner_src_mac"],
         "dst_mac": p["inner_dst_mac"], "vlan": p["inner_vlan"]}
        for p in packets if p and (
            p["kind"] == "arp-request" and p["inner_dst"] in addresses
            or p["kind"] == "arp-reply" and p["inner_src"] in addresses
        )
    ]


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
            session.exec(host, "ip", "neigh", "flush", "to", gateway, "dev", row["host_if"])
            _, results[host] = verify_underlay.ping(session, host, m["nodes"][host]["ip"], gateway)
        return results

    def probe():
        seen, observed = verify_irb_wire._capture(session, tuple(ports), stimulate)
        observed["resolution"] = {row["host"]: gateway_frames(seen.get(tap, []), addresses) for tap, row in ports.items()}
        complete = all(t["complete"] and not t["malformed"] for t in observed["taps"].values())
        passed = complete and observed["timely"] and observed["stimuli"] == pings and observed["resolution"] == resolution
        return passed, observed

    return session.check("tenants.gateway-arp", "leaf1,leaf2", expected, probe, retry=False)
