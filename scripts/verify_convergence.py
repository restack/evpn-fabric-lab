from __future__ import annotations

from ipaddress import IPv4Network
from typing import TYPE_CHECKING

from scripts import verify_irb_wire as wire
from scripts.convergence import link
from scripts.fault_wire import edge
from scripts.verify_irb_wire import Flow, Hop, Pin, Tap, Window

if TYPE_CHECKING:
    from scripts.verify import Session


def mobility_host(session: Session) -> dict:
    m = session.manifest
    f, segment = m["nodes"]["hostf"], m["convergence"]
    bridge = segment["move_bridge"]
    active = link(m, "leaf2", "hostf")
    standby = link(m, m["irb"]["external"]["border"], "hostf")
    devs = [bridge, active["b_if"], standby["b_if"]]
    vid = [{"vlan": 1, "flags": ["Egress Untagged", "PVID"]}]
    expected = {
        "access": {bridge: vid, active["b_if"]: vid},
        "bridge": {"vlan_filtering": 1, "vlan_default_pvid": 0},
        "mac": f["mac"],
        "ports": {name: {"up": True, "mtu": active["mtu"], "master": None if name == bridge else bridge} for name in devs},
        "addresses": [[bridge, f["ip"], IPv4Network(segment["subnet"]).prefixlen]],
    }

    def probe():
        links = {r["ifname"]: r for r in session.iproute_json("hostf", "ip", "-d", "link", "show")}
        addresses = session.iproute_json("hostf", "ip", "addr", "show")
        vlans = session.iproute_json("hostf", "bridge", "vlan", "show")
        observed = {
            "access": {r["ifname"]: [{**v, "flags": sorted(v["flags"])} for v in r["vlans"]] for r in vlans},
            "bridge": {k: links[bridge]["linkinfo"]["info_data"][k] for k in expected["bridge"]},
            "mac": links[bridge]["address"],
            "ports": {name: {"up": {"UP", "LOWER_UP"} <= set(r["flags"]), "mtu": r["mtu"], "master": r.get("master")}
                      for name, r in links.items() if name != "lo"},
            "addresses": [[r["ifname"], ip["local"], ip["prefixlen"]] for r in addresses if r["ifname"] != "lo"
                          for ip in r["addr_info"] if ip["family"] == "inet"],
        }
        return observed == expected, observed

    return session.check("convergence.mobility-host", "hostf", expected, probe)


def stretched(m: dict) -> Window:
    e, c = edge(m, "hoste"), edge(m, "hostc")
    f, remote = m["nodes"]["hostf"], m["nodes"]["leaf2"]["vtep"]
    vni = m["convergence"]["vni"]
    macs = e.mac, f["mac"]
    uplinks = tuple(Tap(e.leaf, port, True) for port in e.uplinks)
    bridged = Flow(e.host, e.ip, f["ip"], e.mtu, (
        Hop((Tap(e.leaf, e.access),), macs, (64, 64)),
        Hop(uplinks, macs, (64, 64), (e.vtep, remote, vni)),
        Hop((Tap("leaf2", link(m, "leaf2", "hostf")["a_if"]),), macs, (64, 64)),
    ))
    b = m["tenancy"]["tenants"][1]["access"][c.leaf]
    access = Hop((Tap(c.leaf, c.access),), (c.mac, b["gateway_mac"]), (64, 64))
    ext = m["irb"]["external"]
    denied = tuple(Flow(c.host, c.ip, ext[key], c.mtu, (access,), answered=False, errors_from=b["gateway"])
                   for key in ("approved_ip", "rejected_ip"))
    return Window("convergence.wire.stretched", e.leaf, (bridged, *denied), tuple(Pin(t, e.vtep, remote) for t in uplinks),
                  {"vnis": [vni]}, lambda seen: {"vnis": wire._vnis(seen)})


def captures(session: Session) -> list[dict]:
    m = session.manifest
    external = wire._external(m, wire._sides(m)[0])
    return wire._run(session, [external, stretched(m)])
