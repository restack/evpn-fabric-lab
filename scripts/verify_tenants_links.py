from __future__ import annotations

import json
from collections.abc import Iterator
from ipaddress import IPv4Interface, IPv4Network
from typing import TYPE_CHECKING

from scripts.fault_parse import no_route
from scripts.verify_capture import VXLAN_PORT
from scripts.verify_overlay import ZERO_MAC, remote_vteps
from scripts.verify_static import _ports
from scripts.verify_underlay import nodes
from scripts.verify_vrf import UNREACHABLE_DEFAULT, VRF_RULES, _bridge_port, _device, _fields

if TYPE_CHECKING:
    from scripts.verify import Session


def checks(session: Session, leaf: str) -> Iterator[dict]:
    m = session.manifest
    tenants = m["tenancy"]["tenants"]
    if m.get("irb", {}).get("external") and leaf == m["irb"]["external"]["border"]:
        irb = m["irb"]
        (handoff,) = (link for link in m["links"] if link["a"] == leaf and link["b"] == irb["external"]["ce"])
        tenants = [{**irb, "l3rds": {leaf: m["nodes"][leaf]["l3rd"]}, "handoff": handoff}]
    yield _vni(session, leaf, tenants)
    yield _links(session, leaf, tenants)
    for tenant in tenants:
        yield _isolation(session, leaf, tenant)
        if session.manifest["tenancy"]["case"] == "stretched":
            yield _anycast(session, leaf, tenant)


def _unique(rows: list[dict], key: str) -> dict:
    result = {row[key]: row for row in rows}
    if len(result) != len(rows):
        raise ValueError(f"duplicate {key} records")
    return result


def _matches(observed: dict, expected: dict) -> bool:
    # JSON numbers such as 1.0 and booleans compare equal to integers in Python.
    return json.dumps(observed, sort_keys=True) == json.dumps(expected, sort_keys=True)


def _vni(session: Session, leaf: str, local: list[dict]) -> dict:
    m = session.manifest
    node, evpn = m["nodes"][leaf], m["evpn"]
    bindings, bgp, tenants = {}, {}, {}

    def add_l2(vrf, segment, rd, peers):
        vni, rt = segment["vni"], segment["rt"]
        bgp[str(vni)] = {"vni": vni, "type": "L2", "rd": rd, "originatorIp": node["vtep"],
                         "inKernel": "True", "importRTs": [rt], "exportRTs": [rt]}
        tenants[vrf]["l2"] = {"vni": vni, "type": "L2", "tenantVrf": vrf, "bridge": evpn["bridge"],
                              "vxlanInterface": evpn["vxlan"], "vtepIp": node["vtep"]}
        if vrf != "default":
            tenants[vrf]["l2"].update(vlan=segment["vlan"], sviInterface=segment["svi"])
        tenants[vrf]["flood"] = [{"ip": ip, "flood": "HER"} for ip in peers]

    for tenant in local:
        access, vrf, vni = tenant["access"].get(leaf), tenant["vrf"], tenant["l3vni"]
        bindings[vrf] = {"vrf": vrf, "vni": vni, "vxlanIntf": evpn["vxlan"], "sviIntf": tenant["l3svi"],
                         "state": "Up", "routerMac": node["rmac"]}
        bgp[str(vni)] = {"vni": vni, "type": "L3", "rd": tenant["l3rds"][leaf], "originatorIp": node["vtep"],
                         "rmac": node["rmac"], "inKernel": "True", "importRTs": [tenant["l3rt"]], "exportRTs": [tenant["l3rt"]]}
        tenants[vrf] = {
            "l3": {"vni": vni, "type": "L3", "tenantVrf": vrf, "vlan": tenant["l3vlan"], "bridge": evpn["bridge"],
                   "localVtepIp": node["vtep"], "vxlanIntf": evpn["vxlan"], "sviIntf": tenant["l3svi"], "state": "Up",
                   "routerMac": node["rmac"], "l2Vnis": [access["vni"]] if access else []},
        }
        if access:
            peers = [m["nodes"][other]["vtep"] for other, row in tenant["access"].items()
                     if other != leaf and row["vni"] == access["vni"]]
            add_l2(vrf, access, access["rd"], peers)
    move = m.get("convergence")
    expected = {"bindings": bindings, "bgp": bgp, "tenants": tenants}
    if move:
        peers = sorted(m["nodes"][other]["vtep"] for other in nodes(m, "leaf") if other != leaf)
        tenants["default"] = {}
        add_l2("default", move, move["rds"][leaf], peers)
        expected["fdb"] = [{"mac": ZERO_MAC, "ifname": evpn["vxlan"], "dst": ip, "src_vni": move["vni"],
                            "flags": ["self"], "state": "permanent"} for ip in peers]
    expected["counts"] = {"numVnis": len(bgp), "numL2Vnis": len(bgp) - len(bindings), "numL3Vnis": len(bindings)}

    def probe():
        table = session.vtysh(leaf, "show bgp l2vpn evpn vni json")
        vrfs = _unique(session.vtysh(leaf, "show vrf vni json")["vrfs"], "vrf")
        observed = {
            "counts": _fields(table, expected["counts"]),
            "bgp": {key: _fields(row, bgp[key]) if key in bgp else row for key, row in table.items() if key.isdigit()},
            "bindings": {key: _fields(row, bindings[key]) if key in bindings else row for key, row in vrfs.items()},
            "tenants": {},
        }
        for vrf, wanted in tenants.items():
            actual = observed["tenants"][vrf] = {}
            if "l2" in wanted:
                l2 = session.vtysh(leaf, f"show evpn vni {wanted['l2']['vni']} json")
                actual["l2"] = _fields(l2, wanted["l2"])
                if vrf == "default":
                    if "sviInterface" in l2 or "sviIfindex" in l2:
                        raise ValueError("L2-only VNI has an SVI")
                    # Zebra can report 0 without an SVI. The kernel tunnel must still match exactly.
                    if type(l2["vlan"]) is not int or l2["vlan"] not in (0, move["vlan"]):
                        raise ValueError(f"unexpected L2-only VLAN {l2['vlan']!r}")
                actual["flood"] = sorted(remote_vteps(l2), key=lambda row: row["ip"])
            if "l3" in wanted:
                l3 = session.vtysh(leaf, f"show evpn vni {wanted['l3']['vni']} json")
                actual["l3"] = _fields(l3, wanted["l3"])
        if move:
            fdb = session.iproute_json(leaf, "bridge", "fdb", "show")
            observed["fdb"] = sorted((row for row in fdb if row["mac"] == ZERO_MAC), key=lambda row: row["dst"])
        return _matches(observed, expected), observed

    return session.check("tenants.vni", leaf, expected, probe)


def _ranges(rows: list[dict], limit: int, *fields: str) -> list[dict]:
    expanded = []
    for row in rows:
        if set(row) == set(fields):
            if any(type(row[key]) is not int for key in fields):
                raise ValueError(f"invalid inventory entry {row}")
            expanded.append(row)
            continue
        if set(row) != {*fields, *(key + "End" for key in fields)} or any(type(value) is not int for value in row.values()):
            raise ValueError(f"invalid inventory range {row}")
        spans = {row[key + "End"] - row[key] for key in fields}
        if len(spans) != 1 or not 1 <= (span := spans.pop()) < limit:
            raise ValueError(f"invalid inventory range {row}")
        expanded.extend({key: row[key] + offset for key in fields} for offset in range(span + 1))
    return sorted(expanded, key=lambda row: tuple(row[key] for key in fields))


def _addresses(rows: list[dict], kind: str) -> list[str]:
    if not isinstance(rows, list):
        raise ValueError(f"invalid address list {rows}")
    result = []
    for ip in rows:
        if type(ip["prefixlen"]) is not int or ip["family"] not in ("inet", "inet6"):
            raise ValueError(f"invalid address {ip}")
        if kind in ("vlan", "macvlan") or ip["family"] == "inet":
            result.append(f"{ip['local']}/{ip['prefixlen']}")
    return result


def _membership(rows: list[dict]) -> list[dict]:
    result = []
    for vlan in rows:
        flags = vlan.get("flags", [])
        if not isinstance(flags, list):
            raise ValueError(f"invalid VLAN flags {flags}")
        result.append({**vlan, "flags": sorted(flags)})
    return sorted(result, key=lambda v: v["vlan"])


def _links(session: Session, leaf: str, tenants: list[dict]) -> dict:
    m = session.manifest
    node, evpn, tenancy = m["nodes"][leaf], m["evpn"], m["tenancy"]
    bridge, vxlan = evpn["bridge"], evpn["vxlan"]
    ports = _ports(m, leaf)
    mtu = min(link["mtu"] for link in m["links"] if link["a"] == leaf)
    anycast = tenancy["case"] == "stretched"
    devices = {name: {"kind": "veth", "master": None, "mtu": size, "up": True} for name, size in ports.items()}
    devices[bridge] = {"kind": "bridge", "master": None, "mac": node["rmac"], "mtu": mtu, "up": True,
                       "vlan_filtering": 1, "vlan_default_pvid": 0}
    devices[vxlan] = {"kind": "vxlan", "master": bridge, "mtu": mtu, "up": True, "local": node["vtep"],
                      "port": VXLAN_PORT, "learning": False, "external": True, "vnifilter": True,
                      "proxy": False, "remote": None, "group": None, "port_state": _bridge_port(True, anycast)}
    addresses, vlans, membership = {}, {}, {}
    for tenant in tenants:
        vrf = tenant["vrf"]
        devices[vrf] = {"kind": "vrf", "master": None, "table": tenant["table"], "up": True}
        svi = {"kind": "vlan", "link": bridge, "mac": node["rmac"], "mtu": mtu, "up": True, "master": vrf,
               "table": tenant["table"], "protocol": "802.1Q", "addrgenmode": "none"}
        devices[tenant["l3svi"]] = {**svi, "id": tenant["l3vlan"]}
        addresses[tenant["l3svi"]] = []
        vlans[tenant["l3vlan"]] = tenant["l3vni"]
        if "handoff" in tenant:
            link = tenant["handoff"]
            devices[link["a_if"]].update(master=vrf, table=tenant["table"], mac=tenant["external"]["border_mac"])
            addresses[link["a_if"]] = [f"{link['a_ip']}/31"]
            continue
        access = tenant["access"][leaf]
        devices[access["port"]].update(master=bridge, port_state=_bridge_port(False))
        devices[access["svi"]] = {**svi, "id": access["vlan"], "mac": node["rmac"] if anycast else access["gateway_mac"]}
        if anycast:
            devices[access["gw_if"]] = {"kind": "macvlan", "master": vrf, "link": access["svi"], "mac": access["gateway_mac"],
                                       "table": tenant["table"], "mtu": mtu, "up": True, "mode": "private", "addrgenmode": "none"}
            addresses[access["svi"]] = []
        addresses[access["gw_if"]] = [f"{access['gateway']}/{IPv4Network(access['subnet']).prefixlen}"]
        vlans[access["vlan"]] = access["vni"]
        membership[access["port"]] = [{"vlan": access["vlan"], "flags": ["Egress Untagged", "PVID"]}]
    membership[bridge] = [{"vlan": vid, "flags": []} for vid in sorted(vlans)]
    move = m.get("convergence")
    if move:
        (port,) = (link["a_if"] for link in m["links"] if link["a"] == leaf and link["b"] in ("hoste", "hostf"))
        devices[port].update(master=bridge, port_state=_bridge_port(False))
        devices[vxlan]["df"] = "set"
        addresses.update({port: [], bridge: [], vxlan: []})
        vlans[move["vlan"]] = move["vni"]
        membership[port] = [{"vlan": move["vlan"], "flags": ["Egress Untagged", "PVID"]}]
    membership[vxlan] = [{"vlan": vid, "flags": []} for vid in sorted(vlans)]
    expected = {"devices": devices, "addresses": addresses, "vlans": membership,
                "vnis": {vxlan: [{"vni": vni} for vni in sorted(vlans.values())]},
                "tunnels": {vxlan: [{"vlan": vid, "tunid": vlans[vid]} for vid in sorted(vlans)]}}

    def probe():
        links = _unique(session.iproute_json(leaf, "ip", "-d", "link", "show"), "ifname")
        addr = _unique(session.iproute_json(leaf, "ip", "addr", "show"), "ifname")
        observed = {
            "devices": {name: _device(row) for name, row in links.items() if name != "lo"},
            "addresses": {name: _addresses(addr[name]["addr_info"], devices[name]["kind"]) for name in addresses},
        }
        if move:
            observed["devices"][vxlan]["df"] = links[vxlan]["linkinfo"]["info_data"]["df"]
        vlan_rows = _unique(session.iproute_json(leaf, "bridge", "vlan", "show"), "ifname")
        observed["vlans"] = {name: _membership(row["vlans"]) for name, row in vlan_rows.items()}
        for field, command, keys in (("vnis", ("vni", "show"), ("vni",)),
                                     ("tunnels", ("vlan", "tunnelshow"), ("vlan", "tunid"))):
            rows = _unique(session.iproute_json(leaf, "bridge", *command), "ifname")
            observed[field] = {name: _ranges(row[field], len(vlans), *keys) for name, row in rows.items()}
        return _matches(observed, expected), observed

    return session.check("tenants.links", leaf, expected, probe)


def _isolation(session: Session, leaf: str, tenant: dict) -> dict:
    m = session.manifest
    vrf = tenant["vrf"]
    target = m["nodes"][nodes(m, "spine")[0]]["router_id"]
    interfaces = ["all", "default", *_ports(m, leaf), vrf, tenant["l3svi"]]
    if "handoff" in tenant:
        link = tenant["handoff"]
        src, dev = link["a_ip"], link["a_if"]
        prefix = str(IPv4Interface(f"{src}/31").network)
    else:
        access = tenant["access"][leaf]
        interfaces.extend(sorted({access["svi"], access["gw_if"]}))
        src, dev, prefix = access["gateway"], access["gw_if"], access["subnet"]
    sysctls = {"net.ipv4.ip_forward": 1, **{f"net.ipv4.conf.{name}.rp_filter": 0 for name in interfaces}}
    if m["tenancy"]["case"] == "stretched":
        sysctls[f"net.ipv4.conf.{access['svi']}.arp_ignore"] = 1
    expected = {
        "sysctls": sysctls, "rules": VRF_RULES,
        "routes": [UNREACHABLE_DEFAULT,
                   {"dst": prefix, "dev": dev, "protocol": "kernel", "scope": "link",
                    "prefsrc": src, "flags": []}],
        "unreachable": target,
    }

    def probe():
        settings = session.exec(leaf, "sysctl", *sysctls)
        values = [line.split("=", 1) for line in settings.splitlines()]
        if len(values) != len({key.strip() for key, _ in values}):
            raise ValueError("duplicate sysctl records")
        routes = session.iproute_json(leaf, "ip", "route", "show", "vrf", vrf)
        if any(not isinstance(row.get("dst"), str) or not row["dst"] for row in routes):
            raise ValueError("kernel route is missing a destination")
        observed = {
            "sysctls": {key.strip(): int(value) for key, value in values},
            "rules": session.iproute_json(leaf, "ip", "rule", "show"),
            "routes": [row for row in routes if row.get("protocol") != "bgp" or row.get("dst") in ("default", "0.0.0.0/0")],
        }
        try:
            observed["lookup"] = session.exec(leaf, "ip", "-j", "route", "get", target, "vrf", vrf)
        except RuntimeError as exc:
            if not no_route(str(exc)):
                raise
            observed["unreachable"] = target
        return _matches(observed, expected), observed

    return session.check(f"tenants.isolation.{vrf}", leaf, expected, probe)


def _anycast(session: Session, leaf: str, tenant: dict) -> dict:
    access = tenant["access"][leaf]
    bridge, mac = session.manifest["evpn"]["bridge"], access["gateway_mac"]
    expected = [{"mac": mac, "ifname": bridge, "vlan": access["vlan"], "flags": [], "master": bridge, "state": "permanent"}]

    def probe():
        rows = [row for row in session.iproute_json(leaf, "bridge", "fdb", "show") if row["mac"] == mac and not (
            row["ifname"] in (bridge, access["svi"]) and "vlan" not in row and "dst" not in row
            and row["flags"] == ["self"] and row["state"] == "permanent"
        )]
        return rows == expected, rows

    return session.check(f"tenants.anycast-fdb.{tenant['vrf']}", leaf, expected, probe)
