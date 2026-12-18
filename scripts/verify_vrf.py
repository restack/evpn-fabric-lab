from __future__ import annotations

from collections.abc import Iterator
from ipaddress import IPv4Interface, IPv4Network
from typing import TYPE_CHECKING

from scripts.fault_parse import no_route
from scripts.verify_capture import VXLAN_PORT
from scripts.verify_overlay import remote_vteps
from scripts.verify_static import _linkinfo, _ports, _up
from scripts.verify_underlay import nodes

if TYPE_CHECKING:
    from scripts.verify import Session

UNREACHABLE_DEFAULT = {"type": "unreachable", "dst": "default", "metric": 4278198272, "flags": []}
VRF_RULES = [
    {"priority": 0, "src": "all", "table": "local"},
    {"priority": 1000, "src": "all", "l3mdev": None},
    {"priority": 32766, "src": "all", "table": "main"},
    {"priority": 32767, "src": "all", "table": "default"},
]


def checks(session: Session, leaf: str) -> Iterator[dict]:
    manifest = session.manifest
    (port,) = (link for link in manifest["links"] if link["a"] == leaf)
    yield _vni(session, leaf)
    yield _links(session, leaf, port)
    yield _isolation(session, leaf, port)
    if manifest["irb"]["case"] == "stretched":
        yield _anycast(session, leaf)


def _fields(row: dict, keys) -> dict:
    return {key: row[key] for key in keys}


def _vni(session: Session, leaf: str) -> dict:
    manifest = session.manifest
    node, irb, evpn = manifest["nodes"][leaf], manifest["irb"], manifest["evpn"]
    access = irb["access"].get(leaf)
    vni, vrf = irb["l3vni"], irb["vrf"]
    binding = {"vrf": vrf, "vni": vni, "vxlanIntf": evpn["vxlan"], "sviIntf": irb["l3svi"],
               "state": "Up", "routerMac": node["rmac"]}
    l3 = {"vni": vni, "type": "L3", "tenantVrf": vrf, "vlan": irb["l3vlan"], "bridge": evpn["bridge"],
          "localVtepIp": node["vtep"], "vxlanIntf": evpn["vxlan"], "sviIntf": irb["l3svi"], "state": "Up",
          "routerMac": node["rmac"], "l2Vnis": [access["vni"]] if access else []}
    bgp = {str(vni): {"vni": vni, "type": "L3", "rd": node["l3rd"], "originatorIp": node["vtep"],
                     "rmac": node["rmac"], "inKernel": "True", "importRTs": [irb["l3rt"]], "exportRTs": [irb["l3rt"]]}}
    expected = {"bindings": [binding], "l3": l3, "bgp": bgp}
    if access:
        l2vni = access["vni"]
        bgp[str(l2vni)] = {"vni": l2vni, "type": "L2", "rd": node["rd"], "originatorIp": node["vtep"],
                           "inKernel": "True", "importRTs": [access["rt"]], "exportRTs": [access["rt"]]}
        expected["l2"] = {"vni": l2vni, "type": "L2", "tenantVrf": vrf, "vlan": access["vlan"],
                          "bridge": evpn["bridge"], "vxlanInterface": evpn["vxlan"],
                          "sviInterface": access["svi"], "vtepIp": node["vtep"]}
        expected["flood"] = [
            {"ip": manifest["nodes"][other]["vtep"], "flood": "HER"}
            for other, segment in irb["access"].items() if other != leaf and segment["vni"] == l2vni
        ]
    expected["counts"] = {"numVnis": len(bgp), "numL2Vnis": int(bool(access)), "numL3Vnis": 1}

    def probe():
        table = session.vtysh(leaf, "show bgp l2vpn evpn vni json")
        counts = _fields(table, expected["counts"])
        if any(type(count) is not int for count in counts.values()):
            raise ValueError(f"invalid VNI counts {counts}")
        observed = {
            "counts": counts,
            "bgp": {key: _fields(table[key], bgp[key]) if key in bgp else table[key] for key in table if key.isdigit()},
            "bindings": [_fields(entry, binding) for entry in session.vtysh(leaf, "show vrf vni json")["vrfs"]],
            "l3": _fields(session.vtysh(leaf, f"show evpn vni {vni} json"), l3),
        }
        if access:
            local = session.vtysh(leaf, f"show evpn vni {access['vni']} json")
            observed.update(l2=_fields(local, expected["l2"]), flood=remote_vteps(local))
        return observed == expected, observed

    return session.check("irb.vni", leaf, expected, probe)


def _bridge_port(tunnel: bool, suppress: bool = False) -> dict:
    return {"state": "forwarding", "learning": not tunnel, "vlan_tunnel": tunnel, "neigh_suppress": suppress,
            "neigh_vlan_suppress": False, "flood": True, "bcast_flood": True}


def _split_adjacent(rows: list[dict], *fields: str) -> list[dict]:
    if len(rows) != 1:
        return rows
    row = rows[0]
    if set(row) != {*fields, *(key + "End" for key in fields)}:
        return rows
    if not all(type(n) is int for n in row.values()) or any(row[key + "End"] != row[key] + 1 for key in fields):
        return rows
    return [{key: row[key + suffix] for key in fields} for suffix in ("", "End")]


def _links(session: Session, leaf: str, port: dict) -> dict:
    manifest = session.manifest
    node, irb, evpn = manifest["nodes"][leaf], manifest["irb"], manifest["evpn"]
    bridge, vxlan, vrf = evpn["bridge"], evpn["vxlan"], irb["vrf"]
    iface, mtu = port["a_if"], port["mtu"]
    access = irb["access"].get(leaf)
    anycast = irb["case"] == "stretched"
    vlans = {irb["l3vlan"]: irb["l3vni"]}
    devices = {
        name: {"kind": "veth", "master": None, "mtu": size, "up": True}
        for name, size in _ports(manifest, leaf).items()
    }
    devices[vrf] = {"kind": "vrf", "master": None, "table": irb["table"], "up": True}
    devices[bridge] = {"kind": "bridge", "master": None, "mac": node["rmac"], "mtu": mtu, "up": True,
                       "vlan_filtering": 1, "vlan_default_pvid": 0}
    devices[vxlan] = {"kind": "vxlan", "master": bridge, "mtu": mtu, "up": True, "local": node["vtep"],
                      "port": VXLAN_PORT, "learning": False, "external": True, "vnifilter": True,
                      "proxy": False, "remote": None, "group": None, "port_state": _bridge_port(True, anycast)}
    svi = {"kind": "vlan", "link": bridge, "mac": node["rmac"], "mtu": mtu, "up": True, "master": vrf,
           "protocol": "802.1Q", "addrgenmode": "none"}
    devices[irb["l3svi"]] = {**svi, "id": irb["l3vlan"]}
    addresses = {irb["l3svi"]: []}
    if access:
        vlans[access["vlan"]] = access["vni"]
        devices[iface].update(master=bridge, port_state=_bridge_port(False))
        devices[access["svi"]] = {**svi, "id": access["vlan"]}
        if anycast:
            devices[access["gw_if"]] = {"kind": "macvlan", "master": vrf, "link": access["svi"], "mac": access["gateway_mac"],
                                        "mtu": mtu, "up": True, "mode": "private", "addrgenmode": "none"}
            addresses[access["svi"]] = []
        addresses[access["gw_if"]] = [f"{access['gateway']}/{IPv4Network(access['subnet']).prefixlen}"]
    else:
        devices[iface].update(master=vrf, mac=irb["external"]["border_mac"])
        addresses[iface] = [f"{port['a_ip']}/31"]
    for device in devices.values():
        if device["master"] == vrf:
            device["table"] = irb["table"]
    membership = {dev: [{"vlan": vid, "flags": []} for vid in sorted(vlans)] for dev in (bridge, vxlan)}
    if access:
        membership[iface] = [{"vlan": access["vlan"], "flags": ["Egress Untagged", "PVID"]}]
    expected = {
        "devices": devices, "addresses": addresses, "vlans": membership,
        "vnis": {vxlan: [{"vni": vni} for vni in sorted(vlans.values())]},
        "tunnels": {vxlan: [{"vlan": vid, "tunid": vlans[vid]} for vid in sorted(vlans)]},
    }

    def probe():
        links = session.iproute_json(leaf, "ip", "-d", "link", "show")
        addr = session.iproute_json(leaf, "ip", "addr", "show")
        observed = {
            "devices": {link["ifname"]: _device(link) for link in links if link["ifname"] != "lo"},
            "addresses": {
                row["ifname"]: [f"{ip['local']}/{ip['prefixlen']}" for ip in row["addr_info"]
                                if row["ifname"] != iface or ip["family"] == "inet"]
                for row in addr if row["ifname"] in addresses
            },
            "vlans": {
                r["ifname"]: [{**v, "flags": sorted(v.get("flags", []))} for v in r["vlans"]]
                for r in session.iproute_json(leaf, "bridge", "vlan", "show")
            },
            "vnis": {
                r["ifname"]: _split_adjacent(r["vnis"], "vni")
                for r in session.iproute_json(leaf, "bridge", "vni", "show")
            },
            "tunnels": {
                r["ifname"]: _split_adjacent(r["tunnels"], "vlan", "tunid")
                for r in session.iproute_json(leaf, "bridge", "vlan", "tunnelshow")
            },
        }
        return observed == expected, observed

    return session.check("irb.links", leaf, expected, probe)


def _device(link: dict) -> dict:
    kind, data, slave = _linkinfo(link)
    row = {"kind": kind, "master": link.get("master"), "up": _up(link)}
    if kind == "vrf":
        return {**row, "table": data["table"]}
    row["mtu"] = link["mtu"]
    master_kind = link["linkinfo"].get("info_slave_kind")
    if master_kind == "vrf":
        row["table"] = slave["table"]
    if kind == "bridge" or master_kind == "vrf":
        row["mac"] = link["address"]
    if kind in ("vlan", "macvlan"):
        row.update(link=link["link"], addrgenmode=link["inet6_addr_gen_mode"])
        row.update(_fields(data, ("id", "protocol") if kind == "vlan" else ("mode",)))
    if kind == "bridge":
        row.update(_fields(data, ("vlan_filtering", "vlan_default_pvid")))
    if kind == "vxlan":
        row.update(_fields(data, ("local", "port", "learning", "external", "vnifilter", "proxy")))
        row.update(remote=data.get("remote"), group=data.get("group"))
        for flag in ("learning", "external", "vnifilter", "proxy"):
            if not isinstance(row[flag], bool):
                raise ValueError(f"invalid VXLAN {flag} flag {row[flag]!r}")
    if master_kind == "bridge":
        row["port_state"] = _fields(slave, _bridge_port(False))
        for key, value in row["port_state"].items():
            if key != "state" and not isinstance(value, bool):
                raise ValueError(f"invalid {link['ifname']} {key} flag {value!r}")
    return row


def _isolation(session: Session, leaf: str, port: dict) -> dict:
    manifest = session.manifest
    irb = manifest["irb"]
    access = irb["access"].get(leaf)
    target = irb["external"]["rejected_ip"] if irb["external"] else manifest["nodes"][nodes(manifest, "spine")[0]]["router_id"]
    interfaces = ["all", "default", *_ports(manifest, leaf), irb["vrf"], irb["l3svi"]]
    if access:
        interfaces.extend(sorted({access["svi"], access["gw_if"]}))
        prefix, dev, src = access["subnet"], access["gw_if"], access["gateway"]
    else:
        prefix, dev, src = str(IPv4Interface(port["a_ip"] + "/31").network), port["a_if"], port["a_ip"]
    sysctls = {"net.ipv4.ip_forward": 1, **{f"net.ipv4.conf.{name}.rp_filter": 0 for name in interfaces}}
    if irb["case"] == "stretched":
        sysctls[f"net.ipv4.conf.{access['svi']}.arp_ignore"] = 1
    expected = {
        "sysctls": sysctls, "rules": VRF_RULES,
        "routes": [
            UNREACHABLE_DEFAULT,
            {"dst": prefix, "dev": dev, "protocol": "kernel", "scope": "link", "prefsrc": src, "flags": []},
        ],
        "unreachable": target,
    }

    def probe():
        settings = session.exec(leaf, "sysctl", *sysctls)
        routes = session.iproute_json(leaf, "ip", "route", "show", "vrf", irb["vrf"])
        observed = {
            "sysctls": {key.strip(): int(value) for key, value in (line.split("=", 1) for line in settings.splitlines())},
            "rules": session.iproute_json(leaf, "ip", "rule", "show"),
            "routes": [row for row in routes if row.get("protocol") != "bgp" or row.get("dst") == "default" or irb["case"] == "stretched"],
        }
        try:
            observed["lookup"] = session.exec(leaf, "ip", "-j", "route", "get", target, "vrf", irb["vrf"])
        except RuntimeError as exc:
            if not no_route(str(exc)):
                raise
            observed["unreachable"] = target
        return observed == expected, observed

    return session.check("irb.isolation", leaf, expected, probe)


def _anycast(session: Session, leaf: str) -> dict:
    access = session.manifest["irb"]["access"][leaf]
    bridge = session.manifest["evpn"]["bridge"]
    mac = access["gateway_mac"]
    expected = [{"mac": mac, "ifname": bridge, "vlan": access["vlan"], "flags": [], "master": bridge, "state": "permanent"}]

    def probe():
        fdb = session.iproute_json(leaf, "bridge", "fdb", "show")
        rows = [r for r in fdb if r["mac"] == mac and not (
            r["ifname"] in (bridge, access["svi"]) and "vlan" not in r and "dst" not in r and r["flags"] == ["self"]
        )]
        return rows == expected, rows

    return session.check("irb.anycast-fdb", leaf, expected, probe)
