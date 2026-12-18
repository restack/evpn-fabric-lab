from __future__ import annotations

from collections.abc import Iterator
from ipaddress import IPv4Network
from typing import TYPE_CHECKING

from scripts.fault_parse import no_route
from scripts.verify_capture import VXLAN_PORT
from scripts.verify_overlay import remote_vteps
from scripts.verify_static import _ports
from scripts.verify_underlay import nodes
from scripts.verify_vrf import UNREACHABLE_DEFAULT, VRF_RULES, _bridge_port, _device, _fields

if TYPE_CHECKING:
    from scripts.verify import Session


def checks(session: Session, leaf: str) -> Iterator[dict]:
    yield _vni(session, leaf)
    yield _links(session, leaf)
    for tenant in session.manifest["tenancy"]["tenants"]:
        yield _isolation(session, leaf, tenant)
        if session.manifest["tenancy"]["case"] == "stretched":
            yield _anycast(session, leaf, tenant)


def _unique(rows: list[dict], key: str) -> dict:
    result = {row[key]: row for row in rows}
    if len(result) != len(rows):
        raise ValueError(f"duplicate {key} records")
    return result


def _vni(session: Session, leaf: str) -> dict:
    m = session.manifest
    node, evpn = m["nodes"][leaf], m["evpn"]
    bindings, bgp, tenants = {}, {}, {}
    for tenant in m["tenancy"]["tenants"]:
        access, vrf, vni = tenant["access"][leaf], tenant["vrf"], tenant["l3vni"]
        bindings[vrf] = {"vrf": vrf, "vni": vni, "vxlanIntf": evpn["vxlan"], "sviIntf": tenant["l3svi"],
                         "state": "Up", "routerMac": node["rmac"]}
        bgp[str(vni)] = {"vni": vni, "type": "L3", "rd": tenant["l3rds"][leaf], "originatorIp": node["vtep"],
                         "rmac": node["rmac"], "inKernel": "True", "importRTs": [tenant["l3rt"]], "exportRTs": [tenant["l3rt"]]}
        bgp[str(access["vni"])] = {"vni": access["vni"], "type": "L2", "rd": access["rd"], "originatorIp": node["vtep"],
                                   "inKernel": "True", "importRTs": [access["rt"]], "exportRTs": [access["rt"]]}
        tenants[vrf] = {
            "l3": {"vni": vni, "type": "L3", "tenantVrf": vrf, "vlan": tenant["l3vlan"], "bridge": evpn["bridge"],
                   "localVtepIp": node["vtep"], "vxlanIntf": evpn["vxlan"], "sviIntf": tenant["l3svi"], "state": "Up",
                   "routerMac": node["rmac"], "l2Vnis": [access["vni"]]},
            "l2": {"vni": access["vni"], "type": "L2", "tenantVrf": vrf, "vlan": access["vlan"], "bridge": evpn["bridge"],
                   "vxlanInterface": evpn["vxlan"], "sviInterface": access["svi"], "vtepIp": node["vtep"]},
            "flood": [{"ip": m["nodes"][other]["vtep"], "flood": "HER"}
                      for other, row in tenant["access"].items() if other != leaf and row["vni"] == access["vni"]],
        }
    expected = {"counts": {"numVnis": 4, "numL2Vnis": 2, "numL3Vnis": 2},
                "bindings": bindings, "bgp": bgp, "tenants": tenants}

    def probe():
        table = session.vtysh(leaf, "show bgp l2vpn evpn vni json")
        counts = _fields(table, expected["counts"])
        if any(type(value) is not int for value in counts.values()):
            raise ValueError(f"invalid VNI counts {counts}")
        vrfs = _unique(session.vtysh(leaf, "show vrf vni json")["vrfs"], "vrf")
        observed = {
            "counts": counts,
            "bgp": {key: _fields(row, bgp[key]) if key in bgp else row for key, row in table.items() if key.isdigit()},
            "bindings": {key: _fields(row, bindings[key]) if key in bindings else row for key, row in vrfs.items()},
            "tenants": {},
        }
        for vrf, wanted in tenants.items():
            l2 = session.vtysh(leaf, f"show evpn vni {wanted['l2']['vni']} json")
            l3 = session.vtysh(leaf, f"show evpn vni {wanted['l3']['vni']} json")
            observed["tenants"][vrf] = {"l2": _fields(l2, wanted["l2"]), "l3": _fields(l3, wanted["l3"]),
                                        "flood": remote_vteps(l2)}
        return observed == expected, observed

    return session.check("tenants.vni", leaf, expected, probe)


def _ranges(rows: list[dict], *fields: str) -> list[dict]:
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
        if len(spans) != 1 or not 1 <= (span := spans.pop()) <= 3:
            raise ValueError(f"invalid four-VNI inventory range {row}")
        expanded.extend({key: row[key] + offset for key in fields} for offset in range(span + 1))
    return sorted(expanded, key=lambda row: tuple(row[key] for key in fields))


def _links(session: Session, leaf: str) -> dict:
    m = session.manifest
    node, evpn, tenancy = m["nodes"][leaf], m["evpn"], m["tenancy"]
    bridge, vxlan = evpn["bridge"], evpn["vxlan"]
    ports = _ports(m, leaf)
    mtu = min(ports[tenant["access"][leaf]["port"]] for tenant in tenancy["tenants"])
    anycast = tenancy["case"] == "stretched"
    devices = {name: {"kind": "veth", "master": None, "mtu": size, "up": True} for name, size in ports.items()}
    devices[bridge] = {"kind": "bridge", "master": None, "mac": node["rmac"], "mtu": mtu, "up": True,
                       "vlan_filtering": 1, "vlan_default_pvid": 0}
    devices[vxlan] = {"kind": "vxlan", "master": bridge, "mtu": mtu, "up": True, "local": node["vtep"],
                      "port": VXLAN_PORT, "learning": False, "external": True, "vnifilter": True,
                      "proxy": False, "remote": None, "group": None, "port_state": _bridge_port(True, anycast)}
    addresses, vlans, membership = {}, {}, {}
    for tenant in tenancy["tenants"]:
        access, vrf = tenant["access"][leaf], tenant["vrf"]
        devices[vrf] = {"kind": "vrf", "master": None, "table": tenant["table"], "up": True}
        devices[access["port"]].update(master=bridge, port_state=_bridge_port(False))
        svi = {"kind": "vlan", "link": bridge, "mac": node["rmac"], "mtu": mtu, "up": True, "master": vrf,
               "table": tenant["table"], "protocol": "802.1Q", "addrgenmode": "none"}
        devices[tenant["l3svi"]] = {**svi, "id": tenant["l3vlan"]}
        devices[access["svi"]] = {**svi, "id": access["vlan"], "mac": node["rmac"] if anycast else access["gateway_mac"]}
        addresses[tenant["l3svi"]] = []
        if anycast:
            devices[access["gw_if"]] = {"kind": "macvlan", "master": vrf, "link": access["svi"], "mac": access["gateway_mac"],
                                       "table": tenant["table"], "mtu": mtu, "up": True, "mode": "private", "addrgenmode": "none"}
            addresses[access["svi"]] = []
        addresses[access["gw_if"]] = [f"{access['gateway']}/{IPv4Network(access['subnet']).prefixlen}"]
        vlans.update({tenant["l3vlan"]: tenant["l3vni"], access["vlan"]: access["vni"]})
        membership[access["port"]] = [{"vlan": access["vlan"], "flags": ["Egress Untagged", "PVID"]}]
    membership.update({dev: [{"vlan": vid, "flags": []} for vid in sorted(vlans)] for dev in (bridge, vxlan)})
    expected = {"devices": devices, "addresses": addresses, "vlans": membership,
                "vnis": {vxlan: [{"vni": vni} for vni in sorted(vlans.values())]},
                "tunnels": {vxlan: [{"vlan": vid, "tunid": vlans[vid]} for vid in sorted(vlans)]}}

    def probe():
        links = _unique(session.iproute_json(leaf, "ip", "-d", "link", "show"), "ifname")
        addr = _unique(session.iproute_json(leaf, "ip", "addr", "show"), "ifname")
        observed = {
            "devices": {name: _device(row) for name, row in links.items() if name != "lo"},
            "addresses": {name: [f"{ip['local']}/{ip['prefixlen']}" for ip in addr[name]["addr_info"]] for name in addresses},
        }
        vlan_rows = _unique(session.iproute_json(leaf, "bridge", "vlan", "show"), "ifname")
        observed["vlans"] = {
            name: sorted(({**v, "flags": sorted(v.get("flags", []))} for v in row["vlans"]), key=lambda v: v["vlan"])
            for name, row in vlan_rows.items()
        }
        for field, command, keys in (("vnis", ("vni", "show"), ("vni",)),
                                     ("tunnels", ("vlan", "tunnelshow"), ("vlan", "tunid"))):
            rows = _unique(session.iproute_json(leaf, "bridge", *command), "ifname")
            observed[field] = {name: _ranges(row[field], *keys) for name, row in rows.items()}
        return observed == expected, observed

    return session.check("tenants.links", leaf, expected, probe)


def _isolation(session: Session, leaf: str, tenant: dict) -> dict:
    m = session.manifest
    access, vrf = tenant["access"][leaf], tenant["vrf"]
    target = m["nodes"][nodes(m, "spine")[0]]["router_id"]
    interfaces = ["all", "default", *_ports(m, leaf), vrf, tenant["l3svi"], *sorted({access["svi"], access["gw_if"]})]
    sysctls = {"net.ipv4.ip_forward": 1, **{f"net.ipv4.conf.{name}.rp_filter": 0 for name in interfaces}}
    if m["tenancy"]["case"] == "stretched":
        sysctls[f"net.ipv4.conf.{access['svi']}.arp_ignore"] = 1
    expected = {
        "sysctls": sysctls, "rules": VRF_RULES,
        "routes": [UNREACHABLE_DEFAULT,
                   {"dst": access["subnet"], "dev": access["gw_if"], "protocol": "kernel", "scope": "link",
                    "prefsrc": access["gateway"], "flags": []}],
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
        return observed == expected, observed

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
