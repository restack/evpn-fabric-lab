from __future__ import annotations

from collections.abc import Iterator
from ipaddress import ip_network
from typing import TYPE_CHECKING, Any, NamedTuple

from scripts import verify_irb_routes as irb
from scripts.verify_irb_routes import _counted, _evpn_table, _row, _sorted, vrf_fib, vrf_rib
from scripts.verify_overlay import INGRESS_REPLICATION, ZERO_MAC, _fdb, _path, reflected_paths
from scripts.verify_underlay import node_links, nodes
from scripts.verify_vrf import UNREACHABLE_DEFAULT

if TYPE_CHECKING:
    from scripts.verify import Session


def checks(session: Session) -> Iterator[dict]:
    """Verify route and forwarding state after host warmup."""
    manifest = session.manifest
    external = manifest["irb"]["external"] if manifest.get("convergence") else None
    if external:
        for node in nodes(manifest, "spine", "leaf"):
            yield irb._type5_routes(session, node)
            yield _external_paths(session, node)
    domains = list(_domains(manifest))
    for leaf in nodes(manifest, "leaf"):
        yield _imet(session, leaf, domains)
        yield _type2(session, leaf, domains)
        if not external:
            yield _type5(session, leaf)
        local = [domain for domain in domains if leaf in domain.access]
        yield _macs(session, leaf, local)
        yield _flood(session, leaf, local)
        if external and leaf == external["border"]:
            imports = irb._imports(manifest, leaf)
            yield irb._vrf_bgp(session, leaf, imports)
            yield _border_paths(session, leaf)
            for check in (irb._vrf_fib, irb._vrf_kernel, irb._neighbors, irb._l3_fdb):
                yield check(session, leaf, imports)
        else:
            for check in (vrf_bgp, _vrf_fib, _vrf_kernel, _neighbors, _rmac_fdb):
                yield check(session, leaf)


class BridgeDomain(NamedTuple):
    vrf: str
    access: dict[str, dict]
    routing: dict | None


def _domains(manifest: dict) -> Iterator[BridgeDomain]:
    tenancy = manifest["tenancy"]
    for tenant in tenancy["tenants"]:
        yield BridgeDomain(tenant["vrf"], tenant["access"], tenant if tenancy["case"] == "routed" else None)
    move = manifest.get("convergence")
    if move:
        access = {}
        for leaf, rd in move["rds"].items():
            segment = {"rd": rd, "vni": move["vni"], "vlan": move["vlan"], "rt": move["rt"]}
            if leaf != manifest["irb"]["external"]["border"]:
                link, = (link for link in node_links(manifest, leaf) if link.peer in ("hoste", "hostf"))
                segment.update(host=link.peer, port=link.interface)
            access[leaf] = segment
        yield BridgeDomain("default", access, None)


def _external_paths(session: Session, viewer: str) -> dict:
    manifest = session.manifest
    tenant = manifest["irb"]
    external = tenant["external"]
    border = external["border"]
    origin = manifest["nodes"][border]
    aspath = [{"type": "as-sequence", "list": [manifest["nodes"][external["ce"]]["asn"]]}]
    paths = [{**path, "rmacs": [origin["rmac"]], "aspath": aspath}
             for path in _paths(manifest, viewer, border, [tenant["l3rt"]])]
    wanted = [(irb._type5_prefix(external["approved"]), origin["l3rd"], str(tenant["l3vni"]), paths)]
    return irb._evpn_paths(session, "irb.type5-paths", viewer, 5, wanted)


def _paths(manifest: dict, viewer: str, origin: str, rts: list[str]) -> list[dict]:
    if manifest["nodes"][viewer]["role"] == "spine":
        node = manifest["nodes"][origin]
        return [{"peer": node["router_id"], "originator": None, "clusters": None,
                 "locPrf": manifest["evpn"]["local_preference"], "nexthop": node["vtep"],
                 "rts": sorted(rts), "valid": True}]
    if viewer != origin:
        return reflected_paths(manifest, origin, rts=rts)
    return [{"peer": "0.0.0.0", "originator": None, "clusters": None, "locPrf": None,
             "nexthop": manifest["nodes"][origin]["vtep"], "rts": sorted(rts), "valid": True}]


def _imet(session: Session, viewer: str, domains: list[BridgeDomain]) -> dict:
    manifest = session.manifest
    expected, labels = {}, {}
    for domain in domains:
        for leaf, segment in domain.access.items():
            vtep, rd = manifest["nodes"][leaf]["vtep"], segment["rd"]
            label = {"tunnelType": INGRESS_REPLICATION, "label": segment["vni"], "id": vtep}
            labels[rd] = {"pmsi": label}
            expected[rd] = {f"[3]:[0]:[32]:[{vtep}]": [
                {**path, "pmsi": label} for path in _paths(manifest, viewer, leaf, [segment["rt"]])
            ]}

    def probe() -> tuple[bool, Any]:
        observed = {
            rd: {prefix: _sorted({**_path(path, labels[rd]), "pmsi": {
                key: path["pmsi"][key] for key in ("tunnelType", "label", "id")
            }} for path in paths) for prefix, paths in entries.items()}
            for rd, entries in _evpn_table(session, viewer, 3).items()
        }
        return observed == expected, observed

    return session.check("tenants.type3", viewer, expected, probe)


def _type2(session: Session, viewer: str, domains: list[BridgeDomain]) -> dict:
    manifest = session.manifest
    expected = {}
    for domain in domains:
        for leaf, segment in domain.access.items():
            if "host" not in segment:
                continue
            host, origin = manifest["nodes"][segment["host"]], manifest["nodes"][leaf]
            prefix = f"[2]:[0]:[48]:[{host['mac']}]"
            variants = [(prefix, str(segment["vni"]), [segment["rt"]], [])]
            if domain.routing:
                tenant = domain.routing
                variants.append((f"{prefix}:[32]:[{host['ip']}]", f"{segment['vni']}/{tenant['l3vni']}",
                                 [segment["rt"], tenant["l3rt"]], [origin["rmac"]]))
            expected[segment["rd"]] = {
                key: _sorted({**path, "vni": vni, "rmacs": rmacs, "aspath": []}
                             for path in _paths(manifest, viewer, leaf, rts))
                for key, vni, rts, rmacs in variants
            }

    def probe() -> tuple[bool, Any]:
        observed = {
            rd: {prefix: _sorted({**_row(path, path["vni"]), "vni": path["vni"]} for path in paths)
                 for prefix, paths in entries.items()}
            for rd, entries in _evpn_table(session, viewer, 2).items()
        }
        return observed == expected, observed

    return session.check("tenants.type2", viewer, expected, probe)


def _type5(session: Session, leaf: str) -> dict:
    def probe() -> tuple[bool, Any]:
        observed = _evpn_table(session, leaf, 5)
        return observed == {}, observed

    return session.check("tenants.type5", leaf, {}, probe)


def _remote_fdb(manifest: dict, mac: str, vtep: str, vlan: int, vni: int) -> list[dict]:
    evpn = manifest["evpn"]
    return [
        {"mac": mac, "ifname": evpn["vxlan"], "vlan": vlan, "master": evpn["bridge"], "flags": ["extern_learn"]},
        {"mac": mac, "ifname": evpn["vxlan"], "dst": vtep, "src_vni": vni, "flags": ["self", "extern_learn"]},
    ]


def _macs(session: Session, viewer: str, domains: list[BridgeDomain]) -> dict:
    manifest = session.manifest
    expected = {}
    for domain in domains:
        segment = domain.access[viewer]
        zebra, fdb = {}, {}
        for leaf, access in domain.access.items():
            if "host" not in access:
                continue
            mac = manifest["nodes"][access["host"]]["mac"]
            entries = []
            if leaf == viewer:
                zebra[mac] = {"type": "local", "intf": segment["port"], "vlan": segment["vlan"], "isDuplicate": False}
                entries = [{"mac": mac, "ifname": segment["port"], "master": manifest["evpn"]["bridge"],
                            "vlan": segment["vlan"], "flags": []}]
            elif domain.routing is None:
                vtep = manifest["nodes"][leaf]["vtep"]
                zebra[mac] = {"type": "remote", "remoteVtep": vtep, "isDuplicate": False}
                entries = _remote_fdb(manifest, mac, vtep, segment["vlan"], segment["vni"])
            fdb[mac] = _fdb(entries, mac)
        expected[domain.vrf] = {"zebra": zebra, "fdb": fdb}

    def probe() -> tuple[bool, Any]:
        entries = session.iproute_json(viewer, "bridge", "fdb", "show")
        observed = {}
        for domain in domains:
            table = session.vtysh(viewer, f"show evpn mac vni {domain.access[viewer]['vni']} json")
            _counted(table, {"numMacs": len(table["macs"])}, "EVPN MAC table")
            zebra = {}
            for mac, row in table["macs"].items():
                if row["isDuplicate"] is not False:
                    raise ValueError(f"MAC {mac} requires isDuplicate false, got {row['isDuplicate']!r}")
                fields = ("intf", "vlan") if row["type"] == "local" else ("remoteVtep",)
                zebra[mac] = {key: row[key] for key in ("type", "isDuplicate", *fields)}
            observed[domain.vrf] = {"zebra": zebra, "fdb": {
                mac: _fdb(entries, mac) for mac in expected[domain.vrf]["fdb"]
            }}
        return observed == expected, observed

    return session.check("tenants.macs", viewer, expected, probe)


def _flood(session: Session, viewer: str, domains: list[BridgeDomain]) -> dict:
    manifest = session.manifest
    entries = [
        {"mac": ZERO_MAC, "ifname": manifest["evpn"]["vxlan"], "dst": manifest["nodes"][leaf]["vtep"],
         "src_vni": domain.access[viewer]["vni"], "flags": ["self"]}
        for domain in domains if domain.routing is None
        for leaf in domain.access if leaf != viewer
    ]
    expected = _fdb(entries, ZERO_MAC)

    def probe() -> tuple[bool, Any]:
        observed = _fdb(session.iproute_json(viewer, "bridge", "fdb", "show"), ZERO_MAC)
        return observed == expected, observed

    return session.check("tenants.flood", viewer, expected, probe)


def _imports(manifest: dict, viewer: str, tenant: dict) -> dict[str, str]:
    if manifest["tenancy"]["case"] == "stretched":
        return {}
    imports = {f"{manifest['nodes'][access['host']]['ip']}/32": leaf
               for leaf, access in tenant["access"].items() if leaf != viewer}
    if manifest.get("convergence") and tenant["vrf"] == manifest["irb"]["vrf"]:
        external = manifest["irb"]["external"]
        if viewer != external["border"]:
            imports[external["approved"]] = external["border"]
    return imports


def _expected_imports(manifest: dict, viewer: str, tenant: dict) -> dict:
    rib, details = {}, {}
    for prefix, origin in _imports(manifest, viewer, tenant).items():
        if origin in tenant["access"]:
            segment = tenant["access"][origin]
            rd, vni = segment["rd"], f"{segment['vni']}/{tenant['l3vni']}"
            path_string, aspath = "", []
        else:
            rd, vni = manifest["nodes"][origin]["l3rd"], str(tenant["l3vni"])
            asn = manifest["nodes"][manifest["irb"]["external"]["ce"]]["asn"]
            path_string, aspath = str(asn), [{"type": "as-sequence", "list": [asn]}]
        paths = reflected_paths(manifest, origin, rts=[])
        rib[prefix] = _sorted({"peer": path["peer"], "nexthops": [path["nexthop"]], "path": path_string, "valid": True}
                              for path in paths)
        details[prefix] = _sorted({
            **{key: path[key] for key in ("peer", "originator", "clusters", "locPrf", "valid")},
            "importedFrom": rd, "vni": vni,
            "nexthops": [{"ip": path["nexthop"], "accessible": True}], "aspath": aspath,
        } for path in paths)
    return {"rib": rib, "paths": details}


def imported_paths(reply: dict) -> list[dict]:
    """Read every imported path, including foreign paths that did not win bestpath."""
    paths = reply["paths"]
    if not isinstance(paths, list) or not all(isinstance(path, dict) for path in paths):
        raise ValueError("VRF prefix paths must be a list of objects")
    _counted(reply, {"pathCount": len(paths)}, "VRF prefix")
    observed = []
    for path in paths:
        hops = path["nexthops"]
        if (not isinstance(path["valid"], bool) or not isinstance(hops, list)
                or not all(isinstance(hop["accessible"], bool) for hop in hops)):
            raise ValueError("VRF path requires boolean valid and accessible flags")
        observed.append({
            "importedFrom": path["importedFrom"], "vni": path["vni"], "peer": path["peer"]["peerId"],
            "nexthops": [{"ip": hop["ip"], "accessible": hop["accessible"]} for hop in hops],
            "originator": path["originatorId"], "clusters": path["clusterList"]["list"],
            "locPrf": path["locPrf"], "valid": path["valid"], "aspath": path["aspath"]["segments"],
        })
    return _sorted(observed)


def _prefix_paths(session: Session, leaf: str, vrf: str, prefixes: dict) -> dict:
    details = {}
    for prefix in prefixes:
        reply = session.vtysh(leaf, f"show bgp vrf {vrf} ipv4 unicast {ip_network(prefix)} json")
        if reply["prefix"] != prefix:
            raise ValueError(f"VRF prefix response is for {reply['prefix']!r}, not {prefix!r}")
        details[prefix] = imported_paths(reply)
    return details


def _border_paths(session: Session, border: str) -> dict:
    manifest = session.manifest
    vrf = manifest["irb"]["vrf"]
    tenant, = (t for t in manifest["tenancy"]["tenants"] if t["vrf"] == vrf)
    expected = _expected_imports(manifest, border, tenant)["paths"]

    def probe() -> tuple[bool, Any]:
        observed = _prefix_paths(session, border, vrf, expected)
        return observed == expected, observed

    return session.check("irb.vrf-paths", border, expected, probe)


def vrf_imports(session: Session, leaf: str, tenant: dict) -> tuple[bool, dict]:
    vrf = tenant["vrf"]
    rib = vrf_rib(session, leaf, vrf)
    observed = {"rib": rib, "paths": _prefix_paths(session, leaf, vrf, rib)}
    return observed == _expected_imports(session.manifest, leaf, tenant), observed


def vrf_bgp(session: Session, leaf: str) -> dict:
    tenants = session.manifest["tenancy"]["tenants"]
    expected = {tenant["vrf"]: _expected_imports(session.manifest, leaf, tenant) for tenant in tenants}

    def probe() -> tuple[bool, Any]:
        observed = {tenant["vrf"]: vrf_imports(session, leaf, tenant)[1] for tenant in tenants}
        return observed == expected, observed

    return session.check("tenants.vrf-bgp", leaf, expected, probe)


def _vrf_fib(session: Session, leaf: str) -> dict:
    manifest = session.manifest
    tenants = manifest["tenancy"]["tenants"]
    expected = {tenant["vrf"]: {
        prefix: [{"protocol": "bgp", "selected": True, "installed": True, "table": tenant["table"],
                  "nexthops": [{"ip": manifest["nodes"][origin]["vtep"], "interface": tenant["l3svi"], "onLink": True}]}]
        for prefix, origin in _imports(manifest, leaf, tenant).items()
    } for tenant in tenants}

    def probe() -> tuple[bool, Any]:
        observed = {tenant["vrf"]: vrf_fib(session, leaf, tenant) for tenant in tenants}
        return observed == expected, observed

    return session.check("tenants.vrf-fib", leaf, expected, probe)


def _vrf_kernel(session: Session, leaf: str) -> dict:
    manifest = session.manifest
    tenants = manifest["tenancy"]["tenants"]
    expected = {tenant["vrf"]: {
        prefix: [{"gateway": manifest["nodes"][origin]["vtep"], "dev": tenant["l3svi"],
                  "protocol": "bgp", "flags": ["onlink"]}]
        for prefix, origin in _imports(manifest, leaf, tenant).items()
    } for tenant in tenants}

    def probe() -> tuple[bool, Any]:
        observed = {}
        for tenant in tenants:
            found: dict[str, list[dict]] = {}
            routes = session.iproute_json(leaf, "ip", "route", "show", "vrf", tenant["vrf"])
            if manifest.get("convergence"):
                defaults = [row for row in routes if row["dst"] == "default"]
                if defaults != [UNREACHABLE_DEFAULT]:
                    raise ValueError(f"Expected only the unreachable default in {tenant['vrf']}, got {defaults}")
            for row in routes:
                if row["dst"] != "default" and row.get("protocol") != "kernel":
                    found.setdefault(str(ip_network(row["dst"])), []).append({
                        **{key: row.get(key) for key in ("gateway", "dev", "protocol")}, "flags": sorted(row["flags"]),
                    })
            observed[tenant["vrf"]] = found
        return observed == expected, observed

    return session.check("tenants.vrf-kernel", leaf, expected, probe)


def _neighbors(session: Session, leaf: str) -> dict:
    manifest = session.manifest
    tenants = manifest["tenancy"]["tenants"]
    expected = {tenant["vrf"]: _sorted({
        "dst": manifest["nodes"][origin]["vtep"], "lladdr": manifest["nodes"][origin]["rmac"],
        "state": ["NOARP"], "extern_learn": True, "protocol": "zebra",
    } for origin in set(_imports(manifest, leaf, tenant).values())) for tenant in tenants}

    def probe() -> tuple[bool, Any]:
        observed = {tenant["vrf"]: _sorted({
            "dst": row["dst"], "lladdr": row.get("lladdr"), "state": row["state"],
            "extern_learn": row.get("extern_learn", False) is None, "protocol": row.get("protocol"),
        } for row in session.iproute_json(leaf, "ip", "neigh", "show", "vrf", tenant["vrf"])
            if row.get("dev") == tenant["l3svi"]) for tenant in tenants}
        return observed == expected, observed

    return session.check("tenants.rmac-neighbors", leaf, expected, probe)


def _rmac_fdb(session: Session, leaf: str) -> dict:
    manifest = session.manifest
    tenants = manifest["tenancy"]["tenants"]
    expected = {}
    for tenant in tenants:
        rows = {}
        for origin in set(_imports(manifest, leaf, tenant).values()):
            node = manifest["nodes"][origin]
            rows[node["rmac"]] = _fdb(_remote_fdb(manifest, node["rmac"], node["vtep"],
                                                tenant["l3vlan"], tenant["l3vni"]), node["rmac"])
        expected[tenant["vrf"]] = rows

    def probe() -> tuple[bool, Any]:
        entries = session.iproute_json(leaf, "bridge", "fdb", "show")
        observed = {}
        for tenant in tenants:
            rows = [row for row in entries if row.get("ifname") == manifest["evpn"]["vxlan"]
                    and (row.get("src_vni") == tenant["l3vni"]
                         or (row.get("vlan") == tenant["l3vlan"] and row.get("state") != "permanent"))]
            observed[tenant["vrf"]] = {mac: _fdb(rows, mac) for mac in sorted({row["mac"] for row in rows})}
        return observed == expected, observed

    return session.check("tenants.rmac-fdb", leaf, expected, probe)
