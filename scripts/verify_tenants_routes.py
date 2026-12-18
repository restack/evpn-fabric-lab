from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from scripts.verify_irb_routes import _counted, _evpn_table, _row, _sorted
from scripts.verify_overlay import INGRESS_REPLICATION, ZERO_MAC, _fdb, _path, reflected_paths
from scripts.verify_underlay import nodes

if TYPE_CHECKING:
    from scripts.verify import Session


def checks(session: Session) -> Iterator[dict]:
    """Verify tenant routes after all hosts have pinged their local gateways."""
    for leaf in nodes(session.manifest, "leaf"):
        for check in (_imet, _type2, _type5, _macs, _flood):
            yield check(session, leaf)


def _paths(manifest: dict, viewer: str, origin: str, rts: list[str]) -> list[dict]:
    if viewer != origin:
        return reflected_paths(manifest, origin, rts=rts)
    return [{"peer": "0.0.0.0", "originator": None, "clusters": None, "locPrf": None,
             "nexthop": manifest["nodes"][origin]["vtep"], "rts": sorted(rts), "valid": True}]


def _imet(session: Session, viewer: str) -> dict:
    manifest = session.manifest
    expected, labels = {}, {}
    for tenant in manifest["tenancy"]["tenants"]:
        for leaf, segment in tenant["access"].items():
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


def _type2(session: Session, viewer: str) -> dict:
    manifest = session.manifest
    expected = {}
    for tenant in manifest["tenancy"]["tenants"]:
        for leaf, segment in tenant["access"].items():
            host, origin = manifest["nodes"][segment["host"]], manifest["nodes"][leaf]
            prefix = f"[2]:[0]:[48]:[{host['mac']}]"
            variants = [(prefix, str(segment["vni"]), [segment["rt"]], [])]
            if manifest["tenancy"]["case"] == "routed":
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


def _macs(session: Session, viewer: str) -> dict:
    manifest = session.manifest
    expected = {}
    for tenant in manifest["tenancy"]["tenants"]:
        segment = tenant["access"][viewer]
        zebra, fdb = {}, {}
        for leaf, access in tenant["access"].items():
            mac = manifest["nodes"][access["host"]]["mac"]
            entries = []
            if leaf == viewer:
                zebra[mac] = {"type": "local", "intf": segment["port"], "vlan": segment["vlan"], "isDuplicate": False}
                entries = [{"mac": mac, "ifname": segment["port"], "master": manifest["evpn"]["bridge"],
                            "vlan": segment["vlan"], "flags": []}]
            elif manifest["tenancy"]["case"] == "stretched":
                vtep = manifest["nodes"][leaf]["vtep"]
                zebra[mac] = {"type": "remote", "remoteVtep": vtep, "isDuplicate": False}
                entries = _remote_fdb(manifest, mac, vtep, segment["vlan"], segment["vni"])
            fdb[mac] = _fdb(entries, mac)
        expected[tenant["vrf"]] = {"zebra": zebra, "fdb": fdb}

    def probe() -> tuple[bool, Any]:
        entries = session.iproute_json(viewer, "bridge", "fdb", "show")
        observed = {}
        for tenant in manifest["tenancy"]["tenants"]:
            table = session.vtysh(viewer, f"show evpn mac vni {tenant['access'][viewer]['vni']} json")
            _counted(table, {"numMacs": len(table["macs"])}, "EVPN MAC table")
            zebra = {}
            for mac, row in table["macs"].items():
                fields = ("intf", "vlan") if row["type"] == "local" else ("remoteVtep",)
                zebra[mac] = {key: row[key] for key in ("type", "isDuplicate", *fields)}
            observed[tenant["vrf"]] = {"zebra": zebra, "fdb": {
                mac: _fdb(entries, mac) for mac in expected[tenant["vrf"]]["fdb"]
            }}
        return observed == expected, observed

    return session.check("tenants.macs", viewer, expected, probe)


def _flood(session: Session, viewer: str) -> dict:
    manifest = session.manifest
    entries = []
    if manifest["tenancy"]["case"] == "stretched":
        for tenant in manifest["tenancy"]["tenants"]:
            for leaf in tenant["access"]:
                if leaf != viewer:
                    entries.append({"mac": ZERO_MAC, "ifname": manifest["evpn"]["vxlan"],
                                    "dst": manifest["nodes"][leaf]["vtep"],
                                    "src_vni": tenant["access"][viewer]["vni"], "flags": ["self"]})
    expected = _fdb(entries, ZERO_MAC)

    def probe() -> tuple[bool, Any]:
        observed = _fdb(session.iproute_json(viewer, "bridge", "fdb", "show"), ZERO_MAC)
        return observed == expected, observed

    return session.check("tenants.flood", viewer, expected, probe)
