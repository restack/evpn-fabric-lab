from __future__ import annotations

from scripts.fault_wire import edge
from scripts.render_irb import VRF
from scripts.runtime import LABS

LEAVES = ("leaf1", "leaf2")
HOSTS = (("hosta", "hostb"), ("hostc", "hostd"))


def pair(manifest: dict) -> tuple[dict, dict]:
    try:
        case = LABS[manifest["lab"]].tenant_case
        tenancy = manifest["tenancy"]
        if not case or manifest["overlay"] != "ibgp" or tenancy["case"] != case:
            raise ValueError("Lab 05 needs the matching tenancy case and iBGP overlay")
        a, b = tenancy["tenants"]
        if (a["pattern"], b["pattern"]) != ("aa", "cc"):
            raise ValueError("Lab 05 needs patterns aa for A and cc for C")
        for key in ("vrf", "table", "l3vni", "l3vlan"):
            if a[key] == b[key]:
                raise ValueError(f"both tenants use {key} {a[key]}")
        _attachments(manifest, a, b)
        _segments(manifest, a, b, case == "stretched")
        return a, b
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"invalid Lab 05 manifest: {exc}") from exc


def _attachments(m: dict, a: dict, b: dict) -> None:
    roles = {node: info["role"] for node, info in m["nodes"].items()}
    expected = {"spine1": "spine", "spine2": "spine", "leaf1": "leaf", "leaf2": "leaf"}
    expected.update({host: "host" for names in HOSTS for host in names})
    if LABS[m["lab"]].ai:
        expected["backend"] = "host"
    if LABS[m["lab"]].convergence:
        expected.update(border1="leaf", ce1="ce", hoste="host", hostf="host")
        if roles != expected:
            raise ValueError("Lab 07 needs its border, CE and both mobility hosts")
    if roles != expected:
        raise ValueError("Lab 05 needs two spines, two leaves and four hosts")
    if len({m["nodes"][h]["mac"] for names in HOSTS for h in names}) != 4:
        raise ValueError("Lab 05 needs four distinct host MACs")
    for tenant, names in zip((a, b), HOSTS):
        if set(tenant["access"]) != set(LEAVES):
            raise ValueError(f"{tenant['vrf']} needs one attachment per leaf")
        for leaf, host in zip(LEAVES, names):
            row = tenant["access"][leaf]
            actual = edge(m, host)
            if (row["host"], leaf, row["port"], row["host_if"]) != (host, actual.leaf, actual.access, actual.host_if):
                raise ValueError(f"{tenant['vrf']} attachment for {host} differs from its link on {leaf}")
    for leaf in LEAVES:
        x, y = a["access"][leaf], b["access"][leaf]
        if x["port"] == y["port"] or x["gateway_mac"] == y["gateway_mac"]:
            raise ValueError(f"{leaf} needs a distinct access port and gateway MAC per tenant")
        if (m["nodes"][x["host"]]["ip"] != m["nodes"][y["host"]]["ip"]
                or x["subnet"] != y["subnet"] or x["gateway"] != y["gateway"]):
            raise ValueError(f"{leaf} needs overlapping host and gateway addresses")


def _segments(m: dict, a: dict, b: dict, stretched: bool) -> None:
    asn = m["evpn"]["asn"]
    vlans, vnis = set(), set()
    for tenant in (a, b):
        if not VRF.fullmatch(tenant["vrf"]) or tenant["vrf"] in ("default", "all"):
            raise ValueError(f"invalid tenant VRF {tenant['vrf']!r}")
        if tenant["l3svi"] != f"vlan{tenant['l3vlan']}":
            raise ValueError(f"wrong L3 SVI for {tenant['vrf']}")
        l3 = tenant["l3vni"]
        vlans.add(tenant["l3vlan"])
        vnis.add(l3)
        for leaf, row in tenant["access"].items():
            origin, l2 = m["nodes"][leaf]["router_id"], row["vni"]
            svi = f"vlan{row['vlan']}"
            if row["svi"] != svi or row["gw_if"] != (f"gw{row['vlan']}" if stretched else svi):
                raise ValueError(f"{tenant['vrf']} has the wrong gateway interface on {leaf}")
            vlans.add(row["vlan"])
            vnis.add(l2)
            if (row["rd"], tenant["l3rds"][leaf]) != (f"{origin}:{l2}", f"{origin}:{l3}"):
                raise ValueError(f"{tenant['vrf']} has inconsistent RDs on {leaf}")
            if (row["rt"], tenant["l3rt"]) != (f"{asn}:{l2}", f"{asn}:{l3}"):
                raise ValueError(f"{tenant['vrf']} has inconsistent RTs on {leaf}")
        near, far = (tenant["access"][leaf] for leaf in LEAVES)
        for key in ("vlan", "vni", "gateway_mac", "subnet"):
            if (near[key] == far[key]) != stretched:
                raise ValueError(f"{tenant['vrf']} {key} must match across leaves only in the stretched case")
    expected = 4 if stretched else 6
    if len(vlans) != expected or len(vnis) != expected:
        raise ValueError(f"Lab 05 needs {expected} distinct VLANs and VNIs")
