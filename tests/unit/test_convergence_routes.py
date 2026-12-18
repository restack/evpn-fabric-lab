import copy

import pytest

from scripts.verify import Session
from scripts.verify_tenants_routes import checks
from tests.unit import test_verify_irb_routes as irb
from tests.unit import test_verify_tenants_routes as tenants
from tests.unit.test_verify_overlay import FakeRun

LEAVES = ("leaf1", "leaf2", "border1")
APPROVED = "203.0.113.0/24"
TYPE3 = tenants.command("show bgp l2vpn evpn route detail type 3 json")
DETAIL = tenants.command(f"show bgp vrf tenant-a ipv4 unicast {APPROVED} json")
MACS = tenants.command("show evpn mac vni 10210 json")


def fabric():
    m = copy.deepcopy(irb.EXTERNAL)
    routed = tenants.manifest()
    m.update(lab="07-failure-convergence", evpn=routed["evpn"], tenancy=routed["tenancy"])
    m["nodes"].update({name: routed["nodes"][name] for name in ("hostc", "hostd")})
    m["convergence"] = {"vlan": 210, "vni": 10210, "rt": "65530:10210",
                        "rds": {leaf: m["nodes"][leaf]["router_id"] + ":10210" for leaf in LEAVES}}
    for leaf, host, suffix in (("leaf1", "hoste", "11"), ("leaf2", "hostf", "12")):
        m["nodes"][host] = {"role": "host", "mac": "02:00:00:00:07:" + suffix, "ip": "192.168.30." + suffix}
        m["links"].append({"a": leaf, "a_if": "eth7", "b": host, "b_if": "eth1"})
    m["links"].append({"a": "border1", "a_if": "eth4", "b": "hostf", "b_if": "eth2"})
    return m


def layer2(m, replies, viewer):
    macs, fdb, imet = {}, [], []
    routes = []
    for tenant in m["tenancy"]["tenants"]:
        for leaf, access in tenant["access"].items():
            host, node = m["nodes"][access["host"]], m["nodes"][leaf]
            prefix = f"[2]:[0]:[48]:[{host['mac']}]"
            rt = "RT:" + access["rt"]
            routes.append((leaf, access["rd"], prefix, str(access["vni"]), [rt], ()))
            routes.append((leaf, access["rd"], f"{prefix}:[32]:[{host['ip']}]", f"{access['vni']}/{tenant['l3vni']}",
                           [rt, "RT:" + tenant["l3rt"], "Rmac:" + node["rmac"]], ()))
            imet.append((leaf, access["rd"], f"[3]:[0]:[32]:[{node['vtep']}]", str(access["vni"]), [rt], ()))
    for leaf in LEAVES:
        rd, ip = m["convergence"]["rds"][leaf], m["nodes"][leaf]["vtep"]
        imet.append((leaf, rd, f"[3]:[0]:[32]:[{ip}]", "10210", ["RT:65530:10210"], ()))
        if leaf != viewer:
            fdb.append({"mac": "00:00:00:00:00:00", "ifname": "vx0", "dst": ip, "src_vni": 10210,
                        "flags": ["self"], "state": "permanent"})
        if leaf == "border1":
            continue
        mac = m["nodes"]["hoste" if leaf == "leaf1" else "hostf"]["mac"]
        routes.append((leaf, rd, f"[2]:[0]:[48]:[{mac}]", "10210", ["RT:65530:10210"], ()))
        if leaf == viewer:
            macs[mac] = {"type": "local", "intf": "eth7", "vlan": 210, "isDuplicate": False}
            fdb.append({"mac": mac, "ifname": "eth7", "vlan": 210, "master": "br0", "flags": []})
        else:
            macs[mac] = {"type": "remote", "remoteVtep": ip, "isDuplicate": False}
            fdb.extend([{"mac": mac, "ifname": "vx0", "vlan": 210, "master": "br0", "flags": ["extern_learn"]},
                        {"mac": mac, "ifname": "vx0", "dst": ip, "src_vni": 10210, "flags": ["self", "extern_learn"]}])
    replies[viewer, irb.FDB].extend(fdb)
    replies[viewer, MACS] = {"macs": macs, "numMacs": 2}
    replies[viewer, irb.TYPE2] = irb.evpn_table(m, viewer, routes)
    table = irb.evpn_table(m, viewer, imet)
    for leaf, rd, prefix, vni, *_ in imet:
        for group in table[rd][prefix]["paths"]:
            group[0]["pmsi"] = {"tunnelType": "Ingress Replication", "label": int(vni), "id": m["nodes"][leaf]["vtep"]}
    replies[viewer, TYPE3] = table


@pytest.fixture
def pilot(tmp_path):
    m = fabric()
    replies = tenants.vrf_responses(m, tenants.overlay_responses(m))
    for viewer in (*LEAVES, "spine1", "spine2"):
        replies[viewer, irb.TYPE5] = irb.evpn_table(m, viewer, irb.type5_routes(m))
    for viewer in LEAVES:
        state = irb.tenant(m, viewer, irb.IMPORTS["external"][viewer])
        for cmd, reply in state.items():
            if cmd == irb.FDB and viewer != "border1":
                replies[viewer, cmd].extend(row for row in reply if row["mac"] == "02:00:00:00:04:03")
            else:
                replies[viewer, cmd] = reply
        if viewer != "border1":
            replies[viewer, (*irb.KERNEL[:-1], "tenant-b")].insert(0, state[irb.KERNEL][0])
        layer2(m, replies, viewer)
    for leaf, prefix in (("leaf1", "192.168.20.12/32"), ("leaf2", "192.168.10.11/32")):
        cmd = tenants.command(f"show bgp vrf tenant-a ipv4 unicast {prefix} json")
        replies["border1", cmd] = copy.deepcopy(replies[leaf, cmd])
        detail = copy.deepcopy(replies[leaf, cmd])
        detail["prefix"] = APPROVED
        for path in detail["paths"]:
            path.update(importedFrom="10.255.0.13:50001", vni="50001", originatorId="10.255.0.13",
                        nexthops=[{"ip": "10.254.0.13", "accessible": True}],
                        aspath={"segments": [{"type": "as-sequence", "list": [65201]}]})
        replies[leaf, DETAIL] = detail
    return FakeRun(tmp_path, replies, m)


def failures(run):
    return [(row["node"], row["id"]) for row in checks(Session(run, 0)) if not row["passed"]]


def test_converged_routes_and_filtered_border(pilot):
    rows = list(checks(Session(pilot, 0)))
    assert all(row["passed"] and row["evidence"] for row in rows), [row for row in rows if not row["passed"]]
    assert len({(r["node"], r["id"]) for r in rows}) == len(rows)
    imports = next(row["observed"] for row in rows if (row["node"], row["id"]) == ("leaf1", "tenants.vrf-bgp"))
    assert set(imports["tenant-a"]["paths"]) == {"192.168.20.12/32", APPROVED}
    assert set(imports["tenant-b"]["paths"]) == {"192.168.20.12/32"}


@pytest.mark.parametrize("field,value", [
    ("importedFrom", "10.255.0.12:50001"), ("vni", "50002"), ("aspath", {"segments": []}),
    ("originatorId", "10.255.0.12"), ("nexthops", [{"ip": "10.254.0.12", "accessible": True}]),
])
def test_nonbest_external_import_provenance(pilot, field, value):
    pilot.responses["leaf1", DETAIL]["paths"][1][field] = value
    assert failures(pilot) == [("leaf1", "tenants.vrf-bgp")]


def test_approved_route_cannot_leak_to_second_vrf(pilot):
    replies = pilot.responses
    table = replies["leaf2", tenants.command("show bgp vrf tenant-b ipv4 unicast json")]
    table["routes"][APPROVED] = replies["leaf2", irb.BGP_VRF]["routes"][APPROVED]
    irb.recount(table)
    replies["leaf2", tenants.command(f"show bgp vrf tenant-b ipv4 unicast {APPROVED} json")] = replies["leaf2", DETAIL]
    assert failures(pilot) == [("leaf2", "tenants.vrf-bgp")]


def test_border_rejects_wrong_tenant_for_overlapping_ip(pilot):
    cmd = tenants.command("show bgp vrf tenant-a ipv4 unicast 192.168.20.12/32 json")
    pilot.responses["border1", cmd]["paths"][1]["importedFrom"] = "10.255.0.12:10120"
    assert failures(pilot) == [("border1", "irb.vrf-paths")]


@pytest.mark.parametrize("check", ["vrf-fib", "vrf-kernel", "rmac-neighbors", "rmac-fdb"])
@pytest.mark.parametrize("leaf", ["leaf1", "border1"])
def test_external_and_return_forwarding(pilot, leaf, check):
    replies = pilot.responses
    hop = "10.254.0.13" if leaf == "leaf1" else "10.254.0.11"
    if check == "vrf-fib":
        replies[leaf, irb.FIB][APPROVED][0]["nexthops"][0]["interfaceName"] = "vlan4002"
    elif check == "vrf-kernel":
        next(r for r in replies[leaf, irb.KERNEL] if r["dst"] == APPROVED)["gateway"] = "10.254.0.12"
    elif check == "rmac-neighbors":
        next(r for r in replies[leaf, irb.NEIGH] if r["dst"] == hop)["lladdr"] = "02:00:00:00:04:02"
    else:
        next(r for r in replies[leaf, irb.FDB] if r.get("dst") == hop and r["src_vni"] == 50001)["src_vni"] = 50002
    assert failures(pilot) == [(leaf, ("tenants." if leaf == "leaf1" else "irb.") + check)]


@pytest.mark.parametrize("viewer", [*LEAVES, "spine1", "spine2"])
def test_type5_only_from_border_with_ce_path(pilot, viewer):
    table = pilot.responses[viewer, irb.TYPE5]
    table["10.255.0.13:50001"][irb.APPROVED]["paths"][0][0]["aspath"]["segments"] = []
    assert failures(pilot) == [(viewer, "irb.type5-paths")]


@pytest.mark.parametrize("fault", ["type2", "type3", "flood", "macs", "fdb"])
def test_border_requires_move_segment(pilot, fault):
    replies = pilot.responses
    if fault == "type2":
        table = replies["border1", irb.TYPE2]["10.255.0.12:10210"]
        table["[2]:[0]:[48]:[02:00:00:00:07:12]"]["paths"][1][0]["vni"] = "10211"
    elif fault == "type3":
        table = replies["border1", TYPE3]["10.255.0.13:10210"]
        table["[3]:[0]:[32]:[10.254.0.13]"]["paths"][0][0]["pmsi"]["label"] = 10211
    elif fault == "macs":
        replies["border1", MACS]["macs"]["02:00:00:00:07:12"]["remoteVtep"] = "10.254.0.11"
    else:
        mac = "00:00:00:00:00:00" if fault == "flood" else "02:00:00:00:07:11"
        next(r for r in replies["border1", irb.FDB] if r["mac"] == mac and "dst" in r)["src_vni"] = 10211
    assert failures(pilot) == [("border1", "tenants." + ("macs" if fault == "fdb" else fault))]


def test_rejected_prefix_must_not_reach_spines(pilot):
    irb.type5_extra(pilot.responses, "spine2")
    assert failures(pilot) == [("spine2", "irb.type5-routes")]


def test_border_must_learn_approved_prefix_directly_from_ce(pilot):
    pilot.responses["border1", irb.BGP_VRF]["routes"][APPROVED][0]["peerId"] = "10.255.0.1"
    assert failures(pilot) == [("border1", "irb.vrf-bgp")]


def test_tenant_b_has_no_border_forwarding(pilot):
    replies = pilot.responses
    table = replies["leaf1", tenants.command("show ip route vrf tenant-b json")]
    table[APPROVED] = copy.deepcopy(replies["leaf1", irb.FIB][APPROVED])
    table[APPROVED][0]["table"] = 1002
    table[APPROVED][0]["nexthops"][0]["interfaceName"] = "vlan4002"
    kernel = next(row for row in replies["leaf1", irb.KERNEL] if row["dst"] == APPROVED)
    replies["leaf1", (*irb.KERNEL[:-1], "tenant-b")].append({**kernel, "dev": "vlan4002"})
    neighbor = next(row for row in replies["leaf1", irb.NEIGH] if row["dst"] == "10.254.0.13")
    replies["leaf1", (*irb.NEIGH[:-1], "tenant-b")].append({**neighbor, "dev": "vlan4002"})
    fdb = replies["leaf1", irb.FDB]
    border = next(row for row in fdb if row.get("dst") == "10.254.0.13" and row["src_vni"] == 50001)
    fdb.append({**border, "src_vni": 50002})
    assert set(failures(pilot)) == {
        ("leaf1", "tenants.vrf-fib"), ("leaf1", "tenants.vrf-kernel"),
        ("leaf1", "tenants.rmac-neighbors"), ("leaf1", "tenants.rmac-fdb"),
    }


@pytest.mark.parametrize("vrf", ["tenant-a", "tenant-b"])
def test_each_kernel_table_needs_unreachable_default(pilot, vrf):
    table = pilot.responses["leaf1", (*irb.KERNEL[:-1], vrf)]
    table.append({"dst": "default", "protocol": "bgp", "gateway": "10.254.0.13", "flags": ["onlink"]})
    assert failures(pilot) == [("leaf1", "tenants.vrf-kernel")]


def test_returned_host_must_not_retain_tunnel_to_border(pilot):
    pilot.responses["leaf2", irb.FDB].append({
        "mac": "02:00:00:00:07:12", "ifname": "vx0", "dst": "10.254.0.13",
        "src_vni": 10210, "flags": ["self", "extern_learn"], "state": "",
    })
    assert failures(pilot) == [("leaf2", "tenants.macs")]
