import pytest

from scripts import verify_tenants_links
from scripts.verify import Session
from tests.unit.test_verify_tenants_links import Tenants
from tests.unit.test_verify_vrf import BGP, L3, LINKS, LOOKUP, ROUTES, Leaf

MOVE = "show evpn vni 10210 json"
FDB = "bridge -j fdb show"
VLANS = "bridge -j vlan show"
ADDR = "ip -j addr show"


def interface(rows, name):
    return next(row for row in rows if row["ifname"] == name)


def border(path):
    run = Leaf(path)
    m, r = run.manifest, run.replies
    m["nodes"]["border1"] = m["nodes"].pop("leaf1")
    m["nodes"]["ce1"] = {"role": "ce"}
    m["tenancy"] = Tenants(path).manifest["tenancy"]
    m["irb"]["external"] = {"border": "border1", "ce": "ce1", "border_mac": "02:00:00:00:04:04"}
    for link in m["links"][:2]:
        link["b"] = "border1"
    m["links"][-1].update(a="border1", a_if="eth7", b="ce1", a_ip="10.1.0.0", b_ip="10.1.0.1")
    r[BGP].pop("10010")
    r[BGP].update(numVnis=1, numL2Vnis=0)
    r[L3]["l2Vnis"] = []
    r[LINKS].remove(interface(r[LINKS], "vlan10"))
    interface(r[LINKS], "eth3").update(
        ifname="eth7", master="tenant-a", address="02:00:00:00:04:04",
        linkinfo={"info_kind": "veth", "info_slave_kind": "vrf", "info_slave_data": {"table": 1001}},
    )
    interface(r[ADDR], "vlan10").update(ifname="eth7", addr_info=[
        {"family": "inet", "local": "10.1.0.0", "prefixlen": 31},
        {"family": "inet6", "local": "fe80::1", "prefixlen": 64},
    ])
    r[ROUTES][1].update(dst="10.1.0.0/31", dev="eth7", prefsrc="10.1.0.0")
    r[VLANS] = [{"ifname": dev, "vlans": [{"vlan": 4001}]} for dev in ("br0", "vx0")]
    r["bridge -j vni show"][0]["vnis"] = [{"vni": 50001}]
    r["bridge -j vlan tunnelshow"][0]["tunnels"] = [{"vlan": 4001, "tunid": 50001}]
    return run


def fabric(path, node):
    run = border(path) if node == "border1" else Tenants(path)
    m, r = run.manifest, run.replies
    original = run.exec

    def reply(viewer, *args, timeout):
        assert viewer == node
        return original("leaf1", *args, timeout=timeout)

    run.exec = reply
    m["evpn"]["df"] = "set"
    other = "leaf1" if node == "border1" else "border1"
    m["nodes"]["leaf2"] = {"role": "leaf", "vtep": "10.254.0.12"}
    m["nodes"][other] = {"role": "leaf", "vtep": "10.254.0.13"}
    if node == "leaf1":
        m["irb"] = {"external": {"border": "border1", "ce": "ce1"}}
    m["convergence"] = {"vni": 10210, "vlan": 210, "rt": "65530:10210", "subnet": "192.168.30.0/24",
                        "rds": {name: f"10.255.0.{n}:10210" for n, name in enumerate((node, "leaf2", other), 11)}}
    host = "hoste" if node == "leaf1" else "hostf"
    m["nodes"][host] = {"role": "host"}
    m["links"].append({"a": node, "a_if": "eth9", "b": host, "b_if": "eth1", "mtu": 1500})
    port = interface(Leaf(path).replies[LINKS], "eth3")
    r[LINKS].append({**port, "ifname": "eth9"})
    interface(r[LINKS], "vx0")["linkinfo"]["info_data"]["df"] = "set"
    r[ADDR].extend({"ifname": dev, "addr_info": []} for dev in ("br0", "vx0", "eth9"))
    interface(r[VLANS], "vx0")["vlans"].append({"vlan": 210})
    r[VLANS].append({"ifname": "eth9", "vlans": [{"vlan": 210, "flags": ["PVID", "Egress Untagged"]}]})
    r["bridge -j vni show"][0]["vnis"].append({"vni": 10210})
    r["bridge -j vlan tunnelshow"][0]["tunnels"].append({"vlan": 210, "tunid": 10210})
    r[BGP]["numVnis"] += 1
    r[BGP]["numL2Vnis"] += 1
    r[BGP]["10210"] = {"vni": 10210, "type": "L2", "inKernel": "True", "rd": "10.255.0.11:10210",
                       "originatorIp": "10.254.0.11", "importRTs": ["65530:10210"], "exportRTs": ["65530:10210"]}
    peers = ["10.254.0.13", "10.254.0.12"]
    r[MOVE] = {"vni": 10210, "vlan": 210, "tenantVrf": "default", "type": "L2", "bridge": "br0",
               "vxlanInterface": "vx0", "vtepIp": "10.254.0.11", "numRemoteVteps": 2,
               "remoteVteps": [{"ip": ip, "flood": "HER"} for ip in peers]}
    r[FDB] = [{"mac": "00:00:00:00:00:00", "ifname": "vx0", "src_vni": 10210, "dst": ip,
               "flags": ["self"], "state": "permanent"} for ip in peers]
    return run


def checks(run, node):
    return list(verify_tenants_links.checks(Session(run, 0), node))


@pytest.mark.parametrize("node", ["leaf1", "border1"])
def test_l2_only_segment_and_local_vrfs(tmp_path, node):
    results = checks(fabric(tmp_path, node), node)
    assert all(c["passed"] and c["node"] == node and c["evidence"] for c in results), results
    ids = ["tenants.vni", "tenants.links", "tenants.isolation.tenant-a"]
    if node != "border1":
        ids.append("tenants.isolation.tenant-b")
    assert sorted(c["id"] for c in results) == sorted(ids)


@pytest.mark.parametrize("node", ["leaf1", "border1"])
@pytest.mark.parametrize("command, path, value", [
    (BGP, ("10210", "rd"), "10.255.0.12:10210"),
    (BGP, ("10210", "importRTs"), ["65530:50001"]),
    (BGP, ("10210", "type"), "L3"),
    (BGP, ("10211",), {"vni": 10211}),
    (BGP, ("numL2Vnis",), True),
    (L3, ("l2Vnis",), [10210]),
    (MOVE, ("vlan",), 210.0),
    (MOVE, ("vlan",), False),
    (MOVE, ("vlan",), 10),
    (MOVE, ("tenantVrf",), "tenant-a"),
    (MOVE, ("sviInterface",), "vlan210"),
    (MOVE, ("remoteVteps", 1, "ip"), "10.254.0.13"),
    (MOVE, ("remoteVteps", 1, "flood"), "disabled"),
    (MOVE, ("numRemoteVteps",), 1),
    (FDB, (0, "dst"), "10.254.0.12"),
    (FDB, (1, "src_vni"), 50001),
])
def test_vni_and_flood_inventory(tmp_path, node, command, path, value):
    run = fabric(tmp_path, node)
    row = run.replies[command]
    for key in path[:-1]:
        row = row[key]
    row[path[-1]] = value
    assert [c["id"] for c in checks(run, node) if not c["passed"]] == ["tenants.vni"]


@pytest.mark.parametrize("node", ["leaf1", "border1"])
@pytest.mark.parametrize("change", [
    lambda r: interface(r[LINKS], "vx0")["linkinfo"]["info_data"].update(df="inherit"),
    lambda r: interface(r[LINKS], "vx0")["linkinfo"]["info_data"].pop("df"),
    lambda r: interface(r[LINKS], "eth9").update(flags=["UP"]),
    lambda r: interface(r[LINKS], "eth9")["linkinfo"].update(info_kind="dummy"),
    lambda r: interface(r[ADDR], "eth9")["addr_info"].append({"family": "inet", "local": "192.168.30.1", "prefixlen": 24}),
    lambda r: interface(r[VLANS], "eth9")["vlans"][0].update(flags=["PVID"]),
    lambda r: interface(r[VLANS], "vx0")["vlans"][0].update(flags={}),
    lambda r: interface(r[VLANS], "br0")["vlans"].append({"vlan": 210}),
    lambda r: r["bridge -j vlan tunnelshow"][0]["tunnels"][-1].update(tunid=10211),
    lambda r: r["bridge -j vni show"][0]["vnis"].pop(),
    lambda r: r["bridge -j vni show"][0]["vnis"].append({"vni": 10211}),
    lambda r: r[LINKS].append({**r[LINKS][-1], "ifname": "eth8"}),
])
def test_only_expected_l2_ports_and_mappings(tmp_path, node, change):
    run = fabric(tmp_path, node)
    change(run.replies)
    assert [c["id"] for c in checks(run, node) if not c["passed"]] == ["tenants.links"]


@pytest.mark.parametrize("change, expected", [
    (lambda r: interface(r[LINKS], "eth7").update(master="tenant-b"), "links"),
    (lambda r: interface(r[LINKS], "eth7").update(address="02:00:00:00:04:03"), "links"),
    (lambda r: interface(r[ADDR], "eth7")["addr_info"][0].update(prefixlen=30), "links"),
    (lambda r: interface(r[ADDR], "eth7")["addr_info"][0].update(prefixlen="31"), "links"),
    (lambda r: r[ROUTES].pop(0), "isolation.tenant-a"),
    (lambda r: r[ROUTES][1].update(dev="eth9"), "isolation.tenant-a"),
    (lambda r: r[ROUTES].append({"dst": "0.0.0.0/0", "protocol": "bgp"}), "isolation.tenant-a"),
    (lambda r: r.update({LOOKUP: [{"dev": "eth1"}]}), "isolation.tenant-a"),
])
def test_border_handoff_and_unreachable_guard(tmp_path, change, expected):
    run = fabric(tmp_path, "border1")
    change(run.replies)
    assert [c["id"] for c in checks(run, "border1") if not c["passed"]] == [f"tenants.{expected}"]


def test_unspecified_zebra_vlan_still_requires_exact_kernel_tunnel(tmp_path):
    run = fabric(tmp_path, "leaf1")
    run.replies[MOVE]["vlan"] = 0
    assert all(c["passed"] for c in checks(run, "leaf1"))
    run.replies["bridge -j vlan tunnelshow"][0]["tunnels"][-1]["vlan"] = 0
    assert [c["id"] for c in checks(run, "leaf1") if not c["passed"]] == ["tenants.links"]


@pytest.mark.parametrize("change", [
    lambda r: r[BGP].pop("10210"),
    lambda r: r[FDB].pop(),
    lambda r: r[FDB].append({**r[FDB][0], "src_vni": 50001}),
    lambda r: r["show vrf vni json"]["vrfs"].append({"vrf": "tenant-b"}),
])
def test_border_rejects_missing_or_foreign_records(tmp_path, change):
    run = fabric(tmp_path, "border1")
    change(run.replies)
    assert [c["id"] for c in checks(run, "border1") if not c["passed"]] == ["tenants.vni"]
