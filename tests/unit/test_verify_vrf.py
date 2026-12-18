import json
from pathlib import Path

import pytest

from scripts import verify_vrf
from scripts.verify import Session


BGP = "show bgp l2vpn evpn vni json"
L3 = "show evpn vni 50001 json"
L2 = "show evpn vni 10010 json"
LINKS = "ip -j -d link show"
ROUTES = "ip -j route show vrf tenant-a"
LOOKUP = "ip -j route get 10.255.0.1 vrf tenant-a"
RMAC = "02:00:00:00:04:01"


class Leaf:
    def __init__(self, path):
        self.path = path
        self.manifest = {
            "evpn": {"bridge": "br0", "vxlan": "vx0"},
            "nodes": {
                "leaf1": {"role": "leaf", "rmac": RMAC, "rd": "10.255.0.11:10010",
                          "vtep": "10.254.0.11", "l3rd": "10.255.0.11:50001"},
                "spine1": {"role": "spine", "router_id": "10.255.0.1"},
                "spine2": {"role": "spine", "router_id": "10.255.0.2"},
                "hosta": {"role": "host", "ip": "192.168.10.11", "mac": "02:00:00:00:10:11"},
            },
            "links": [
                {"a": "spine1", "a_if": "eth1", "b": "leaf1", "b_if": "eth1", "mtu": 1600},
                {"a": "spine2", "a_if": "eth1", "b": "leaf1", "b_if": "eth2", "mtu": 1600},
                {"a": "leaf1", "a_if": "eth3", "b": "hosta", "b_if": "eth1", "mtu": 1500},
            ],
            "irb": {
                "case": "routed", "vrf": "tenant-a", "table": 1001, "l3vni": 50001,
                "l3vlan": 4001, "l3rt": "65530:50001", "l3svi": "vlan4001", "external": None,
                "access": {"leaf1": {"host": "hosta", "vlan": 10, "vni": 10010, "svi": "vlan10",
                                     "rt": "65530:10010", "gateway": "192.168.10.1", "gateway_mac": RMAC,
                                     "gw_if": "vlan10", "subnet": "192.168.10.0/24"}},
            },
        }
        self.replies = json.loads((Path(__file__).parents[1] / "fixtures" / "irb-leaf1.json").read_text())
        self.replies[LOOKUP] = RuntimeError("RTNETLINK answers: Host is unreachable")
        self.forwarding = {"net.ipv4.ip_forward": 1}

    def exec(self, node, *args, timeout):
        assert node == "leaf1"
        if args[0] == "sysctl":
            return "".join(f"{key} = {self.forwarding.get(key, 0)}\n" for key in args[1:])
        result = self.replies[args[2] if args[0] == "vtysh" else " ".join(args)]
        if isinstance(result, Exception):
            raise result
        return json.dumps(result)

    def test(self):
        return list(verify_vrf.checks(Session(self, 0), "leaf1"))


def test_real_leaf_binds_only_its_own_segment_and_has_a_vrf_guard(tmp_path):
    actual = Leaf(tmp_path).test()
    assert [c["id"] for c in actual] == ["irb.vni", "irb.links", "irb.isolation"]
    assert all(c["passed"] for c in actual), actual
    for check in actual:
        assert check["evidence"]
        assert all((tmp_path / file).is_file() for file in check["evidence"].split())
    assert "ip-j-route-get-10.255.0.1-vrf-tenant-a.err" in actual[-1]["evidence"]


@pytest.fixture
def adjacent(tmp_path):
    leaf = Leaf(tmp_path)
    for item in ("manifest", "replies"):
        data = getattr(leaf, item)
        values = {k: v for k, v in data.items() if k != LOOKUP}
        changed = json.dumps(values).replace("50001", "10011").replace("4001", "11")
        data.clear()
        data.update(json.loads(changed))
    leaf.replies[LOOKUP] = RuntimeError("RTNETLINK answers: Host is unreachable")
    leaf.replies["bridge -j vni show"][0]["vnis"] = [{"vni": 10010, "vniEnd": 10011}]
    leaf.replies["bridge -j vlan tunnelshow"][0]["tunnels"] = [
        {"vlan": 10, "vlanEnd": 11, "tunid": 10010, "tunidEnd": 10011}
    ]
    return leaf


def test_adjacent_vnis_and_tunnel_mappings_can_be_reported_as_ranges(adjacent):
    checks = adjacent.test()
    assert all(c["passed"] for c in checks), checks
    assert checks[1]["observed"]["tunnels"] == {"vx0": [{"vlan": 10, "tunid": 10010}, {"vlan": 11, "tunid": 10011}]}


@pytest.mark.parametrize("table, key, end", [
    ("vni", "vniEnd", 10012), ("vni", "vniEnd", 10009), ("vni", "vniEnd", 10011.0),
    ("vlan", "vlanEnd", 12), ("vlan", "tunidEnd", 10012), ("vlan", "tunidEnd", None),
])
def test_irb_ranges_cannot_conceal_an_invalid_mapping(adjacent, table, key, end):
    if table == "vni":
        row = adjacent.replies["bridge -j vni show"][0]["vnis"][0]
    else:
        row = adjacent.replies["bridge -j vlan tunnelshow"][0]["tunnels"][0]
    if end is None:
        del row[key]
    else:
        row[key] = end
    assert [c["id"] for c in adjacent.test() if not c["passed"]] == ["irb.links"]


@pytest.mark.parametrize("command, path, value", [
    ("show vrf vni json", ("vrfs",), []),
    ("show vrf vni json", ("vrfs", 0, "routerMac"), "02:00:00:00:00:0a"),
    (BGP, ("50001", "importRTs"), ["65530:10010"]),
    (BGP, ("10010", "exportRTs"), ["65530:10010", "65530:50001"]),
    (BGP, ("50001", "rd"), "10.255.0.12:50001"),
    (BGP, ("50001", "inKernel"), "False"),
    (BGP, ("numL3Vnis",), True),
    (BGP, ("10020",), {"vni": 10020}),
    (L3, ("type",), "L2"),
    (L3, ("l2Vnis",), [10010, 10020]),
    (L3, ("routerMac",), "02:00:00:00:04:02"),
    (L3, ("sviIntf",), "vlan10"),
    (L3, ("state",), "Down"),
    (L2, ("tenantVrf",), "default"),
    (L2, ("numRemoteVteps",), 1),
    ("bridge -j vlan show", (0, "vlans", 0, "flags"), ["PVID"]),
    ("bridge -j vlan tunnelshow", (0, "tunnels", 0, "tunid"), 50001),
    ("bridge -j vni show", (0, "vnis"), [{"vni": 10010}, {"vni": 10020}, {"vni": 50001}]),
    ("ip -j addr show", (0, "addr_info"), [{"local": "fe80::1", "family": "inet6", "prefixlen": 64}]),
    ("ip -j addr show", (1, "addr_info"), []),
    ("ip -j rule show", (1,), {"priority": 1000, "src": "all", "table": "main"}),
    (ROUTES, (0, "type"), "unicast"),
    (ROUTES, (0, "metric"), 0),
    (ROUTES, (1, "dev"), "eth3"),
])
def test_route_and_device_disagreement_is_visible(tmp_path, command, path, value):
    leaf = Leaf(tmp_path)
    row = leaf.replies[command]
    for key in path[:-1]:
        row = row[key]
    row[path[-1]] = value
    expected = "irb.vni" if command.startswith("show ") else "irb.isolation" if command in (ROUTES, "ip -j rule show") else "irb.links"
    assert [c["id"] for c in leaf.test() if not c["passed"]] == [expected]


@pytest.mark.parametrize("iface, change", [
    ("br0", lambda x: x["linkinfo"]["info_data"].update(vlan_filtering=0)),
    ("vx0", lambda x: x["linkinfo"]["info_data"].update(learning=True)),
    ("vx0", lambda x: x["linkinfo"]["info_data"].pop("vnifilter")),
    ("vx0", lambda x: x["linkinfo"]["info_slave_data"].update(learning=True)),
    ("vx0", lambda x: x["linkinfo"]["info_slave_data"].update(vlan_tunnel=False)),
    ("eth3", lambda x: x["linkinfo"]["info_slave_data"].update(learning=False)),
    ("eth1", lambda x: x.update(mtu=1500)),
    ("tenant-a", lambda x: x["linkinfo"]["info_data"].update(table=1002)),
    ("vlan4001", lambda x: x.update(inet6_addr_gen_mode="eui64")),
    ("vlan4001", lambda x: x.update(address="02:00:00:00:04:02")),
    ("vlan4001", lambda x: x.update(master="tenant-b")),
    ("vlan4001", lambda x: x["linkinfo"]["info_slave_data"].update(table=1002)),
    ("vlan10", lambda x: x["linkinfo"].pop("info_slave_kind")),
    ("vlan10", lambda x: x.update(flags=[])),
    ("vx0", lambda x: x["linkinfo"]["info_data"].update(learning=0)),
])
def test_link_fault_cannot_hide_behind_a_healthy_vni(tmp_path, iface, change):
    leaf = Leaf(tmp_path)
    change(next(x for x in leaf.replies[LINKS] if x["ifname"] == iface))
    assert [c["id"] for c in leaf.test() if not c["passed"]] == ["irb.links"]


@pytest.mark.parametrize("lookup", [RuntimeError("Permission denied"), [], [{"dst": "10.255.0.1", "dev": "eth1"}]])
def test_only_route_unreachable_proves_the_fallback_is_blocked(tmp_path, lookup):
    leaf = Leaf(tmp_path)
    leaf.replies[LOOKUP] = lookup
    assert [c["id"] for c in leaf.test() if not c["passed"]] == ["irb.isolation"]


@pytest.mark.parametrize("key, value", [
    ("net.ipv4.ip_forward", 0),
    ("net.ipv4.conf.all.rp_filter", 1),
    ("net.ipv4.conf.vlan4001.rp_filter", 1),
    ("net.ipv4.conf.eth2.rp_filter", 2),
])
def test_sysctls_applied_inside_the_lab(tmp_path, key, value):
    leaf = Leaf(tmp_path)
    leaf.forwarding[key] = value
    assert [c["id"] for c in leaf.test() if not c["passed"]] == ["irb.isolation"]


@pytest.fixture
def stretched(tmp_path):
    leaf = Leaf(tmp_path)
    anycast = "02:00:00:00:00:0a"
    irb = leaf.manifest["irb"]
    irb["case"] = "stretched"
    irb["access"]["leaf1"].update(gateway_mac=anycast, gw_if="gw10")
    irb["access"]["leaf2"] = {"vni": 10010}
    leaf.manifest["nodes"]["leaf2"] = {"role": "leaf", "vtep": "10.254.0.12"}
    leaf.replies[L2].update(numRemoteVteps=1, remoteVteps=[{"ip": "10.254.0.12", "flood": "HER"}])
    leaf.replies[LINKS].append({
        "ifname": "gw10", "link": "vlan10", "master": "tenant-a", "address": anycast, "mtu": 1500,
        "flags": ["UP", "LOWER_UP"], "inet6_addr_gen_mode": "none",
        "linkinfo": {"info_kind": "macvlan", "info_data": {"mode": "private"},
                     "info_slave_kind": "vrf", "info_slave_data": {"table": 1001}},
    })
    vxlan = next(r for r in leaf.replies[LINKS] if r["ifname"] == "vx0")
    vxlan["linkinfo"]["info_slave_data"]["neigh_suppress"] = True
    addr = leaf.replies["ip -j addr show"]
    addr[1]["ifname"] = "gw10"
    addr.append({"ifname": "vlan10", "addr_info": []})
    leaf.replies[ROUTES].pop()
    leaf.replies[ROUTES][1]["dev"] = "gw10"
    leaf.forwarding["net.ipv4.conf.vlan10.arp_ignore"] = 1
    leaf.replies["bridge -j fdb show"] = [
        {"mac": anycast, "ifname": "br0", "flags": ["self"], "state": "permanent"},
        {"mac": anycast, "ifname": "br0", "vlan": 10, "master": "br0", "state": "permanent", "flags": []},
        {"mac": anycast, "ifname": "vlan10", "flags": ["self"], "state": "permanent"},
    ]
    return leaf


def test_gateway_must_be_private_on_the_vlan_and_local_to_the_bridge(stretched):
    assert all(c["passed"] for c in stretched.test())
    stretched.replies[LINKS][-1]["linkinfo"]["info_data"]["mode"] = "bridge"
    stretched.replies["bridge -j fdb show"].pop(1)
    assert [c["id"] for c in stretched.test() if not c["passed"]] == ["irb.links", "irb.anycast-fdb"]


@pytest.mark.parametrize("change", [
    {"dst": "10.254.0.12", "src_vni": 10010},
    {"flags": ["extern_learn"]},
    {"flags": ["self"]},
])
def test_shared_mac_cannot_point_at_a_remote_vtep(stretched, change):
    fdb = stretched.replies["bridge -j fdb show"]
    fdb.append({**fdb[0], "ifname": "vx0", **change})
    assert [c["id"] for c in stretched.test() if not c["passed"]] == ["irb.anycast-fdb"]


def test_stretched_leaf_rejects_both_ways_to_get_competing_gateway_arp(stretched):
    vx = next(r for r in stretched.replies[LINKS] if r["ifname"] == "vx0")
    vx["linkinfo"]["info_slave_data"]["neigh_suppress"] = False
    stretched.forwarding["net.ipv4.conf.vlan10.arp_ignore"] = 0
    assert [c["id"] for c in stretched.test() if not c["passed"]] == ["irb.links", "irb.isolation"]
