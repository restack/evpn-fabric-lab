import copy

import pytest
import yaml

from scripts import render_irb
from scripts.render import INVENTORY, parse_inventory

TENANCY = {
    "vrf": {"name": "tenant-b", "table": 1002, "l3vni": 50002, "l3vlan": 4002},
    "anycast_mac": "02:00:00:00:00:0b",
    "gateway_mac": {"leaf1": "02:00:00:00:05:01", "leaf2": "02:00:00:00:05:02"},
    "segments": {"hostc": {"vlan": 110, "vni": 10110}, "hostd": {"vlan": 120, "vni": 10120}},
    "hosts": {"hostc": {"mac": "02:00:00:00:11:11"}, "hostd": {"mac": "02:00:00:00:11:12"}},
    "links": [
        {"a": "leaf1", "a_if": "eth4", "b": "hostc", "b_if": "eth1"},
        {"a": "leaf2", "a_if": "eth4", "b": "hostd", "b_if": "eth1"},
    ],
}


def inventory():
    data = yaml.safe_load(INVENTORY.read_text())
    data["tenancy"] = copy.deepcopy(TENANCY)
    return data


def parse(data):
    from scripts import render_tenants

    fabric = parse_inventory(data)
    return render_tenants.parse(data, fabric, render_irb.parse(data, fabric))


def put(data, path, value):
    *parents, key = path.split(".")
    target = data
    for part in parents:
        target = target[int(part)] if isinstance(target, list) else target[part]
    target[int(key) if isinstance(target, list) else key] = value


def test_tenancy_inventory_parses_without_adding_hosts_to_shared_fabric():
    data = inventory()
    tenancy = parse(data)
    assert (tenancy.vrf, tenancy.table, tenancy.l3vni, tenancy.l3vlan) == ("tenant-b", 1002, 50002, 4002)
    assert list(tenancy.hosts) == ["hostc", "hostd"]
    assert len(parse_inventory(data).nodes) == 6


@pytest.mark.parametrize(("path", "value"), [
    ("tenancy", None),
    ("tenancy.surprise", 1),
    ("tenancy.vrf", []),
    ("tenancy.vrf.name", "tenant-a"),
    ("tenancy.vrf.name", "default"),
    ("tenancy.vrf.name", "all"),
    ("tenancy.vrf.name", "br0"),
    ("tenancy.vrf.name", "vx0"),
    ("tenancy.vrf.name", "lo"),
    ("tenancy.vrf.name", "eth4"),
    ("tenancy.vrf.name", "vlan110"),
    ("tenancy.vrf.name", "gw110"),
    ("tenancy.vrf.name", "tenant-b\nexit"),
    ("tenancy.vrf.name", "$(id)"),
    ("tenancy.vrf.name", "b" * 16),
    ("tenancy.vrf.name", []),
    ("tenancy.vrf.table", 1001),
    ("tenancy.vrf.table", 253),
    ("tenancy.vrf.table", 254),
    ("tenancy.vrf.table", 255),
    ("tenancy.vrf.table", 0),
    ("tenancy.vrf.table", 4294967296),
    ("tenancy.vrf.table", True),
    ("tenancy.vrf.l3vni", 50001),
    ("tenancy.vrf.l3vni", 10010),
    ("tenancy.vrf.l3vni", 10020),
    ("tenancy.vrf.l3vni", 10110),
    ("tenancy.vrf.l3vni", 10120),
    ("tenancy.vrf.l3vni", 65536),
    ("tenancy.vrf.l3vni", 0),
    ("tenancy.vrf.l3vlan", 4001),
    ("tenancy.vrf.l3vlan", 10),
    ("tenancy.vrf.l3vlan", 20),
    ("tenancy.vrf.l3vlan", 110),
    ("tenancy.vrf.l3vlan", 120),
    ("tenancy.vrf.l3vlan", 4095),
    ("tenancy.vrf.l3vlan", 0),
    ("tenancy.segments.hostc.vni", 10010),
    ("tenancy.segments.hostc.vni", 10120),
    ("tenancy.segments.hostc.vni", "10110"),
    ("tenancy.segments.hostd.vni", 10020),
    ("tenancy.segments.hostd.vni", 50001),
    ("tenancy.segments.hostd.vlan", 20),
    ("tenancy.segments.hostd.vlan", 110),
    ("tenancy.segments.hostd.vlan", False),
    ("tenancy.segments.hostd.subnet", "192.168.20.0/24"),
    ("tenancy.segments.hosta", {"vlan": 130, "vni": 10130}),
    ("tenancy.hosts.hostc.ip", "192.168.10.13"),
    ("tenancy.hosts.hostc.mac", "00:00:00:00:00:00"),
    ("tenancy.hosts.hostc.mac", "03:00:00:00:11:11"),
    ("tenancy.hosts.hostc.mac", "02:00:00:00:11:11\n"),
    ("tenancy.hosts.hostc.mac", "02:00:00:00:11:12"),
    ("tenancy.hosts.hostc.mac", "02:00:00:00:10:11"),
    ("tenancy.hosts.hostc.mac", "02:00:00:00:04:01"),
    ("tenancy.hosts.hostc.mac", "02:00:00:00:04:03"),
    ("tenancy.hosts.hostc.mac", "02:00:00:00:04:04"),
    ("tenancy.hosts.hostc.mac", "02:00:00:00:04:05"),
    ("tenancy.hosts.hostc.mac", "02:00:00:00:00:0a"),
    ("tenancy.hosts.hostc.mac", "02:00:00:00:00:0b"),
    ("tenancy.hosts.hosta", {"mac": "02:00:00:00:11:13"}),
    ("tenancy.anycast_mac", "02:00:00:00:00:0a"),
    ("tenancy.anycast_mac", "00:00:00:00:00:0b"),
    ("tenancy.anycast_mac", "02:00:00:00:05:01"),
    ("tenancy.gateway_mac.leaf1", "02:00:00:00:04:01"),
    ("tenancy.gateway_mac.leaf1", "02:00:00:00:05:02"),
    ("tenancy.gateway_mac.leaf1", "02:00:00:00:05:0G"),
    ("tenancy.gateway_mac.leaf1", "00:00:00:00:05:01"),
    ("tenancy.gateway_mac.leaf3", "02:00:00:00:05:03"),
    ("tenancy.links", {}),
    ("tenancy.links", []),
    ("tenancy.links.0.a", "leaf2"),
    ("tenancy.links.0.b", "hosta"),
    ("tenancy.links.0.b", "hostd"),
    ("tenancy.links.0.b", ["hostc"]),
    ("tenancy.links.0.a_if", "eth1"),
    ("tenancy.links.0.a_if", "eth3"),
    ("tenancy.links.0.a_if", "eth4;id"),
    ("tenancy.links.0.b_if", "eth0"),
    ("tenancy.links.0.mtu", 1400),
    ("tenancy.links.0.subnet", "10.0.0.16/31"),
])
def test_rejects_invalid_tenancy_before_rendering(path, value):
    data = inventory()
    put(data, path, value)
    with pytest.raises(ValueError):
        parse(data)


def test_old_inventory_does_not_need_tenancy():
    data = inventory()
    base = parse_inventory(data)
    data.pop("tenancy")
    assert parse_inventory(data) == base
    render_irb.parse(data, base)
    with pytest.raises(ValueError, match="tenancy"):
        parse(data)


def test_host_names_cannot_claim_reserved_nodes():
    data = inventory()
    data["reserved"]["nodes"]["hostc"] = {"asn": 65300, "router_id": "10.255.0.30"}
    with pytest.raises(ValueError, match="reserved"):
        parse(data)


def test_valid_port_mac_and_identifier_overrides():
    data = inventory()
    data["tenancy"]["links"][0].update(a_if="eth8", b_if="eth7")
    data["tenancy"]["hosts"]["hostc"]["mac"] = "00:01:02:03:04:05"
    data["tenancy"]["vrf"].update(name="blue", table=4294967295, l3vni=65535, l3vlan=4094)
    tenancy = parse(data)
    assert tenancy.vrf == "blue"
    assert (tenancy.links[0].a_if, tenancy.links[0].b_if) == ("eth8", "eth7")
