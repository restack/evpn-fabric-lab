import copy

import pytest
import yaml

from scripts import render_irb
from scripts.render import INVENTORY, parse_inventory

ORIGINAL = yaml.safe_load(INVENTORY.read_text())


def inventory() -> dict:
    return copy.deepcopy(ORIGINAL)


def parse(data: dict) -> render_irb.Irb:
    return render_irb.parse(data, parse_inventory(data))


def put(path: str, value):
    def mutate(data):
        *parents, last = path.split(".")
        target = data
        for key in parents:
            target = target[int(key)] if isinstance(target, list) else target[key]
        if value is None:
            del target[last]
        elif isinstance(target, list):
            target[int(last)] = value
        else:
            target[last] = value

    return mutate


def test_committed_inventory_is_valid():
    irb = parse(inventory())
    assert (irb.vrf, irb.table, irb.l3vni, irb.l3vlan) == ("tenant-a", 1001, 50001, 4001)
    assert (irb.segment.vlan, irb.segment.vni, str(irb.segment.subnet), str(irb.segment.gateway)) == (20, 10020, "192.168.20.0/24", "192.168.20.1")
    assert (irb.host, str(irb.ip)) == ("hostb", "192.168.20.12")
    assert irb.rmacs == {"leaf1": "02:00:00:00:04:01", "leaf2": "02:00:00:00:04:02", "border1": "02:00:00:00:04:03"}
    assert (irb.anycast_mac, irb.border_mac, irb.ce_mac) == ("02:00:00:00:00:0a", "02:00:00:00:04:04", "02:00:00:00:04:05")
    assert (irb.border.name, irb.border.role, irb.border.asn, str(irb.border.vtep)) == ("border1", "leaf", 65103, "10.254.0.13")
    assert (irb.ce.name, irb.ce.role, irb.ce.asn, irb.ce.vtep) == ("ce1", "ce", 65201, None)
    assert [(link.a, link.a_if, link.b, link.b_if, str(link.subnet), link.mtu) for link in irb.links] == [
        ("spine1", "eth3", "border1", "eth1", "10.0.0.8/31", 1600),
        ("spine2", "eth3", "border1", "eth2", "10.0.0.10/31", 1600),
        ("border1", "eth3", "ce1", "eth1", "10.1.0.0/31", 1500),
    ]
    assert (str(irb.approved), str(irb.rejected)) == ("203.0.113.0/24", "198.51.100.0/24")


def test_earlier_labs_neither_need_nor_validate_the_irb_block():
    data = inventory()
    base = parse_inventory(data)
    del data["irb"]
    assert parse_inventory(data) == base
    data["irb"] = {"vrf": "broken"}
    assert parse_inventory(data) == base
    with pytest.raises(ValueError, match="irb: missing keys"):
        render_irb.parse(data, base)


def both(*mutations):
    def mutate(data):
        for mutation in mutations:
            mutation(data)

    return mutate


def swap_handoff_ends(data):
    link = data["irb"]["links"][2]
    link["a"], link["b"], link["a_if"], link["b_if"] = link["b"], link["a"], link["b_if"], link["a_if"]


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (put("irb", None), "irb: expected a mapping"),
        (put("irb.surprise", 1), "irb: unknown keys"),
        (put("irb.vrf.name", "Tenant-A"), "irb.vrf.name"),
        (put("irb.vrf.name", "tenant-a\nexit"), "irb.vrf.name"),
        (put("irb.vrf.name", "t" * 16), "irb.vrf.name"),
        (put("irb.vrf.name", "default"), "default VRF or a device"),
        (put("irb.vrf.name", "vlan10"), "default VRF or a device"),
        (put("irb.vrf.name", "br0"), "default VRF or a device"),
        (put("irb.vrf.name", "eth3"), "default VRF or a device"),
        (put("irb.vrf.table", 254), "kernel routing table"),
        (put("irb.vrf.table", 0), "irb.vrf.table"),
        (put("irb.vrf.table", "1001"), "irb.vrf.table"),
        (put("irb.vrf.l3vni", 70000), "irb.vrf.l3vni"),
        (put("irb.vrf.l3vni", 10010), "irb.vrf.l3vni: 10010 is already used"),
        (put("irb.vrf.l3vni", 10020), "irb.vrf.l3vni: 10020 is already used"),
        (put("irb.vrf.l3vlan", 10), "irb.vrf.l3vlan: 10 is already used"),
        (put("irb.vrf.l3vlan", 20), "irb.vrf.l3vlan: 20 is already used"),
        (put("irb.vrf.l3vlan", 4095), "irb.vrf.l3vlan"),
        (put("irb.segment.vlan", 10), "irb.segment.vlan: 10 is already used"),
        (put("irb.segment.vni", 10010), "irb.segment.vni: 10010 is already used"),
        (put("irb.segment.vni", 0), "irb.segment.vni"),
        (put("irb.segment.host", "leaf2"), "irb.segment.host"),
        (put("irb.segment.ip", "192.168.10.12"), "irb.segment.ip"),
        (put("irb.segment.ip", "192.168.20.1"), "irb.segment.ip"),
        (put("irb.segment.ip", "192.168.20.255"), "irb.segment.ip"),
        (both(put("irb.segment.subnet", "192.168.10.0/25"), put("irb.segment.ip", "192.168.10.12")), "irb.segment.subnet: .* overlaps segment.subnet"),
        (both(put("irb.segment.subnet", "10.0.0.0/24"), put("irb.segment.ip", "10.0.0.12")), "irb.segment.subnet: .* overlaps links"),
        (put("nodes.hosta.ip", "192.168.10.1"), "nodes.hosta.ip: .* gateway"),
        (put("irb.rmac.border1", None), "one router MAC for each"),
        (put("irb.rmac.spine1", "02:00:00:00:04:09"), "one router MAC for each"),
        (put("irb.rmac.ce1", "02:00:00:00:04:09"), "one router MAC for each"),
        (put("irb.rmac.leaf1", "02:00:00:00:04:0G"), "irb.rmac.leaf1"),
        (put("irb.rmac.leaf1", "03:00:00:00:04:01"), "locally administered unicast"),
        (put("irb.rmac.leaf1", "00:00:00:00:04:01"), "locally administered unicast"),
        (put("irb.rmac.leaf2", "02:00:00:00:04:01"), "irb.rmac.leaf2: .* is already irb.rmac.leaf1"),
        (put("irb.anycast_mac", "02:00:00:00:10:11"), "irb.anycast_mac: .* is already nodes.hosta.mac"),
        (put("irb.external.border_mac", "02:00:00:00:04:01"), "irb.external.border_mac: .* is already irb.rmac.leaf1"),
        (put("irb.external.ce_mac", "02:00:00:00:04:04"), "irb.external.ce_mac: .* is already irb.external.border_mac"),
        (put("irb.external.border", "leaf1"), "irb.external.border: 'leaf1' is not a reserved node"),
        (put("irb.external.border", "ce1"), "irb.external.border: ce1 needs a reserved VTEP"),
        (put("irb.external.ce", "border1"), "irb.external.ce: border1 must not have a reserved VTEP"),
        (put("irb.external.ce", "leaf3"), "irb.external.ce: leaf3 must not have a reserved VTEP"),
        (put("irb.external.ce", None), "irb.external: missing keys"),
        (put("reserved.nodes.border1.asn", 65000), "reserved.nodes.border1.asn: 65000 must differ"),
        (put("reserved.nodes.border1.asn", 65101), "reserved.nodes.border1.asn: 65101 must differ"),
        (put("reserved.nodes.border1.asn", 65530), "reserved.nodes.border1.asn: 65530 must differ"),
        (put("reserved.nodes.ce1.asn", 65103), "reserved.nodes.ce1.asn: 65103 must differ"),
        (put("reserved.nodes.ce1.asn", 65102), "reserved.nodes.ce1.asn: 65102 must differ"),
        (put("irb.links.2.subnet", "10.0.0.16/31"), "irb.links.2..subnet: .* not one of reserved.subnets"),
        (put("irb.links.1.subnet", "10.0.0.8/31"), r"irb.links\[1\].subnet: 10.0.0.8/31 is used twice"),
        (put("irb.links.2.subnet", "10.1.0.0/30"), "/31"),
        (put("irb.links.0.a_if", "eth1"), r"irb.links\[0\].a_if: spine1 eth1 is already used in links"),
        (put("irb.links.2.a_if", "eth1"), r"irb.links\[2\].a_if: border1 eth1 is used twice"),
        (put("irb.links.2.b_if", "eth0"), r"irb.links\[2\].b_if"),
        (put("irb.links.2.b", "leaf3"), "unknown node 'leaf3'"),
        (put("irb.links.0.b", "ce1"), "spine-to-ce"),
        (put("irb.links.1.b", "leaf1"), "one link from each spine to border1"),
        (lambda data: data["irb"]["links"].pop(1), "one link from each spine to border1"),
        (swap_handoff_ends, "ce-to-leaf"),
        (put("irb.external.rejected", "203.0.113.128/25"), "irb.external.rejected: .* overlaps irb.external.approved"),
        (put("irb.external.approved", "192.168.20.0/23"), "irb.external.approved: .* overlaps irb.segment.subnet"),
        (put("irb.external.approved", "192.168.10.0/24"), "irb.external.approved: .* overlaps segment.subnet"),
        (put("irb.external.approved", "10.1.0.0/24"), r"irb.external.approved: .* overlaps reserved.subnets\[4\]"),
        (put("irb.external.approved", "0.0.0.0/0"), "irb.external.approved: .* overlaps"),
        (put("irb.external.rejected", "10.255.0.21/32"), "irb.external.rejected: .* overlaps nodes.ce1 loopback"),
        (put("irb.external.approved", "224.0.0.0/24"), "routable unicast"),
        (put("irb.external.approved", "203.0.113.1/24"), "host bits"),
    ],
)
def test_irb_rejects_invalid_or_unsafe_values(mutate, message):
    data = inventory()
    mutate(data)
    with pytest.raises(ValueError, match=message):
        parse(data)
