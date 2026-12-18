import copy
import json
import re
import subprocess
import sys

import pytest
import yaml

from scripts import render_irb
from scripts.render import INVENTORY, load_images, parse_inventory, render
from scripts.runtime import ROOT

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
        (put("irb.vrf.name", "all"), "irb.vrf.name.*all"),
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
        (put("irb.segment.subnet", "192.168.20.12/32"), "irb.segment.subnet.*gateway"),
        (put("irb.segment.subnet", "192.168.20.12/31"), "irb.segment.subnet.*gateway"),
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
        (swap_handoff_ends, "leaf-to-ce.*ce-to-leaf"),
        (put("irb.external.rejected", "203.0.113.128/25"), "irb.external.rejected: .* overlaps irb.external.approved"),
        (put("irb.external.approved", "192.168.20.0/23"), "irb.external.approved: .* overlaps irb.segment.subnet"),
        (put("irb.external.approved", "192.168.10.0/24"), "irb.external.approved: .* overlaps segment.subnet"),
        (put("irb.external.approved", "10.1.0.0/24"), r"irb.external.approved: .* overlaps reserved.subnets\[4\]"),
        (put("irb.external.approved", "0.0.0.0/0"), "irb.external.approved: .* overlaps"),
        (put("irb.external.rejected", "10.255.0.21/32"), "irb.external.rejected: .* overlaps nodes.ce1 loopback"),
        (put("irb.external.approved", "10.255.0.14/31"), "irb.external.approved: .* overlaps .*leaf3"),
        (put("irb.external.rejected", "10.254.0.14/32"), "irb.external.rejected: .* overlaps .*leaf3"),
        (put("irb.external.approved", "224.0.0.0/24"), "routable unicast"),
        (put("irb.external.approved", "203.0.113.1/24"), "host bits"),
    ],
)
def test_irb_rejects_invalid_or_unsafe_values(mutate, message):
    data = inventory()
    mutate(data)
    with pytest.raises(ValueError, match=message):
        parse(data)


CASES = {"routed": "04-symmetric-irb", "external": "04-irb-external", "stretched": "04-irb-stretched"}
CORE = ["spine1", "spine2", "leaf1", "leaf2", "hosta", "hostb"]
CE_PREFIXES = ("203.0.113.", "198.51.100.", "10.1.0.", "10.255.0.21")


def files(root):
    return {str(path.relative_to(root)): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


def lines(out, relative):
    return out.joinpath(relative).read_text().splitlines()


def between(text, first, last):
    start = text.index(first)
    return text[start : text.index(last, start) + len(last)]


@pytest.fixture
def use_inventory(tmp_path, monkeypatch):
    def use(data):
        path = tmp_path / "fabric.yaml"
        path.write_text(yaml.safe_dump(data, sort_keys=False))
        monkeypatch.setattr("scripts.render.INVENTORY", path)

    return use


@pytest.fixture(scope="module")
def cases(tmp_path_factory):
    root = tmp_path_factory.mktemp("irb")
    return {case: (root / case, render(lab, "t4", root / case)) for case, lab in CASES.items()}


@pytest.fixture(scope="module")
def lab03(tmp_path_factory):
    out = tmp_path_factory.mktemp("e3")
    return out, render("03-evpn-l2", "t4", out)


@pytest.mark.parametrize("case", CASES)
def test_each_case_renders_deterministically_and_returns_the_written_manifest(tmp_path, case):
    first = render(CASES[case], "abc", tmp_path / "a")
    render(CASES[case], "abc", tmp_path / "b")
    assert files(tmp_path / "a") == files(tmp_path / "b")
    assert first == json.loads((tmp_path / "a" / "manifest.json").read_text())


def test_earlier_labs_render_the_same_bytes_without_the_irb_block(tmp_path, use_inventory):
    labs = ("00-compatibility", "01-l3-clos", "02-static-vxlan", "03-evpn-l2")
    for lab in labs:
        render(lab, "t", tmp_path / "with" / lab)
    data = inventory()
    del data["irb"]
    use_inventory(data)
    for lab in labs:
        render(lab, "t", tmp_path / "without" / lab)
    assert files(tmp_path / "with") == files(tmp_path / "without")


def test_only_the_external_case_adds_the_border_and_ce_with_their_links(cases):
    images = load_images()
    for case, (out, manifest) in cases.items():
        topology = yaml.safe_load(out.joinpath("topology.clab.yml").read_text())
        expected = CORE + ["border1", "ce1"] if case == "external" else CORE
        assert list(manifest["nodes"]) == list(topology["topology"]["nodes"]) == expected
        for name, node in topology["topology"]["nodes"].items():
            assert node["image"] == images["host" if manifest["nodes"][name]["role"] == "host" else "router"]
        assert topology["topology"]["links"] == [
            {"endpoints": [f"{link['a']}:{link['a_if']}", f"{link['b']}:{link['b_if']}"], "mtu": link["mtu"]} for link in manifest["links"]
        ]
    _, external = cases["external"]
    _, routed = cases["routed"]
    assert external["links"][:6] == routed["links"]
    assert external["links"][6:] == [
        {"a": "spine1", "a_if": "eth3", "a_ip": "10.0.0.8", "b": "border1", "b_if": "eth1", "b_ip": "10.0.0.9", "mtu": 1600},
        {"a": "spine2", "a_if": "eth3", "a_ip": "10.0.0.10", "b": "border1", "b_if": "eth2", "b_ip": "10.0.0.11", "mtu": 1600},
        {"a": "border1", "a_if": "eth3", "a_ip": "10.1.0.0", "b": "ce1", "b_if": "eth1", "b_ip": "10.1.0.1", "mtu": 1500},
    ]
    assert external["nodes"]["border1"] == {
        "role": "leaf", "asn": 65103, "router_id": "10.255.0.13", "vtep": "10.254.0.13", "rmac": "02:00:00:00:04:03", "l3rd": "10.255.0.13:50001",
    }
    assert external["nodes"]["ce1"] == {"role": "ce", "asn": 65201, "router_id": "10.255.0.21", "vtep": None}


def access(host, vlan, gateway_mac, gw_if):
    vni = 10000 + vlan
    return {
        "host": host, "vlan": vlan, "vni": vni, "rt": f"65530:{vni}", "svi": f"vlan{vlan}", "subnet": f"192.168.{vlan}.0/24",
        "gateway": f"192.168.{vlan}.1", "gateway_mac": gateway_mac, "gw_if": gw_if,
    }


def test_manifests_keep_the_lab03_base_segment_and_add_the_tenant_plan(cases, lab03):
    _, e3 = lab03
    l3 = {"vrf": "tenant-a", "table": 1001, "l3vni": 50001, "l3vlan": 4001, "l3svi": "vlan4001", "l3rt": "65530:50001"}
    routed = {"leaf1": access("hosta", 10, "02:00:00:00:04:01", "vlan10"), "leaf2": access("hostb", 20, "02:00:00:00:04:02", "vlan20")}
    stretched = {"leaf1": access("hosta", 10, "02:00:00:00:00:0a", "gw10"), "leaf2": access("hostb", 10, "02:00:00:00:00:0a", "gw10")}
    external = {
        "border": "border1", "ce": "ce1", "approved": "203.0.113.0/24", "rejected": "198.51.100.0/24", "approved_ip": "203.0.113.1",
        "rejected_ip": "198.51.100.1", "return_prefix": "192.168.10.11/32", "border_mac": "02:00:00:00:04:04", "ce_mac": "02:00:00:00:04:05",
    }
    assert cases["routed"][1]["irb"] == {"case": "routed", **l3, "access": routed, "external": None}
    assert cases["external"][1]["irb"] == {"case": "external", **l3, "access": routed, "external": external}
    assert cases["stretched"][1]["irb"] == {"case": "stretched", **l3, "access": stretched, "external": None}
    for case, (_, manifest) in cases.items():
        assert {key: manifest[key] for key in ("overlay", "vni", "evpn")} == {key: e3[key] for key in ("overlay", "vni", "evpn")}
        assert "svi" not in manifest
        hostb = "192.168.10.12" if case == "stretched" else "192.168.20.12"
        assert manifest["nodes"]["hostb"] == {"role": "host", "ip": hostb, "mac": "02:00:00:00:10:12"}
        for leaf, rmac in (("leaf1", "02:00:00:00:04:01"), ("leaf2", "02:00:00:00:04:02")):
            vni = manifest["irb"]["access"][leaf]["vni"]
            router_id = e3["nodes"][leaf]["router_id"]
            assert manifest["nodes"][leaf] == {**e3["nodes"][leaf], "rd": f"{router_id}:{vni}", "rmac": rmac, "l3rd": f"{router_id}:50001"}


@pytest.mark.parametrize("case", CASES)
def test_spines_and_the_leaf_underlay_render_like_lab03(cases, lab03, case):
    out, _ = cases[case]
    e3, _ = lab03
    if case != "external":
        for spine in ("spine1", "spine2"):
            assert files(out / spine) == files(e3 / spine)
    for leaf in ("leaf1", "leaf2"):
        ipv4 = [between(root.joinpath(leaf, "frr.conf").read_text(), " address-family ipv4 unicast", " exit-address-family") for root in (out, e3)]
        assert ipv4[0] == ipv4[1]
        underlay = [root.joinpath(leaf, "bootstrap.sh").read_text().split("ip link add br0 ")[0] for root in (out, e3)]
        assert underlay[0] == underlay[1]


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("leaf", ["leaf1", "leaf2"])
def test_leaves_bind_only_their_local_segment_and_the_l3vni(cases, case, leaf):
    out, manifest = cases[case]
    segment, node = manifest["irb"]["access"][leaf], manifest["nodes"][leaf]
    conf = out.joinpath(leaf, "frr.conf").read_text()
    assert "!\nvrf tenant-a\n vni 50001\nexit-vrf\nrouter bgp " in conf
    assert between(conf, "  advertise-all-vni\n", "  exit-vni\n") == (
        f"  advertise-all-vni\n  vni {segment['vni']}\n   rd {node['rd']}\n"
        f"   route-target import {segment['rt']}\n   route-target export {segment['rt']}\n  exit-vni\n"
    )
    assert conf.endswith(
        f"exit\n!\nrouter bgp {node['asn']} vrf tenant-a\n bgp router-id {node['router_id']}\n no bgp default ipv4-unicast\n"
        " address-family l2vpn evpn\n"
        f"  rd {node['router_id']}:50001\n  route-target import 65530:50001\n  route-target export 65530:50001\n"
        " exit-address-family\nexit\n"
    )
    assert "advertise ipv4 unicast" not in conf
    boot = out.joinpath(leaf, "bootstrap.sh").read_text()
    assert f"bridge vlan add dev vx0 vid {segment['vlan']} tunnel_info id {segment['vni']}\n" in boot
    for other in manifest["irb"]["access"].values():
        if other["vni"] != segment["vni"]:
            assert not re.search(rf"\b{other['vni']}\b|vid {other['vlan']}\b", boot + conf)


@pytest.mark.parametrize(("case", "leaf"), [("routed", "leaf1"), ("routed", "leaf2"), ("external", "leaf1"), ("stretched", "leaf2")])
def test_leaf_bootstrap_builds_the_tenant_vrf_with_its_router_mac(cases, case, leaf):
    out, manifest = cases[case]
    segment, rmac, vtep = manifest["irb"]["access"][leaf], manifest["nodes"][leaf]["rmac"], manifest["nodes"][leaf]["vtep"]
    vlan, svi = segment["vlan"], segment["svi"]
    boot = lines(out, f"{leaf}/bootstrap.sh")
    expected = [
        f"ip link add br0 address {rmac} type bridge vlan_filtering 1 vlan_default_pvid 0",
        f"ip link add vx0 type vxlan local {vtep} dstport 4789 nolearning external vnifilter",
        "ip link set vx0 mtu 1500 master br0",
        "bridge link set dev vx0 learning off vlan_tunnel on",
        f"bridge vlan add dev vx0 vid {vlan}",
        f"bridge vlan add dev vx0 vid {vlan} tunnel_info id {segment['vni']}",
        f"bridge vni add dev vx0 vni {segment['vni']}",
        "ip link set eth3 master br0",
        f"bridge vlan add dev eth3 vid {vlan} pvid untagged",
        "ip link set eth3 up",
        "ip link set br0 mtu 1500 up",
        "ip link set vx0 up",
        "sysctl -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0",
        "ip link add tenant-a type vrf table 1001",
        "ip link set tenant-a up",
        "ip route add table 1001 unreachable default metric 4278198272",
        "bridge vlan add dev vx0 vid 4001",
        "bridge vlan add dev vx0 vid 4001 tunnel_info id 50001",
        "bridge vni add dev vx0 vni 50001",
        "bridge vlan add dev br0 vid 4001 self",
        f"ip link add link br0 name vlan4001 address {rmac} type vlan id 4001",
        "ip link set vlan4001 master tenant-a addrgenmode none",
        "ip link set vlan4001 up",
        f"bridge vlan add dev br0 vid {vlan} self",
        f"ip link add link br0 name {svi} address {rmac} type vlan id {vlan}",
        f"ip link set {svi} master tenant-a addrgenmode none",
        f"ip link set {svi} up",
    ]
    if case == "stretched":
        expected += [
            f"ip link add link {svi} name gw10 address 02:00:00:00:00:0a type macvlan mode private",
            "ip link set gw10 master tenant-a addrgenmode none",
            "ip addr add 192.168.10.1/24 dev gw10",
            "bridge fdb add 02:00:00:00:00:0a dev br0 self local vlan 10",
            "ip link set gw10 up",
            f"sysctl -w net.ipv4.conf.{svi}.arp_ignore=1",
            "bridge link set dev vx0 neigh_suppress on",
        ]
    else:
        expected += [f"ip addr add {segment['gateway']}/24 dev {svi}"]
    expected += ['for x in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$x"; done']
    start = boot.index(expected[0])
    assert boot[start : boot.index("cp /efl/frr.conf /etc/frr/frr.conf")] == expected


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("host", ["hosta", "hostb"])
def test_hosts_keep_their_mac_and_route_through_their_gateway(cases, case, host):
    out, manifest = cases[case]
    node = manifest["nodes"][host]
    (port,) = [link["b_if"] for link in manifest["links"] if link["b"] == host]
    (segment,) = [entry for entry in manifest["irb"]["access"].values() if entry["host"] == host]
    assert lines(out, f"{host}/bootstrap.sh") == [
        "#!/bin/sh",
        "set -eux",
        f"ip link set {port} down",
        f"sysctl -w net.ipv6.conf.{port}.disable_ipv6=1",
        f"ip link set {port} address {node['mac']}",
        f"ip address add {node['ip']}/24 dev {port}",
        f"ip link set {port} up",
        f"ip route add default via {segment['gateway']} dev {port}",
    ]


def test_border_peers_with_the_ce_only_in_the_vrf_and_exports_only_the_approved_prefix(cases):
    out, _ = cases["external"]
    conf = out.joinpath("border1", "frr.conf").read_text()
    assert between(conf, "vrf tenant-a\n", "router bgp 65103\n") == (
        "vrf tenant-a\n vni 50001\nexit-vrf\n"
        "ip prefix-list APPROVED seq 10 permit 203.0.113.0/24\n"
        "ip prefix-list RETURN seq 10 permit 192.168.10.11/32\n"
        "route-map APPROVED-ONLY permit 10\n match ip address prefix-list APPROVED\nexit\n"
        "router bgp 65103\n"
    )
    assert between(conf, "  advertise-all-vni\n", " exit-address-family\n") == "  advertise-all-vni\n exit-address-family\n"
    assert conf.endswith(
        "exit\n!\nrouter bgp 65103 vrf tenant-a\n bgp router-id 10.255.0.13\n no bgp default ipv4-unicast\n timers bgp 3 9\n"
        " neighbor 10.1.0.1 remote-as 65201\n"
        " address-family ipv4 unicast\n"
        "  neighbor 10.1.0.1 activate\n"
        "  neighbor 10.1.0.1 soft-reconfiguration inbound\n"
        "  neighbor 10.1.0.1 prefix-list APPROVED in\n"
        "  neighbor 10.1.0.1 prefix-list RETURN out\n"
        " exit-address-family\n"
        " address-family l2vpn evpn\n"
        "  rd 10.255.0.13:50001\n  route-target import 65530:50001\n  route-target export 65530:50001\n"
        "  advertise ipv4 unicast route-map APPROVED-ONLY\n"
        " exit-address-family\nexit\n"
    )
    boot = lines(out, "border1/bootstrap.sh")
    assert boot[boot.index("ip link add br0 address 02:00:00:00:04:03 type bridge vlan_filtering 1 vlan_default_pvid 0") :] == [
        "ip link add br0 address 02:00:00:00:04:03 type bridge vlan_filtering 1 vlan_default_pvid 0",
        "ip link add vx0 type vxlan local 10.254.0.13 dstport 4789 nolearning external vnifilter",
        "ip link set vx0 mtu 1500 master br0",
        "bridge link set dev vx0 learning off vlan_tunnel on",
        "ip link set br0 mtu 1500 up",
        "ip link set vx0 up",
        "sysctl -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0",
        "ip link add tenant-a type vrf table 1001",
        "ip link set tenant-a up",
        "ip route add table 1001 unreachable default metric 4278198272",
        "bridge vlan add dev vx0 vid 4001",
        "bridge vlan add dev vx0 vid 4001 tunnel_info id 50001",
        "bridge vni add dev vx0 vni 50001",
        "bridge vlan add dev br0 vid 4001 self",
        "ip link add link br0 name vlan4001 address 02:00:00:00:04:03 type vlan id 4001",
        "ip link set vlan4001 master tenant-a addrgenmode none",
        "ip link set vlan4001 up",
        "ip link set eth3 address 02:00:00:00:04:04",
        "ip link set eth3 master tenant-a",
        "ip addr add 10.1.0.0/31 dev eth3",
        "ip link set eth3 up",
        'for x in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$x"; done',
        "cp /efl/frr.conf /etc/frr/frr.conf",
        "chown frr:frr /etc/frr/frr.conf",
        "vtysh -C -f /etc/frr/frr.conf",
        "/usr/lib/frr/frrinit.sh start",
    ]


def test_ce_advertises_both_prefixes_and_accepts_only_the_return_route(cases):
    out, _ = cases["external"]
    assert lines(out, "ce1/frr.conf") == [
        "frr defaults traditional",
        "hostname ce1",
        "log file /tmp/frr.log informational",
        "ip prefix-list SEND seq 10 permit 203.0.113.0/24",
        "ip prefix-list SEND seq 20 permit 198.51.100.0/24",
        "ip prefix-list RETURN seq 10 permit 192.168.10.11/32",
        "router bgp 65201",
        " bgp router-id 10.255.0.21",
        " timers bgp 3 9",
        " neighbor 10.1.0.0 remote-as 65103",
        " address-family ipv4 unicast",
        "  network 203.0.113.0/24",
        "  network 198.51.100.0/24",
        "  neighbor 10.1.0.0 prefix-list SEND out",
        "  neighbor 10.1.0.0 prefix-list RETURN in",
        " exit-address-family",
        "exit",
    ]
    assert lines(out, "ce1/bootstrap.sh") == [
        "#!/bin/sh",
        "set -eux",
        "ip link set lo up",
        "ip addr add 10.255.0.21/32 dev lo",
        "ip addr add 203.0.113.1/24 dev lo",
        "ip addr add 198.51.100.1/24 dev lo",
        "ip link set eth1 address 02:00:00:00:04:05",
        "ip addr add 10.1.0.1/31 dev eth1",
        "ip link set eth1 up",
        "cp /efl/frr.conf /etc/frr/frr.conf",
        "chown frr:frr /etc/frr/frr.conf",
        "vtysh -C -f /etc/frr/frr.conf",
        "/usr/lib/frr/frrinit.sh start",
    ]


def test_ce_routes_and_the_handoff_stay_out_of_the_underlay(cases):
    out, manifest = cases["external"]
    loopbacks = [f"{ip}/32" for node in manifest["nodes"].values() if node["role"] in ("spine", "leaf") for ip in (node["router_id"], node["vtep"]) if ip]
    for name, node in manifest["nodes"].items():
        if node["role"] not in ("spine", "leaf"):
            continue
        conf = lines(out, f"{name}/frr.conf")
        default = conf[: conf.index(f"router bgp {node['asn']} vrf tenant-a")] if node["role"] == "leaf" else conf
        policy = {"ip prefix-list APPROVED seq 10 permit 203.0.113.0/24", "ip prefix-list RETURN seq 10 permit 192.168.10.11/32"}
        assert not [line for line in default if line not in policy and any(prefix in line for prefix in CE_PREFIXES)]
        assert [line.split()[-1] for line in conf if line.startswith("ip prefix-list FABRIC-LOOPBACKS")] == loopbacks
        boot = lines(out, f"{name}/bootstrap.sh")
        handoff = [line for line in boot if any(prefix in line for prefix in CE_PREFIXES)]
        assert handoff == (["ip addr add 10.1.0.0/31 dev eth3"] if name == "border1" else [])
        if name == "border1":
            assert boot.index("ip link set eth3 master tenant-a") < boot.index("ip addr add 10.1.0.0/31 dev eth3")
    spine = lines(out, "spine1/frr.conf")
    assert [line for line in spine if "remote-as" in line] == [
        " neighbor 10.0.0.1 remote-as 65101",
        " neighbor 10.0.0.5 remote-as 65102",
        " neighbor 10.0.0.9 remote-as 65103",
        " neighbor 10.255.0.11 remote-as 65530",
        " neighbor 10.255.0.12 remote-as 65530",
        " neighbor 10.255.0.13 remote-as 65530",
    ]
    border = lines(out, "border1/frr.conf")
    assert [line for line in border[: border.index("router bgp 65103 vrf tenant-a")] if "remote-as" in line] == [
        " neighbor 10.0.0.8 remote-as 65000",
        " neighbor 10.0.0.10 remote-as 65000",
        " neighbor 10.255.0.1 remote-as 65530",
        " neighbor 10.255.0.2 remote-as 65530",
    ]


def changed_inventory():
    data = inventory()
    data["overlay"]["asn"] = 65500
    data["mtu"] = {"fabric": 9100, "access": 9000}
    data["nodes"]["spine1"]["asn"] = data["nodes"]["spine2"]["asn"] = 64900
    data["reserved"]["nodes"]["border1"]["asn"] = 64999
    data["reserved"]["nodes"]["ce1"]["asn"] = 64601
    data["links"][4]["a_if"] = "eth7"
    data["links"][5]["b_if"] = "eth5"
    irb = data["irb"]
    irb["vrf"] = {"name": "blue", "table": 2001, "l3vni": 50002, "l3vlan": 3001}
    irb["rmac"]["leaf1"] = "02:00:00:00:05:01"
    irb["segment"] = {"vlan": 30, "vni": 10030, "subnet": "192.168.30.0/25", "host": "hostb", "ip": "192.168.30.40"}
    irb["links"][0]["a_if"], irb["links"][1]["a_if"] = "eth9", "eth8"
    irb["links"][0]["b_if"], irb["links"][1]["b_if"], irb["links"][2]["a_if"], irb["links"][2]["b_if"] = "eth4", "eth5", "eth6", "eth2"
    irb["external"].update(approved="192.0.2.0/24", rejected="198.18.0.0/24", border_mac="02:00:00:00:06:04", ce_mac="02:00:00:00:06:05")
    return data


def test_inventory_changes_propagate_to_every_case(tmp_path, use_inventory):
    use_inventory(changed_inventory())
    out = {case: tmp_path / case for case in CASES}
    manifests = {case: render(lab, "t4", out[case]) for case, lab in CASES.items()}
    for case, root in out.items():
        text = "".join(path.read_text() for path in sorted(root.rglob("*")) if path.is_file())
        for stale in ("tenant-a", "50001", "4001", "65530", "1500", "1600", "203.0.113.", "198.51.100.", "02:00:00:00:04:01"):
            assert stale not in text, (case, stale)
        assert manifests[case]["irb"]["l3rt"] == "65500:50002"
        assert {link["mtu"] for link in manifests[case]["links"]} == ({9100, 9000})
    external = out["external"]
    leaf1, leaf2 = external.joinpath("leaf1", "bootstrap.sh").read_text(), external.joinpath("leaf2", "bootstrap.sh").read_text()
    for line in (
        "ip link add br0 address 02:00:00:00:05:01 type bridge vlan_filtering 1 vlan_default_pvid 0",
        "ip link set vx0 mtu 9000 master br0",
        "ip link set eth7 master br0",
        "ip link set br0 mtu 9000 up",
        "ip link add blue type vrf table 2001",
        "ip route add table 2001 unreachable default metric 4278198272",
        "bridge vlan add dev vx0 vid 3001 tunnel_info id 50002",
        "ip link add link br0 name vlan3001 address 02:00:00:00:05:01 type vlan id 3001",
        "ip addr add 192.168.10.1/24 dev vlan10",
    ):
        assert line + "\n" in leaf1
    assert "bridge vlan add dev vx0 vid 30 tunnel_info id 10030\n" in leaf2
    assert "ip addr add 192.168.30.1/25 dev vlan30\n" in leaf2
    assert external.joinpath("hostb", "bootstrap.sh").read_text().endswith(
        "ip address add 192.168.30.40/25 dev eth5\nip link set eth5 up\nip route add default via 192.168.30.1 dev eth5\n"
    )
    conf = external.joinpath("leaf2", "frr.conf").read_text()
    assert "  vni 10030\n   rd 10.255.0.12:10030\n   route-target import 65500:10030\n" in conf
    assert "vrf blue\n vni 50002\nexit-vrf\n" in conf
    assert "router bgp 65102 vrf blue\n" in conf and "  rd 10.255.0.12:50002\n  route-target import 65500:50002\n" in conf
    border = external.joinpath("border1", "frr.conf").read_text()
    assert " neighbor 10.1.0.1 remote-as 64601\n" in border and "ip prefix-list APPROVED seq 10 permit 192.0.2.0/24\n" in border
    assert " neighbor 10.0.0.8 remote-as 64900\n" in border
    assert " neighbor 10.0.0.9 remote-as 64999\n" in external.joinpath("spine1", "frr.conf").read_text()
    boot = external.joinpath("border1", "bootstrap.sh").read_text()
    assert "ip link set eth6 address 02:00:00:00:06:04\nip link set eth6 master blue\nip addr add 10.1.0.0/31 dev eth6\n" in boot
    ce = external.joinpath("ce1", "bootstrap.sh").read_text()
    assert "ip addr add 192.0.2.1/24 dev lo\nip addr add 198.18.0.1/24 dev lo\nip link set eth2 address 02:00:00:00:06:05\n" in ce
    assert " neighbor 10.1.0.0 remote-as 64999\n" in external.joinpath("ce1", "frr.conf").read_text()
    assert manifests["external"]["links"][6:] == [
        {"a": "spine1", "a_if": "eth9", "a_ip": "10.0.0.8", "b": "border1", "b_if": "eth4", "b_ip": "10.0.0.9", "mtu": 9100},
        {"a": "spine2", "a_if": "eth8", "a_ip": "10.0.0.10", "b": "border1", "b_if": "eth5", "b_ip": "10.0.0.11", "mtu": 9100},
        {"a": "border1", "a_if": "eth6", "a_ip": "10.1.0.0", "b": "ce1", "b_if": "eth2", "b_ip": "10.1.0.1", "mtu": 9000},
    ]
    stretched = out["stretched"].joinpath("leaf2", "bootstrap.sh").read_text()
    assert "ip link add link vlan10 name gw10 address 02:00:00:00:00:0a type macvlan mode private\n" in stretched


@pytest.mark.parametrize("lab", CASES.values())
def test_render_rejects_an_invalid_irb_block_before_writing(tmp_path, use_inventory, lab):
    data = inventory()
    data["irb"]["links"][0]["a_if"] = "eth1"
    use_inventory(data)
    with pytest.raises(ValueError, match="already used in links"):
        render(lab, "t4", tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_ce_host_routes_use_the_exact_address_for_policy_and_traffic(tmp_path, use_inventory):
    data = inventory()
    data["irb"]["external"].update(approved="203.0.113.42/32", rejected="198.51.100.7/32")
    use_inventory(data)
    out = tmp_path / "single"
    external = render(CASES["external"], "t4", out)["irb"]["external"]
    for role, ip in (("approved", "203.0.113.42"), ("rejected", "198.51.100.7")):
        assert external[role + "_ip"] == ip
        assert f"ip addr add {ip}/32 dev lo" in lines(out, "ce1/bootstrap.sh")
        assert f"  network {ip}/32" in lines(out, "ce1/frr.conf")


def test_the_ce_return_route_stays_with_hosta_when_links_are_reordered(tmp_path, use_inventory):
    data = inventory()
    data["links"].reverse()
    use_inventory(data)
    manifest = render(CASES["external"], "t4", tmp_path / "valid")
    assert manifest["irb"]["external"]["return_prefix"] == f"{manifest['nodes']['hosta']['ip']}/32"
    data["irb"]["segment"].update(host="hosta", ip="192.168.20.11")
    use_inventory(data)
    with pytest.raises(ValueError, match="irb.segment.host.*hostb"):
        render(CASES["external"], "t4", tmp_path / "invalid")
    assert not (tmp_path / "invalid").exists()


@pytest.mark.parametrize("lab", CASES.values())
def test_the_render_command_writes_the_same_files_as_render(tmp_path, lab):
    proc = subprocess.run(
        [sys.executable, "-m", "scripts.render", lab, "--run-id", "cli", "--out", str(tmp_path / "cli")],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout) == render(lab, "cli", tmp_path / "module")
    assert files(tmp_path / "cli") == files(tmp_path / "module")
