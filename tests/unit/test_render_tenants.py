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


@pytest.fixture(params=["routed", "stretched"])
def tenant_lab(request, tmp_path):
    from scripts.render import render

    case = request.param
    lab = "05-multi-tenancy" + ("-stretched" if case == "stretched" else "")
    return tmp_path, render(lab, "sample", tmp_path), case


def test_manifest_has_tenant_scoped_addresses_and_identifiers(tenant_lab):
    _, manifest, case = tenant_lab
    assert "irb" not in manifest and "vni" not in manifest
    assert manifest["evpn"] == {"asn": 65530, "local_preference": 175, "bridge": "br0", "vxlan": "vx0"}
    assert manifest["tenancy"]["case"] == case
    tenants = manifest["tenancy"]["tenants"]
    assert [tenant["vrf"] for tenant in tenants] == ["tenant-a", "tenant-b"]
    assert [tenant["pattern"] for tenant in tenants] == ["aa", "cc"]
    assert [tenant["table"] for tenant in tenants] == [1001, 1002]
    assert len(manifest["nodes"]) == len(manifest["links"]) == 8
    for leaf in ("leaf1", "leaf2"):
        assert set(manifest["nodes"][leaf]) == {"role", "asn", "router_id", "vtep", "rmac"}
        for tenant in tenants:
            entry = tenant["access"][leaf]
            assert entry["rd"] == f"{manifest['nodes'][leaf]['router_id']}:{entry['vni']}"
            assert entry["rt"] == f"65530:{entry['vni']}"
            assert tenant["l3rds"][leaf] == f"{manifest['nodes'][leaf]['router_id']}:{tenant['l3vni']}"
            assert entry["port"] == ("eth3" if tenant is tenants[0] else "eth4")
            assert entry["host_if"] == "eth1"
    assert manifest["nodes"]["hosta"]["ip"] == manifest["nodes"]["hostc"]["ip"] == "192.168.10.11"
    assert manifest["nodes"]["hostb"]["ip"] == manifest["nodes"]["hostd"]["ip"] == (
        "192.168.20.12" if case == "routed" else "192.168.10.12"
    )
    assert tenants[1]["access"]["leaf2"]["vni"] == (10120 if case == "routed" else 10110)


def test_frr_and_bootstrap_use_only_the_local_tenant_bindings(tenant_lab):
    out, manifest, case = tenant_lab
    for leaf in ("leaf1", "leaf2"):
        conf = (out / leaf / "frr.conf").read_text()
        boot = (out / leaf / "bootstrap.sh").read_text()
        rmac = manifest["nodes"][leaf]["rmac"]
        assert conf.count("  vni ") == 2
        assert "advertise ipv4" not in conf and "redistribute" not in conf
        assert boot.count("type bridge") == boot.count("type vxlan") == 1
        assert "nolearning external vnifilter" in boot
        assert "ip link set br0 mtu 1500 up" in boot
        assert "ip link set vx0 mtu 1500 master br0" in boot
        for tenant in manifest["tenancy"]["tenants"]:
            access = tenant["access"][leaf]
            assert f"vrf {tenant['vrf']}\n vni {tenant['l3vni']}\nexit-vrf" in conf
            assert f"  rd {tenant['l3rds'][leaf]}" in conf
            assert f"  route-target import {tenant['l3rt']}" in conf
            assert f"   rd {access['rd']}" in conf
            assert f"   route-target import {access['rt']}" in conf
            assert f"ip route add table {tenant['table']} unreachable default metric 4278198272" in boot
            assert f"name {tenant['l3svi']} address {rmac} type vlan id {tenant['l3vlan']}" in boot
            assert f"ip link set {tenant['l3svi']} master {tenant['vrf']} addrgenmode none" in boot
            assert f"ip link set {access['svi']} master {tenant['vrf']} addrgenmode none" in boot
            assert f"bridge vlan add dev {access['port']} vid {access['vlan']} pvid untagged" in boot
            assert f"bridge vlan add dev vx0 vid {access['vlan']} tunnel_info id {access['vni']}" in boot
            assert f"ip addr add {access['gateway']}/24 dev {access['gw_if']}" in boot
            if case == "routed":
                assert f"name {access['svi']} address {access['gateway_mac']} type vlan id {access['vlan']}" in boot
                assert "macvlan" not in boot
            else:
                assert f"name {access['gw_if']} address {access['gateway_mac']} type macvlan mode private" in boot
                assert f"bridge fdb add {access['gateway_mac']} dev br0 self local vlan {access['vlan']}" in boot
                assert f"net.ipv4.conf.{access['svi']}.arp_ignore=1" in boot
                assert "bridge link set dev vx0 neigh_suppress on" in boot
            host = (out / access["host"] / "bootstrap.sh").read_text()
            assert f"ip link set {access['host_if']} address {manifest['nodes'][access['host']]['mac']}" in host
            assert f"ip route add default via {access['gateway']} dev {access['host_if']}" in host


@pytest.mark.parametrize("case", ["routed", "stretched"])
@pytest.mark.parametrize("mtu", [1280, 9000])
def test_overrides_preserve_address_identity_and_pin_mtu(tmp_path, monkeypatch, case, mtu):
    from scripts.render import render

    data = inventory()
    data["segment"]["subnet"] = "172.20.10.0/25"
    data["nodes"]["hosta"]["ip"] = "172.20.10.19"
    data["nodes"]["hostb"]["ip"] = "172.20.10.29"
    data["irb"]["segment"].update(subnet="172.20.20.0/25", ip="172.20.20.39")
    data["irb"]["vrf"]["name"] = "red"
    data["tenancy"]["vrf"]["name"] = "blue"
    data["tenancy"]["links"][0].update(a_if="eth8", b_if="eth7")
    data["links"][4].update(a_if="eth6", b_if="eth9")
    data["mtu"].update(access=mtu, fabric=mtu + 50)
    source = tmp_path / "input.yaml"
    source.write_text(yaml.safe_dump(data, sort_keys=False))
    monkeypatch.setattr("scripts.render.INVENTORY", source)
    lab = "05-multi-tenancy" + ("-stretched" if case == "stretched" else "")
    out = tmp_path / "out"
    manifest = render(lab, "sample", out)
    assert manifest["nodes"]["hostc"]["ip"] == "172.20.10.19"
    assert manifest["nodes"]["hostd"]["ip"] == ("172.20.20.39" if case == "routed" else "172.20.10.29")
    assert [t["vrf"] for t in manifest["tenancy"]["tenants"]] == ["red", "blue"]
    assert all(link["mtu"] == (mtu + 50 if link["a_ip"] else mtu) for link in manifest["links"])
    boot = (out / "leaf1/bootstrap.sh").read_text()
    assert f"ip link set br0 mtu {mtu} up" in boot
    assert f"ip link set vx0 mtu {mtu} master br0" in boot
    assert "bridge vlan add dev eth8 vid 110 pvid untagged" in boot
    assert "bridge vlan add dev eth6 vid 10 pvid untagged" in boot
    assert "ip address add 172.20.10.19/25 dev eth7" in (out / "hostc/bootstrap.sh").read_text()
    assert "ip address add 172.20.10.19/25 dev eth9" in (out / "hosta/bootstrap.sh").read_text()


def test_committed_tenancy_matches_the_lab_allocations():
    assert yaml.safe_load(INVENTORY.read_text())["tenancy"] == TENANCY


@pytest.mark.parametrize("field", list(TENANCY))
def test_tenancy_requires_every_field(field):
    data = inventory()
    data["tenancy"].pop(field)
    with pytest.raises(ValueError, match="missing keys"):
        parse(data)


@pytest.mark.parametrize(("path", "value"), [
    ("nodes.hostb.ip", "192.168.10.11"),
    ("nodes.hosta.ip", "192.168.10.1"),
    ("nodes.hosta.ip", "192.168.10.11\nexit"),
    ("irb.segment.ip", "192.168.20.1"),
    ("irb.rmac.leaf1", "02:00:00:00:10:11"),
    ("irb.rmac.leaf1", "01:00:00:00:04:01"),
    ("irb.vrf.name", "blue\nexit"),
    ("irb.vrf.l3vni", 65536),
    ("mtu.fabric", 1549),
    ("mtu.access", True),
    ("nodes.hostc", {"role": "host", "ip": "192.168.10.11", "mac": "02:00:00:00:11:11"}),
])
def test_shared_parser_still_rejects_invalid_base_inventory(path, value):
    data = inventory()
    put(data, path, value)
    with pytest.raises(ValueError):
        parse(data)


@pytest.mark.parametrize("case", ["routed", "stretched"])
def test_plan_is_pure_and_does_not_mutate_the_shared_fabric(case):
    from scripts.render_tenants import plan

    data = inventory()
    original = copy.deepcopy(data)
    fabric = parse_inventory(data)
    _, planned = plan(case, data, fabric)
    assert data == original
    assert len(fabric.nodes) == 6 and len(fabric.links) == 6
    assert planned.manifest["case"] == case
    assert str(fabric.nodes["hostb"].ip) == "192.168.10.12"


@pytest.mark.parametrize("tenancy", [None, {"vrf": "broken"}, {}])
def test_invalid_tenancy_is_rejected_before_output(tmp_path, monkeypatch, tenancy):
    from scripts.render import render

    data = inventory()
    data["tenancy"] = tenancy
    source = tmp_path / "input.yaml"
    source.write_text(yaml.safe_dump(data, sort_keys=False))
    monkeypatch.setattr("scripts.render.INVENTORY", source)
    with pytest.raises(ValueError, match="tenancy"):
        render("05-multi-tenancy", "sample", tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_earlier_labs_ignore_optional_tenancy(tmp_path, monkeypatch):
    from scripts.render import render
    from scripts.runtime import LABS

    data = inventory()
    data.pop("tenancy")
    source = tmp_path / "input.yaml"
    source.write_text(yaml.safe_dump(data, sort_keys=False))
    for lab, spec in LABS.items():
        if spec.tenant_case:
            continue
        out = tmp_path / "original" / lab
        render(lab, "sample", out)
        with monkeypatch.context() as patch:
            patch.setattr("scripts.render.INVENTORY", source)
            other = tmp_path / "without-tenancy" / lab
            render(lab, "sample", other)
        assert {p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()} == {
            p.relative_to(other): p.read_bytes() for p in other.rglob("*") if p.is_file()
        }
