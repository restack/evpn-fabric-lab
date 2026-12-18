import json
import subprocess
import sys

import pytest
import yaml

from scripts import render
from tests.unit.test_render import files

LAB = "07-failure-convergence"


def test_convergence_combines_routed_tenants_filtered_border_and_stretched_segment(tmp_path):
    external = render.render("04-irb-external", "external", tmp_path / "external")
    routed = render.render("05-multi-tenancy", "routed", tmp_path / "routed")
    out = tmp_path / "combined"
    manifest = render.render(LAB, "combined", out)
    assert json.loads((out / "manifest.json").read_text()) == manifest
    assert manifest["irb"] == external["irb"]
    assert manifest["tenancy"] == routed["tenancy"]
    assert manifest["evpn"] == routed["evpn"] | {"df": "set"}
    assert manifest["nodes"] == routed["nodes"] | external["nodes"] | {
        "hoste": {"role": "host", "ip": "192.168.30.11", "mac": "02:00:00:00:07:11"},
        "hostf": {"role": "host", "ip": "192.168.30.12", "mac": "02:00:00:00:07:12"},
    }
    assert manifest["convergence"] == {
        "vlan": 210, "vni": 10210, "rt": "65530:10210", "subnet": "192.168.30.0/24",
        "rds": {"leaf1": "10.255.0.11:10210", "leaf2": "10.255.0.12:10210", "border1": "10.255.0.13:10210"},
        "move_bridge": "brmove", "bad_vni": 10211, "bad_rt": "65530:50011",
    }
    assert len(manifest["links"]) == 14
    assert all(link in manifest["links"] for link in external["links"] + routed["links"])
    topology = yaml.safe_load((out / "topology.clab.yml").read_text())["topology"]
    assert topology["links"][-3:] == [
        {"endpoints": ["leaf1:eth5", "hoste:eth1"], "mtu": 1500},
        {"endpoints": ["leaf2:eth5", "hostf:eth1"], "mtu": 1500},
        {"endpoints": ["border1:eth4", "hostf:eth2"], "mtu": 1500},
    ]
    for node, spec in manifest["nodes"].items():
        script = (out / node / "bootstrap.sh").read_text()
        if spec["role"] == "host":
            continue
        config = (out / node / "frr.conf").read_text()
        assert ("bfdd=yes" in script) == (node in ("spine1", "spine2", "leaf1"))
        assert "bfd" not in config
        if spec["role"] != "leaf":
            continue
        assert "external vnifilter df set" in script
        assert "vid 210 tunnel_info id 10210" in script
        assert "vlan210" not in script
        assert "vni 10210\n   rd " + manifest["convergence"]["rds"][node] in config
        assert "route-target import 65530:10210" in config
        assert "route-target export 65530:10210" in config
        assert ("vrf tenant-b" in config) == (node != "border1")
        assert ("advertise ipv4 unicast route-map APPROVED-ONLY" in config) == (node == "border1")
    assert (out / "ce1/frr.conf").read_bytes() == (tmp_path / "external/ce1/frr.conf").read_bytes()


def test_convergence_only_active_member_forwards(tmp_path):
    render.render(LAB, "move", tmp_path)
    source = (tmp_path / "hoste/bootstrap.sh").read_text()
    script = (tmp_path / "hostf/bootstrap.sh").read_text()
    assert "ip address add 192.168.30.11/24 dev eth1" in source
    assert "route add default" not in source + script
    assert "brmove address 02:00:00:00:07:12 type bridge vlan_filtering 1 vlan_default_pvid 0" in script
    for member in ("eth1", "eth2"):
        assert f"ip link set {member} master brmove" in script
        assert f"ip link set {member} up" in script
    assert [line for line in script.splitlines() if line.startswith("bridge vlan")] == [
        "bridge vlan add dev brmove vid 1 pvid untagged self",
        "bridge vlan add dev eth1 vid 1 pvid untagged",
    ]
    assert "ip link set dev brmove mtu 1500 up" in script
    assert "ip address add 192.168.30.12/24 dev brmove" in script


@pytest.fixture
def inventory(tmp_path, monkeypatch):
    data = yaml.safe_load(render.INVENTORY.read_text())
    monkeypatch.setattr(render, "INVENTORY", tmp_path / "fabric.yaml")
    return data


@pytest.mark.parametrize("old,new", [("border1", "edge1"), ("ce1", "wan1")])
def test_unsupported_border_or_ce_rejected_before_writing_files(inventory, tmp_path, old, new):
    render.INVENTORY.write_text(yaml.safe_dump(inventory).replace(old, new))
    with pytest.raises(ValueError, match="border1 and ce1"):
        render.render(LAB, "rename", tmp_path / "out")
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("network,first,second", [
    ("126.0.0.0/7", "126.1.1.11", "127.1.1.12"),
    ("224.0.0.0/3", "224.1.1.11", "224.1.1.12"),
    ("224.0.0.0/3", "240.1.1.11", "240.1.1.12"),
    ("169.254.0.0/15", "169.254.1.11", "169.255.1.12"),
])
def test_mobility_addresses_must_be_unicast_even_in_a_mixed_prefix(inventory, tmp_path, network, first, second):
    segment = inventory["convergence"]
    segment["subnet"] = network
    segment["hosts"]["hoste"]["ip"] = first
    segment["hosts"]["hostf"]["ip"] = second
    render.INVENTORY.write_text(yaml.safe_dump(inventory))
    with pytest.raises(ValueError, match=r"convergence\.hosts\.host[ef]\.ip"):
        render.render(LAB, "address", tmp_path / "out")


def test_bridge_named_like_a_link_option_is_explicit(inventory, tmp_path):
    inventory["convergence"]["move_bridge"] = "mtu"
    render.INVENTORY.write_text(yaml.safe_dump(inventory))
    render.render(LAB, "keyword", tmp_path)
    bootstrap = (tmp_path / "hostf/bootstrap.sh").read_text()
    assert "ip link add name mtu address 02:00:00:00:07:12 type bridge" in bootstrap
    assert "ip link set dev mtu mtu 1500 up" in bootstrap


def test_overrides_follow_inventory_and_link_endpoints(inventory, tmp_path):
    inventory["overlay"]["asn"] = 65400
    inventory["mtu"] = {"access": 1400, "fabric": 1550}
    inventory["nodes"]["leaf1"]["router_id"] = "10.255.1.1"
    inventory["irb"]["external"]["approved"] = "172.19.0.0/24"
    inventory["tenancy"]["vrf"]["l3vni"] = 52002
    segment = inventory["convergence"]
    segment.update(vlan=311, vni=10311, subnet="172.16.30.0/26", move_bridge="brtest", bad_vni=10312, bad_rt_suffix=52003)
    segment["hosts"]["hoste"].update(ip="172.16.30.31", mac="02:00:00:00:07:31")
    segment["hosts"]["hostf"].update(ip="172.16.30.32", mac="02:00:00:00:07:32")
    for index, link in enumerate(segment["links"], 6):
        link.update(a_if=f"eth{index}", b_if=f"eth{index + 10}")
    segment["links"].reverse()
    render.INVENTORY.write_text(yaml.safe_dump(inventory))
    manifest = render.render(LAB, "override", tmp_path)
    assert manifest["convergence"] == {
        "vlan": 311, "vni": 10311, "rt": "65400:10311", "subnet": "172.16.30.0/26",
        "rds": {"leaf1": "10.255.1.1:10311", "leaf2": "10.255.0.12:10311", "border1": "10.255.0.13:10311"},
        "move_bridge": "brtest", "bad_vni": 10312, "bad_rt": "65400:52003",
    }
    assert manifest["irb"]["external"]["approved_ip"] == "172.19.0.1"
    assert manifest["tenancy"]["tenants"][1]["l3rt"] == "65400:52002"
    for link in segment["links"]:
        script = (tmp_path / link["a"] / "bootstrap.sh").read_text()
        assert f"bridge vlan add dev {link['a_if']} vid 311 pvid untagged" in script
        assert "vid 311 tunnel_info id 10311" in script
        assert "route-target import 65400:10311" in (tmp_path / link["a"] / "frr.conf").read_text()
    assert "ip address add 172.16.30.31/26 dev eth16" in (tmp_path / "hoste/bootstrap.sh").read_text()
    script = (tmp_path / "hostf/bootstrap.sh").read_text()
    assert "brtest address 02:00:00:00:07:32" in script
    assert "ip address add 172.16.30.32/26 dev brtest" in script
    assert "ip link set dev brtest mtu 1400 up" in script
    assert "bridge vlan add dev eth17 vid 1 pvid untagged" in script
    assert "ip link set eth18 master brtest" in script
    assert "bridge vlan add dev eth18" not in script


@pytest.mark.parametrize(("path", "value"), [
    ("vlan", 10), ("vlan", 20), ("vlan", 110), ("vlan", 4001), ("vlan", 4002),
    ("vlan", True), ("vlan", 4095), ("vni", 0), ("vni", 65536), ("vni", 10010),
    ("vni", 10120), ("vni", 50002), ("bad_vni", 10210), ("bad_vni", 50001),
    ("bad_rt_suffix", 50001), ("bad_rt_suffix", 50002), ("bad_rt_suffix", "123"),
    ("subnet", "192.168.10.0/23"), ("subnet", "192.168.20.0/24"), ("subnet", "10.0.0.0/8"),
    ("subnet", "203.0.113.0/24"), ("subnet", "198.51.100.0/24"),
    ("move_bridge", "eth1"), ("move_bridge", "brtest;id"), ("move_bridge", "lo"),
    ("move_bridge", "all"), ("move_bridge", "default"),
    ("hosts.hoste.ip", "192.168.30.12"), ("hosts.hoste.ip", "192.168.30.0"),
    ("hosts.hostf.ip", "192.168.30.255"), ("hosts.hostf.ip", "192.168.20.12"),
    ("hosts.hostf.gateway", "192.168.30.1"), ("hosts.hoste.mac", "00:00:00:00:00:00"),
    ("hosts.hoste.mac", "03:00:00:00:07:11"), ("hosts.hoste.mac", "02:00:00:00:07:12"),
    ("hosts.hostf.mac", "02:00:00:00:04:03"), ("hosts.hostf.mac", "02:00:00:00:05:02"),
    ("hosts.hostf.mac", "02:00:00:00:11:12"), ("hosts.hostf.mac", "02:00:00:00:10:11"),
    ("links.0.a_if", "eth4"), ("links.1.a_if", "eth3"), ("links.2.a_if", "eth3"),
    ("links.2.b_if", "eth1"), ("links.2.b_if", "eth0"), ("links.2.b", "hoste"),
    ("links", []), ("unknown", 1),
])
def test_reject_invalid_convergence_inventory(inventory, tmp_path, path, value):
    target = inventory["convergence"]
    *parents, key = path.split(".")
    for part in parents:
        target = target[int(part)] if isinstance(target, list) else target[part]
    target[key] = value
    render.INVENTORY.write_text(yaml.safe_dump(inventory))
    with pytest.raises(ValueError, match="convergence"):
        render.render(LAB, "invalid", tmp_path)
    assert not (tmp_path / "manifest.json").exists()


def test_convergence_data_only_required_in_lab_seven(inventory, tmp_path):
    del inventory["convergence"]
    render.INVENTORY.write_text(yaml.safe_dump(inventory))
    render.render("05-multi-tenancy", "routed", tmp_path)
    with pytest.raises(ValueError, match="convergence"):
        render.render(LAB, "missing", tmp_path)


@pytest.mark.parametrize("lab", ["05-multi-tenancy", "05-multi-tenancy-stretched", LAB])
def test_cli_recognizes_hosts_from_composed_plans(tmp_path, lab):
    cli = tmp_path / "cli"
    module = tmp_path / "module"
    result = subprocess.run(
        [sys.executable, "-B", "-m", "scripts.render", lab, "--run-id", "cli", "--out", str(cli)],
        cwd=render.ROOT, capture_output=True, text=True, check=True,
    )
    assert json.loads(result.stdout) == render.render(lab, "cli", module)
    assert files(cli) == files(module)
