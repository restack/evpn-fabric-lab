import pytest
import yaml

from scripts.render import INVENTORY, parse_inventory, render

PHASE0 = "00-compatibility"
LEAVES = {
    "leaf1": {"router_id": "10.255.0.11", "vtep": "10.254.0.11", "uplinks": ["10.0.0.0", "10.0.0.2"]},
    "leaf2": {"router_id": "10.255.0.12", "vtep": "10.254.0.12", "uplinks": ["10.0.0.4", "10.0.0.6"]},
}
SPINES = {"spine1": "10.255.0.1", "spine2": "10.255.0.2"}


@pytest.fixture(scope="module")
def labs(tmp_path_factory):
    root = tmp_path_factory.mktemp("labs")
    return {
        "p0": (root / "p0", render(PHASE0, "m0", root / "p0")),
        "l1": (root / "l1", render("01-l3-clos", "m0", root / "l1")),
    }


def conf(labs, lab: str, relative: str) -> list[str]:
    out, _ = labs[lab]
    return out.joinpath(relative).read_text().splitlines()


def block(lines: list[str], header: str, end: str) -> list[str]:
    start = lines.index(header)
    return lines[start + 1 : lines.index(end, start)]


def test_phase0_renders_deterministically(tmp_path):
    render(PHASE0, "abc", tmp_path / "a")
    render(PHASE0, "abc", tmp_path / "b")
    first = {path.relative_to(tmp_path / "a"): path.read_bytes() for path in (tmp_path / "a").rglob("*") if path.is_file()}
    second = {path.relative_to(tmp_path / "b"): path.read_bytes() for path in (tmp_path / "b").rglob("*") if path.is_file()}
    assert first == second


def test_phase0_manifest_adds_the_overlay_to_the_shared_underlay(labs):
    _, p0 = labs["p0"]
    _, l1 = labs["l1"]
    assert (p0["name"], p0["overlay"], p0["vni"]) == ("efl-p0-m0", "ibgp", 10010)
    assert p0["links"] == l1["links"]
    assert p0["evpn"] == {
        "asn": 65530,
        "rt": "65530:10010",
        "local_preference": 175,
        "vlan": 10,
        "vni": 10010,
        "bridge": "br0",
        "vxlan": "vx0",
    }
    assert p0["nodes"]["hosta"] == {"role": "host", "ip": "192.168.10.11", "mac": "02:00:00:00:10:11"}
    assert p0["nodes"]["hostb"] == {"role": "host", "ip": "192.168.10.12", "mac": "02:00:00:00:10:12"}
    for name, leaf in LEAVES.items():
        assert p0["nodes"][name] == {**l1["nodes"][name], "rd": f"{leaf['router_id']}:10010"}
    for name in SPINES:
        assert p0["nodes"][name] == l1["nodes"][name]


@pytest.mark.parametrize("node", [*SPINES, *LEAVES])
def test_overlay_leaves_the_underlay_policy_untouched(labs, node):
    p0 = conf(labs, "p0", f"{node}/frr.conf")
    l1 = conf(labs, "l1", f"{node}/frr.conf")
    header = " address-family ipv4 unicast"
    assert block(p0, header, " exit-address-family") == block(l1, header, " exit-address-family")
    assert [line for line in p0 if line.startswith("ip prefix-list")] == [line for line in l1 if line.startswith("ip prefix-list")]


@pytest.mark.parametrize("name", LEAVES)
def test_leaf_runs_evpn_only_on_loopback_sessions_to_both_reflectors(labs, name):
    leaf = LEAVES[name]
    lines = conf(labs, "p0", f"{name}/frr.conf")
    sessions = [line for line in lines if line.startswith(" neighbor ")]
    expected = [f" neighbor {ip} remote-as 65000" for ip in leaf["uplinks"]]
    for rr in SPINES.values():
        expected += [
            f" neighbor {rr} remote-as 65530",
            f" neighbor {rr} local-as 65530 no-prepend replace-as",
            f" neighbor {rr} update-source {leaf['router_id']}",
        ]
    assert sessions == expected
    assert " no bgp default ipv4-unicast" in lines
    ipv4 = block(lines, " address-family ipv4 unicast", " exit-address-family")
    assert not [line for line in ipv4 if any(line.startswith(f"  neighbor {rr} ") for rr in SPINES.values())]
    evpn = block(lines, " address-family l2vpn evpn", " exit-address-family")
    expected_evpn = []
    for rr in SPINES.values():
        expected_evpn += [f"  neighbor {rr} activate", f"  neighbor {rr} route-map EVPN-OUT out"]
    assert evpn == expected_evpn + [
        "  advertise-all-vni",
        "  vni 10010",
        f"   rd {leaf['router_id']}:10010",
        "   route-target import 65530:10010",
        "   route-target export 65530:10010",
        "  exit-vni",
    ]
    assert block(lines, "route-map EVPN-OUT permit 10", "exit") == [" set local-preference 175"]


@pytest.mark.parametrize("name", SPINES)
def test_spine_reflects_evpn_for_both_leaves_without_local_vnis(labs, name):
    lines = conf(labs, "p0", f"{name}/frr.conf")
    evpn = block(lines, " address-family l2vpn evpn", " exit-address-family")
    expected = []
    for leaf in LEAVES.values():
        expected += [f"  neighbor {leaf['router_id']} activate", f"  neighbor {leaf['router_id']} route-reflector-client"]
    assert evpn == expected
    for leaf in LEAVES.values():
        assert f" neighbor {leaf['router_id']} local-as 65530 no-prepend replace-as" in lines
        assert f" neighbor {leaf['router_id']} update-source {SPINES[name]}" in lines
    assert not [line for line in lines if "route-map" in line or "vni" in line]


@pytest.mark.parametrize("name", LEAVES)
def test_leaf_bootstrap_builds_one_vlan_aware_bridge_and_vxlan_device_on_its_vtep(labs, name):
    lines = conf(labs, "p0", f"{name}/bootstrap.sh")
    start = lines.index("ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0")
    assert lines[start : lines.index("cp /efl/frr.conf /etc/frr/frr.conf")] == [
        "ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0",
        f"ip link add vx0 type vxlan local {LEAVES[name]['vtep']} dstport 4789 nolearning external vnifilter",
        "ip link set vx0 mtu 1500 master br0",
        "bridge link set dev vx0 learning off vlan_tunnel on",
        "bridge vlan add dev vx0 vid 10",
        "bridge vlan add dev vx0 vid 10 tunnel_info id 10010",
        "bridge vni add dev vx0 vni 10010",
        "ip link set eth3 master br0",
        "bridge vlan add dev eth3 vid 10 pvid untagged",
        "ip link set eth3 up",
        "ip link set br0 up",
        "ip link set vx0 up",
    ]
    assert lines.index(f"ip address add {LEAVES[name]['vtep']}/32 dev lo") < start


def test_spine_bootstrap_has_no_overlay_devices(labs):
    assert conf(labs, "p0", "spine1/bootstrap.sh") == conf(labs, "l1", "spine1/bootstrap.sh")


@pytest.mark.parametrize(("host", "ip", "mac"), [("hosta", "192.168.10.11", "02:00:00:00:10:11"), ("hostb", "192.168.10.12", "02:00:00:00:10:12")])
def test_hosts_stay_silent_until_addressed_with_pinned_macs(labs, host, ip, mac):
    assert conf(labs, "p0", f"{host}/bootstrap.sh") == [
        "#!/bin/sh",
        "set -eux",
        "ip link set eth1 down",
        "sysctl -w net.ipv6.conf.eth1.disable_ipv6=1",
        f"ip link set eth1 address {mac}",
        f"ip address add {ip}/24 dev eth1",
        "ip link set eth1 up",
    ]


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("asn", 65101, "must differ"),
        ("asn", 65000, "must differ"),
        ("asn", 70000, "overlay.asn"),
        ("local_preference", -1, "overlay.local_preference"),
    ],
)
def test_inventory_rejects_an_unusable_overlay(field, value, message):
    data = yaml.safe_load(INVENTORY.read_text())
    data["overlay"][field] = value
    with pytest.raises(ValueError, match=message):
        parse_inventory(data)
