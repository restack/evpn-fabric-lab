import copy
import difflib
import json
import re

import pytest
import yaml

from scripts import eve_plan, render
from tests.integration import test_imet_join as join

LAB = "03-evpn-l2"
BASE_CABLING = [
    ["1", "spine1", "eth1", "", "leaf1", "eth1", "", "1600", "10.0.0.0/31"],
    ["2", "spine2", "eth1", "", "leaf1", "eth2", "", "1600", "10.0.0.2/31"],
    ["3", "spine1", "eth2", "", "leaf2", "eth1", "", "1600", "10.0.0.4/31"],
    ["4", "spine2", "eth2", "", "leaf2", "eth2", "", "1600", "10.0.0.6/31"],
    ["5", "leaf1", "eth3", "", "hosta", "eth1", "", "1500", "VLAN 10 untagged, VNI 10010"],
    ["6", "leaf2", "eth3", "", "hostb", "eth1", "", "1500", "VLAN 10 untagged, VNI 10010"],
]
LEAF3_CABLING = [
    ["7", "spine1", "eth3", "", "leaf3", "eth1", "", "1600", "10.0.0.12/31"],
    ["8", "spine2", "eth3", "", "leaf3", "eth2", "", "1600", "10.0.0.14/31"],
]
BASE_INTERFACES = [
    ["spine1", "lo", "-", "10.255.0.1/32", "-", "-", "-"],
    ["spine1", "eth1", "1600", "10.0.0.0/31", "-", "-", "leaf1 eth1"],
    ["spine1", "eth2", "1600", "10.0.0.4/31", "-", "-", "leaf2 eth1"],
    ["spine2", "lo", "-", "10.255.0.2/32", "-", "-", "-"],
    ["spine2", "eth1", "1600", "10.0.0.2/31", "-", "-", "leaf1 eth2"],
    ["spine2", "eth2", "1600", "10.0.0.6/31", "-", "-", "leaf2 eth2"],
    ["leaf1", "lo", "-", "10.255.0.11/32, 10.254.0.11/32", "-", "-", "-"],
    ["leaf1", "eth1", "1600", "10.0.0.1/31", "-", "-", "spine1 eth1"],
    ["leaf1", "eth2", "1600", "10.0.0.3/31", "-", "-", "spine2 eth1"],
    ["leaf1", "eth3", "1500", "-", "10010", "-", "hosta eth1"],
    ["leaf1", "vx0", "1500", "-", "10010", "-", "local 10.254.0.11"],
    ["leaf2", "lo", "-", "10.255.0.12/32, 10.254.0.12/32", "-", "-", "-"],
    ["leaf2", "eth1", "1600", "10.0.0.5/31", "-", "-", "spine1 eth2"],
    ["leaf2", "eth2", "1600", "10.0.0.7/31", "-", "-", "spine2 eth2"],
    ["leaf2", "eth3", "1500", "-", "10010", "-", "hostb eth1"],
    ["leaf2", "vx0", "1500", "-", "10010", "-", "local 10.254.0.12"],
    ["hosta", "eth1", "1500", "192.168.10.11/24", "10010", "02:00:00:00:10:11", "leaf1 eth3"],
    ["hostb", "eth1", "1500", "192.168.10.12/24", "10010", "02:00:00:00:10:12", "leaf2 eth3"],
]
LEAF3_INTERFACES = [
    ["spine1", "eth3", "1600", "10.0.0.12/31", "-", "-", "leaf3 eth1"],
    ["spine2", "eth3", "1600", "10.0.0.14/31", "-", "-", "leaf3 eth2"],
    ["leaf3", "lo", "-", "10.255.0.14/32, 10.254.0.14/32", "-", "-", "-"],
    ["leaf3", "eth1", "1600", "10.0.0.13/31", "-", "-", "spine1 eth3"],
    ["leaf3", "eth2", "1600", "10.0.0.15/31", "-", "-", "spine2 eth3"],
    ["leaf3", "vx0", "1500", "-", "10010", "-", "local 10.254.0.14"],
]
FABRIC_PREFIXES = ["+ip prefix-list FABRIC-LOOPBACKS seq 70 permit 10.255.0.14/32",
                   "+ip prefix-list FABRIC-LOOPBACKS seq 80 permit 10.254.0.14/32"]


def spine_added(link_ip, router_id):
    return [
        *FABRIC_PREFIXES, f"+ neighbor {link_ip} remote-as 65104", "+ neighbor 10.255.0.14 remote-as 65530",
        "+ neighbor 10.255.0.14 local-as 65530 no-prepend replace-as", f"+ neighbor 10.255.0.14 update-source {router_id}",
        f"+  neighbor {link_ip} activate", f"+  neighbor {link_ip} prefix-list FABRIC-LOOPBACKS in",
        f"+  neighbor {link_ip} prefix-list FABRIC-LOOPBACKS out", "+  neighbor 10.255.0.14 activate",
        "+  neighbor 10.255.0.14 route-reflector-client",
    ]


@pytest.fixture(scope="module")
def plans():
    return {profile: eve_plan.plan(LAB, profile) for profile in eve_plan.PROFILES}


def section(text, heading):
    body = text.split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in body.splitlines() if line.startswith("| ")][1:]


def added(before, after):
    return [line for line in difflib.unified_diff(before.splitlines(), after.splitlines(), lineterm="", n=0)
            if line[:1] in "+-" and line[:3] not in ("+++", "---")]


def written(root):
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


def test_base_plan_carries_the_normal_render_without_the_containerlab_topology(plans, tmp_path):
    normal = render.render(LAB, "base", tmp_path / "normal")
    files = plans["base"]

    assert json.loads(files["manifest.json"]) == normal
    assert (len(normal["nodes"]), len(normal["links"])) == (6, 6)
    assert {name: text for name, text in files.items() if name != "wiring.md"} == {
        name: data.decode() for name, data in written(tmp_path / "normal").items() if name != "topology.clab.yml"
    }


def test_base_wiring_lists_every_cable_and_interface(plans):
    wiring = plans["base"]["wiring.md"]

    assert section(wiring, "Cabling") == BASE_CABLING
    assert section(wiring, "Interfaces") == BASE_INTERFACES
    assert "## Changes from base" not in wiring
    assert "6 nodes, 6 links" in wiring


def test_leaf3_plan_matches_the_join_inventory_and_adds_two_uplinks(plans, tmp_path):
    files = plans["leaf3"]
    manifest = json.loads(files["manifest.json"])
    wiring = files["wiring.md"]

    assert render.with_leaf3 is join.with_leaf3 and join.NEW == "leaf3"
    assert manifest["nodes"]["leaf3"] == {
        "role": "leaf", "asn": 65104, "router_id": "10.255.0.14", "vtep": "10.254.0.14", "rd": "10.255.0.14:10010",
    }
    assert (len(manifest["nodes"]), len(manifest["links"])) == (7, 8)
    assert section(wiring, "Cabling") == BASE_CABLING + LEAF3_CABLING
    interfaces = section(wiring, "Interfaces")
    assert sorted(map(tuple, interfaces)) == sorted(map(tuple, BASE_INTERFACES + LEAF3_INTERFACES))
    assert not [row for row in interfaces if row[0] == "leaf3" and row[1] == "eth3"]
    assert "7 nodes, 8 links" in wiring


def test_leaf3_changes_only_the_spine_peers_and_every_loopback_prefix_list(plans):
    base, grown = plans["base"], plans["leaf3"]

    assert added(base["spine1/frr.conf"], grown["spine1/frr.conf"]) == spine_added("10.0.0.13", "10.255.0.1")
    assert added(base["spine2/frr.conf"], grown["spine2/frr.conf"]) == spine_added("10.0.0.15", "10.255.0.2")
    for leaf in ("leaf1", "leaf2"):
        assert added(base[f"{leaf}/frr.conf"], grown[f"{leaf}/frr.conf"]) == FABRIC_PREFIXES
        assert base[f"{leaf}/bootstrap.sh"] == grown[f"{leaf}/bootstrap.sh"]
    for spine, address in (("spine1", "10.0.0.12/31"), ("spine2", "10.0.0.14/31")):
        assert added(base[f"{spine}/bootstrap.sh"], grown[f"{spine}/bootstrap.sh"]) == [
            f"+ip address add {address} dev eth3", "+ip link set eth3 up",
        ]
    for host in ("hosta", "hostb"):
        assert base[f"{host}/bootstrap.sh"] == grown[f"{host}/bootstrap.sh"]
    assert sorted(set(grown) - set(base)) == ["leaf3/bootstrap.sh", "leaf3/frr.conf"]

    wiring = grown["wiring.md"]
    for name in ("spine1/frr.conf", "spine2/frr.conf", "leaf1/frr.conf", "leaf2/frr.conf", "spine1/bootstrap.sh", "spine2/bootstrap.sh"):
        assert f"### {name}\n" in wiring
        assert all(f"\n{line}\n" in wiring for line in added(base[name], grown[name]))
    assert "### hosta/bootstrap.sh" not in wiring and "New files: leaf3/bootstrap.sh, leaf3/frr.conf" in wiring


def test_leaf3_peers_both_spines_with_its_reserved_identity_and_no_hosts(plans):
    frr, bootstrap = plans["leaf3"]["leaf3/frr.conf"], plans["leaf3"]["leaf3/bootstrap.sh"]

    for line in (
        "router bgp 65104", " bgp router-id 10.255.0.14", " neighbor 10.0.0.12 remote-as 65000",
        " neighbor 10.0.0.14 remote-as 65000", " neighbor 10.255.0.1 remote-as 65530", " neighbor 10.255.0.2 remote-as 65530",
        "ip prefix-list LOCAL-LOOPBACKS seq 10 permit 10.255.0.14/32", "ip prefix-list LOCAL-LOOPBACKS seq 20 permit 10.254.0.14/32",
        "  network 10.255.0.14/32", "  network 10.254.0.14/32", "  maximum-paths 2", "  vni 10010", "   rd 10.255.0.14:10010",
        "   route-target import 65530:10010", "   route-target export 65530:10010",
    ):
        assert line in frr.splitlines()
    for line in ("ip address add 10.0.0.13/31 dev eth1", "ip address add 10.0.0.15/31 dev eth2",
                 "ip link add vx0 type vxlan local 10.254.0.14 dstport 4789 nolearning external vnifilter"):
        assert line in bootstrap.splitlines()
    assert re.findall(r"master br0", bootstrap) == ["master br0"]
    assert not [name for name in plans["leaf3"] if name.startswith("host") and name not in plans["base"]]


def test_plans_are_deterministic_and_replace_only_their_profile_directory(tmp_path):
    out = tmp_path / "eve" / LAB
    (out / "leaf3").mkdir(parents=True)
    (out / "leaf3" / "keep").write_text("other profile")
    (out / "base" / "stale").mkdir(parents=True)

    assert eve_plan.main(["--lab", LAB, "--profile", "base", "--out", str(out / "base")]) == 0
    first = written(out / "base")
    assert eve_plan.main(["--lab", LAB, "--profile", "base", "--out", str(out / "base")]) == 0

    assert written(out / "base") == first == {name: text.encode() for name, text in eve_plan.plan(LAB, "base").items()}
    assert written(out / "leaf3") == {"keep": b"other profile"}
    assert sorted(path.name for path in out.iterdir()) == ["base", "leaf3"]


def test_environment_selects_the_lab_and_profile_and_defaults_to_base(tmp_path, monkeypatch):
    monkeypatch.setattr(eve_plan, "OUT", tmp_path / "eve")
    monkeypatch.setenv("LAB", LAB)
    monkeypatch.setenv("EVE_PROFILE", "")
    assert eve_plan.main([]) == 0
    monkeypatch.setenv("EVE_PROFILE", "leaf3")
    assert eve_plan.main([]) == 0

    assert sorted(path.name for path in (tmp_path / "eve" / LAB).iterdir()) == ["base", "leaf3"]
    assert "leaf3/frr.conf" in written(tmp_path / "eve" / LAB / "leaf3")


@pytest.mark.parametrize(
    ("argv", "env", "error"),
    [
        (["--profile", "base"], {"LAB": "04-symmetric-irb"}, "only LAB=03-evpn-l2"),
        (["--profile", "base"], {"LAB": ""}, "only LAB=03-evpn-l2"),
        (["--lab", "nope"], {}, "only LAB=03-evpn-l2"),
        (["--lab", LAB, "--profile", "leaf4"], {}, "EVE_PROFILE"),
        (["--lab", LAB], {"EVE_PROFILE": "border1"}, "EVE_PROFILE"),
    ],
)
def test_unsupported_lab_or_profile_is_refused_without_writing(tmp_path, monkeypatch, capsys, argv, env, error):
    monkeypatch.setattr(eve_plan, "OUT", tmp_path / "eve")
    monkeypatch.delenv("LAB", raising=False)
    monkeypatch.delenv("EVE_PROFILE", raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    with pytest.raises(SystemExit) as exit_info:
        eve_plan.main(argv)

    assert exit_info.value.code == 2 and error in capsys.readouterr().err
    assert not (tmp_path / "eve").exists()


def test_duplicate_ports_in_either_profile_are_refused():
    original = render.load_inventory()
    doubled = copy.deepcopy(original)
    doubled["links"][5]["a_if"] = "eth3"
    doubled["links"][5]["a"] = "leaf1"
    doubled["links"][5]["b_if"] = "eth2"
    doubled["links"][5]["b"] = "hostb"
    with pytest.raises(ValueError, match="leaf1 eth3 is used twice"):
        eve_plan.plan(LAB, "base", copy.deepcopy(doubled))

    gapped = copy.deepcopy(original)
    gapped["links"][2]["a_if"] = "eth3"
    eve_plan.plan(LAB, "base", copy.deepcopy(gapped))
    with pytest.raises(ValueError, match="spine1 eth3 is used twice"):
        eve_plan.plan(LAB, "leaf3", gapped)


def test_planning_leaves_the_shape_inventory_and_normal_render_untouched(tmp_path):
    shape, inventory = dict(render.SHAPE), render.INVENTORY.read_bytes()
    render.render(LAB, "e3", tmp_path / "before")

    for profile in eve_plan.PROFILES:
        eve_plan.plan(LAB, profile)

    render.render(LAB, "e3", tmp_path / "after")
    assert render.SHAPE == shape and "leaf3" not in render.SHAPE
    assert render.INVENTORY.read_bytes() == inventory
    assert written(tmp_path / "before") == written(tmp_path / "after")
    with pytest.raises(ValueError, match="six lab nodes"):
        render.parse_inventory(render.with_leaf3(yaml.safe_load(inventory)))
