import copy
import difflib
import hashlib
import json
import os
import re
import stat
import threading
from pathlib import Path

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


@pytest.fixture
def out(tmp_path, monkeypatch):
    monkeypatch.setattr(eve_plan, "OUT", tmp_path / "build" / "eve")
    return tmp_path / "build" / "eve" / LAB / "base"


def record(files):
    return {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())}


def test_reruns_rewrite_only_the_generated_files_and_keep_everything_else(out):
    (out / "leaf1").mkdir(parents=True)
    (out / "sentinel").write_text("operator file")
    (out / "eve-mapping.md").write_text("| 1 | spine1 | eth1 | e0 |\n")
    (out / "leaf1" / "notes").write_text("keep")
    sibling = out.parent / "leaf3" / "keep"
    sibling.parent.mkdir()
    sibling.write_text("other profile")
    expected = {name: text.encode() for name, text in eve_plan.plan(LAB, "base").items()}
    mine = {"sentinel": b"operator file", "eve-mapping.md": b"| 1 | spine1 | eth1 | e0 |\n", "leaf1/notes": b"keep"}

    assert eve_plan.main(["--lab", LAB]) == 0
    first = written(out)
    assert eve_plan.main(["--lab", LAB]) == 0

    assert written(out) == first == {**expected, **mine, eve_plan.RECORD: first[eve_plan.RECORD]}
    assert json.loads(first[eve_plan.RECORD]) == record(expected)
    assert sibling.read_text() == "other profile"
    assert sorted(path.name for path in out.parent.iterdir()) == ["base", "leaf3"]


def test_an_edited_wiring_table_blocks_every_write_until_it_is_moved_away(out, capsys):
    assert eve_plan.main(["--lab", LAB]) == 0
    wiring = out / eve_plan.WIRING
    filled = wiring.read_text().replace("| 1 | spine1 | eth1 |  |", "| 1 | spine1 | eth1 | e0 |")
    assert filled != wiring.read_text()
    wiring.write_text(filled)
    (out / "sentinel").write_text("operator file")
    (out / "spine1" / "frr.conf").write_text("operator edit\n")
    before = written(out)

    assert eve_plan.main(["--lab", LAB]) == 1

    err = capsys.readouterr().err
    assert "wiring.md (differs from this plan" in err and "spine1/frr.conf (differs" in err
    assert written(out) == before
    wiring.unlink()
    (out / "spine1" / "frr.conf").unlink()
    assert eve_plan.main(["--lab", LAB]) == 0
    assert wiring.read_text() == eve_plan.plan(LAB, "base")[eve_plan.WIRING]
    assert (out / "sentinel").read_text() == "operator file"


def test_a_recorded_older_generation_is_replaced_but_unrecorded_content_is_kept(out, capsys):
    old = b"ip prefix-list OLD seq 10 permit 10.255.0.1/32\n"
    (out / "spine1").mkdir(parents=True)
    (out / "spine1" / "frr.conf").write_bytes(old)
    (out / eve_plan.RECORD).write_text(json.dumps(record({"spine1/frr.conf": old})))
    (out / "hosta").mkdir()
    (out / "hosta" / "bootstrap.sh").write_text("operator script\n")

    assert eve_plan.main(["--lab", LAB]) == 1
    assert "hosta/bootstrap.sh (differs" in capsys.readouterr().err
    assert (out / "spine1" / "frr.conf").read_bytes() == old

    (out / "hosta" / "bootstrap.sh").unlink()
    assert eve_plan.main(["--lab", LAB]) == 0
    assert (out / "spine1" / "frr.conf").read_text() == eve_plan.plan(LAB, "base")["spine1/frr.conf"]


def test_symlinked_destinations_are_refused_and_their_targets_untouched(out, tmp_path, capsys):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "frr.conf").write_text("outside")
    out.mkdir(parents=True)
    (out / "leaf1").symlink_to(elsewhere, target_is_directory=True)
    (out / eve_plan.WIRING).symlink_to(tmp_path / "outside.md")

    assert eve_plan.main(["--lab", LAB]) == 1

    err = capsys.readouterr().err
    assert f"{out / 'leaf1'} (not a plain directory)" in err and "wiring.md (not a regular file" in err
    assert sorted(path.name for path in elsewhere.iterdir()) == ["frr.conf"]
    assert (elsewhere / "frr.conf").read_text() == "outside" and not (tmp_path / "outside.md").exists()
    assert sorted(path.name for path in out.iterdir()) == ["leaf1", "wiring.md"]


@pytest.mark.parametrize("link", ["build", "build/eve", f"build/eve/{LAB}", f"build/eve/{LAB}/base"])
def test_a_redirected_output_directory_is_refused_before_anything_is_written(out, tmp_path, capsys, link):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / link).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / link).symlink_to(elsewhere, target_is_directory=True)

    assert eve_plan.main(["--lab", LAB]) == 1

    assert f"{tmp_path / link} (not a plain directory)" in capsys.readouterr().err
    assert list(elsewhere.iterdir()) == []


def test_a_node_directory_aliased_to_another_node_is_refused(out, capsys):
    (out / "leaf2").mkdir(parents=True)
    (out / "leaf1").symlink_to("leaf2", target_is_directory=True)

    assert eve_plan.main(["--lab", LAB]) == 1

    assert f"{out / 'leaf1'} (not a plain directory)" in capsys.readouterr().err
    assert list((out / "leaf2").iterdir()) == []
    assert sorted(path.name for path in out.iterdir()) == ["leaf1", "leaf2"]


@pytest.mark.parametrize("name", [eve_plan.RECORD, eve_plan.WIRING, "leaf1/frr.conf"])
def test_a_special_file_is_refused_without_being_opened(out, capsys, name):
    path = out / name
    path.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(path)
    result = []
    worker = threading.Thread(target=lambda: result.append(eve_plan.main(["--lab", LAB])), daemon=True)
    worker.start()
    worker.join(5)
    hung = worker.is_alive()
    if hung:
        os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
        worker.join(5)

    assert not hung and result == [1]
    assert f"{name} (not a regular file under {out})" in capsys.readouterr().err
    assert stat.S_ISFIFO(os.lstat(path).st_mode)
    assert sorted(item.relative_to(out).as_posix() for item in out.rglob("*")) == sorted(
        {name, *(parent.as_posix() for parent in Path(name).parents[:-1])}
    )


def test_the_tables_come_from_the_rendered_manifest(plans):
    manifest = json.loads(plans["base"]["manifest.json"])
    files = {name: text for name, text in plans["base"].items() if name != eve_plan.WIRING}
    assert eve_plan.wiring("base", manifest, files, None) == plans["base"][eve_plan.WIRING]

    changed = copy.deepcopy(manifest)
    changed["nodes"]["hosta"]["mac"] = "02:00:00:00:99:99"
    changed["links"][0]["mtu"] = 9000
    rows = section(eve_plan.wiring("base", changed, files, None), "Interfaces")
    assert ["hosta", "eth1", "1500", "192.168.10.11/24", "10010", "02:00:00:00:99:99", "leaf1 eth3"] in rows
    assert ["spine1", "eth1", "9000", "10.0.0.0/31", "-", "-", "leaf1 eth1"] in rows


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (lambda links: links[5].update(a="leaf1", a_if="eth3"), "link 6: leaf1 eth3 is already cabled by link 5"),
        (lambda links: links[1].update(b="leaf1", b_if="eth1"), "link 2: leaf1 eth1 is already cabled by link 1"),
        (lambda links: links[0].update(b="leaf9"), "link 1: unknown node 'leaf9'"),
        (lambda links: links[0].update(b_ip="10.0.0.3"), "not the two ends of a /31"),
    ],
    ids=["access-port", "fabric-port", "unknown-node", "split-subnet"],
)
def test_the_manifest_cabling_is_checked_before_any_table(plans, change, error):
    manifest = json.loads(plans["base"]["manifest.json"])
    change(manifest["links"])
    with pytest.raises(ValueError, match=re.escape(error)):
        eve_plan.wiring("base", manifest, plans["base"], None)


def test_each_profile_reads_the_inventory_once_and_parses_each_render_once(monkeypatch):
    calls = []
    load, parse = render.load_inventory, render.parse_inventory
    monkeypatch.setattr(render, "load_inventory", lambda: calls.append("load") or load())
    monkeypatch.setattr(render, "parse_inventory", lambda data, shape: calls.append(len(shape)) or parse(data, shape))

    eve_plan.plan(LAB, "base")
    assert calls == ["load", 6]
    calls.clear()
    eve_plan.plan(LAB, "leaf3")
    assert calls == ["load", 7, 6]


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
