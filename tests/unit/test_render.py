import json
from pathlib import Path

import pytest
import yaml

from scripts.render import INVENTORY, load_images, parse_inventory, render
from scripts.runtime import read_versions

LAB = "01-l3-clos"
LOOPBACKS = {
    "spine1": ["10.255.0.1/32"],
    "spine2": ["10.255.0.2/32"],
    "leaf1": ["10.255.0.11/32", "10.254.0.11/32"],
    "leaf2": ["10.255.0.12/32", "10.254.0.12/32"],
}
ALL_LOOPBACKS = [prefix for prefixes in LOOPBACKS.values() for prefix in prefixes]


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    out = tmp_path_factory.mktemp("lab01")
    return out, render(LAB, "t1", out)


def files(root: Path) -> dict[str, bytes]:
    return {str(path.relative_to(root)): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


def text(out: Path, relative: str) -> list[str]:
    return out.joinpath(relative).read_text().splitlines()


def block(lines: list[str], header: str, end: str) -> list[str]:
    start = lines.index(header)
    return lines[start + 1 : lines.index(end, start)]


def test_same_inputs_render_identical_files_and_return_the_written_manifest(tmp_path):
    first = render(LAB, "abc123", tmp_path / "a")
    render(LAB, "abc123", tmp_path / "b")
    assert files(tmp_path / "a") == files(tmp_path / "b")
    assert first == json.loads((tmp_path / "a" / "manifest.json").read_text())
    assert sorted(files(tmp_path / "a")) == sorted(
        ["manifest.json", "topology.clab.yml"]
        + [f"{node}/bootstrap.sh" for node in ("hosta", "hostb", "leaf1", "leaf2", "spine1", "spine2")]
        + [f"{node}/frr.conf" for node in LOOPBACKS]
    )


def test_images_match_the_pins_preflight_reports(tmp_path):
    env = tmp_path / "versions.env"
    env.write_text("# pins\nFRR_IMAGE = evpn/frr:1\r\n  HOST_IMAGE=evpn/host:1\n")
    pins = read_versions(env)
    assert load_images(env) == {"router": pins["FRR_IMAGE"], "host": pins["HOST_IMAGE"]}
    assert load_images(env) == {"router": "evpn/frr:1", "host": "evpn/host:1"}
    with pytest.raises(ValueError, match="FRR_MH_IMAGE"):
        load_images(env, native_mh=True)
    env.write_text(env.read_text() + "FRR_MH_IMAGE=evpn/mh:2\n")
    assert load_images(env, native_mh=True) == {"router": "evpn/mh:2", "host": pins["HOST_IMAGE"]}


def test_manifest_matches_the_frozen_contract(lab):
    _, manifest = lab
    assert manifest == {
        "lab": "01-l3-clos",
        "run_id": "t1",
        "name": "efl-l1-t1",
        "overlay": "none",
        "vni": 10010,
        "nodes": {
            "spine1": {"role": "spine", "asn": 65000, "router_id": "10.255.0.1", "vtep": None},
            "spine2": {"role": "spine", "asn": 65000, "router_id": "10.255.0.2", "vtep": None},
            "leaf1": {"role": "leaf", "asn": 65101, "router_id": "10.255.0.11", "vtep": "10.254.0.11"},
            "leaf2": {"role": "leaf", "asn": 65102, "router_id": "10.255.0.12", "vtep": "10.254.0.12"},
            "hosta": {"role": "host", "ip": None, "mac": None},
            "hostb": {"role": "host", "ip": None, "mac": None},
        },
        "links": [
            {"a": "spine1", "a_if": "eth1", "a_ip": "10.0.0.0", "b": "leaf1", "b_if": "eth1", "b_ip": "10.0.0.1", "mtu": 1600},
            {"a": "spine2", "a_if": "eth1", "a_ip": "10.0.0.2", "b": "leaf1", "b_if": "eth2", "b_ip": "10.0.0.3", "mtu": 1600},
            {"a": "spine1", "a_if": "eth2", "a_ip": "10.0.0.4", "b": "leaf2", "b_if": "eth1", "b_ip": "10.0.0.5", "mtu": 1600},
            {"a": "spine2", "a_if": "eth2", "a_ip": "10.0.0.6", "b": "leaf2", "b_if": "eth2", "b_ip": "10.0.0.7", "mtu": 1600},
            {"a": "leaf1", "a_if": "eth3", "a_ip": None, "b": "hosta", "b_if": "eth1", "b_ip": None, "mtu": 1500},
            {"a": "leaf2", "a_if": "eth3", "a_ip": None, "b": "hostb", "b_if": "eth1", "b_ip": None, "mtu": 1500},
        ],
    }


def test_topology_is_isolated_and_wired_like_the_manifest(lab):
    out, manifest = lab
    topology = yaml.safe_load(out.joinpath("topology.clab.yml").read_text())
    images = load_images()
    assert topology["name"] == "efl-l1-t1"
    assert topology["mgmt"] == {"network": "efl-l1-t1-mgmt", "skip-when-unused": True}
    assert topology["topology"]["defaults"] == {"kind": "linux", "network-mode": "none", "cmd": "sleep infinity"}
    for name, node in topology["topology"]["nodes"].items():
        assert node == {
            "image": images["host" if manifest["nodes"][name]["role"] == "host" else "router"],
            "binds": [f"./{name}:/efl:ro"],
            "exec": ["sh /efl/bootstrap.sh"],
        }
        assert out.joinpath(name, "bootstrap.sh").is_file()
    assert topology["topology"]["links"] == [
        {"endpoints": [f"{link['a']}:{link['a_if']}", f"{link['b']}:{link['b_if']}"], "mtu": link["mtu"]}
        for link in manifest["links"]
    ]


@pytest.mark.parametrize("node", LOOPBACKS)
def test_underlay_advertises_and_accepts_only_fabric_loopbacks(lab, node):
    out, manifest = lab
    conf = text(out, f"{node}/frr.conf")
    role = manifest["nodes"][node]["role"]
    peers = [
        (link["a_ip"] if link["b"] == node else link["b_ip"], manifest["nodes"][link["a"] if link["b"] == node else link["b"]]["asn"])
        for link in manifest["links"]
        if node in (link["a"], link["b"]) and link["a_ip"]
    ]
    assert len(peers) == 2
    assert f"router bgp {manifest['nodes'][node]['asn']}" in conf
    assert f" bgp router-id {manifest['nodes'][node]['router_id']}" in conf
    assert " no bgp default ipv4-unicast" in conf
    assert [line for line in conf if "remote-as" in line] == [f" neighbor {ip} remote-as {asn}" for ip, asn in peers]

    prefix_lists: dict[str, list[str]] = {}
    for line in conf:
        if line.startswith("ip prefix-list "):
            _, _, name, _, _, action, prefix = line.split()
            assert action == "permit"
            prefix_lists.setdefault(name, []).append(prefix)
    assert prefix_lists["FABRIC-LOOPBACKS"] == ALL_LOOPBACKS
    export = "LOCAL-LOOPBACKS" if role == "leaf" else "FABRIC-LOOPBACKS"
    assert prefix_lists.get("LOCAL-LOOPBACKS", LOOPBACKS[node]) == LOOPBACKS[node]

    ipv4 = block(conf, " address-family ipv4 unicast", " exit-address-family")
    assert [line.split()[1] for line in ipv4 if line.startswith("  network ")] == LOOPBACKS[node]
    expected = []
    for ip, _ in peers:
        expected += [
            f"  neighbor {ip} activate",
            f"  neighbor {ip} prefix-list FABRIC-LOOPBACKS in",
            f"  neighbor {ip} prefix-list {export} out",
        ]
    assert [line for line in ipv4 if line.startswith("  neighbor ")] == expected
    assert ("  maximum-paths 2" in ipv4) == (role == "leaf")
    assert not [line for line in conf if "redistribute" in line or "l2vpn" in line or " vni " in line]


def test_router_bootstrap_addresses_loopbacks_and_uplinks_without_overlay(lab):
    out, _ = lab
    leaf = text(out, "leaf1/bootstrap.sh")
    assert leaf == [
        "#!/bin/sh",
        "set -eux",
        "sysctl -w net.ipv4.ip_forward=1",
        "ip link set lo up",
        "ip address add 10.255.0.11/32 dev lo",
        "ip address add 10.254.0.11/32 dev lo",
        "ip address add 10.0.0.1/31 dev eth1",
        "ip link set eth1 up",
        "ip address add 10.0.0.3/31 dev eth2",
        "ip link set eth2 up",
        "cp /efl/frr.conf /etc/frr/frr.conf",
        "chown frr:frr /etc/frr/frr.conf",
        "vtysh -C -f /etc/frr/frr.conf",
        "/usr/lib/frr/frrinit.sh start",
    ]
    spine = text(out, "spine2/bootstrap.sh")
    assert "ip address add 10.0.0.2/31 dev eth1" in spine
    assert "ip address add 10.0.0.6/31 dev eth2" in spine
    assert not [line for line in spine if "10.254." in line]


@pytest.mark.parametrize("host", ["hosta", "hostb"])
def test_lab01_hosts_stay_idle_and_unaddressed(lab, host):
    out, _ = lab
    assert text(out, f"{host}/bootstrap.sh") == [
        "#!/bin/sh",
        "set -eux",
        "ip link set eth1 down",
        "sysctl -w net.ipv6.conf.eth1.disable_ipv6=1",
        "ip link set eth1 up",
    ]


@pytest.mark.parametrize(
    ("lab_name", "run_id"),
    [
        ("unknown-lab", "ok"),
        (LAB, ""),
        (LAB, "Demo"),
        (LAB, "a" * 13),
        (LAB, "a-b"),
        (LAB, "../x"),
        (LAB, "abc\n"),
        (LAB, None),
    ],
)
def test_invalid_lab_or_run_id_is_rejected_before_anything_is_written(tmp_path, lab_name, run_id):
    with pytest.raises(ValueError):
        render(lab_name, run_id, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def inventory() -> dict:
    return yaml.safe_load(INVENTORY.read_text())


def set_field(path: str, value):
    def mutate(data):
        *parents, last = path.split(".")
        target = data
        for key in parents:
            target = target[int(key)] if isinstance(target, list) else target[key]
        if isinstance(target, list):
            target[int(last)] = value
        else:
            target[last] = value

    return mutate


def drop_link(index: int):
    return lambda data: data["links"].pop(index)


def swap_link_ends(data):
    link = data["links"][0]
    link["a"], link["b"], link["a_if"], link["b_if"] = link["b"], link["a"], link["b_if"], link["a_if"]


def drop_spine2(data):
    del data["nodes"]["spine2"]
    data["links"] = [link for link in data["links"] if link["a"] != "spine2"]


def add_spine3(data):
    data["nodes"]["spine3"] = {"role": "spine", "asn": 65000, "router_id": "10.255.0.3"}
    data["links"] += [
        {"a": "spine3", "a_if": "eth1", "b": "leaf1", "b_if": "eth4", "subnet": "10.0.0.16/31"},
        {"a": "spine3", "a_if": "eth2", "b": "leaf2", "b_if": "eth4", "subnet": "10.0.0.18/31"},
    ]


def swap_hosts(data):
    data["links"][4]["b"], data["links"][5]["b"] = "hostb", "hosta"


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (set_field("nodes.leaf2.router_id", "10.255.0.11"), "overlaps"),
        (set_field("nodes.leaf1.vtep", "10.0.0.1"), "overlaps"),
        (set_field("reserved.nodes.border1.router_id", "10.255.0.12"), "overlaps"),
        (set_field("reserved.subnets.0", "10.0.0.0/30"), "overlaps"),
        (set_field("nodes.leaf1.router_id", "10.255.0.11\nrouter bgp 1"), "router_id"),
        (set_field("nodes.leaf1.router_id", 10), "router_id"),
        (set_field("links.0.a_if", "eth1\n exit"), "a_if"),
        (set_field("links.0.subnet", "10.0.0.0/30"), "/31"),
        (set_field("links.0.subnet", "10.0.0.1/31"), "host bits"),
        (set_field("links.0.b", "leaf9"), "unknown node"),
        (set_field("links.1.b_if", "eth1"), "used twice"),
        (swap_link_ends, "spine-to-leaf"),
        (drop_link(3), "every spine to every leaf"),
        (drop_spine2, "six lab nodes"),
        (add_spine3, "six lab nodes"),
        (lambda data: data["links"][5].update(a="leaf1", a_if="eth4"), "access links"),
        (swap_hosts, "access links"),
        (set_field("nodes.hosta.ip", "192.168.20.11"), "outside"),
        (set_field("nodes.hostb.ip", "192.168.10.11"), "duplicate host IP"),
        (set_field("nodes.hosta.mac", "02:00:00:00:10:1G"), "mac"),
        (set_field("nodes.hosta.mac", "01:00:5e:00:00:01"), "unicast"),
        (set_field("nodes.hostb.mac", "00:00:00:00:00:00"), "all-zero"),
        (set_field("segment.vni", 70000), "segment.vni"),
        (set_field("segment.vlan", 4095), "segment.vlan"),
        (set_field("mtu.fabric", 1549), "mtu.fabric"),
        (set_field("nodes.spine2.asn", 65001), "share one ASN"),
        (set_field("nodes.leaf2.asn", 65101), "own ASN"),
        (set_field("nodes.leaf1.asn", True), "asn"),
        (set_field("nodes.spine1.vtep", "10.254.0.1"), "unknown keys"),
        (set_field("nodes.leaf1.role", "border"), "role"),
        (set_field("nodes.Leaf3", {"role": "leaf"}), "nodes.Leaf3"),
        (set_field("surprise", 1), "unknown keys"),
    ],
)
def test_inventory_rejects_invalid_or_unsafe_values(mutate, message):
    data = inventory()
    mutate(data)
    with pytest.raises(ValueError, match=message):
        parse_inventory(data)


def test_render_rejects_an_incompatible_inventory_before_writing(tmp_path, monkeypatch):
    data = inventory()
    drop_spine2(data)
    path = tmp_path / "fabric.yaml"
    path.write_text(yaml.safe_dump(data))
    monkeypatch.setattr("scripts.render.INVENTORY", path)
    with pytest.raises(ValueError, match="six lab nodes"):
        render(LAB, "t1", tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_committed_inventory_is_valid():
    fabric = parse_inventory(inventory())
    assert list(fabric.nodes) == ["spine1", "spine2", "leaf1", "leaf2", "hosta", "hostb"]


def test_inventory_keeps_other_valid_port_numbers():
    data = inventory()
    data["links"][2]["a_if"] = "eth9"
    data["links"][4]["a_if"] = "eth7"
    fabric = parse_inventory(data)
    assert [port.name for port in fabric.ports("spine1")] == ["eth1", "eth9"]
    assert [port.name for port in fabric.ports("leaf1")] == ["eth1", "eth2", "eth7"]
