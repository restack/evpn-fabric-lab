import pytest
import yaml

from scripts.render import INVENTORY, render

STATIC, PHASE0, LAB01 = "02-static-vxlan", "00-compatibility", "01-l3-clos"
LEAVES = {"leaf1": ("10.254.0.11", "10.254.0.12"), "leaf2": ("10.254.0.12", "10.254.0.11")}
ROUTERS = ("spine1", "spine2", "leaf1", "leaf2")


def files(root):
    return {str(path.relative_to(root)): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


@pytest.fixture(scope="module")
def labs(tmp_path_factory):
    root = tmp_path_factory.mktemp("labs")
    return {lab: (root / lab, render(lab, "s2", root / lab)) for lab in (PHASE0, LAB01, STATIC)}


def lines(labs, lab, relative):
    return labs[lab][0].joinpath(relative).read_text().splitlines()


def tunnel(local, remote, *, bridge="br10", vxlan="vxlan10010", vni=10010, mtu=1500, access="eth3"):
    return [
        f"ip link add {bridge} type bridge",
        f"ip link add {vxlan} type vxlan id {vni} local {local} dstport 4789 nolearning df set",
        f"ip link set {vxlan} mtu {mtu} master {bridge}",
        f"bridge link set dev {vxlan} learning off",
        f"ip link set {access} master {bridge}",
        f"ip link set {access} up",
        f"ip link set {vxlan} up",
        f"ip link set {bridge} mtu {mtu} up",
        f"bridge fdb append 00:00:00:00:00:00 dev {vxlan} dst {remote}",
    ]


def segment(lines, block):
    start = lines.index(block[0])
    return lines[start : start + len(block)]


def test_static_lab_renders_deterministically_with_the_lab01_file_set(tmp_path, labs):
    render(STATIC, "abc", tmp_path / "a")
    render(STATIC, "abc", tmp_path / "b")
    assert files(tmp_path / "a") == files(tmp_path / "b")
    assert sorted(files(labs[STATIC][0])) == sorted(files(labs[LAB01][0]))


def test_manifest_adds_the_static_tunnel_and_phase0_hosts_to_the_lab01_underlay(labs):
    _, p0 = labs[PHASE0]
    _, l1 = labs[LAB01]
    _, l2 = labs[STATIC]
    assert l2 == {
        **l1,
        "lab": STATIC,
        "name": "efl-l2-s2",
        "overlay": "static",
        "nodes": {**l1["nodes"], "hosta": p0["nodes"]["hosta"], "hostb": p0["nodes"]["hostb"]},
        "static": {"bridge": "br10", "vxlan": "vxlan10010", "port": 4789, "df": "set"},
    }
    assert l2["vni"] == 10010
    assert l2["nodes"]["hosta"] == {"role": "host", "ip": "192.168.10.11", "mac": "02:00:00:00:10:11"}


def test_topology_differs_from_lab01_only_by_name(labs):
    l1 = yaml.safe_load(labs[LAB01][0].joinpath("topology.clab.yml").read_text())
    l2 = yaml.safe_load(labs[STATIC][0].joinpath("topology.clab.yml").read_text())
    assert l2 == {**l1, "name": "efl-l2-s2", "mgmt": {**l1["mgmt"], "network": "efl-l2-s2-mgmt"}}


@pytest.mark.parametrize("node", ROUTERS)
def test_routers_keep_the_lab01_frr_config(labs, node):
    assert lines(labs, STATIC, f"{node}/frr.conf") == lines(labs, LAB01, f"{node}/frr.conf")


@pytest.mark.parametrize(("node", "lab"), [("spine1", LAB01), ("spine2", LAB01), ("hosta", PHASE0), ("hostb", PHASE0)])
def test_spines_match_lab01_and_hosts_match_phase0(labs, node, lab):
    assert lines(labs, STATIC, f"{node}/bootstrap.sh") == lines(labs, lab, f"{node}/bootstrap.sh")


@pytest.mark.parametrize("name", LEAVES)
def test_leaf_bridges_its_access_port_into_one_static_vxlan_tunnel(labs, name):
    lab01 = lines(labs, LAB01, f"{name}/bootstrap.sh")
    static = lines(labs, STATIC, f"{name}/bootstrap.sh")
    block = tunnel(*LEAVES[name])
    assert segment(static, block) == block
    assert len(static) == len(lab01) + len(block)
    assert [line for line in static if line not in block] == lab01
    assert [line for line in static if line.startswith("bridge fdb")] == [block[-1]]


def test_tunnel_follows_the_inventory(tmp_path, monkeypatch):
    data = yaml.safe_load(INVENTORY.read_text())
    data["segment"].update(vlan=20, vni=10020)
    data["mtu"]["access"] = 1450
    data["nodes"]["leaf2"]["vtep"] = "10.254.0.22"
    data["nodes"]["hostb"]["mac"] = "02:00:00:00:20:12"
    data["links"][4]["a_if"] = "eth7"
    path = tmp_path / "fabric.yaml"
    path.write_text(yaml.safe_dump(data))
    monkeypatch.setattr("scripts.render.INVENTORY", path)

    manifest = render(STATIC, "inv", tmp_path / "out")
    assert manifest["static"] == {"bridge": "br20", "vxlan": "vxlan10020", "port": 4789, "df": "set"}
    assert manifest["vni"] == 10020
    vni = {"bridge": "br20", "vxlan": "vxlan10020", "vni": 10020, "mtu": 1450}
    for leaf, block in (
        ("leaf1", tunnel("10.254.0.11", "10.254.0.22", access="eth7", **vni)),
        ("leaf2", tunnel("10.254.0.22", "10.254.0.11", **vni)),
    ):
        assert segment(tmp_path.joinpath(f"out/{leaf}/bootstrap.sh").read_text().splitlines(), block) == block
    assert "ip link set eth1 address 02:00:00:00:20:12" in tmp_path.joinpath("out/hostb/bootstrap.sh").read_text().splitlines()
