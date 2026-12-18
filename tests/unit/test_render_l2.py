import json

import pytest
import yaml

from scripts.render import INVENTORY, render

PHASE0, EVPN_L2 = "00-compatibility", "03-evpn-l2"
GENERATED = ("manifest.json", "topology.clab.yml")
SVI = {"ifname": "vlan10", "addresses": {"leaf1": "192.168.10.2/24", "leaf2": "192.168.10.3/24"}}


def files(root):
    return {str(path.relative_to(root)): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


def inventory():
    return yaml.safe_load(INVENTORY.read_text())


@pytest.fixture
def use_inventory(tmp_path, monkeypatch):
    def use(data):
        path = tmp_path / "fabric.yaml"
        path.write_text(yaml.safe_dump(data))
        monkeypatch.setattr("scripts.render.INVENTORY", path)

    return use


@pytest.fixture(scope="module")
def labs(tmp_path_factory):
    root = tmp_path_factory.mktemp("labs")
    return {lab: (root / lab, render(lab, "e3", root / lab)) for lab in (PHASE0, EVPN_L2)}


def test_renders_deterministically_with_the_phase0_router_and_host_files(tmp_path, labs):
    render(EVPN_L2, "abc", tmp_path / "a")
    render(EVPN_L2, "abc", tmp_path / "b")
    assert files(tmp_path / "a") == files(tmp_path / "b")
    phase0, evpn_l2 = files(labs[PHASE0][0]), files(labs[EVPN_L2][0])
    assert sorted(evpn_l2) == sorted(phase0)
    assert {name: data for name, data in evpn_l2.items() if name not in GENERATED} == {
        name: data for name, data in phase0.items() if name not in GENERATED
    }


def test_manifest_adds_only_the_svi_plan_to_phase0(labs):
    out, evpn_l2 = labs[EVPN_L2]
    _, phase0 = labs[PHASE0]
    assert evpn_l2 == {**phase0, "lab": EVPN_L2, "name": "efl-e3-e3", "svi": SVI}
    assert json.loads(out.joinpath("manifest.json").read_text()) == evpn_l2


def test_topology_differs_from_phase0_only_by_name(labs):
    phase0 = yaml.safe_load(labs[PHASE0][0].joinpath("topology.clab.yml").read_text())
    evpn_l2 = yaml.safe_load(labs[EVPN_L2][0].joinpath("topology.clab.yml").read_text())
    assert evpn_l2 == {**phase0, "name": "efl-e3-e3", "mgmt": {**phase0["mgmt"], "network": "efl-e3-e3-mgmt"}}


def test_no_static_remote_destination_or_permanent_svi_is_rendered(labs):
    out, _ = labs[EVPN_L2]
    rendered = [line for name, data in files(out).items() if name not in GENERATED for line in data.decode().splitlines()]
    assert not [line for line in rendered if line.startswith("bridge fdb")]
    svi_words = {SVI["ifname"], *SVI["addresses"].values(), *(a.split("/")[0] for a in SVI["addresses"].values())}
    assert not [line for line in rendered if svi_words & set(line.split())]


def test_svi_plan_follows_an_altered_inventory(tmp_path, use_inventory):
    data = inventory()
    data["segment"] = {"vlan": 20, "vni": 10020, "subnet": "172.16.32.0/29"}
    data["nodes"]["hosta"]["ip"] = "172.16.32.6"
    data["nodes"]["hostb"]["ip"] = "172.16.32.4"
    data["nodes"]["leaf2"].update(router_id="10.255.0.22", vtep="10.254.0.22")
    data["links"][4]["a_if"] = "eth7"
    use_inventory(data)

    phase0 = render(PHASE0, "alt", tmp_path / "p0")
    evpn_l2 = render(EVPN_L2, "alt", tmp_path / "e3")
    assert evpn_l2["svi"] == {"ifname": "vlan20", "addresses": {"leaf1": "172.16.32.2/29", "leaf2": "172.16.32.3/29"}}
    assert evpn_l2 == {**phase0, "lab": EVPN_L2, "name": "efl-e3-alt", "svi": evpn_l2["svi"]}
    assert evpn_l2["nodes"]["leaf2"]["rd"] == "10.255.0.22:10020"
    phase0_files, evpn_l2_files = files(tmp_path / "p0"), files(tmp_path / "e3")
    assert {name: data for name, data in evpn_l2_files.items() if name not in GENERATED} == {
        name: data for name, data in phase0_files.items() if name not in GENERATED
    }


def subnet_30(data):
    data["segment"]["subnet"] = "192.168.10.0/30"
    data["nodes"]["hosta"]["ip"] = "192.168.10.1"
    data["nodes"]["hostb"]["ip"] = "192.168.10.2"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda data: data["nodes"]["hosta"].update(ip="192.168.10.2"), r"nodes\.hosta\.ip: 192\.168\.10\.2 collides with the leaf1 SVI"),
        (lambda data: data["nodes"]["hostb"].update(ip="192.168.10.3"), r"nodes\.hostb\.ip: 192\.168\.10\.3 collides with the leaf2 SVI"),
        (subnet_30, r"segment\.subnet: 192\.168\.10\.0/30 has no room for a gateway and an SVI on each of 2 leaves"),
    ],
)
def test_rejects_an_svi_plan_that_phase0_still_accepts(tmp_path, use_inventory, change, message):
    data = inventory()
    change(data)
    use_inventory(data)
    render(PHASE0, "ok", tmp_path / "p0")
    with pytest.raises(ValueError, match=message):
        render(EVPN_L2, "ok", tmp_path / "e3")
    assert not (tmp_path / "e3").exists()


def test_rejects_a_segment_with_host_bits_before_writing(tmp_path, use_inventory):
    data = inventory()
    data["segment"]["subnet"] = "192.168.10.1/24"
    use_inventory(data)
    with pytest.raises(ValueError, match="host bits"):
        render(EVPN_L2, "ok", tmp_path / "e3")
    assert not (tmp_path / "e3").exists()


@pytest.mark.parametrize("mtu", [1280, 1500, 9000])
def test_each_leaf_vxlan_device_carries_the_inventory_access_mtu(tmp_path, use_inventory, mtu):
    data = inventory()
    data["mtu"] = {"access": mtu, "fabric": mtu + 50}
    use_inventory(data)
    for lab in (PHASE0, EVPN_L2):
        render(lab, "mtu", tmp_path / lab)
        for leaf in ("leaf1", "leaf2"):
            lines = (tmp_path / lab / leaf / "bootstrap.sh").read_text().splitlines()
            assert f"ip link set vx0 mtu {mtu} master br0" in lines
