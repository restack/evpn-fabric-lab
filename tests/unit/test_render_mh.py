import pytest
import yaml

from scripts import render, render_mh

LAB = "06-evpn-multihoming"


def inventory():
    return yaml.safe_load(render.INVENTORY.read_text())


def expand(data):
    return render_mh.plan(data, render.parse_inventory(data))


def test_expand_uses_the_reserved_leaf_and_both_spines():
    data = inventory()
    fabric, mh = expand(data)
    assert mh == {
        "dataplane": "linux-assist",
        "system_mac": "02:00:00:00:06:aa",
        "es_id": 10,
        "esi": "03:02:00:00:00:06:aa:00:00:0a",
        "bond": "bond0",
        "lower_preference": 50,
        "attachments": {
            "leaf1": {"mac": "02:00:00:00:06:01", "preference": 500, "port": "eth3", "member": "eth1"},
            "leaf2": {"mac": "02:00:00:00:06:02", "preference": 100, "port": "eth3", "member": "eth2"},
        },
    }
    assert len(fabric.nodes) == 7 and len(fabric.links) == 9
    assert fabric.nodes["leaf3"].asn == 65104
    assert str(fabric.nodes["leaf3"].vtep) == "10.254.0.14"
    assert [(p.name, p.peer, str(p.ip)) for p in fabric.ports("leaf3")] == [
        ("eth1", "spine1", "10.0.0.13"), ("eth2", "spine2", "10.0.0.15"), ("eth3", "hostb", "None")
    ]
    assert sorted((p.name, p.peer) for p in fabric.ports("hosta")) == [("eth1", "leaf1"), ("eth2", "leaf2")]
    assert [(p.name, p.peer) for p in fabric.ports("hostb")] == [("eth1", "leaf3")]
    assert data == inventory()


def test_mh_is_optional_outside_the_multihoming_lab():
    data = inventory()
    original = render.parse_inventory(data)
    del data["multihoming"]
    assert render.parse_inventory(data) == original
    with pytest.raises(ValueError, match="multihoming"):
        expand(data)


def test_discriminator_and_access_ports_are_inventory_values():
    data = inventory()
    data["multihoming"].update(es_id=0xAABBCC, system_mac="0a:02:03:04:05:06", dataplane="native")
    data["multihoming"]["links"][2].update(a_if="eth9", b_if="eth4")
    data["multihoming"]["links"].reverse()
    data["links"].reverse()
    _, mh = expand(data)
    assert mh["esi"] == "03:0a:02:03:04:05:06:aa:bb:cc"
    assert mh["attachments"]["leaf2"] == {"port": "eth9", "member": "eth4", "mac": "02:00:00:00:06:02", "preference": 100}
    assert mh["dataplane"] == "native"


@pytest.mark.parametrize(("path", "value"), [
    ("dataplane", "auto"),
    ("dataplane", []),
    ("extra", True),
    ("system_mac", "01:00:00:00:00:aa"),
    ("system_mac", "02:00:00:00:10:11"),
    ("system_mac", "00:00:00:00:00:00"),
    ("system_mac", "02:00:00:00:06:01"),
    ("es_id", True),
    ("es_id", 0),
    ("es_id", 0x1000000),
    ("attachments.leaf1.preference", 65536),
    ("attachments.leaf1.preference", 100),
    ("attachments.leaf2.preference", 501),
    ("attachments.leaf2.mac", "02:00:00:00:06:01"),
    ("attachments.leaf2.mac", "02:00:00:00:10:12"),
    ("attachments.leaf2.mac", "02:00:00:00:10:00\nexit"),
    ("lower_preference", 100),
    ("lower_preference", 0),
    ("links.0.subnet", "10.0.0.254/31"),
    ("links.0.subnet", "10.0.0.14/31"),
    ("links.0.a_if", "eth1"),
    ("links.0.b", "leaf1"),
    ("links.1.a", "spine1"),
    ("links.2.b_if", "eth1"),
    ("links.2.b", "hostb"),
    ("links.2.a", "leaf3"),
    ("links.3.a_if", "eth1"),
    ("links.3.b_if", "eth1;exit"),
    ("links.3.b", "hosta"),
    ("links", []),
])
def test_invalid_es_or_wiring_fails_before_render(path, value):
    data = inventory()
    item = data["multihoming"]
    *keys, key = path.split(".")
    for part in keys:
        item = item[int(part) if isinstance(item, list) else part]
    item[key] = value
    with pytest.raises(ValueError):
        expand(data)


@pytest.mark.parametrize("asn", [65000, 65101, 65102, 65530])
def test_reject_an_asn_already_in_the_fabric(asn):
    data = inventory()
    data["reserved"]["nodes"]["leaf3"]["asn"] = asn
    with pytest.raises(ValueError, match="ASN"):
        expand(data)


def test_missing_reserved_leaf():
    data = inventory()
    del data["reserved"]["nodes"]["leaf3"]
    with pytest.raises(ValueError, match="leaf3"):
        expand(data)


@pytest.mark.parametrize("key", ["router_id", "vtep"])
def test_bad_remote_address(key):
    data = inventory()
    data["reserved"]["nodes"]["leaf3"][key] = "224.0.0.2"
    with pytest.raises(ValueError, match="unicast"):
        expand(data)
