import json
import subprocess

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
        "dataplane": "native",
        "lacp_strict": True,
        "queue_hold_ms": 0,
        "control_ip": "192.168.10.24",
        "control_alternates": data["multihoming"]["control_alternates"],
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
    ("control_ip", "192.168.10.11"),
    ("control_ip", "192.168.10.12"),
    ("control_ip", "192.168.10.0"),
    ("control_ip", "192.168.10.255"),
    ("control_ip", "192.168.20.24"),
    ("control_ip", "192.168.10.24/32"),
    ("control_ip", 24),
    ("control_alternates", "192.168.10.25"),
    ("control_alternates", ["192.168.10.24"]),
    ("control_alternates", ["192.168.10.25", "192.168.10.25"]),
    ("control_alternates", ["192.168.10.12"]),
    ("control_alternates", ["192.168.10.11"]),
    ("control_alternates", ["192.168.20.25"]),
    ("control_alternates", ["192.168.10.255"]),
    ("control_alternates", ["192.168.10.25; exit"]),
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


def generate(tmp_path, monkeypatch, data):
    source = tmp_path / "inventory.yaml"
    source.write_text(yaml.safe_dump(data))
    monkeypatch.setattr(render, "INVENTORY", source)
    out = tmp_path / "render"
    manifest = render.render(LAB, "dual", out)
    assert json.loads((out / "manifest.json").read_text()) == manifest
    for file in out.glob("*/bootstrap.sh"):
        subprocess.run(["sh", "-n", str(file)], check=True)
    return manifest, out


def test_render_lacp_esi_and_rr_peers(tmp_path, monkeypatch):
    data = inventory()
    m, out = generate(tmp_path, monkeypatch, data)
    assert m["multihoming"] == expand(data)[1]
    assert m["nodes"]["leaf3"]["rd"] == "10.255.0.14:10010"
    topo = yaml.safe_load((out / "topology.clab.yml").read_text())
    pins = render.read_versions()
    for name, node in topo["topology"]["nodes"].items():
        role = m["nodes"][name]["role"]
        assert node["image"] == pins["HOST_IMAGE" if role == "host" else "FRR_MH_IMAGE"]
    assert set(topo["topology"]["nodes"]) == set(m["nodes"]) == set(expand(data)[0].nodes)
    assert topo["topology"]["links"] == [
        {"endpoints": [f"{link['a']}:{link['a_if']}", f"{link['b']}:{link['b_if']}"], "mtu": link["mtu"]} for link in m["links"]
    ]
    for pe, preference in (("leaf1", 500), ("leaf2", 100)):
        frr = (out / pe / "frr.conf").read_text()
        assert "interface bond0\n evpn mh es-id 10\n evpn mh es-sys-mac 02:00:00:00:06:aa\n" in frr
        assert f" evpn mh es-df-pref {preference}\n" in frr
        assert "evpn mh redirect-off" in frr
        assert "zebra work-queue 0\n" in frr
        shell = (out / pe / "bootstrap.sh").read_text()
        assert "mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4 ad_actor_system 02:00:00:00:06:aa" in shell
        assert "ip link set eth3 master bond0" in shell
        assert "ip link set bond0 master br0" in shell
        assert "bridge vlan add dev bond0 vid 10 pvid untagged" in shell
        assert "ip link set eth3 master br0" not in shell
        assert ("ip link delete mh-slot" in shell) == (pe == "leaf2")
    for node in ("spine1", "spine2", "leaf3"):
        frr = (out / node / "frr.conf").read_text()
        assert "evpn mh" not in frr
        assert "zebra work-queue" not in frr
        if node.startswith("spine"):
            assert "neighbor 10.255.0.14 route-reflector-client" in frr
        else:
            assert "rd 10.255.0.14:10010" in frr
            assert "route-target import 65530:10010" in frr
    assert "ip link set eth3 master br0" in (out / "leaf3/bootstrap.sh").read_text()
    assert "bond0" not in (out / "hostb/bootstrap.sh").read_text()
    assert "ip address add 192.168.10.24/32 dev eth1" in (out / "hostb/bootstrap.sh").read_text()
    host = (out / "hosta/bootstrap.sh").read_text()
    assert "ip address add 192.168.10.11/24 dev bond0" in host
    assert "address 02:00:00:00:10:11" in host
    assert "mode 802.3ad" in host and "ad_actor_system" not in host
    assert "ip link set eth1 master bond0" in host
    assert "ip link set eth2 master bond0" in host
    for script in out.glob("*/bootstrap.sh"):
        shell = script.read_text()
        assert "tc filter" not in shell and "mh_sync" not in shell and "bridge fdb" not in shell
        assert "bridge link set dev bond0 flood" not in shell
        access = script.parent.name in ("leaf1", "leaf2")
        assert ("min_links 1 lacp_strict on" in shell) == access
        assert "coupled_control off" not in shell
        for dev in ("vx0", "bond0"):
            assert (f"tc qdisc add dev {dev} clsact" in shell) == access
    assert not list(out.glob("*/mh_sync.py"))


def test_only_hostb_has_the_control_sources_in_the_configured_order(tmp_path, monkeypatch):
    data = inventory()
    data["multihoming"]["control_alternates"] = ["192.168.10.48", "192.168.10.26"]
    m, out = generate(tmp_path, monkeypatch, data)
    assert m["multihoming"]["control_alternates"] == ["192.168.10.48", "192.168.10.26"]
    lines = (out / "hostb/bootstrap.sh").read_text().splitlines()
    assert [line for line in lines if line.startswith("ip address add ")] == [
        f"ip address add 192.168.10.{addr} dev eth1" for addr in ("12/24", "24/32", "48/32", "26/32")
    ]
    assert all("192.168.10.48" not in p.read_text() for p in out.glob("*/bootstrap.sh") if p.parent.name != "hostb")


def test_alternates_need_a_control_address():
    data = inventory()
    del data["multihoming"]["control_ip"]
    with pytest.raises(ValueError, match="control_ip"):
        expand(data)


def test_alternate_bond_ports_mtu_and_vni(tmp_path, monkeypatch):
    data = inventory()
    data["mtu"] = {"access": 9000, "fabric": 9100}
    data["segment"].update(vlan=117, vni=5027)
    data["links"][4].update(a_if="eth6", b_if="eth7")
    data["multihoming"]["links"][2].update(a_if="eth8", b_if="eth9")
    data["multihoming"]["links"][3].update(b_if="eth6")
    data["multihoming"]["control_ip"] = "192.168.10.57"
    data["multihoming"]["attachments"]["leaf2"].update(mac="0a:00:00:00:00:bb", preference=80)
    m, out = generate(tmp_path, monkeypatch, data)
    assert [link["mtu"] for link in m["links"] if link["b"].startswith("host")] == [9000] * 3
    for node, ports in (("leaf1", [6]), ("leaf2", [8]), ("hosta", [7, 9])):
        shell = (out / node / "bootstrap.sh").read_text()
        assert "mtu 9000 type bond" in shell
        for port in ports:
            assert f"ip link set eth{port} master bond0" in shell
        if node.startswith("leaf"):
            assert "bridge vlan add dev bond0 vid 117 pvid untagged" in shell
    assert "0a:00:00:00:00:bb" in (out / "leaf2/bootstrap.sh").read_text()
    assert "evpn mh es-df-pref 80" in (out / "leaf2/frr.conf").read_text()
    assert "rd 10.255.0.14:5027" in (out / "leaf3/frr.conf").read_text()
    assert "ip address add 192.168.10.57/32 dev eth6" in (out / "hostb/bootstrap.sh").read_text()


def test_linux_assistance_is_local_to_each_leaf_and_bound_to_the_segment(tmp_path, monkeypatch):
    data = inventory()
    data["multihoming"]["dataplane"] = "linux-assist"
    data["segment"].update(vlan=82, vni=1810)
    data["reserved"]["nodes"]["leaf3"]["vtep"] = "10.254.6.20"
    data["nodes"]["leaf1"]["vtep"] = "10.254.6.21"
    data["nodes"]["leaf2"]["vtep"] = "10.254.6.22"
    m, out = generate(tmp_path, monkeypatch, data)
    assert m["multihoming"]["dataplane"] == "linux-assist"
    assert not m["multihoming"].get("lacp_strict")
    assert "queue_hold_ms" not in m["multihoming"]
    assert all("zebra work-queue" not in f.read_text() for f in out.glob("*/frr.conf"))
    for script in out.glob("*/bootstrap.sh"):
        assert "lacp_strict" not in script.read_text()
        assert "coupled_control" not in script.read_text()
    topo = yaml.safe_load((out / "topology.clab.yml").read_text())
    for name, node in m["nodes"].items():
        if node["role"] != "host":
            assert topo["topology"]["nodes"][name]["image"] == render.read_versions()["FRR_IMAGE"]
    scripts = sorted(out.glob("*/mh_sync.py"))
    assert [file.parent.name for file in scripts] == ["leaf1", "leaf2", "leaf3"]
    for file in scripts:
        assert file.read_bytes() == render.ROOT.joinpath("scripts/mh_sync.py").read_bytes()
        shell = file.with_name("bootstrap.sh").read_text()
        command = f"python3 -u /efl/mh_sync.py {m['multihoming']['esi']} 1810 82 vx0 br0"
        if file.parent.name != "leaf3":
            command += " bond0"
            peer = "10.254.6.22" if file.parent.name == "leaf1" else "10.254.6.21"
            assert f"flower enc_src_ip {peer}/32 enc_key_id 1810 action drop" in shell
            assert "bridge link set dev bond0 flood off bcast_flood off mcast_flood off" in shell
            assert shell.index("tc filter") < shell.index("ip link set vx0 up")
        else:
            assert "tc filter" not in shell
        assert shell.index("frrinit.sh start") < shell.index(command + " </dev/null")
        assert "bridge fdb" not in shell and "ip nexthop" not in shell
