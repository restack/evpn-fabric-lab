import json
import subprocess

import pytest
import yaml

from scripts import render

LAB = "08-kubernetes-cilium"


def test_cluster_inputs_match_both_peers_and_keep_pod_advertisement_separate(tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    for directory in (first, second):
        render.render(LAB, "demo", directory)
    rendered = {p.relative_to(first): p.read_bytes() for p in first.rglob("*") if p.is_file()}
    assert rendered == {p.relative_to(second): p.read_bytes() for p in second.rglob("*") if p.is_file()}

    cluster = first / "kubernetes"
    config = yaml.safe_load((cluster / "kind.yaml").read_text())
    assert config["networking"] == {
        "ipFamily": "ipv4", "disableDefaultCNI": True, "kubeProxyMode": "none",
        "podSubnet": "10.240.0.0/16", "serviceSubnet": "10.96.0.0/16",
    }
    assert [n["labels"]["efl-leaf"] for n in config["nodes"] if n["role"] == "worker"] == ["leaf1", "leaf2"]
    values = yaml.safe_load((cluster / "values.yaml").read_text())
    assert values["routingMode"] == "native" and values["ipam"]["mode"] == "kubernetes"
    assert values["bgpControlPlane"]["enabled"] and values["kubeProxyReplacement"]
    peer, exports, *instances = yaml.safe_load_all((cluster / "bgp.yaml").read_text())
    assert peer["spec"]["gracefulRestart"] == {"enabled": False}
    assert exports["spec"]["advertisements"] == [{
        "advertisementType": "Service", "service": {"addresses": ["LoadBalancerIP"]},
        "selector": {"matchLabels": {"advertise": "fabric"}},
    }]
    pod_export = yaml.safe_load((cluster / "pod-cidr.yaml").read_text())
    assert pod_export["spec"]["advertisements"] == [{"advertisementType": "PodCIDR"}]
    for index, config in enumerate(instances, 1):
        [instance] = config["spec"]["bgpInstances"]
        assert instance["localASN"] == 65300
        assert instance["peers"] == [{
            "name": f"leaf{index}", "peerASN": 65100 + index,
            "peerAddress": f"192.168.{index}0.1", "peerConfigRef": {"name": "fabric"},
        }]
    pool, api, denied, *deployments = yaml.safe_load_all((cluster / "services.yaml").read_text())
    assert pool["spec"]["blocks"] == [{"cidr": "172.30.80.10/32"}, {"cidr": "172.30.80.11/32"}]
    assert [svc["spec"]["externalTrafficPolicy"] for svc in (api, denied)] == ["Local", "Cluster"]
    assert [deployment["spec"]["replicas"] for deployment in deployments] == [1, 0]
    assert all("@sha256:" in d["spec"]["template"]["spec"]["containers"][0]["image"] for d in deployments)


def test_worker_access_and_external_client(tmp_path):
    manifest = render.render(LAB, "demo", tmp_path)
    assert json.loads((tmp_path / "manifest.json").read_text()) == manifest
    assert manifest["kubernetes"] == {
        "pod_cidr": "10.240.0.0/16", "service_cidr": "10.96.0.0/16",
        "vip": "172.30.80.10", "rejected_vip": "172.30.80.11",
        "worker_asn": 65300, "worker_if": "efl0", "interconnect": "10.244.0.0/30", "port": 8080,
    }
    external = render.render("04-irb-external", "base", tmp_path / "base")["irb"]
    external["external"]["return_prefix"] = "172.30.80.10/32"
    assert manifest["irb"] == external
    routed = render.render("05-multi-tenancy", "tenant", tmp_path / "tenant")
    assert manifest["tenancy"] == routed["tenancy"]
    assert "convergence" not in manifest
    topology = yaml.safe_load((tmp_path / "topology.clab.yml").read_text())["topology"]
    assert topology["defaults"]["network-mode"] == "none"
    assert topology["links"][-1] == {"endpoints": ["ce1:eth2", "client:eth1"], "mtu": 1500}
    assert manifest["links"][-1] == {
        "a": "ce1", "a_if": "eth2", "a_ip": None, "b": "client", "b_if": "eth1", "b_ip": None, "mtu": 1500,
    }
    assert manifest["nodes"]["client"] == {"role": "host", "mac": "02:00:00:00:08:02", "ip": "203.0.113.2"}
    for node in manifest["nodes"]:
        subprocess.run(["sh", "-n", tmp_path / node / "bootstrap.sh"], check=True)
    for host in ("hosta", "hostb"):
        script = (tmp_path / host / "bootstrap.sh").read_text()
        assert "ip link add brworker type bridge" in script
        assert "ip link set eth1 master brworker" in script
        assert "ip link set eth1 up" in script and "ip link set brworker up" in script
        assert "ip addr" not in script and "ip route" not in script
    for host in ("hostc", "hostd"):
        assert (tmp_path / host / "bootstrap.sh").read_bytes() == (tmp_path / "tenant" / host / "bootstrap.sh").read_bytes()
    ce = (tmp_path / "ce1/bootstrap.sh").read_text()
    assert "net.ipv4.ip_forward=1" in ce
    assert "ip addr add 203.0.113.1/24 dev eth2" in ce
    assert "ip link set eth2 up" in ce
    assert "203.0.113.1/24 dev lo" not in ce
    assert "ip addr add 198.51.100.1/24 dev lo" in ce
    client = (tmp_path / "client/bootstrap.sh").read_text()
    assert "ip address add 203.0.113.2/24 dev eth1" in client
    assert "ip route add default via 203.0.113.1 dev eth1" in client


def test_only_local_worker_can_offer_service_to_tenant_a(tmp_path):
    manifest = render.render(LAB, "demo", tmp_path)
    for leaf, access in manifest["irb"]["access"].items():
        config = (tmp_path / leaf / "frr.conf").read_text()
        peer = "neighbor " + manifest["nodes"][access["host"]]["ip"]
        assert config.count("remote-as 65300") == 1
        assert config.count("advertise ipv4 unicast") == 1
        assert "ip prefix-list SERVICE seq 10 permit 172.30.80.10/32" in config
        assert "ip prefix-list NO-ROUTES seq 10 deny any" in config
        assert "route-map SERVICE-ONLY permit 10\n match ip address prefix-list SERVICE" in config
        tenant = config.split(" vrf tenant-a\n")[1].split("exit\n")[0]
        for command in ("remote-as 65300", "update-source " + access["gateway"], "activate", "weight 1",
                        "soft-reconfiguration inbound", "prefix-list SERVICE in", "prefix-list NO-ROUTES out"):
            assert f"{peer} {command}" in tenant
        assert "advertise ipv4 unicast route-map SERVICE-ONLY" in tenant
        assert " vrf tenant-b" in config
        assert "172.30.80.11" not in config and "10.240." not in config
    border = (tmp_path / "border1/frr.conf").read_text()
    assert "ip prefix-list APPROVED seq 10 permit 203.0.113.0/24" in border
    assert "neighbor 10.1.0.1 prefix-list APPROVED in" in border
    assert "neighbor 10.1.0.1 prefix-list RETURN out" in border
    assert "advertise ipv4 unicast route-map APPROVED-ONLY" in border
    ce = (tmp_path / "ce1/frr.conf").read_text()
    for config in (border, ce):
        assert "ip prefix-list RETURN seq 10 permit 172.30.80.10/32" in config
        assert config.count("ip prefix-list RETURN") == 1


@pytest.mark.parametrize("field,value", [
    ("vip", "172.30.80.11"), ("vip", "10.255.0.11"), ("rejected_vip", "203.0.113.2"),
    ("vip", "127.0.0.1"), ("vip", "224.0.0.1"), ("vip", "0.0.0.0"), ("vip", "192.168.20.1"),
    ("pod_cidr", "10.96.0.0/16"), ("service_cidr", "10.0.0.0/16"), ("pod_cidr", "10.240.0.0/24"),
    ("interconnect", "10.240.1.0/30"), ("interconnect", "10.244.0.0/31"),
    ("worker_asn", 65102), ("worker_asn", 0), ("worker_asn", True), ("worker_if", "eth0"),
    ("pod_cidr", "10.240.0.0/23"), ("worker_if", "pod0"), ("worker_if", "on"), ("worker_if", "null"),
    ("worker_if", "a;id"), ("worker_if", "x" * 16), ("port", 65536), ("port", 0),
    ("client", {"ce_if": "eth1", "client_if": "eth1", "mac": "02:00:00:00:08:02"}),
    ("client", {"ce_if": "eth2", "client_if": "eth0", "mac": "02:00:00:00:08:02"}),
    ("client", {"ce_if": "eth2", "client_if": "eth1", "mac": "02:00:00:00:11:11"}),
])
def test_invalid_inventory_fails_before_writing(tmp_path, monkeypatch, field, value):
    data = yaml.safe_load(render.INVENTORY.read_text())
    data["kubernetes"][field] = value
    source = tmp_path / "inventory.yaml"
    source.write_text(yaml.safe_dump(data))
    monkeypatch.setattr(render, "INVENTORY", source)
    with pytest.raises(ValueError, match="kubernetes"):
        render.render(LAB, "bad", tmp_path / "bad")
    assert not (tmp_path / "bad").exists()
