import json
import subprocess

import pytest
import yaml

from scripts import render
from scripts.tenants import pair

LAB = "09-ai-datacenter-fabric"


def test_ai_reuses_routed_tenants_and_keeps_every_link_inside_the_lab(tmp_path):
    base = render.render("05-multi-tenancy", "base", tmp_path / "base")
    m = render.render(LAB, "ai", tmp_path)
    assert m == json.loads((tmp_path / "manifest.json").read_text())
    assert m["tenancy"] == base["tenancy"]
    assert pair(m) == pair(base)
    for router in ("leaf1", "leaf2", "spine1", "spine2"):
        for file in ("frr.conf", "bootstrap.sh"):
            assert (tmp_path / router / file).read_bytes() == (tmp_path / "base" / router / file).read_bytes()
    for host in ("hosta", "hostb", "hostc", "hostd"):
        front = (tmp_path / "base" / host / "bootstrap.sh").read_bytes()
        assert (tmp_path / host / "bootstrap.sh").read_bytes().startswith(front)
    topo = yaml.safe_load((tmp_path / "topology.clab.yml").read_text())["topology"]
    assert topo["defaults"]["network-mode"] == "none"
    assert topo["links"][-3:] == [
        {"endpoints": ["hosta:eth2", "backend:eth1"], "mtu": 1500},
        {"endpoints": ["hostb:eth2", "backend:eth2"], "mtu": 1500},
        {"endpoints": ["hosta:eth3", "hostb:eth3"], "mtu": 1500},
    ]
    for script in tmp_path.glob("*/*.sh"):
        subprocess.run(["sh", "-n", script], check=True)
    for host in ("hostb", "hostd"):
        assert "bind=192.168.20.12,so-bindtodevice=eth1" in (tmp_path / host / "bootstrap.sh").read_text()
        response = subprocess.check_output(["sh", tmp_path / host / "api.sh", host], input=b"GET /health/1 HTTP/1.0\r\n\r\n")
        assert response.startswith(b"HTTP/1.0 200 OK\r\n") and response.endswith(f"{host} /health/1\n".encode())


def test_ai_accepts_other_ports_subnets_and_routing_tables(tmp_path, monkeypatch):
    data = yaml.safe_load(render.INVENTORY.read_text())
    data["ai"]["backend"]["hostb"].update(subnet="10.19.0.0/31", host_if="eth7", router_if="eth9")
    data["ai"]["management"].update(table=800, hosta="eth4")
    data["ai"]["api_port"] = 9999
    source = tmp_path / "source.yaml"
    source.write_text(yaml.safe_dump(data))
    monkeypatch.setattr(render, "INVENTORY", source)
    render.render(LAB, "alt", tmp_path)
    a = (tmp_path / "hosta/bootstrap.sh").read_text()
    assert "ip route add vrf backend 10.19.0.0/31 via 10.9.0.1 dev eth2" in a
    assert "management type vrf table 800" in a and "10.9.1.0/31 dev eth4" in a
    b = (tmp_path / "hostb/bootstrap.sh").read_text()
    assert "10.19.0.0/31 dev eth7" in b and "TCP4-LISTEN:9999" in b
    assert "10.19.0.1/31 dev eth9" in (tmp_path / "backend/bootstrap.sh").read_text()


@pytest.mark.parametrize("path,value", [
    ("backend.hosta.subnet", "10.9.0.2/31"), ("management.subnet", "192.168.20.20/31"),
    ("backend.hosta.subnet", "10.9.0.0/30"), ("management.subnet", "10.254.0.10/31"),
    ("backend.hostb.subnet", "10.254.0.14/31"), ("management.subnet", "10.255.0.20/31"),
    ("backend.hosta.subnet", "0.0.0.0/31"), ("management.subnet", "169.254.42.0/31"),
    ("backend.hostb.subnet", "127.0.0.2/31"), ("management.subnet", "224.0.0.0/31"),
    ("backend.hostb.host_if", "eth1"), ("management.hosta", "eth2"), ("backend.hosta.router_if", "eth2"),
    ("api_port", True), ("management.table", 2001), ("backend.table", 254), ("management.hostb", "eth0"),
])
def test_invalid_ai_plan_never_writes_output(tmp_path, monkeypatch, path, value):
    data = yaml.safe_load(render.INVENTORY.read_text())
    row = data["ai"]
    *keys, key = path.split(".")
    for name in keys:
        row = row[name]
    row[key] = value
    source = tmp_path / "source.yaml"
    source.write_text(yaml.safe_dump(data))
    monkeypatch.setattr(render, "INVENTORY", source)
    with pytest.raises(ValueError, match="ai"):
        render.render(LAB, "bad", tmp_path / "bad")
    assert not (tmp_path / "bad").exists()
    render.render("05-multi-tenancy", "base", tmp_path / "base")
