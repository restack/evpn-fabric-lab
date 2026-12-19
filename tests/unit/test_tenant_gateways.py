import subprocess

import pytest
from test_verify_arp import arp, tagged
from test_verify_capture import echo
from test_verify_overlay import FakeRun, pcap
from test_verify_static import tcpdump_log

from scripts import verify_irb_wire, verify_tenants
from scripts.verify import Session
from scripts.verify_underlay import PING


@pytest.fixture
def network(monkeypatch, tmp_path):
    nodes, captures, replies, tenants = {}, {}, {}, []
    for tenant, names, port, mac in (("a", "ab", "eth5", "0a"), ("b", "cd", "eth6", "0b")):
        access = {}
        tenants.append({"vrf": tenant, "access": access})
        gw = {"ip": "192.168.10.1", "mac": f"02:00:00:00:00:{mac}"}
        for index, name in enumerate(names, 1):
            leaf, host = f"leaf{index}", f"host{name}"
            node = nodes[host] = {"ip": f"192.168.10.1{index}", "mac": f"02:00:00:00:{mac}:1{index}"}
            access[leaf] = {"host": host, "port": port, "host_if": "eth2", "gateway": gw["ip"],
                            "gateway_mac": gw["mac"], "vni": 10010 if tenant == "a" else 10110}
            replies[host, ("ip", "neigh", "flush", "to", gw["ip"], "dev", "eth2")] = ""
            replies[host, verify_tenants.gateway_ping(node["ip"], gw["ip"], "eth2")] = "3 packets transmitted, 3 received"
            captures[leaf, port] = [arp(1, node, gw), arp(2, gw, node), arp(1, gw, node, node["mac"]), arp(2, node, gw)]
            for seq in (1, 2, 3):
                captures[leaf, port].extend([echo(node, gw, seq=seq, size=56), echo(gw, node, 0, seq=seq, size=56)])
    listening, cleared = set(), set()

    class Capture:
        def __init__(self, container, iface, *args, **kwargs):
            assert cleared == set(nodes)
            self.key = container.split("-")[-1], iface
            listening.add(self.key)
            self.listening = True

        def finish(self):
            listening.remove(self.key)
            records = captures[self.key]
            return pcap(records), tcpdump_log(self.key[1], len(records))

    class Run(FakeRun):
        def exec(self, node, *argv, timeout=10):
            if argv[:3] == ("ip", "neigh", "flush"):
                assert not listening
                cleared.add(node)
            else:
                assert listening == set(captures)
            return super().exec(node, *argv, timeout=timeout)

    monkeypatch.setattr(verify_irb_wire, "Capture", Capture)
    m = {"name": "demo", "nodes": nodes, "tenancy": {"case": "stretched", "tenants": tenants}}
    return Session(Run(tmp_path, replies, m), 0), captures


@pytest.mark.parametrize("flush_status", [0, 2])
def test_refresh_learned_during_capture_is_cleared_just_before_the_ping(tmp_path, flush_status):
    for name, status in (("ip", flush_status), ("ping", 0)):
        tool = tmp_path / name
        tool.write_text(f'#!/bin/sh\necho "{name} $*" >>calls\nexit {status}\n')
        tool.chmod(0o755)
    command = verify_tenants.gateway_ping("192.168.20.12", "192.168.20.1", "eth2")
    result = subprocess.run(command, cwd=tmp_path, env={"PATH": f"{tmp_path}:/bin"})
    assert result.returncode == flush_status
    expected = ["ip neigh flush to 192.168.20.1 dev eth2"]
    if not flush_status:
        expected.append(" ".join((*PING, "-I", "192.168.20.12", "192.168.20.1")))
    assert (tmp_path / "calls").read_text().splitlines() == expected


def test_each_broadcast_gets_one_gateway_answer_on_the_same_access_port(network):
    session, _ = network
    check = verify_tenants.gateways(session)
    assert check["passed"], check
    assert check["id"] == "tenants.gateway-arp"
    assert set(check["observed"]["resolution"]) == {"hosta", "hostb", "hostc", "hostd"}
    assert len([path for path in check["evidence"].split() if path.endswith(".pcap")]) == 4
    assert all((session.run.path / path).exists() for path in check["evidence"].split())
    for host in session.manifest["nodes"]:
        assert list((session.dir / host / check["id"]).glob("ip-neigh-flush-to-192.168.10.1-dev-eth2.txt"))


@pytest.mark.parametrize("fault", ["foreign", "extra", "foreign-nud", "tagged", "order", "malformed", "unicast-only",
                                   "extra-refresh", "no-arp", "no-delivery"])
def test_missing_ambiguous_or_foreign_resolution_fails(network, fault):
    session, taps = network
    frames = taps["leaf2", "eth6"]
    if fault == "foreign":
        frames[1] = taps["leaf2", "eth5"][1]
    elif fault == "extra":
        frames.append(taps["leaf2", "eth5"][1])
    elif fault == "foreign-nud":
        frames.extend(taps["leaf2", "eth5"][2:])
    elif fault == "tagged":
        frames[1] = tagged(frames[1])
    elif fault == "order":
        frames[1], frames[0] = frames[0], frames[1]
    elif fault == "malformed":
        frames.append(frames[1][:8])
    elif fault == "unicast-only":
        frames[0] = frames[1][6:12] + frames[0][6:]
    elif fault == "extra-refresh":
        frames[:0] = [frames[1][6:12] + frames[0][6:], frames[1]]
    elif fault == "no-arp":
        frames.clear()
    else:
        command = verify_tenants.gateway_ping("192.168.10.11", "192.168.10.1", "eth2")
        session.run.responses["hostc", command] = "3 packets transmitted, 2 received"

    check = verify_tenants.gateways(session)
    assert not check["passed"]
    assert check["attempts"] == 1
    assert all((session.run.path / path).is_file() for path in check["evidence"].split())


@pytest.mark.parametrize("damage", ["extra", "wrong-gateway", "missing", "duplicate", "tagged", "id"])
def test_echoes_must_match_the_local_gateway_even_when_ping_succeeds(network, damage):
    session, taps = network
    frames = taps["leaf2", "eth6"]
    if damage == "extra":
        frames.append(taps["leaf2", "eth5"][-1])
    elif damage == "wrong-gateway":
        frames[-1] = taps["leaf2", "eth5"][-1]
    elif damage == "missing":
        frames.pop()
    elif damage == "duplicate":
        frames[-1] = frames[-3]
    elif damage == "tagged":
        frames[-1] = tagged(frames[-1])
    else:
        frames[-1] = frames[-1][:38] + b"\x01\x02" + frames[-1][40:]

    check = verify_tenants.gateways(session)
    assert not check["passed"]
    assert check["observed"]["invalid_echoes"] == ["hostd"]
