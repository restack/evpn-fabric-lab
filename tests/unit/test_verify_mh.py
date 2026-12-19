import json
from types import SimpleNamespace

import pytest

from scripts import verify, verify_l2, verify_mh_wire, verify_overlay, verify_static, verify_underlay
from scripts.runtime import Interrupted
from tests.unit.mh_samples import RECORDS, manifest
from tests.unit.test_mh_fdb import rule
from tests.unit.test_mh_wire import load


@pytest.fixture
def run(tmp_path, monkeypatch):
    fake = SimpleNamespace(path=tmp_path, manifest=manifest(tmp_path), calls=[], replies={})

    def execute(node, *args, **kw):
        fake.calls.append((node, *args))
        if (node, args) in fake.replies:
            return fake.replies[node, args]
        if args[0] == "arping":
            return "Sent 1 probes (1 broadcast(s))\nReceived 0 response(s)\n"
        if args[:3] == ("bridge", "-j", "vni"):
            return '[{"ifname":"vx0","vnis":[{"vni":10010}]}]'
        if args[:3] == ("bridge", "-j", "vlan") and args[-1] == "tunnelshow":
            return '[{"ifname":"vx0","tunnels":[{"vlan":10,"tunid":10010}]}]'
        if args[0] == "tc":
            return json.dumps(rule()).replace("10.254.0.12", "10.254.0.11" if node == "leaf2" else "10.254.0.12")
        cmd = args[2:] if args[0] == "vtysh" else args
        key = "-".join(cmd).replace(" ", "-").replace("/", "_")
        if key == "bridge--j-fdb-show":
            key = "bridge--j--d-fdb-show"
        return RECORDS[f"steady/{node}/{key}"]

    def healthy(session, node):
        return {"id": "setup", "node": node, "passed": True}

    def capture(run, s, directory):
        directory.mkdir(parents=True, exist_ok=True)
        load(directory, "steady")

    monkeypatch.setattr(verify_mh_wire, "stimulate", capture, raising=False)
    fake.exec = execute
    monkeypatch.setattr(verify_underlay, "checks", lambda session: [healthy(session, "leaf1")])
    monkeypatch.setattr(verify_static, "link_mtu", lambda session, key, node: healthy(session, node))
    monkeypatch.setattr(verify_overlay, "_sessions", healthy)
    monkeypatch.setattr(verify_l2, "_vxlan_inventory", healthy)
    monkeypatch.setattr(verify_l2, "_local_vni", healthy)
    return fake


def test_both_partners_and_remote_binding_precede_traffic_proof(run):
    rows = verify.verify(run, timeout=0)
    assert all(r["passed"] for r in rows), [r["id"] for r in rows if not r["passed"]]
    for name, nodes in {
        "mh.lacp": ["hosta", "leaf1", "leaf2"],
        "l2.svd": ["leaf1", "leaf2", "leaf3"],
        "mh.prime": ["hosta", "hostb"],
        "mh.wire": ["hosta,hostb"],
        "mh.control": ["leaf1,leaf2,leaf3"],
        "mh.forwarding": ["leaf1", "leaf2", "leaf3"],
    }.items():
        found = [r for r in rows if r["id"] == name]
        assert sorted(r["node"] for r in found) == nodes
        for r in found:
            assert r["evidence"] and all((run.path / f).is_file() for f in r["evidence"].split())
    assert [a for a in run.calls if a[1] == "arping"] == [
        ("hosta", "arping", "-U", "-I", "bond0", "-c", "1", "192.168.10.11"),
        ("hostb", "arping", "-U", "-I", "eth1", "-c", "1", "192.168.10.12"),
    ]


def test_election_in_frr_alone_does_not_prove_bum_forwarding(run):
    run.replies["leaf2", ("ip", "-j", "-d", "link", "show")] = RECORDS[
        "prefer2/leaf2/ip--j--d-link-show"
    ]
    rows = verify.verify(run, timeout=0)
    assert any(r["id"] == "l2.svd" and not r["passed"] and r["node"] == "leaf2" for r in rows)


def test_unparseable_segment_preserves_the_rest_of_the_snapshot(run):
    run.replies["leaf2", ("vtysh", "-c", "show evpn es detail json")] = "null"
    rows = verify.verify(run, timeout=0)
    assert [r["id"] for r in rows if not r["passed"]] == ["mh.control"]
    assert sum(r["id"] == "mh.forwarding" for r in rows) == 3
    assert json.loads(next(run.path.glob("verify/*/checks.json")).read_text()) == rows


def test_stop_during_learning_keeps_the_lacp_results(run):
    execute = run.exec

    def interrupt(node, *args, **kw):
        if node == "hostb" and args[0] == "arping":
            raise KeyboardInterrupt()
        return execute(node, *args, **kw)

    run.exec = interrupt
    with pytest.raises(Interrupted) as exc:
        verify.verify(run, timeout=0)
    assert sum(c["id"] == "mh.lacp" for c in exc.value.checks) == 3
    assert exc.value.checks[-1]["id"] == "mh.prime"
    assert json.loads(next(run.path.glob("verify/*/checks.json")).read_text()) == exc.value.checks


def test_capture_loss_cannot_be_retried_into_a_pass(run, monkeypatch):
    attempts = []

    def missing(run, s, directory):
        attempts.append(directory)
        directory.mkdir(parents=True, exist_ok=True)
        load(directory, "steady")
        (directory / "hosta-eth2.pcap").unlink()

    monkeypatch.setattr(verify_mh_wire, "stimulate", missing, raising=False)
    rows = verify.verify(run, timeout=45)
    assert [r["id"] for r in rows if not r["passed"]] == ["mh.wire"]
    assert len(attempts) == 1
    assert "hosta-eth2" in rows[-1]["error"]
    assert (run.path / rows[-1]["evidence"]).is_file()


def test_non_df_flooding_cannot_consume_the_learning_window(run, monkeypatch):
    run.manifest["multihoming"]["dataplane"] = "native"
    run.replies["leaf2", ("ip", "-j", "-d", "link", "show")] = RECORDS[
        "prefer2/leaf2/ip--j--d-link-show"
    ]
    now = 0

    def wait(delay):
        nonlocal now
        now += delay

    monkeypatch.setattr(verify, "time", SimpleNamespace(monotonic=lambda: now, sleep=wait))
    execute = run.exec
    cold = True

    def before_reflection(node, *args, **kw):
        nonlocal cold
        if cold and args == ("vtysh", "-c", "show bgp l2vpn evpn route detail json"):
            cold = False
            return "{}"
        return execute(node, *args, **kw)

    run.exec = before_reflection
    rows = verify.verify(run, timeout=3)
    assert not cold
    assert any(row["id"] == "l2.svd" and not row["passed"] for row in rows)
    assert next(row for row in rows if row["id"] == "mh.control")["passed"] is True
