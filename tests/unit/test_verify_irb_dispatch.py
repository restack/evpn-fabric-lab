import json
import signal
from copy import deepcopy

import pytest
from test_verify_irb_routes import EXTERNAL, routed, stretched
from test_verify_overlay import FakeRun

from scripts import verify_ce, verify_irb, verify_irb_routes, verify_irb_wire, verify_overlay, verify_underlay, verify_vrf
from scripts.runtime import Interrupted
from scripts.verify import verify


def check(name, node="leaf1", passed=True):
    return {"id": name, "node": node, "expected": True, "observed": passed, "passed": passed, "evidence": name}


@pytest.fixture
def stages(monkeypatch):
    calls = []

    def record(name, node):
        calls.append((name, node))
        return check(name, node)

    monkeypatch.setattr(verify_underlay, "checks", lambda s: [record("underlay", "spine1")])
    monkeypatch.setattr(verify_overlay, "_sessions", lambda s, n: record("evpn", n))
    monkeypatch.setattr(verify_vrf, "checks", lambda s, n: [record("vrf", n)])
    monkeypatch.setattr(verify_irb, "imet", lambda s, n: record("imet", n))
    monkeypatch.setattr(verify_overlay, "_flood", lambda s, n: record("flood", n))
    monkeypatch.setattr(verify_overlay, "_reflected", lambda s, kind, n, *_: record(kind, n))
    monkeypatch.setattr(verify_overlay, "_remote_mac", lambda s, n, *_: record("remote", n))
    monkeypatch.setattr(verify_irb_wire, "gateways", lambda s: [record("gateway-arp", "leaf1,leaf2")])
    monkeypatch.setattr(verify_irb, "gateway", lambda s, segment: record("gateway", segment["host"]))
    monkeypatch.setattr(verify_irb, "local_mac", lambda s, n: record("local", n))
    monkeypatch.setattr(verify_irb_routes, "checks", lambda s: [record("routes", "leaf1")])
    monkeypatch.setattr(verify_ce, "checks", lambda s: [record("policies", "border1")])
    monkeypatch.setattr(verify_irb_wire, "checks", lambda s: [record("wire", "leaf1")])
    return calls


def run(tmp_path, manifest):
    replies = {}
    for link in manifest["links"]:
        for end in ("a", "b"):
            node = link[end]
            if manifest["nodes"][node]["role"] in ("spine", "ce"):
                replies.setdefault((node, ("ip", "-j", "link", "show")), []).append(
                    {"ifname": link[f"{end}_if"], "mtu": link["mtu"]}
                )
    for access in manifest["irb"]["access"].values():
        host = access["host"]
        argv = (*verify_underlay.PING, "-I", manifest["nodes"][host]["ip"], access["gateway"])
        replies[host, argv] = "3 packets transmitted, 3 received"
    return FakeRun(tmp_path, replies, manifest)


@pytest.mark.parametrize("learn", [False, True])
@pytest.mark.parametrize("manifest", [routed(), EXTERNAL, stretched()])
def test_only_the_selected_case_runs_in_order(tmp_path, stages, manifest, learn):
    checks = verify(run(tmp_path, manifest), timeout=0, learn=learn)
    assert all(c["passed"] for c in checks), checks
    ids = [c["id"] for c in checks]
    assert ids[0] == "underlay"
    assert ids[-1] == "wire"
    assert len(set((c["id"], c["node"]) for c in checks)) == len(checks)
    assert ("evpn", "ce1") not in stages
    external = manifest["irb"]["case"] == "external"
    assert (("vrf", "border1") in stages) == external
    assert ids.count("policies") == int(external)
    assert ids.count("vrf") == ids.count("imet") == (3 if external else 2)
    assert [c["node"] for c in checks if c["id"] == "irb.link-mtu"] == (
        ["ce1", "spine1", "spine2"] if external else ["spine1", "spine2"]
    )
    assert ids.count("gateway") == ids.count("local") == 2
    if manifest["irb"]["case"] == "stretched":
        assert ids.count("flood") == ids.count("remote") == ids.count("overlay.type2-paths") == 2
        assert ids.index("flood") < ids.index("gateway-arp") < ids.index("gateway")
        assert not list(tmp_path.rglob("*ping*"))
    else:
        assert [c["node"] for c in checks if c["id"] == "irb.gateway-ping"] == ["hosta", "hostb"]
        assert ids.index("irb.gateway-ping") < ids.index("gateway") < ids.index("routes")
        assert not {"gateway-arp", "flood", "remote"}.intersection(ids)
    assert json.loads(next(tmp_path.rglob("checks.json")).read_text()) == checks


@pytest.mark.parametrize("case", ["external", None, "stretched"])
def test_refuses_the_wrong_case_before_touching_a_node(tmp_path, stages, case):
    manifest = routed()
    manifest["irb"]["case"] = case
    with pytest.raises(ValueError):
        verify(FakeRun(tmp_path, {}, manifest), timeout=0)
    assert stages == []


@pytest.mark.parametrize("bad", ["ibgp", "static", "ce", "border-name", "ce-name", "no-ce", "host"])
def test_refuses_an_incomplete_manifest(tmp_path, stages, bad):
    manifest = deepcopy(EXTERNAL)
    if bad == "ce":
        del manifest["nodes"]["ce1"]
    elif bad == "ibgp":
        del manifest["irb"]["access"]["leaf2"]
    elif bad == "no-ce":
        del manifest["irb"]["external"]
    elif bad in {"ce-name", "border-name"}:
        manifest["irb"]["external"][bad.removesuffix("-name")] = "ce2"
    elif bad == "host":
        manifest["irb"]["access"]["leaf1"]["host"] = "hostb"
    else:
        manifest["overlay"] = bad
    with pytest.raises(ValueError):
        verify(FakeRun(tmp_path, {}, manifest), timeout=0)
    assert stages == []


def test_inventory_selects_the_border_and_ce_names(tmp_path, stages):
    manifest = deepcopy(EXTERNAL)
    for role, name in (("border", "edge8"), ("ce", "customer")):
        external = manifest["irb"]["external"]
        manifest["nodes"][name] = manifest["nodes"].pop(external[role])
        for link in manifest["links"]:
            for end in ("a", "b"):
                if link[end] == external[role]:
                    link[end] = name
        external[role] = name
    result = verify(run(tmp_path, manifest), timeout=0)
    assert all(c["passed"] for c in result)
    assert ("vrf", "edge8") in stages
    assert ("evpn", "customer") not in stages


@pytest.mark.parametrize("node", ["spine1", "spine2", "ce1"])
def test_low_mtu_at_the_far_end_prevents_the_data_plane_test(tmp_path, stages, node):
    lab = run(tmp_path, EXTERNAL)
    lab.responses[node, ("ip", "-j", "link", "show")][-1]["mtu"] = 1400
    results = verify(lab, timeout=0)
    assert [(c["id"], c["node"]) for c in results if not c["passed"]] == [("irb.link-mtu", node)]
    assert ("wire", "leaf1") not in stages


def test_no_arp_flush_when_the_vrf_is_wrong(tmp_path, stages, monkeypatch):
    monkeypatch.setattr(verify_vrf, "checks", lambda s, n: [check("vrf", n, False)])
    result = verify(run(tmp_path, stretched()), timeout=0)
    assert any(c["id"] == "vrf" and not c["passed"] for c in result)
    assert not {"gateway-arp", "wire", "local"}.intersection(k for k, _ in stages)


def test_no_tenant_capture_before_the_policy_passes(tmp_path, stages, monkeypatch):
    monkeypatch.setattr(verify_ce, "checks", lambda s: [check("bad policy", "ce1", False)])
    result = verify(run(tmp_path, EXTERNAL), timeout=0)
    assert any(c["id"] == "bad policy" and not c["passed"] for c in result)
    assert ("wire", "leaf1") not in stages


@pytest.mark.parametrize("partial", [True, False])
def test_interrupted_verify_keeps_completed_checks_once(tmp_path, stages, monkeypatch, partial):
    def stop(session):
        if partial:
            raise Interrupted([check("wire.hosts")])
        signal.raise_signal(signal.SIGTERM)

    monkeypatch.setattr(verify_irb_wire, "checks", stop)
    previous = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, lambda *args: pytest.fail("no SIGTERM handler"))
    try:
        with pytest.raises(Interrupted) as caught:
            verify(run(tmp_path, EXTERNAL), timeout=0)
    finally:
        signal.signal(signal.SIGTERM, previous)
    result = json.loads(next(tmp_path.rglob("checks.json")).read_text())
    assert result == caught.value.checks
    assert result[0]["id"] == "underlay"
    assert [c["id"] for c in result].count("wire.hosts") == int(partial)
    assert any(c["id"] == "policies" for c in result)
