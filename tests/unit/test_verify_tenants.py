import json
import signal

import pytest
from test_verify_overlay import FakeRun
from test_verify_tenants_routes import foreign_import, overlay_responses, vrf_responses

from scripts import verify_irb, verify_overlay, verify_tenants, verify_underlay
from scripts import verify_tenants_links as links
from scripts import verify_tenants_routes as routes
from scripts import verify_tenants_wire as wire
from scripts.render import render
from scripts.runtime import Interrupted
from scripts.verify import verify


def check(name, node="leaf1", passed=True):
    return {"id": name, "node": node, "observed": passed, "expected": True, "passed": passed, "evidence": name}


@pytest.fixture
def stages(monkeypatch):
    seen = []

    def record(name, node):
        seen.append((name, node))
        return check(name, node)

    monkeypatch.setattr(verify_underlay, "checks", lambda s: [record("underlay", "spine1")])
    monkeypatch.setattr(verify_overlay, "_sessions", lambda s, n: record("evpn", n))
    monkeypatch.setattr(links, "checks", lambda s, n: [record("links", n)])
    monkeypatch.setattr(verify_tenants, "gateways", lambda s: record("arp", "leaf1,leaf2"))
    monkeypatch.setattr(verify_irb, "gateway", lambda s, seg, check_id: record(check_id, seg["host"]))
    monkeypatch.setattr(routes, "checks", lambda s: [record("routes", "leaf1")])
    monkeypatch.setattr(wire, "checks", lambda s: [record("wire", "leaf1")])
    return seen


def run(tmp_path, suffix=""):
    m = render("05-multi-tenancy" + suffix, "tenants", tmp_path / "in")
    replies = vrf_responses(m, overlay_responses(m))
    for link in m["links"]:
        for side in ("a", "b"):
            node = link[side]
            if m["nodes"][node]["role"] == "spine":
                replies.setdefault((node, ("ip", "-j", "link", "show")), []).append(
                    {"ifname": link[side + "_if"], "mtu": link["mtu"]})
    return FakeRun(tmp_path, replies, m)


@pytest.mark.parametrize("suffix", ["", "-stretched"])
@pytest.mark.parametrize("learn", [True, False])
def test_overlapping_hosts_are_checked_after_the_fabric(tmp_path, stages, suffix, learn):
    results = verify(run(tmp_path, suffix), timeout=0, learn=learn)
    assert all(c["passed"] for c in results)
    assert [(c["id"], c["node"]) for c in results] == [
        ("underlay", "spine1"), ("tenants.link-mtu", "spine1"), ("tenants.link-mtu", "spine2"),
        ("evpn", "leaf1"), ("evpn", "leaf2"), ("evpn", "spine1"), ("evpn", "spine2"),
        ("links", "leaf1"), ("links", "leaf2"), ("arp", "leaf1,leaf2"),
        *(("tenants.gateway", host) for host in ("hosta", "hostb", "hostc", "hostd")),
        ("routes", "leaf1"), ("wire", "leaf1")]
    assert json.loads(next(tmp_path.rglob("checks.json")).read_text()) == results


@pytest.mark.parametrize("damage", ["case", "alias", "vni", "overlay"])
def test_inconsistent_inputs_are_refused_before_commands(tmp_path, stages, damage):
    lab = run(tmp_path)
    tenancy = lab.manifest["tenancy"]
    a, b = tenancy["tenants"]
    if damage == "case":
        tenancy["case"] = "stretched"
    elif damage == "alias":
        b["access"]["leaf1"]["host"] = "hosta"
    elif damage == "vni":
        b["l3vni"] = a["l3vni"]
    else:
        lab.manifest["overlay"] = "none"
    with pytest.raises(ValueError):
        verify(lab, timeout=0)
    assert not stages


@pytest.mark.parametrize("spine", ["spine1", "spine2"])
def test_low_fabric_mtu_skips_all_tenant_traffic(tmp_path, stages, spine):
    lab = run(tmp_path)
    lab.responses[spine, ("ip", "-j", "link", "show")][0]["mtu"] = 1400
    results = verify(lab, timeout=0)
    assert [(c["id"], c["node"]) for c in results if not c["passed"]] == [("tenants.link-mtu", spine)]
    assert not {"arp", "tenants.gateway", "wire"}.intersection(name for name, _ in stages)


def test_invalid_policy_reports_foreign_nonbest_path_without_flushing_any_cache(tmp_path, stages, monkeypatch):
    lab = run(tmp_path)
    foreign_import(lab.responses)
    monkeypatch.setattr(links, "checks", lambda s, n: [check("tenants.vni", n, n != "leaf1")])
    results = verify(lab, timeout=0)
    assert [(c["id"], c["node"]) for c in results if not c["passed"]] == [
        ("tenants.vni", "leaf1"), ("tenants.vrf-bgp", "leaf1")]
    vrfs = [c for c in results if c["id"] == "tenants.vrf-bgp"]
    assert [c["passed"] for c in vrfs] == [False, True]
    rows = vrfs[0]["observed"]["tenant-a"]["paths"]["192.168.20.12/32"]
    assert len([p for p in rows if p["importedFrom"] == "10.255.0.12:10120"]) == 2
    assert not {"arp", "tenants.gateway", "wire"}.intersection(name for name, _ in stages)


@pytest.mark.parametrize("failure", ["arp", "gateway", "routes"])
def test_no_cross_host_traffic_if_priming_or_routes_fail(tmp_path, stages, failure, monkeypatch):
    if failure == "arp":
        monkeypatch.setattr(verify_tenants, "gateways", lambda s: check(failure, passed=False))
    elif failure == "gateway":
        monkeypatch.setattr(verify_irb, "gateway", lambda s, seg, **kw: check(failure, seg["host"], seg["host"] != "hostd"))
    else:
        monkeypatch.setattr(routes, "checks", lambda s: [check(failure, passed=False)])
    results = verify(run(tmp_path), timeout=0)
    assert [c["id"] for c in results if not c["passed"]] == [failure]
    assert ("wire", "leaf1") not in stages


@pytest.mark.parametrize("phase", ["links", "arp", "wire"])
def test_interrupted_attempt_keeps_completed_checks_once(tmp_path, stages, phase, monkeypatch):
    def stop(*args):
        if phase == "wire":
            raise Interrupted([check("capture", passed=False)])
        signal.raise_signal(signal.SIGTERM)

    module, method = {"links": (links, "checks"), "arp": (verify_tenants, "gateways"), "wire": (wire, "checks")}[phase]
    monkeypatch.setattr(module, method, stop)
    old = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, lambda *args: pytest.fail("no SIGTERM guard"))
    try:
        with pytest.raises(Interrupted) as raised:
            verify(run(tmp_path), timeout=0)
    finally:
        signal.signal(signal.SIGTERM, old)
    saved = json.loads(next(tmp_path.rglob("checks.json")).read_text())
    assert saved == raised.value.checks
    assert [c["id"] for c in saved].count("capture") == int(phase == "wire")
    assert saved[-1]["id"] == {"wire": "capture", "links": "evpn", "arp": "links"}[phase]
