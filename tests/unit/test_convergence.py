import pytest

from scripts import render
from scripts.runtime import LABS
from scripts.tenants import pair

LAB = "07-failure-convergence"


@pytest.fixture
def manifest(tmp_path):
    return render.render(LAB, "plan", tmp_path)


def test_lab07_hosts_have_distinct_attachments(manifest):
    assert pair(manifest) == tuple(manifest["tenancy"]["tenants"])


def test_lab05_rejects_a_convergence_fabric(manifest):
    manifest["lab"] = "05-multi-tenancy"
    with pytest.raises(ValueError):
        pair(manifest)


@pytest.mark.parametrize("field", ["irb", "convergence", "evpn", "tenancy"])
def test_never_plan_from_an_incomplete_manifest(manifest, field):
    from scripts.convergence import flows

    del manifest[field]
    with pytest.raises(ValueError):
        flows(manifest, "vtep-down")


@pytest.mark.parametrize(("scenario", "victim", "control", "expect"), [
    ("active-uplink-down", "hostb", "gateway", "recover"),
    ("spine-down", "hostb", "gateway", "recover"),
    ("overlay-peer-down", "hostb", "gateway", "uninterrupted"),
    ("vtep-down", "hostb", "ce1", "outage"),
    ("l3rt-mismatch", "hostb", "hostd", "outage"),
    ("vni-mismatch", "hostf", "hostb", "outage"),
    ("mtu-too-small", "hostb", "hostb", "outage"),
    ("mac-move", "hostf", "hostb", "recover"),
    ("type5-withdraw", "ce1", "hostb", "outage"),
    ("silent-link", "hostb", "gateway", "recover"),
    ("bfd-link", "hostb", "gateway", "recover"),
])
def test_contract_disambiguates_overlapping_probes(manifest, scenario, victim, control, expect):
    from scripts.convergence import flows

    ps = flows(manifest, scenario)
    a, b = ps["probe"], ps["control"]
    assert (a.target, b.target, a.expect, b.expect) == (victim, control, expect, "uninterrupted")
    assert a.node == ("hoste" if victim == "hostf" else "hosta")
    assert a.pattern in ("aa", "ee")
    assert (a.src, a.dst, a.pattern) != (b.src, b.dst, b.pattern)
    if scenario == "mtu-too-small":
        assert (a.src, a.dst, a.payload, a.pmtu) == (b.src, b.dst, 1472, "probe")
        assert b.payload == 120
    if scenario == "l3rt-mismatch":
        assert (a.src, a.dst) == (b.src, b.dst)
        assert b.node == "hostc" and b.pattern == "cc"
    if control == "gateway":
        assert b.node == "hostc" and b.dst == "192.168.10.1"


@pytest.mark.parametrize("change", [
    lambda m: m["convergence"].update(bad_rt="65530:50002"),
    lambda m: m["convergence"].update(bad_vni=10010),
    lambda m: m["convergence"].update(bad_vni=True),
    lambda m: m["irb"]["external"].update(return_prefix="192.168.20.12/32"),
    lambda m: m["irb"]["external"].update(approved_ip="198.51.100.1"),
    lambda m: m["irb"]["access"]["leaf2"].update(host="hostd"),
    lambda m: m["irb"].update(l3vni=50002),
    lambda m: m["links"].pop(),
    lambda m: m["nodes"]["hostf"].update(mac="02:00:00:00:07:11"),
    lambda m: m.update(lab="05-multi-tenancy"),
])
def test_manifest_rejected_before_side_effects(manifest, change):
    from scripts.convergence import flows

    change(manifest)
    with pytest.raises(ValueError):
        flows(manifest, "mac-move")


def test_unknown_scenario_is_not_a_physical_fault(manifest):
    from scripts.convergence import flows

    assert len(LABS[LAB].scenarios) == 11
    with pytest.raises(ValueError):
        flows(manifest, "both-uplinks-down")
