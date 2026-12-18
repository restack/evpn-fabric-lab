import json
from types import SimpleNamespace

import pytest

from scripts.render import render
from scripts.runtime import LABS
from tests.integration import test_labs as labs

LEAF1_FDB = [
    {"mac": "33:33:00:00:00:01", "ifname": "br10", "flags": ["self"], "state": "permanent"},
    {"mac": "82:66:21:51:e9:8a", "ifname": "vxlan10010", "vlan": 1, "flags": [], "master": "br10", "state": "permanent"},
    {"mac": "82:66:21:51:e9:8a", "ifname": "vxlan10010", "flags": [], "master": "br10", "state": "permanent"},
    {"mac": "00:00:00:00:00:00", "ifname": "vxlan10010", "dst": "10.254.0.12", "flags": ["self"], "state": "permanent"},
    {"mac": "02:00:00:00:10:11", "ifname": "eth3", "flags": [], "master": "br10", "state": ""},
    {"mac": "aa:c1:ab:51:6b:ea", "ifname": "eth3", "flags": [], "master": "br10", "state": "permanent"},
]
FLOOD, LEARNED_HOSTA = LEAF1_FDB[3], LEAF1_FDB[4]


@pytest.fixture(scope="module")
def static_manifest(tmp_path_factory):
    return render("02-static-vxlan", "t", tmp_path_factory.mktemp("render"))


def test_integration_runs_every_scenario_of_every_registered_lab():
    assert {lab: (slug, sorted(scenarios)) for lab, slug, scenarios in labs.CYCLES} == {
        lab: (spec.slug, sorted(spec.scenarios)) for lab, spec in LABS.items()
    }
    assert all(len(set(scenarios)) == len(scenarios) for _, _, scenarios in labs.CYCLES)


def test_the_live_static_fdb_passes_before_and_after_traffic(static_manifest):
    bootstrap = [row for row in LEAF1_FDB if row is not LEARNED_HOSTA]
    assert labs.fdb_view(static_manifest, "leaf1", bootstrap, after_traffic=False)["passed"]
    assert labs.fdb_view(static_manifest, "leaf1", LEAF1_FDB, after_traffic=True)["passed"]
    assert not labs.fdb_view(static_manifest, "leaf1", bootstrap, after_traffic=True)["passed"]


@pytest.mark.parametrize(
    "rows",
    [
        [*LEAF1_FDB, {"mac": "02:00:00:00:10:12", "ifname": "vxlan10010", "dst": "10.254.0.12", "flags": ["self"], "state": "permanent"}],
        [*LEAF1_FDB, {"mac": "02:00:00:00:99:99", "ifname": "vxlan10010", "flags": [], "master": "br10", "state": ""}],
        [row for row in LEAF1_FDB if row is not FLOOD],
        [*LEAF1_FDB, {**FLOOD, "ifname": "vxlan10011"}],
        [{**row, "dst": "10.254.0.11"} if row is FLOOD else row for row in LEAF1_FDB],
    ],
    ids=["static-remote-mac", "mac-learned-on-tunnel", "no-flood-entry", "second-flood-device", "flood-to-own-vtep"],
)
def test_a_remote_endpoint_or_a_wrong_flood_entry_fails(static_manifest, rows):
    assert not labs.fdb_view(static_manifest, "leaf1", rows, after_traffic=True)["passed"]


@pytest.mark.parametrize("override", [{"vni": 10011}, {"src_vni": 10011}, {"port": 8472}])
def test_bootstrap_rejects_per_destination_vxlan_overrides(static_manifest, override):
    rows = [row | override if row is FLOOD else row for row in LEAF1_FDB if row is not LEARNED_HOSTA]
    assert not labs.fdb_view(static_manifest, "leaf1", rows, after_traffic=False)["passed"]


def veth(ifindex, ifname, **extra):
    return {"ifindex": ifindex, "ifname": ifname, "flags": ["UP"], **extra}


@pytest.fixture
def ip_link(monkeypatch):
    samples = []

    def fake(argv, **kwargs):
        if argv[0] == "docker":
            return ""
        assert tuple(argv) == labs.VETHS
        return json.dumps(samples.pop(0) if len(samples) > 1 else samples[0])

    monkeypatch.setattr(labs.subprocess, "check_output", fake)
    monkeypatch.setattr(labs.time, "sleep", lambda seconds: None)
    return samples


def test_leftovers_are_matched_by_ifindex_not_name(tmp_path, ip_link):
    ip_link.append([veth(14, "veth-docker", link_netnsid=0, master="br-x"), veth(20, "veth-old")])
    before = labs.host_veths()
    ip_link[:] = [[veth(14, "renamed", link_netnsid=0, master="br-x"), veth(31, "veth-old")]]

    assert labs.record_host_veths(tmp_path, before, timeout=0) == [{"ifindex": 31, "ifname": "veth-old"}]

    evidence = json.loads((tmp_path / "host-veths.json").read_text())
    assert evidence["command"] == "ip -j link show type veth"
    assert evidence["added"] == [{"ifindex": 31, "ifname": "veth-old"}]
    assert evidence["removed"] == [{"ifindex": 20, "ifname": "veth-old"}]
    assert evidence["before"]["links"][0] == {"ifindex": 14, "ifname": "veth-docker", "link_netnsid": 0, "master": "br-x"}


def test_a_link_that_goes_away_within_the_bound_is_not_left_over(tmp_path, ip_link):
    ip_link.append([veth(14, "veth-docker")])
    before = labs.host_veths()
    ip_link[:] = [[veth(14, "veth-docker"), veth(40, "clab-1a2b3c4d")], [veth(14, "veth-docker")]]

    assert labs.record_host_veths(tmp_path, before) == []

    evidence = json.loads((tmp_path / "host-veths.json").read_text())
    assert [link["ifindex"] for link in evidence["after"]["links"]] == [14]


@pytest.mark.parametrize("output", [{}, [{}], [{"ifname": "veth0"}], [{"ifindex": "14", "ifname": "veth0"}]])
def test_output_without_an_ifindex_per_link_is_rejected(ip_link, output):
    ip_link.append(output)
    with pytest.raises(ValueError, match="ifindex"):
        labs.host_veths()


def test_no_veths_is_an_empty_snapshot(ip_link):
    ip_link.append([])
    assert labs.host_veths()["links"] == []


def test_a_failed_cycle_tears_down_records_veths_and_raises_its_own_error(tmp_path, monkeypatch, ip_link):
    ip_link.append([veth(14, "veth-docker")])
    targets = []

    def make(command, **kwargs):
        target = command[2]
        targets.append(target)
        if target == "up":
            run_id = next(arg for arg in command if arg.startswith("RUN_ID=")).removeprefix("RUN_ID=")
            path = tmp_path / "artifacts" / "01-l3-clos" / run_id
            path.mkdir(parents=True)
            (path / "run.json").write_text("{}")
        return SimpleNamespace(returncode=int(target == "up"), stdout=f"{target} failed", stderr="")

    monkeypatch.setattr(labs, "ROOT", tmp_path)
    monkeypatch.setattr(labs.subprocess, "run", make)

    with pytest.raises(AssertionError, match="up failed"):
        labs.test_deploy_faults_and_clean_redeploy("01-l3-clos", "l1", labs.LINK_FAULTS)

    assert targets == ["preflight", "render", "up", "down"]
    [run] = (tmp_path / "artifacts" / "01-l3-clos").iterdir()
    assert json.loads((run / "host-veths.json").read_text())["added"] == []
