import json
from types import SimpleNamespace

import pytest

from tests.integration import test_labs as labs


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

    assert targets == ["preflight", "up", "down"]
    [run] = (tmp_path / "artifacts" / "01-l3-clos").iterdir()
    assert json.loads((run / "host-veths.json").read_text())["added"] == []
