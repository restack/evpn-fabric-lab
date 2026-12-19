import json
import subprocess
from ipaddress import IPv4Network
from pathlib import Path

import pytest

from scripts import kube, render
from scripts.runtime import Run


@pytest.fixture
def run(tmp_path):
    render.render("08-kubernetes-cilium", "local", tmp_path)
    return Run(tmp_path)


@pytest.fixture
def engine(run, monkeypatch):
    network = {
        "Name": run.name + "-control", "Id": "control-id", "Labels": {"efl.topology": str(run.topology)},
    }
    nodes = [{
        "Id": name + "-id", "Name": f"/{run.name}-{name}", "HostConfig": {"NetworkMode": network["Name"]},
        "Mounts": [{"Destination": "/etc/efl-kind.yaml", "Source": str(run.path / "kubernetes/kind.yaml"), "RW": False}],
        "State": {"Running": True, "Paused": False},
    } for name in ("control-plane", "worker", "worker2")]
    calls = []

    def docker(*args, timeout):
        calls.append(args)
        match args:
            case "ps", *_:
                assert args[-1] == "label=io.x-k8s.kind.cluster=efl-k8-local"
                reply = "\n".join(n["Id"] for n in nodes)
            case "inspect", *_:
                reply = json.dumps(nodes)
            case "network", "ls", *_:
                reply = network.get("Id", "")
            case "network", "inspect", "control-id":
                reply = json.dumps([network])
            case "rm", "-fv", *ids:
                assert set(ids) == {n["Id"] for n in nodes}
                nodes.clear()
                reply = ""
            case "network", "rm", "control-id":
                assert not nodes
                network.clear()
                reply = ""
            case _:
                pytest.fail(f"unexpected Docker action: {args}")
        return subprocess.CompletedProcess(args, 0, reply, "")

    monkeypatch.setattr(kube, "docker", docker)
    return nodes, network, calls


@pytest.mark.parametrize("count", range(4))
def test_teardown_handles_partial_creation_and_retries(run, engine, count):
    nodes, network, calls = engine
    del nodes[count:]
    with pytest.raises(RuntimeError):
        kube.ensure_free(run.name)
    kube.down(run)
    kube.down(run)
    assert not nodes and not network
    assert sum(cmd[0] == "rm" for cmd in calls) == int(count > 0)
    assert calls.count(("network", "rm", "control-id")) == 1


@pytest.mark.parametrize("corrupt", [
    lambda nodes, network: network["Labels"].clear(),
    lambda nodes, network: network["Labels"].update({"efl.topology": "other/topology.clab.yml"}),
    lambda nodes, network: nodes[0]["HostConfig"].update(NetworkMode="kind"),
    lambda nodes, network: nodes[1].update(Name="/other-worker"),
    lambda nodes, network: nodes[2]["Mounts"][0].update(Source="/other/kind.yaml"),
    lambda nodes, network: nodes[2]["Mounts"][0].update(RW=True),
    lambda nodes, network: network.clear(),
])
def test_foreign_resource_blocks_teardown_before_first_write(run, engine, corrupt):
    nodes, network, calls = engine
    corrupt(nodes, network)
    with pytest.raises(RuntimeError):
        kube.down(run)
    assert all("rm" not in command for command in calls)


def test_fresh_client_never_uses_the_users_cluster_or_stores_credentials_in_artifacts(run, engine, monkeypatch):
    calls = []

    def execute(argv, **options):
        calls.append((argv, options["env"]))
        return subprocess.CompletedProcess(argv, 0, "temporary kubeconfig" if argv[0] == "kind" else "{}", "")

    monkeypatch.setenv("KUBECONFIG", "/user/config")
    monkeypatch.setattr(subprocess, "run", execute)
    with kube.client(run) as api:
        config = api.config
        assert not config.is_relative_to(run.path)
        assert config.read_text() == "temporary kubeconfig"
        assert config.stat().st_mode & 0o777 == 0o600
        api.kubectl("get", "nodes")
        api.call("cilium", "status")
        api.call("helm", "get", "values", "cilium")
    assert not config.exists()
    for argv, env in calls:
        assert Path(env["KUBECONFIG"]) == config
        assert env["KIND_EXPERIMENTAL_DOCKER_NETWORK"] == "efl-k8-local-control"
        if argv[0] != "kind":
            assert argv[-3] == str(config) and argv[-1] == "kind-efl-k8-local"


@pytest.mark.parametrize("subnet", ["10.240.0.0/16", "10.96.255.0/24", "172.30.0.0/16", "203.0.113.0/24", "192.168.0.0/16"])
def test_control_network_cannot_overlap_a_test_path(run, subnet):
    with pytest.raises(RuntimeError):
        kube._check_subnet(run.manifest, IPv4Network(subnet))
    kube._check_subnet(run.manifest, IPv4Network("172.25.0.0/16"))
