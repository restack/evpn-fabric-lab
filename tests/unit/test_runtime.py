import json
import os
import signal
import subprocess
import sys

import pytest

from scripts.runtime import LABS, SCENARIOS, Run, check_lab, check_run_id, handle_termination, read_versions, topology_name

IRB_MODULES = ("veth", "bridge", "vxlan", "8021q", "vrf")
IRB_OPTIONS = ("CONFIG_BRIDGE_VLAN_FILTERING", "CONFIG_NET_L3_MASTER_DEV")


def write_manifest(path, **overrides):
    manifest = {
        "lab": "01-l3-clos",
        "run_id": "demo",
        "name": "efl-l1-demo",
        "nodes": {"leaf1": {"role": "leaf"}, "hosta": {"role": "host"}},
        "links": [],
        **overrides,
    }
    path.mkdir(parents=True, exist_ok=True)
    (path / "manifest.json").write_text(json.dumps(manifest))
    return path


@pytest.fixture
def docker_calls(monkeypatch):
    calls = []
    reply = {"returncode": 0, "stdout": "out\n", "stderr": ""}

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        if isinstance(reply.get("raise"), BaseException):
            raise reply["raise"]
        return subprocess.CompletedProcess(argv, reply["returncode"], reply["stdout"], reply["stderr"])

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls, reply


@pytest.mark.parametrize("run_id", ["a", "demo", "abc123", "z" * 12])
def test_accepts_lowercase_alphanumeric_run_ids(run_id):
    assert check_run_id(run_id) == run_id


@pytest.mark.parametrize("run_id", ["", "Demo", "a-b", "a_b", "z" * 13, "../x", "a b", "a;rm", "a\n", None])
def test_rejects_unsafe_run_ids(run_id):
    with pytest.raises(ValueError, match="RUN_ID"):
        check_run_id(run_id)


def test_rejects_unknown_lab():
    expected = (
        "00-compatibility, 01-l3-clos, 02-static-vxlan, 03-evpn-l2, 04-symmetric-irb, 04-irb-external, "
        "04-irb-stretched, 05-multi-tenancy, 05-multi-tenancy-stretched, 06-evpn-multihoming, 07-failure-convergence, "
        "08-kubernetes-cilium, 09-ai-datacenter-fabric"
    )
    with pytest.raises(ValueError, match=expected):
        check_lab("unknown-lab")


def test_topology_names_follow_the_contract():
    assert topology_name("00-compatibility", "demo") == "efl-p0-demo"
    assert topology_name("01-l3-clos", "x1") == "efl-l1-x1"
    assert topology_name("02-static-vxlan", "x2") == "efl-l2-x2"
    assert topology_name("03-evpn-l2", "x3") == "efl-e3-x3"
    assert topology_name("04-symmetric-irb", "x4") == "efl-i4a-x4"
    assert topology_name("04-irb-external", "x4") == "efl-i4b-x4"
    assert topology_name("04-irb-stretched", "x4") == "efl-i4c-x4"
    assert topology_name("05-multi-tenancy", "x5") == "efl-t5r-x5"
    assert topology_name("05-multi-tenancy-stretched", "x5") == "efl-t5s-x5"
    assert topology_name("06-evpn-multihoming", "x6") == "efl-m6-x6"
    assert topology_name("07-failure-convergence", "x7") == "efl-f7-x7"
    assert topology_name("08-kubernetes-cilium", "x8") == "efl-k8-x8"
    assert topology_name("09-ai-datacenter-fabric", "x9") == "efl-ai9-x9"
    assert len({topology_name(lab, "x") for lab in LABS}) == len(LABS)


def test_scenarios_follow_the_contract():
    assert SCENARIOS == {
        "00-compatibility": ("active-uplink-down", "both-uplinks-down", "spine-down", "overlay-peer-down"),
        "01-l3-clos": ("active-uplink-down", "both-uplinks-down", "spine-down"),
        "02-static-vxlan": ("flood-entry-down", "vni-mismatch", "mtu-too-small"),
        "03-evpn-l2": ("imet-withdraw", "rt-mismatch", "vtep-withdraw"),
        "04-symmetric-irb": ("l3vni-unbind", "l3rt-mismatch"),
        "04-irb-external": ("type5-withdraw",),
        "04-irb-stretched": (),
        "05-multi-tenancy": ("tenant-import-withdraw",),
        "05-multi-tenancy-stretched": (),
        "06-evpn-multihoming": ("member1-down", "member2-down", "df-preference"),
        "07-failure-convergence": (
            "active-uplink-down", "spine-down", "overlay-peer-down", "vtep-down", "l3rt-mismatch",
            "vni-mismatch", "mtu-too-small", "mac-move", "type5-withdraw", "silent-link", "bfd-link",
        ),
        "08-kubernetes-cilium": ("service-withdraw", "pod-cidr", "session-down", "worker-down", "active-uplink-down"),
        "09-ai-datacenter-fabric": ("backend-link-down",),
    }


def test_kernel_prerequisites_follow_the_contract():
    assert {lab: (spec.kernel_modules, spec.kernel_options) for lab, spec in LABS.items()} == {
        "00-compatibility": (("veth", "bridge", "vxlan"), ("CONFIG_BRIDGE_VLAN_FILTERING",)),
        "01-l3-clos": (("veth",), ()),
        "02-static-vxlan": (("veth", "bridge", "vxlan"), ()),
        "03-evpn-l2": (("veth", "bridge", "vxlan", "8021q"), ("CONFIG_BRIDGE_VLAN_FILTERING",)),
        "04-symmetric-irb": (IRB_MODULES, IRB_OPTIONS),
        "04-irb-external": (IRB_MODULES, IRB_OPTIONS),
        "04-irb-stretched": ((*IRB_MODULES, "macvlan"), IRB_OPTIONS),
        "05-multi-tenancy": (IRB_MODULES, IRB_OPTIONS),
        "05-multi-tenancy-stretched": ((*IRB_MODULES, "macvlan"), IRB_OPTIONS),
        "06-evpn-multihoming": (
            ("veth", "bridge", "vxlan", "bonding", "sch_ingress", "cls_flower", "act_gact"),
            ("CONFIG_BRIDGE_VLAN_FILTERING",),
        ),
        "07-failure-convergence": (IRB_MODULES, IRB_OPTIONS),
        "08-kubernetes-cilium": (IRB_MODULES, IRB_OPTIONS),
        "09-ai-datacenter-fabric": (IRB_MODULES, IRB_OPTIONS),
    }


def test_overlay_and_tenant_modes():
    assert [lab for lab, spec in LABS.items() if spec.multihoming] == ["06-evpn-multihoming"]
    assert [lab for lab, spec in LABS.items() if spec.kubernetes] == ["08-kubernetes-cilium"]
    assert [lab for lab, spec in LABS.items() if spec.convergence] == ["07-failure-convergence"]
    assert {lab: (spec.overlay, spec.svi, spec.case, spec.tenant_case) for lab, spec in LABS.items()} == {
        "00-compatibility": ("ibgp", False, None, None),
        "01-l3-clos": ("none", False, None, None),
        "02-static-vxlan": ("static", False, None, None),
        "03-evpn-l2": ("ibgp", True, None, None),
        "04-symmetric-irb": ("ibgp", False, "routed", None),
        "04-irb-external": ("ibgp", False, "external", None),
        "04-irb-stretched": ("ibgp", False, "stretched", None),
        "05-multi-tenancy": ("ibgp", False, None, "routed"),
        "05-multi-tenancy-stretched": ("ibgp", False, None, "stretched"),
        "06-evpn-multihoming": ("ibgp", False, None, None),
        "07-failure-convergence": ("ibgp", False, None, "routed"),
        "08-kubernetes-cilium": ("ibgp", False, None, "routed"),
        "09-ai-datacenter-fabric": ("ibgp", False, None, "routed"),
    }


def test_reads_pins_and_ignores_comments(tmp_path):
    env = tmp_path / "versions.env"
    env.write_text("# pins\n\nCONTAINERLAB_VERSION=0.78.0\nFRR_IMAGE = evpn/frr:1\n")
    assert read_versions(env) == {"CONTAINERLAB_VERSION": "0.78.0", "FRR_IMAGE": "evpn/frr:1"}


def test_run_exposes_manifest_and_container_names(tmp_path):
    run = Run(write_manifest(tmp_path / "run"))
    assert run.path.is_absolute()
    assert run.manifest["name"] == run.name == "efl-l1-demo"
    assert run.topology == run.path / "topology.clab.yml"
    assert run.container("leaf1") == "clab-efl-l1-demo-leaf1"
    with pytest.raises(ValueError, match="spine9"):
        run.container("spine9")


def test_run_rejects_manifest_whose_name_does_not_match_its_run(tmp_path):
    with pytest.raises(ValueError, match="efl-l1-demo"):
        Run(write_manifest(tmp_path / "run", name="fabric"))


def test_exec_passes_argv_to_docker_without_shell_or_tty(tmp_path, docker_calls):
    calls, _ = docker_calls
    run = Run(write_manifest(tmp_path / "run"))
    assert run.exec("leaf1", "vtysh", "-c", "show bgp summary json; reboot", timeout=3) == "out\n"
    argv, kwargs = calls[0]
    assert argv == ["docker", "exec", "clab-efl-l1-demo-leaf1", "vtysh", "-c", "show bgp summary json; reboot"]
    assert kwargs["timeout"] == 3
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert not kwargs.get("shell")


def test_a_run_started_with_nohup_keeps_ignoring_hangups():
    previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        with handle_termination(), handle_termination(defer=True) as pending:
            signal.raise_signal(signal.SIGHUP)
            assert pending == []
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, previous)


def test_restore_command_is_outside_the_terminal_interrupt_group(tmp_path, monkeypatch):
    client = tmp_path / "docker"
    client.write_text(f"#!{sys.executable}\nimport os\nprint(os.getpgrp())\n")
    client.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    run = Run(write_manifest(tmp_path / "run"))
    process_group = run.exec("leaf1", "ip", "link", "set", "dev", "eth1", "up")
    assert int(process_group) != os.getpgrp()


def test_exec_failure_names_node_command_exit_code_and_stderr(tmp_path, docker_calls):
    _, reply = docker_calls
    reply.update(returncode=127, stderr="exec: \"vtysh\": executable file not found\n")
    run = Run(write_manifest(tmp_path / "run"))
    with pytest.raises(RuntimeError) as err:
        run.exec("hosta", "vtysh", "-c", "show version")
    message = str(err.value)
    for part in ("hosta", "vtysh -c 'show version'", "clab-efl-l1-demo-hosta", "exited 127", "executable file not found"):
        assert part in message


def test_exec_timeout_and_missing_docker_raise_runtime_error(tmp_path, docker_calls):
    _, reply = docker_calls
    run = Run(write_manifest(tmp_path / "run"))
    reply["raise"] = subprocess.TimeoutExpired(["docker"], 2)
    with pytest.raises(RuntimeError, match="timed out after 2s"):
        run.exec("leaf1", "sleep", "9", timeout=2)
    reply["raise"] = FileNotFoundError("docker")
    with pytest.raises(RuntimeError, match="docker CLI not found"):
        run.exec("leaf1", "true")
