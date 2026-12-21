import functools
import gzip
import json
import os
import platform
import signal
import stat
import subprocess

import pytest
import yaml

from scripts import preflight
from scripts.runtime import LABS


def stat_result(mode, uid):
    return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))


SETUID_ROOT = stat_result(stat.S_IFREG | stat.S_ISUID | 0o755, 0)
IRB_LABS = (
    "04-symmetric-irb", "04-irb-external", "04-irb-stretched",
    "05-multi-tenancy", "05-multi-tenancy-stretched", "07-failure-convergence",
    "08-kubernetes-cilium", "09-ai-datacenter-fabric",
)


def test_kernel_module_status_without_loading_anything(tmp_path):
    (tmp_path / "sys/module/veth").mkdir(parents=True)
    modules = tmp_path / "lib/modules/7.0.0"
    modules.mkdir(parents=True)
    (modules / "modules.builtin").write_text("kernel/net/bridge/bridge.ko\n")
    (modules / "modules.dep").write_text(
        "kernel/drivers/net/vxlan/vxlan.ko.zst: kernel/net/ipv4/udp_tunnel.ko.zst\n"
        "kernel/net/8021q/8021q.ko.zst: kernel/net/vrf/vrf.ko.zst\n"
    )
    status = {name: preflight.kernel_module(name, "7.0.0", tmp_path) for name in ("veth", "bridge", "vxlan", "vrf", "bonding")}
    assert status == {"veth": "loaded", "bridge": "builtin", "vxlan": "module", "vrf": "missing", "bonding": "missing"}


VLAN_FILTERING = "CONFIG_BRIDGE_VLAN_FILTERING"
L3_MASTER = "CONFIG_NET_L3_MASTER_DEV"


@pytest.mark.parametrize(
    ("files", "state"),
    [
        ({"boot/config-7.0.0": b"CONFIG_BRIDGE=m\nCONFIG_BRIDGE_VLAN_FILTERING=y\n"}, "enabled"),
        ({"boot/config-7.0.0": b"CONFIG_BRIDGE=m\n# CONFIG_BRIDGE_VLAN_FILTERING is not set\n"}, "disabled"),
        ({"proc/config.gz": gzip.compress(b"CONFIG_BRIDGE_VLAN_FILTERING=y\n")}, "enabled"),
        ({"proc/config.gz": gzip.compress(b"# CONFIG_BRIDGE_VLAN_FILTERING is not set\n")}, "disabled"),
        ({"boot/config-6.1.0": b"CONFIG_BRIDGE_VLAN_FILTERING=y\n"}, "unknown"),
        ({"boot/config-7.0.0": b"CONFIG_BRIDGE=m\n"}, "unknown"),
        ({"proc/config.gz": b"not gzip"}, "unknown"),
        ({}, "unknown"),
    ],
)
def test_kernel_option_reads_the_running_kernel_config(tmp_path, files, state):
    for name, data in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(data)
    assert preflight.kernel_option(VLAN_FILTERING, "7.0.0", tmp_path)[0] == state


@pytest.mark.parametrize(
    ("euid", "clab", "groups", "allowed"),
    [
        (0, None, [], True),
        (1000, SETUID_ROOT, [983], True),
        (1000, SETUID_ROOT, [1000], False),
        (1000, stat_result(stat.S_IFREG | 0o755, 0), [983], False),
        (1000, stat_result(stat.S_IFREG | stat.S_ISUID | 0o755, 1000), [983], False),
        (1000, None, [983], False),
    ],
)
def test_privilege_needs_root_or_setuid_containerlab_with_clab_admins(euid, clab, groups, allowed):
    assert (preflight.deploy_privilege(euid, clab, groups, 983) is not None) is allowed


LAB06 = "06-evpn-multihoming"
STRICT_LACP = "min_links 1, lacp_strict true"


def bond_reply(**options):
    info = {"mode": "802.3ad", "miimon": 100, "xmit_hash_policy": "layer3+4", "ad_lacp_rate": "fast", **options}
    return json.dumps([{"ifname": "bond0", "linkinfo": {"info_kind": "bond", "info_data": info}}])


KERNEL_7_0 = bond_reply(lacp_strict=True, min_links=1)
UBUNTU_6_8 = bond_reply(min_links=1)


class DockerRun:
    def __init__(self, argv, *outcomes, **popen):
        if isinstance(outcomes[0], OSError):
            raise outcomes[0]
        self.args, self.outcomes, self.returncode, self.input, self.waits = tuple(argv), list(outcomes), None, None, []
        self.in_terminal_group = popen.get("process_group") != 0 and not popen.get("start_new_session")

    def communicate(self, input=None, timeout=None):
        if self.returncode is not None:
            return "", ""
        if input is not None:
            self.input = input
        self.waits.append(timeout)
        outcome = self.outcomes.pop(0) if len(self.outcomes) > 1 else self.outcomes[0]
        if isinstance(outcome, subprocess.TimeoutExpired) and timeout is None:
            pytest.fail("waited without a bound on a docker client that never finishes")
        if isinstance(outcome, KeyboardInterrupt) and self.in_terminal_group:
            self.returncode = -signal.SIGINT
        if isinstance(outcome, BaseException):
            raise outcome
        if isinstance(outcome, str):
            outcome = subprocess.CompletedProcess(self.args, 0, outcome + "\n", "")
        self.returncode = outcome.returncode
        return outcome.stdout, outcome.stderr

    def kill(self):
        if self.returncode is None:
            self.returncode = -signal.SIGKILL

    def wait(self, timeout=None):
        if self.returncode is None:
            pytest.fail("waited on a docker client that is still running")
        return self.returncode


@pytest.fixture
def host(monkeypatch, tmp_path):
    (tmp_path / "sys/module/veth").mkdir(parents=True)
    answers = {
        ("docker", "run"): KERNEL_7_0,
        ("docker", "version"): "29.9.2",
        ("containerlab", "version"): "0.78.0",
        ("ip", "-V"): "ip utility, iproute2-6.15.0",
        ("docker", "image"): "sha256:abc",
        ("docker", "ps"): "fabric\nfabric\n",
        ("kind", "version"): "kind v0.32.0 go1.26.3 linux/amd64",
        ("kubectl", "version"): "Client Version: v1.36.1",
        ("helm", "version"): "v3.19.0+g3d8990f",
        ("cilium", "version"): "cilium-cli: v0.18.6 compiled with go1.24.5",
    }

    def fake_run(argv, **kwargs):
        answer = answers.get(tuple(argv[:2]))
        if answer is None:
            return subprocess.CompletedProcess(argv, 1, "", "failed")
        return subprocess.CompletedProcess(argv, 0, answer + "\n", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", lambda argv, **popen: DockerRun(argv, answers["docker", "run"], **popen))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(platform, "release", lambda: "7.0.0")
    for module in ("bridge", "vxlan", "8021q", "vrf", "macvlan", "bonding", "sch_ingress",
                   "cls_flower", "act_gact", "cls_fw", "act_skbedit"):
        (tmp_path / "sys/module" / module).mkdir()
    (tmp_path / "proc/self/ns").mkdir(parents=True)
    (tmp_path / "proc/self/ns/net").write_text("")
    (tmp_path / "proc/sys/net/ipv4").mkdir(parents=True)
    (tmp_path / "proc/sys/net/ipv4/fib_multipath_hash_policy").write_text("0\n")
    (tmp_path / "boot").mkdir()
    (tmp_path / "boot/config-7.0.0").write_text(f"{VLAN_FILTERING}=y\n{L3_MASTER}=y\nCONFIG_NET_TC_SKB_EXT=y\n")
    return answers, tmp_path


def failed(report):
    return [c["id"] for c in report["checks"] if not c["passed"]]


@pytest.mark.parametrize("tool", ["kind", "kubectl", "helm", "cilium"])
def test_only_lab08_requires_kubernetes_tools(host, tool):
    answers, root = host
    del answers[(tool, "version")]
    for lab in LABS:
        report = preflight.run(lab, root, require_images=False)
        assert failed(report) == ([f"preflight.{tool}"] if lab == "08-kubernetes-cilium" else [])


@pytest.mark.parametrize("version,supported", [
    ("1.34.1", False), ("1.35.0", True), ("1.36.1", True), ("1.37.3+vendor.1", True), ("1.38.0", False),
    ("1.3.1", False), ("1.360.0", False),
])
def test_lab08_reports_unsupported_kubectl_skew_without_blocking_deployment(host, version, supported):
    answers, root = host
    answers["kubectl", "version"] = f"Client Version: v{version}\nKustomize Version: v5.8.1"
    report = preflight.run("08-kubernetes-cilium", root, require_images=True)
    assert report["passed"]
    skew, = [c for c in report["checks"] if c["id"] == "preflight.kubectl.skew"]
    assert not skew["required"] and skew["passed"] is supported
    assert "1.36" in skew["expected"] and version in skew["observed"]
    assert failed(report) == ([] if supported else ["preflight.kubectl.skew"])


def test_kubectl_version_range_follows_the_kind_node_pin(host, monkeypatch):
    _, root = host
    pins = preflight.read_versions()
    pins["KIND_NODE"] = pins["KIND_NODE"].replace(":v1.36.1@", ":v1.39.0@")
    monkeypatch.setattr(preflight, "read_versions", lambda: pins)
    report = preflight.run("08-kubernetes-cilium", root, require_images=False)
    assert failed(report) == ["preflight.kubectl.skew"]
    assert "1.39" in next(c["expected"] for c in report["checks"] if not c["passed"])
    standalone = preflight.run("09-ai-datacenter-fabric", root, require_images=False)
    assert not any("kubectl" in c["id"] for c in standalone["checks"])


@pytest.mark.parametrize("lab", list(LABS))
def test_report_passes_on_a_capable_host_and_lists_running_labs(host, lab):
    _, root = host
    report = preflight.run(lab, root, require_images=False)
    assert report["passed"], failed(report)
    assert failed(report) == []
    assert report["host"]["containerlab"] == "0.78.0"
    assert report["running_labs"] == ["fabric"]
    assert all({"id", "passed", "node", "expected", "observed", "evidence"} <= c.keys() for c in report["checks"])


@pytest.mark.parametrize("lab", ["00-compatibility", "02-static-vxlan", "03-evpn-l2", *IRB_LABS])
def test_report_fails_on_unpinned_containerlab_and_missing_kernel_feature(host, lab):
    answers, root = host
    answers[("containerlab", "version")] = "0.77.0"
    for module in ("bridge", "vxlan"):
        (root / "sys/module" / module).rmdir()
    report = preflight.run(lab, root, require_images=False)
    assert not report["passed"]
    assert set(failed(report)) == {"preflight.containerlab", "preflight.kernel.bridge", "preflight.kernel.vxlan"}


VLAN_MODULE = {
    "builtin": ("modules.builtin", "kernel/net/8021q/8021q.ko\n"),
    "module": ("modules.dep", "kernel/net/8021q/8021q.ko.zst: kernel/net/802/garp.ko.zst kernel/net/802/mrp.ko.zst\n"),
    "missing": ("modules.dep", "kernel/drivers/net/vxlan/vxlan.ko.zst: kernel/net/ipv4/udp_tunnel.ko.zst\n"),
}


@pytest.mark.parametrize("status", ["loaded", "builtin", "module", "missing"])
def test_lab03_needs_the_8021q_module_for_its_vlan_interfaces(host, status):
    _, root = host
    if status != "loaded":
        (root / "sys/module/8021q").rmdir()
        listing, text = VLAN_MODULE[status]
        (root / "lib/modules/7.0.0").mkdir(parents=True)
        (root / "lib/modules/7.0.0" / listing).write_text(text)
    report = preflight.run("03-evpn-l2", root, require_images=False)
    [vlan] = [c for c in report["checks"] if c["id"] == "preflight.kernel.8021q"]
    assert (vlan["observed"], vlan["required"]) == (status, True)
    assert report["passed"] is (status != "missing")
    assert failed(report) == (["preflight.kernel.8021q"] if status == "missing" else [])
    for lab in ("00-compatibility", "01-l3-clos", "02-static-vxlan"):
        earlier = preflight.run(lab, root, require_images=False)
        assert earlier["passed"], failed(earlier)
        assert "preflight.kernel.8021q" not in {c["id"] for c in earlier["checks"]}


@pytest.mark.parametrize(("module", "needed_by"), [
    ("8021q", ("03-evpn-l2", *IRB_LABS)),
    ("vrf", IRB_LABS),
    ("macvlan", ("04-irb-stretched", "05-multi-tenancy-stretched")),
    *((module, ("06-evpn-multihoming",))
      for module in ("bonding", "sch_ingress", "cls_flower", "act_gact", "cls_fw", "act_skbedit")),
])
def test_only_the_labs_that_create_the_device_need_its_module(host, module, needed_by):
    _, root = host
    (root / "sys/module" / module).rmdir()
    for lab in LABS:
        report = preflight.run(lab, root, require_images=False)
        assert failed(report) == ([f"preflight.kernel.{module}"] if lab in needed_by else []), lab
        assert report["passed"] is (lab not in needed_by)


def test_missing_images_are_advisory_before_build_and_required_for_up(host):
    answers, root = host
    del answers[("docker", "image")]
    images = {"preflight.image.FRR_IMAGE", "preflight.image.HOST_IMAGE"}
    standalone = preflight.run("01-l3-clos", root, require_images=False)
    assert standalone["passed"] and set(failed(standalone)) == images
    assert not preflight.run("01-l3-clos", root, require_images=True)["passed"]


def test_only_native_multihoming_needs_zebra_and_skb_marks(host, monkeypatch):
    from scripts import render

    _, root = host
    lab = "06-evpn-multihoming"
    (root / "boot/config-7.0.0").write_text(f"{VLAN_FILTERING}=y\n# CONFIG_NET_TC_SKB_EXT is not set\n")
    for name in ("act_skbedit", "cls_fw"):
        (root / "sys/module" / name).rmdir()
    pins = preflight.read_versions()
    del pins["FRR_MH_IMAGE"]
    monkeypatch.setattr(preflight, "read_versions", lambda: pins)
    native = preflight.run(lab, root, require_images=True)
    assert not native["passed"]
    assert set(failed(native)) == {
        "preflight.image.FRR_MH_IMAGE", "preflight.kernel.cls_fw", "preflight.kernel.act_skbedit",
        "preflight.kernel.CONFIG_NET_TC_SKB_EXT",
    }
    data = yaml.safe_load(render.INVENTORY.read_text())
    data["multihoming"]["dataplane"] = "linux-assist"
    monkeypatch.setattr(render, "INVENTORY", root / "fabric.yaml")
    render.INVENTORY.write_text(yaml.safe_dump(data))
    assisted = preflight.run(lab, root, require_images=True)
    assert assisted["passed"] and not failed(assisted)


def test_optional_host_iproute2_does_not_fail_the_report(host):
    answers, root = host
    del answers[("ip", "-V")]
    report = preflight.run("01-l3-clos", root, require_images=False)
    assert report["passed"]
    assert failed(report) == ["preflight.iproute2"]


@pytest.mark.parametrize("lab", list(LABS))
@pytest.mark.parametrize(
    ("probe", "check_id"),
    [
        ("proc/self/ns/net", "preflight.kernel.netns"),
        ("proc/sys/net/ipv4/fib_multipath_hash_policy", "preflight.kernel.multipath"),
    ],
)
def test_report_fails_without_network_namespaces_or_ipv4_multipath(host, lab, probe, check_id):
    _, root = host
    (root / probe).unlink()
    report = preflight.run(lab, root, require_images=False)
    assert not report["passed"]
    assert failed(report) == [check_id]


@pytest.mark.parametrize("lab", ["00-compatibility", "03-evpn-l2", "06-evpn-multihoming", *IRB_LABS])
def test_disabled_bridge_vlan_filtering_fails_the_vlan_aware_labs(host, lab):
    _, root = host
    (root / "boot/config-7.0.0").write_text(f"# {VLAN_FILTERING} is not set\n{L3_MASTER}=y\nCONFIG_NET_TC_SKB_EXT=y\n")
    vlan_aware = preflight.run(lab, root, require_images=False)
    assert not vlan_aware["passed"]
    assert failed(vlan_aware) == [f"preflight.kernel.{VLAN_FILTERING}"]
    assert preflight.run("01-l3-clos", root, require_images=False)["passed"]
    static = preflight.run("02-static-vxlan", root, require_images=False)
    assert static["passed"], failed(static)
    checks = {c["id"]: c["observed"] for c in static["checks"]}
    assert checks["preflight.kernel.bridge"] == checks["preflight.kernel.vxlan"] == "loaded"
    assert f"preflight.kernel.{VLAN_FILTERING}" not in checks


@pytest.mark.parametrize(("lab", "options"), [
    ("00-compatibility", [VLAN_FILTERING]),
    ("03-evpn-l2", [VLAN_FILTERING]),
    ("06-evpn-multihoming", [VLAN_FILTERING, "CONFIG_NET_TC_SKB_EXT"]),
    *((lab, [VLAN_FILTERING, L3_MASTER]) for lab in IRB_LABS),
])
def test_unknown_kernel_config_warns_without_failing_the_vlan_aware_labs(host, lab, options):
    _, root = host
    (root / "boot/config-7.0.0").unlink()
    report = preflight.run(lab, root, require_images=False)
    assert report["passed"]
    warnings = [c for c in report["checks"] if not c["passed"]]
    assert [w["id"] for w in warnings] == [f"preflight.kernel.{option}" for option in options]
    assert not any(w["required"] for w in warnings)
    assert all("/boot/config-7.0.0" in w["observed"] for w in warnings)


def test_only_irb_labs_need_l3_master_devices_for_their_tenant_vrfs(host):
    _, root = host
    (root / "boot/config-7.0.0").write_text(f"{VLAN_FILTERING}=y\n# {L3_MASTER} is not set\nCONFIG_NET_TC_SKB_EXT=y\n")
    for lab in LABS:
        report = preflight.run(lab, root, require_images=False)
        assert failed(report) == ([f"preflight.kernel.{L3_MASTER}"] if lab in IRB_LABS else []), lab
        assert report["passed"] is (lab not in IRB_LABS)


BOND = "preflight.bond.lacp_strict"
TWO_BONDS = json.dumps(json.loads(KERNEL_7_0) * 2)


def bond_check(report):
    return next((c for c in report["checks"] if c["id"] == BOND), None)


def forbid_probe(monkeypatch):
    def popen(argv, **kwargs):
        pytest.fail(f"the bond probe ran: {argv}")

    monkeypatch.setattr(subprocess, "Popen", popen)


def test_native_lab06_passes_when_the_kernel_reads_back_strict_lacp(host):
    _, root = host
    report = preflight.run(LAB06, root, require_images=False)
    assert report["passed"], failed(report)
    bond = bond_check(report)
    assert (bond["passed"], bond["required"], bond["expected"], bond["observed"]) == (True, True, STRICT_LACP, STRICT_LACP)


@pytest.mark.parametrize("options", [
    {"min_links": 1},
    {"min_links": 1, "lacp_strict": False},
    {"min_links": 0, "lacp_strict": True},
    {"lacp_strict": True},
    {"min_links": 1, "lacp_strict": None},
    {"min_links": True, "lacp_strict": 1},
    {"min_links": 1.0, "lacp_strict": True},
    {"min_links": "1", "lacp_strict": "true"},
])
def test_native_lab06_fails_unless_the_kernel_reads_back_strict_lacp(host, options):
    answers, root = host
    answers["docker", "run"] = bond_reply(**options)
    report = preflight.run(LAB06, root, require_images=False)
    assert not report["passed"] and failed(report) == [BOND]
    assert bond_check(report)["required"]


@pytest.mark.parametrize(("result", "diagnostic"), [
    (subprocess.CompletedProcess((), 1, "", 'bond: unknown command "lacp_strict"?\nUsage: ...\nCommand failed -:1\n'),
     'probe exited 1: bond: unknown command "lacp_strict"?'),
    (subprocess.CompletedProcess((), 1, KERNEL_7_0, "Command failed -:2\n"), "probe exited 1: Command failed -:2"),
    (subprocess.TimeoutExpired("docker", 30), "probe timed out"),
    (FileNotFoundError(2, "No such file or directory"), "No such file or directory"),
    (subprocess.CompletedProcess((), 0, 'Device "bond0" does not exist.', ""), 'Device "bond0" does not exist.'),
    (subprocess.CompletedProcess((), 0, TWO_BONDS, ""), TWO_BONDS),
    (subprocess.CompletedProcess((), 0, '[{"ifname": "bond0"}]', ""), '[{"ifname": "bond0"}]'),
    (subprocess.CompletedProcess((), 0, '[{"linkinfo": {"info_data": "min_links lacp_strict"}}]', ""),
     '"info_data": "min_links lacp_strict"'),
])
def test_probe_errors_and_unreadable_replies_do_not_count_as_support(host, result, diagnostic):
    answers, root = host
    answers["docker", "run"] = result
    report = preflight.run(LAB06, root, require_images=False)
    assert not report["passed"] and failed(report) == [BOND]
    assert diagnostic in bond_check(report)["observed"]


def test_probe_runs_ip_from_the_inspected_native_image_without_host_access(host, monkeypatch):
    _, root = host
    pins = preflight.read_versions()
    ids = {pins[key]: f"sha256:{n:064x}" for n, key in enumerate(("FRR_IMAGE", "HOST_IMAGE", "FRR_MH_IMAGE"), 1)}
    fake, start, clients, commands = subprocess.run, subprocess.Popen, [], []

    def docker(argv, **kwargs):
        commands.append(tuple(argv[:3]))
        if tuple(argv[:3]) == ("docker", "image", "inspect"):
            return subprocess.CompletedProcess(argv, 0, ids[argv[-1]] + "\n", "")
        return fake(argv, **kwargs)

    def popen(argv, **kwargs):
        clients.append(start(argv, **kwargs))
        return clients[-1]

    monkeypatch.setattr(subprocess, "run", docker)
    monkeypatch.setattr(subprocess, "Popen", popen)
    report = preflight.run(LAB06, root, require_images=True)
    assert report["passed"], failed(report)
    [client] = clients
    argv = client.args
    image = argv.index(ids[pins["FRR_MH_IMAGE"]])
    label = argv[argv.index("--label") + 1]
    assert argv[:image] == (
        "docker", "run", "--rm", "-i", "--label", label, "--pull", "never", "--network", "none",
        "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--entrypoint", "ip",
    )
    assert argv[image + 1:] == ("-j", "-d", "-batch", "-")
    add, show = client.input.splitlines()
    assert add.startswith("link add bond0 type bond mode 802.3ad ") and add.endswith(" min_links 1 lacp_strict on")
    assert show == "link show dev bond0"
    [timeout] = client.waits
    assert 0 < timeout <= 60
    assert ("docker", "rm", "-f") not in commands and ("docker", "ps", "-aq") not in commands
    evidence = bond_check(report)["evidence"]
    assert evidence.startswith(" ".join(argv)) and evidence.endswith(client.input)


TIMEOUT = subprocess.TimeoutExpired("docker", 30)
DAEMON_DOWN = subprocess.CompletedProcess((), 1, "", "Cannot connect to the Docker daemon\n")


class Daemon:
    def __init__(self, monkeypatch, *outcomes, late_listing=True):
        self.outcomes, self.late_listing, self.broken = outcomes, late_listing, {}
        self.containers = {"c" * 64: "containerlab=fabric", "d" * 64: ""}
        self.labels, self.created, self.in_flight = [], [], {}
        self.fake = subprocess.run
        monkeypatch.setattr(subprocess, "run", self.run)
        monkeypatch.setattr(subprocess, "Popen", self.popen)

    def popen(self, argv, **kwargs):
        self.client = DockerRun(argv, *self.outcomes, **kwargs)
        self.labels.append(argv[argv.index("--label") + 1])
        self.created.append(f"{len(self.created) + 1:064x}")
        self.in_flight[self.client] = self.created[-1], self.labels[-1]
        return self.client

    def finish_abandoned_creates(self):
        for client in [c for c in self.in_flight if c.returncode is not None and c.returncode < 0]:
            container, label = self.in_flight.pop(client)
            self.containers[container] = label
        return self.containers

    def run(self, argv, **kwargs):
        argv = tuple(argv)
        command = argv[1] if argv[0] == "docker" else None
        if command == "rm" or (command == "ps" and not {"-a", "-aq", "--all"}.isdisjoint(argv)):
            if not self.late_listing:
                self.finish_abandoned_creates()
            broken = self.broken.get(command)
            if isinstance(broken, BaseException):
                raise broken
            if broken:
                return broken
            if command == "ps":
                label = argv[argv.index("--filter") + 1].removeprefix("label=")
                listed = "".join(f"{c}\n" for c, owner in self.containers.items() if owner == label)
                return subprocess.CompletedProcess(argv, 0, listed, "")
            [container] = argv[-1:]
            self.containers.pop(container)
            return subprocess.CompletedProcess(argv, 0, f"{container}\n", "")
        return self.fake(argv, **kwargs)


def test_docker_finishes_a_probe_it_was_still_creating_at_the_deadline(host, monkeypatch):
    _, root = host
    docker = Daemon(monkeypatch, TIMEOUT, KERNEL_7_0)
    others = dict(docker.containers)
    report = preflight.run(LAB06, root, require_images=False)
    assert docker.finish_abandoned_creates() == others
    assert failed(report) == [BOND]
    assert bond_check(report)["observed"] == "probe timed out after 30s"


@pytest.mark.parametrize(("outcomes", "returncode"), [
    ((KeyboardInterrupt(), KERNEL_7_0), 0),
    ((KeyboardInterrupt(), KeyboardInterrupt()), None),
])
def test_ctrl_c_leaves_docker_to_finish_the_probe_and_keeps_the_interrupt(host, monkeypatch, outcomes, returncode):
    _, root = host
    docker = Daemon(monkeypatch, *outcomes)
    others = dict(docker.containers)
    with pytest.raises(KeyboardInterrupt):
        preflight.run(LAB06, root, require_images=False)
    assert docker.client.returncode == returncode and docker.finish_abandoned_creates() == others


def test_a_probe_docker_cannot_finish_names_the_label_of_its_late_container(host, monkeypatch):
    _, root = host
    docker = Daemon(monkeypatch, TIMEOUT)
    others = dict(docker.containers)
    observed = bond_check(preflight.run(LAB06, root, require_images=False))["observed"]
    [label] = docker.labels
    assert observed == (f"probe timed out after 30s; killed the docker client after {preflight.SETTLE_TIMEOUT}s more; "
                        f"no probe container labelled {label} listed yet")
    assert {owner for c, owner in docker.finish_abandoned_creates().items() if c not in others} == {label}


@pytest.mark.parametrize("result", [
    subprocess.CompletedProcess((), 125, "", "docker: Error response from daemon: conflict\n"),
    subprocess.CompletedProcess((), -9, "", ""),
])
def test_a_client_that_fails_after_the_deadline_claims_no_cleanup(host, monkeypatch, result):
    _, root = host
    docker = Daemon(monkeypatch, TIMEOUT, result)
    observed = bond_check(preflight.run(LAB06, root, require_images=False))["observed"]
    [label] = docker.labels
    assert observed == (f"probe timed out after 30s; docker client exited {result.returncode}; "
                        f"no probe container labelled {label} listed yet")


def test_a_killed_probe_client_removes_only_its_own_container(host, monkeypatch):
    _, root = host
    docker = Daemon(monkeypatch, TIMEOUT, late_listing=False)
    others = dict(docker.containers)
    report = preflight.run(LAB06, root, require_images=False)
    [container] = docker.created
    assert docker.finish_abandoned_creates() == others
    assert failed(report) == [BOND]
    assert bond_check(report)["observed"] == (
        f"probe timed out after 30s; killed the docker client after {preflight.SETTLE_TIMEOUT}s more; "
        f"removed probe container {container}")


def test_each_probe_reclaims_by_its_own_random_label(host, monkeypatch):
    _, root = host
    docker = Daemon(monkeypatch, TIMEOUT, late_listing=False)
    docker.broken["ps"] = DAEMON_DOWN
    preflight.run(LAB06, root, require_images=False)
    stranded = dict(docker.finish_abandoned_creates())
    del docker.broken["ps"]
    preflight.run(LAB06, root, require_images=False)
    assert docker.finish_abandoned_creates() == stranded
    first, second = (label.partition("=") for label in docker.labels)
    assert first[0] == second[0] and first[2] != second[2]
    assert all(len(bytes.fromhex(token)) >= 16 for token in (first[2], second[2]))


@pytest.mark.parametrize(("command", "trouble"), [
    ("ps", DAEMON_DOWN),
    ("ps", subprocess.TimeoutExpired("docker", 30)),
    ("ps", FileNotFoundError(2, "No such file or directory")),
    ("rm", DAEMON_DOWN),
])
def test_cleanup_trouble_keeps_the_original_failure_without_claiming_removal(host, monkeypatch, command, trouble):
    _, root = host
    docker = Daemon(monkeypatch, TIMEOUT, late_listing=False)
    docker.broken[command] = trouble
    observed = bond_check(preflight.run(LAB06, root, require_images=False))["observed"]
    [container] = docker.created
    assert container in docker.containers
    assert observed.startswith("probe timed out after 30s; killed the docker client after ")
    assert "; could not " in observed and "removed" not in observed
    docker.outcomes = (KeyboardInterrupt(), TIMEOUT)
    with pytest.raises(KeyboardInterrupt):
        preflight.run(LAB06, root, require_images=False)


def test_only_native_lab06_probes_the_bond(host, monkeypatch):
    from scripts import render

    _, root = host
    forbid_probe(monkeypatch)
    for name in LABS:
        if name != LAB06:
            assert preflight.run(name, root, require_images=True)["passed"], name
    data = yaml.safe_load(render.INVENTORY.read_text())
    data["multihoming"]["dataplane"] = "linux-assist"
    monkeypatch.setattr(render, "INVENTORY", root / "fabric.yaml")
    render.INVENTORY.write_text(yaml.safe_dump(data))
    assisted = preflight.run(LAB06, root, require_images=True)
    assert assisted["passed"] and bond_check(assisted) is None


def disable_skb_ext(answers, root):
    (root / "boot/config-7.0.0").write_text(f"{VLAN_FILTERING}=y\n# CONFIG_NET_TC_SKB_EXT is not set\n")


@pytest.mark.parametrize(("prerequisite", "breaks"), [
    ("preflight.kernel.CONFIG_NET_TC_SKB_EXT", disable_skb_ext),
    ("preflight.kernel.bonding", lambda answers, root: (root / "sys/module/bonding").rmdir()),
    ("preflight.docker", lambda answers, root: answers.pop(("docker", "version"))),
])
def test_native_lab06_does_not_probe_a_host_with_a_failed_prerequisite(host, monkeypatch, prerequisite, breaks):
    answers, root = host
    breaks(answers, root)
    forbid_probe(monkeypatch)
    report = preflight.run(LAB06, root, require_images=False)
    assert not report["passed"] and failed(report) == [prerequisite]


def test_standalone_preflight_skips_the_probe_until_the_native_image_is_built(host, monkeypatch):
    answers, root = host
    del answers[("docker", "image")]
    forbid_probe(monkeypatch)
    images = {"preflight.image.FRR_IMAGE", "preflight.image.HOST_IMAGE", "preflight.image.FRR_MH_IMAGE"}
    standalone = preflight.run(LAB06, root, require_images=False)
    assert standalone["passed"] and set(failed(standalone)) == images
    deploy = preflight.run(LAB06, root, require_images=True)
    assert not deploy["passed"] and set(failed(deploy)) == images


@pytest.mark.parametrize(("change", "refusal"), [
    ({("docker", "run"): UBUNTU_6_8},
     "preflight failed: preflight.bond.lacp_strict "
     "(expected min_links 1, lacp_strict true, observed min_links 1, lacp_strict absent)"),
    ({("docker", "image"): None}, "preflight.image.FRR_MH_IMAGE (expected evpn-fabric-lab/frr-mh:"),
])
def test_up_refuses_native_lab06_before_creating_a_run(host, monkeypatch, tmp_path, capsys, change, refusal):
    from scripts import lab

    answers, root = host
    answers.update(change)
    monkeypatch.setattr(preflight, "run", functools.partial(preflight.run, root=root))
    monkeypatch.setattr(lab, "ARTIFACTS", tmp_path / "artifacts")
    assert lab.main(["up", "--lab", LAB06, "--run-id", "demo"]) == 1
    assert refusal in capsys.readouterr().err
    assert not lab.ARTIFACTS.exists()
