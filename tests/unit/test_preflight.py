import gzip
import os
import platform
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


@pytest.fixture
def host(monkeypatch, tmp_path):
    (tmp_path / "sys/module/veth").mkdir(parents=True)
    answers = {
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
