import os
import stat
import subprocess

import pytest

from scripts import preflight


def stat_result(mode, uid):
    return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))


SETUID_ROOT = stat_result(stat.S_IFREG | stat.S_ISUID | 0o755, 0)


def test_reads_pins_and_ignores_comments(tmp_path):
    env = tmp_path / "versions.env"
    env.write_text("# pins\n\nCONTAINERLAB_VERSION=0.78.0\nFRR_IMAGE = evpn/frr:1\n")
    assert preflight.read_versions(env) == {"CONTAINERLAB_VERSION": "0.78.0", "FRR_IMAGE": "evpn/frr:1"}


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
    assert (preflight.privilege(euid, clab, groups, 983) is not None) is allowed


@pytest.fixture
def host(monkeypatch, tmp_path):
    (tmp_path / "sys/module/veth").mkdir(parents=True)
    answers = {
        ("docker", "version"): "29.9.2",
        ("containerlab", "version"): "0.78.0",
        ("ip", "-V"): "ip utility, iproute2-6.15.0",
        ("docker", "image"): "sha256:abc",
        ("docker", "ps"): "fabric\nfabric\n",
    }

    def fake_run(argv, **kwargs):
        answer = answers.get(tuple(argv[:2]))
        if answer is None:
            return subprocess.CompletedProcess(argv, 1, "", "failed")
        return subprocess.CompletedProcess(argv, 0, answer + "\n", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    return answers, tmp_path


def failed(report):
    return [c["id"] for c in report["checks"] if not c["passed"]]


def test_report_passes_on_a_capable_host_and_lists_running_labs(host):
    _, root = host
    report = preflight.run("01-l3-clos", root)
    assert report["passed"], failed(report)
    assert report["host"]["containerlab"] == "0.78.0"
    assert report["running_labs"] == ["fabric"]
    assert all({"id", "passed", "node", "expected", "observed", "evidence"} <= c.keys() for c in report["checks"])


def test_report_fails_on_unpinned_containerlab_and_missing_kernel_feature(host):
    answers, root = host
    answers[("containerlab", "version")] = "0.77.0"
    report = preflight.run("00-compatibility", root)
    assert not report["passed"]
    assert set(failed(report)) == {"preflight.containerlab", "preflight.kernel.bridge", "preflight.kernel.vxlan"}


def test_missing_images_are_advisory_before_build_and_required_for_up(host):
    answers, root = host
    del answers[("docker", "image")]
    images = {"preflight.image.FRR_IMAGE", "preflight.image.HOST_IMAGE"}
    standalone = preflight.run("01-l3-clos", root)
    assert standalone["passed"] and set(failed(standalone)) == images
    assert not preflight.run("01-l3-clos", root, require_images=True)["passed"]


def test_optional_host_iproute2_does_not_fail_the_report(host):
    answers, root = host
    del answers[("ip", "-V")]
    report = preflight.run("01-l3-clos", root)
    assert report["passed"]
    assert failed(report) == ["preflight.iproute2"]
