import json
import subprocess

import pytest
import yaml

from scripts import eve, eve_ce, eve_ce_router, eve_ce_verify, eve_plan, lab, preflight, render
from scripts.runtime import Run
from tests.unit.test_eve import NIC, SUDO, World, link
from tests.unit.test_lab import FakeHost

LAB = "04-irb-external"
BORDER = "clab-efl-i4b-r1-border1"
ARGS = ["--lab", LAB, "--run-id", "r1"]
TAG = "evpn-fabric-lab/frr:10.7.1-1"
OTHER = "evpn-fabric-lab/frr:review-candidate"
IMAGE_ID = "sha256:" + "1" * 64
VERSION = "FRRouting 10.7.1_git (border1) on Linux(6.8.0)."


class Hybrid(World):
    def __init__(self, tmp):
        super().__init__(tmp / "sys", tmp / "proc")
        self.border = {"tenant-a": link(6, "tenant-a", "vrf")}
        self.addresses = []
        self.retain = False
        self.local = {TAG: IMAGE_ID}
        self.version = VERSION
        self.deployed = lambda container: None

    def containerlab(self, argv, verb, rest):
        if verb == "deploy":
            result = FakeHost.containerlab(self, argv, verb, rest)
            if BORDER in self.containers:
                self.containers[BORDER].update(Image=IMAGE_ID)
                self.containers[BORDER]["Config"]["Image"] = TAG
                self.deployed(self.containers[BORDER])
            return result
        if verb != "tools":
            return FakeHost.containerlab(self, argv, verb, rest)
        assert rest == ["veth", "create", "-a", f"{BORDER}:eth3", "-b", "bridge:br-efl:vr1", "-m", "1500"]
        result = super().containerlab(argv, verb, rest)
        if "eth4" in self.leaf:
            self.border["eth3"] = {**self.leaf["eth4"], "ifname": "eth3", "flags": ["UP", "LOWER_UP"]}
        return result

    def docker_exec(self, argv, rest):
        container, *command = rest
        assert not container.endswith("-ce1")
        if container != BORDER:
            return super().docker_exec(argv, rest)
        match command:
            case ["ip", "-d", "-j", "link", "show"]:
                return self.done(argv, out=json.dumps(list(self.border.values())))
            case ["ip", "-j", "addr", "show", "dev", "eth3"]:
                return self.done(argv, out=json.dumps([{"ifname": "eth3", "addr_info": self.addresses}]))
            case ["sysctl", "-w", "net.ipv6.conf.eth3.disable_ipv6=1"]:
                assert self.knob("vr1") == "1"
            case ["ip", "link", "set", "eth3", key, value] if key in ("address", "master"):
                self.border["eth3"][key] = value
            case ["ip", "addr", "add", "10.1.0.0/31", "dev", "eth3"]:
                assert self.border["eth3"]["master"] == "tenant-a"
                self.addresses.append({"local": "10.1.0.0", "prefixlen": 31})
            case ["ip", "link", "set", "eth3", "up"]:
                pass
            case ["vtysh", "-c", "show version"]:
                return self.done(argv, out=f"{self.version}\nCopyright 1996-2005 Kunihiro Ishiguro, et al.\n")
            case ["ip", "link", "del", "dev", "eth3"]:
                if not self.retain:
                    self.border.pop("eth3")
                    self.drop_pair()
            case _:
                return super().docker_exec(argv, rest)
        return self.done(argv)

    def docker_image(self, argv, rest):
        if rest[1:] != [TAG]:
            return super().docker_image(argv, rest)
        if TAG not in self.local:
            return self.done(argv, 1, "[]\n", f"Error: No such image: {TAG}\n")
        return self.done(argv, out=json.dumps([{"Id": self.local[TAG], "RepoTags": [TAG]}]))


def pin(monkeypatch, tmp_path, tag):
    pins = tmp_path / "versions.env"
    pins.write_text(render.VERSIONS.read_text().replace(f"FRR_IMAGE={TAG}\n", f"FRR_IMAGE={tag}\n"))
    load = render.load_images
    monkeypatch.setattr(render, "load_images", lambda *a, **kw: load(pins, **kw))


@pytest.fixture
def host(tmp_path, monkeypatch):
    fake = Hybrid(tmp_path)
    fake.path = tmp_path / "artifacts" / LAB / "r1"
    monkeypatch.setattr(lab, "ARTIFACTS", tmp_path / "artifacts")
    monkeypatch.setattr(eve_ce, "ARTIFACTS", lab.ARTIFACTS)
    monkeypatch.setattr(eve, "SYSFS", tmp_path / "sys")
    monkeypatch.setattr(eve, "PROCSYS", tmp_path / "proc")
    monkeypatch.setattr(subprocess, "run", fake)
    monkeypatch.setattr(preflight, "run", lambda *a, **kw: {"passed": True, "checks": []})
    for var in ("LAB", "RUN_ID", "EVE_NIC"):
        monkeypatch.delenv(var, raising=False)
    return fake


def deploy():
    return eve_ce.main(["up", *ARGS, "--nic", NIC])


def test_ordinary_render_and_ce_plan_are_consistent(tmp_path, monkeypatch):
    monkeypatch.setattr(eve_plan, "OUT", tmp_path / "build" / "eve")
    plan = eve_ce.plan()
    remote = eve_ce_router.load(plan)
    assert remote.node.name == "ce1" and remote.node.eve_id == 1
    full, files = render.build(LAB, "evece")
    for name in ("ce1/bootstrap.sh", "ce1/frr.conf"):
        assert (plan / name).read_text() == files[name]
    sealed = json.loads((plan / "manifest.json").read_text())
    border = yaml.safe_load(files["topology.clab.yml"])["topology"]["nodes"]["border1"]
    assert sealed["nodes"]["ce1"].pop("image") == TAG == border["image"]
    assert sealed == full
    assert len([path for path in plan.rglob("*") if path.is_file()]) == 6
    assert not (plan / "topology.clab.yml").exists()
    original = (plan / ".eve-plan.json").read_bytes()
    (plan / "my-notes").write_text("keep")
    assert eve_ce.plan() == plan and (plan / ".eve-plan.json").read_bytes() == original
    (plan / "ce1/frr.conf").write_text("operator copy")
    with pytest.raises(RuntimeError, match="refusing to overwrite"):
        eve_ce.plan()
    assert (plan / "ce1/frr.conf").read_text() == "operator copy"
    assert (plan / "my-notes").read_text() == "keep"
    with pytest.raises(ValueError, match=LAB):
        render.build("04-symmetric-irb", "r1", eve_ce=True)
    assert full["nodes"]["ce1"]["asn"] == 65201


@pytest.mark.parametrize("tag", [OTHER, "quay.io/frrouting/frr:10.7.1"])
def test_an_unsupported_frr_pin_is_refused_by_plan_and_up_before_anything_runs(host, tmp_path, monkeypatch, capsys, tag):
    monkeypatch.setattr(eve_plan, "OUT", tmp_path / "build" / "eve")
    pin(monkeypatch, tmp_path, tag)
    assert eve_ce.main(["plan", "--lab", LAB]) == 1
    error = capsys.readouterr().err
    assert tag in error and f"FRR_IMAGE={TAG}" in error and not eve_plan.OUT.exists()
    assert deploy() == 1
    error = capsys.readouterr().err
    assert tag in error and f"FRR_IMAGE={TAG}" in error
    assert not host.calls and not host.path.exists()


def test_up_records_border1_image_evidence_before_linking(host):
    assert deploy() == 0
    evidence = lab.read_json(host.path / "eve-ce" / "image.json")
    assert evidence == {"border1": {"tag": TAG, "id": IMAGE_ID, "frr": "10.7.1_git"}}


def test_a_missing_version_stops_up_before_creating_the_link(host, capsys):
    host.version = "% Command incomplete."
    assert deploy() == 1
    assert "show version" in capsys.readouterr().err and not host.clab_calls("tools")
    assert lab.main(["down", *ARGS]) == 0


BORDER_IMAGE_FAULTS = {
    "rebuilt tag": lambda host, container: host.local.update({TAG: "sha256:" + "7" * 64}),
    "running id": lambda host, container: container.update(Image="sha256:" + "6" * 64),
    "running tag": lambda host, container: container["Config"].update(Image=OTHER),
    "no local image": lambda host, container: host.local.clear(),
    "malformed local id": lambda host, container: host.local.update({TAG: "frr"}),
}


@pytest.mark.parametrize("fault", BORDER_IMAGE_FAULTS)
def test_border1_must_run_the_local_supported_image_before_the_link_is_made(host, capsys, fault):
    host.deployed = lambda container: BORDER_IMAGE_FAULTS[fault](host, container)
    assert deploy() == 1
    assert TAG in capsys.readouterr().err
    assert not host.clab_calls("tools") and not host.sudo_calls() and "eth3" not in host.border
    assert not (host.path / eve_ce.STATE).exists()
    assert lab.main(["down", *ARGS]) == 0 and not host.containers


def test_hybrid_shares_policy_but_never_deploys_or_calls_the_ce(host, monkeypatch):
    assert deploy() == 0
    run = Run(host.path)
    full, files = render.build(LAB, "r1")
    assert eve_ce.logical(run) == full
    assert len(run.manifest["nodes"]) == 7 and len(run.manifest["links"]) == 8
    assert "ce1" not in run.topology.read_text() and not (host.path / "ce1").exists()
    assert "eth3" not in (host.path / "border1/bootstrap.sh").read_text()
    for name, text in files.items():
        if name not in ("topology.clab.yml", "manifest.json", "border1/bootstrap.sh") and not name.startswith("ce1/"):
            assert (host.path / name).read_text() == text
    assert lab.irb_state(run.manifest, "border1") == lab.irb_state(full, "border1")
    assert len(host.containers) == 7 and host.sudo_calls() == [SUDO]
    assert host.border["eth3"]["address"] == "02:00:00:00:04:04"
    assert lab.main(["verify", *ARGS]) == lab.main(["fault", *ARGS, "--scenario", "type5-withdraw"]) == 1
    assert not (run.path / "results.json").exists()

    def checks(session):
        assert session.manifest == full and session.run.manifest == run.manifest
        return [{"id": "test", "passed": True, "node": "border1", "expected": 1, "observed": 1, "evidence": ""}]

    monkeypatch.setattr(eve_ce_verify, "checks", checks)
    assert eve_ce.main(["check", *ARGS]) == 0
    assert lab.read_json(run.path / "results.json")["events"][0]["command"] == "eve-ce-check"
    assert deploy() == 1 and len(host.clab_calls("deploy")) == 1
    assert lab.main(["down", *ARGS]) == 0 and not host.containers
    assert "vr1" not in host.host_links and (host.path / "eve-ce/removed.json").is_file()
    assert lab.main(["down", *ARGS]) == 0
    assert len(host.clab_calls("destroy")) == 1


@pytest.mark.parametrize("args", [
    ["up", "--lab", "03-evpn-l2"], ["plan"], ["check", "--lab", LAB], ["up", "--lab", LAB, "--run-id", "../other"],
    ["up", *ARGS], ["up", *ARGS, "--nic", "vr1"], ["up", *ARGS, "--nic", "br-efl"], ["up", *ARGS, "--nic", "../eth0"],
])
def test_wrong_lab_run_or_nic_never_calls_the_host(host, args):
    if "--lab" not in args or LAB not in args:
        with pytest.raises(SystemExit):
            eve_ce.main(args)
    else:
        assert eve_ce.main(args) == 1
    assert not host.calls


@pytest.mark.parametrize("issue", ["shared", "route", "existing", "ipv6"])
def test_bridge_must_be_dedicated_before_deploy(host, issue):
    if issue == "shared":
        host.host_links["extra"] = link(20, "extra", master="br-efl")
    if issue == "route":
        host.routes["-4"].append({"dev": NIC, "dst": "default"})
    if issue == "existing":
        host.host_links["vr1"] = link(20, "vr1")
    if issue == "ipv6":
        host.knob("br-efl", "0")
    assert deploy() == 1 and not host.clab_calls() and not host.path.exists()


@pytest.mark.parametrize("mode", ["wrong-peer", "elsewhere", "exit", "host-only"])
def test_unproven_create_never_reaches_sudo_or_link_deletion(host, mode):
    host.mode = mode
    assert deploy() == 1 and not host.sudo_calls()
    assert lab.main(["down", *ARGS]) == 1
    assert "vr1" in host.host_links and not host.clab_calls("destroy")


def test_created_pair_with_wrong_mtu_can_be_removed_before_destroy(host):
    host.identity = lambda a, b: a.update(mtu=1400)
    assert deploy() == 1 and not host.sudo_calls()
    assert not lab.read_json(host.path / eve_ce.STATE)["configured"]
    assert lab.main(["down", *ARGS]) == 0 and "vr1" not in host.host_links


def test_failure_before_a_pair_exists_still_allows_down(host):
    host.mode = "nothing"
    assert deploy() == 1 and not host.sudo_calls()
    assert lab.main(["down", *ARGS]) == 0 and not host.containers


def test_sudo_refusal_keeps_a_removable_unbound_pair(host):
    host.sudo_mode = "password"
    assert deploy() == 1
    assert host.sudo_calls() == [SUDO] and not host.addresses and "master" not in host.border["eth3"]
    assert lab.read_json(host.path / eve_ce.STATE)["configured"] is False
    assert eve_ce.main(["check", *ARGS]) == 1
    assert lab.main(["down", *ARGS]) == 0 and "vr1" not in host.host_links


@pytest.mark.parametrize("change", ["container", "peer", "master", "mac", "unrecorded"])
def test_changed_or_missing_identity_blocks_check_and_destroy(host, change):
    assert deploy() == 0
    if change == "container":
        host.containers[BORDER]["Id"] = "replacement"
    if change == "peer":
        host.host_links["vr1"]["link_index"] += 1
    if change == "master":
        host.host_links["vr1"].pop("master")
    if change == "mac":
        host.border["eth3"]["address"] = "02:00:00:00:00:ff"
    if change == "unrecorded":
        (host.path / eve_ce.STATE).unlink()
    assert eve_ce.main(["check", *ARGS]) == 1
    assert lab.main(["down", *ARGS]) == 1 and not host.clab_calls("destroy")
    assert "eth3" in host.border and "vr1" in host.host_links


def test_destroy_waits_for_both_ends_to_disappear(host):
    assert deploy() == 0
    host.retain = True
    assert lab.main(["down", *ARGS]) == 1 and len(host.containers) == 7
    host.retain = False
    assert lab.main(["down", *ARGS]) == 0 and not host.containers


def test_changed_configuration_blocks_check_but_keeps_cleanup_available(host):
    assert deploy() == 0
    (host.path / "border1/frr.conf").write_text("changed")
    assert eve_ce.main(["check", *ARGS]) == 1
    assert not (host.path / "results.json").exists()
    assert lab.main(["down", *ARGS]) == 0
