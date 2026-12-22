import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import types

import pytest

from scripts import eve, eve_verify, lab, preflight
from tests.unit.test_lab import FakeHost

LAB = "03-evpn-l2"
NIC = "eve0"
VPCS = "00:50:79:66:68:00"
VLAN10 = [{"vlan": 10, "flags": ["PVID", "Egress Untagged"]}]
LINK_LOCAL = [{"family": "inet6", "local": "fe80::3", "prefixlen": 64, "scope": "link"}]
SUDO = ["sudo", "-n", "sysctl", "-qw", "net.ipv6.conf.vr1.disable_ipv6=1"]
HOSTA = "02:00:00:00:10:11"


def link(ifindex, name, kind=None, master=None, data=None, up=True, **extra):
    row = {
        "ifindex": ifindex, "ifname": name, "mtu": 1500, "address": f"02:00:00:00:00:{ifindex:02x}",
        "flags": ["BROADCAST", "MULTICAST", *(("UP", "LOWER_UP") if up else ())], "operstate": "UP" if up else "DOWN", **extra,
    }
    if master:
        row["master"] = master
    if kind:
        row["linkinfo"] = {"info_kind": kind, **({"info_data": data} if data else {})}
    return row


class Verifier:
    def __init__(self):
        self.calls, self.fail, self.macs, self.during = [], set(), [], None

    def baseline(self, run, directory):
        self.calls.append(("baseline", run.name, directory, None))
        (directory / "baseline.json").write_text(json.dumps({"summary": {"macs": self.macs}}))
        if self.during:
            self.during()
        self.raise_if("baseline")

    def attached(self, run, directory, mac):
        self.calls.append(("attached", run.name, directory, mac))
        self.raise_if("attached")

    def detached(self, run, directory, mac):
        self.calls.append(("detached", run.name, directory, mac))
        self.raise_if("detached")

    def raise_if(self, phase):
        if phase in self.fail:
            raise eve_verify.EveError(f"EVE {phase} failed: eve.x@leaf1")


class World(FakeHost):
    def __init__(self, sysfs, procsys):
        super().__init__()
        (sysfs / eve.BRIDGE).mkdir(parents=True)
        self.procsys = procsys
        bridge = {"vlan_filtering": 0, "stp_state": 0, "mcast_querier": 0}
        self.host_links = {row["ifname"]: row for row in (
            link(1, "lo"), link(2, "eno1"), link(3, eve.BRIDGE, "bridge", data=bridge), link(4, NIC, "tun", eve.BRIDGE),
        )}
        for dev, value in (("lo", "0"), ("eno1", "0"), (eve.BRIDGE, "1"), (NIC, "1")):
            self.knob(dev, value)
        self.addrs = {"eno1": [{"family": "inet", "local": "192.0.2.10", "prefixlen": 24, "scope": "global"}], eve.BRIDGE: [], NIC: []}
        self.routes = {"-4": [{"dst": "default", "gateway": "192.0.2.1", "dev": "eno1"}], "-6": [{"dst": "fe80::/64", "dev": "eno1"}]}
        self.sudo_mode, self.port_ipv6, self.bound_silent, self.sticky = "ok", "0", None, False
        self.identity, self.blank, self.blank_text = None, set(), ""
        self.leaf = {row["ifname"]: row for row in (
            link(1, "lo"), link(11, "eth1"), link(12, "eth2"), link(13, "eth3", master="br0"),
            link(14, "br0", "bridge", data={"vlan_filtering": 1}), link(15, "vx0", "vxlan", master="br0"),
        )}
        self.vlans = {"eth3": VLAN10, "vx0": [{"vlan": 10}]}
        self.leaf_addrs, self.sysctl = {}, {}
        self.mode, self.fail, self.during_create, self.bound_without_ipv6, self.next = "ok", None, None, None, 40
        self.verifier, self.verify_passes, self.after_destroy = Verifier(), True, None

    def knob(self, dev, value=None):
        path = self.procsys / dev / "disable_ipv6"
        if value is None:
            return path.read_text().strip()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{value}\n")

    def silence(self, dev):
        self.forget(dev)
        self.knob(dev, "1")

    def forget(self, dev):
        shutil.rmtree(self.procsys / dev, ignore_errors=True)
        self.addrs.pop(dev, None)
        self.routes["-6"] = [route for route in self.routes["-6"] if route.get("dev") != dev]

    def sudo(self, argv):
        self.calls.append(list(argv))
        assert argv[:4] == SUDO[:4] and len(argv) == 5, argv
        dev = argv[4].removeprefix("net.ipv6.conf.").removesuffix(".disable_ipv6=1")
        assert argv[4] == f"net.ipv6.conf.{dev}.disable_ipv6=1" and self.host_links[dev]["master"] == eve.BRIDGE
        if self.sudo_mode == "missing":
            raise FileNotFoundError(2, "No such file or directory", "sudo")
        if self.sudo_mode == "password":
            return self.done(argv, 1, err="sudo: a password is required\n")
        if self.sudo_mode == "ok":
            self.silence(dev)
        return self.done(argv)

    def sudo_calls(self):
        return [argv for argv in self.calls if argv[0] == "sudo"]

    def __call__(self, argv, **kwargs):
        if argv[0] == "sudo":
            return self.sudo(list(argv))
        if argv[0] != "ip":
            return super().__call__(argv, **kwargs)
        self.calls.append(list(argv))
        if tuple(argv) in self.blank:
            return self.done(argv, out=self.blank_text)
        match list(argv[1:]):
            case ["-V"]:
                return self.done(argv, out="ip utility, iproute2-6.1.0\n")
            case ["-j", "link", "show"]:
                return self.done(argv, out=json.dumps(list(self.host_links.values())))
            case ["-d", "-j", "link", "show", "dev", name] | ["-j", "addr", "show", "dev", name] if name not in self.host_links:
                return self.done(argv, 1, err=f'Device "{name}" does not exist.')
            case ["-d", "-j", "link", "show", "dev", name]:
                return self.done(argv, out=json.dumps([self.host_links[name]]))
            case ["-j", "addr", "show", "dev", name]:
                return self.done(argv, out=json.dumps([{"ifname": name, "addr_info": self.addrs.get(name, [])}]))
            case [family, "-j", "route", "show", "table", "all"]:
                return self.done(argv, out=json.dumps(self.routes[family]))
        raise AssertionError(f"unexpected host command {argv}")

    def containerlab(self, argv, verb, rest):
        if verb != "tools":
            result = super().containerlab(argv, verb, rest)
            if not any(name.endswith("-leaf2") for name in self.containers):
                self.drop_pair()
            if verb == "destroy" and self.after_destroy:
                self.after_destroy()
            return result
        port = argv[7].split(":")[2]
        if self.during_create:
            self.during_create()
        if self.mode == "nothing":
            return self.done(argv, 1)
        h, peer = self.next, self.next + 1
        self.next += 2
        master = "br-other" if self.mode == "elsewhere" else eve.BRIDGE
        self.host_links[port] = link(h, port, "veth", master, link_index=99 if self.mode == "wrong-peer" else peer, link_netnsid=3)
        if self.port_ipv6 is not None:
            self.knob(port, self.port_ipv6)
        if self.port_ipv6 == "0":
            self.addrs[port] = LINK_LOCAL
            self.routes["-6"].append({"dst": "fe80::/64", "dev": port})
        if self.mode != "host-only":
            self.leaf["eth4"] = link(peer, "eth4", "veth", up=False, link_index=h, link_netnsid=0)
            self.leaf_addrs["eth4"] = [{"family": "inet6", "local": "fe80::2", "prefixlen": 64, "scope": "link"}]
            if self.identity:
                self.identity(self.host_links[port], self.leaf["eth4"])
        return self.done(argv, 1 if self.mode == "exit" else 0)

    def drop_pair(self):
        eth4 = self.leaf.pop("eth4", None)
        self.vlans.pop("eth4", None)
        self.leaf_addrs.pop("eth4", None)
        for name, row in list(self.host_links.items()):
            if eth4 and row["ifindex"] == eth4["link_index"]:
                del self.host_links[name]
                self.forget(name)

    def docker_exec(self, argv, rest):
        container, *command = rest
        if container.endswith("-leaf1") and command == ["ip", "-j", "link", "show"]:
            return self.done(argv, out=json.dumps([link(i, f"eth{i}", address=f"02:00:00:00:01:{i:02x}") for i in (1, 2, 3)]))
        running = any(c["Name"] == f"/{container}" and c["State"]["Running"] for c in self.containers.values())
        if not container.endswith("-leaf2") or not running:
            return super().docker_exec(argv, rest)
        if self.fail and command[:len(self.fail)] == self.fail:
            return self.done(argv, 2, err="RTNETLINK answers: Operation not permitted")
        if tuple(command) in self.blank:
            return self.done(argv, out=self.blank_text)
        match command:
            case ["ip", "-d", "-j", "link", "show"] | ["ip", "-j", "link", "show"]:
                return self.done(argv, out=json.dumps(list(self.leaf.values())))
            case ["bridge", "-j", "vlan", "show"]:
                return self.done(argv, out=json.dumps([{"ifname": n, "vlans": v} for n, v in self.vlans.items() if n in self.leaf]))
            case ["ip", "-j", "addr", "show", *dev]:
                names = dev[1:] or list(self.leaf)
                return self.done(argv, out=json.dumps([{"ifname": n, "addr_info": self.leaf_addrs.get(n, [])} for n in names]))
            case ["sysctl", "-w", setting]:
                key, value = setting.split("=")
                self.sysctl[key] = value
                if key == "net.ipv6.conf.eth4.disable_ipv6" and value == "1":
                    self.leaf_addrs.pop("eth4", None)
            case ["ip", "link", "set", "dev", "eth4", "master", bridge]:
                self.bound_without_ipv6 = "eth4" not in self.leaf_addrs and self.sysctl == {"net.ipv6.conf.eth4.disable_ipv6": "1"}
                self.bound_silent = self.knob("vr1") == "1" and "vr1" not in self.addrs
                self.leaf["eth4"]["master"] = bridge
            case ["bridge", "vlan", "add", "dev", "eth4", "vid", "10", "pvid", "untagged"]:
                self.vlans["eth4"] = VLAN10
            case ["ip", "link", "set", "dev", "eth4", "up"]:
                self.leaf["eth4"].update(flags=["BROADCAST", "MULTICAST", "UP", "LOWER_UP"], operstate="UP")
            case ["ip", "link", "del", "dev", "eth4"]:
                if not self.sticky:
                    self.drop_pair()
            case _:
                return super().docker_exec(argv, rest)
        return self.done(argv)

    def deletions(self):
        return [argv for argv in self.calls if "del" in argv]


@pytest.fixture
def world(monkeypatch, tmp_path):
    fake = World(tmp_path / "sys", tmp_path / "proc")
    monkeypatch.setattr(subprocess, "run", fake)
    monkeypatch.setattr(eve, "PROCSYS", tmp_path / "proc")
    monkeypatch.setattr(lab, "ARTIFACTS", tmp_path / "artifacts")
    monkeypatch.setattr(eve, "SYSFS", tmp_path / "sys")
    monkeypatch.setattr(preflight, "run", lambda lab_name, root=None, require_images=False: {"lab": lab_name, "passed": True, "checks": []})
    for name in ("baseline", "attached", "detached"):
        monkeypatch.setattr(eve_verify, name, getattr(fake.verifier, name))

    def verify(run, timeout):
        return [{"id": "l2.x", "passed": fake.verify_passes, "node": "leaf1", "expected": 1, "observed": 1, "evidence": "v.json"}]

    monkeypatch.setitem(sys.modules, "scripts.verify", types.SimpleNamespace(verify=verify))
    for var in ("LAB", "RUN_ID", "SCENARIO", "EVE_NIC", "EVE_MAC"):
        monkeypatch.delenv(var, raising=False)
    return fake


def deploy(world, run_id="r1", lab_name=LAB, verified=True):
    assert lab.main(["up", "--lab", lab_name, "--run-id", run_id, "--timeout", "0"]) == 0
    if verified:
        assert lab.main(["verify", "--lab", lab_name, "--run-id", run_id]) == 0
    world.calls.clear()
    return lab.ARTIFACTS / lab_name / run_id


def run(command, *argv):
    return eve.main([command, "--lab", LAB, "--run-id", "r1", *argv])


def verify():
    return lab.main(["verify", "--lab", LAB, "--run-id", "r1"])


def down():
    return lab.main(["down", "--lab", LAB, "--run-id", "r1"])


def state():
    return json.loads((lab.ARTIFACTS / LAB / "r1" / "eve" / "state.json").read_text())


def lifecycle():
    return json.loads((lab.ARTIFACTS / LAB / "r1" / "run.json").read_text())["state"]


def test_attach_check_detach_round_trip(world, monkeypatch, capsys):
    path = deploy(world)
    monkeypatch.setenv("EVE_NIC", NIC)
    assert run("attach") == 0
    assert "make eve-check LAB=03-evpn-l2 RUN_ID=r1 EVE_MAC=" in capsys.readouterr().out
    assert world.clab_calls("tools") == [
        ["containerlab", "tools", "veth", "create", "-a", "clab-efl-e3-r1-leaf2:eth4", "-b", "bridge:br-efl:vr1", "-m", "1500"]
    ]
    assert world.bound_without_ipv6 and world.sysctl == {"net.ipv6.conf.eth4.disable_ipv6": "1"}
    assert world.bound_silent and world.sudo_calls() == [SUDO]
    assert world.leaf["eth4"]["master"] == "br0" and world.vlans["eth4"] == VLAN10 and not world.leaf_addrs
    assert world.verifier.calls == [("baseline", "efl-e3-r1", path / "eve", None)]
    assert state()["state"] == "attached"
    assert state()["pair"] == {"host": {"ifindex": 40, "link_index": 41, "address": "02:00:00:00:00:28"},
                               "leaf": {"ifindex": 41, "link_index": 40, "address": "02:00:00:00:00:29"}}
    assert [argv for argv in world.calls if argv[0] == "ip" and not {"show", "-V"} & set(argv)] == []

    assert verify() == 1
    assert lab.main(["fault", "--lab", LAB, "--run-id", "r1", "--scenario", "imet-withdraw"]) == 1
    assert capsys.readouterr().err.count("make eve-detach LAB=03-evpn-l2 RUN_ID=r1") == 2
    assert lab.main(["collect", "--lab", LAB, "--run-id", "r1"]) == 0

    monkeypatch.setenv("EVE_MAC", VPCS.upper())
    assert run("check") == 0
    assert world.verifier.calls[-1] == ("attached", "efl-e3-r1", path / "eve", VPCS)
    assert (state()["state"], state()["mac"]) == ("checked", VPCS)

    world.calls.clear()
    assert run("detach") == 0
    assert world.deletions() == [["docker", "exec", "clab-efl-e3-r1-leaf2", "ip", "link", "del", "dev", "eth4"]]
    assert world.verifier.calls[-1] == ("detached", "efl-e3-r1", path / "eve", VPCS)
    assert state()["state"] == "detached" and "vr1" not in world.host_links and "eth4" not in world.leaf
    assert "run make verify LAB=03-evpn-l2 RUN_ID=r1" in capsys.readouterr().out

    assert run("attach") == 1
    assert "no make verify has passed since the last EVE detach" in capsys.readouterr().err
    assert verify() == 0
    assert run("attach") == 0


@pytest.mark.parametrize(("argv", "message"), [
    (["attach", "--lab", "01-l3-clos", "--run-id", "r1", "--nic", NIC], "supports only LAB=03-evpn-l2"),
    (["detach", "--lab", "", "--run-id", "r1"], "unknown LAB"),
    (["attach", "--lab", LAB, "--nic", NIC], "set RUN_ID"),
    (["attach", "--lab", LAB, "--run-id", "../r1", "--nic", NIC], "invalid RUN_ID"),
    (["attach", "--lab", LAB, "--run-id", "r1"], "invalid EVE_NIC None"),
    (["attach", "--lab", LAB, "--run-id", "r1", "--nic", "br-efl"], "invalid EVE_NIC"),
    (["attach", "--lab", LAB, "--run-id", "r1", "--nic", "vr1"], "invalid EVE_NIC"),
    (["attach", "--lab", LAB, "--run-id", "r1", "--nic", "eve0;id"], "invalid EVE_NIC"),
    (["check", "--lab", LAB, "--run-id", "r1"], "not six colon-separated"),
    (["check", "--lab", LAB, "--run-id", "r1", "--mac", "00-50-79-66-68-00"], "not six colon-separated"),
    (["check", "--lab", LAB, "--run-id", "r1", "--mac", "01:00:5e:00:00:01"], "not a unicast address"),
])
def test_inputs_are_checked_before_any_command_runs(world, capsys, argv, message):
    deploy(world)
    assert eve.main(argv) == 1
    assert message in capsys.readouterr().err
    assert world.calls == []


UNSAFE = {
    "existing eth4": lambda w: w.leaf.update(eth4=link(30, "eth4", "veth", link_index=9, link_netnsid=0)),
    "existing host port": lambda w: w.host_links.update(vr1=link(30, "vr1", "veth", link_index=9, link_netnsid=1)),
    "shared bridge": lambda w: w.host_links.update(veth9=link(31, "veth9", "veth", eve.BRIDGE)),
    "nic elsewhere": lambda w: w.host_links[NIC].pop("master"),
    "nic down": lambda w: w.host_links[NIC].update(flags=["BROADCAST"]),
    "not a bridge": lambda w: w.host_links[eve.BRIDGE].update(linkinfo={"info_kind": "dummy"}),
    "ipv4 on bridge": lambda w: w.addrs.update({eve.BRIDGE: [{"family": "inet", "local": "10.9.9.1", "prefixlen": 24, "scope": "global"}]}),
    "global ipv6 on nic": lambda w: w.addrs.update({NIC: [{"family": "inet6", "local": "2001:db8::1", "prefixlen": 64, "scope": "global"}]}),
    "ipv4 route": lambda w: w.routes["-4"].append({"dst": "10.9.0.0/16", "dev": eve.BRIDGE}),
    "ipv6 default": lambda w: w.routes["-6"].append({"dst": "default", "gateway": "fe80::1", "dev": NIC}),
    "multipath uplink": lambda w: w.routes["-4"].append({"dst": "default", "nexthops": [{"dev": "eno1"}, {"dev": NIC}]}),
    "extra leaf port": lambda w: w.leaf.update(eth9=link(19, "eth9", master="br0")),
    "leaf bridge without VLANs": lambda w: w.leaf["br0"]["linkinfo"].update(info_data={"vlan_filtering": 0}),
    "ipv6 on bridge": lambda w: w.knob(eve.BRIDGE, "0"),
    "link-local on bridge": lambda w: w.addrs.update({eve.BRIDGE: LINK_LOCAL}),
    "stp on bridge": lambda w: w.host_links[eve.BRIDGE]["linkinfo"]["info_data"].update(stp_state=1),
    "querier on bridge": lambda w: w.host_links[eve.BRIDGE]["linkinfo"]["info_data"].update(mcast_querier=1),
}


@pytest.mark.parametrize("unsafe", UNSAFE.values(), ids=UNSAFE.keys())
def test_attach_refuses_a_shared_or_unclean_attachment_point(world, capsys, unsafe):
    path = deploy(world)
    unsafe(world)
    assert run("attach", "--nic", NIC) == 1
    assert "refusing to attach" in capsys.readouterr().err
    assert world.clab_calls("tools") == [] and world.verifier.calls == []
    assert not (path / "eve" / "state.json").exists()


@pytest.mark.parametrize(("unsafe", "message"), [
    (UNSAFE["shared bridge"], "br-efl ports are ['eve0', 'veth9']"),
    (UNSAFE["nic down"], "EVE_NIC eve0 must be up on br-efl"),
    (UNSAFE["extra leaf port"], "leaf2 br0 ports are ['eth3', 'eth9', 'vx0']"),
], ids=["shared bridge", "nic down", "extra leaf port"])
def test_attach_rechecks_both_ends_after_the_baseline(world, capsys, unsafe, message):
    deploy(world)
    world.verifier.during = lambda: unsafe(world)
    assert run("attach", "--nic", NIC) == 1
    assert message in capsys.readouterr().err
    assert world.clab_calls("tools") == []


def test_attach_needs_the_bridge_and_its_lock(world, capsys):
    deploy(world)
    fd = os.open(eve.SYSFS / eve.BRIDGE, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert run("attach", "--nic", NIC) == 1
        assert "another EVE command is using br-efl" in capsys.readouterr().err
    finally:
        os.close(fd)
    (eve.SYSFS / eve.BRIDGE).rmdir()
    assert run("attach", "--nic", NIC) == 1
    assert "host bridge br-efl does not exist" in capsys.readouterr().err
    assert world.calls == []


def relayout(path):
    manifest = json.loads((path / "manifest.json").read_text())
    manifest["evpn"]["vlan"] = 20
    (path / "manifest.json").write_text(json.dumps(manifest))
    data = json.loads((path / "run.json").read_text())
    data["inputs"]["manifest.json"] = lab.sha256(path / "manifest.json")
    lab.write_json(path / "run.json", {**data, "input_hash": lab.digest(data["inputs"])})


def add_event(path, command):
    results = json.loads((path / "results.json").read_text())
    lab.write_json(path / "results.json", {**results, "events": [*results["events"], {"command": command, "passed": True}]})


@pytest.mark.parametrize(("spoil", "message"), [
    (lambda world, path: (path / "results.json").unlink(), "not a passing make verify"),
    (lambda world, path: setattr(world, "verify_passes", False) or verify(), "not a passing make verify"),
    (lambda world, path: add_event(path, "fault"), "not a passing make verify"),
    (lambda world, path: (path / "leaf2" / "frr.conf").write_text("router bgp 1\n"), "leaf2/frr.conf"),
    (lambda world, path: lab.record(path, "failed"), "is failed, not up"),
    (lambda world, path: world.containers["clab-efl-e3-r1-leaf2"].update(State={"Running": False}), "missing or stopped: leaf2"),
    (lambda world, path: world.add("clab-efl-e3-r1-extra", {"containerlab": "efl-e3-r1"}), "clab-efl-e3-r1-extra"),
    (lambda world, path: relayout(path), "is not the 03-evpn-l2 layout with leaf2 and VLAN 10 on VNI 10010"),
], ids=["never verified", "failed verify", "fault after verify", "changed config", "failed run", "stopped leaf2", "foreign container",
        "other layout"])
def test_attach_needs_a_verified_running_unchanged_run(world, capsys, spoil, message):
    spoil(world, deploy(world))
    assert run("attach", "--nic", NIC) == 1
    assert message in capsys.readouterr().err
    assert world.clab_calls("tools") == [] and world.verifier.calls == []


@pytest.mark.parametrize("mode", ["wrong-peer", "host-only", "exit", "elsewhere"])
def test_an_unproven_pair_is_never_deleted_by_detach_or_down(world, capsys, mode):
    deploy(world)
    world.mode = mode
    assert run("attach", "--nic", NIC) == 1
    err = capsys.readouterr().err
    assert "could not prove" in err and "make eve-detach and make down delete neither" in err
    assert state()["state"] == "ambiguous" and world.sysctl == {} and world.sudo_calls() == []
    assert run("detach") == 1 and verify() == 1 and down() == 1
    err = capsys.readouterr().err
    assert err.count("leave any unproven link alone and inspect it") == 2
    assert "absent rerun make eve-detach LAB=03-evpn-l2 RUN_ID=r1 or make down LAB=03-evpn-l2 RUN_ID=r1 to record the cleanup" in err
    assert "removed" not in err and "left on the host" not in err
    assert world.deletions() == [] and world.clab_calls("destroy") == [] and "vr1" in world.host_links and lifecycle() == "up"
    assert lab.main(["collect", "--lab", LAB, "--run-id", "r1"]) == 0
    world.drop_pair()
    world.host_links.pop("vr1", None)
    assert run("detach") == 0 and state()["state"] == "aborted"
    assert down() == 0 and lifecycle() == "down"


def test_creation_that_made_nothing_is_aborted_and_can_be_retried(world, capsys):
    deploy(world)
    world.mode = "nothing"
    assert run("attach", "--nic", NIC) == 1
    assert "created nothing" in capsys.readouterr().err
    assert state()["state"] == "aborted"
    world.mode = "ok"
    assert run("attach", "--nic", NIC) == 0


MOVES = {
    "moved host master": (lambda world: world.host_links["vr1"].update(master="br-other"),
                          lambda world: world.host_links["vr1"].update(master=eve.BRIDGE)),
    "replaced pair": (lambda world: world.leaf["eth4"].update(ifindex=77) or world.host_links["vr1"].update(link_index=77),
                      World.drop_pair),
    "unrecorded same-name pair": (
        lambda world: lab.write_json(lab.ARTIFACTS / LAB / "r1" / "eve" / "state.json", {**state(), "state": "attaching", "pair": None}),
        World.drop_pair,
    ),
    "replaced leaf2 container": (
        lambda world: world.containers.update(recreated={**world.containers.pop("clab-efl-e3-r1-leaf2"), "Id": "recreated"}),
        World.drop_pair,
    ),
}


@pytest.mark.parametrize("move", [move for move, _ in MOVES.values()], ids=MOVES.keys())
def test_detach_deletes_only_the_recorded_pair_on_the_bridge(world, capsys, move):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    move(world)
    assert run("detach") == 1
    assert "nothing was deleted" in (err := capsys.readouterr().err) and "make eve-detach and make down delete neither" in err
    assert world.deletions() == [] and "eth4" in world.leaf and state()["state"] == "ambiguous"


@pytest.mark.parametrize(("move", "settle"), MOVES.values(), ids=MOVES.keys())
def test_make_down_keeps_an_unproven_pair_and_the_lab_until_it_is_settled(world, capsys, move, settle):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    move(world)
    assert down() == 1
    assert "nothing was deleted" in (err := capsys.readouterr().err) and "make eve-detach and make down delete neither" in err
    assert world.deletions() == [] and world.clab_calls("destroy") == [] and "vr1" in world.host_links and "eth4" in world.leaf
    assert (lifecycle(), state()["state"]) == ("up", "ambiguous")
    assert down() == 1 and world.clab_calls("destroy") == []
    settle(world)
    assert down() == 0
    assert (lifecycle(), state()["state"]) == ("down", "detached") and "vr1" not in world.host_links and not world.containers


@pytest.mark.parametrize("move", [
    lambda world: world.leaf["eth4"].update(ifindex=77) or world.host_links["vr1"].update(link_index=77),
    lambda world: lab.write_json(lab.ARTIFACTS / LAB / "r1" / "eve" / "state.json", {**state(), "container": "another-leaf2-id"}),
], ids=["replaced pair", "other leaf2 container"])
def test_check_refuses_a_pair_that_is_not_the_recorded_one(world, capsys, move):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    move(world)
    assert run("check", "--mac", VPCS) == 1
    assert "not the recorded pair" in (err := capsys.readouterr().err) and "make eve-detach and make down delete neither" in err
    assert [call[0] for call in world.verifier.calls] == ["baseline"] and "mac" not in state()


def test_a_binding_failure_keeps_the_pair_for_detach(world, capsys):
    path = deploy(world)
    world.fail = ["bridge", "vlan", "add"]
    assert run("attach", "--nic", NIC) == 1
    assert "created but not attached" in capsys.readouterr().err
    assert state()["state"] == "created" and state()["pair"] and verify() == 1
    (path / "leaf2" / "frr.conf").write_text("router bgp 1\n")
    assert run("detach") == 0
    assert len(world.deletions()) == 1 and world.verifier.calls[-1][::3] == ("detached", None)


def test_interrupted_creation_records_the_pair_before_exiting(world):
    deploy(world)
    world.during_create = lambda: signal.raise_signal(signal.SIGINT)
    assert run("attach", "--nic", NIC) == 130
    assert state()["state"] == "created" and state()["pair"] and world.sysctl == {}
    assert "master" not in world.leaf["eth4"]
    assert run("detach") == 0 and "eth4" not in world.leaf


def test_a_failed_check_keeps_its_address_for_the_detach(world, capsys):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    world.verifier.fail.add("attached")
    assert run("check", "--mac", VPCS) == 1
    assert "eve-check failed for 00:50:79:66:68:00" in capsys.readouterr().err
    assert (state()["state"], state()["mac"], state()["check"]["passed"]) == ("attached", VPCS, False)
    assert verify() == 1
    assert run("detach") == 0
    assert world.verifier.calls[-1][::3] == ("detached", VPCS)


@pytest.mark.parametrize("mac", [HOSTA, "00:50:79:aa:bb:cc", "02:00:00:00:00:29", "02:00:00:00:01:02"],
                         ids=["hosta", "baseline", "eth4", "leaf1"])
def test_check_never_records_a_lab_or_baseline_mac(world, capsys, mac):
    deploy(world)
    world.verifier.macs = ["00:50:79:aa:bb:cc"]
    assert run("attach", "--nic", NIC) == 0
    assert run("check", "--mac", mac.upper()) == 1
    assert "belongs to the lab or was present at baseline" in capsys.readouterr().err
    assert "mac" not in state() and [call[0] for call in world.verifier.calls] == ["baseline"]
    assert run("detach") == 0
    assert world.verifier.calls[-1][::3] == ("detached", None)


@pytest.mark.parametrize("fault", ["missing manifest", "missing cycle", "moved directory", "null state", "invalid NIC"])
def test_a_damaged_open_attachment_cannot_authorize_destruction(world, capsys, fault):
    path = deploy(world)
    assert run("attach", "--nic", NIC) == 0
    if fault == "missing manifest":
        (path / "manifest.json").unlink()
    else:
        record = state()
        if fault == "missing cycle":
            del record["cycle"]
        elif fault == "moved directory":
            (path / "eve" / record["cycle"]).rename(path / "archived")
        elif fault == "invalid NIC":
            record["nic"] = None
        else:
            record = None
        lab.write_json(path / "eve" / "state.json", record)
    assert down() == 1 and lifecycle() != "down"
    if fault == "missing manifest":
        assert "restore the manifest" in capsys.readouterr().err
    assert not world.deletions() and not world.clab_calls("destroy") and "vr1" in world.host_links


def test_down_refuses_a_replaced_leaf_with_an_unrecorded_eth4_even_if_the_host_port_is_absent(world):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    replace, _ = MOVES["replaced leaf2 container"]
    replace(world)
    world.host_links.pop("vr1")
    assert down() == 1 and state()["state"] == "ambiguous"
    assert not world.deletions() and not world.clab_calls("destroy")
    assert "eth4" in world.leaf


def test_make_down_removes_the_proven_pair_while_leaf2_is_alive(world, capsys):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    assert run("check", "--mac", VPCS) == 0
    assert down() == 0
    delete = ["docker", "exec", "clab-efl-e3-r1-leaf2", "ip", "link", "del", "dev", "eth4"]
    assert world.deletions() == [delete] and world.calls.index(delete) < world.calls.index(world.clab_calls("destroy")[0])
    assert (lifecycle(), state()["state"]) == ("down", "detached") and "vr1" not in world.host_links and not world.containers
    assert [call[0] for call in world.verifier.calls] == ["baseline", "attached"]
    capsys.readouterr()
    assert down() == 0 and "already down" in capsys.readouterr().out
    assert run("detach") == 0 and "nothing to remove" in capsys.readouterr().out
    assert len(world.clab_calls("destroy")) == 1 and len(world.deletions()) == 1


AFTER_DESTROY = {
    "host port left": (lambda world, port: world.host_links.update(vr1=port), lambda world: world.host_links.pop("vr1")),
    "host unreadable": (lambda world, port: world.blank.add(HOST_LINKS), lambda world: world.blank.clear()),
}


@pytest.mark.parametrize("rows", [[{}], [{"ifname": "lo"}, {"ifname": "lo"}]])
def test_down_requires_unambiguous_host_link_names_after_destroy(world, rows):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    world.blank_text = json.dumps(rows)
    world.after_destroy = lambda: world.blank.add(HOST_LINKS)
    assert down() == 1 and lifecycle() == "failed" and state()["state"] == "ambiguous"
    assert down() == 1 and len(world.deletions()) == 1
    world.blank.clear()
    assert down() == 0 and lifecycle() == "down"


@pytest.mark.parametrize(("leave", "clear"), AFTER_DESTROY.values(), ids=AFTER_DESTROY.keys())
def test_make_down_is_not_recorded_while_the_host_port_may_remain_after_destroy(world, capsys, leave, clear):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    port = dict(world.host_links["vr1"])
    world.after_destroy = lambda: leave(world, port)
    assert down() == 1
    assert "make down LAB=03-evpn-l2 RUN_ID=r1" in capsys.readouterr().err
    assert len(world.clab_calls("destroy")) == 1 and not world.containers and len(world.deletions()) == 1
    assert lifecycle() == "failed" and state()["state"] not in lab.EVE_CLEAN
    world.after_destroy = None
    assert down() == 1 and lifecycle() == "failed" and len(world.deletions()) == 1
    clear(world)
    assert down() == 0
    assert (lifecycle(), state()["state"]) == ("down", "detached") and len(world.clab_calls("destroy")) == 1


@pytest.mark.parametrize("kept", [False, True], ids=["pair gone with leaf2", "host port left"])
def test_make_down_closes_the_record_of_a_vanished_leaf2_only_once_its_port_is_gone(world, capsys, kept):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    port = world.host_links["vr1"]
    world.containers.pop("clab-efl-e3-r1-leaf2")
    world.drop_pair()
    if kept:
        world.host_links["vr1"] = port
        assert down() == 1
        assert "nothing was deleted" in capsys.readouterr().err
        assert world.clab_calls("destroy") == [] and (lifecycle(), state()["state"]) == ("up", "ambiguous")
        world.host_links.pop("vr1")
    assert down() == 0
    assert world.deletions() == [] and len(world.clab_calls("destroy")) == 1 and not world.containers
    assert (lifecycle(), state()["state"]) == ("down", "detached")


@pytest.mark.parametrize("kept", [False, True], ids=["port gone", "port left"])
def test_make_down_rechecks_an_earlier_down_record_with_an_open_attachment(world, capsys, kept):
    path = deploy(world)
    assert run("attach", "--nic", NIC) == 0
    port = world.host_links["vr1"]
    world.containers.clear()
    world.drop_pair()
    lab.record(path, "down", detail="removed 7 containers")
    if kept:
        world.host_links["vr1"] = port
        assert down() == 1
        assert "nothing was deleted" in capsys.readouterr().err
        assert "vr1" in world.host_links and state()["state"] == "ambiguous"
        world.host_links.pop("vr1")
    assert down() == 0
    assert world.clab_calls("destroy") == [] and (lifecycle(), state()["state"]) == ("down", "detached")
    capsys.readouterr()
    assert down() == 0 and "already down" in capsys.readouterr().out


@pytest.mark.parametrize("attached", [False, True], ids=["never attached", "detached"])
def test_make_down_leaves_a_same_name_host_link_alone_without_an_open_attachment(world, attached):
    deploy(world)
    if attached:
        assert run("attach", "--nic", NIC) == 0 and run("detach") == 0
        assert verify() == 0 and lab.main(["collect", "--lab", LAB, "--run-id", "r1"]) == 0
    world.calls.clear()
    world.host_links["vr1"] = link(30, "vr1", "veth", eve.BRIDGE, link_index=9, link_netnsid=1)
    assert down() == 0
    assert lifecycle() == "down" and "vr1" in world.host_links and world.deletions() == []


def test_make_down_needs_the_bridge_lock_to_touch_an_open_attachment(world, capsys):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    fd = os.open(eve.SYSFS / eve.BRIDGE, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert down() == 1
        assert "another EVE command is using br-efl" in capsys.readouterr().err
    finally:
        os.close(fd)
    assert world.deletions() == [] and world.clab_calls("destroy") == [] and lifecycle() == "up"
    assert down() == 0 and lifecycle() == "down"


def test_detach_leaves_an_unrecorded_host_port_alone(world, capsys):
    deploy(world)
    assert run("detach") == 0
    world.host_links["vr1"] = link(30, "vr1", "veth", eve.BRIDGE, link_index=9, link_netnsid=1)
    assert run("detach") == 1
    assert "no EVE attachment of efl-e3-r1 is recorded; it was left alone" in capsys.readouterr().err
    assert world.deletions() == []


def test_other_labs_never_read_eve_state(world):
    path = deploy(world, lab_name="01-l3-clos")
    (path / "eve").mkdir()
    (path / "eve" / "state.json").write_text("not json")
    assert lab.main(["verify", "--lab", "01-l3-clos", "--run-id", "r1"]) == 0
    assert lab.main(["down", "--lab", "01-l3-clos", "--run-id", "r1"]) == 0


def test_eve_nic_may_keep_link_local_ipv6(world):
    deploy(world)
    world.knob(NIC, "0")
    world.addrs[NIC] = LINK_LOCAL
    world.routes["-6"].append({"dst": "fe80::/64", "dev": NIC})
    assert run("attach", "--nic", NIC) == 0


@pytest.mark.parametrize(("mode", "message"), [
    ("password", "`sudo -n sysctl -qw net.ipv6.conf.vr1.disable_ipv6=1` exited 1: sudo: a password is required"),
    ("missing", "`sudo -n sysctl -qw net.ipv6.conf.vr1.disable_ipv6=1` failed: [Errno 2]"),
    ("noop", "vr1 has IPv6 enabled (net.ipv6.conf.vr1.disable_ipv6=0)"),
])
def test_a_port_that_stays_ipv6_capable_is_never_bound_and_detach_needs_no_sudo(world, capsys, mode, message):
    deploy(world)
    world.sudo_mode = mode
    assert run("attach", "--nic", NIC) == 1
    err = capsys.readouterr().err
    assert message in err and "make eve-detach LAB=03-evpn-l2 RUN_ID=r1" in err
    assert world.sudo_calls() == [SUDO] and "master" not in world.leaf["eth4"]
    assert (state()["state"], state()["bound"]) == ("created", False) and verify() == 1
    assert run("detach") == 0
    assert world.sudo_calls() == [SUDO] and len(world.deletions()) == 1 and state()["state"] == "aborted"
    world.sudo_mode = "ok"
    assert run("attach", "--nic", NIC) == 0
    assert state()["state"] == "attached" and world.bound_silent


@pytest.mark.parametrize(("value", "message"), [
    (None, "unreadable: [Errno 2] No such file"),
    ("2", "net.ipv6.conf.vr1.disable_ipv6 is '2', not 0 or 1; nothing was written"),
    ("", "net.ipv6.conf.vr1.disable_ipv6 is '', not 0 or 1; nothing was written"),
], ids=["missing", "unexpected", "empty"])
def test_an_unconfirmed_port_setting_never_reaches_sudo(world, capsys, value, message):
    deploy(world)
    world.port_ipv6 = value
    assert run("attach", "--nic", NIC) == 1
    assert message in capsys.readouterr().err
    assert world.sudo_calls() == [] and "master" not in world.leaf["eth4"] and state()["bound"] is False
    assert run("detach") == 0 and state()["state"] == "aborted"


def test_an_already_silent_port_needs_no_sudo(world):
    deploy(world)
    world.port_ipv6 = "1"
    assert run("attach", "--nic", NIC) == 0
    assert world.sudo_calls() == [] and world.bound_silent


@pytest.mark.parametrize("move", [
    lambda world, state: world.host_links["vr1"].update(master="br-other"),
    lambda world, state: world.leaf["eth4"].update(ifindex=77) or world.host_links["vr1"].update(link_index=77),
    lambda world, state: state.update(container="another-leaf2-id"),
], ids=["moved host master", "replaced pair", "other leaf2 container"])
def test_ownership_is_proven_again_before_the_sudo_write(world, monkeypatch, move):
    deploy(world)
    settle = eve.settle
    monkeypatch.setattr(eve, "settle", lambda run, state, *rest: settle(run, state, *rest) or move(world, state))
    assert run("attach", "--nic", NIC) == 1
    assert world.sudo_calls() == [] and "master" not in world.leaf.get("eth4", {})
    assert state()["state"] == "created" and state()["bound"] is False


@pytest.mark.parametrize("enable", [lambda world: world.knob("vr1", "0"), lambda world: world.knob(eve.BRIDGE, "0"),
                                    lambda world: world.addrs.update(vr1=LINK_LOCAL)], ids=["port", "bridge", "port address"])
def test_check_fails_closed_when_ipv6_returns(world, capsys, enable):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    enable(world)
    assert run("check", "--mac", VPCS) == 1
    assert "not as attached" in capsys.readouterr().err
    assert [call[0] for call in world.verifier.calls] == ["baseline"] and "mac" not in state()


DRIFT = {
    "tagged eth4": (lambda w: w.vlans.update(eth4=[{"vlan": 10, "flags": ["PVID"]}]), "leaf2 eth4 VLANs are"),
    "eth4 address": (lambda w: w.leaf_addrs.update(eth4=LINK_LOCAL), "leaf2 eth4 must have no addresses"),
    "host port down": (lambda w: w.host_links["vr1"].update(flags=["BROADCAST"]), "host port vr1 must be up with MTU 1500"),
    "host port MTU": (lambda w: w.host_links["vr1"].update(mtu=9000), "host port vr1 must be up with MTU 1500"),
    "eth4 down": (lambda w: w.leaf["eth4"].update(operstate="DOWN"), "leaf2 eth4 must be UP with MTU 1500"),
    "eth4 MTU": (lambda w: w.leaf["eth4"].update(mtu=9000), "leaf2 eth4 must be UP with MTU 1500"),
    "eth4 off br0": (lambda w: w.leaf["eth4"].pop("master"), "leaf2 br0 ports are ['eth3', 'vx0']"),
    "extra br0 port": (lambda w: w.leaf.update(eth9=link(19, "eth9", master="br0")), "leaf2 br0 ports are ['eth3', 'eth4', 'eth9', 'vx0']"),
}


@pytest.mark.parametrize(("change", "message"), DRIFT.values(), ids=DRIFT.keys())
def test_check_refuses_a_drifted_link_that_detach_still_removes(world, capsys, change, message):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    change(world)
    assert run("check", "--mac", VPCS) == 1
    assert message in (err := capsys.readouterr().err) and "inspect it, then run make eve-detach LAB=03-evpn-l2 RUN_ID=r1" in err
    assert [call[0] for call in world.verifier.calls] == ["baseline"]
    assert run("detach") == 0 and "eth4" not in world.leaf


def test_a_passed_check_keeps_its_mac(world, capsys):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    assert run("check", "--mac", VPCS) == 0
    assert run("check", "--mac", "00:50:79:66:68:01") == 1
    assert "already passed eve-check with 00:50:79:66:68:00" in capsys.readouterr().err
    assert state()["mac"] == VPCS and [call[0] for call in world.verifier.calls] == ["baseline", "attached"]


@pytest.mark.parametrize("remove", [lambda: run("detach"), down], ids=["detach", "down"])
def test_a_pair_that_survives_deletion_can_be_removed_again(world, capsys, remove):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    world.sticky = True
    assert remove() == 1
    assert "still present after deletion" in (err := capsys.readouterr().err) and "then run make eve-detach" in err
    assert state()["state"] == "ambiguous" and verify() == 1 and world.clab_calls("destroy") == []
    world.sticky = False
    assert remove() == 0 and state()["state"] == "detached" and len(world.deletions()) == 2


MALFORMED = {
    "missing indexes": lambda port, eth4: [row.pop(key) for row in (port, eth4) for key in ("ifindex", "link_index")],
    "boolean indexes": lambda port, eth4: [row.update(ifindex=True, link_index=True) for row in (port, eth4)],
    "zero indexes": lambda port, eth4: port.update(ifindex=0, link_index=0) or eth4.update(ifindex=0, link_index=0),
    "missing address": lambda port, eth4: port.pop("address"),
    "multicast address": lambda port, eth4: eth4.update(address="01:00:5e:00:00:01"),
    "zero address": lambda port, eth4: port.update(address="00:00:00:00:00:00"),
    "unknown peer namespace": lambda port, eth4: port.update(link_netnsid=-1),
    "boolean peer namespace": lambda port, eth4: eth4.update(link_netnsid=False),
    "missing peer namespace": lambda port, eth4: eth4.pop("link_netnsid"),
}


@pytest.mark.parametrize("malform", MALFORMED.values(), ids=MALFORMED.keys())
def test_attach_never_records_or_silences_a_malformed_pair(world, capsys, malform):
    deploy(world)
    world.identity = malform
    assert run("attach", "--nic", NIC) == 1
    assert "could not prove" in capsys.readouterr().err
    assert state()["state"] == "ambiguous" and not state().get("pair")
    assert world.sudo_calls() == [] and "master" not in world.leaf["eth4"]
    assert run("detach") == 1 and world.deletions() == []


@pytest.mark.parametrize("malform", [MALFORMED[name] for name in ("missing indexes", "boolean indexes", "missing address")],
                         ids=["missing indexes", "boolean indexes", "missing address"])
def test_detach_refuses_a_malformed_pair_even_when_it_was_recorded(world, capsys, malform):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    malform(world.host_links["vr1"], world.leaf["eth4"])
    recorded = {side: {key: row.get(key) for key in eve.IDENTITY} for side, row in (("host", world.host_links["vr1"]), ("leaf", world.leaf["eth4"]))}
    lab.write_json(lab.ARTIFACTS / LAB / "r1" / "eve" / "state.json", {**state(), "pair": recorded})
    assert run("detach") == 1
    assert "nothing was deleted" in capsys.readouterr().err
    assert world.deletions() == [] and state()["state"] == "ambiguous"


def test_equal_indexes_in_two_namespaces_still_form_a_pair(world):
    deploy(world)
    world.identity = lambda port, eth4: port.update(ifindex=41, link_index=41, link_netnsid=0) or eth4.update(ifindex=41, link_index=41, link_netnsid=0)
    assert run("attach", "--nic", NIC) == 0
    assert state()["pair"]["host"]["ifindex"] == state()["pair"]["leaf"]["ifindex"] == 41
    assert run("detach") == 0 and len(world.deletions()) == 1


HOST_LINKS, LEAF_LINKS = ("ip", "-j", "link", "show"), ("ip", "-d", "-j", "link", "show")


@pytest.mark.parametrize("text", ["", "[]\n"], ids=["blank", "empty list"])
@pytest.mark.parametrize("blank", [{HOST_LINKS, LEAF_LINKS}, {HOST_LINKS}, {LEAF_LINKS}], ids=["both", "host", "leaf2"])
def test_detach_never_reads_an_empty_listing_as_a_removed_link(world, capsys, blank, text):
    deploy(world)
    assert run("attach", "--nic", NIC) == 0
    world.blank, world.blank_text = blank, text
    assert run("detach") == 1
    assert "not a JSON list of interfaces" in capsys.readouterr().err
    assert state()["state"] == "attached" and world.deletions() == [] and world.verifier.calls[-1][0] == "baseline"


def test_blank_listings_after_create_are_not_read_as_nothing_created(world, capsys):
    deploy(world)
    world.during_create = lambda: world.blank.update({HOST_LINKS, LEAF_LINKS})
    assert run("attach", "--nic", NIC) == 1
    assert "could not observe" in capsys.readouterr().err
    assert state()["state"] == "ambiguous" and world.sudo_calls() == []


@pytest.mark.parametrize("command", [("ip", "-d", "-j", "link", "show", "dev", "br-efl"), ("ip", "-j", "addr", "show", "dev", "br-efl")],
                         ids=["bridge details", "bridge addresses"])
def test_a_blank_bridge_read_refuses_attach(world, capsys, command):
    deploy(world)
    world.blank = {command}
    assert run("attach", "--nic", NIC) == 1
    assert "br-efl` on the host printed '', not a JSON list of interfaces" in capsys.readouterr().err
    assert world.clab_calls("tools") == []


@pytest.mark.parametrize("command", [("ip", "-j", "addr", "show", "dev", "vr1"), ("ip", "-j", "addr", "show", "dev", "eth4"),
                                     ("ip", "-j", "addr", "show")], ids=["host port", "eth4", "leaf2 addresses"])
def test_a_blank_address_read_never_confirms_a_port_before_binding(world, command):
    deploy(world)
    world.during_create = lambda: world.blank.add(command)
    assert run("attach", "--nic", NIC) == 1
    assert "master" not in world.leaf["eth4"] and state()["bound"] is False


def test_route_dumps_accept_an_empty_list_but_not_blank_output(world, capsys):
    deploy(world)
    world.routes = {"-4": [], "-6": []}
    world.blank = {("ip", "-4", "-j", "route", "show", "table", "all")}
    assert run("attach", "--nic", NIC) == 1
    assert "route show table all` on the host printed '', not a JSON list of interfaces" in capsys.readouterr().err
    assert world.clab_calls("tools") == []
    world.blank = set()
    assert run("attach", "--nic", NIC) == 0
