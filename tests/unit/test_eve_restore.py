import hashlib
import json
import re
import subprocess

import pytest

from scripts import eve_plan, eve_restore

LAB = "03-evpn-l2"
LAB_ID = "10a2d258-2039-4d1b-94c7-f81c7e2a56dc"
IMAGE_IDS = {"router": "sha256:" + "1" * 64, "host": "sha256:" + "f" * 64}
FRR_PS = ["/sbin/tini -- /usr/lib/frr/docker-start", "{docker-start} /bin/bash /usr/lib/frr/docker-start",
          "/usr/lib/frr/watchfrr mgmtd zebra bgpd staticd", "/usr/lib/frr/mgmtd -d -F traditional -A 127.0.0.1",
          "/usr/lib/frr/zebra -d -F traditional -A 127.0.0.1 -s 90000000", "/usr/lib/frr/bgpd -d -F traditional -A 127.0.0.1",
          "/usr/lib/frr/staticd -d -F traditional -A 127.0.0.1"]
FRESH_FRR = "Building configuration...\n\nCurrent configuration:\n!\nfrr version 10.7.1_git\nfrr defaults traditional\n!\nend\n"
MUTATING = ("sh", "tee", "vtysh -C", "vtysh -f", "vtysh -c write memory")


@pytest.fixture(scope="module")
def rendered():
    return {profile: eve_plan.plan(LAB, profile) for profile in eve_plan.PROFILES}


@pytest.fixture
def plan_dir(tmp_path, monkeypatch, rendered):
    monkeypatch.setattr(eve_plan, "OUT", tmp_path / "build" / "eve")

    def write(profile):
        out = eve_plan.OUT / LAB / profile
        eve_plan.write(rendered[profile], out)
        (out / "restore.py").write_text("")
        (out / "host").mkdir()
        (out / "host" / "Dockerfile").write_text('FROM evpn-fabric-lab/host:0.15-1\nCMD ["/bin/sleep", "infinity"]\n')
        monkeypatch.chdir(out)
        return out
    return write


def link(index, name, kind="veth", mac=None, **extra):
    row = {"ifindex": index, "ifname": name, "mtu": 1500, "address": mac or "00:00:00:00:00:00",
           "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"], **extra}
    if kind:
        row["linkinfo"] = {"info_kind": kind}
    return row


class Node:
    def __init__(self, name, eve_id, ports, configured):
        self.name, self.eve_id, self.role = name, eve_id, eve_restore.ROLES[name]
        self.id = hashlib.sha256(f"{LAB_ID}{name}".encode()).hexdigest()
        self.links = {"lo": link(1, "lo", None, mtu=65536)}
        for port in range(ports + 1):
            self.links[f"eth{port}"] = link(10 + port, f"eth{port}", mac=f"50:00:00:{eve_id:02x}:00:{port:02x}")
        self.addrs = {"lo": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]}
        self.vnis, self.files, self.ps = [], {}, list(FRR_PS) if self.role != "host" else ["/bin/sleep infinity"]
        self.proc = {"/proc/sys/net/ipv4/ip_forward": "1"} if self.role != "host" else {"/proc/sys/net/ipv6/conf/eth1/disable_ipv6": "1"}
        self.config = configured or FRESH_FRR
        self.inspect = {
            "Id": self.id, "Name": f"/{LAB_ID}-0-{eve_id}", "Image": IMAGE_IDS["host" if self.role == "host" else "router"],
            "State": {"Status": "running", "Running": True},
            "Config": {"Hostname": name, "Image": eve_restore.IMAGES["host" if self.role == "host" else "router"]},
            "HostConfig": {"Privileged": False, "NetworkMode": "none", "CapAdd": ["CAP_NET_ADMIN", "CAP_SYS_ADMIN"], "PidMode": "",
                           "IpcMode": "private", "UTSMode": "", "UsernsMode": ""},
        }
        self.hostname = name

    def apply(self, script):
        for line in script.splitlines()[2:]:
            words = line.split()
            if words[:3] == ["ip", "address", "add"]:
                address, prefix = words[3].split("/")
                self.addrs.setdefault(words[5], []).append({"family": "inet", "local": address, "prefixlen": int(prefix)})
            elif words[:3] == ["ip", "link", "add"]:
                row = link(100 + len(self.links), words[3], words[5], mac="02:aa:bb:cc:dd:ee")
                if words[5] == "vxlan":
                    row["linkinfo"]["info_data"] = {"local": words[7]}
                self.links[words[3]] = row
            elif words[:3] == ["ip", "link", "set"]:
                rest = words[4:] if words[3] == "dev" else words[3:]
                row, options = self.links[rest[0]], rest[1:]
                while options:
                    option = options.pop(0)
                    if option in ("up", "down"):
                        continue
                    value = options.pop(0)
                    row[{"mtu": "mtu", "master": "master", "address": "address"}[option]] = int(value) if option == "mtu" else value
            elif words[:3] == ["bridge", "vni", "add"]:
                self.vnis.append({"ifname": words[4], "vnis": [{"vni": int(words[6])}]})


class FakeEve:
    def __init__(self, profile, mode="full", extra=()):
        plan = json.loads((eve_plan.OUT / LAB / profile / "manifest.json").read_text())
        ports = {name: 0 for name in plan["nodes"]}
        for row in plan["links"]:
            ports[row["a"]] += 1
            ports[row["b"]] += 1
        configs = {}
        if mode == "linux":
            for name in plan["nodes"]:
                path = eve_plan.OUT / LAB / profile / name / "frr.conf"
                configs[name] = path.read_text() if path.exists() else ""
        self.nodes = {name: Node(name, eve_id, ports[name], configs.get(name)) for name, eve_id in eve_restore.EVE_IDS[profile].items()}
        self.extra = list(extra)
        self.calls, self.fail, self.ignore_mtu, self.interrupt = [], {}, False, None
        self.images = [{"Id": IMAGE_IDS["router"], "RepoTags": [eve_restore.IMAGES["router"]], "Config": {"Cmd": ["/usr/lib/frr/docker-start"]}},
                       {"Id": IMAGE_IDS["host"], "RepoTags": [eve_restore.IMAGES["host"]], "Config": {"Cmd": ["/bin/sleep", "infinity"]}}]

    def by_eve_id(self, eve_id):
        return next(node for node in self.nodes.values() if node.eve_id == eve_id)

    def __call__(self, argv, data):
        assert argv[:3] == list(eve_restore.DOCKER) and isinstance(data, bytes)
        verb, rest = argv[3], argv[4:]
        if verb == "exec":
            interactive = rest[0] == "-i"
            target, *command = rest[1:] if interactive else rest
            node = next(node for node in self.nodes.values() if node.id == target)
            assert interactive == bool(data)
            self.calls.append((node.name, " ".join(command), data.decode()))
            if (node.name, " ".join(command)) == self.interrupt:
                raise KeyboardInterrupt
            failure = self.fail.get((node.name, " ".join(command)))
            return failure if failure else self.execute(node, command, data.decode())
        self.calls.append((None, " ".join([verb, *rest]), ""))
        if verb == "ps":
            names = [row["Name"].lstrip("/") for row in (node.inspect for node in self.nodes.values())]
            return 0, "\n".join([*names, *self.extra, "other-lab-0-1"]) + "\n", ""
        if verb == "image":
            return 0, json.dumps(self.images), ""
        rows = [node.inspect for node in self.nodes.values() if node.inspect["Name"].lstrip("/") in rest]
        return 0, json.dumps(rows), ""

    def execute(self, node, command, stdin):
        text = " ".join(command)
        if text == "hostname":
            return 0, node.hostname + "\n", ""
        if text == "ip -d -j link show":
            return 0, json.dumps(list(node.links.values())), ""
        if text == "ip -j addr show":
            return 0, json.dumps([{"ifname": name, "addr_info": node.addrs.get(name, [])} for name in node.links]), ""
        if command[0] == "cat":
            return 0, node.proc[command[1]] + "\n", ""
        if text == "ps -e -o args":
            return 0, "\n".join(["COMMAND", *node.ps]) + "\n", ""
        if text == "vtysh -c show running-config":
            return 0, node.config, ""
        if text == "sh -s":
            node.apply("\n".join(line for line in stdin.splitlines() if not (self.ignore_mtu and " mtu 1600" in line)))
            return 0, "", "+ ip link set lo up\n"
        if command[0] == "tee":
            node.files[command[1]] = stdin
            return 0, stdin, ""
        if text == f"vtysh -C -f {eve_restore.STAGED}":
            return 0, "", ""
        if text == f"vtysh -f {eve_restore.STAGED}":
            node.config = node.files[eve_restore.STAGED]
            return 0, "[143|mgmtd] sending configuration\n[150|bgpd] done\n", ""
        if text == "vtysh -c write memory":
            return 0, "Configuration saved to /etc/frr/zebra.conf\nConfiguration saved to /etc/frr/bgpd.conf\n", ""
        if text == "bridge -j vni show":
            return 0, json.dumps(node.vnis), ""
        raise AssertionError(f"unexpected command {command}")

    def mutations(self):
        return [call for call in self.calls if call[1].startswith(MUTATING)]


def run(eve, *args, mode="full"):
    return eve_restore.main(["--lab-id", LAB_ID, "--mode", mode, *args], run=eve)


def expected_state(profile):
    manifest = json.loads((eve_plan.OUT / LAB / profile / "manifest.json").read_text())
    state = {name: {"addresses": set(), "mtu": {}} for name in manifest["nodes"]}
    for name, spec in manifest["nodes"].items():
        for ip in (spec.get("router_id"), spec.get("vtep")):
            if ip:
                state[name]["addresses"].add(f"lo {ip}/32")
    for row in manifest["links"]:
        for side in ("a", "b"):
            name, port = row[side], row[f"{side}_if"]
            state[name]["mtu"][port] = row["mtu"]
            if row[f"{side}_ip"]:
                state[name]["addresses"].add(f"{port} {row[f'{side}_ip']}/31")
            elif manifest["nodes"][name]["role"] == "host":
                state[name]["addresses"].add(f"{port} {manifest['nodes'][name]['ip']}/24")
    return manifest, state


def addresses(node):
    return {f"{name} {a['local']}/{a['prefixlen']}" for name, rows in node.addrs.items() for a in rows} - {"lo 127.0.0.1/8"}


@pytest.mark.parametrize("profile", ["base", "leaf3"])
def test_full_restore_brings_every_node_to_its_plan_in_a_checked_order(plan_dir, capsys, profile):
    directory = plan_dir(profile)
    eve = FakeEve(profile)
    assert run(eve) == 0
    manifest, state = expected_state(profile)
    for name, node in eve.nodes.items():
        assert addresses(node) == state[name]["addresses"]
        assert {port: node.links[port]["mtu"] for port in state[name]["mtu"]} == state[name]["mtu"]
        if node.role == "host":
            assert node.links["eth1"]["address"] == manifest["nodes"][name]["mac"]
            assert node.config == FRESH_FRR
        else:
            assert node.config == (directory / name / "frr.conf").read_text()
        if node.role == "leaf":
            assert node.links["vx0"]["master"] == "br0" and node.vnis == [{"ifname": "vx0", "vnis": [{"vni": 10010}]}]
    first = eve.calls.index(eve.mutations()[0])
    assert all(call[1].startswith(("ps", "image", "inspect", "hostname", "ip ", "cat", "vtysh -c show")) for call in eve.calls[:first])
    routers = [name for name in eve.nodes if eve.nodes[name].role != "host"]
    sequence = [(name, command) for name, command, _ in eve.mutations()]
    stage = [(name, command) for name in routers for command in ("tee /tmp/efl-frr.conf", "vtysh -C -f /tmp/efl-frr.conf")]
    linux = [(name, "sh -s") for name in eve.nodes]
    frr = [(name, command) for name in routers for command in ("vtysh -f /tmp/efl-frr.conf", "vtysh -c write memory")]
    assert sequence == stage + linux + frr
    assert [eve.nodes[name].eve_id for name in eve.nodes] == list(range(1, len(eve.nodes) + 1))
    assert "this checked node state only" in capsys.readouterr().out


def test_leaf3_scripts_keep_the_official_linux_lines_and_set_both_mtu_ends(plan_dir):
    directory = plan_dir("leaf3")
    eve = FakeEve("leaf3")
    assert run(eve) == 0
    sent = {name: data for name, command, data in eve.calls if command == "sh -s"}
    bootstrap = (directory / "spine1" / "bootstrap.sh").read_text().splitlines()
    assert sent["spine1"].splitlines() == [*bootstrap[:2], *bootstrap[3:-4], *(f"ip link set dev eth{i} mtu 1600" for i in (1, 2, 3))]
    assert sent["leaf3"].splitlines()[-2:] == ["ip link set dev eth1 mtu 1600", "ip link set dev eth2 mtu 1600"]
    assert eve.nodes["spine2"].links["eth3"]["mtu"] == eve.nodes["leaf3"].links["eth2"]["mtu"] == 1600
    assert sent["hostb"].splitlines() == ["#!/bin/sh", "set -eux", "ip link set eth1 down", "ip link set eth1 address 02:00:00:00:10:12",
                                          "ip address add 192.168.10.12/24 dev eth1", "ip link set eth1 up"]
    for data in sent.values():
        assert not [line for line in data.splitlines() if line.startswith(("sysctl", "cp ", "chown", "vtysh", "/usr/lib/frr"))]
    assert {name: eve.nodes[name].eve_id for name in ("leaf3", "hosta", "hostb")} == {"leaf3": 5, "hosta": 6, "hostb": 7}
    assert eve.nodes["leaf3"].links["vx0"]["linkinfo"]["info_data"] == {"local": "10.254.0.14"}


@pytest.mark.parametrize("profile", ["base", "leaf3"])
def test_linux_restore_reapplies_the_network_and_never_writes_frr(plan_dir, profile):
    plan_dir(profile)
    eve = FakeEve(profile, mode="linux")
    before = {name: node.config for name, node in eve.nodes.items()}
    assert run(eve, mode="linux") == 0
    assert [(name, command) for name, command, _ in eve.mutations()] == [(name, "sh -s") for name in eve.nodes]
    assert {name: node.config for name, node in eve.nodes.items()} == before
    assert all(addresses(node) for node in eve.nodes.values())


def as_frr_prints(text):
    lines = re.sub(r"seq (\d+) ", lambda match: f"seq {int(match[1]) + 1} ", text).splitlines()
    networks = [index for index, line in enumerate(lines) if line.startswith("  network ")]
    for index, line in zip(networks, sorted(lines[index] for index in networks)):
        lines[index] = line
    return "\n".join(["Building configuration...", "", "Current configuration:", "!", "frr version 10.7.1_git", *lines, "end", ""])


@pytest.mark.parametrize("profile", ["base", "leaf3"])
def test_linux_accepts_the_saved_plan_as_frr_prints_it(plan_dir, profile):
    plan_dir(profile)
    eve = FakeEve(profile, mode="linux")
    for node in eve.nodes.values():
        if node.role != "host":
            node.config = as_frr_prints(node.config)
    assert "seq 11 permit" in eve.nodes["spine1"].config
    assert run(eve, mode="linux") == 0
    assert [(name, command) for name, command, _ in eve.mutations()] == [(name, "sh -s") for name in eve.nodes]


EVPN_AF = " address-family l2vpn evpn\n"
SAVED_DRIFT = {
    "import RT": ("leaf1", "route-target import 65530:10010", "route-target import 65530:10999",
                  ["in `router bgp 65101 > address-family l2vpn evpn > vni 10010` expected ['route-target import 65530:10010'], "
                   "found ['route-target import 65530:10999']"]),
    "export RT outside the VNI": ("leaf1", "   route-target export 65530:10010\n  exit-vni\n",
                                  "  exit-vni\n  route-target export 65530:10010\n",
                                  ["in `router bgp 65101 > address-family l2vpn evpn` expected none, found "
                                   "['route-target export 65530:10010']",
                                   "in `router bgp 65101 > address-family l2vpn evpn > vni 10010` expected "
                                   "['route-target export 65530:10010'], found none"]),
    "RD": ("leaf2", "rd 10.255.0.12:10010", "rd 10.255.0.99:10010",
           ["in `router bgp 65102 > address-family l2vpn evpn > vni 10010` expected ['rd 10.255.0.12:10010'], "
            "found ['rd 10.255.0.99:10010']"]),
    "advertise-all-vni": ("leaf2", "  advertise-all-vni\n", "",
                          ["in `router bgp 65102 > address-family l2vpn evpn` expected ['advertise-all-vni'], found none"]),
    "extra VNI": ("leaf1", "  exit-vni\n", "  exit-vni\n  vni 10999\n   route-target import 65530:10999\n  exit-vni\n",
                  ["in `router bgp 65101 > address-family l2vpn evpn` expected none, found ['vni 10999']",
                   "in `router bgp 65101 > address-family l2vpn evpn > vni 10999` expected none, found "
                   "['route-target import 65530:10999']"]),
    "RR client": ("spine2", "  neighbor 10.255.0.12 route-reflector-client\n", "",
                  ["in `router bgp 65000 > address-family l2vpn evpn` expected ['neighbor 10.255.0.12 route-reflector-client'], "
                   "found none"]),
    "EVPN activation": ("leaf1", "  neighbor 10.255.0.2 activate\n", "",
                        ["in `router bgp 65101 > address-family l2vpn evpn` expected ['neighbor 10.255.0.2 activate'], found none"]),
    "underlay peer in EVPN": ("leaf2", "  advertise-all-vni\n", "  advertise-all-vni\n  neighbor 10.0.0.4 activate\n",
                              ["in `router bgp 65102 > address-family l2vpn evpn` expected none, found "
                               "['neighbor 10.0.0.4 activate']"]),
    "spine with a leaf role": ("spine1", EVPN_AF, EVPN_AF + "  advertise-all-vni\n",
                               ["in `router bgp 65000 > address-family l2vpn evpn` expected none, found ['advertise-all-vni']"]),
    "neighbor AS": ("spine1", "neighbor 10.0.0.1 remote-as 65101", "neighbor 10.0.0.1 remote-as 65102",
                    ["in `router bgp 65000` expected ['neighbor 10.0.0.1 remote-as 65101'], found "
                     "['neighbor 10.0.0.1 remote-as 65102']"]),
    "second instance": ("leaf1", "exit-address-family\nexit\n", "exit-address-family\nexit\nrouter bgp 65101 vrf other\nexit\n",
                        ["in `router bgp` expected none, found ['router bgp 65101 vrf other']"]),
    "extra permit": ("spine1", "seq 60 permit 10.254.0.12/32\n",
                     "seq 60 permit 10.254.0.12/32\nip prefix-list FABRIC-LOOPBACKS seq 70 permit 0.0.0.0/0 le 32\n",
                     ["in `ip prefix-list FABRIC-LOOPBACKS` expected none, found ['permit 0.0.0.0/0 le 32']"]),
    "local preference": ("leaf2", "set local-preference 175", "set local-preference 100",
                         ["in `route-map EVPN-OUT permit 10` expected ['set local-preference 175'], found "
                          "['set local-preference 100']"]),
}


@pytest.mark.parametrize("case", SAVED_DRIFT)
def test_linux_refuses_saved_frr_that_drifted_from_the_plan_before_any_change(plan_dir, capsys, case):
    plan_dir("base")
    eve = FakeEve("base", mode="linux")
    name, old, new, messages = SAVED_DRIFT[case]
    node = eve.nodes[name]
    assert node.config.count(old) == 1
    node.config = as_frr_prints(node.config.replace(old, new))
    assert run(eve, mode="linux") == 1
    assert eve.mutations() == []
    error = capsys.readouterr().err
    assert f"{name} FRR does not match {name}/frr.conf: " in error and "--mode linux needs the configuration" in error
    assert all(message in error for message in messages) and "No node's network or FRR state was changed." in error


def test_full_refuses_frr_that_does_not_hold_the_plan_after_it_is_applied(plan_dir, capsys):
    plan_dir("base")
    eve = FakeEve("base")
    original = eve.execute

    def execute(node, command, stdin):
        result = original(node, command, stdin)
        if node.name == "leaf2" and command[:2] == ["vtysh", "-f"]:
            node.config = node.config.replace("  advertise-all-vni\n", "")
        return result
    eve.execute = execute
    assert run(eve) == 1
    error = capsys.readouterr().err
    assert "after vtysh -f, leaf2 FRR does not match leaf2/frr.conf: in `router bgp 65102 > address-family l2vpn evpn` " \
           "expected ['advertise-all-vni'], found none" in error
    assert "FRR configuration was sent to spine1, spine2, leaf1, leaf2" in error


def wrong(attribute, value):
    def change(node):
        target, *path = attribute.split(".")
        holder = getattr(node, target)
        for key in path[:-1]:
            holder = holder[key]
        holder[path[-1]] = value
    return change


LATE_FAULTS = {
    "address": lambda node: node.addrs.setdefault("eth1", []).append({"family": "inet", "local": "192.168.10.12", "prefixlen": 24}),
    "bridge": lambda node: node.links.update(br0=link(50, "br0", "bridge")),
    "mtu": wrong("links.eth1.mtu", 1600),
    "extra port": lambda node: node.links.update(eth2=link(60, "eth2")),
    "missing port": lambda node: node.links.pop("eth1"),
    "hostname": lambda node: setattr(node, "hostname", "hosta"),
    "config hostname": wrong("inspect.Config.Hostname", "hosta"),
    "image tag": wrong("inspect.Config.Image", "evpn-fabric-lab/host:0.15-1"),
    "image id": wrong("inspect.Image", "sha256:" + "6" * 64),
    "privileged": wrong("inspect.HostConfig.Privileged", True),
    "network": wrong("inspect.HostConfig.NetworkMode", "bridge"),
    "caps": wrong("inspect.HostConfig.CapAdd", ["CAP_NET_ADMIN", "CAP_SYS_ADMIN", "CAP_SYS_MODULE"]),
    "pid": wrong("inspect.HostConfig.PidMode", "host"),
    "stopped": wrong("inspect.State", {"Status": "exited", "Running": False}),
    "short id": wrong("inspect.Id", "0123456789ab"),
    "readback": wrong("proc./proc/sys/net/ipv6/conf/eth1/disable_ipv6", "0"),
}


@pytest.mark.parametrize("mode", ["full", "linux"])
@pytest.mark.parametrize("fault", LATE_FAULTS)
def test_a_wrong_or_dirty_last_node_is_refused_before_any_change(plan_dir, capsys, fault, mode):
    plan_dir("leaf3")
    eve = FakeEve("leaf3", mode=mode)
    LATE_FAULTS[fault](eve.nodes["hostb"])
    assert run(eve, mode=mode) == 1
    assert eve.mutations() == []
    error = capsys.readouterr().err
    assert "hostb" in error and "No node's network or FRR state was changed." in error


ROUTER_FAULTS = {
    "second bgpd": (lambda node: node.ps.append("/usr/lib/frr/bgpd -d -F traditional -A 127.0.0.1"), "not exactly one of each"),
    "no zebra": (lambda node: node.ps.remove("/usr/lib/frr/zebra -d -F traditional -A 127.0.0.1 -s 90000000"), "not exactly one"),
    "ip_forward": (wrong("proc./proc/sys/net/ipv4/ip_forward", "0"), "must already read 1"),
    "vx0": (lambda node: node.links.update(vx0=link(51, "vx0", "vxlan")), "not freshly started (vx0 exists)"),
    "loopback": (lambda node: node.addrs["lo"].append({"family": "inet", "local": "10.255.0.14", "prefixlen": 32}), "lo 10.255.0.14/32"),
}


@pytest.mark.parametrize("fault", ROUTER_FAULTS)
def test_a_late_router_with_a_bad_daemon_set_or_state_is_refused_before_any_change(plan_dir, capsys, fault):
    plan_dir("leaf3")
    eve = FakeEve("leaf3")
    change, message = ROUTER_FAULTS[fault]
    change(eve.nodes["leaf3"])
    assert run(eve) == 1
    assert eve.mutations() == []
    assert message in capsys.readouterr().err


@pytest.mark.parametrize(("profile", "extra", "drop", "message"), [
    ("base", [f"{LAB_ID}-0-7"], None, "needs exactly"),
    ("leaf3", [], "hostb", "needs exactly"),
    ("base", [f"{LAB_ID}-1-1"], None, None),
])
def test_the_lab_must_hold_exactly_the_profile_containers_in_pod_0(plan_dir, capsys, profile, extra, drop, message):
    plan_dir(profile)
    eve = FakeEve(profile, extra=extra)
    if drop:
        eve.nodes.pop(drop)
    assert run(eve) == (1 if message else 0)
    if message:
        assert message in capsys.readouterr().err and eve.mutations() == []


def test_a_base_plan_on_a_leaf3_lab_is_refused_by_its_ports(plan_dir, capsys):
    plan_dir("base")
    eve = FakeEve("base")
    eve.nodes["spine1"].links["eth3"] = link(13, "eth3")
    assert run(eve) == 1
    assert "check the lab ID and profile" in capsys.readouterr().err and eve.mutations() == []


@pytest.mark.parametrize(("mode", "setup", "message"), [
    ("full", "configured", "not a fresh import"),
    ("linux", "fresh", "spine1 FRR does not match spine1/frr.conf: in `router bgp` expected ['router bgp 65000'], found none"),
    ("linux", "base", "in `router bgp 65000` expected ['neighbor 10.0.0.13 remote-as 65104', "),
])
def test_the_mode_must_match_the_running_frr(plan_dir, rendered, capsys, mode, setup, message):
    plan_dir("leaf3")
    eve = FakeEve("leaf3", mode="linux" if setup == "configured" else "full")
    if setup == "base":
        for name, node in eve.nodes.items():
            node.config = rendered["base"].get(f"{name}/frr.conf", rendered["leaf3"].get(f"{name}/frr.conf", FRESH_FRR))
    assert run(eve, mode=mode) == 1
    assert message in capsys.readouterr().err and eve.mutations() == []


def test_frr_validation_failure_stops_before_any_network_or_frr_change(plan_dir, capsys):
    plan_dir("leaf3")
    eve = FakeEve("leaf3")
    eve.fail[("leaf3", f"vtysh -C -f {eve_restore.STAGED}")] = (1, "", "line 12: % Unknown command[4]: bogus\n")
    assert run(eve) == 1
    commands = [command for _, command, _ in eve.mutations()]
    assert "sh -s" not in commands and f"vtysh -f {eve_restore.STAGED}" not in commands
    error = capsys.readouterr().err
    assert "line 12: % Unknown command" in error and "No node's network or FRR state was changed." in error


def test_a_vtysh_error_line_fails_even_with_exit_zero(plan_dir, capsys):
    plan_dir("base")
    eve = FakeEve("base")
    eve.fail[("spine2", f"vtysh -C -f {eve_restore.STAGED}")] = (0, "", "line 3: Warning[4]: bad\n")
    assert run(eve) == 1
    assert "line 3: Warning" in capsys.readouterr().err
    assert "sh -s" not in [command for _, command, _ in eve.mutations()]


def test_a_failed_linux_part_stops_there_and_names_the_nodes_to_restart(plan_dir, capsys):
    plan_dir("base")
    eve = FakeEve("base", mode="linux")
    eve.fail[("leaf1", "sh -s")] = (2, "", "+ ip address add 10.0.0.1/31 dev eth1\nRTNETLINK answers: File exists\n")
    assert run(eve, mode="linux") == 1
    assert [name for name, command, _ in eve.mutations()] == ["spine1", "spine2", "leaf1"]
    error = capsys.readouterr().err
    assert "File exists" in error and "changed on spine1, spine2, leaf1 only" in error and "stop and start" in error


def test_a_failed_postcondition_stops_before_the_next_node(plan_dir, capsys):
    plan_dir("leaf3")
    eve = FakeEve("leaf3")
    eve.ignore_mtu = True
    assert run(eve) == 1
    assert [name for name, command, _ in eve.mutations() if command == "sh -s"] == ["spine1"]
    error = capsys.readouterr().err
    assert "eth1 MTU 1500" in error and "eth3 MTU 1500" in error and "changed on spine1 only" in error


@pytest.mark.parametrize(("command", "result", "message"), [
    (f"vtysh -f {eve_restore.STAGED}", (1, "", "bgpd: connection refused\n"), "connection refused"),
    ("vtysh -c write memory", (0, "Warning: nothing written\n", ""), "did not report a saved configuration"),
])
def test_a_failed_frr_step_stops_and_asks_for_a_wipe(plan_dir, capsys, command, result, message):
    plan_dir("base")
    eve = FakeEve("base")
    eve.fail[("spine2", command)] = result
    assert run(eve) == 1
    frr = [(name, cmd) for name, cmd, _ in eve.mutations() if cmd.startswith(("vtysh -f", "vtysh -c write"))]
    assert frr[-1] == ("spine2", command) and {name for name, _ in frr} == {"spine1", "spine2"}
    error = capsys.readouterr().err
    assert message in error and "sent to spine1, spine2" in error and "wipe" not in error
    assert "Do not rerun on this lab" in error and "import a fresh copy of the verified ZIP into another folder" in error


def test_a_second_daemon_after_vtysh_f_is_reported(plan_dir, capsys):
    plan_dir("base")
    eve = FakeEve("base")
    original = eve.execute

    def execute(node, command, stdin):
        if node.name == "leaf2" and command[:2] == ["vtysh", "-f"]:
            node.ps.append("/usr/lib/frr/watchfrr mgmtd zebra bgpd staticd")
        return original(node, command, stdin)
    eve.execute = execute
    assert run(eve) == 1
    assert "leaf2 runs FRR daemons" in capsys.readouterr().err


def test_frr_is_read_once_per_router_after_it_is_applied(plan_dir):
    plan_dir("base")
    eve = FakeEve("base")
    assert run(eve) == 0
    after = eve.calls.index(("spine1", f"vtysh -f {eve_restore.STAGED}", ""))
    reads = [name for name, command, _ in eve.calls[after:] if command == "vtysh -c show running-config"]
    assert reads == ["spine1", "spine2", "leaf1", "leaf2"]


@pytest.mark.parametrize("change", [
    lambda eve: [image.pop("Id") for image in eve.images] + [node.inspect.pop("Image") for node in eve.nodes.values()],
    lambda eve: [image.update(Id="") for image in eve.images] + [node.inspect.update(Image="") for node in eve.nodes.values()],
    lambda eve: eve.images.pop(),
    lambda eve: eve.images[1]["Config"].update(Cmd=["sleep", "infinity"]),
])
def test_images_need_real_ids_and_the_host_command(plan_dir, capsys, change):
    plan_dir("base")
    eve = FakeEve("base")
    change(eve)
    assert run(eve) == 1
    assert "the local images must be" in capsys.readouterr().err and eve.mutations() == []


@pytest.mark.parametrize("rows", [[], [{"ifname": "lo", "addr_info": []}]])
def test_an_empty_address_listing_is_not_a_fresh_node(plan_dir, capsys, rows):
    plan_dir("base")
    eve = FakeEve("base")
    original = eve.execute

    def execute(node, command, stdin):
        if node.name == "hostb" and command == ["ip", "-j", "addr", "show"]:
            return 0, json.dumps(rows), ""
        return original(node, command, stdin)
    eve.execute = execute
    assert run(eve) == 1
    assert "hostb: `ip -j addr show` does not list every interface" in capsys.readouterr().err and eve.mutations() == []


@pytest.mark.parametrize(("node", "command", "result", "message"), [
    ("spine2", "tee /tmp/efl-frr.conf", (0, "frr defaults traditional\n", ""), "spine2: /tmp/efl-frr.conf does not hold"),
    ("leaf1", "vtysh -f /tmp/efl-frr.conf", (0, "", ""),
     "after vtysh -f, leaf1 FRR does not match leaf1/frr.conf: in `router bgp` expected ['router bgp 65101'], found none"),
    ("leaf2", "bridge -j vni show", (0, "[]", ""), "leaf2 does not match the plan after its Linux part: VNI 10010 missing on vx0"),
])
def test_staging_frr_and_vni_results_are_checked(plan_dir, capsys, node, command, result, message):
    plan_dir("base")
    eve = FakeEve("base")
    eve.fail[(node, command)] = result
    assert run(eve) == 1
    assert message in capsys.readouterr().err


@pytest.mark.parametrize(("profile", "mode", "where", "recovery"), [
    ("leaf3", "full", ("hostb", "ip -j addr show"), "No node's network or FRR state was changed."),
    ("leaf3", "full", ("leaf3", "vtysh -C -f /tmp/efl-frr.conf"), "No node's network or FRR state was changed."),
    ("base", "linux", ("leaf1", "sh -s"), "Network state was changed on spine1, spine2, leaf1 only."),
    ("base", "full", ("spine2", "vtysh -f /tmp/efl-frr.conf"), "FRR configuration was sent to spine1, spine2. Do not rerun on this lab"),
])
def test_an_interrupt_stops_at_once_with_the_recovery_for_what_may_have_changed(plan_dir, capsys, profile, mode, where, recovery):
    plan_dir(profile)
    eve = FakeEve(profile, mode=mode)
    eve.interrupt = where
    assert run(eve, mode=mode) == 130
    assert eve.calls[-1][:2] == where
    error = capsys.readouterr().err
    assert "interrupted" in error and "may still finish inside" in error and recovery in error
    assert "wipe" not in error and "Traceback" not in error


def test_a_dirty_node_asks_for_a_stop_and_start_of_this_lab_only(plan_dir, capsys):
    plan_dir("base")
    eve = FakeEve("base", mode="linux")
    eve.nodes["leaf2"].addrs.setdefault("eth1", []).append({"family": "inet", "local": "10.0.0.5", "prefixlen": 31})
    assert run(eve, mode="linux") == 1
    error = capsys.readouterr().err
    assert "leaf2 is not freshly started (eth1 10.0.0.5/31)" in error
    assert "other nodes may be too" in error and "stop and start every node of this lab, and only this lab" in error
    assert "wipe" not in error and eve.mutations() == []


def test_check_only_runs_the_read_only_checks(plan_dir, capsys):
    plan_dir("leaf3")
    eve = FakeEve("leaf3", mode="linux")
    assert run(eve, "--check", mode="linux") == 0
    assert eve.mutations() == []
    assert "check only: ready for --mode linux" in capsys.readouterr().out


def reseal(directory, name, text):
    (directory / name).write_text(text)
    record = json.loads((directory / eve_restore.RECORD).read_text())
    record[name] = hashlib.sha256(text.encode()).hexdigest()
    (directory / eve_restore.RECORD).write_text(json.dumps(record))


@pytest.mark.parametrize(("edit", "message"), [
    (lambda d: (d / "leaf1" / "bootstrap.sh").write_text((d / "leaf1" / "bootstrap.sh").read_text() + "ip link set eth3 down\n"),
     "leaf1/bootstrap.sh does not match .eve-plan.json"),
    (lambda d: (d / "manifest.json").write_text((d / "manifest.json").read_text().replace("1600", "1500")),
     "manifest.json does not match"),
    (lambda d: (d / "hosta" / "bootstrap.sh").unlink(), "cannot read hosta/bootstrap.sh"),
    (lambda d: (d / eve_restore.RECORD).unlink(), "cannot read"),
    (lambda d: reseal(d, "leaf1/bootstrap.sh", (d / "leaf1" / "bootstrap.sh").read_text().replace(
        "set -eux\n", "set -eux\nsysctl -w net.ipv4.conf.all.rp_filter=0\n")), "unexpected line 'sysctl -w net.ipv4.conf.all.rp_filter=0'"),
    (lambda d: reseal(d, "spine1/bootstrap.sh", (d / "spine1" / "bootstrap.sh").read_text().replace(
        "/usr/lib/frr/frrinit.sh start\n", "")), "spine1/bootstrap.sh has drifted"),
    (lambda d: reseal(d, "hostb/bootstrap.sh", (d / "hostb" / "bootstrap.sh").read_text().replace(
        "ip link set eth1 up", "ip link set eth1 up; touch /x")), "unexpected line"),
    (lambda d: reseal(d, "spine2/bootstrap.sh", (d / "spine2" / "bootstrap.sh").read_text().replace(
        "10.0.0.6/31", "10.0.0.8/31")), "differ from manifest.json"),
    (lambda d: reseal(d, "leaf2/frr.conf", "frr defaults traditional\nhostname leaf2\n"), "has no `router bgp` line"),
    (lambda d: reseal(d, "manifest.json", (d / "manifest.json").read_text().replace('"mtu": 1600', '"mtu": 9000', 1)),
     "spine1 port 'eth1' MTU 9000"),
    (lambda d: reseal(d, "manifest.json", (d / "manifest.json").read_text().replace('"mtu": 1500', '"mtu": "1500"')),
     "leaf1 port 'eth3' MTU '1500'"),
    (lambda d: reseal(d, "manifest.json", (d / "manifest.json").read_text().replace('"a_if": "eth3"', '"a_if": "eth3;reboot"', 1)),
     "port 'eth3;reboot'"),
    (lambda d: reseal(d, "host/Dockerfile", "FROM scratch\n"), "does not list exactly the files of the leaf3 plan"),
])
def test_an_edited_or_drifted_plan_is_refused_before_any_docker_call(plan_dir, capsys, edit, message):
    edit(plan_dir("leaf3"))
    eve = FakeEve("leaf3")
    assert run(eve) == 1
    assert eve.calls == []
    assert message in capsys.readouterr().err


def test_files_from_another_profile_are_refused(plan_dir, capsys):
    base, leaf3 = plan_dir("base"), plan_dir("leaf3")
    (leaf3 / "spine1" / "frr.conf").write_bytes((base / "spine1" / "frr.conf").read_bytes())
    eve = FakeEve("leaf3")
    assert run(eve) == 1
    assert "spine1/frr.conf does not match" in capsys.readouterr().err and eve.calls == []
    (base / eve_restore.RECORD).write_bytes((leaf3 / eve_restore.RECORD).read_bytes())
    eve = FakeEve("base")
    assert eve_restore.main(["--lab-id", LAB_ID, "--mode", "full"], run=eve) == 1
    assert eve.calls == []


@pytest.mark.parametrize("argv", [
    ["--lab-id", LAB_ID.upper(), "--mode", "full"],
    ["--lab-id", LAB_ID.replace("-", ""), "--mode", "full"],
    ["--lab-id", "efl-native-base", "--mode", "linux"],
    ["--lab-id", LAB_ID],
    ["--lab-id", LAB_ID, "--mode", "both"],
    ["--mode", "full"],
    ["--lab-id", "", "--mode", "full"],
])
def test_the_lab_id_and_mode_are_explicit_and_exact(plan_dir, argv):
    plan_dir("base")
    eve = FakeEve("base")
    with pytest.raises(SystemExit) as exit_info:
        eve_restore.main(argv, run=eve)
    assert exit_info.value.code == 2 and eve.calls == []


def test_only_docker_argv_lists_reach_subprocess(monkeypatch):
    seen = []

    def fake(argv, **kwargs):
        seen.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, b"out", b"err")
    monkeypatch.setattr(eve_restore.subprocess, "run", fake)
    assert eve_restore.call([*eve_restore.DOCKER, "ps"], b"x") == (0, "out", "err")
    assert seen == [([*eve_restore.DOCKER, "ps"], {"input": b"x", "capture_output": True, "timeout": eve_restore.TIMEOUT, "check": False})]
    for argv in (["sh", "-c", "docker ps"], ["docker", "ps"], ["docker", "-H", "unix:///var/run/docker.sock", "ps"]):
        with pytest.raises(ValueError):
            eve_restore.call(argv, b"")
    assert len(seen) == 1


def test_a_timeout_is_reported_as_a_failed_step(monkeypatch):
    def slow(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
    monkeypatch.setattr(eve_restore.subprocess, "run", slow)
    code, _, err = eve_restore.call([*eve_restore.DOCKER, "exec", "x", "true"], b"")
    assert code == 124 and "may still be running" in err
