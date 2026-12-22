import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from test_eve_restore import FRESH_FRR, FRR_PS, link, wrong
from test_verify_ce import CE_KERNEL, CE_RIB, CE_SUMMARY, CE_TABLE, PILOT_B, REJECTED, RETURN, TO_BORDER, failed, responses, text
from test_verify_ce import verify as verify_locally

from scripts import eve_ce_router as router
from scripts import eve_ce, eve_plan, eve_restore, render

LAB = "04-irb-external"
LAB_ID = "6f1c2b9e-4d3a-4f5e-9b7c-2a1d0e8f3c41"
CONTAINER = f"{LAB_ID}-0-1"
IMAGE_ID = "sha256:" + "1" * 64
STAGED = eve_restore.STAGED
DOWN = ["BROADCAST", "MULTICAST"]
CONFIGURED = PILOT_B["ce1", "show running-config"]
SHOWS = {**{f"vtysh -c {command}": PILOT_B["ce1", command] for command in (CE_SUMMARY, CE_TABLE, TO_BORDER, CE_RIB)},
         CE_KERNEL: PILOT_B["ce1", CE_KERNEL]}
MUTATING = ("sh", "tee", "vtysh -C", "vtysh -f", "vtysh -c write memory")
READ_ONLY = ("ps", "image", "inspect", "hostname", "ip ", "vtysh -c show")
PINNED = ["#!/bin/sh", "set -eux", "ip link set lo up", "ip addr add 10.255.0.21/32 dev lo", "ip addr add 203.0.113.1/24 dev lo",
          "ip addr add 198.51.100.1/24 dev lo", "ip link set eth1 address 02:00:00:00:04:05", "ip addr add 10.1.0.1/31 dev eth1",
          "ip link set eth1 up"]
PINNED_FRR = ["frr defaults traditional", "hostname ce1", "log file /tmp/frr.log informational",
              "ip prefix-list SEND seq 10 permit 203.0.113.0/24", "ip prefix-list SEND seq 20 permit 198.51.100.0/24",
              "ip prefix-list RETURN seq 10 permit 192.168.10.11/32", "router bgp 65201", " bgp router-id 10.255.0.21",
              " timers bgp 3 9", " neighbor 10.1.0.0 remote-as 65103", " address-family ipv4 unicast",
              "  network 203.0.113.0/24", "  network 198.51.100.0/24", "  neighbor 10.1.0.0 prefix-list SEND out",
              "  neighbor 10.1.0.0 prefix-list RETURN in", " exit-address-family", "exit"]
NOTHING = "No node's network or FRR state was changed."


@pytest.fixture(scope="module")
def built():
    return render.build(LAB, "evece")[1]


@pytest.fixture
def plan(tmp_path, monkeypatch):
    monkeypatch.setattr(eve_plan, "OUT", tmp_path / "build" / "eve")
    out = eve_ce.plan()
    monkeypatch.chdir(out)
    return out


class FakeCe:
    def __init__(self, configured=False):
        self.id = hashlib.sha256(LAB_ID.encode()).hexdigest()
        self.names = [CONTAINER]
        self.links = {"lo": link(1, "lo", None, mtu=65536), "eth0": link(10, "eth0", mac="50:00:00:01:00:00", flags=list(DOWN)),
                      "eth1": link(11, "eth1", mac="50:00:00:01:00:01", flags=list(DOWN))}
        self.addrs = {"lo": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]}
        self.ps, self.files, self.hostname = list(FRR_PS), {}, "ce1"
        self.config = CONFIGURED if configured else FRESH_FRR
        self.replies = {**SHOWS, "vtysh -c show version": "FRRouting 10.7.1_git (ce1) on Linux(7.1.1).\n",
                        "ip -j neigh show dev eth1": '[{"dst":"10.1.0.0","lladdr":"02:00:00:00:04:04"}]'}
        self.images = [{"Id": IMAGE_ID, "RepoTags": [eve_restore.IMAGES["router"]], "Config": {"Cmd": ["/usr/lib/frr/docker-start"]}}]
        self.inspect = {
            "Id": self.id, "Name": f"/{CONTAINER}", "Image": IMAGE_ID, "State": {"Status": "running", "Running": True},
            "Config": {"Hostname": "ce1", "Image": eve_restore.IMAGES["router"]},
            "HostConfig": {"Privileged": False, "NetworkMode": "none", "CapAdd": ["CAP_NET_ADMIN", "CAP_SYS_ADMIN"], "PidMode": "",
                           "IpcMode": "private", "UTSMode": "", "UsernsMode": ""},
        }
        self.calls, self.fail, self.interrupt, self.ignore_mac = [], {}, None, False

    def __call__(self, argv, data):
        assert argv[:3] == list(eve_restore.DOCKER) and isinstance(data, bytes)
        verb, rest = argv[3], argv[4:]
        if verb == "exec":
            interactive = rest[0] == "-i"
            target, *command = rest[1:] if interactive else rest
            assert target == self.id and interactive == bool(data)
            text = " ".join(command)
            self.calls.append((text, data.decode()))
            if text == self.interrupt:
                raise KeyboardInterrupt
            return self.fail.get(text) or self.execute(command, text, data.decode())
        self.calls.append((" ".join([verb, *rest]), ""))
        if verb == "ps":
            return 0, "\n".join([*self.names, f"{LAB_ID}-1-1", "other-lab-0-1"]) + "\n", ""
        if verb == "image":
            return 0, json.dumps(self.images), ""
        return 0, json.dumps([self.inspect] if self.inspect["Name"].lstrip("/") in rest else []), ""

    def execute(self, command, text, stdin):
        if text == "hostname":
            return 0, self.hostname + "\n", ""
        if text == "ip -d -j link show":
            return 0, json.dumps(list(self.links.values())), ""
        if text == "ip -j addr show":
            return 0, json.dumps([{"ifname": name, "addr_info": self.addrs.get(name, [])} for name in self.links]), ""
        if text == "ps -e -o args":
            return 0, "\n".join(["COMMAND", *self.ps]) + "\n", ""
        if text == "vtysh -c show running-config":
            return 0, self.config, ""
        if text == "sh -s":
            self.apply(stdin)
            return 0, "", "+ ip link set lo up\n"
        if command[0] == "tee":
            self.files[command[1]] = stdin
            return 0, stdin, ""
        if text == f"vtysh -C -f {STAGED}":
            return 0, "", ""
        if text == f"vtysh -f {STAGED}":
            staged = self.files[STAGED]
            self.config = CONFIGURED if staged == Path("ce1/frr.conf").read_text() else staged
            return 0, "[143|mgmtd] sending configuration\n[150|bgpd] done\n", ""
        if text == "vtysh -c write memory":
            return 0, "Building Configuration...\nIntegrated configuration saved to /etc/frr/frr.conf\n[OK]\n", ""
        if text in self.replies:
            return 0, self.replies[text], ""
        raise AssertionError(f"unexpected command {command}")

    def apply(self, script):
        for line in script.splitlines()[2:]:
            words = line.split()
            if words[:3] == ["ip", "addr", "add"] and words[4] == "dev":
                address, prefix = words[3].split("/")
                self.addrs.setdefault(words[5], []).append({"family": "inet", "local": address, "prefixlen": int(prefix)})
            elif words[:3] == ["ip", "link", "set"] and words[4] == "address":
                if not self.ignore_mac:
                    self.links[words[3]]["address"] = words[5]
            elif words[:3] == ["ip", "link", "set"] and words[4:] == ["up"]:
                self.links[words[3]]["flags"] = [*DOWN, "UP", "LOWER_UP"]
            else:
                raise AssertionError(f"unexpected line {line!r}")

    def mutations(self):
        return [command for command, _ in self.calls if command.startswith(MUTATING)]


def run(eve, mode="full", *args):
    return router.main(["--lab-id", LAB_ID, "--mode", mode, *args], run=eve)


def restored(capsys):
    eve = FakeCe(configured=True)
    assert run(eve, "linux") == 0
    eve.calls.clear()
    capsys.readouterr()
    return eve


def test_the_rendered_plan_holds_exactly_the_pinned_ce_lines(plan):
    assert (plan / "ce1" / "bootstrap.sh").read_text().split("\n") == [*PINNED, *eve_restore.FRR_TAIL, ""]
    assert (plan / "ce1" / "frr.conf").read_text().split("\n") == [*PINNED_FRR, ""]
    assert set(json.loads((plan / eve_restore.RECORD).read_text())) == router.FILES


def test_the_plan_pins_ce1_to_the_supported_image_and_the_check_shows_its_identity(plan, capsys):
    assert json.loads((plan / "manifest.json").read_text())["nodes"]["ce1"]["image"] == "evpn-fabric-lab/frr:10.7.1-1"
    eve = FakeCe()
    assert run(eve, "full", "--check") == 0
    assert eve.mutations() == []
    assert f"image evpn-fabric-lab/frr:10.7.1-1 {IMAGE_ID} FRR 10.7.1_git" in capsys.readouterr().out


def test_full_validates_frr_then_applies_only_the_ce_linux_lines_then_saves_frr(plan, capsys):
    eve = FakeCe()
    assert run(eve) == 0
    assert eve.mutations() == ["tee /tmp/efl-frr.conf", "vtysh -C -f /tmp/efl-frr.conf", "sh -s", "vtysh -f /tmp/efl-frr.conf",
                               "vtysh -c write memory"]
    first = eve.calls.index(next(call for call in eve.calls if call[0].startswith(MUTATING)))
    assert all(command.startswith(READ_ONLY) for command, _ in eve.calls[:first])
    sent = dict(eve.calls)
    assert sent["sh -s"].split("\n") == [*PINNED, ""]
    assert sent[f"tee {STAGED}"] == (plan / "ce1" / "frr.conf").read_text()
    assert {name: sorted(f"{a['local']}/{a['prefixlen']}" for a in rows) for name, rows in eve.addrs.items()} == {
        "lo": ["10.255.0.21/32", "127.0.0.1/8", "198.51.100.1/24", "203.0.113.1/24"], "eth1": ["10.1.0.1/31"]}
    assert eve.links["eth1"]["address"] == "02:00:00:00:04:05" and "UP" not in eve.links["eth0"]["flags"]
    assert eve.config == CONFIGURED
    out = capsys.readouterr().out
    assert "checked lab" in out and f"1 ce1 {eve.id[:12]}" in out and "run --mode verify" in out


def test_linux_reapplies_the_network_and_never_writes_frr(plan):
    eve = FakeCe(configured=True)
    assert run(eve, "linux") == 0
    assert eve.mutations() == ["sh -s"] and eve.config == CONFIGURED
    assert eve.links["eth1"]["address"] == "02:00:00:00:04:05"


def test_verify_reads_the_recorded_frr_json_and_changes_nothing(plan, capsys):
    eve = restored(capsys)
    assert run(eve, "verify") == 0
    assert eve.mutations() == [] and all(command.startswith(READ_ONLY) for command, _ in eve.calls)
    out = capsys.readouterr().out
    assert "BGP to border1 10.1.0.0 AS 65103 Established" in out and "198.51.100.0/24 and 203.0.113.0/24" in out
    assert "best 192.168.10.11/32 via 10.1.0.0 installed on eth1" in out


def reply(command, change):
    def mutate(eve):
        value = json.loads(eve.replies[command])
        change(value)
        eve.replies[command] = json.dumps(value)
    return mutate


VTY = "vtysh -c "
VERIFY_FAULTS = {
    "wrong border MAC": (reply("ip -j neigh show dev eth1", lambda d: d[0].update(lladdr="02:00:00:00:04:88")), "neighbor"),
    "peer down": (reply(VTY + CE_SUMMARY, lambda d: d["peers"]["10.1.0.0"].update(state="Active")), "session"),
    "wrong peer as": (reply(VTY + CE_SUMMARY, lambda d: d["peers"]["10.1.0.0"].update(remoteAs=65000)), "session"),
    "second peer": (reply(VTY + CE_SUMMARY, lambda d: d["peers"].update({"10.9.9.9": d["peers"]["10.1.0.0"]})), "session"),
    "rejected not sent": (reply(VTY + TO_BORDER, lambda d: (d["advertisedRoutes"].pop(REJECTED), d.update(totalPrefixCounter=1))),
                          "advertised"),
    "rejected learned": (reply(VTY + CE_TABLE, lambda d: d["routes"][REJECTED][0].update(peerId="10.1.0.0")), "originated"),
    "default learned": (reply(VTY + CE_TABLE, lambda d: d["routes"].update({"0.0.0.0/0": d["routes"][RETURN]})), "learned"),
    "return not best": (reply(VTY + CE_TABLE, lambda d: d["routes"][RETURN][0].pop("bestpath")), "learned"),
    "return not installed": (reply(VTY + CE_RIB, lambda d: d[RETURN][0].pop("installed")), "rib"),
    "return on eth2": (reply(CE_KERNEL, lambda d: d[1].update(dev="eth2")), "kernel"),
    "kernel default": (reply(CE_KERNEL, lambda d: d.append({"dst": "default", "gateway": "10.1.0.0", "dev": "eth1",
                                                           "protocol": "static", "flags": []})), "kernel"),
}


@pytest.mark.parametrize("fault", VERIFY_FAULTS)
def test_verify_names_each_routing_mismatch_and_changes_nothing(plan, capsys, fault):
    eve = restored(capsys)
    change, key = VERIFY_FAULTS[fault]
    change(eve)
    assert run(eve, "verify") == 1
    error = capsys.readouterr().err
    assert f"{key} expected" in error and "rerun --mode verify" in error and NOTHING in error
    assert eve.mutations() == []


@pytest.mark.parametrize(("command", "output", "message"), [
    (VTY + CE_SUMMARY, "{}", "JSON without the fields"),
    (VTY + CE_RIB, "% Unknown command: show ip route json\n", "not a JSON object"),
    (CE_KERNEL, "{}", "not a JSON list"),
])
def test_verify_refuses_unexpected_json(plan, capsys, command, output, message):
    eve = restored(capsys)
    eve.replies[command] = output
    assert run(eve, "verify") == 1
    error = capsys.readouterr().err
    assert message in error and NOTHING in error and "Traceback" not in error


def test_verify_needs_the_linux_part_applied(plan, capsys):
    eve = FakeCe(configured=True)
    assert run(eve, "verify") == 1
    error = capsys.readouterr().err
    assert "ce1 does not match the plan after its Linux part" in error and NOTHING in error and eve.mutations() == []


PRECHECK_FAULTS = {
    "privileged": (wrong("inspect.HostConfig.Privileged", True), "Privileged False"),
    "caps": (wrong("inspect.HostConfig.CapAdd", ["CAP_NET_ADMIN", "CAP_SYS_ADMIN", "CAP_SYS_MODULE"]), "capabilities"),
    "network": (wrong("inspect.HostConfig.NetworkMode", "bridge"), "NetworkMode 'none'"),
    "pid": (wrong("inspect.HostConfig.PidMode", "host"), "PidMode ''"),
    "image id": (wrong("inspect.Image", "sha256:" + "6" * 64), "image ID"),
    "image tag": (wrong("inspect.Config.Image", "quay.io/frrouting/frr:10.2.1"), "image evpn-fabric-lab/frr"),
    "stopped": (wrong("inspect.State", {"Status": "exited", "Running": False}), "state running"),
    "config hostname": (wrong("inspect.Config.Hostname", "border1"), "hostname ce1"),
    "hostname": (lambda eve: setattr(eve, "hostname", "border1"), "reports another hostname"),
    "missing version": (lambda eve: eve.replies.update({"vtysh -c show version": ""}), "show version"),
    "malformed tags": (lambda eve: eve.images[0].update(RepoTags=eve_restore.IMAGES["router"]), "the local image must be"),
    "no image": (lambda eve: eve.images.clear(), "the local image must be"),
    "tag on another image": (lambda eve: eve.images[0].update(RepoTags=["evpn-fabric-lab/frr:review-candidate"]),
                             "the local image must be evpn-fabric-lab/frr:10.7.1-1"),
    "second node": (lambda eve: eve.names.append(f"{LAB_ID}-0-2"), "needs exactly"),
    "no node": (lambda eve: eve.names.clear(), "has containers none"),
    "eth0 cabled": (wrong("links.eth0.flags", [*DOWN, "UP", "LOWER_UP"]), "eth0 has a carrier"),
    "extra port": (lambda eve: eve.links.update(eth2=link(12, "eth2")), "needs exactly"),
    "not veth": (wrong("links.eth1.linkinfo", {"info_kind": "dummy"}), "veth ports"),
    "address": (lambda eve: eve.addrs.setdefault("eth1", []).append({"family": "inet", "local": "10.1.0.1", "prefixlen": 31}),
                "not freshly started (eth1 10.1.0.1/31)"),
    "mtu": (wrong("links.eth1.mtu", 1600), "eth1 MTU 1600"),
    "second bgpd": (lambda eve: eve.ps.append("/usr/lib/frr/bgpd -d -F traditional -A 127.0.0.1"), "not exactly one of each"),
}


@pytest.mark.parametrize("mode", ["full", "linux"])
@pytest.mark.parametrize("fault", PRECHECK_FAULTS)
def test_a_wrong_or_dirty_node_is_refused_before_any_change(plan, capsys, fault, mode):
    eve = FakeCe(configured=mode == "linux")
    change, message = PRECHECK_FAULTS[fault]
    change(eve)
    assert run(eve, mode) == 1
    error = capsys.readouterr().err
    assert message in error and NOTHING in error and eve.mutations() == []


SEND_10, SEND_20 = "ip prefix-list SEND seq 10 permit 203.0.113.0/24\n", "ip prefix-list SEND seq 20 permit 198.51.100.0/24\n"
RETURN_10 = "ip prefix-list RETURN seq 10 permit 192.168.10.11/32\n"
CE_IPV4 = "in `router bgp 65201 > address-family ipv4 unicast` expected "
DIRECTIONS = "  neighbor 10.1.0.0 prefix-list RETURN in\n  neighbor 10.1.0.0 prefix-list SEND out\n"
CE_POLICY = {
    "seq renumbered": (SEND_10 + SEND_20 + RETURN_10, "ip prefix-list SEND seq 5 permit 203.0.113.0/24\n"
                       "ip prefix-list SEND seq 7 permit 198.51.100.0/24\nip prefix-list RETURN seq 15 permit 192.168.10.11/32\n",
                       None),
    "whitespace": (RETURN_10, "ip  prefix-list  RETURN seq  10 permit 192.168.10.11/32  \n", None),
    "extra unnumbered": (RETURN_10, RETURN_10 + "ip prefix-list RETURN permit 192.168.10.99/32\n",
                           "in `ip prefix-list RETURN` expected none, found ['permit 192.168.10.99/32']"),
    "static return": (RETURN_10, RETURN_10 + "ip route 192.168.10.11/32 10.1.0.0\n",
                      "in `static routes` expected none, found ['ip route 192.168.10.11/32 10.1.0.0']"),
    "soft reconfiguration": (DIRECTIONS, DIRECTIONS + "  neighbor 10.1.0.0 soft-reconfiguration inbound\n", None),
    "extra return": (RETURN_10, RETURN_10 + "ip prefix-list RETURN seq 20 permit 192.168.10.99/32\n",
                     "in `ip prefix-list RETURN` expected none, found ['permit 192.168.10.99/32']"),
    "send priority": (SEND_10 + SEND_20, SEND_20 + SEND_10.replace("seq 10", "seq 30"),
                      "in `ip prefix-list SEND` expected ['permit 203.0.113.0/24', 'permit 198.51.100.0/24'], "
                      "found ['permit 198.51.100.0/24', 'permit 203.0.113.0/24']"),
    "deny first": (SEND_10, "ip prefix-list SEND seq 5 deny 203.0.113.0/24\n" + SEND_10,
                   "in `ip prefix-list SEND` expected none, found ['deny 203.0.113.0/24']"),
    "rejected not sent": (SEND_20, "", "in `ip prefix-list SEND` expected ['permit 198.51.100.0/24'], found none"),
    "directions swapped": (DIRECTIONS, DIRECTIONS.replace("RETURN", "X").replace("SEND", "RETURN").replace("X", "SEND"),
                           CE_IPV4 + "['neighbor 10.1.0.0 prefix-list RETURN in', 'neighbor 10.1.0.0 prefix-list SEND out'], "
                           "found ['neighbor 10.1.0.0 prefix-list RETURN out', 'neighbor 10.1.0.0 prefix-list SEND in']"),
    "extra network": ("  network 203.0.113.0/24\n", "  network 203.0.113.0/24\n  network 192.0.2.0/24\n",
                      CE_IPV4 + "none, found ['network 192.0.2.0/24']"),
    "redistribute": (DIRECTIONS, DIRECTIONS + "  redistribute connected\n", CE_IPV4 + "none, found ['redistribute connected']"),
    "route-map in": (DIRECTIONS, DIRECTIONS + "  neighbor 10.1.0.0 route-map ANY in\n",
                     CE_IPV4 + "none, found ['neighbor 10.1.0.0 route-map ANY in']"),
}


@pytest.mark.parametrize("case", CE_POLICY)
def test_local_and_eve_checks_read_the_same_ce_policy(plan, tmp_path, capsys, case):
    old, new, message = CE_POLICY[case]
    eve = restored(capsys)
    assert eve.config.count(old) == 1
    eve.config = eve.config.replace(old, new)
    replies = responses()
    text("ce1", old, new)(replies)
    local = failed(verify_locally(tmp_path, replies))
    assert run(eve, "verify") == int(bool(message))
    assert local == ([("ce.policy", "ce1")] if message else []) and eve.mutations() == []
    printed = capsys.readouterr()
    assert "BGP to border1" in printed.out and "installed on eth1" in printed.out
    if message:
        assert f"ce1 FRR does not match ce1/frr.conf: {message}" in printed.err and NOTHING in printed.err
    else:
        assert "policy ce1:" in printed.out


def test_verify_reports_both_policy_and_routing_drift(plan, capsys):
    eve = restored(capsys)
    old, new, message = CE_POLICY["extra return"]
    eve.config = eve.config.replace(old, new)
    change, key = VERIFY_FAULTS["kernel default"]
    change(eve)
    assert run(eve, "verify") == 1
    error = capsys.readouterr().err
    assert message in error and f"{key} expected" in error and eve.mutations() == []


def test_verify_check_refuses_drift_without_querying_routes(plan, capsys):
    eve = restored(capsys)
    old, new, message = CE_POLICY["extra return"]
    eve.config = eve.config.replace(old, new)
    assert run(eve, "verify", "--check") == 1 and message in capsys.readouterr().err
    assert VTY + CE_SUMMARY not in dict(eve.calls) and eve.mutations() == []


@pytest.mark.parametrize("case", ["extra return", "send priority", "directions swapped"])
def test_linux_refuses_a_drifted_saved_policy_before_any_change(plan, capsys, case):
    old, new, message = CE_POLICY[case]
    eve = FakeCe(configured=True)
    eve.config = eve.config.replace(old, new)
    assert run(eve, "linux") == 1
    error = capsys.readouterr().err
    assert message in error and "--mode linux needs the configuration --mode full saved" in error
    assert NOTHING in error and eve.mutations() == []


def test_full_rereads_the_policy_after_applying_it(plan, capsys):
    old, new, message = CE_POLICY["extra return"]
    eve = FakeCe()
    original = eve.execute

    def execute(command, text, stdin):
        result = original(command, text, stdin)
        if text == f"vtysh -f {STAGED}":
            eve.config = eve.config.replace(old, new)
        return result
    eve.execute = execute
    assert run(eve) == 1
    error = capsys.readouterr().err
    assert f"after vtysh -f, ce1 FRR does not match ce1/frr.conf: {message}" in error
    assert "FRR configuration was sent to ce1. Do not rerun on this lab" in error


@pytest.mark.parametrize(("mode", "config", "message"), [
    ("full", CONFIGURED, "not a fresh lab"),
    ("linux", CONFIGURED.replace("hostname ce1", "hostname ce2"), "hostname ce1"),
    ("linux", CONFIGURED.replace("log file /tmp/frr.log informational", ""), "log file /tmp/frr.log informational"),
    ("linux", FRESH_FRR, "in `router bgp` expected ['router bgp 65201'], found none"),
    ("verify", FRESH_FRR, "in `router bgp` expected ['router bgp 65201'], found none"),
    ("linux", CONFIGURED.replace("  network 198.51.100.0/24\n", ""), CE_IPV4 + "['network 198.51.100.0/24'], found none"),
    ("linux", CONFIGURED.replace("exit\n!\nend", "exit\n!\nrouter bgp 65201 vrf x\nexit\n!\nend"),
     "in `router bgp` expected none, found ['router bgp 65201 vrf x']"),
])
def test_the_mode_must_match_the_running_frr(plan, capsys, mode, config, message):
    eve = FakeCe()
    eve.config = config
    assert run(eve, mode) == 1
    assert message in capsys.readouterr().err and eve.mutations() == []


@pytest.mark.parametrize("mode", ["full", "linux", "verify"])
def test_check_only_is_read_only(plan, capsys, mode):
    eve = FakeCe(configured=mode != "full")
    assert run(eve, mode, "--check") == 0
    assert eve.mutations() == [] and f"check only: ready for --mode {mode}" in capsys.readouterr().out


def test_frr_validation_failure_stops_before_the_network(plan, capsys):
    eve = FakeCe()
    eve.fail[f"vtysh -C -f {STAGED}"] = (1, "", "line 12: % Unknown command[4]: bogus\n")
    assert run(eve) == 1
    assert eve.mutations() == [f"tee {STAGED}", f"vtysh -C -f {STAGED}"]
    error = capsys.readouterr().err
    assert "line 12: % Unknown command" in error and NOTHING in error


@pytest.mark.parametrize("mode", ["full", "linux"])
def test_a_failed_linux_part_asks_for_a_stop_and_start_of_ce1(plan, capsys, mode):
    eve = FakeCe(configured=mode == "linux")
    eve.fail["sh -s"] = (2, "", "+ ip addr add 10.1.0.1/31 dev eth1\nRTNETLINK answers: File exists\n")
    assert run(eve, mode) == 1
    assert eve.mutations()[-1] == "sh -s" and f"vtysh -f {STAGED}" not in eve.mutations()
    error = capsys.readouterr().err
    assert "File exists" in error and "changed on ce1 only" in error and "stop and start" in error


def test_a_failed_postcondition_stops_before_frr(plan, capsys):
    eve = FakeCe()
    eve.ignore_mac = True
    assert run(eve) == 1
    assert eve.mutations()[-1] == "sh -s"
    error = capsys.readouterr().err
    assert "eth1 MAC 50:00:00:01:00:01" in error and "changed on ce1 only" in error


@pytest.mark.parametrize(("command", "result", "message"), [
    (f"vtysh -f {STAGED}", (1, "", "bgpd: connection refused\n"), "connection refused"),
    ("vtysh -c write memory", (0, "Warning: nothing written\n", ""), "did not report a saved configuration"),
])
def test_a_failed_frr_step_asks_for_a_fresh_lab(plan, capsys, command, result, message):
    eve = FakeCe()
    eve.fail[command] = result
    assert run(eve) == 1
    error = capsys.readouterr().err
    assert message in error and "FRR configuration was sent to ce1. Do not rerun on this lab" in error
    assert "build a fresh lab with one ce1 node" in error and "wipe" not in error


def test_an_interrupt_reports_what_may_have_changed(plan, capsys):
    eve = FakeCe()
    eve.interrupt = f"vtysh -f {STAGED}"
    assert run(eve) == 130
    error = capsys.readouterr().err
    assert "interrupted" in error and "FRR configuration was sent to ce1" in error and "Traceback" not in error


def reseal(directory, name, text):
    (directory / name).write_text(text)
    record = json.loads((directory / eve_restore.RECORD).read_text())
    record[name] = hashlib.sha256(text.encode()).hexdigest()
    (directory / eve_restore.RECORD).write_text(json.dumps(record))


def manifest(change):
    def edit(directory):
        data = json.loads((directory / "manifest.json").read_text())
        change(data)
        reseal(directory, "manifest.json", json.dumps(data, indent=2) + "\n")
    return edit


def ce_link(data):
    return next(row for row in data["links"] if "ce1" in (row["a"], row["b"]))


def record(change):
    def edit(directory):
        data = json.loads((directory / eve_restore.RECORD).read_text())
        change(data)
        (directory / eve_restore.RECORD).write_text(json.dumps(data))
    return edit


NOT_PLAN = "manifest.json is not the 04-irb-external plan"


@pytest.mark.parametrize(("edit", "message"), [
    (lambda d: (d / "router.py").write_text((d / "router.py").read_text() + "\n"), "router.py does not match"),
    (lambda d: (d / "eve_restore.py").write_text("DOCKER = ('sh',)\n"), "eve_restore.py does not match"),
    (lambda d: (d / "ce1" / "bootstrap.sh").write_text((d / "ce1" / "bootstrap.sh").read_text() + "ip link set eth0 up\n"),
     "ce1/bootstrap.sh does not match"),
    (lambda d: (d / eve_restore.RECORD).unlink(), "cannot read"),
    (record(lambda r: r.update({"wiring.md": "0" * 64})), "does not list exactly"),
    (record(lambda r: r.pop("eve_restore.py")), "does not list exactly"),
    (lambda d: reseal(d, "ce1/bootstrap.sh", (d / "ce1" / "bootstrap.sh").read_text().replace(
        "set -eux\n", "set -eux\nsysctl -w net.ipv4.ip_forward=1\n")), "ce1/bootstrap.sh line 3 is 'sysctl -w net.ipv4.ip_forward=1'"),
    (lambda d: reseal(d, "ce1/frr.conf", (d / "ce1" / "frr.conf").read_text() + "ip route 0.0.0.0/0 10.1.0.0\n"),
     "ce1/frr.conf line 18 is 'ip route 0.0.0.0/0 10.1.0.0'"),
    (manifest(lambda m: m["irb"]["external"].update(ce_mac="02:00:00:00:04:99")),
     "ce1/bootstrap.sh line 7 is 'ip link set eth1 address 02:00:00:00:04:05'"),
    (manifest(lambda m: ce_link(m).update(mtu=1600)), "port 'eth1' at MTU 1600"),
    (manifest(lambda m: ce_link(m).update(b_if="eth1;reboot")), "port 'eth1;reboot'"),
    (manifest(lambda m: ce_link(m).update(b_ip="10.1.0.2")), NOT_PLAN),
    (manifest(lambda m: m["irb"]["external"].update(approved="203.0.113.1/24")), NOT_PLAN),
    (manifest(lambda m: m["irb"]["external"].update(ce_mac="02:00:00:00:04:05; reboot")), NOT_PLAN),
    (manifest(lambda m: m["nodes"]["ce1"].update(asn="65201")), NOT_PLAN),
    (manifest(lambda m: m.update(lab="03-evpn-l2")), NOT_PLAN),
    (manifest(lambda m: m["links"].append({**ce_link(m), "a": "spine1", "a_if": "eth9"})), NOT_PLAN),
    (manifest(lambda m: m["nodes"]["ce1"].update(image="evpn-fabric-lab/frr:review-candidate")),
     "image 'evpn-fabric-lab/frr:review-candidate', but this tool supports only evpn-fabric-lab/frr:10.7.1-1"),
    (manifest(lambda m: m["nodes"]["ce1"].update(image="evpn-fabric-lab/frr:10.7.1-1 ")), "make eve-ce-plan"),
    (manifest(lambda m: m["nodes"]["ce1"].update(image=["evpn-fabric-lab/frr:10.7.1-1"])), "make eve-ce-plan"),
    (manifest(lambda m: m["nodes"]["ce1"].pop("image")), "make eve-ce-plan"),
])
def test_an_edited_or_drifted_plan_is_refused_before_any_docker_call(plan, capsys, edit, message):
    edit(plan)
    eve = FakeCe()
    assert run(eve) == 1
    assert eve.calls == [] and message in capsys.readouterr().err


@pytest.mark.parametrize("argv", [
    ["--lab-id", LAB_ID.upper(), "--mode", "full"],
    ["--lab-id", LAB_ID.replace("-", ""), "--mode", "full"],
    ["--lab-id", "{" + LAB_ID + "}", "--mode", "verify"],
    ["--lab-id", LAB_ID],
    ["--lab-id", LAB_ID, "--mode", "both"],
    ["--mode", "full"],
])
def test_the_lab_id_and_mode_are_explicit_and_exact(plan, argv):
    eve = FakeCe()
    with pytest.raises(SystemExit) as exit_info:
        router.main(argv, run=eve)
    assert exit_info.value.code == 2 and eve.calls == []


def test_the_unpacked_router_runs_standalone_beside_eve_restore(plan):
    done = subprocess.run([sys.executable, "router.py", "--help"], cwd=plan, capture_output=True, text=True, check=False)
    assert done.returncode == 0 and "usage: router.py" in done.stdout and "verify" in done.stdout
    done = subprocess.run([sys.executable, "router.py", "--lab-id", "x", "--mode", "full"], cwd=plan, capture_output=True,
                          text=True, check=False)
    assert done.returncode == 2 and "is not a lowercase 8-4-4-4-12 UUID" in done.stderr
