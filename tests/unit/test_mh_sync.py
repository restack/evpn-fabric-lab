import copy
import json
import subprocess

import pytest

from scripts import mh_sync as sync

ESI = "03:02:00:00:00:06:aa:00:00:0a"
MAC = "02:00:00:00:10:11"
GROUP = 536870913
LOCAL = {"esi": ESI, "accessPort": "bond0", "flags": ["local", "operUp", "df", "readyForBgp", "bridgePort"]}
REMOTE = {"esi": ESI, "flags": ["remote", "nexthopGroupActive"], "nexthopGroup": GROUP}
HOST = {"type": "remote", "remoteEs": ESI, "isDuplicate": False}
MASTER = {"mac": MAC, "vlan": 10, "flags": ["extern_learn"], "master": "br0", "state": ""}
SELF = {"mac": MAC, "src_vni": 10010, "nhid": GROUP, "flags": ["self"], "state": "static"}
NEXTHOP = {"id": GROUP, "group": [{"id": 10}, {"id": 11}], "protocol": "zebra", "fdb": None}
FLOOD = ["bridge", "link", "set", "dev", "bond0"]
BIND = [MAC, "dev", "vx0", "self", "static", "src_vni", "10010", "nhid", str(GROUP)]


class Kernel:
    def __init__(self):
        self.es = [copy.deepcopy(REMOTE)]
        self.macs = {MAC: HOST.copy()}
        self.fdb = [copy.deepcopy(MASTER)]
        self.nexthops = [copy.deepcopy(NEXTHOP)]
        self.calls = []
        self.flood = False

    def run(self, *cmd):
        match list(cmd):
            case ["vtysh", "-c", "show evpn es detail json"]:
                return self.es
            case ["vtysh", "-c", "show evpn mac vni 10010 json"]:
                return {"numMacs": len(self.macs), "macs": self.macs}
            case ["ip", "-j", "nexthop", "show"]:
                return self.nexthops
            case ["bridge", "-j", "fdb", "show", "dev", "vx0"]:
                return self.fdb
            case ["bridge", "-j", "-d", "link", "show", "dev", "bond0"]:
                return [{"flood": self.flood, "bcast_flood": self.flood, "mcast_flood": self.flood}]
            case ["bridge", "fdb", "add" | "del", *_] | ["bridge", "link", "set", *_]:
                self.calls.append(list(cmd))
            case _:
                raise AssertionError(cmd)


@pytest.fixture
def kernel(monkeypatch):
    kernel = Kernel()
    monkeypatch.setattr(sync, "run", kernel.run)
    return kernel


def test_flood_follows_the_elected_forwarder_even_after_peer_loss(kernel):
    kernel.es = [copy.deepcopy(LOCAL)]
    sync.access(ESI, "bond0")
    assert kernel.calls == [FLOOD + ["flood", "on", "bcast_flood", "on", "mcast_flood", "on"]]
    kernel.calls.clear()
    kernel.flood = True
    sync.access(ESI, "bond0")
    assert not kernel.calls
    kernel.es[0]["flags"].remove("df")
    kernel.es[0]["flags"].append("nonDF")
    sync.access(ESI, "bond0")
    assert kernel.calls == [FLOOD + ["flood", "off", "bcast_flood", "off", "mcast_flood", "off"]]


@pytest.mark.parametrize("es", [
    [], [REMOTE], [LOCAL, LOCAL], [dict(LOCAL, esi="other")], [dict(LOCAL, accessPort="other")],
    [dict(LOCAL, flags=LOCAL["flags"] + ["nonDF"])],
    *([dict(LOCAL, flags=[f for f in LOCAL["flags"] if f != missing])] for missing in LOCAL["flags"]),
])
def test_no_flood_when_this_es_is_not_positively_df(kernel, es):
    kernel.flood = True
    kernel.es = es
    sync.access(ESI, "bond0")
    assert kernel.calls == [FLOOD + ["flood", "off", "bcast_flood", "off", "mcast_flood", "off"]]


def remote(owned):
    sync.remote(ESI, 10010, 10, "vx0", "br0", owned)


def test_the_remote_binding_follows_the_group_and_the_learned_mac(kernel):
    owned = {}
    remote(owned)
    assert kernel.calls == [["bridge", "fdb", "add", *BIND]]
    kernel.fdb.append(SELF.copy())
    kernel.calls.clear()
    kernel.nexthops[0]["group"].pop()
    remote(owned)
    assert not kernel.calls
    kernel.macs.clear()
    remote(owned)
    assert kernel.calls == [["bridge", "fdb", "del", *BIND]]
    assert not owned


def test_a_new_zebra_group_is_bound_without_waiting_for_another_poll(kernel):
    owned = {MAC: GROUP}
    kernel.fdb.append(SELF.copy())
    kernel.es[0]["nexthopGroup"] = GROUP + 1
    kernel.nexthops[0]["id"] = GROUP + 1
    remote(owned)
    assert kernel.calls == [
        ["bridge", "fdb", "del", *BIND],
        ["bridge", "fdb", "add", *BIND[:-1], str(GROUP + 1)],
    ]
    assert owned == {MAC: GROUP + 1}


@pytest.mark.parametrize("mutate", [
    lambda k: k.es.clear(), lambda k: k.es.append(REMOTE), lambda k: k.es[0].update(esi="different"),
    lambda k: k.es[0].update(flags=["remote"]), lambda k: k.es[0].update(nexthopGroup=True),
    lambda k: k.nexthops.clear(), lambda k: k.nexthops[0].update(protocol="static"),
    lambda k: k.nexthops[0].update(group=[]), lambda k: k.nexthops[0].pop("fdb"),
    lambda k: k.fdb.clear(), lambda k: k.fdb[0].update(vlan=11), lambda k: k.fdb[0].update(master="other"),
    lambda k: k.fdb[0].update(flags=[]), lambda k: k.macs[MAC].update(remoteEs="other"),
    lambda k: k.macs[MAC].update(type="local"), lambda k: k.macs[MAC].update(isDuplicate=True),
    lambda k: k.macs[MAC].update(isDuplicate=0), lambda k: k.macs[MAC].pop("isDuplicate"),
])
def test_requires_an_active_zebra_group_and_master_entry(kernel, mutate):
    mutate(kernel)
    remote({})
    assert not kernel.calls


@pytest.mark.parametrize("row", [
    SELF, dict(SELF, nhid=120), dict(SELF, state="permanent"), dict(SELF, src_vni=10020),
    dict(SELF, flags=["self", "extern_learn"]), dict(SELF, dst="10.0.0.3", nhid=None)
])
def test_never_overwrite_or_withdraw_an_unowned_entry(kernel, row):
    owned = {}
    kernel.fdb.append(row)
    remote(owned)
    if row["src_vni"] == 10020:
        assert kernel.calls == [["bridge", "fdb", "add", *BIND]]
        kernel.calls.clear()
    kernel.es = []
    remote(owned)
    assert not kernel.calls


def test_ownership_lost_on_a_replacement(kernel):
    owned = {}
    remote(owned)
    kernel.calls.clear()
    kernel.fdb.append(dict(SELF, nhid=6543))
    kernel.es = []
    remote(owned)
    assert not owned and not kernel.calls


def test_lost_add_reply_does_not_claim_ownership(kernel, monkeypatch):
    def lost(*cmd):
        if "add" in cmd:
            raise subprocess.TimeoutExpired(cmd, 2)
        return kernel.run(*cmd)

    monkeypatch.setattr(sync, "run", lost)
    owned = {}
    with pytest.raises(subprocess.TimeoutExpired):
        remote(owned)
    assert not owned


def test_control_reader_propagates_malformed_json(monkeypatch):
    monkeypatch.setattr(subprocess, "check_output", lambda *a, **kw: b"broken")
    with pytest.raises(json.JSONDecodeError):
        sync.run("ip", "-j", "nexthop", "show")


def test_failed_es_read_closes_flooding_and_reports_the_error(kernel, monkeypatch):
    def fail(*cmd):
        if cmd[0] == "vtysh":
            raise subprocess.TimeoutExpired(cmd, 2)
        return kernel.run(*cmd)

    kernel.flood = True
    monkeypatch.setattr(sync, "run", fail)
    with pytest.raises(subprocess.TimeoutExpired):
        sync.access(ESI, "bond0")
    assert kernel.calls == [FLOOD + ["flood", "off", "bcast_flood", "off", "mcast_flood", "off"]]


@pytest.mark.parametrize("mac", ["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "bad-mac"])
def test_skip_non_hosts_even_if_zebra_lists_them(kernel, mac):
    kernel.macs = {mac: HOST}
    kernel.fdb[0]["mac"] = mac
    remote({})
    assert not kernel.calls
