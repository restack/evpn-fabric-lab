import copy
import json
import signal
import sys
import time
import types
from pathlib import Path

import pytest

from scripts import verify, verify_svi
from scripts.lab import well_formed
from scripts.runtime import Interrupted
from scripts.verify import Session

SPINES = {"spine1": "10.255.0.1", "spine2": "10.255.0.2"}
LEAVES = {"leaf1": ("10.255.0.11", "10.254.0.11"), "leaf2": ("10.255.0.12", "10.254.0.12")}
BRIDGE_MAC = {"leaf1": "02:f5:cb:4f:4d:cf", "leaf2": "26:de:72:ad:d1:df"}
UNDERLAY_NEIGH = {
    "leaf1": [{"dst": "10.0.0.0", "dev": "eth1", "lladdr": "aa:c1:ab:0a:45:e6", "state": ["REACHABLE"]},
              {"dst": "10.0.0.2", "dev": "eth2", "lladdr": "aa:c1:ab:ad:fd:f7", "state": ["REACHABLE"]}],
    "leaf2": [{"dst": "10.0.0.4", "dev": "eth1", "lladdr": "aa:c1:ab:66:6b:49", "state": ["REACHABLE"]},
              {"dst": "10.0.0.6", "dev": "eth2", "lladdr": "aa:c1:ab:87:15:3e", "state": ["REACHABLE"]}],
}


def lab03(vlan=10, vni=10010, net="192.168.10", hosts=(11, 12), svis=(2, 3), plen=24):
    rt = f"65530:{vni}"
    return {
        "lab": "03-evpn-l2", "run_id": "t0", "name": "efl-e3-t0", "overlay": "ibgp", "vni": vni,
        "nodes": {
            **{name: {"role": "spine", "asn": 65000, "router_id": rid} for name, rid in SPINES.items()},
            **{name: {"role": "leaf", "asn": 65100 + int(name[-1]), "router_id": rid, "vtep": vtep, "rd": f"{rid}:{vni}"}
               for name, (rid, vtep) in LEAVES.items()},
            "hosta": {"role": "host", "ip": f"{net}.{hosts[0]}", "mac": f"02:00:00:00:{vlan:02d}:{hosts[0]:02d}"},
            "hostb": {"role": "host", "ip": f"{net}.{hosts[1]}", "mac": f"02:00:00:00:{vlan:02d}:{hosts[1]:02d}"},
        },
        "evpn": {"asn": 65530, "rt": rt, "local_preference": 175, "vlan": vlan, "vni": vni, "bridge": "br0", "vxlan": "vx0"},
        "links": [
            {"a": "spine1", "a_if": "eth1", "a_ip": "10.0.0.0", "b": "leaf1", "b_if": "eth1", "b_ip": "10.0.0.1", "mtu": 1600},
            {"a": "spine2", "a_if": "eth1", "a_ip": "10.0.0.2", "b": "leaf1", "b_if": "eth2", "b_ip": "10.0.0.3", "mtu": 1600},
            {"a": "spine1", "a_if": "eth2", "a_ip": "10.0.0.4", "b": "leaf2", "b_if": "eth1", "b_ip": "10.0.0.5", "mtu": 1600},
            {"a": "spine2", "a_if": "eth2", "a_ip": "10.0.0.6", "b": "leaf2", "b_if": "eth2", "b_ip": "10.0.0.7", "mtu": 1600},
            {"a": "leaf1", "a_if": "eth3", "a_ip": None, "b": "hosta", "b_if": "eth1", "b_ip": None, "mtu": 1500},
            {"a": "leaf2", "a_if": "eth3", "a_ip": None, "b": "hostb", "b_if": "eth1", "b_ip": None, "mtu": 1500},
        ],
        "svi": {"ifname": f"vlan{vlan}", "addresses": {"leaf1": f"{net}.{svis[0]}/{plen}", "leaf2": f"{net}.{svis[1]}/{plen}"}},
    }


class Leaf:
    def __init__(self):
        self.links = {}
        self.self_vlans = set()
        self.suppress = False
        self.forwarding = 1
        self.extra_addrs = []


def addr(family, local, prefixlen, label=None):
    return {"family": family, "local": local, "prefixlen": prefixlen, "scope": "link" if family == "inet6" else "global",
            **({"label": label} if label else {}), "valid_life_time": 4294967295, "preferred_life_time": 4294967295}


def path(rd, prefix, rr, origin, vtep, rt):
    return {
        "vni": rd.split(":")[1], "aspath": {"string": "Local", "segments": [], "length": 0}, "origin": "IGP", "locPrf": 175,
        "valid": True, "multipath": True, "extendedCommunity": {"string": f"RT:{rt} ET:8"}, "originatorId": origin,
        "clusterList": {"list": [rr]}, "nexthops": [{"ip": vtep, "hostname": "spine", "afi": "ipv4", "metric": 0,
                                                     "accessible": True, "used": True}],
        "peer": {"peerId": rr, "routerId": rr, "hostname": "spine", "type": "external"},
    }


class Fabric:
    def __init__(self, path, manifest=None):
        self.path, self.manifest = path, manifest or lab03()
        self.leaf = {name: Leaf() for name in LEAVES}
        self.learned, self.stuck = set(), set()
        self.calls, self.fail, self.hooks, self.edits = [], {}, [], []
        self.sysctl_writes = True
        self.host_neigh = {"hosta": {}, "hostb": {}}

    @property
    def evpn(self):
        return self.manifest["evpn"]

    @property
    def svi(self):
        return self.manifest["svi"]

    def host(self, name):
        return self.manifest["nodes"][name]

    def leaf_of(self, host):
        return next(link["a"] for link in self.manifest["links"] if link["b"] == host)

    def container(self, node):
        return f"clab-{self.manifest['name']}-{node}"

    def svi_up(self, node):
        leaf, evpn = self.leaf[node], self.evpn
        link = leaf.links.get(self.svi["ifname"])
        return bool(link and link["up"] and (link["kind"], link["id"], link["link"]) == ("vlan", evpn["vlan"], evpn["bridge"])
                    and self.svi["addresses"][node] in link["addrs"] and evpn["vlan"] in leaf.self_vlans)

    def advertised(self):
        return {host for host in self.learned if self.svi_up(self.leaf_of(host))} | self.stuck

    def exec(self, node, *argv, timeout=10):
        self.calls.append((node, argv))
        for hook in self.hooks:
            hook(node, argv)
        if (node, argv) in self.fail:
            raise RuntimeError(f"{node}: `{' '.join(argv)}` exited 2: {self.fail[node, argv]}")
        reply = self.answer(node, argv)
        for edit in self.edits:
            reply = edit(node, argv, reply)
        return reply if isinstance(reply, str) else json.dumps(reply)

    def answer(self, node, argv):
        if node.startswith("host"):
            return self.ping(node, argv)
        leaf, evpn = self.leaf[node], self.evpn
        match argv:
            case ("ip", "-j", "-d", "link", "show"):
                return self.link_rows(node)
            case ("ip", "-j", "addr", "show"):
                return self.addr_rows(node)
            case ("ip", "-j", "neigh", "show"):
                return self.neigh_rows(node)
            case ("bridge", "-j", "vlan", "show"):
                rows = [{"ifname": "eth3", "vlans": [{"vlan": evpn["vlan"], "flags": ["PVID", "Egress Untagged"]}]}]
                if leaf.self_vlans:
                    rows.append({"ifname": evpn["bridge"], "vlans": [{"vlan": vid} for vid in sorted(leaf.self_vlans)]})
                return rows + [{"ifname": evpn["vxlan"], "vlans": [{"vlan": evpn["vlan"]}]}]
            case ("sysctl", "-n", *keys):
                return "".join(f"{self.sysctl(leaf, key)}\n" for key in keys)
            case ("sysctl", "-w", setting):
                key, value = setting.split("=")
                self.sysctl(leaf, key)
                if self.sysctl_writes:
                    leaf.links[key.split(".")[3]][key.split(".")[-1]] = int(value)
                return f"{key} = {value}\n"
            case ("bridge", "vlan", "add", "dev", bridge, "vid", vid, "self") if bridge == evpn["bridge"]:
                leaf.self_vlans.add(int(vid))
            case ("bridge", "vlan", "del", "dev", bridge, "vid", vid, "self") if bridge == evpn["bridge"]:
                leaf.self_vlans.remove(int(vid))
            case ("ip", "link", "add", "link", bridge, "name", new, "address", mac, "type", "vlan", "id", vid):
                if new in leaf.links:
                    raise RuntimeError("RTNETLINK answers: File exists")
                leaf.links[new] = vlan_link(int(vid), bridge, mac)
            case ("ip", "link", "set", "dev", dev, "up"):
                self.link(leaf, dev)["up"] = True
            case ("ip", "link", "set", "dev", dev, ("alias" | "address") as field, value):
                self.link(leaf, dev)[field] = value
            case ("ip", "address", "add", address, "dev", dev):
                self.link(leaf, dev)["addrs"].append(address)
            case ("ip", "link", "del", "dev", dev):
                self.link(leaf, dev)
                del leaf.links[dev]
            case ("bridge", "link", "set", "dev", port, "neigh_suppress", knob) if port == evpn["vxlan"]:
                leaf.suppress = knob == "on"
            case ("vtysh", "-c", command):
                return self.vtysh(node, command)
            case _:
                raise RuntimeError(f"{node}: unexpected command {argv}")
        return ""

    def link(self, leaf, dev):
        if dev not in leaf.links:
            raise RuntimeError(f'Cannot find device "{dev}"')
        return leaf.links[dev]

    def sysctl(self, leaf, key):
        if key == "net.ipv4.conf.all.forwarding":
            return leaf.forwarding
        _, family, _, dev, field = key.split(".")
        if dev not in leaf.links:
            raise RuntimeError(f"sysctl: cannot stat /proc/sys/net/{family}/conf/{dev}/{field}: No such file or directory")
        return leaf.links[dev][field]

    def ping(self, host, argv):
        *_, src, dst = argv
        assert argv[:-2] == ("ping", "-n", "-c", "3", "-i", "0.2", "-w", "3", "-I") and src == self.host(host)["ip"]
        leaf = self.leaf_of(host)
        link = self.leaf[leaf].links.get(self.svi["ifname"])
        mac = link and (link["address"] or BRIDGE_MAC[leaf])
        if self.svi_up(leaf) and dst == self.svi["addresses"][leaf].split("/")[0] and self.host_neigh[host].get(dst, mac) == mac:
            self.host_neigh[host][dst] = mac
            self.learned.add(host)
            return f"PING {dst} ({dst}) from {src} : 56(84) bytes of data.\n\n3 packets transmitted, 3 received, 0% packet loss\n"
        raise RuntimeError(f"{host}: `ping` exited 1: 3 packets transmitted, 0 received, 100% packet loss")

    def link_rows(self, node):
        evpn, leaf, mac, vtep = self.evpn, self.leaf[node], BRIDGE_MAC[node], LEAVES[node][1]
        up = ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"]
        rows = [
            {"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK", "UP", "LOWER_UP"], "mtu": 65536, "operstate": "UNKNOWN",
             "link_type": "loopback", "address": "00:00:00:00:00:00"},
            {"ifindex": 2, "ifname": evpn["bridge"], "flags": up, "mtu": 1500, "operstate": "UP", "link_type": "ether",
             "address": mac, "linkinfo": {"info_kind": "bridge", "info_data": {"vlan_filtering": 1, "vlan_protocol": "802.1Q"}}},
            {"ifindex": 3, "ifname": evpn["vxlan"], "flags": up, "mtu": 1500, "master": evpn["bridge"], "operstate": "UNKNOWN",
             "link_type": "ether", "address": mac, "linkinfo": {
                 "info_kind": "vxlan", "info_data": {"id": 0, "local": vtep, "port": 4789, "external": True, "vnifilter": True,
                                                     "learning": False},
                 "info_slave_kind": "bridge", "info_slave_data": {
                     "state": "forwarding", "learning": False, "flood": True, "bcast_flood": True,
                     "neigh_suppress": leaf.suppress, "neigh_vlan_suppress": False, "vlan_tunnel": True}}},
            *({"ifindex": 4 + i, "ifname": f"eth{i + 1}", "flags": up, "mtu": 1500 if i == 2 else 1600, "operstate": "UP",
               "link_type": "ether", "address": f"aa:c1:ab:4b:f0:3{i}", "linkinfo": {"info_kind": "veth"}} for i in range(3)),
        ]
        for index, (dev, link) in enumerate(leaf.links.items(), 7):
            rows.append({
                "ifindex": index, "link": link["link"], "ifname": dev, "flags": up if link["up"] else ["BROADCAST", "MULTICAST"],
                "mtu": 1500, "operstate": "UP" if link["up"] else "DOWN", "link_type": "ether", "address": link["address"] or mac,
                "linkinfo": {"info_kind": link["kind"], "info_data": {"protocol": "802.1Q", "id": link["id"], "flags": ["REORDER_HDR"]}},
                **({"ifalias": link["alias"]} if link["alias"] else {}),
            })
        return rows

    def addr_rows(self, node):
        evpn, leaf = self.evpn, self.leaf[node]
        rid, vtep = LEAVES[node]
        rows = [
            {"ifname": "lo", "addr_info": [addr("inet", "127.0.0.1", 8, "lo"), addr("inet", rid, 32, "lo"),
                                           addr("inet", vtep, 32, "lo"), addr("inet6", "::1", 128)]},
            {"ifname": evpn["bridge"], "addr_info": [addr("inet6", "fe80::f5:cbff:fe4f:4dcf", 64)]},
            {"ifname": evpn["vxlan"], "addr_info": [addr("inet6", "fe80::f5:cbff:fe4f:4dcf", 64)]},
        ]
        for dev, link in leaf.links.items():
            ipv6 = [addr("inet6", "fe80::f5:cbff:fe4f:4dcf", 64)] if link["up"] and not link["disable_ipv6"] else []
            rows.append({"ifname": dev, "addr_info": [addr("inet", *a.split("/"), dev) for a in link["addrs"]] + ipv6})
        for dev, local, prefixlen in leaf.extra_addrs:
            rows.append({"ifname": dev, "addr_info": [addr("inet", local, prefixlen, dev)]})
        for row in rows:
            for entry in row["addr_info"]:
                entry["prefixlen"] = int(entry["prefixlen"])
        return rows

    def neigh_rows(self, node):
        rows = copy.deepcopy(UNDERLAY_NEIGH[node])
        if self.svi_up(node):
            dev = self.svi["ifname"]
            for host in sorted(self.learned):
                if self.leaf_of(host) == node:
                    rows.append({"dst": self.host(host)["ip"], "dev": dev, "lladdr": self.host(host)["mac"], "state": ["DELAY"]})
            for host in sorted(self.advertised()):
                if self.leaf_of(host) != node:
                    rows.append({"dst": self.host(host)["ip"], "dev": dev, "lladdr": self.host(host)["mac"], "extern_learn": None,
                                 "state": ["NOARP"], "protocol": "zebra"})
        return rows

    def vtysh(self, node, command):
        evpn, leaf, vni = self.evpn, self.leaf[node], self.evpn["vni"]
        other = next(vtep for name, (_, vtep) in LEAVES.items() if name != node)
        if command == f"show evpn vni {vni} json":
            svis = [dev for dev, link in leaf.links.items()
                    if link["up"] and (link["kind"], link["id"], link["link"]) == ("vlan", evpn["vlan"], evpn["bridge"])]
            return {"vni": vni, "type": "L2", "vlan": evpn["vlan"], "bridge": evpn["bridge"], "tenantVrf": "default",
                    "vxlanInterface": evpn["vxlan"], "vxlanIfindex": 3, **({"sviInterface": svis[0], "sviIfindex": 7} if svis else {}),
                    "vtepIp": LEAVES[node][1], "mcastGroup": "0.0.0.0", "advertiseGatewayMacip": "No", "advertiseSviMacip": "No",
                    "numMacs": 2, "numArpNd": (self.vtysh(node, f"show evpn arp-cache vni {vni} json") or {}).get("numArpNd", 0),
                    "numRemoteVteps": 1, "remoteVteps": [{"ip": other, "flood": "HER"}]}
        if command == f"show evpn arp-cache vni {vni} json":
            entries = {}
            if self.svi_up(node):
                for host in sorted(self.learned):
                    if self.leaf_of(host) == node:
                        entries[self.host(host)["ip"]] = {"type": "local", "state": "active", "mac": self.host(host)["mac"],
                                                          "localSequence": 0, "remoteSequence": 0, "detectionCount": 0,
                                                          "isDuplicate": False}
                for host in sorted(self.advertised()):
                    if self.leaf_of(host) != node:
                        entries[self.host(host)["ip"]] = {"type": "remote", "state": "active", "mac": self.host(host)["mac"],
                                                          "remoteVtep": LEAVES[self.leaf_of(host)][1], "localSequence": 0,
                                                          "remoteSequence": 0, "detectionCount": 0, "isDuplicate": False}
            return {"numArpNd": len(entries), **entries} if entries else ""
        if command == "show bgp l2vpn evpn route detail type 2 json":
            return self.bgp(node)
        raise RuntimeError(f"{node}: unexpected vtysh command {command!r}")

    def bgp(self, node):
        table = {}
        for origin, (rid, vtep) in LEAVES.items():
            rd = f"{rid}:{self.evpn['vni']}"
            routes = {"rd": rd}
            for host in ("hosta", "hostb"):
                if self.leaf_of(host) != origin:
                    continue
                anchor = f"[2]:[0]:[48]:[{self.host(host)['mac']}]"
                prefixes = [anchor] + ([f"{anchor}:[32]:[{self.host(host)['ip']}]"] if host in self.advertised() else [])
                for prefix in prefixes:
                    if origin == node:
                        paths = [[{"valid": True, "local": True, "nexthops": [{"ip": vtep}], "peer": {"peerId": "0.0.0.0"}}]]
                    else:
                        paths = [[path(rd, prefix, rr, rid, vtep, self.evpn["rt"])] for rr in SPINES.values()]
                    routes[prefix] = {"prefix": prefix, "rd": rd, "routeType": 2, "pathCount": len(paths), "paths": paths}
            routes["numRoutes"] = len(routes) - 1
            table[rd] = routes
        table["numPrefix"] = sum(routes["numRoutes"] for routes in table.values())
        return table


def vlan_link(vid, bridge, address=None, up=False, alias=None):
    return {"kind": "vlan", "id": vid, "link": bridge, "address": address, "alias": alias, "up": up, "addrs": [],
            "forwarding": 1, "disable_ipv6": 0}


def when(node, match, action):
    def hook(at, argv):
        if at == node and match(argv):
            action()
    return hook


def is_link_add(argv):
    return argv[:3] == ("ip", "link", "add")


def state(fabric):
    return {name: copy.deepcopy(vars(leaf)) for name, leaf in fabric.leaf.items()}


def writes(fabric):
    return [(node, argv) for node, argv in fabric.calls
            if not (argv[0] == "vtysh" or "-j" in argv[:2] or argv[:2] == ("sysctl", "-n"))]


def failed(checks):
    return [(check["id"], check["node"]) for check in checks if not check["passed"]]


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(verify, "POLL_INTERVAL", 0.01)
    monkeypatch.setattr(verify_svi, "CONVERGE_S", 0.2)


@pytest.fixture
def arp(monkeypatch):
    calls, during = [], {}
    module = types.ModuleType("scripts.verify_arp")

    def checks(session, **mode):
        [(name, value)] = mode.items()
        fabric = session.run
        calls.append({"mode": name, "value": value, "suppress": {n: leaf.suppress for n, leaf in fabric.leaf.items()},
                      "svi": {n: fabric.svi_up(n) for n in fabric.leaf}})
        reply = [{"id": f"arp.{name}", "passed": True, "node": "leaf1", "expected": mode, "observed": mode, "evidence": ""}]
        replaced = during[name](fabric) if name in during else None
        return reply if replaced is None else replaced

    module.checks = checks
    monkeypatch.setitem(sys.modules, "scripts.verify_arp", module)
    return calls, during


def run(fabric):
    return verify_svi.checks(Session(fabric, 0))


HEALTHY = [
    ("svi.state-before", "leaf1"), ("svi.state-before", "leaf2"),
    ("svi.macip-absent-before", "leaf1"), ("svi.macip-absent-before", "leaf2"),
    ("svi.non-routing", "leaf1"), ("svi.setup", "leaf1"), ("svi.non-routing", "leaf2"), ("svi.setup", "leaf2"),
    ("svi.ready", "leaf1"), ("svi.ready", "leaf2"),
    ("svi.local-ping", "hosta"), ("svi.local-ping", "hostb"),
    ("svi.local-neighbor", "leaf1"), ("svi.local-neighbor", "leaf2"),
    ("svi.macip-paths", "leaf1"), ("svi.remote-neighbor", "leaf1"),
    ("svi.macip-paths", "leaf2"), ("svi.remote-neighbor", "leaf2"),
    ("arp.with_svi", "leaf1"), ("svi.arp-with-svi", "leaf1,leaf2"),
    ("svi.suppress-on", "leaf1"), ("svi.suppress-on", "leaf2"),
    ("arp.suppressed", "leaf1"), ("svi.arp-suppressed", "leaf1,leaf2"),
    ("svi.restore", "leaf1,leaf2"),
    ("svi.state-after", "leaf1"), ("svi.state-after", "leaf2"),
    ("svi.macip-withdrawn", "leaf1"), ("svi.macip-withdrawn", "leaf2"),
]


def test_stage_learns_ip_bindings_compares_arp_with_and_without_suppression_then_restores(tmp_path, arp):
    fabric = Fabric(tmp_path)
    clean = state(fabric)
    checks = run(fabric)

    assert [(check["id"], check["node"]) for check in checks] == HEALTHY
    assert failed(checks) == []
    assert all(well_formed(check) for check in checks) and json.dumps(checks)
    calls, _ = arp
    assert calls == [
        {"mode": "with_svi", "value": True, "suppress": {"leaf1": False, "leaf2": False}, "svi": {"leaf1": True, "leaf2": True}},
        {"mode": "suppressed", "value": True, "suppress": {"leaf1": True, "leaf2": True}, "svi": {"leaf1": True, "leaf2": True}},
    ]
    assert state(fabric) == clean
    assert not fabric.advertised()


def test_checks_carry_manifest_keys_and_reflected_macip_paths(tmp_path, arp):
    checks = {(check["id"], check["node"]): check for check in run(Fabric(tmp_path))}

    paths = checks["svi.macip-paths", "leaf1"]
    assert paths["expected"]["rd"] == "10.255.0.12:10010"
    assert paths["expected"]["prefix"] == "[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.10.12]"
    assert [(p["peer"], p["nexthop"], p["rts"], p["originator"]) for p in paths["observed"]["paths"]] == [
        ("10.255.0.1", "10.254.0.12", ["65530:10010"], "10.255.0.12"),
        ("10.255.0.2", "10.254.0.12", ["65530:10010"], "10.255.0.12"),
    ]
    assert checks["svi.remote-neighbor", "leaf1"]["observed"] == {
        "ip": "192.168.10.12",
        "kernel": [{"lladdr": "02:00:00:00:10:12", "extern_learn": True, "protocol": "zebra", "state": ["NOARP"]}],
        "zebra": {"type": "remote", "mac": "02:00:00:00:10:12", "remoteVtep": "10.254.0.12", "state": "active",
                  "isDuplicate": False},
    }
    assert checks["svi.local-neighbor", "leaf2"]["observed"]["kernel"] == [
        {"lladdr": "02:00:00:00:10:12", "extern_learn": False, "protocol": None, "state": ["DELAY"]}
    ]
    before, withdrawn = checks["svi.macip-absent-before", "leaf2"], checks["svi.macip-withdrawn", "leaf2"]
    assert before["expected"]["anchor"] == "[2]:[0]:[48]:[02:00:00:00:10:11]"
    assert before["observed"] == withdrawn["observed"] == {"paths": before["expected"]["paths"], "macip": []}
    ready = checks["svi.ready", "leaf1"]["observed"]
    assert ready["addresses"] == ["vlan10 inet 192.168.10.2/24"] and ready["svi_sysctl"] == {"forwarding": 0, "disable_ipv6": 1}
    marker = checks["svi.setup", "leaf1"]["observed"]["marker"]
    assert ready["links"] == [{"ifname": "vlan10", "kind": "vlan", "id": 10, "link": "br0", "address": "02:f5:cb:4f:4d:cf",
                               "alias": marker["alias"], "operstate": "UP"}]
    assert ready["zebra_svi"] == "vlan10" and ready["bridge_mac"] == "02:f5:cb:4f:4d:cf"


def test_each_phase_saves_its_own_evidence(tmp_path, arp):
    checks = run(Fabric(tmp_path))
    by_id = {}
    for check in checks:
        if check["id"].startswith("svi."):
            assert check["evidence"], check["id"]
            for rel in check["evidence"].split():
                assert (tmp_path / rel).is_file() and f"/{check['id']}/" in rel
            by_id.setdefault(check["id"], set()).update(check["evidence"].split())
    assert len({frozenset(files) for files in by_id.values()}) == len(by_id)


def test_setup_is_non_routing_before_it_is_addressed_and_cleanup_runs_newest_first(tmp_path, arp):
    fabric = Fabric(tmp_path)
    checks = run(fabric)
    marker = {c["node"]: c["observed"]["marker"] for c in checks if c["id"] == "svi.setup"}
    vid, svi = ("dev", "br0", "vid", "10", "self"), ("dev", "vlan10")

    def setup(leaf, address):
        return [
            (leaf, ("bridge", "vlan", "add", *vid)),
            (leaf, ("ip", "link", "add", "link", "br0", "name", "vlan10", "address", marker[leaf]["created_with_address"],
                    "type", "vlan", "id", "10")),
            (leaf, ("ip", "link", "set", *svi, "alias", marker[leaf]["alias"])),
            (leaf, ("ip", "link", "set", *svi, "address", BRIDGE_MAC[leaf])),
            (leaf, ("sysctl", "-w", "net.ipv6.conf.vlan10.disable_ipv6=1")),
            (leaf, ("sysctl", "-w", "net.ipv4.conf.vlan10.forwarding=0")),
            (leaf, ("ip", "address", "add", address, *svi)),
            (leaf, ("ip", "link", "set", *svi, "up")),
        ]

    knob = ("bridge", "link", "set", "dev", "vx0", "neigh_suppress")
    assert writes(fabric) == [
        *setup("leaf1", "192.168.10.2/24"), *setup("leaf2", "192.168.10.3/24"),
        ("hosta", ("ping", "-n", "-c", "3", "-i", "0.2", "-w", "3", "-I", "192.168.10.11", "192.168.10.2")),
        ("hostb", ("ping", "-n", "-c", "3", "-i", "0.2", "-w", "3", "-I", "192.168.10.12", "192.168.10.3")),
        ("leaf1", (*knob, "on")), ("leaf2", (*knob, "on")),
        ("leaf2", (*knob, "off")), ("leaf1", (*knob, "off")),
        ("leaf2", ("ip", "link", "del", *svi)), ("leaf2", ("bridge", "vlan", "del", *vid)),
        ("leaf1", ("ip", "link", "del", *svi)), ("leaf1", ("bridge", "vlan", "del", *vid)),
    ]
    gate = fabric.calls.index(("leaf1", ("sysctl", "-n", "net.ipv4.conf.vlan10.forwarding", "net.ipv6.conf.vlan10.disable_ipv6",
                                         "net.ipv4.conf.all.forwarding")))
    assert fabric.calls.index(("leaf1", ("sysctl", "-w", "net.ipv4.conf.vlan10.forwarding=0"))) < gate
    assert gate < fabric.calls.index(("leaf1", ("ip", "address", "add", "192.168.10.2/24", *svi)))


def test_each_svi_is_created_with_its_own_marker_and_answers_with_the_stable_bridge_mac(tmp_path, arp):
    fabric = Fabric(tmp_path)
    first, second = run(fabric), run(fabric)

    assert failed(first) == failed(second) == []
    markers = [check["observed"]["marker"] for check in first + second if check["id"] == "svi.setup"]
    macs = [marker["created_with_address"] for marker in markers]
    assert len(set(macs)) == 4 and all(int(mac[:2], 16) & 3 == 2 and mac == mac.lower() for mac in macs)
    assert len({marker["alias"] for marker in markers}) == 2
    assert fabric.host_neigh == {"hosta": {"192.168.10.2": BRIDGE_MAC["leaf1"]}, "hostb": {"192.168.10.3": BRIDGE_MAC["leaf2"]}}


def test_a_repeat_after_an_interrupted_stage_reuses_the_hosts_cached_svi_neighbor(tmp_path, arp):
    fabric = Fabric(tmp_path)
    clean = state(fabric)
    arp[1]["suppressed"] = lambda f: signal.raise_signal(signal.SIGINT)
    with pytest.raises(Interrupted):
        run(fabric)
    del arp[1]["suppressed"]

    assert state(fabric) == clean and fabric.host_neigh["hosta"] == {"192.168.10.2": BRIDGE_MAC["leaf1"]}
    assert failed(run(fabric)) == []


@pytest.mark.parametrize("command", ["alias", "address"])
def test_an_svi_interrupted_before_its_bridge_mac_is_set_is_still_removed(tmp_path, arp, command):
    fabric = Fabric(tmp_path)
    clean = state(fabric)
    fabric.hooks.append(when("leaf2", lambda argv: argv[4:6] == ("vlan10", command), lambda: signal.raise_signal(signal.SIGINT)))

    with pytest.raises(Interrupted) as raised:
        run(fabric)
    assert raised.value.checks[-1]["id"] == "svi.restore" and raised.value.checks[-1]["passed"]
    assert ("leaf2", ("ip", "link", "del", "dev", "vlan10")) in fabric.calls and state(fabric) == clean


def test_alternative_inventory_drives_every_name_and_address(tmp_path, arp):
    manifest = lab03(vlan=20, vni=10020, net="10.20.0", hosts=(21, 22), svis=(5, 6), plen=26)
    fabric = Fabric(tmp_path, manifest)
    checks = run(fabric)

    assert failed(checks) == []
    assert [(c["id"], c["node"]) for c in checks] == HEALTHY
    assert ("leaf2", ("ip", "address", "add", "10.20.0.6/26", "dev", "vlan20")) in fabric.calls
    assert ("leaf1", ("bridge", "vlan", "add", "dev", "br0", "vid", "20", "self")) in fabric.calls
    paths = {(c["id"], c["node"]): c for c in checks}["svi.macip-paths", "leaf2"]["expected"]
    assert (paths["rd"], paths["prefix"]) == ("10.255.0.11:10020", "[2]:[0]:[48]:[02:00:00:00:20:21]:[32]:[10.20.0.21]")
    assert not any(argv[:2] == ("sysctl", "-w") and "all" in argv[2] for _, argv in fabric.calls)


def edit_bgp(node, prefix_test, change):
    def edit(at, argv, reply):
        if at == node and argv == ("vtysh", "-c", "show bgp l2vpn evpn route detail type 2 json"):
            for routes in reply.values():
                if isinstance(routes, dict):
                    for prefix in [p for p in routes if prefix_test(p)]:
                        change(routes, prefix)
        return reply
    return edit


def edit_json(node, argv_match, change):
    def edit(at, argv, reply):
        if at == node and argv == argv_match and reply:
            reply = copy.deepcopy(reply)
            change(reply)
        return reply
    return edit


def foreign_svi(fabric, leaf="leaf2", name="vlan10"):
    fabric.leaf[leaf].links[name] = vlan_link(10, "br0", "02:00:00:ee:00:31", up=True, alias="owned-elsewhere")


@pytest.mark.parametrize("prepare, failing", [
    (lambda f: f.leaf["leaf2"].links.update(vlan10=vlan_link(10, "br0")), [("svi.state-before", "leaf2")]),
    (lambda f: f.leaf["leaf1"].links.update({"br0.10": vlan_link(10, "br0", up=True)}), [("svi.state-before", "leaf1")]),
    (lambda f: f.leaf["leaf1"].self_vlans.add(10), [("svi.state-before", "leaf1")]),
    (lambda f: setattr(f.leaf["leaf2"], "suppress", True), [("svi.state-before", "leaf2")]),
    (lambda f: f.leaf["leaf2"].extra_addrs.append(("lo", "192.168.10.3", 32)), [("svi.state-before", "leaf2")]),
    (lambda f: f.leaf["leaf1"].extra_addrs.append(("eth3", "192.168.10.2", 24)), [("svi.state-before", "leaf1")]),
    (lambda f: f.stuck.add("hostb"), [("svi.macip-absent-before", "leaf1")]),
    (lambda f: f.edits.append(edit_bgp("leaf2", lambda p: p == "[2]:[0]:[48]:[02:00:00:00:10:11]",
                                       lambda routes, p: routes[p]["paths"].pop())), [("svi.macip-absent-before", "leaf2")]),
    (lambda f: f.edits.append(edit_json("leaf1", ("bridge", "-j", "vlan", "show"), lambda reply: reply.__setitem__(0, "br0"))),
     [("svi.state-before", "leaf1")]),
    (lambda f: f.edits.append(edit_json("leaf2", ("vtysh", "-c", "show evpn vni 10010 json"),
                                        lambda reply: reply.update(sviInterface="vlan10"))), [("svi.state-before", "leaf2")]),
    (lambda f: f.edits.append(edit_json("leaf1", ("vtysh", "-c", "show evpn vni 10010 json"),
                                        lambda reply: reply.update(vni=10011))), [("svi.state-before", "leaf1")]),
], ids=["svi-exists", "other-vlan-device", "bridge-self-vlan", "suppression-on", "address-on-lo", "address-on-port",
        "macip-already-advertised", "anchor-one-reflector", "malformed-vlan-json", "zebra-has-svi", "zebra-wrong-vni"])
def test_nothing_is_touched_unless_the_fabric_starts_clean(tmp_path, arp, prepare, failing):
    fabric = Fabric(tmp_path)
    prepare(fabric)
    before = state(fabric)
    checks = run(fabric)

    assert failed(checks) == failing
    assert {check["id"] for check in checks} <= {"svi.state-before", "svi.macip-absent-before"}
    assert writes(fabric) == [] and state(fabric) == before and arp[0] == []


def test_partial_setup_records_what_ran_and_undoes_only_that(tmp_path, arp):
    fabric = Fabric(tmp_path)
    fabric.fail["leaf2", ("ip", "address", "add", "192.168.10.3/24", "dev", "vlan10")] = "RTNETLINK answers: Permission denied"
    clean = state(fabric)
    checks = run(fabric)
    by = {(c["id"], c["node"]): c for c in checks}

    assert failed(checks) == [("svi.setup", "leaf2")]
    events = by["svi.setup", "leaf2"]["observed"]["events"]
    assert [e["ok"] for e in events] == [True] * 6 + [False] and "Permission denied" in events[-1]["error"]
    assert [e["argv"] for e in by["svi.restore", "leaf1,leaf2"]["observed"]["events"]] == [
        ["ip", "link", "del", "dev", "vlan10"], ["bridge", "vlan", "del", "dev", "br0", "vid", "10", "self"]] * 2
    assert [e["node"] for e in by["svi.restore", "leaf1,leaf2"]["observed"]["events"]] == ["leaf2", "leaf2", "leaf1", "leaf1"]
    assert "svi.ready" not in {c["id"] for c in checks} and arp[0] == []
    assert state(fabric) == clean


def test_sysctl_gate_stops_before_addressing_when_the_kernel_keeps_forwarding(tmp_path, arp):
    fabric = Fabric(tmp_path)
    fabric.sysctl_writes = False
    checks = run(fabric)
    by = {(c["id"], c["node"]): c for c in checks}

    assert failed(checks) == [("svi.non-routing", "leaf1"), ("svi.setup", "leaf1")]
    assert by["svi.non-routing", "leaf1"]["observed"] == {"forwarding": 1, "disable_ipv6": 0, "global_forwarding": 1}
    assert not any(argv[:3] in (("ip", "address", "add"),) or argv[-1] == "up" for _, argv in fabric.calls)
    assert not any(node == "leaf2" for node, _ in writes(fabric))
    assert fabric.leaf["leaf1"].links == {} and fabric.leaf["leaf1"].self_vlans == set()


def arp_cache_edit(node, ip, **fields):
    return edit_json(node, ("vtysh", "-c", "show evpn arp-cache vni 10010 json"), lambda reply: reply[ip].update(fields))


def neigh_edit(node, ip, change):
    def apply(reply):
        for row in reply:
            if row["dst"] == ip:
                change(row)
    return edit_json(node, ("ip", "-j", "neigh", "show"), apply)


@pytest.mark.parametrize("edit, failing", [
    (edit_bgp("leaf1", lambda p: p.endswith("[192.168.10.12]"),
              lambda routes, p: routes[p]["paths"][0][0]["extendedCommunity"].update(string="RT:65530:10011 ET:8")),
     ("svi.macip-paths", "leaf1")),
    (edit_bgp("leaf2", lambda p: p.endswith("[192.168.10.11]"),
              lambda routes, p: routes.update({p.replace("10.11]", "10.99]"): routes.pop(p)})),
     ("svi.macip-paths", "leaf2")),
    (edit_bgp("leaf1", lambda p: p.endswith("[192.168.10.12]"), lambda routes, p: routes[p]["paths"].pop()),
     ("svi.macip-paths", "leaf1")),
    (edit_bgp("leaf2", lambda p: p.endswith("[192.168.10.11]"),
              lambda routes, p: routes[p]["paths"][1][0]["nexthops"][0].update(accessible=False)),
     ("svi.macip-paths", "leaf2")),
    (edit_bgp("leaf1", lambda p: p.endswith("[192.168.10.12]"), lambda routes, p: routes[p]["paths"][1][0].update(vni="10011")),
     ("svi.macip-paths", "leaf1")),
    (arp_cache_edit("leaf1", "192.168.10.12", mac="02:00:00:00:10:99"), ("svi.remote-neighbor", "leaf1")),
    (arp_cache_edit("leaf2", "192.168.10.11", remoteVtep="10.254.0.99"), ("svi.remote-neighbor", "leaf2")),
    (arp_cache_edit("leaf1", "192.168.10.12", isDuplicate=True), ("svi.remote-neighbor", "leaf1")),
    (arp_cache_edit("leaf1", "192.168.10.12", isDuplicate=0), ("svi.remote-neighbor", "leaf1")),
    (arp_cache_edit("leaf2", "192.168.10.12", isDuplicate=0), ("svi.local-neighbor", "leaf2")),
    (neigh_edit("leaf1", "192.168.10.12", lambda row: row.pop("extern_learn")), ("svi.remote-neighbor", "leaf1")),
    (neigh_edit("leaf2", "192.168.10.11", lambda row: row.update(lladdr="02:00:00:00:10:12")), ("svi.remote-neighbor", "leaf2")),
    (neigh_edit("leaf1", "192.168.10.11", lambda row: row.update(state=["FAILED"])), ("svi.local-neighbor", "leaf1")),
    (arp_cache_edit("leaf2", "192.168.10.12", type="remote"), ("svi.local-neighbor", "leaf2")),
    (lambda node, argv, reply: "" if argv[-1] == "show evpn arp-cache vni 10010 json" and node == "leaf1" else reply,
     ("svi.local-neighbor", "leaf1")),
], ids=["wrong-rt", "wrong-ip", "one-reflector", "inaccessible", "wrong-vni", "wrong-mac", "wrong-vtep", "duplicate",
        "remote-numeric-flag", "local-numeric-flag", "no-extern-learn", "neighbor-mac", "local-failed", "local-typed-remote",
        "empty-arp-cache"])
def test_learning_mismatch_skips_suppression_and_still_restores(tmp_path, arp, edit, failing):
    fabric = Fabric(tmp_path)
    fabric.edits.append(edit)
    clean = state(fabric)
    checks = run(fabric)

    assert failing in failed(checks)
    assert all(check_id in ("svi.local-neighbor", "svi.remote-neighbor", "svi.macip-paths") for check_id, _ in failed(checks))
    assert arp[0] == [] and "svi.suppress-on" not in {c["id"] for c in checks}
    assert state(fabric) == clean and not fabric.advertised()


def test_empty_arp_cache_is_an_error_not_an_absence(tmp_path, arp):
    fabric = Fabric(tmp_path)
    fabric.edits.append(lambda node, argv, reply: "" if argv[-1].startswith("show evpn arp-cache") else reply)
    by = {(c["id"], c["node"]): c for c in run(fabric)}

    assert not by["svi.remote-neighbor", "leaf2"]["passed"]
    assert by["svi.remote-neighbor", "leaf2"]["error"].startswith("JSONDecodeError")
    assert by["svi.remote-neighbor", "leaf2"]["attempts"] > 1


def test_an_svi_without_either_marker_is_never_deleted(tmp_path, arp):
    fabric = Fabric(tmp_path)

    def timed_out_after_creating():
        fabric.leaf["leaf1"].links.update(vlan10=vlan_link(10, "br0"))
        raise RuntimeError("leaf1: `ip link add` timed out after 10s")

    fabric.hooks.append(when("leaf1", is_link_add, timed_out_after_creating))
    checks = run(fabric)
    by = {(c["id"], c["node"]): c for c in checks}

    assert failed(checks) == [("svi.setup", "leaf1"), ("svi.restore", "leaf1"), ("svi.state-after", "leaf1")]
    assert by["svi.restore", "leaf1"]["observed"]["events"][0]["skipped"] == (
        "vlan10 has address '02:f5:cb:4f:4d:cf' and alias None, neither marks this stage")
    assert ("leaf1", ("ip", "link", "del", "dev", "vlan10")) not in fabric.calls
    assert "vlan10" in fabric.leaf["leaf1"].links and fabric.leaf["leaf1"].self_vlans == set()


def test_a_replaced_svi_survives_cleanup_and_fails_restore(tmp_path, arp):
    fabric = Fabric(tmp_path)
    arp[1]["with_svi"] = foreign_svi
    checks = run(fabric)
    by = {(c["id"], c["node"]): c for c in checks}
    events = by["svi.restore", "leaf1,leaf2"]["observed"]["events"]

    assert ("svi.restore", "leaf1,leaf2") in failed(checks) and ("svi.state-after", "leaf2") in failed(checks)
    assert [e for e in events if not e["ok"]] == [
        {"node": "leaf2", "argv": ["ip", "link", "del", "dev", "vlan10"], "ok": False,
         "skipped": "vlan10 has address '02:00:00:ee:00:31' and alias 'owned-elsewhere', neither marks this stage"}]
    assert fabric.leaf["leaf2"].links["vlan10"]["address"] == "02:00:00:ee:00:31"
    assert fabric.leaf["leaf1"].links == {} and not any(leaf.suppress for leaf in fabric.leaf.values())


def test_a_failed_undo_does_not_stop_the_rest_of_the_rollback(tmp_path, arp):
    fabric = Fabric(tmp_path)
    fabric.fail["leaf2", ("ip", "link", "del", "dev", "vlan10")] = "RTNETLINK answers: Device or resource busy"
    checks = run(fabric)
    events = {(c["id"], c["node"]): c for c in checks}["svi.restore", "leaf1,leaf2"]["observed"]["events"]

    assert failed(checks) == [("svi.restore", "leaf1,leaf2"), ("svi.state-after", "leaf2")]
    assert [e["ok"] for e in events] == [True, True, False, True, True, True]
    assert "Device or resource busy" in events[2]["error"]
    assert fabric.leaf["leaf1"].links == {} and fabric.leaf["leaf2"].self_vlans == set()


def no_space_under(monkeypatch, check_id):
    write_text = Path.write_text

    def write(path, *args, **kwargs):
        if check_id in path.parts:
            raise OSError(28, "No space left on device", str(path))
        return write_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", write)


@pytest.mark.parametrize("foreign", [False, True])
def test_rollback_still_undoes_what_it_owns_when_its_evidence_cannot_be_written(tmp_path, arp, monkeypatch, foreign):
    fabric = Fabric(tmp_path)
    clean = state(fabric)
    if foreign:
        arp[1]["with_svi"] = foreign_svi
    no_space_under(monkeypatch, "svi.restore")
    checks = run(fabric)
    restore = {(c["id"], c["node"]): c for c in checks}["svi.restore", "leaf1,leaf2"]
    events = restore["observed"]["events"]

    assert not restore["passed"] and len(events) == 6
    assert all(not leaf.suppress and leaf.self_vlans == set() for leaf in fabric.leaf.values())
    if foreign:
        assert fabric.leaf["leaf2"].links["vlan10"]["alias"] == "owned-elsewhere"
        assert fabric.leaf["leaf1"].links == {}
        assert ("leaf2", ("ip", "link", "del", "dev", "vlan10")) not in fabric.calls
        assert len([e for e in events if e.get("skipped")]) == 1
    else:
        assert state(fabric) == clean
        assert all(e["ok"] for e in events)
        assert failed(checks) == [("svi.restore", "leaf1,leaf2")]
    assert "No space left on device" in restore["error"]


def test_a_failed_ownership_read_blocks_its_undo_when_its_error_cannot_be_written(tmp_path, arp, monkeypatch):
    fabric = Fabric(tmp_path)
    link_show = ("ip", "-j", "-d", "link", "show")
    arp[1]["suppressed"] = lambda f: f.fail.update({("leaf2", link_show): "Error response from daemon: container is restarting"})
    no_space_under(monkeypatch, "svi.restore")
    checks = run(fabric)
    restore = {(c["id"], c["node"]): c for c in checks}["svi.restore", "leaf1,leaf2"]
    events = restore["observed"]["events"]

    assert not restore["passed"]
    assert [(e["node"], e["ok"]) for e in events] == [
        ("leaf2", False), ("leaf1", True), ("leaf2", False), ("leaf2", True), ("leaf1", True), ("leaf1", True)]
    assert all(e["error"].startswith("RuntimeError: ") and "container is restarting" in e["error"] for e in events if not e["ok"])
    assert ("leaf2", ("ip", "link", "del", "dev", "vlan10")) not in fabric.calls
    assert fabric.leaf["leaf2"].suppress and "vlan10" in fabric.leaf["leaf2"].links
    assert fabric.leaf["leaf1"].links == {} and not fabric.leaf["leaf1"].suppress
    assert all(leaf.self_vlans == set() for leaf in fabric.leaf.values())
    assert "No space left on device" in restore["error"]


def test_evidence_that_cannot_be_written_outside_rollback_still_fails_its_check(tmp_path, arp, monkeypatch):
    fabric = Fabric(tmp_path)
    no_space_under(monkeypatch, "svi.state-before")
    checks = run(fabric)

    assert failed(checks) == [("svi.state-before", "leaf1"), ("svi.state-before", "leaf2")]
    assert all(c["error"].startswith("OSError: ") and "No space left on device" in c["error"] for c in checks if not c["passed"])
    assert writes(fabric) == [] and arp[0] == []


def test_a_macip_route_that_outlives_the_svis_fails_within_the_bound(tmp_path, arp):
    fabric = Fabric(tmp_path)
    arp[1]["suppressed"] = lambda f: f.stuck.add("hostb")
    start = time.monotonic()
    checks = run(fabric)
    withdrawn = {(c["id"], c["node"]): c for c in checks}["svi.macip-withdrawn", "leaf1"]

    assert failed(checks) == [("svi.macip-withdrawn", "leaf1")]
    assert withdrawn["observed"]["macip"] == ["10.255.0.12:10010 [2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.10.12]"]
    assert withdrawn["attempts"] > 1 and time.monotonic() - start < 5


@pytest.mark.parametrize("change", [
    lambda path: path["nexthops"][0].update(accessible=False),
    lambda path: path["extendedCommunity"].update(string="RT:65530:10010"),
    lambda path: path.update(vni="10011"),
    lambda path: path.pop("vni"),
], ids=["inaccessible", "no-vxlan-encapsulation", "wrong-vni", "no-vni"])
def test_a_mac_only_path_left_after_the_svis_must_still_be_usable(tmp_path, arp, change):
    fabric = Fabric(tmp_path)
    mac_only = edit_bgp("leaf1", lambda p: p == "[2]:[0]:[48]:[02:00:00:00:10:12]",
                        lambda routes, p: change(routes[p]["paths"][0][0]))
    arp[1]["suppressed"] = lambda f: f.edits.append(mac_only)
    checks = run(fabric)
    withdrawn = {(c["id"], c["node"]): c for c in checks}["svi.macip-withdrawn", "leaf1"]

    assert failed(checks) == [("svi.macip-withdrawn", "leaf1")]
    assert withdrawn["observed"] is None and withdrawn["error"].startswith("ValueError: ")


def zebra_neighbors(node, count):
    def change(reply):
        reply.pop("numArpNd") if count is None else reply.update(numArpNd=count)
    return edit_json(node, ("vtysh", "-c", "show evpn vni 10010 json"), change)


@pytest.mark.parametrize("count", [1, False, None], ids=["stale", "boolean", "unreported"])
def test_zebra_must_hold_no_neighbors_before_the_stage(tmp_path, arp, count):
    fabric = Fabric(tmp_path)
    fabric.edits.append(zebra_neighbors("leaf2", count))
    checks = run(fabric)
    by = {(c["id"], c["node"]): c for c in checks}

    assert failed(checks) == [("svi.state-before", "leaf2")] and writes(fabric) == []
    assert by["svi.state-before", "leaf2"]["observed"]["zebra_neighbors"] == count
    assert "zebra_neighbors" not in by["svi.state-before", "leaf1"]["observed"]


@pytest.mark.parametrize("count", [1, False, None], ids=["stale", "boolean", "unreported"])
def test_zebra_neighbors_left_after_the_stage_fail_within_the_bound(tmp_path, arp, count):
    fabric = Fabric(tmp_path)
    arp[1]["suppressed"] = lambda f: f.edits.append(zebra_neighbors("leaf1", count))
    checks = run(fabric)
    by = {(c["id"], c["node"]): c for c in checks}

    assert failed(checks) == [("svi.state-after", "leaf1")]
    assert by["svi.state-after", "leaf1"]["observed"]["zebra_neighbors"] == count
    assert by["svi.state-after", "leaf1"]["attempts"] > 1


def test_cleanup_and_its_validation_get_their_own_time_after_the_session_deadline(tmp_path, arp, monkeypatch):
    fabric = Fabric(tmp_path)
    session = Session(fabric, 0)
    pending = {"leaf1": 2}

    def lagging(node, argv, reply):
        if node in pending and argv == ("vtysh", "-c", "show evpn vni 10010 json") and not fabric.leaf[node].links:
            if pending[node]:
                pending[node] -= 1
                return {**reply, "sviInterface": "vlan10"}
        return reply

    arp[1]["suppressed"] = lambda f: f.edits.append(lagging)
    checks = verify_svi.checks(session)
    after = {(c["id"], c["node"]): c for c in checks}["svi.state-after", "leaf1"]

    assert failed(checks) == [] and after["attempts"] == 3 and session.deadline < time.monotonic()


FAILED_EXCHANGE = {"id": "arp.svi-exchange", "passed": False, "node": "leaf1", "expected": 1, "observed": 0, "evidence": ""}


@pytest.mark.parametrize("reply, failing, returned", [
    ([], [("svi.arp-with-svi", "leaf1,leaf2")], "list"),
    ([FAILED_EXCHANGE], [("arp.svi-exchange", "leaf1"), ("svi.arp-with-svi", "leaf1,leaf2")], "list"),
    ((FAILED_EXCHANGE,), [("svi.arp-with-svi", "leaf1,leaf2")], "tuple"),
], ids=["empty", "failed", "not-a-list"])
def test_suppression_waits_for_a_passing_unsuppressed_exchange(tmp_path, arp, reply, failing, returned):
    fabric = Fabric(tmp_path)
    clean = state(fabric)
    arp[1]["with_svi"] = lambda f: reply
    checks = run(fabric)
    gate = {(c["id"], c["node"]): c for c in checks}["svi.arp-with-svi", "leaf1,leaf2"]

    assert failed(checks) == failing and gate["observed"]["returned"] == returned
    assert [call["mode"] for call in arp[0]] == ["with_svi"]
    assert not any("neigh_suppress" in argv for _, argv in fabric.calls)
    assert [c["id"] for c in checks][-5:] == ["svi.restore", "svi.state-after", "svi.state-after",
                                               "svi.macip-withdrawn", "svi.macip-withdrawn"]
    assert state(fabric) == clean


def test_an_empty_suppressed_exchange_fails_and_still_restores(tmp_path, arp):
    fabric = Fabric(tmp_path)
    clean = state(fabric)
    arp[1]["suppressed"] = lambda f: []
    checks = run(fabric)

    assert failed(checks) == [("svi.arp-suppressed", "leaf1,leaf2")]
    assert state(fabric) == clean


def test_missing_arp_module_is_recorded_and_the_fabric_is_restored(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "scripts.verify_arp", None)
    fabric = Fabric(tmp_path)
    clean = state(fabric)
    checks = run(fabric)

    assert failed(checks) == [("svi.error", "leaf1,leaf2")]
    assert "verify_arp" in checks[[c["id"] for c in checks].index("svi.error")]["observed"]
    assert state(fabric) == clean


def test_an_interrupted_probe_restores_and_reports_its_checks(tmp_path, arp):
    fabric = Fabric(tmp_path)
    clean = state(fabric)
    arp[1]["suppressed"] = lambda f: (_ for _ in ()).throw(Interrupted([{"id": "arp.partial", "passed": False}]))

    with pytest.raises(Interrupted) as raised:
        run(fabric)
    ids = [check["id"] for check in raised.value.checks]
    assert ids[-3:] == ["svi.suppress-on", "arp.partial", "svi.restore"]
    assert raised.value.checks[-1]["passed"] and state(fabric) == clean


def test_sigterm_during_setup_still_rolls_back(tmp_path, arp):
    fabric = Fabric(tmp_path)
    clean = state(fabric)
    fabric.hooks.append(when("leaf2", is_link_add, lambda: signal.raise_signal(signal.SIGTERM)))

    def refuse(signum, frame):
        raise AssertionError("SIGTERM reached the test's own handler")

    previous = signal.signal(signal.SIGTERM, refuse)
    try:
        with pytest.raises(Interrupted) as raised:
            run(fabric)
        assert signal.getsignal(signal.SIGTERM) is refuse
    finally:
        signal.signal(signal.SIGTERM, previous)
    checks = raised.value.checks
    assert [(c["id"], c["node"]) for c in checks][-2:] == [("svi.setup", "leaf2"), ("svi.restore", "leaf1,leaf2")]
    assert checks[-1]["passed"] and not checks[-2]["passed"] and state(fabric) == clean


def test_sigint_during_rollback_waits_until_every_change_is_undone(tmp_path, arp):
    fabric = Fabric(tmp_path)
    clean = state(fabric)
    off = ("bridge", "link", "set", "dev", "vx0", "neigh_suppress", "off")
    fabric.hooks.append(when("leaf2", lambda argv: argv == off, lambda: signal.raise_signal(signal.SIGINT)))

    with pytest.raises(Interrupted) as raised:
        run(fabric)
    checks = raised.value.checks
    assert checks[-1]["id"] == "svi.restore" and checks[-1]["passed"]
    assert len(checks[-1]["observed"]["events"]) == 6 and state(fabric) == clean
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


@pytest.mark.parametrize("svi", [
    None,
    {"ifname": "vlan10", "addresses": {"leaf1": "192.168.10.2/24"}},
    {"ifname": "vlan.10", "addresses": {"leaf1": "192.168.10.2/24", "leaf2": "192.168.10.3/24"}},
    {"ifname": "vlan10", "addresses": {"leaf1": "192.168.10.2/24", "leaf2": "192.168.10.300/24"}},
])
def test_a_malformed_svi_plan_fails_before_any_command(tmp_path, arp, svi):
    manifest = lab03()
    manifest["svi"] = svi
    fabric = Fabric(tmp_path, manifest)

    with pytest.raises(ValueError):
        run(fabric)
    assert fabric.calls == []
