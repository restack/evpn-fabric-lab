import copy
import json
import signal
import sys
import types

import pytest
from test_verify import healthy_underlay, ping_output
from test_verify_overlay import PHASE0

from scripts import verify_l2
from scripts.runtime import Interrupted
from scripts.verify import Session, verify

LAB03 = {
    **copy.deepcopy(PHASE0),
    "lab": "03-evpn-l2",
    "run_id": "t3",
    "name": "efl-e3-t3",
    "svi": {"ifname": "vlan10", "addresses": {"leaf1": "192.168.10.2/24", "leaf2": "192.168.10.3/24"}},
}
ZERO = "00:00:00:00:00:00"
UP = ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"]
OWN_MAC = {"leaf1": "02:f5:cb:4f:4d:cf", "leaf2": "26:de:72:ad:d1:df"}
PING = ("ping", "-n", "-c", "3", "-i", "0.2", "-w", "3", "-I")
LINKS = ("ip", "-j", "-d", "link", "show")
VXLAN_TYPE = (*LINKS, "type", "vxlan")
VLANS = ("bridge", "-j", "vlan", "show")
VNIS = ("bridge", "-j", "vni", "show")
ADDRS = ("ip", "-j", "addr", "show")
FDB = ("bridge", "-j", "fdb", "show")


def vtysh(command):
    return ("vtysh", "-c", command)


ROUTES = vtysh("show bgp l2vpn evpn route detail json")
TYPE2 = vtysh("show bgp l2vpn evpn route detail type 2 json")
TYPE3 = vtysh("show bgp l2vpn evpn route detail type 3 json")
ZEBRA = vtysh("show evpn vni 10010 json")
BGP_VNI = vtysh("show bgp l2vpn evpn vni 10010 json")


def attached(m, leaf):
    for link in m["links"]:
        for near, far in (("a", "b"), ("b", "a")):
            if link[near] == leaf and m["nodes"][link[far]]["role"] == "host":
                return link[f"{near}_if"], link[far]


def other(leaf):
    return {"leaf1": "leaf2", "leaf2": "leaf1"}[leaf]


def slave(learning, vlan_tunnel, **changes):
    return {
        "state": "forwarding", "priority": 32, "cost": 100 if vlan_tunnel else 2, "hairpin": False, "learning": learning,
        "flood": True, "proxy_arp": False, "mcast_flood": True, "bcast_flood": True, "neigh_suppress": False,
        "neigh_vlan_suppress": False, "vlan_tunnel": vlan_tunnel, "isolated": False, **changes,
    }


def leaf_links(m, leaf, svi):
    vtep, access = m["nodes"][leaf]["vtep"], attached(m, leaf)[0]
    mtu = {link[f"{end}_if"]: link["mtu"] for link in m["links"] for end in ("a", "b") if link[end] == leaf}
    vx0 = {
        "ifname": "vx0", "flags": UP, "mtu": mtu[access], "master": "br0",
        "linkinfo": {
            "info_kind": "vxlan",
            "info_data": {
                "id": 0, "local": vtep, "port_range": {"low": 0, "high": 0}, "port": 4789, "ttl": 0, "df": "unset",
                "ageing": 300, "external": True, "vnifilter": True, "learning": False, "proxy": False, "l2miss": False,
                "l3miss": False, "udp_csum": True, "localbypass": True,
            },
            "info_slave_kind": "bridge",
            "info_slave_data": slave(False, True),
        },
    }
    links = [
        {"ifname": "lo", "flags": ["LOOPBACK", "UP", "LOWER_UP"], "mtu": 65536},
        {"ifname": "br0", "flags": UP, "mtu": mtu[access], "linkinfo": {"info_kind": "bridge", "info_data": {
            "stp_state": 0, "vlan_filtering": 1, "vlan_protocol": "802.1Q", "vlan_default_pvid": 0, "mcast_snooping": 1}}},
        vx0,
        {"ifname": "eth2", "flags": UP, "mtu": mtu["eth2"], "linkinfo": {"info_kind": "veth"}},
        {"ifname": access, "flags": UP, "mtu": mtu[access], "master": "br0", "linkinfo": {
            "info_kind": "veth", "info_slave_kind": "bridge", "info_slave_data": slave(True, False)}},
        {"ifname": "eth1", "flags": UP, "mtu": mtu["eth1"], "linkinfo": {"info_kind": "veth"}},
    ]
    if svi:
        links.append({"ifname": "vlan10", "link": "br0", "flags": UP, "mtu": mtu[access], "linkinfo": {
            "info_kind": "vlan", "info_data": {"protocol": "802.1Q", "id": 10, "flags": ["REORDER_HDR"]}}})
    return links


def leaf_addresses(m, leaf, svi):
    node = m["nodes"][leaf]

    def inet(ip, length):
        return {"family": "inet", "local": ip, "prefixlen": length, "scope": "global"}

    link_local = {"family": "inet6", "local": "fe80::f5:cbff:fe4f:4dcf", "prefixlen": 64, "scope": "link"}
    rows = [
        {"ifname": "lo", "addr_info": [inet("127.0.0.1", 8), inet(node["router_id"], 32), inet(node["vtep"], 32)]},
        {"ifname": "br0", "addr_info": [link_local]},
        {"ifname": "vx0", "addr_info": [link_local]},
        {"ifname": attached(m, leaf)[0], "addr_info": [link_local]},
    ]
    if svi:
        address, length = m["svi"]["addresses"][leaf].split("/")
        rows.append({"ifname": "vlan10", "addr_info": [inet(address, int(length))]})
    return rows


def path(m, origin, peer, local, kind):
    node, rt, vni = m["nodes"][origin], m["evpn"]["rt"], m["evpn"]["vni"]
    if local:
        return {
            "valid": True, "sourced": True, "local": True, "bestpath": {"overall": True},
            "extendedCommunity": {"string": f"ET:8 RT:{rt}"},
            "nexthops": [{"ip": node["vtep"], "hostname": origin, "afi": "ipv4", "used": True}],
            "peer": {"peerId": "0.0.0.0", "routerId": node["router_id"]},
        }
    return {
        "aspath": {"string": "Local", "segments": [], "length": 0}, "origin": "IGP",
        "locPrf": m["evpn"]["local_preference"], "valid": True, "multipath": True,
        "extendedCommunity": {"string": f"RT:{rt} ET:8"},
        "originatorId": node["router_id"], "clusterList": {"list": [peer]},
        **({"vni": str(vni)} if kind == 2 else {"pmsi": {"tunnelType": "Ingress Replication", "label": vni, "id": node["vtep"]}}),
        "nexthops": [{"ip": node["vtep"], "hostname": "spine", "afi": "ipv4", "accessible": True, "used": True}],
        "peer": {"peerId": peer, "routerId": peer, "type": "external"},
    }


def route_table(m, leaf, *, learned, svi, route_type=None):
    table, paths = {}, 0
    for origin in ("leaf1", "leaf2"):
        node = m["nodes"][origin]
        host = m["nodes"][attached(m, origin)[1]]
        prefixes = [(3, f"[3]:[0]:[32]:[{node['vtep']}]")]
        prefixes += [(2, f"[2]:[0]:[48]:[{host['mac']}]")] if learned else []
        prefixes += [(2, f"[2]:[0]:[48]:[{host['mac']}]:[32]:[{host['ip']}]")] if svi else []
        entry = {"rd": node["rd"]}
        for kind, prefix in prefixes:
            if route_type in (None, kind):
                peers = ["0.0.0.0"] if origin == leaf else ["10.255.0.1", "10.255.0.2"]
                entry[prefix] = {
                    "prefix": prefix, "prefixLen": 352, "rd": node["rd"], "routeType": kind,
                    "paths": [[path(m, origin, peer, origin == leaf, kind)] for peer in peers],
                }
                paths += len(peers)
        entry["numRoutes"] = len(entry) - 1
        table[node["rd"]] = entry
    if leaf == "leaf2":
        table["10.255.0.12:2"] = {}
    table["numPrefix"] = sum(value["numRoutes"] for value in table.values() if value)
    table["numPaths"] = paths
    return table


def zebra_vni(m, leaf, *, learned, svi):
    remote_vtep = m["nodes"][other(leaf)]["vtep"]
    return {
        "vni": m["evpn"]["vni"], "type": "L2", "vlan": m["evpn"]["vlan"], "bridge": "br0", "tenantVrf": "default",
        "vxlanInterface": "vx0", "vxlanIfindex": 3, **({"sviInterface": "vlan10", "sviIfindex": 4} if svi else {}),
        "vtepIp": m["nodes"][leaf]["vtep"], "mcastGroup": "0.0.0.0", "advertiseGatewayMacip": "No",
        "advertiseSviMacip": "No", "numMacs": 2 if learned else 0, "numArpNd": 2 if svi else 0,
        "numRemoteVteps": 1, "remoteVteps": [{"ip": remote_vtep, "flood": "HER"}],
    }


def bgp_vni(m, leaf):
    node, evpn = m["nodes"][leaf], m["evpn"]
    return {
        "vni": evpn["vni"], "type": "L2", "inKernel": "True", "rd": node["rd"], "originatorIp": node["vtep"],
        "mcastGroup": "0.0.0.0", "siteOfOrigin": "", "advertiseGatewayMacip": "Disabled",
        "advertiseSviMacIp": "Disabled", "sviInterface": "unknown", "importRts": [evpn["rt"]], "exportRts": [evpn["rt"]],
    }


def fdb(m, leaf, *, learned):
    vlan, vni, own = m["evpn"]["vlan"], m["evpn"]["vni"], OWN_MAC[leaf]
    access, host = attached(m, leaf)
    remote_mac, remote_vtep = m["nodes"][attached(m, other(leaf))[1]]["mac"], m["nodes"][other(leaf)]["vtep"]
    rows = [
        {"mac": "33:33:00:00:00:01", "ifname": "br0", "flags": ["self"], "state": "permanent"},
        {"mac": own, "ifname": "vx0", "vlan": vlan, "flags": [], "master": "br0", "state": "permanent"},
        {"mac": own, "ifname": "vx0", "flags": [], "master": "br0", "state": "permanent"},
        {"mac": ZERO, "ifname": "vx0", "dst": remote_vtep, "src_vni": vni, "flags": ["self"], "state": "permanent"},
        {"mac": "aa:c1:ab:ba:39:70", "ifname": access, "vlan": vlan, "flags": [], "master": "br0", "state": "permanent"},
        {"mac": "33:33:00:00:00:01", "ifname": "eth1", "flags": ["self"], "state": "permanent"},
    ]
    if learned:
        rows += [
            {"mac": remote_mac, "ifname": "vx0", "vlan": vlan, "flags": ["extern_learn"], "master": "br0", "state": ""},
            {"mac": remote_mac, "ifname": "vx0", "dst": remote_vtep, "src_vni": vni, "flags": ["self", "extern_learn"], "state": ""},
            {"mac": m["nodes"][host]["mac"], "ifname": access, "vlan": vlan, "flags": [], "master": "br0", "state": ""},
        ]
    return rows


def evpn_macs(m, leaf):
    access, host = attached(m, leaf)
    remote = m["nodes"][attached(m, other(leaf))[1]]["mac"]
    seq = {"localSequence": 0, "remoteSequence": 0, "detectionCount": 0, "isDuplicate": False}
    return {"numMacs": 2, "macs": {
        remote: {"type": "remote", "remoteVtep": m["nodes"][other(leaf)]["vtep"], **seq},
        m["nodes"][host]["mac"]: {"type": "local", "intf": access, "vlan": m["evpn"]["vlan"], **seq},
    }}


def fabric(m=LAB03, *, learned=False, svi=False):
    vni, responses = m["evpn"]["vni"], healthy_underlay()
    peers = {"spine": ("10.255.0.11", "10.255.0.12"), "leaf": ("10.255.0.1", "10.255.0.2")}
    for node in ("spine1", "spine2", "leaf1", "leaf2"):
        role = m["nodes"][node]["role"]
        responses[node, vtysh("show bgp l2vpn evpn summary json")] = {
            "peers": {peer: {"remoteAs": 65530, "localAs": 65530, "state": "Established"} for peer in peers[role]}
        }
        responses[node, VXLAN_TYPE] = []
    for leaf in ("leaf1", "leaf2"):
        links = leaf_links(m, leaf, svi)
        responses[leaf, LINKS] = links
        responses[leaf, VXLAN_TYPE] = [link for link in links if link.get("linkinfo", {}).get("info_kind") == "vxlan"]
        access = attached(m, leaf)[0]
        responses[leaf, VLANS] = [
            {"ifname": access, "vlans": [{"vlan": m["evpn"]["vlan"], "flags": ["PVID", "Egress Untagged"]}]},
            *([{"ifname": "br0", "vlans": [{"vlan": m["evpn"]["vlan"]}]}] if svi else []),
            {"ifname": "vx0", "vlans": [{"vlan": m["evpn"]["vlan"]}]},
        ]
        responses[leaf, VNIS] = [{"ifname": "vx0", "vnis": [{"vni": vni}]}]
        responses[leaf, ADDRS] = leaf_addresses(m, leaf, svi)
        responses[leaf, vtysh(f"show evpn vni {vni} json")] = zebra_vni(m, leaf, learned=learned, svi=svi)
        responses[leaf, vtysh(f"show bgp l2vpn evpn vni {vni} json")] = bgp_vni(m, leaf)
        for route_type, command in ((None, ROUTES), (2, TYPE2), (3, TYPE3)):
            responses[leaf, command] = route_table(m, leaf, learned=learned, svi=svi, route_type=route_type)
        responses[leaf, vtysh(f"show evpn mac vni {vni} json")] = evpn_macs(m, leaf) if learned else {}
        responses[leaf, FDB] = fdb(m, leaf, learned=learned)
    for src, dst in (("hosta", "hostb"), ("hostb", "hosta")):
        source, target = m["nodes"][src]["ip"], m["nodes"][dst]["ip"]
        responses[src, (*PING, source, target)] = ping_output(source, target)
    return responses


def stage_check(check_id, node, passed=True):
    return {"id": check_id, "passed": passed, "node": node, "expected": {}, "observed": {}, "evidence": "", "attempts": 1}


class Lab:
    def __init__(self, path, monkeypatch, manifest=LAB03):
        self.path, self.manifest = path, manifest
        self.responses, self.calls, self.after_traffic = fabric(manifest), [], []
        self.signal_on = None
        self.arp_result = [stage_check("arp.first-exchange", "leaf1")]
        self.svi_result = [stage_check("svi.mac-ip", "leaf2")]
        monkeypatch.setitem(sys.modules, "scripts.verify_arp", types.SimpleNamespace(checks=self.arp))
        monkeypatch.setitem(sys.modules, "scripts.verify_svi", types.SimpleNamespace(checks=self.svi))

    def container(self, node):
        return f"clab-{self.manifest['name']}-{node}"

    def call(self, node, argv):
        self.calls.append((node, argv))
        if (node, argv) == self.signal_on:
            signal.raise_signal(signal.SIGTERM)

    def exec(self, node, *argv, timeout=10):
        self.call(node, argv)
        if (node, argv) not in self.responses:
            raise RuntimeError(f"{node}: unexpected command {argv}")
        reply = self.responses[node, argv]
        if isinstance(reply, BaseException):
            raise reply
        return reply if isinstance(reply, str) else json.dumps(reply)

    def arp(self, session):
        assert isinstance(session, Session) and session.run is self
        self.call("leaf1", ("verify_arp",))
        self.responses.update(fabric(self.manifest, learned=True))
        for change in self.after_traffic:
            change(self.responses)
        if isinstance(self.arp_result, BaseException):
            raise self.arp_result
        return self.arp_result

    def svi(self, session):
        assert isinstance(session, Session) and session.run is self
        self.call("leaf1", ("verify_svi",))
        if isinstance(self.svi_result, BaseException):
            raise self.svi_result
        return self.svi_result

    def ran(self, stage):
        return ("leaf1", (stage,)) in self.calls


@pytest.fixture
def lab(tmp_path, monkeypatch):
    return Lab(tmp_path, monkeypatch)


def keys(checks):
    return [(check["id"], check["node"]) for check in checks]


def failed(checks):
    return sorted((check["id"], check["node"]) for check in checks if not check["passed"])


def by_key(checks):
    return {(check["id"], check["node"]): check for check in checks}


ROUTERS = ("leaf1", "leaf2", "spine1", "spine2")
BEFORE_TRAFFIC = [
    *(("overlay.evpn-sessions", node) for node in ROUTERS),
    *(("l2.vxlan-inventory", node) for node in ROUTERS),
    ("l2.svd", "leaf1"), ("l2.no-svi", "leaf1"), ("l2.local-vni", "leaf1"),
    ("l2.svd", "leaf2"), ("l2.no-svi", "leaf2"), ("l2.local-vni", "leaf2"),
    ("overlay.type3-paths", "leaf1"), ("overlay.type3-paths", "leaf2"),
    ("overlay.flood-list", "leaf1"), ("overlay.flood-list", "leaf2"),
    ("l2.routes-before-traffic", "leaf1"), ("l2.routes-before-traffic", "leaf2"),
    ("l2.tunnels-before-traffic", "leaf1"), ("l2.tunnels-before-traffic", "leaf2"),
]
AFTER_TRAFFIC = [
    ("arp.first-exchange", "leaf1"),
    ("overlay.host-ping", "hosta"), ("overlay.host-ping", "hostb"),
    ("overlay.type2-paths", "leaf1"), ("overlay.remote-mac", "leaf1"),
    ("overlay.type2-paths", "leaf2"), ("overlay.remote-mac", "leaf2"),
    ("l2.routes-after-traffic", "leaf1"), ("l2.routes-after-traffic", "leaf2"),
    ("l2.tunnels-after-traffic", "leaf1"), ("l2.tunnels-after-traffic", "leaf2"),
]


def test_cold_fabric_proves_type3_and_flooding_before_traffic_then_learns_and_runs_the_svi_stage(lab):
    checks = verify(lab, timeout=0)

    assert failed(checks) == []
    underlay = [key for key in keys(checks) if key[0].startswith("underlay.")]
    assert keys(checks) == underlay + BEFORE_TRAFFIC + AFTER_TRAFFIC + [("svi.mac-ip", "leaf2")]
    traffic = lab.calls.index(("leaf1", ("verify_arp",)))
    assert ("leaf1", FDB) in lab.calls[:traffic] and ("leaf2", ZEBRA) in lab.calls[:traffic]
    assert not [call for call in lab.calls[:traffic] if call[0].startswith("host")]
    assert lab.calls[-1] == ("leaf1", ("verify_svi",))
    check = by_key(checks)
    assert check["l2.routes-before-traffic", "leaf1"]["observed"]["routes"] == [
        ["10.255.0.11:10010", "[3]:[0]:[32]:[10.254.0.11]"],
        ["10.255.0.12:10010", "[3]:[0]:[32]:[10.254.0.12]"],
    ]
    assert check["l2.routes-after-traffic", "leaf2"]["observed"]["routes"] == [
        ["10.255.0.11:10010", "[2]:[0]:[48]:[02:00:00:00:10:11]"],
        ["10.255.0.11:10010", "[3]:[0]:[32]:[10.254.0.11]"],
        ["10.255.0.12:10010", "[2]:[0]:[48]:[02:00:00:00:10:12]"],
        ["10.255.0.12:10010", "[3]:[0]:[32]:[10.254.0.12]"],
    ]
    assert check["l2.tunnels-after-traffic", "leaf1"]["observed"]["destinations"] == [
        {"mac": "02:00:00:00:10:12", "ifname": "vx0", "dst": "10.254.0.12", "src_vni": 10010, "vlan": None,
         "master": None, "flags": ["extern_learn", "self"]},
        {"mac": "00:00:00:00:00:00", "ifname": "vx0", "dst": "10.254.0.12", "src_vni": 10010, "vlan": None,
         "master": None, "flags": ["self"]},
    ]
    assert check["l2.no-svi", "leaf2"]["expected"]["subnet"] == "192.168.10.0/24"
    for result in checks[: len(underlay) + len(BEFORE_TRAFFIC)]:
        assert result["evidence"] and all((lab.path / path).is_file() for path in result["evidence"].split())
    [saved] = (lab.path / "verify").glob("*/checks.json")
    assert json.loads(saved.read_text()) == checks


def test_warm_repeat_without_learning_stops_before_the_svi_stage(lab):
    lab.responses = fabric(learned=True)

    checks = verify(lab, timeout=0, learn=False)

    assert failed(checks) == []
    assert keys(checks)[-len(AFTER_TRAFFIC):] == AFTER_TRAFFIC
    assert lab.ran("verify_arp") and not lab.ran("verify_svi")


def test_one_aged_mac_still_passes_before_traffic(lab):
    responses = fabric(learned=True)
    del responses["leaf2", ROUTES]["10.255.0.12:10010"]["[2]:[0]:[48]:[02:00:00:00:10:12]"]
    lab.responses = responses

    assert failed(verify(lab, timeout=0)) == []


def noimet(responses):
    zebra = responses["leaf1", ZEBRA]
    zebra.update(numRemoteVteps=0)
    del zebra["remoteVteps"]
    for node in ("leaf1", "leaf2"):
        responses[node, FDB] = [row for row in responses[node, FDB] if row["mac"] != ZERO]
        for command in (ROUTES, TYPE3):
            del responses[node, command]["10.255.0.12:10010"]["[3]:[0]:[32]:[10.254.0.12]"]


def badrt(responses):
    responses["leaf1", BGP_VNI]["importRts"] = ["65530:10011"]
    zebra = responses["leaf1", ZEBRA]
    zebra.update(numRemoteVteps=0, numMacs=1)
    del zebra["remoteVteps"]
    responses["leaf1", FDB] = [row for row in responses["leaf1", FDB] if "dst" not in row and row["ifname"] != "vx0"
                               or row["mac"] == OWN_MAC["leaf1"]]


def svi_left_behind(responses):
    responses.update(fabric(learned=True, svi=True))


def static_destination(responses):
    responses["leaf1", FDB].append(
        {"mac": "02:00:00:00:10:99", "ifname": "vx0", "dst": "10.254.0.99", "src_vni": 10010, "flags": ["self"],
         "state": "permanent"}
    )


def static_remote_mac(responses):
    responses["leaf2", FDB].append(
        {"mac": "02:00:00:00:10:11", "ifname": "vx0", "dst": "10.254.0.11", "src_vni": 10010, "flags": ["self"],
         "state": "permanent"}
    )


def zebra_neighbor(responses):
    responses["leaf1", ZEBRA]["numArpNd"] = 1


def inaccessible_imet(responses):
    route = responses["leaf1", TYPE3]["10.255.0.12:10010"]["[3]:[0]:[32]:[10.254.0.12]"]
    route["paths"][1][0]["nexthops"][0]["accessible"] = False


def extra_vxlan(responses):
    responses["spine1", VXLAN_TYPE] = [{"ifname": "vxlan10010", "linkinfo": {"info_kind": "vxlan"}}]


@pytest.mark.parametrize(
    ("change", "failures"),
    [
        (noimet, [("l2.routes-before-traffic", "leaf1"), ("l2.routes-before-traffic", "leaf2"),
                  ("l2.tunnels-before-traffic", "leaf1"), ("l2.tunnels-before-traffic", "leaf2"),
                  ("overlay.flood-list", "leaf1"), ("overlay.flood-list", "leaf2"), ("overlay.type3-paths", "leaf1")]),
        (badrt, [("l2.local-vni", "leaf1"), ("l2.tunnels-before-traffic", "leaf1"), ("overlay.flood-list", "leaf1")]),
        (svi_left_behind, [("l2.no-svi", "leaf1"), ("l2.no-svi", "leaf2"),
                           ("l2.routes-before-traffic", "leaf1"), ("l2.routes-before-traffic", "leaf2")]),
        (static_destination, [("l2.tunnels-before-traffic", "leaf1")]),
        (static_remote_mac, [("l2.tunnels-before-traffic", "leaf2")]),
        (zebra_neighbor, [("l2.routes-before-traffic", "leaf1")]),
        (lambda replies: replies["leaf1", ZEBRA].update(numArpNd=False), [("l2.routes-before-traffic", "leaf1")]),
        (extra_vxlan, [("l2.vxlan-inventory", "spine1")]),
        (inaccessible_imet, [("overlay.type3-paths", "leaf1")]),
    ],
    ids=["imet-withdrawn", "rt-mismatch", "svi-left-behind", "static-flood-entry", "static-remote-mac", "zebra-neighbor",
         "boolean-neighbor-count", "extra-vxlan", "inaccessible-imet"],
)
def test_a_broken_l2_baseline_sends_no_tenant_traffic(lab, change, failures):
    lab.responses = fabric(learned=True)
    change(lab.responses)

    checks = verify(lab, timeout=0)

    assert failed(checks) == sorted(failures + [("l2.svi-experiment", "leaf1"), ("l2.tenant-traffic", "hosta")])
    assert not lab.ran("verify_arp") and not lab.ran("verify_svi")
    assert not [call for call in lab.calls if call[0].startswith("host")]
    skipped = by_key(checks)["l2.tenant-traffic", "hosta"]
    assert skipped["observed"]["failed_before"] == [list(key) for key in keys(checks) if key in failures]
    assert skipped["error"] == f"{len(failures)} earlier checks failed, so no tenant ARP or ping was sent"
    assert keys(checks)[-2:] == [("l2.tenant-traffic", "hosta"), ("l2.svi-experiment", "leaf1")]


def test_rt_mismatch_keeps_both_reflected_paths_but_loses_the_flood_entry(lab):
    lab.responses = fabric(learned=True)
    badrt(lab.responses)

    check = by_key(verify(lab, timeout=0, learn=False))

    assert check["overlay.type3-paths", "leaf1"]["passed"]
    assert check["l2.local-vni", "leaf1"]["observed"]["importRts"] == ["65530:10011"]
    assert check["overlay.flood-list", "leaf1"]["observed"] == {"zebra": [], "fdb": []}
    assert ("l2.svi-experiment", "leaf1") not in check


def test_svi_left_behind_is_reported_from_kernel_zebra_and_bgp(lab):
    svi_left_behind(lab.responses)

    check = by_key(verify(lab, timeout=0))

    assert check["l2.no-svi", "leaf1"]["observed"] == {
        "vlan_devices": ["vlan10"], "bridge_vlans": [10], "tenant_addresses": ["192.168.10.2/24 on vlan10"],
        "zebra_svi": "vlan10",
    }
    assert check["l2.svd", "leaf1"]["passed"]
    routes = check["l2.routes-before-traffic", "leaf2"]["observed"]
    assert routes["zebra_neighbors"] == 2
    assert ["10.255.0.11:10010", "[2]:[0]:[48]:[02:00:00:00:10:11]:[32]:[192.168.10.11]"] in routes["routes"]


def vx0_port(responses, leaf):
    return next(link for link in responses[leaf, LINKS] if link["ifname"] == "vx0")["linkinfo"]


@pytest.mark.parametrize(
    "change",
    [
        lambda r: vx0_port(r, "leaf2")["info_slave_data"].update(neigh_suppress=True),
        lambda r: vx0_port(r, "leaf2")["info_slave_data"].update(learning=True),
        lambda r: vx0_port(r, "leaf2")["info_data"].pop("vnifilter"),
        lambda r: vx0_port(r, "leaf2")["info_data"].update(local="10.254.0.11"),
        lambda r: r["leaf2", LINKS][1]["linkinfo"]["info_data"].update(vlan_filtering=0),
        lambda r: r["leaf2", VLANS][0]["vlans"][0].update(flags=["PVID"]),
        lambda r: r["leaf2", VLANS][-1]["vlans"].append({"vlan": 20}),
        lambda r: r["leaf2", VNIS][0]["vnis"].append({"vni": 10020}),
        lambda r: r["leaf2", ZEBRA].update(vlan=20),
    ],
    ids=["neigh-suppress", "vxlan-learning", "not-vnifilter", "wrong-local", "no-vlan-filtering", "tagged-access",
         "extra-vlan", "extra-vni", "zebra-vlan"],
)
def test_svd_access_vlan_and_vni_mapping_are_exact(lab, change):
    change(lab.responses)

    assert failed(verify(lab, timeout=0, learn=False)) == [("l2.svd", "leaf2"), ("l2.tenant-traffic", "hosta")]


def jumbo(m):
    for link in m["links"]:
        link["mtu"] = 9050 if "a_ip" in link else 9000


@pytest.mark.parametrize("device", ["eth3", "br0", "vx0"])
def test_svd_names_a_device_left_at_the_linux_default_below_a_jumbo_access_mtu(tmp_path, monkeypatch, device):
    lab = Lab(tmp_path, monkeypatch, manifest_change(jumbo))
    next(link for link in lab.responses["leaf2", LINKS] if link["ifname"] == device)["mtu"] = 1500

    checks = verify(lab, timeout=0, learn=False)

    assert failed(checks) == [("l2.svd", "leaf2"), ("l2.tenant-traffic", "hosta")]
    svd = by_key(checks)["l2.svd", "leaf2"]
    assert svd["expected"]["mtus"] == {"br0": 9000, "vx0": 9000, "eth3": 9000}
    assert svd["observed"]["mtus"] == {"br0": 9000, "vx0": 9000, "eth3": 9000, device: 1500}
    assert not lab.ran("verify_arp")


@pytest.mark.parametrize(
    ("node", "command", "reply", "failures"),
    [
        ("leaf2", VLANS, [], [("l2.no-svi", "leaf2"), ("l2.svd", "leaf2")]),
        ("leaf1", ADDRS, [], [("l2.no-svi", "leaf1")]),
        ("leaf1", ZEBRA, {}, [("l2.no-svi", "leaf1"), ("l2.routes-before-traffic", "leaf1"), ("l2.svd", "leaf1"),
                              ("overlay.flood-list", "leaf1")]),
        ("leaf2", ROUTES, {}, [("l2.routes-before-traffic", "leaf2")]),
        ("leaf2", ROUTES, [], [("l2.routes-before-traffic", "leaf2")]),
        ("leaf1", BGP_VNI, "", [("l2.local-vni", "leaf1")]),
        ("leaf1", FDB, [], [("l2.tunnels-before-traffic", "leaf1"), ("overlay.flood-list", "leaf1")]),
    ],
    ids=["no-vlans", "no-addresses", "no-zebra-vni", "empty-route-table", "route-list", "empty-bgp-vni", "empty-fdb"],
)
def test_missing_inputs_never_prove_absence(lab, node, command, reply, failures):
    lab.responses[node, command] = reply

    checks = verify(lab, timeout=0, learn=False)

    assert failed(checks) == sorted(failures + [("l2.tenant-traffic", "hosta")])
    assert not lab.ran("verify_arp")


def test_absence_anchors_name_what_was_missing(lab):
    lab.responses["leaf1", ADDRS] = [{"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]}]

    check = by_key(verify(lab, timeout=0, learn=False))["l2.no-svi", "leaf1"]

    assert check["observed"] is None
    assert check["error"] == "LookupError: 10.254.0.11 is missing from `ip addr show`, so nothing absent there can be trusted"


def one_reflector(responses):
    del responses["leaf1", TYPE2]["10.255.0.12:10010"]["[2]:[0]:[48]:[02:00:00:00:10:12]"]["paths"][1]


def unencapsulated_reflector(responses):
    route = responses["leaf1", TYPE2]["10.255.0.12:10010"]["[2]:[0]:[48]:[02:00:00:00:10:12]"]
    route["paths"][1][0]["extendedCommunity"]["string"] = "RT:65530:10010"


def mac_ip_after_traffic(responses):
    responses["leaf2", ROUTES] = route_table(LAB03, "leaf2", learned=True, svi=True)


def static_tunnel_entry(responses):
    row = next(row for row in responses["leaf2", FDB] if row["mac"] == "02:00:00:00:10:11" and "dst" in row)
    row.update(flags=["self"], state="permanent")


def lost_tunnel_entry(responses):
    responses["leaf1", FDB] = [row for row in responses["leaf1", FDB] if row["mac"] != "02:00:00:00:10:12" or "dst" not in row]


def unlearned(responses):
    responses["leaf1", ROUTES] = route_table(LAB03, "leaf1", learned=False, svi=False)


@pytest.mark.parametrize(
    ("change", "failures"),
    [
        (one_reflector, [("overlay.type2-paths", "leaf1")]),
        (unencapsulated_reflector, [("overlay.type2-paths", "leaf1")]),
        (mac_ip_after_traffic, [("l2.routes-after-traffic", "leaf2")]),
        (static_tunnel_entry, [("l2.tunnels-after-traffic", "leaf2"), ("overlay.remote-mac", "leaf2")]),
        (lost_tunnel_entry, [("l2.tunnels-after-traffic", "leaf1"), ("overlay.remote-mac", "leaf1")]),
        (unlearned, [("l2.routes-after-traffic", "leaf1")]),
    ],
    ids=["one-reflector", "unencapsulated-reflector", "mac-ip-route", "static-tunnel-entry", "lost-tunnel-entry",
         "no-type2"],
)
def test_learning_must_be_exact_after_traffic_before_any_svi(lab, change, failures):
    lab.after_traffic.append(change)

    checks = verify(lab, timeout=0)

    assert failed(checks) == sorted(failures + [("l2.svi-experiment", "leaf1")])
    assert lab.ran("verify_arp") and not lab.ran("verify_svi")
    assert keys(checks)[-1] == ("l2.svi-experiment", "leaf1")


def test_a_failed_arp_exchange_still_reports_pings_and_learning_but_blocks_the_svi(lab):
    lab.arp_result = [stage_check("arp.first-exchange", "leaf1", passed=False)]

    checks = verify(lab, timeout=0)

    assert failed(checks) == [("arp.first-exchange", "leaf1"), ("l2.svi-experiment", "leaf1")]
    assert set(AFTER_TRAFFIC) <= set(keys(checks))
    assert not lab.ran("verify_svi")


def saved(lab):
    [path] = (lab.path / "verify").glob("*/checks.json")
    return json.loads(path.read_text())


def test_svi_interruption_keeps_and_saves_every_earlier_check(lab):
    lab.svi_result = Interrupted([stage_check("svi.setup", "leaf1", passed=False)])

    with pytest.raises(Interrupted) as raised:
        verify(lab, timeout=0)

    assert keys(raised.value.checks)[-len(AFTER_TRAFFIC) - 1:] == AFTER_TRAFFIC + [("svi.setup", "leaf1")]
    assert all(check["passed"] for check in raised.value.checks[:-1])
    assert saved(lab) == raised.value.checks


def test_ctrl_c_during_arp_keeps_the_baseline_and_sends_no_ping(lab):
    lab.arp_result = KeyboardInterrupt()

    with pytest.raises(Interrupted) as raised:
        verify(lab, timeout=0)

    assert keys(raised.value.checks)[-len(BEFORE_TRAFFIC):] == BEFORE_TRAFFIC
    assert not [call for call in lab.calls if call[0].startswith("host")]
    assert saved(lab) == raised.value.checks


@pytest.mark.parametrize("node,command,last", [
    ("leaf2", ZEBRA, ("l2.local-vni", "leaf1")),
    ("leaf1", ("verify_arp",), ("l2.tunnels-before-traffic", "leaf2")),
    ("hostb", (*PING, "192.168.10.12", "192.168.10.11"), ("overlay.host-ping", "hosta")),
], ids=["read-only-probe", "arp", "after-arp"])
def test_sigterm_before_the_svi_stage_keeps_and_saves_every_completed_check(lab, node, command, last):
    lab.signal_on = node, command

    def refuse(signum, frame):
        raise AssertionError("SIGTERM reached the test's own handler")

    previous = signal.signal(signal.SIGTERM, refuse)
    try:
        with pytest.raises(Interrupted) as raised:
            verify(lab, timeout=0)
        assert signal.getsignal(signal.SIGTERM) is refuse
    finally:
        signal.signal(signal.SIGTERM, previous)
    assert keys(raised.value.checks)[-1] == last
    assert all(check["passed"] for check in raised.value.checks)
    assert saved(lab) == raised.value.checks
    assert not lab.ran("verify_svi")


def test_ctrl_c_during_a_read_only_probe_keeps_the_checks_before_it(lab):
    lab.responses["leaf2", ZEBRA] = KeyboardInterrupt()

    with pytest.raises(Interrupted) as raised:
        verify(lab, timeout=0)

    assert keys(raised.value.checks)[-4:] == [
        ("l2.vxlan-inventory", "spine2"), ("l2.svd", "leaf1"), ("l2.no-svi", "leaf1"), ("l2.local-vni", "leaf1")
    ]
    assert saved(lab) == raised.value.checks
    assert not lab.ran("verify_arp")


@pytest.mark.parametrize("result", [[], None, {"id": "arp.first-exchange"}])
def test_a_stage_without_checks_fails_closed(lab, result):
    lab.arp_result = result

    with pytest.raises(TypeError, match="scripts.verify_arp.checks returned"):
        verify(lab, timeout=0)


def manifest_change(change):
    manifest = copy.deepcopy(LAB03)
    change(manifest)
    return manifest


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda m: m.update(overlay="static"), "with overlay 'static' is not an EVPN bridging lab"),
        (lambda m: m.update(lab="00-compatibility"), "00-compatibility with overlay 'ibgp' is not an EVPN bridging lab"),
        (lambda m: m["evpn"].pop("vxlan"), "needs manifest evpn with"),
        (lambda m: m.update(vni=10020), "needs manifest evpn with"),
        (lambda m: m.pop("svi"), "needs manifest svi vlan10"),
        (lambda m: m["svi"].update(ifname="vlan20"), "needs manifest svi vlan10"),
        (lambda m: m["svi"]["addresses"].pop("leaf2"), "one address for each of leaf1, leaf2"),
        (lambda m: m["svi"]["addresses"].update(leaf2="10.9.9.3/24"), "do not share one subnet"),
        (lambda m: m["svi"]["addresses"].update(leaf2="192.168.10.3/30"), "do not share one subnet"),
        (lambda m: m["svi"]["addresses"].update(leaf2="vlan10"), "does not appear to be an IPv4 or IPv6 interface"),
    ],
    ids=["static-overlay", "phase0", "no-vxlan", "vni-differs", "no-svi", "svi-name", "svi-leaf", "svi-subnet",
         "svi-prefix", "svi-text"],
)
def test_lab03_without_a_matching_manifest_fails_before_any_command(tmp_path, monkeypatch, change, message):
    lab = Lab(tmp_path, monkeypatch, manifest_change(change))

    with pytest.raises(ValueError, match=message):
        verify_l2.checks(Session(lab, 0), learn=True)
    assert lab.calls == []


def test_dispatch_follows_the_lab_spec_not_the_svi_field(tmp_path, monkeypatch):
    lab = Lab(tmp_path, monkeypatch, manifest_change(lambda m: m.pop("svi")))

    with pytest.raises(ValueError, match="needs manifest svi"):
        verify(lab, timeout=0, learn=False)
    assert lab.calls == []


def alternative(m):
    m.update(vni=10020)
    m["evpn"].update(vlan=20, vni=10020, rt="65530:10020")
    m["svi"] = {"ifname": "vlan20", "addresses": {"leaf1": "172.16.32.2/29", "leaf2": "172.16.32.3/29"}}
    m["nodes"]["hosta"].update(ip="172.16.32.6", mac="02:00:00:00:20:06")
    m["nodes"]["hostb"].update(ip="172.16.32.4", mac="02:00:00:00:20:04")
    for leaf in ("leaf1", "leaf2"):
        m["nodes"][leaf]["rd"] = m["nodes"][leaf]["router_id"] + ":10020"
    m["links"][4]["a_if"] = "eth7"
    jumbo(m)


def test_every_expectation_follows_an_altered_inventory(tmp_path, monkeypatch):
    lab = Lab(tmp_path, monkeypatch, manifest_change(alternative))

    checks = by_key(verify(lab, timeout=0))

    assert failed(checks.values()) == []
    assert checks["l2.svd", "leaf1"]["expected"]["vlans"] == {
        "eth7": [{"vlan": 20, "flags": ["Egress Untagged", "PVID"]}], "vx0": [{"vlan": 20, "flags": []}]
    }
    assert checks["l2.svd", "leaf1"]["expected"]["mtus"] == {"br0": 9000, "vx0": 9000, "eth7": 9000}
    assert checks["l2.local-vni", "leaf2"]["expected"]["rd"] == "10.255.0.12:10020"
    assert checks["l2.no-svi", "leaf1"]["expected"]["subnet"] == "172.16.32.0/29"
    assert ["10.255.0.11:10020", "[2]:[0]:[48]:[02:00:00:00:20:06]"] in checks["l2.routes-after-traffic", "leaf2"]["expected"]["required"]
    assert ("leaf1", vtysh("show bgp l2vpn evpn vni 10020 json")) in lab.calls


@pytest.mark.parametrize("node,command,previous", [
    ("leaf2", vtysh("show bgp ipv4 unicast summary json"), ("underlay.bgp-sessions", "leaf1")),
    ("leaf1", vtysh("show ip route 10.254.0.12/32 json"), ("underlay.bgp-ecmp", "leaf1")),
    ("leaf2", VXLAN_TYPE, ("l2.vxlan-inventory", "leaf1")),
    ("leaf1", BGP_VNI, ("l2.no-svi", "leaf1")),
    ("leaf2", ROUTES, ("l2.routes-before-traffic", "leaf1")),
])
def test_interrupt_retains_the_last_finished_check_in_each_batch(lab, node, command, previous):
    lab.responses[node, command] = KeyboardInterrupt()

    with pytest.raises(Interrupted) as raised:
        verify(lab, timeout=0)

    assert saved(lab) == raised.value.checks
    assert keys(raised.value.checks)[-1:] == [previous]
    assert not lab.ran("verify_arp")
