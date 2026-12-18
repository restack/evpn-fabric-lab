import copy

import pytest

from scripts import verify_irb_routes
from scripts.verify import Session
from tests.unit.test_verify_overlay import FakeRun

RRS = ("10.255.0.1", "10.255.0.2")
TYPE2 = ("vtysh", "-c", "show bgp l2vpn evpn route detail type 2 json")
TYPE5 = ("vtysh", "-c", "show bgp l2vpn evpn route detail type 5 json")


def uplink(spine, a_if, a_ip, leaf, b_if, b_ip):
    return {"a": spine, "a_if": a_if, "a_ip": a_ip, "b": leaf, "b_if": b_if, "b_ip": b_ip, "mtu": 1600}


EXTERNAL = {
    "lab": "04-irb-external",
    "run_id": "t4",
    "name": "efl-i4b-t4",
    "overlay": "ibgp",
    "vni": 10010,
    "nodes": {
        "spine1": {"role": "spine", "asn": 65000, "router_id": "10.255.0.1", "vtep": None},
        "spine2": {"role": "spine", "asn": 65000, "router_id": "10.255.0.2", "vtep": None},
        "leaf1": {"role": "leaf", "asn": 65101, "router_id": "10.255.0.11", "vtep": "10.254.0.11",
                  "rd": "10.255.0.11:10010", "rmac": "02:00:00:00:04:01", "l3rd": "10.255.0.11:50001"},
        "leaf2": {"role": "leaf", "asn": 65102, "router_id": "10.255.0.12", "vtep": "10.254.0.12",
                  "rd": "10.255.0.12:10020", "rmac": "02:00:00:00:04:02", "l3rd": "10.255.0.12:50001"},
        "hosta": {"role": "host", "ip": "192.168.10.11", "mac": "02:00:00:00:10:11"},
        "hostb": {"role": "host", "ip": "192.168.20.12", "mac": "02:00:00:00:10:12"},
        "border1": {"role": "leaf", "asn": 65103, "router_id": "10.255.0.13", "vtep": "10.254.0.13",
                    "rmac": "02:00:00:00:04:03", "l3rd": "10.255.0.13:50001"},
        "ce1": {"role": "ce", "router_id": "10.255.0.21", "asn": 65201},
    },
    "links": [
        uplink("spine1", "eth1", "10.0.0.0", "leaf1", "eth1", "10.0.0.1"),
        uplink("spine2", "eth1", "10.0.0.2", "leaf1", "eth2", "10.0.0.3"),
        uplink("spine1", "eth2", "10.0.0.4", "leaf2", "eth1", "10.0.0.5"),
        uplink("spine2", "eth2", "10.0.0.6", "leaf2", "eth2", "10.0.0.7"),
        uplink("spine1", "eth3", "10.0.0.8", "border1", "eth1", "10.0.0.9"),
        uplink("spine2", "eth3", "10.0.0.10", "border1", "eth2", "10.0.0.11"),
        {"a": "leaf1", "a_if": "eth3", "a_ip": None, "b": "hosta", "b_if": "eth1", "b_ip": None, "mtu": 1500},
        {"a": "leaf2", "a_if": "eth3", "a_ip": None, "b": "hostb", "b_if": "eth1", "b_ip": None, "mtu": 1500},
        {"a": "border1", "a_if": "eth3", "a_ip": "10.1.0.0", "b": "ce1", "b_if": "eth1", "b_ip": "10.1.0.1", "mtu": 1500},
    ],
    "evpn": {"asn": 65530, "rt": "65530:10010", "local_preference": 175, "vlan": 10, "vni": 10010,
             "bridge": "br0", "vxlan": "vx0"},
    "irb": {
        "case": "external", "vrf": "tenant-a", "table": 1001, "l3vni": 50001, "l3vlan": 4001,
        "l3svi": "vlan4001", "l3rt": "65530:50001",
        "access": {
            "leaf1": {"host": "hosta", "vlan": 10, "vni": 10010, "rt": "65530:10010", "svi": "vlan10",
                      "subnet": "192.168.10.0/24", "gateway": "192.168.10.1", "gateway_mac": "02:00:00:00:04:01",
                      "gw_if": "vlan10"},
            "leaf2": {"host": "hostb", "vlan": 20, "vni": 10020, "rt": "65530:10020", "svi": "vlan20",
                      "subnet": "192.168.20.0/24", "gateway": "192.168.20.1", "gateway_mac": "02:00:00:00:04:02",
                      "gw_if": "vlan20"},
        },
        "external": {"border": "border1", "ce": "ce1", "approved": "203.0.113.0/24", "rejected": "198.51.100.0/24",
                     "approved_ip": "203.0.113.1", "rejected_ip": "198.51.100.1",
                     "return_prefix": "192.168.10.11/32", "border_mac": "02:00:00:00:04:04",
                     "ce_mac": "02:00:00:00:04:05"},
    },
}
APPROVED = "[5]:[0]:[24]:[203.0.113.0]"
BGP_VRF = ("vtysh", "-c", "show bgp vrf tenant-a ipv4 unicast json")
FIB = ("vtysh", "-c", "show ip route vrf tenant-a json")
KERNEL = ("ip", "-j", "route", "show", "vrf", "tenant-a")
NEIGH = ("ip", "-j", "neigh", "show", "vrf", "tenant-a")
FDB = ("bridge", "-j", "fdb", "show")
TENANT = {"bgp": BGP_VRF, "fib": FIB, "kernel": KERNEL, "neigh": NEIGH, "fdb": FDB}
IMPORTS = {
    "routed": {"leaf1": {"192.168.20.12/32": "leaf2"}, "leaf2": {"192.168.10.11/32": "leaf1"}},
    "external": {
        "leaf1": {"192.168.20.12/32": "leaf2", "203.0.113.0/24": "border1"},
        "leaf2": {"192.168.10.11/32": "leaf1", "203.0.113.0/24": "border1"},
        "border1": {"192.168.10.11/32": "leaf1", "192.168.20.12/32": "leaf2", "203.0.113.0/24": "ce1"},
    },
}
HOSTB = "[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12]"
HOSTA = "[2]:[0]:[48]:[02:00:00:00:10:11]:[32]:[192.168.10.11]"


def routed():
    manifest = copy.deepcopy(EXTERNAL)
    del manifest["nodes"]["border1"], manifest["nodes"]["ce1"]
    manifest["links"] = [link for link in manifest["links"] if {"border1", "ce1"}.isdisjoint((link["a"], link["b"]))]
    manifest["irb"].update(case="routed", external=None)
    return {**manifest, "lab": "04-symmetric-irb", "name": "efl-i4a-t4"}


def stretched():
    manifest = routed()
    manifest["nodes"]["leaf2"]["rd"] = "10.255.0.12:10010"
    manifest["nodes"]["hostb"]["ip"] = "192.168.10.12"
    access = manifest["irb"]["access"]
    access["leaf1"].update(gateway_mac="02:00:00:00:00:0a", gw_if="gw10")
    access["leaf2"] = {**access["leaf1"], "host": "hostb"}
    manifest["irb"]["case"] = "stretched"
    return {**manifest, "lab": "04-irb-stretched", "name": "efl-i4c-t4"}


def path(manifest, origin, peer, vni, communities, asns=()):
    info = manifest["nodes"][origin]
    row = {
        "vni": vni,
        "aspath": {
            "string": " ".join(map(str, asns)) or "Local",
            "segments": [{"type": "as-sequence", "list": list(asns)}] if asns else [],
            "length": len(asns),
        },
        "origin": "IGP",
        "valid": True,
        "extendedCommunity": {"string": " ".join(["ET:8", *communities])},
        "nexthops": [{"ip": info["vtep"], "afi": "ipv4", "accessible": True, "used": True}],
        "peer": {"peerId": peer, "routerId": peer},
    }
    if peer != "0.0.0.0":
        row["locPrf"] = 175
    if peer in RRS:
        row.update(originatorId=info["router_id"], clusterList={"list": [peer]})
    return row


def evpn_table(manifest, viewer, routes):
    table, paths = {}, 0
    for origin, rd, prefix, vni, communities, asns in routes:
        if viewer == origin:
            peers = ["0.0.0.0"]
        elif manifest["nodes"][viewer]["role"] == "spine":
            peers = [manifest["nodes"][origin]["router_id"]]
        else:
            peers = list(RRS)
        table.setdefault(rd, {"rd": rd})[prefix] = {
            "prefix": prefix,
            "rd": rd,
            "paths": [[path(manifest, origin, peer, vni, communities, asns)] for peer in peers],
        }
        paths += len(peers)
    return {**table, "numPrefix": len(routes), "numPaths": paths}


def type2_routes(manifest):
    irb, info = manifest["irb"], manifest["nodes"]
    routes = []
    for leaf, access in irb["access"].items():
        host, rd, rt = info[access["host"]], info[leaf]["rd"], f"RT:{access['rt']}"
        mac = f"[2]:[0]:[48]:[{host['mac']}]"
        routes.append((leaf, rd, mac, str(access["vni"]), [rt], ()))
        l3 = [rt, f"RT:{irb['l3rt']}", f"Rmac:{info[leaf]['rmac']}"]
        routes.append((leaf, rd, f"{mac}:[32]:[{host['ip']}]", f"{access['vni']}/{irb['l3vni']}", l3, ()))
    return routes


def type5_routes(manifest):
    irb = manifest["irb"]
    external = irb["external"]
    if not external:
        return []
    border = manifest["nodes"][external["border"]]
    communities = [f"RT:{irb['l3rt']}", f"Rmac:{border['rmac']}"]
    asns = (manifest["nodes"][external["ce"]]["asn"],)
    return [(external["border"], border["l3rd"], APPROVED, str(irb["l3vni"]), communities, asns)]


def recount(table):
    table.update(totalRoutes=len(table["routes"]), totalPaths=sum(map(len, table["routes"].values())))
    return table


def own_rows(rmac, vlans):
    rows = [{"mac": "ce:a8:6b:85:41:cd", "ifname": "vx0", "flags": [], "master": "br0", "state": "permanent"},
            {"mac": rmac, "ifname": "br0", "flags": [], "master": "br0", "state": "permanent"}]
    return [*rows, *({**row, "vlan": vlan} for vlan in vlans for row in rows)]


def tenant(manifest, vtep, imports):
    info = manifest["nodes"]
    access = manifest["irb"]["access"].get(vtep)
    if access:
        host = info[access["host"]]
        connected, local, dev = access["subnet"], f"{access['gateway']}/32", access["svi"]
        neighbors = [{"dst": host["ip"], "dev": dev, "lladdr": host["mac"], "state": ["REACHABLE"]}]
    else:
        connected, local, dev = "10.1.0.0/31", "10.1.0.0/32", "eth3"
        neighbors = [{"dst": "10.1.0.1", "dev": dev, "lladdr": "02:00:00:00:04:05", "state": ["REACHABLE"]}]
    fib = {
        "0.0.0.0/0": [{"protocol": "kernel", "selected": True, "installed": True, "table": 1001,
                       "nexthops": [{"flags": 3, "fib": True, "active": True, "weight": 1, "unreachable": True, "reject": True}]}],
        connected: [{"protocol": "connected", "selected": True, "installed": True, "table": 1001,
                     "nexthops": [{"flags": 3, "fib": True, "interfaceName": dev, "active": True}]}],
        local: [{"protocol": "local", "selected": True, "installed": True, "table": 1001,
                 "nexthops": [{"flags": 3, "fib": True, "interfaceName": dev, "active": True}]}],
    }
    kernel = [{"type": "unreachable", "dst": "default", "metric": 4278198272, "flags": []},
              {"dst": connected, "dev": dev, "protocol": "kernel", "scope": "link", "flags": []}]
    bgp, fdb = {}, own_rows(info[vtep]["rmac"], [4001, *([access["vlan"]] if access else [])])
    for prefix, origin in imports.items():
        fabric = origin != "ce1"
        nexthop, dev = (info[origin]["vtep"], "vlan4001") if fabric else ("10.1.0.1", "eth3")
        reflected = {"locPrf": 175} if fabric else {}
        bgp[prefix] = [
            {"valid": True, "pathFrom": "external", "network": prefix, "peerId": peer, "origin": "IGP",
             "path": "65201" if prefix == "203.0.113.0/24" else "", **reflected,
             "nexthops": [{"ip": nexthop, "afi": "ipv4", "used": True}]}
            for peer in (RRS if fabric else ["10.1.0.1"])
        ]
        used = {"flags": 3, "fib": True, "ip": nexthop, "afi": "ipv4", "interfaceName": dev, "active": True, "weight": 1}
        if fabric:
            used.update(flags=267, onLink=True)
        hops = [used, *([{**used, "flags": 281, "duplicate": True, "fib": None}] if fabric else [])]
        fib[prefix] = [{"protocol": "bgp", "selected": True, "destSelected": True, "installed": True, "table": 1001,
                        "distance": 200 if fabric else 20, "vrfName": "tenant-a",
                        "nexthops": [{key: value for key, value in hop.items() if value is not None} for hop in hops]}]
        kernel.append({"dst": prefix.removesuffix("/32"), "nhid": 30, "gateway": nexthop, "dev": dev, "protocol": "bgp",
                       "metric": 20, "flags": ["onlink"] if fabric else []})
        rmac = fabric and info[origin]["rmac"]
        if fabric and not any(row["mac"] == rmac for row in fdb):
            neighbors.append({"dst": nexthop, "dev": "vlan4001", "lladdr": rmac, "extern_learn": None,
                              "state": ["NOARP"], "protocol": "zebra"})
            fdb += [{"mac": rmac, "ifname": "vx0", "vlan": 4001, "flags": ["extern_learn"], "master": "br0", "state": ""},
                    {"mac": rmac, "ifname": "vx0", "dst": nexthop, "src_vni": 50001, "flags": ["self", "extern_learn"],
                     "state": ""}]
    table = recount({"vrfId": 4, "vrfName": "tenant-a", "routerId": info[vtep]["router_id"], "routes": bgp})
    return {BGP_VRF: {**table, "numRoutes": table["totalRoutes"]}, FIB: fib, KERNEL: kernel, NEIGH: neighbors, FDB: fdb}


def healthy(manifest):
    responses = {}
    for node, info in manifest["nodes"].items():
        if info["role"] in ("spine", "leaf"):
            responses[node, TYPE5] = evpn_table(manifest, node, type5_routes(manifest))
        if info["role"] == "leaf":
            responses[node, TYPE2] = evpn_table(manifest, node, type2_routes(manifest))
    for vtep, imports in IMPORTS.get(manifest["irb"]["case"], {}).items():
        responses.update({(vtep, command): reply for command, reply in tenant(manifest, vtep, imports).items()})
    return responses


def run_checks(tmp_path, manifest, responses):
    return list(verify_irb_routes.checks(Session(FakeRun(tmp_path, responses, manifest), 0)))


def test_interruption_during_macip_keeps_type5_results(tmp_path, monkeypatch):
    manifest = routed()
    session = Session(FakeRun(tmp_path, healthy(manifest), manifest), 0)

    def interrupt(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(verify_irb_routes, "_macip", interrupt)
    completed = []
    with pytest.raises(KeyboardInterrupt):
        completed.extend(verify_irb_routes.checks(session))
    assert [c["node"] for c in completed if c["id"] == "irb.type5-routes" and c["passed"]] == ROUTERS


def failed(checks):
    return sorted((check["id"], check["node"]) for check in checks if not check["passed"])


def find(checks, check_id, node):
    [check] = [check for check in checks if (check["id"], check["node"]) == (check_id, node)]
    return check


def paths_of(responses, node, command, rd, prefix):
    return [path for group in responses[node, command][rd][prefix]["paths"] for path in group]


ROUTERS = ["leaf1", "leaf2", "spine1", "spine2"]
TENANT_IDS = ("irb.type2-macip", "irb.vrf-bgp", "irb.vrf-fib", "irb.vrf-kernel", "irb.rmac-neighbors", "irb.rmac-fdb")
CASES = {
    "routed": (routed, [("irb.type5-routes", node) for node in ROUTERS]
               + [(check_id, leaf) for leaf in ("leaf1", "leaf2") for check_id in TENANT_IDS]),
    "external": (lambda: copy.deepcopy(EXTERNAL), [("irb.type5-routes", node) for node in ["border1", *ROUTERS]]
                 + [(check_id, leaf) for leaf in ("border1", "leaf1", "leaf2") for check_id in TENANT_IDS]
                 + [("irb.type5-paths", leaf) for leaf in ("leaf1", "leaf2")]),
    "stretched": (stretched, [("irb.type5-routes", node) for node in ROUTERS]),
}


@pytest.mark.parametrize("case", CASES)
def test_healthy_cases_pass_with_one_check_per_id_and_node(tmp_path, case):
    build, ids = CASES[case]
    manifest = build()
    checks = run_checks(tmp_path, manifest, healthy(manifest))
    assert sorted((check["id"], check["node"]) for check in checks) == sorted(ids)
    assert len(set(ids)) == len(ids)
    assert failed(checks) == [], [check for check in checks if not check["passed"]]
    assert all(check["evidence"] for check in checks)


def test_macip_check_names_both_rts_both_labels_rmac_and_reflection(tmp_path):
    checks = run_checks(tmp_path, EXTERNAL, healthy(EXTERNAL))
    border = find(checks, "irb.type2-macip", "border1")
    assert border["expected"][HOSTB]["rds"] == ["10.255.0.12:10020"]
    assert border["expected"][HOSTB]["paths"] == [
        {"peer": rr, "nexthop": "10.254.0.12", "rts": ["65530:10020", "65530:50001"], "rmacs": ["02:00:00:00:04:02"],
         "aspath": [], "originator": "10.255.0.12", "clusters": [rr], "locPrf": 175, "valid": True}
        for rr in RRS
    ]
    assert border["observed"] == border["expected"]
    paths = find(checks, "irb.type5-paths", "leaf2")["expected"]
    assert paths[APPROVED]["rds"] == ["10.255.0.13:50001"]
    assert {(row["nexthop"], tuple(row["rts"]), tuple(row["rmacs"])) for row in paths[APPROVED]["paths"]} == {
        ("10.254.0.13", ("65530:50001",), ("02:00:00:00:04:03",))
    }
    assert [row["aspath"] for row in paths[APPROVED]["paths"]] == [[{"type": "as-sequence", "list": [65201]}]] * 2


def type5_extra(responses, node, rd="10.255.0.99:50001", prefix="[5]:[0]:[24]:[198.51.100.0]"):
    responses[node, TYPE5][rd] = {"rd": rd, prefix: {"prefix": prefix, "paths": [[{"valid": True}]]}}
    responses[node, TYPE5]["numPrefix"] += 1
    responses[node, TYPE5]["numPaths"] += 1


ABSENCE_FAULTS = {
    "a-route": type5_extra,
    "no-prefix-counter": lambda responses, node: responses[node, TYPE5].pop("numPrefix"),
    "no-path-counter": lambda responses, node: responses[node, TYPE5].pop("numPaths"),
    "null-counter": lambda responses, node: responses[node, TYPE5].update(numPrefix=None),
    "string-counter": lambda responses, node: responses[node, TYPE5].update(numPaths="0"),
    "false-counters": lambda responses, node: responses[node, TYPE5].update(numPrefix=False, numPaths=False),
    "unlisted-route": lambda responses, node: responses[node, TYPE5].update(numPrefix=1, numPaths=1),
    "unlisted-path": lambda responses, node: responses[node, TYPE5].update(numPaths=1),
    "unreadable": lambda responses, node: responses.update({(node, TYPE5): "% Unknown command: type 5"}),
    "list-table": lambda responses, node: responses.update({(node, TYPE5): []}),
}


@pytest.mark.parametrize("build", [routed, stretched])
@pytest.mark.parametrize("fault", ABSENCE_FAULTS)
@pytest.mark.parametrize("node", ["spine2", "leaf1"])
def test_type5_absence_is_anchored_on_readable_counters(tmp_path, build, fault, node):
    manifest = build()
    responses = healthy(manifest)
    ABSENCE_FAULTS[fault](responses, node)
    assert failed(run_checks(tmp_path, manifest, responses)) == [("irb.type5-routes", node)]


@pytest.mark.parametrize("node", ["spine1", "border1", "leaf2"])
def test_external_fabric_carries_only_the_approved_type5(tmp_path, node):
    responses = healthy(EXTERNAL)
    type5_extra(responses, node)
    assert failed(run_checks(tmp_path, EXTERNAL, responses)) == [("irb.type5-routes", node)]


@pytest.mark.parametrize("counters", [{"numPrefix": True, "numPaths": True}, {"numPrefix": 1, "numPaths": "1"}])
def test_a_listed_type5_needs_integer_counters(tmp_path, counters):
    responses = healthy(EXTERNAL)
    responses["spine1", TYPE5].update(counters)
    assert failed(run_checks(tmp_path, EXTERNAL, responses)) == [("irb.type5-routes", "spine1")]


def test_the_approved_type5_must_be_under_the_border_l3_rd(tmp_path):
    responses = healthy(EXTERNAL)
    table = responses["spine1", TYPE5]
    table["10.255.0.13:2"] = table.pop("10.255.0.13:50001")
    assert failed(run_checks(tmp_path, EXTERNAL, responses)) == [("irb.type5-routes", "spine1")]


def without(text, word):
    return " ".join(token for token in text.split() if token != word)


def edit_community(old, new):
    def change(path):
        path["extendedCommunity"]["string"] = without(path["extendedCommunity"]["string"], old) + (f" {new}" if new else "")
    return change


PATH_FAULTS = {
    "no-l3-rt": edit_community("RT:65530:50001", None),
    "foreign-rmac": edit_community("Rmac:02:00:00:00:04:03", "Rmac:02:00:00:00:04:01"),
    "no-rmac": edit_community("Rmac:02:00:00:00:04:03", None),
    "no-encapsulation": edit_community("ET:8", None),
    "local-aspath": lambda path: path.update(aspath={"string": "Local", "segments": [], "length": 0}),
    "l2-label": lambda path: path.update(vni="10010"),
    "integer-label": lambda path: path.update(vni=50001),
    "inaccessible": lambda path: path["nexthops"][0].update(accessible=False),
    "other-vtep": lambda path: path["nexthops"][0].update(ip="10.254.0.12"),
    "other-originator": lambda path: path.update(originatorId="10.255.0.12"),
    "no-cluster": lambda path: path.pop("clusterList"),
    "local-preference": lambda path: path.update(locPrf=100),
    "invalid": lambda path: path.update(valid=False),
}


@pytest.mark.parametrize("fault", PATH_FAULTS)
def test_reflected_type5_needs_the_border_rmac_rt_aspath_and_label(tmp_path, fault):
    responses = healthy(EXTERNAL)
    PATH_FAULTS[fault](paths_of(responses, "leaf1", TYPE5, "10.255.0.13:50001", APPROVED)[1])
    assert failed(run_checks(tmp_path, EXTERNAL, responses)) == [("irb.type5-paths", "leaf1")]


def test_reflected_type5_needs_both_route_reflectors(tmp_path):
    responses = healthy(EXTERNAL)
    route = responses["leaf2", TYPE5]["10.255.0.13:50001"][APPROVED]
    route["paths"].pop()
    responses["leaf2", TYPE5]["numPaths"] -= 1
    assert failed(run_checks(tmp_path, EXTERNAL, responses)) == [("irb.type5-paths", "leaf2")]


MACIP_FAULTS = {
    "no-l2-rt": edit_community("RT:65530:10020", None),
    "no-l3-rt": edit_community("RT:65530:50001", None),
    "foreign-rmac": edit_community("Rmac:02:00:00:00:04:02", "Rmac:02:00:00:00:04:01"),
    "no-rmac": edit_community("Rmac:02:00:00:00:04:02", None),
    "no-encapsulation": edit_community("ET:8", None),
    "l2-label-only": lambda path: path.update(vni="10020"),
    "aspath": lambda path: path.update(aspath={"string": "65201", "segments": [{"type": "as-sequence", "list": [65201]}],
                                               "length": 1}),
    "inaccessible": lambda path: path["nexthops"][0].update(accessible=False),
    "other-vtep": lambda path: path["nexthops"][0].update(ip="10.254.0.13"),
    "other-originator": lambda path: path.update(originatorId="10.255.0.13"),
    "other-cluster": lambda path: path.update(clusterList={"list": ["10.255.0.1", "10.255.0.2"]}),
}


@pytest.mark.parametrize("fault", MACIP_FAULTS)
@pytest.mark.parametrize("node", ["leaf1", "border1"])
def test_imported_macip_needs_both_rts_labels_rmac_and_reflected_attributes(tmp_path, fault, node):
    responses = healthy(EXTERNAL)
    MACIP_FAULTS[fault](paths_of(responses, node, TYPE2, "10.255.0.12:10020", HOSTB)[0])
    assert failed(run_checks(tmp_path, EXTERNAL, responses)) == [("irb.type2-macip", node)]


def test_imported_macip_must_arrive_once_through_each_reflector_under_the_access_rd(tmp_path):
    manifest = routed()
    responses = healthy(manifest)
    table = responses["leaf2", TYPE2]
    table["10.255.0.11:10010"][HOSTA]["paths"].append(copy.deepcopy(table["10.255.0.11:10010"][HOSTA]["paths"][0]))
    table["numPaths"] += 1
    stray = responses["leaf1", TYPE2]
    stray["10.255.0.11:50001"] = {"rd": "10.255.0.11:50001", HOSTB: copy.deepcopy(stray["10.255.0.12:10020"][HOSTB])}
    stray["numPrefix"] += 1
    stray["numPaths"] += 2
    assert failed(run_checks(tmp_path, manifest, responses)) == [("irb.type2-macip", "leaf1"), ("irb.type2-macip", "leaf2")]


def test_a_mac_only_route_does_not_stand_in_for_the_macip_route(tmp_path):
    responses = healthy(EXTERNAL)
    table = responses["border1", TYPE2]
    del table["10.255.0.11:10010"][HOSTA]
    table["numPrefix"] -= 1
    table["numPaths"] -= 2
    checks = run_checks(tmp_path, EXTERNAL, responses)
    assert failed(checks) == [("irb.type2-macip", "border1")]
    [check] = [check for check in checks if not check["passed"]]
    assert check["observed"][HOSTA] == {"rds": [], "paths": []}


def kernel_route(state, dst):
    [route] = [route for route in state["kernel"] if route["dst"] == dst]
    return route


def neighbor(state, dst):
    [found] = [entry for entry in state["neigh"] if entry["dst"] == dst]
    return found


def fdb_row(state, mac, key):
    [row] = [row for row in state["fdb"] if row["mac"] == mac and key in row]
    return row


def remove_fdb(key):
    return lambda state: state["fdb"].remove(fdb_row(state, "02:00:00:00:04:02", key))


def fib_hop(state, prefix):
    return state["fib"][prefix][0]["nexthops"][0]


def other_protocol(protocol):
    def change(state):
        state["fib"]["198.51.100.0/24"] = [{**copy.deepcopy(state["fib"]["203.0.113.0/24"][0]), "protocol": protocol}]
    return change


HOST_IN_L3 = [
    {"mac": "02:00:00:00:10:12", "ifname": "vx0", "vlan": 4001, "flags": ["extern_learn"], "master": "br0", "state": ""},
    {"mac": "02:00:00:00:10:12", "ifname": "vx0", "dst": "10.254.0.12", "src_vni": 50001,
     "flags": ["self", "extern_learn"], "state": ""},
]
TENANT_FAULTS = {
    "bgp-missing": ("irb.vrf-bgp", "leaf1", lambda state: state["bgp"]["routes"].pop("192.168.20.12/32")),
    "bgp-rejected": ("irb.vrf-bgp", "leaf1", lambda state: state["bgp"]["routes"].update(
        {"198.51.100.0/24": copy.deepcopy(state["bgp"]["routes"]["203.0.113.0/24"])})),
    "bgp-one-reflector": ("irb.vrf-bgp", "leaf1", lambda state: state["bgp"]["routes"]["203.0.113.0/24"].pop()),
    "bgp-other-nexthop": ("irb.vrf-bgp", "leaf1",
                          lambda state: state["bgp"]["routes"]["192.168.20.12/32"][0]["nexthops"][0].update(ip="10.254.0.13")),
    "bgp-aspath": ("irb.vrf-bgp", "leaf1", lambda state: state["bgp"]["routes"]["203.0.113.0/24"][1].update(path="")),
    "bgp-invalid": ("irb.vrf-bgp", "leaf1", lambda state: state["bgp"]["routes"]["192.168.20.12/32"][1].update(valid=False)),
    "bgp-ce-through-fabric": ("irb.vrf-bgp", "border1",
                              lambda state: state["bgp"]["routes"]["203.0.113.0/24"][0].update(peerId="10.255.0.1")),
    "fib-missing": ("irb.vrf-fib", "leaf1", lambda state: state["fib"].pop("192.168.20.12/32")),
    "fib-bgp-default": ("irb.vrf-fib", "leaf1", lambda state: state["fib"].update({"0.0.0.0/0": state["fib"]["203.0.113.0/24"]})),
    "fib-missing-default": ("irb.vrf-fib", "leaf2", lambda state: state["fib"].pop("0.0.0.0/0")),
    "fib-forwarding-default": ("irb.vrf-fib", "border1", lambda state: state["fib"]["0.0.0.0/0"][0].update(
        nexthops=[{"ip": "10.1.0.1", "interfaceName": "eth3", "fib": True}])),
    "kernel-second-default": ("irb.vrf-kernel", "leaf1", lambda state: state["kernel"].append(
        {"dst": "default", "dev": "vlan4001", "protocol": "bgp", "gateway": "10.254.0.13", "flags": ["onlink"]})),
    "kernel-missing-default": ("irb.vrf-kernel", "leaf1", lambda state: state["kernel"].pop(0)),
    "kernel-forwarding-default": ("irb.vrf-kernel", "border1",
                                  lambda state: state["kernel"][0].update(type="unicast", gateway="10.1.0.1", dev="eth3")),
    "fib-not-installed": ("irb.vrf-fib", "leaf1", lambda state: state["fib"]["192.168.20.12/32"][0].update(installed=False)),
    "fib-not-selected": ("irb.vrf-fib", "leaf1", lambda state: state["fib"]["203.0.113.0/24"][0].update(selected=False)),
    "fib-other-table": ("irb.vrf-fib", "leaf1", lambda state: state["fib"]["203.0.113.0/24"][0].update(table=254)),
    "fib-off-link": ("irb.vrf-fib", "leaf1", lambda state: fib_hop(state, "203.0.113.0/24").pop("onLink")),
    "fib-other-interface": ("irb.vrf-fib", "leaf1",
                            lambda state: fib_hop(state, "192.168.20.12/32").update(interfaceName="vlan10")),
    "fib-unused-nexthop": ("irb.vrf-fib", "leaf1", lambda state: fib_hop(state, "192.168.20.12/32").pop("fib")),
    "fib-static": ("irb.vrf-fib", "leaf1", other_protocol("static")),
    "fib-kernel": ("irb.vrf-fib", "leaf1", other_protocol("kernel")),
    "fib-ce-on-link": ("irb.vrf-fib", "border1", lambda state: fib_hop(state, "203.0.113.0/24").update(onLink=True)),
    "kernel-missing": ("irb.vrf-kernel", "leaf1", lambda state: state["kernel"].remove(kernel_route(state, "192.168.20.12"))),
    "kernel-off-link": ("irb.vrf-kernel", "leaf1", lambda state: kernel_route(state, "203.0.113.0/24").update(flags=[])),
    "kernel-other-dev": ("irb.vrf-kernel", "leaf1", lambda state: kernel_route(state, "192.168.20.12").update(dev="vlan10")),
    "kernel-other-gateway": ("irb.vrf-kernel", "leaf1",
                             lambda state: kernel_route(state, "203.0.113.0/24").update(gateway="10.254.0.12")),
    "kernel-boot-route": ("irb.vrf-kernel", "leaf1", lambda state: state["kernel"].append(
        {"dst": "198.51.100.0/24", "gateway": "10.254.0.13", "dev": "vlan4001", "flags": ["onlink"]})),
    "kernel-blackhole": ("irb.vrf-kernel", "leaf1",
                         lambda state: state["kernel"].append({"type": "blackhole", "dst": "198.51.100.0/24", "flags": []})),
    "kernel-ce-on-link": ("irb.vrf-kernel", "border1",
                          lambda state: kernel_route(state, "203.0.113.0/24").update(flags=["onlink"])),
    "neigh-missing": ("irb.rmac-neighbors", "leaf1", lambda state: state["neigh"].remove(neighbor(state, "10.254.0.13"))),
    "neigh-reachable": ("irb.rmac-neighbors", "leaf1", lambda state: neighbor(state, "10.254.0.12").update(state=["REACHABLE"])),
    "neigh-not-extern": ("irb.rmac-neighbors", "leaf1", lambda state: neighbor(state, "10.254.0.13").pop("extern_learn")),
    "neigh-extern-false": ("irb.rmac-neighbors", "leaf1", lambda state: neighbor(state, "10.254.0.13").update(extern_learn=False)),
    "neigh-not-zebra": ("irb.rmac-neighbors", "leaf1", lambda state: neighbor(state, "10.254.0.13").update(protocol="static")),
    "neigh-other-mac": ("irb.rmac-neighbors", "leaf1",
                        lambda state: neighbor(state, "10.254.0.13").update(lladdr="02:00:00:00:04:02")),
    "neigh-host-on-l3svi": ("irb.rmac-neighbors", "leaf1", lambda state: state["neigh"].append(
        {"dst": "192.168.20.12", "dev": "vlan4001", "lladdr": "02:00:00:00:10:12", "extern_learn": None,
         "state": ["NOARP"], "protocol": "zebra"})),
    "fdb-no-tunnel": ("irb.rmac-fdb", "leaf1", remove_fdb("dst")),
    "fdb-no-bridge": ("irb.rmac-fdb", "leaf1", remove_fdb("vlan")),
    "fdb-other-dst": ("irb.rmac-fdb", "leaf1", lambda state: fdb_row(state, "02:00:00:00:04:02", "dst").update(dst="10.254.0.13")),
    "fdb-other-vni": ("irb.rmac-fdb", "leaf1",
                      lambda state: fdb_row(state, "02:00:00:00:04:02", "dst").update(src_vni=10020)),
    "fdb-not-extern": ("irb.rmac-fdb", "leaf1", lambda state: fdb_row(state, "02:00:00:00:04:03", "vlan").update(flags=[])),
    "fdb-host-in-l3": ("irb.rmac-fdb", "leaf1", lambda state: state["fdb"].extend(copy.deepcopy(HOST_IN_L3))),
    "fdb-static-flood": ("irb.rmac-fdb", "leaf1", lambda state: state["fdb"].append(
        {"mac": "00:00:00:00:00:00", "ifname": "vx0", "dst": "10.254.0.12", "src_vni": 50001, "flags": ["self"], "state": "permanent"})),
    "fdb-dynamic-host": ("irb.rmac-fdb", "leaf1", lambda state: state["fdb"].append({**HOST_IN_L3[0], "flags": []})),
}


def tenant_state(responses, node):
    return {name: responses[node, command] for name, command in TENANT.items()}


@pytest.mark.parametrize("fault", TENANT_FAULTS)
def test_tenant_tables_hold_exactly_the_authorized_imports(tmp_path, fault):
    check_id, node, mutate = TENANT_FAULTS[fault]
    responses = healthy(EXTERNAL)
    state = tenant_state(responses, node)
    mutate(state)
    recount(state["bgp"])
    assert failed(run_checks(tmp_path, EXTERNAL, responses)) == [(check_id, node)]


def same_mac_elsewhere(state):
    for vlan, vni in ((10, 10010), (20, 10020)):
        state["fdb"] += [
            {"mac": "02:00:00:00:04:02", "ifname": "vx0", "vlan": vlan, "flags": ["extern_learn"], "master": "br0", "state": ""},
            {"mac": "02:00:00:00:04:02", "ifname": "vx0", "dst": "10.254.0.12", "src_vni": vni,
             "flags": ["self", "extern_learn"], "state": ""},
        ]
    state["fdb"].append({"mac": "02:00:00:00:04:03", "ifname": "eth3", "vlan": 4001, "flags": [], "master": "br0", "state": ""})


IGNORED = {
    "connected-and-local": lambda state: (
        state["fib"].update({"192.168.30.0/24": [{"protocol": "connected", "installed": True, "nexthops": []}],
                             "192.168.30.1/32": [{"protocol": "local", "installed": True, "nexthops": []}]}),
        state["kernel"].append({"dst": "192.168.30.0/24", "dev": "vlan30", "protocol": "kernel", "scope": "link", "flags": []}),
    ),
    "access-neighbor": lambda state: neighbor(state, "192.168.10.11").update(state=["STALE"]),
    "same-mac-elsewhere": same_mac_elsewhere,
}


@pytest.mark.parametrize("change", IGNORED)
def test_tenant_checks_leave_connected_and_l2_state_to_other_checks(tmp_path, change):
    responses = healthy(EXTERNAL)
    IGNORED[change](tenant_state(responses, "leaf1"))
    assert failed(run_checks(tmp_path, EXTERNAL, responses)) == []


def test_border_vrf_holds_the_ce_route_from_the_ce_and_both_host_routes(tmp_path):
    checks = run_checks(tmp_path, EXTERNAL, healthy(EXTERNAL))
    assert find(checks, "irb.vrf-bgp", "border1")["expected"]["203.0.113.0/24"] == [
        {"peer": "10.1.0.1", "nexthops": ["10.1.0.1"], "path": "65201", "valid": True}
    ]
    assert sorted(find(checks, "irb.vrf-kernel", "border1")["expected"]) == [
        "192.168.10.11/32", "192.168.20.12/32", "203.0.113.0/24"
    ]
    assert find(checks, "irb.rmac-neighbors", "border1")["expected"] == [
        {"dst": "10.254.0.11", "lladdr": "02:00:00:00:04:01", "state": ["NOARP"], "extern_learn": True, "protocol": "zebra"},
        {"dst": "10.254.0.12", "lladdr": "02:00:00:00:04:02", "state": ["NOARP"], "extern_learn": True, "protocol": "zebra"},
    ]


VRF_FAULTS = {
    "true-routes": lambda reply: reply.update(totalRoutes=True),
    "string-paths": lambda reply: reply.update(totalPaths="2"),
    "null-routes": lambda reply: reply.update(totalRoutes=None),
    "no-paths": lambda reply: reply.pop("totalPaths"),
    "uncounted-path": lambda reply: reply.update(totalPaths=1),
    "other-vrf": lambda reply: reply.update(vrfName="default"),
    "no-routes": lambda reply: reply.pop("routes"),
    "list-routes": lambda reply: reply.update(routes=[]),
}


@pytest.mark.parametrize("fault", VRF_FAULTS)
def test_vrf_bgp_needs_the_named_vrf_and_integer_counters(tmp_path, fault):
    manifest = routed()
    responses = healthy(manifest)
    VRF_FAULTS[fault](responses["leaf1", BGP_VRF])
    assert failed(run_checks(tmp_path, manifest, responses)) == [("irb.vrf-bgp", "leaf1")]


@pytest.mark.parametrize("command", [BGP_VRF, FIB])
def test_tenant_frr_replies_must_be_objects(tmp_path, command):
    manifest = routed()
    responses = healthy(manifest)
    responses["leaf2", command] = []
    check_id = "irb.vrf-bgp" if command == BGP_VRF else "irb.vrf-fib"
    assert failed(run_checks(tmp_path, manifest, responses)) == [(check_id, "leaf2")]


def test_an_import_lost_on_leaf1_fails_every_tenant_check_there(tmp_path):
    manifest = routed()
    responses = healthy(manifest)
    responses.update({("leaf1", command): reply for command, reply in tenant(manifest, "leaf1", {}).items()})
    assert failed(run_checks(tmp_path, manifest, responses)) == [
        (check_id, "leaf1") for check_id in ("irb.rmac-fdb", "irb.rmac-neighbors", "irb.vrf-bgp", "irb.vrf-fib", "irb.vrf-kernel")
    ]
