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


def healthy(manifest):
    responses = {}
    for node, info in manifest["nodes"].items():
        if info["role"] in ("spine", "leaf"):
            responses[node, TYPE5] = evpn_table(manifest, node, type5_routes(manifest))
        if info["role"] == "leaf":
            responses[node, TYPE2] = evpn_table(manifest, node, type2_routes(manifest))
    return responses


def run_checks(tmp_path, manifest, responses):
    return verify_irb_routes.checks(Session(FakeRun(tmp_path, responses, manifest), 0))


def failed(checks):
    return sorted((check["id"], check["node"]) for check in checks if not check["passed"])


def find(checks, check_id, node):
    [check] = [check for check in checks if (check["id"], check["node"]) == (check_id, node)]
    return check


def paths_of(responses, node, command, rd, prefix):
    return [path for group in responses[node, command][rd][prefix]["paths"] for path in group]


ROUTERS = ["leaf1", "leaf2", "spine1", "spine2"]
CASES = {
    "routed": (routed, [("irb.type5-routes", node) for node in ROUTERS]
               + [("irb.type2-macip", leaf) for leaf in ("leaf1", "leaf2")]),
    "external": (lambda: copy.deepcopy(EXTERNAL), [("irb.type5-routes", node) for node in ["border1", *ROUTERS]]
                 + [("irb.type2-macip", leaf) for leaf in ("border1", "leaf1", "leaf2")]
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
