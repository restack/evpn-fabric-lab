import json

import pytest

from scripts import render
from scripts.verify import Session
from scripts.verify_kube_routes import checks
from scripts.verify_vrf import VRF_RULES
from tests.unit import test_verify_ce as ce
from tests.unit import test_verify_irb_routes as irb
from tests.unit.test_verify_overlay import FakeRun
from tests.unit.test_verify_tenants_routes import command

VIP, REJECTED = "172.30.80.10/32", "172.30.80.11/32"
NLRI, RD = "[5]:[0]:[32]:[172.30.80.10]", "10.255.0.11:50001"
PODS = {"leaf1": "10.240.0.0/24", "leaf2": "10.240.1.0/24"}
WORKERS = {"leaf1": ("192.168.10.11", "vlan10"), "leaf2": ("192.168.20.12", "vlan20")}
RECEIVED = command(ce.RECEIVED.replace("10.1.0.1", WORKERS["leaf1"][0]))
OTHER = (*irb.KERNEL[:-1], "tenant-b")


@pytest.fixture(scope="module")
def fabric(tmp_path_factory):
    path = tmp_path_factory.mktemp("fabric")
    return path, render.render("08-kubernetes-cilium", "routes", path)


def worker(replies, leaf, active, down, pods):
    ip, _ = WORKERS[leaf]
    asn = 65101 if leaf == "leaf1" else 65102
    replies[leaf, command(ce.BORDER_SUMMARY)] = {
        "vrfName": "tenant-a", "as": asn, "peers": {ip: {
            "remoteAs": 65300, "localAs": asn, "state": "Active" if down else "Established",
            "pfxRcd": int(active), "pfxSnt": 0,
        }},
    }
    if down:
        return
    offers = [REJECTED] + ([pods[leaf]] if pods else []) + ([VIP] if active else [])
    neighbor = f"show bgp vrf tenant-a ipv4 unicast neighbors {ip}"
    replies[leaf, command(f"{neighbor} received-routes json")] = {
        "receivedRoutes": {prefix: {"network": prefix, "valid": True, "nextHop": ip, "path": "65300"}
                           for prefix in offers},
        "totalPrefixCounter": len(offers), "filteredPrefixCounter": len(offers) - int(active),
    }
    path = {"network": VIP, "peerId": ip, "nexthops": [{"ip": ip}], "path": "65300", "valid": True, "bestpath": True}
    replies[leaf, command(f"{neighbor} routes json")] = {
        "routes": {VIP: [path]} if active else {}, "totalRoutes": int(active),
    }
    replies[leaf, command(f"{neighbor} advertised-routes json")] = {"advertisedRoutes": {}, "totalPrefixCounter": 0}


def forwarding(m, node, origins, cut):
    state = irb.tenant(m, node, irb.IMPORTS["external"][node])
    rib = state[irb.BGP_VRF]["routes"]
    if cut and node == "leaf1":
        rib[ce.APPROVED].pop(0)
    for leaf in sorted(origins):
        if leaf == node:
            peer, _ = WORKERS[leaf]
            peers, hop = [peer], peer
        else:
            peers = irb.RRS[1:] if cut and leaf == "leaf1" else irb.RRS
            hop = m["nodes"][leaf]["vtep"]
        rib.setdefault(VIP, []).extend({"peerId": rr, "nexthops": [{"ip": hop}], "path": "65300", "valid": True}
                                      for rr in peers)
    irb.recount(state[irb.BGP_VRF])
    imports = []
    if node != "border1":
        imports.append((ce.APPROVED, ["border1"], 65201))
    if origins and node not in origins:
        imports.append((VIP, sorted(origins), 65300))
    for prefix, sources, asn in imports:
        paths = []
        for source in sources:
            info = m["nodes"][source]
            for rr in irb.RRS:
                if cut and "leaf1" in (node, source) and rr == irb.RRS[0]:
                    continue
                paths.append({
                    "importedFrom": info["l3rd"], "vni": "50001", "peer": {"peerId": rr},
                    "originatorId": info["router_id"], "clusterList": {"list": [rr]}, "locPrf": 175,
                    "valid": True, "aspath": {"segments": [{"type": "as-sequence", "list": [asn]}]},
                    "nexthops": [{"ip": info["vtep"], "accessible": True}],
                })
        state[command(f"show bgp vrf tenant-a ipv4 unicast {prefix} json")] = {
            "prefix": prefix, "pathCount": len(paths), "paths": paths,
        }
    if origins:
        local = node in origins
        hop, dev = WORKERS[node] if local else (m["nodes"][min(origins)]["vtep"], "vlan4001")
        state[irb.FIB][VIP] = [{
            "protocol": "bgp", "selected": True, "installed": True, "table": 1001,
            "nexthops": [{"ip": hop, "interfaceName": dev, "onLink": not local, "active": True, "fib": True}],
        }]
        state[irb.KERNEL].append({"dst": "172.30.80.10", "gateway": hop, "dev": dev,
                                  "flags": [] if local else ["onlink"], "protocol": "bgp"})
    if node == "border1" and len(origins) == 2:
        hops = state[irb.FIB][VIP][0]["nexthops"]
        hops.append({**hops[0], "ip": "10.254.0.12"})
        state[irb.KERNEL][-1] = {
            "dst": VIP, "protocol": "bgp", "flags": [],
            "nexthops": [{"gateway": ip, "dev": "vlan4001", "flags": ["onlink"]}
                         for ip in ("10.254.0.12", "10.254.0.11")],
        }
    return state


def phase(tmp_path, fabric, origins, *, down=None, pod_cidrs=None, cut_spine=None):
    path, m = fabric
    replies = {(node, ce.argv(cmd)): json.loads(ce.PILOT_B[node, cmd]) for node, cmd in (
        ("border1", ce.BORDER_SUMMARY), ("border1", ce.RECEIVED), ("border1", ce.ACCEPTED),
        ("ce1", ce.CE_SUMMARY), ("ce1", ce.CE_TABLE), ("ce1", ce.CE_KERNEL), ("ce1", ce.CE_RIB),
    )}
    replies["border1", command(ce.BORDER_SUMMARY)]["peers"]["10.1.0.1"]["pfxSnt"] = int(bool(origins))
    replies["border1", command(ce.TO_CE)] = {
        "advertisedRoutes": {VIP: {"network": VIP, "path": "65300", "valid": True}} if origins else {},
        "totalPrefixCounter": int(bool(origins)),
    }
    table = replies["ce1", command(ce.CE_TABLE)]
    route, = table["routes"].pop(ce.RETURN)
    zebra = replies["ce1", command(ce.CE_RIB)]
    fib, = zebra.pop(ce.RETURN)
    if origins:
        table["routes"][VIP] = [{**route, "path": "65103 65300", "network": VIP, "prefix": "172.30.80.10"}]
        zebra[VIP] = [{**fib, "prefix": VIP}]
    irb.recount(table)
    kernel = replies["ce1", ce.argv(ce.CE_KERNEL)]
    kernel[:] = [r for r in kernel if r["dst"] != "192.168.10.11"]
    kernel.append({"dst": ce.APPROVED, "protocol": "kernel", "scope": "link",
                   "dev": "eth2", "prefsrc": "203.0.113.1", "flags": []})
    if origins:
        kernel.append({"dst": "172.30.80.10", "gateway": "10.1.0.0", "protocol": "bgp", "dev": "eth1", "flags": []})

    records = irb.type5_routes(m)
    for leaf in origins:
        info = m["nodes"][leaf]
        records.append((leaf, info["l3rd"], NLRI, "50001", ["RT:65530:50001", f"Rmac:{info['rmac']}"], (65300,)))
    for node in (*WORKERS, "border1", "spine1", "spine2"):
        seen = [r for r in records if not (node == cut_spine and r[0] == "leaf1")]
        evpn = irb.evpn_table(m, node, seen)
        if cut_spine and node in (*WORKERS, "border1"):
            rd, nlri = ("10.255.0.13:50001", irb.APPROVED) if node == "leaf1" else (RD, NLRI)
            evpn[rd][nlri]["paths"].pop(0)
            evpn["numPaths"] -= 1
        replies[node, irb.TYPE5] = evpn
        if node.startswith("spine"):
            continue
        replies[node, command(ce.CONFIG)] = (path / node / "frr.conf").read_text()
        replies[node, ("ip", "-j", "rule", "show")] = VRF_RULES
        state = forwarding(m, node, origins, cut_spine)
        replies.update({(node, cmd): reply for cmd, reply in state.items()})
        if node in WORKERS:
            worker(replies, node, node in origins, node == down, pod_cidrs)
            replies[node, command(ce.BORDER_TABLE.replace("tenant-a", "tenant-b"))] = {
                "vrfName": "tenant-b", "routes": {}, "totalRoutes": 0, "totalPaths": 0,
            }
            default = state[irb.FIB]["0.0.0.0/0"][0]
            replies[node, command("show ip route vrf tenant-b json")] = {"0.0.0.0/0": [{**default, "table": 1002}]}
            unreachable, connected = state[irb.KERNEL][:2]
            svi = "vlan110" if node == "leaf1" else "vlan120"
            replies[node, OTHER] = [unreachable.copy(), {**connected, "dev": svi}]
    return FakeRun(tmp_path, replies, m)


@pytest.mark.parametrize("origins,options", [
    (set(), {}), ({"leaf1"}, {}), ({"leaf2"}, {}), ({"leaf2"}, {"down": "leaf1"}), (set(WORKERS), {}),
    ({"leaf1"}, {"pod_cidrs": PODS}), ({"leaf1"}, {"cut_spine": "spine1"}),
])
def test_service_phases_preserve_evidence(tmp_path, fabric, origins, options):
    run = phase(tmp_path, fabric, origins, **options)
    rows = checks(Session(run, 0), origins, **options)
    assert all(row["passed"] for row in rows), [r for r in rows if not r["passed"]]
    assert len({(row["node"], row["id"]) for row in rows}) == len(rows)
    evidence = [name for row in rows for name in row["evidence"].split()]
    assert all(row["evidence"] for row in rows) and len(evidence) == len(set(evidence))
    assert all((tmp_path / name).is_file() for name in evidence)


@pytest.mark.parametrize("node,cmd,mutate", [
    ("leaf1", RECEIVED, lambda r: r["receivedRoutes"].pop(PODS["leaf1"])),
    ("leaf1", RECEIVED, lambda r: r["receivedRoutes"][VIP].update(network="172.30.80.0/24")),
    ("leaf1", RECEIVED, lambda r: r["receivedRoutes"][VIP].update(nextHop="192.168.20.12")),
    ("leaf1", command(ce.ACCEPTED.replace("10.1.0.1", "192.168.10.11")),
     lambda r: r["routes"].update({REJECTED: r["routes"][VIP]})),
    ("leaf2", command(ce.BORDER_SUMMARY), lambda r: r["peers"]["192.168.20.12"].pop("state")),
    ("leaf1", irb.KERNEL, lambda r: r[-1].update(dev="eth0")),
    ("leaf2", irb.FIB, lambda r: r[ce.APPROVED][0].update(installed=False)),
    ("leaf1", OTHER, lambda r: r.append(
        {"dst": VIP, "protocol": "bgp", "gateway": "10.254.0.11", "dev": "vlan4002", "flags": []})),
    ("leaf2", OTHER, lambda r: r[0].update(type="unicast", dev="eth0")),
    ("spine2", irb.TYPE5, lambda r: r.update({"10.255.0.12:50001": r.pop(RD)})),
    ("border1", irb.TYPE5,
     lambda r: r[RD][NLRI]["paths"][1][0].update(extendedCommunity={"string": "ET:8 RT:65530:50002"})),
    ("border1", irb.TYPE5, lambda r: r[RD][NLRI]["paths"][0][0]["nexthops"][0].update(ip="10.254.0.12")),
    ("border1", irb.TYPE5, lambda r: r.pop("numPaths")),
    ("border1", irb.BGP_VRF, lambda r: r["routes"][VIP][1].update(valid=False)),
    ("border1", irb.KERNEL, lambda r: r[-1].update(gateway="10.254.0.12")),
    ("border1", command(f"show bgp vrf tenant-a ipv4 unicast {VIP} json"),
     lambda r: r["paths"][1].update(importedFrom="10.255.0.11:50002")),
    ("border1", command(ce.TO_CE),
     lambda r: r.update(advertisedRoutes={REJECTED: {"network": REJECTED, "valid": True}})),
    ("ce1", ce.argv(ce.CE_KERNEL), lambda r: r.append({"dst": "default", "dev": "eth0", "flags": []})),
])
def test_reject_missing_malformed_misrouted_or_leaked_evidence(tmp_path, fabric, node, cmd, mutate):
    run = phase(tmp_path, fabric, {"leaf1"}, pod_cidrs=PODS)
    mutate(run.responses[node, cmd])
    failed = [r for r in checks(Session(run, 0), {"leaf1"}, pod_cidrs=PODS) if not r["passed"]]
    assert [row["node"] for row in failed] == [node]


@pytest.mark.parametrize("node,cmd", [
    ("border1", irb.TYPE5), ("border1", irb.KERNEL), ("border1", command(ce.TO_CE)),
    ("ce1", command(ce.CE_TABLE)), ("ce1", command(ce.CE_RIB)), ("ce1", ce.argv(ce.CE_KERNEL)),
])
def test_zero_backends_requires_independent_withdrawal(tmp_path, fabric, node, cmd):
    run = phase(tmp_path, fabric, set())
    run.responses[node, cmd] = phase(tmp_path, fabric, {"leaf1"}).responses[node, cmd]
    assert [row["node"] for row in checks(Session(run, 0), set()) if not row["passed"]] == [node]


@pytest.mark.parametrize("node", ["leaf1", "border1"])
def test_broader_prefix_list_fails_even_with_correct_advertisements(tmp_path, fabric, node):
    run = phase(tmp_path, fabric, {"leaf1"})
    key = node, command(ce.CONFIG)
    run.responses[key] = run.responses[key].replace(f"permit {VIP}", "permit 172.30.80.0/24 le 32")
    assert [row["node"] for row in checks(Session(run, 0), {"leaf1"}) if not row["passed"]] == [node]


def test_cluster_needs_both_forwarding_paths(tmp_path, fabric):
    run = phase(tmp_path, fabric, set(WORKERS))
    run.responses["border1", irb.KERNEL][-1]["nexthops"].pop()
    run.responses["border1", irb.FIB][VIP][0]["nexthops"].pop(0)
    assert [row["node"] for row in checks(Session(run, 0), set(WORKERS)) if not row["passed"]] == ["border1"]


def test_uplink_cut_allows_both_reflectors_but_requires_the_survivor(tmp_path, fabric):
    run = phase(tmp_path, fabric, {"leaf1"})
    assert all(r["passed"] for r in checks(Session(run, 0), {"leaf1"}, cut_spine="spine1"))
    run = phase(tmp_path, fabric, {"leaf1"}, cut_spine="spine1")
    assert not all(r["passed"] for r in checks(Session(run, 0), {"leaf1"}, cut_spine="spine2"))


def test_flat_evpn_paths_and_kernel_nexthop_object(tmp_path, fabric):
    run = phase(tmp_path, fabric, {"leaf1"})
    entry = run.responses["border1", irb.TYPE5][RD][NLRI]
    entry["paths"] = [group[0] for group in entry["paths"]]
    run.responses["border1", irb.KERNEL][-1] = {"dst": VIP, "nhid": 42, "protocol": "bgp", "flags": []}
    run.responses["border1", ("ip", "-j", "nexthop", "show")] = [
        {"id": 42, "gateway": "10.254.0.11", "dev": "vlan4001", "flags": ["onlink"]},
    ]
    rows = checks(Session(run, 0), {"leaf1"})
    assert all(row["passed"] for row in rows)
    assert any("ip-j-nexthop-show.json" in row["evidence"] for row in rows)
