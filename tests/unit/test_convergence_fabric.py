import copy
import json

import pytest

from scripts.convergence_fabric import measure
from scripts.verify import Session
from tests.unit import test_verify_irb_routes as irb
from tests.unit.test_verify_overlay import FakeRun
from tests.unit.test_verify_tenants_routes import command, manifest

IPV4 = command("show bgp ipv4 unicast summary json")
EVPN = command("show bgp l2vpn evpn summary json")
BGP = command("show bgp ipv4 unicast 10.254.0.12/32 json")
KERNEL = ("ip", "-j", "route", "show", "10.254.0.12/32")
LINK = ("ip", "-j", "-d", "link", "show")
SILENT = ("silent-link", "bfd-link")


def snapshot(tmp_path, fault=None, spine="spine1"):
    m = copy.deepcopy(irb.EXTERNAL)
    m.update(lab="07-failure-convergence", convergence={"vni": 10210}, tenancy=manifest()["tenancy"])
    m["links"][1]["b_if"] = "eth8"
    responses = irb.healthy(m)
    fdb = responses["leaf1", irb.FDB]
    fdb.extend([{"mac": "02:00:00:00:04:02", "ifname": "vx0", "vlan": 4002, "flags": ["extern_learn"],
                 "master": "br0"},
                {"mac": "02:00:00:00:04:02", "ifname": "vx0", "src_vni": 50002, "flags": ["self", "extern_learn"],
                 "dst": "10.254.0.12"}])
    paths, hops = [], []
    for link in m["links"][:6]:
        affected = fault and link["a"] == spine and (link["b"] == "leaf1" or fault == "spine-down")
        lost = affected and fault != "overlay-peer-down"
        down = lost and fault not in SILENT
        for side, other in (("a", "b"), ("b", "a")):
            name = link[side]
            local, remote = m["nodes"][name], m["nodes"][link[other]]
            dev = link[side + "_if"]
            row = {"ifname": dev, "flags": [] if down else ["UP", "LOWER_UP"],
                   "operstate": "DOWN" if down else "UP"}
            responses.setdefault((name, LINK), []).append(row)
            responses[name, (*LINK, "dev", dev)] = [row]
            for cmd, addr in [(IPV4, link[other + "_ip"]), (EVPN, remote["router_id"])]:
                summary = responses.setdefault((name, cmd), {"routerId": local["router_id"], "peers": {}})
                state = "Established"
                if lost or (affected and cmd == EVPN):
                    state = "Idle (Admin)" if not lost and name == "leaf1" else "Active"
                summary["peers"][addr] = {"state": state, "localAs": 65530 if cmd == EVPN else local["asn"],
                                          "remoteAs": 65530 if cmd == EVPN else remote["asn"]}
                summary["peerCount"] = len(summary["peers"])
        if link["b"] == "leaf1" and not lost:
            ip = link["a_ip"]
            hops.append({"gateway": ip, "dev": link["b_if"], "flags": [], "weight": 1})
            paths.append({"peer": {"peerId": ip, "routerId": m["nodes"][link["a"]]["router_id"]},
                          "aspath": {"string": "65000 65102"}, "valid": True,
                          "nexthops": [{"ip": ip, "accessible": True, "used": True}]})
    paths[0]["bestpath"] = {"overall": True}
    if len(paths) == 2:
        paths[1]["multipath"] = True
    responses["leaf1", BGP] = {"prefix": "10.254.0.12/32", "paths": paths[::-1], "pathCount": len(paths)}
    route = {"nexthops": hops, "flags": []} if len(hops) == 2 else hops[0]
    responses["leaf1", KERNEL] = [dict(route, dst="10.254.0.12", protocol="bgp", nhid=32)]
    for cmd, rd, prefix in [(irb.TYPE2, "10.255.0.12:10020", irb.HOSTB), (irb.TYPE5, "10.255.0.13:50001", irb.APPROVED)]:
        table = responses["leaf1", cmd]
        groups = table[rd][prefix]["paths"]
        if fault:
            groups.pop(0 if spine == "spine1" else 1)
            table["numPaths"] -= 1
        groups[0][0]["bestpath"] = {"overall": True}
        if len(groups) == 2:
            groups[1][0]["multipath"] = True
    return FakeRun(tmp_path, responses, m)


def check(run, scenario, spine="spine1", phase="during", before=None):
    expected, observed = measure(Session(run, 0), scenario, spine, phase, before)
    assert json.dumps(expected, sort_keys=True) == json.dumps(observed, sort_keys=True)
    return observed


@pytest.mark.parametrize("spine", ["spine1", "spine2"])
@pytest.mark.parametrize("scenario", ["active-uplink-down", "spine-down", "overlay-peer-down", *SILENT])
def test_match_surviving_paths_and_recovery(tmp_path, scenario, spine):
    healthy = snapshot(tmp_path)
    before = check(healthy, scenario, spine, "before")
    during = check(snapshot(tmp_path, scenario, spine), scenario, spine, "during", before)
    assert during != before
    assert check(healthy, scenario, spine, "after", before) == before


def rejected(run, scenario):
    try:
        expected, observed = measure(Session(run, 0), scenario, "spine1", "during", {})
    except ValueError:
        return
    assert json.dumps(expected, sort_keys=True) != json.dumps(observed, sort_keys=True)


@pytest.mark.parametrize("scenario", ["active-uplink-down", "spine-down", "overlay-peer-down", *SILENT])
def test_wrong_spine_or_missing_failure(tmp_path, scenario):
    rejected(snapshot(tmp_path), scenario)
    rejected(snapshot(tmp_path, scenario, "spine2"), scenario)


@pytest.mark.parametrize("cmd,mutate", [
    (IPV4, lambda s: s.clear()),
    (EVPN, lambda s: s["peers"].pop("10.255.0.1")),
    (EVPN, lambda s: s["peers"]["10.255.0.1"].update(state="bogus")),
    (BGP, lambda r: r.update(prefix="10.254.0.13/32")),
    (BGP, lambda r: r["paths"][0]["peer"].update(peerId="10.0.0.0")),
    (BGP, lambda r: r["paths"][0]["nexthops"][0].update(ip="10.0.0.0")),
    (BGP, lambda r: r["paths"][0].update(multipath=False)),
    (BGP, lambda r: r["paths"][0].update(valid=1)),
    (KERNEL, lambda r: r[0].update(dst="10.254.0.13")),
    (KERNEL, lambda r: r[0]["nexthops"][1].update(dev="eth2")),
    (KERNEL, lambda r: r[0]["nexthops"][1].update(weight=2)),
    (KERNEL, lambda r: r[0]["nexthops"][0].update(flags=["linkdown"])),
    (irb.TYPE2, lambda t: t["10.255.0.12:10020"].pop(irb.HOSTB)),
    (irb.TYPE2, lambda t: t["10.255.0.12:10020"][irb.HOSTB]["paths"][0][0].update(vni="10120/50002")),
    (irb.TYPE2, lambda t: t["10.255.0.12:10020"][irb.HOSTB]["paths"][0][0]["peer"].update(peerId="10.255.0.1")),
    (irb.TYPE5, lambda t: t["10.255.0.13:50001"][irb.APPROVED]["paths"][0][0]["nexthops"][0].update(ip="10.254.0.12")),
    (irb.TYPE5, lambda t: t.clear()),
    (irb.TYPE5, lambda t: t["10.255.0.13:50001"][irb.APPROVED]["paths"][0][0]["peer"].update(routerId="10.255.0.1")),
    (irb.FDB, lambda rows: rows[-1].update(flags=["extern_learn"])),
    (irb.FDB, lambda rows: rows.pop()),
    (irb.FDB, lambda rows: next(r for r in rows if r.get("dst") == "10.254.0.13").update(src_vni=50002)),
])
def test_overlay_loss_needs_two_ipv4_paths_and_intact_remote_routes(tmp_path, cmd, mutate):
    run = snapshot(tmp_path, "overlay-peer-down")
    mutate(run.responses["leaf1", cmd])
    rejected(run, "overlay-peer-down")


@pytest.mark.parametrize("node,cmd", [("border1", IPV4), ("leaf2", EVPN), ("spine1", IPV4), ("spine1", LINK)])
def test_spine_failure_includes_all_three_links(tmp_path, node, cmd):
    run = snapshot(tmp_path, "spine-down")
    run.responses[node, cmd] = snapshot(tmp_path, "active-uplink-down").responses[node, cmd]
    rejected(run, "spine-down")


@pytest.mark.parametrize("scenario", SILENT)
def test_carrier_loss_is_not_silent(tmp_path, scenario):
    rejected(snapshot(tmp_path, "active-uplink-down"), scenario)


def test_kernel_nexthop_group_must_resolve_to_the_same_survivors(tmp_path):
    run = snapshot(tmp_path, "overlay-peer-down")
    route = run.responses["leaf1", KERNEL][0]
    first, second = route.pop("nexthops")
    objects = [{"id": 32, "group": [{"id": 1}, {"id": 2}]}, {"id": 1, **first}, {"id": 2, **second}]
    run.responses["leaf1", ("ip", "-j", "nexthop", "show")] = objects
    check(run, "overlay-peer-down")
    objects.pop()
    rejected(run, "overlay-peer-down")


def test_repair_requires_both_reflectors(tmp_path):
    before = check(snapshot(tmp_path), "overlay-peer-down", phase="before")
    run = snapshot(tmp_path)
    run.responses["leaf1", irb.TYPE2] = snapshot(tmp_path, "overlay-peer-down").responses["leaf1", irb.TYPE2]
    expected, observed = measure(Session(run, 0), "overlay-peer-down", "spine1", "after", before)
    assert expected != observed
