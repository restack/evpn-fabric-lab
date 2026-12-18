import copy
import json

import pytest

from scripts import convergence_routing as routing
from scripts import render
from scripts.verify import Session
from tests.unit import test_convergence_routes as routes
from tests.unit import test_verify_ce as ce
from tests.unit import test_verify_irb_routes as irb
from tests.unit.test_convergence_fabric import EVPN, IPV4, LINK, snapshot
from tests.unit.test_verify_tenants_routes import command

route_pilot = routes.pilot
VTEP, RT, CE = "vtep-down", "l3rt-mismatch", "type5-withdraw"
VNI = command("show bgp l2vpn evpn vni json")
HOST = "192.168.20.12/32"
REMOTE = "10.254.0.12"


@pytest.fixture
def run(route_pilot, tmp_path):
    run = route_pilot
    run.manifest = render.render("07-failure-convergence", "plan", tmp_path)
    replies = run.responses
    for key, value in snapshot(tmp_path).responses.items():
        if key[1] in (IPV4, EVPN, LINK):
            replies[key] = value
    for spine in ("spine1", "spine2"):
        replies[spine, irb.FDB] = []
        routes.layer2(run.manifest, replies, spine)
    for node, anchor in (("leaf1", "10.254.0.13"), ("border1", "10.254.0.11")):
        hops = [{"gateway": row["a_ip"], "dev": row["b_if"]} for row in run.manifest["links"] if row["b"] == node]
        replies[node, ("ip", "-j", "route", "show")] = [
            {"dst": ip, "protocol": "bgp", "nexthops": hops} for ip in (REMOTE, anchor)
        ]
        replies[node, command(ce.CE_TABLE)] = irb.recount({"routes": {
            ip + "/32": [{"peerId": hop["gateway"], "valid": True} for hop in hops] for ip in (REMOTE, anchor)
        }})
    replies["leaf1", VNI] = {
        str(vni): {"type": "L3", "importRTs": [f"65530:{vni}"], "exportRTs": [f"65530:{vni}"],
                   "rd": f"10.255.0.11:{vni}", "rmac": "02:00:00:00:04:01"} for vni in (50001, 50002)
    }
    replies["leaf1", command("show vrf vni json")] = {"vrfs": [
        {"vrf": "tenant-a", "vni": 50001, "state": "Up", "sviIntf": "vlan4001", "vxlanIntf": "vx0"},
        {"vrf": "tenant-b", "vni": 50002, "state": "Up", "sviIntf": "vlan4002", "vxlanIntf": "vx0"},
    ]}
    handoff(replies, ce.PILOT_B)
    return run


def handoff(replies, recorded):
    for (node, cmd), raw in recorded.items():
        if cmd in (ce.CE_TABLE, ce.CE_SUMMARY, ce.BORDER_SUMMARY, ce.RECEIVED, ce.TO_BORDER, ce.CE_KERNEL):
            replies[node, ce.argv(cmd)] = json.loads(raw)
    replies["ce1", ("ip", "-j", "route", "show")] = [
        row for row in replies["ce1", ce.argv(ce.CE_KERNEL)] if row.get("table") != "local" and ":" not in row["dst"]
    ]


def forget(replies, node, prefix, vrf="tenant-a"):
    table = replies[node, command(f"show bgp vrf {vrf} ipv4 unicast json")]
    del table["routes"][prefix]
    irb.recount(table)
    del replies[node, command(f"show ip route vrf {vrf} json")][prefix]
    kernel = replies[node, (*irb.KERNEL[:-1], vrf)]
    kernel[:] = [row for row in kernel if row["dst"] != prefix.removesuffix("/32")]


def isolate(replies):
    for spine in ("spine1", "spine2"):
        for cmd, addr in ((EVPN, "10.255.0.12"), (IPV4, "10.0.0.5" if spine == "spine1" else "10.0.0.7")):
            replies[spine, cmd]["peers"][addr]["state"] = "Active"
            for peer in replies["leaf2", cmd]["peers"].values():
                peer["state"] = "Active"
        replies[spine, LINK][1].update(flags=[], operstate="DOWN")
    for node in ("leaf1", "border1", "spine1", "spine2"):
        for cmd in (irb.TYPE2, routes.TYPE3):
            table = replies[node, cmd]
            for rd in list(table):
                if rd.startswith("10.255.0.12:"):
                    for prefix, row in table.pop(rd).items():
                        if prefix.startswith("["):
                            table["numPrefix"] -= 1
                            table["numPaths"] -= len(row["paths"])
    for node in ("leaf1", "border1"):
        forget(replies, node, HOST)
        table = replies[node, command(ce.CE_TABLE)]
        del table["routes"][REMOTE + "/32"]
        irb.recount(table)
        replies[node, ("ip", "-j", "route", "show")].pop(0)
        replies[node, irb.FDB] = [row for row in replies[node, irb.FDB] if row.get("dst") != REMOTE
                                  and row["mac"] not in ("02:00:00:00:04:02", "02:00:00:00:07:12")]
    forget(replies, "leaf1", HOST, "tenant-b")


def inject(replies, scenario):
    if scenario == VTEP:
        isolate(replies)
    elif scenario == RT:
        replies["leaf1", VNI]["50001"]["importRTs"] = ["65530:50011"]
        for prefix in (HOST, ce.APPROVED):
            forget(replies, "leaf1", prefix)
        fdb = replies["leaf1", irb.FDB]
        fdb[:] = [r for r in fdb if r.get("src_vni") != 50001 and r.get("vlan") != 4001]
    else:
        handoff(replies, ce.WITHDRAWN)
        for node in (*routes.LEAVES, "spine1", "spine2"):
            replies[node, irb.TYPE5] = {"numPrefix": 0, "numPaths": 0}
        for node in routes.LEAVES:
            forget(replies, node, ce.APPROVED)
            if node != "border1":
                fdb = replies[node, irb.FDB]
                fdb[:] = [r for r in fdb if r["mac"] != "02:00:00:00:04:03"]


def check(run, scenario, phase="during", before=None, passed=True):
    expected, observed = routing.measure(Session(run, 0), scenario, "spine2", phase, before)
    assert (json.dumps(expected, sort_keys=True) == json.dumps(observed, sort_keys=True)) is passed
    return observed


@pytest.mark.parametrize("scenario", [VTEP, RT, CE])
def test_fault_must_take_effect_then_recover(run, scenario):
    before = check(run, scenario, "before")
    check(run, scenario, passed=False)
    restored = copy.deepcopy(run.responses)
    inject(run.responses, scenario)
    assert check(run, scenario, "during", before) != before
    check(run, scenario, "after", before, passed=False)
    run.responses = restored
    assert check(run, scenario, "after", before) == before


@pytest.mark.parametrize("scenario,node,cmd", [
    (VTEP, "spine2", EVPN), (VTEP, "leaf1", irb.TYPE2), (VTEP, "border1", routes.TYPE3),
    (VTEP, "leaf1", ("ip", "-j", "route", "show")), (VTEP, "border1", irb.FDB),
    (VTEP, "leaf1", (*irb.KERNEL[:-1], "tenant-b")),
    (RT, "leaf1", VNI), (RT, "leaf1", irb.BGP_VRF), (RT, "leaf1", irb.FIB), (RT, "leaf1", irb.KERNEL),
    (CE, "ce1", command(ce.CE_TABLE)), (CE, "border1", command(ce.RECEIVED)),
    (CE, "ce1", command(ce.TO_BORDER)), (CE, "spine2", irb.TYPE5), (CE, "border1", irb.FIB),
    (CE, "leaf2", irb.KERNEL),
])
def test_one_stale_layer_invalidates_withdrawal(run, scenario, node, cmd):
    stale = copy.deepcopy(run.responses[node, cmd])
    inject(run.responses, scenario)
    run.responses[node, cmd] = stale
    check(run, scenario, passed=False)


def test_global_path_and_second_tenant_provenance_are_independent(run):
    inject(run.responses, RT)
    paths = run.responses["leaf1", irb.TYPE2]["10.255.0.12:10020"][irb.HOSTB]["paths"]
    paths[1][0]["valid"] = False
    check(run, RT, passed=False)
    paths[1][0]["valid"] = True
    cmd = command(f"show bgp vrf tenant-b ipv4 unicast {HOST} json")
    run.responses["leaf1", cmd]["paths"][1]["importedFrom"] = "10.255.0.12:10020"
    check(run, RT, passed=False)


@pytest.mark.parametrize("scenario", [VTEP, RT])
def test_an_empty_tenant_table_still_requires_the_vrf(run, scenario):
    inject(run.responses, scenario)
    run.responses["leaf1", command("show vrf vni json")]["vrfs"][0]["state"] = "Down"
    check(run, scenario, passed=False)


def test_hostf_withdrawal_includes_master_entry_and_mac_only_route(run):
    replies = run.responses
    rd = "10.255.0.12:10210"
    route = replies["leaf1", irb.TYPE2][rd]
    master = next(r for r in replies["leaf1", irb.FDB] if r["mac"] == "02:00:00:00:07:12" and "vlan" in r)
    inject(replies, VTEP)
    replies["leaf1", irb.FDB].append(master)
    check(run, VTEP, passed=False)
    replies["leaf1", irb.FDB].pop()
    table = replies["leaf1", irb.TYPE2]
    table[rd] = route
    table["numPrefix"] += 1
    table["numPaths"] += 2
    check(run, VTEP, passed=False)


def test_missing_fdb_is_not_a_withdrawal(run):
    inject(run.responses, VTEP)
    run.responses["leaf1", irb.FDB] = []
    check(run, VTEP, passed=False)


def test_ce_return_and_rejected_offer_must_survive(run):
    inject(run.responses, CE)
    run.responses["ce1", command(ce.CE_SUMMARY)]["peers"]["10.1.0.0"]["state"] = "Active"
    check(run, CE, passed=False)
    run.responses["ce1", command(ce.CE_SUMMARY)]["peers"]["10.1.0.0"]["state"] = "Established"
    del run.responses["ce1", command(ce.CE_TABLE)]["routes"][ce.RETURN]
    check(run, CE, passed=False)


def test_only_cut_remote_spine_ports_and_restore_in_reverse(run):
    m = run.manifest
    next(row for row in m["links"] if row["a"] == "spine2" and row["b"] == "leaf2")["a_if"] = "eth7"
    actions = routing.actions(m, VTEP, "spine2")
    assert [(a.node, " ".join(a.apply)) for a in actions] == [
        ("spine1", "ip link set dev eth2 down"), ("spine2", "ip link set dev eth7 down")]
    assert [" ".join(a.restore) for a in reversed(actions)] == ["ip link set dev eth7 up", "ip link set dev eth2 up"]


def test_import_swap_and_ce_withdrawal_have_scoped_inverses(run):
    add, remove = routing.actions(run.manifest, RT, "spine1")
    assert add.node == remove.node == "leaf1"
    assert add.apply[:-1] == remove.apply[:-1] == (
        "vtysh", "-c", "configure terminal", "-c", "router bgp 65101 vrf tenant-a", "-c",
        "address-family l2vpn evpn", "-c")
    assert [a.apply[-1] for a in (add, remove)] == ["route-target import 65530:50011", "no route-target import 65530:50001"]
    assert [a.restore[-1] for a in (remove, add)] == ["route-target import 65530:50001", "no route-target import 65530:50011"]
    withdraw, = routing.actions(run.manifest, CE, "spine1")
    assert withdraw.node == "ce1"
    assert withdraw.apply == ("vtysh", "-c", "configure terminal", "-c", "router bgp 65201", "-c",
                              "address-family ipv4 unicast", "-c", "no network 203.0.113.0/24")
    assert withdraw.restore == (*withdraw.apply[:-1], "network 203.0.113.0/24")


@pytest.mark.parametrize("scenario", [VTEP, RT, CE])
def test_refuse_ambiguous_or_unsafe_inventory(run, scenario):
    m = run.manifest
    if scenario == VTEP:
        m["links"][2]["a_if"] = m["links"][0]["a_if"]
    elif scenario == RT:
        m["convergence"]["bad_rt"] = "65530:50002"
    else:
        m["nodes"]["ce1"]["asn"] = "65201\nshutdown"
    with pytest.raises(ValueError):
        routing.actions(m, scenario, "spine1")
