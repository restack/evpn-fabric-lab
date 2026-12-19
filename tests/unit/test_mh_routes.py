import copy

import pytest

from scripts import verify_mh_routes as routes
from scripts.convergence import matches
from scripts.multihoming import Segment
from tests.unit.mh_samples import SCENARIOS, manifest, sample

LEAVES = ["leaf1", "leaf2", "leaf3"]
ROUTES = "show-bgp-l2vpn-evpn-route-detail-json"
BGP = "show-bgp-l2vpn-evpn-es-detail-json"
ZEBRA = "show-evpn-es-detail-json"
ES_RD = "10.255.0.11:3"
EVI_RD = "10.255.0.11:10010"
ESI = "03:02:00:00:00:06:aa:00:00:0a"


@pytest.fixture(scope="module")
def fabric(tmp_path_factory):
    return manifest(tmp_path_factory.mktemp("mh"))


@pytest.mark.parametrize("phase", SCENARIOS)
@pytest.mark.parametrize("leaf", LEAVES)
def test_pilot_routes_and_segment_state(fabric, phase, leaf):
    segment = Segment(fabric, SCENARIOS[phase])
    seen = routes.routes(segment, leaf, sample(phase, leaf, ROUTES))
    assert matches(routes.expected_routes(segment), seen)
    assert seen["ead_per_es"] == {
        "down1": ["10.254.0.12"], "down2": ["10.254.0.11"],
    }.get(phase, ["10.254.0.11", "10.254.0.12"])
    assert seen["ead_per_evi"] == ["10.254.0.11", "10.254.0.12"]
    assert sorted(seen["esr"]) == seen["ead_per_es"]
    assert seen["macs"]["02:00:00:00:10:11"] == seen["ead_per_evi"]
    es = routes.ethernet_segment(leaf, sample(phase, leaf, BGP), sample(phase, leaf, ZEBRA))
    assert matches(routes.expected_segment(segment, leaf), es)
    assert es["df"] is (leaf == ("leaf2" if phase in ("down1", "prefer2") else "leaf1"))
    assert es["active"] == sorted(set(seen["ead_per_es"]) - {fabric["nodes"][leaf]["vtep"]})


@pytest.mark.parametrize("phase", SCENARIOS)
def test_no_other_phase_replays_as_this_one(fabric, phase):
    segment = Segment(fabric, SCENARIOS[phase])
    for other in SCENARIOS.keys() - {phase}:
        assert rejected(segment, "leaf3", sample(other, "leaf3", ROUTES))


def rejected(segment, leaf, table):
    try:
        return not matches(routes.expected_routes(segment), routes.routes(segment, leaf, table))
    except ValueError:
        return True


def prefix(table, rd=ES_RD, kind=1):
    return next(val for key, val in table[rd].items() if key.startswith(f"[{kind}]"))


def path(table, rd=ES_RD, kind=1):
    return prefix(table, rd, kind)["paths"][0][0]


@pytest.mark.parametrize("mutate", [
    lambda t: t.update(numPrefix=True), lambda t: t.update(numPaths="22"),
    lambda t: t.pop("numPrefix"), lambda t: t.pop("numPaths"),
    lambda t: t[ES_RD].update(numRoutes=False), lambda t: t[ES_RD].update(rd=EVI_RD),
    lambda t: t.update({"10.255.0.14:3": t.pop(ES_RD)}),
    lambda t: prefix(t).update(prefix=""), lambda t: prefix(t).update(routeType=True),
    lambda t: prefix(t).update(rd=EVI_RD), lambda t: prefix(t).update(pathCount=1),
    lambda t: prefix(t).update(flags={"bestPathExists": 1}),
    lambda t: prefix(t)["paths"][1].append(copy.deepcopy(path(t))),
    lambda t: prefix(t)["paths"].__setitem__(1, copy.deepcopy(prefix(t)["paths"][0])),
    lambda t: path(t).update(valid=1), lambda t: path(t).update(removed=True), lambda t: path(t).update(stale=True),
    lambda t: path(t).update(vni="10010"), lambda t: path(t).update(originatorId="10.255.0.12"),
    lambda t: path(t).update(locPrf=0), lambda t: path(t).update(clusterList={"list": []}),
    lambda t: path(t)["peer"].update(peerId="10.255.0.2"),
    lambda t: path(t)["nexthops"][0].update(ip="10.254.0.12"),
    lambda t: path(t)["nexthops"][0].update(used=False), lambda t: path(t)["nexthops"][0].update(accessible=False),
    lambda t: path(t)["bestpath"].update(overall=1),
    lambda t: path(t)["extendedCommunity"].update(string="RT:65530:10010 ET:8"),
    lambda t: path(t)["extendedCommunity"].update(string="RT:65530:10010 ET:8 ESI-label-Rt:SA"),
    lambda t: path(t, kind=4)["extendedCommunity"].update(string="ET:8 ES-Import-Rt:00:00 DF: (alg: 2, pref: 500)"),
    lambda t: path(t, kind=4)["extendedCommunity"].update(string="ET:8 ES-Import-Rt:02:00:00:00:06:aa DF: (alg: 0, pref: 500)"),
    lambda t: path(t, EVI_RD).update(vni="10011"),
    lambda t: path(t, EVI_RD)["extendedCommunity"].update(string="RT:65530:10011 ET:8"),
    lambda t: path(t, EVI_RD, 2).pop("esi"),
    lambda t: path(t, EVI_RD, 3)["pmsi"].update(label=10011),
    lambda t: path(t, EVI_RD, 3)["pmsi"].update(id="10.254.0.14"),
    lambda t: path(t, EVI_RD, 3)["extendedCommunity"].update(string="RT:65530:10010"),
])
def test_inconsistent_or_incomplete_evpn_path(fabric, mutate):
    table = sample("steady", "leaf3", ROUTES)
    mutate(table)
    assert rejected(Segment(fabric), "leaf3", table)


@pytest.mark.parametrize("field,value", [
    ("esi", "00:00"), ("localEsDfPreference", True), ("originator_ip", "10.254.0.12"),
    ("vniCount", True), ("remoteVniCount", 0), ("inconsistentVniVtepCount", False),
    ("vteps", []), ("type", ["local"]), ("flags", ["up"]),
])
def test_bgp_must_confirm_esi_and_active_peers(fabric, field, value):
    bgp = sample("steady", "leaf1", BGP)
    bgp[0][field] = value
    seg = Segment(fabric)
    actual = routes.ethernet_segment("leaf1", bgp, sample("steady", "leaf1", ZEBRA))
    assert not matches(routes.expected_segment(seg, "leaf1"), actual)


@pytest.mark.parametrize("mutate", [
    lambda es: es.update(esi="other"), lambda es: es.update(accessPort="eth3"),
    lambda es: es.update(dfPreference=50), lambda es: es["flags"].append("nonDF"),
    lambda es: es["flags"].remove("df"), lambda es: es["flags"].remove("operUp"),
    lambda es: es["vteps"][0].update(dfAlgorithm="default"),
    lambda es: es["vteps"][0].update(dfPreference=500),
])
def test_zebra_must_agree_with_the_election(fabric, mutate):
    zebra = sample("steady", "leaf1", ZEBRA)
    mutate(zebra[0])
    seg = Segment(fabric)
    actual = routes.ethernet_segment("leaf1", sample("steady", "leaf1", BGP), zebra)
    assert not matches(routes.expected_segment(seg, "leaf1"), actual)


@pytest.mark.parametrize("phase", SCENARIOS)
def test_local_fragment_and_remote_routes_share_an_rd(fabric, phase):
    seg = Segment(fabric, SCENARIOS[phase])
    tables = {n: sample(phase, n, ROUTES) for n in LEAVES}
    bgp = {n: sample(phase, n, BGP) for n in LEAVES}
    zebra = {n: sample(phase, n, ZEBRA) for n in LEAVES}
    assert matches(routes.expected(seg), routes.control(seg, tables, bgp, zebra))
    bgp["leaf1"][0]["fragments"][0]["rd"] = EVI_RD
    with pytest.raises(ValueError, match="fragment"):
        routes.control(seg, tables, bgp, zebra)


def test_one_observer_cannot_rename_both_routes(fabric):
    tables = {n: sample("steady", n, ROUTES) for n in LEAVES}
    bgp = {n: sample("steady", n, BGP) for n in LEAVES}
    zebra = {n: sample("steady", n, ZEBRA) for n in LEAVES}
    entry = tables["leaf3"].pop(ES_RD)
    other_rd = "10.255.0.11:4"
    tables["leaf3"][other_rd] = entry
    entry["rd"] = other_rd
    for key, row in entry.items():
        if key.startswith("["):
            row["rd"] = other_rd
    with pytest.raises(ValueError, match="RD"):
        routes.control(Segment(fabric), tables, bgp, zebra)


@pytest.mark.parametrize("rd", ["10.255.0.11:10010", "10.255.0.12:10010", "10.255.0.14:10010"])
def test_proxy_community_only_on_multihomed_mac_routes(fabric, rd):
    table = sample("steady", "leaf3", ROUTES)
    for group in prefix(table, rd, 2)["paths"]:
        group[0]["extendedCommunity"]["string"] += " ND:Proxy"
    segment = Segment(fabric)
    if rd.startswith("10.255.0.14:"):
        assert rejected(segment, "leaf3", table)
    else:
        assert matches(routes.expected_routes(segment), routes.routes(segment, "leaf3", table))


@pytest.mark.parametrize("leaf", LEAVES)
def test_shared_mac_needs_a_non_proxy_origin(fabric, leaf):
    table = sample("steady", leaf, ROUTES)
    for rd in ("10.255.0.11:10010", "10.255.0.12:10010"):
        for group in prefix(table, rd, 2)["paths"]:
            group[0]["extendedCommunity"]["string"] += " ND:Proxy"
    assert rejected(Segment(fabric), leaf, table)


def test_reflectors_must_agree_whether_an_origin_is_a_proxy(fabric):
    table = sample("steady", "leaf3", ROUTES)
    path(table, EVI_RD, 2)["extendedCommunity"]["string"] += " ND:Proxy"
    assert rejected(Segment(fabric), "leaf3", table)
