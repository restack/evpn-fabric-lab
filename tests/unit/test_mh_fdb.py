import copy

import pytest

from scripts import verify_mh_fdb as fdb
from scripts.convergence import matches
from scripts.multihoming import LEAVES, Segment
from tests.unit.mh_samples import SCENARIOS, manifest, sample

A, B = "02:00:00:00:10:11", "02:00:00:00:10:12"


@pytest.fixture(scope="module")
def fabric(tmp_path_factory):
    return manifest(tmp_path_factory.mktemp("mh"))


def inputs(phase="steady", leaf="leaf3"):
    return {
        "table": sample(phase, leaf, "show-evpn-mac-vni-10010-json"),
        "rows": sample(phase, leaf, "bridge--j--d-fdb-show"),
        "ports": sample(phase, leaf, "bridge--j--d-link-show"),
        "es": sample(phase, leaf, "show-evpn-es-detail-json"),
        "nh": sample(phase, leaf, "ip--j-nexthop-show"),
    }


@pytest.mark.parametrize("phase", SCENARIOS)
@pytest.mark.parametrize("leaf", LEAVES)
def test_zebra_and_kernel_join_at_the_same_mac(fabric, phase, leaf):
    s = Segment(fabric, SCENARIOS[phase])
    result = fdb.forwarding(s, leaf, **inputs(phase, leaf))
    assert matches(fdb.expected(s, leaf), result)
    if leaf == "leaf3":
        assert result["gateways"] == {
            "down1": ["10.254.0.12"], "down2": ["10.254.0.11"],
        }.get(phase, ["10.254.0.11", "10.254.0.12"])
    else:
        assert result["flood"] is (leaf == ("leaf2" if phase in ("down1", "prefer2") else "leaf1"))


def rejected(s, data, leaf="leaf3"):
    try:
        return not matches(fdb.expected(s, leaf), fdb.forwarding(s, leaf, **data))
    except (KeyError, ValueError):
        return True


def row(data, mac, kind):
    return next(r for r in data["rows"] if r["mac"] == mac and kind in r)


@pytest.mark.parametrize("pe, phase", [("leaf1", "down1"), ("leaf2", "down2")])
def test_native_failover_binding_tracks_the_peer_only_while_the_member_is_down(fabric, pe, phase):
    data = inputs(phase, pe)
    native = copy.deepcopy(fabric)
    native["multihoming"]["dataplane"] = "native"
    outage = Segment(native, SCENARIOS[phase])
    assert rejected(outage, data, pe)
    binding = {"ifname": "vx0", "mac": A, "src_vni": 10010, "nhid": data["es"][0]["nexthopGroup"],
               "flags": ["self", "extern_learn"], "state": "static"}
    data["rows"].append(binding)
    assert not rejected(outage, data, pe)
    assert rejected(Segment(fabric, SCENARIOS[phase]), data, pe)
    repaired = inputs("steady", pe)
    assert not rejected(Segment(native), repaired, pe)
    repaired["rows"].append(binding)
    assert rejected(Segment(native), repaired, pe)
    binding["nhid"] += 1
    assert rejected(outage, data, pe)
    binding["nhid"] -= 1
    data["es"][0]["vteps"][0]["vtep"] = "10.254.0.14"
    next(r for r in data["nh"] if "fdb" in r and "gateway" in r)["gateway"] = "10.254.0.14"
    assert rejected(outage, data, pe)


@pytest.mark.parametrize("mutate", [
    lambda d: d["table"].update(numMacs="2"),
    lambda d: d["table"]["macs"][A].update(isDuplicate=0),
    lambda d: d["table"]["macs"][B].update(isDuplicate=True),
    lambda d: d["table"]["macs"][A].update(remoteEs="wrong"),
    lambda d: d["table"]["macs"][A].update(remoteVtep="10.254.0.11"),
    lambda d: d["table"]["macs"][B].update(intf="eth1"),
    lambda d: d["rows"].remove(row(d, A, "nhid")),
    lambda d: d["rows"].remove(row(d, A, "vlan")),
    lambda d: d["rows"].append(dict(row(d, A, "nhid"), dst="10.254.0.11")),
    lambda d: row(d, A, "nhid").update(dst="10.254.0.11"),
    lambda d: row(d, A, "nhid").update(nhid=268435458),
    lambda d: row(d, A, "nhid").update(src_vni=10011),
    lambda d: row(d, A, "nhid").update(flags=[]),
    lambda d: row(d, A, "vlan").update(flags=[]),
    lambda d: row(d, A, "vlan").update(vlan=11),
    lambda d: row(d, B, "vlan").update(ifname="vx0"),
    lambda d: d["es"][0].update(nexthopGroup=1),
    lambda d: d["es"][0]["vteps"][0].update(nexthopId=268435459),
    lambda d: d["es"][0]["vteps"].pop(),
    lambda d: d["nh"][-1].pop("fdb"),
    lambda d: d["nh"][-2].pop("fdb"),
    lambda d: d["nh"][-2].update(flags=["dead"]),
    lambda d: d["nh"][-1].update(protocol="static"),
    lambda d: d["nh"][-1]["group"].pop(),
    lambda d: d["nh"][-1]["group"][1].update(id=268435458),
    lambda d: d["nh"][-1]["group"][0].update(weight=0),
    lambda d: d["nh"].append(d["nh"][-1]),
    lambda d: d["nh"][-2].update(gateway="10.254.0.99"),
])
def test_two_gateways_do_not_prove_an_installed_binding(fabric, mutate):
    d = inputs()
    mutate(d)
    assert rejected(Segment(fabric), d)


def test_ids_are_allocated_by_zebra(fabric):
    d = inputs()
    d["es"][0]["nexthopGroup"] = d["nh"][-1]["id"] = row(d, A, "nhid")["nhid"] = 37
    d["es"][0]["vteps"][0]["nexthopId"] = d["nh"][-3]["id"] = d["nh"][-1]["group"][0]["id"] = 39
    assert not rejected(Segment(fabric), d)


@pytest.mark.parametrize("mode", ["native", "linux-assist"])
@pytest.mark.parametrize(("flags", "state", "owner"), [
    (["self"], "static", "linux-assist"),
    (["extern_learn", "self"], "", "native"),
    (["self", "extern_learn"], "static", "native"),
    (["self"], "", None),
    (["self", "extern_learn"], "permanent", None),
    (["self", "extern_learn", "sticky"], "static", None),
])
def test_binding_ownership_matches_the_selected_dataplane(fabric, mode, flags, state, owner):
    data = inputs()
    m = copy.deepcopy(fabric)
    m["multihoming"]["dataplane"] = mode
    row(data, A, "nhid").update(flags=flags, state=state)
    assert rejected(Segment(m), data) is (mode != owner)


@pytest.mark.parametrize("mutate", [
    lambda d: row(d, B, "dst").update(dst="10.254.0.11"),
    lambda d: row(d, B, "dst").update(flags=["self"]),
    lambda d: row(d, A, "vlan").update(ifname="vx0"),
    lambda d: d["table"]["macs"][A].update(type="remote"),
    lambda d: d["table"]["macs"][B].update(remoteVtep="10.254.0.12"),
    *[lambda d, k=k: next(r for r in d["ports"] if r["ifname"] == "bond0").update({k: False})
      for k in ("bcast_flood", "mcast_flood", "flood")],
])
def test_bridge_must_use_the_elected_df_and_the_remote_vtep(fabric, mutate):
    d = inputs(leaf="leaf1")
    mutate(d)
    assert rejected(Segment(fabric), d, "leaf1")


def rule():
    head = {"protocol": "all", "pref": 6, "kind": "flower", "chain": 0}
    action = {
        "kind": "gact", "control_action": {"type": "drop"}, "stats": {"packets": 19, "drops": 19},
        "prob": {"random_type": "none", "val": 0},
    }
    return [head, {**head, "options": {
        "keys": {"enc_src_ip": "10.254.0.12", "enc_key_id": 10010}, "actions": [action],
    }}]


@pytest.mark.parametrize("mutate", [
    lambda rows, opt, action: rows.pop(),
    lambda rows, opt, action: rows.append(copy.deepcopy(rows[-1])),
    lambda rows, opt, action: rows[1].update(chain=True),
    lambda rows, opt, action: opt["keys"].update(enc_src_ip="10.254.0.14"),
    lambda rows, opt, action: opt["keys"].update(enc_key_id=10011),
    lambda rows, opt, action: opt["keys"].update(ip_proto="icmp"),
    lambda rows, opt, action: opt["actions"].append(action),
    lambda rows, opt, action: action["stats"].update(drops=18),
    lambda rows, opt, action: action["control_action"].update(type="pass"),
    lambda rows, opt, action: action["prob"].update(random_type="netrand", val=5),
])
def test_assisted_split_horizon_is_exact(fabric, mutate):
    rows = rule()
    s = Segment(fabric)
    assert fdb.split_horizon(s, "leaf1", rows) == "10.254.0.12"
    opt = rows[1]["options"]
    mutate(rows, opt, opt["actions"][0])
    with pytest.raises(ValueError):
        fdb.split_horizon(s, "leaf1", rows)
