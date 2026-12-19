import pytest

from scripts import verify_mh_lacp as lacp
from scripts.convergence import matches
from scripts.multihoming import Segment
from tests.unit.mh_samples import RECORDS, SCENARIOS, manifest, sample


@pytest.fixture(scope="module")
def fabric(tmp_path_factory):
    return manifest(tmp_path_factory.mktemp("mh"))


def inputs(phase="steady", node="hosta"):
    return sample(phase, node, "ip--j--d-link-show"), RECORDS[f"{phase}/{node}/cat-_proc_net_bonding_bond0"]


@pytest.mark.parametrize("node", ["leaf1", "leaf2"])
def test_native_bond_readiness_requires_the_kernel_settings(tmp_path, node):
    segment = Segment(manifest(tmp_path, dataplane="native"))
    links, status = inputs(node=node)
    config = next(row for row in links if row["ifname"] == "bond0")["linkinfo"]["info_data"]
    settings = {"min_links": 1, "lacp_strict": True}
    config.update(settings)
    assert matches(lacp.expected(segment, node), lacp.bond(segment, node, links, status))
    for key, value in settings.items():
        config[key] = not value if type(value) is bool else 0
        with pytest.raises(ValueError, match=key):
            lacp.bond(segment, node, links, status)
        del config[key]
        with pytest.raises((ValueError, KeyError), match=key):
            lacp.bond(segment, node, links, status)
        config[key] = value


@pytest.mark.parametrize("phase", SCENARIOS)
@pytest.mark.parametrize("node", ["hosta", "leaf1", "leaf2"])
def test_active_aggregator_and_peer_ids_on_both_ends(fabric, phase, node):
    s = Segment(fabric, SCENARIOS[phase])
    result = lacp.bond(s, node, *inputs(phase, node))
    assert matches(lacp.expected(s, node), result)
    if node == "hosta":
        active = [i for i in (1, 2) if phase != f"down{i}"]
        assert result["ports"] == len(active)
        assert result["partner"] == "02:00:00:00:06:aa"
        assert [i["partner_port"] for i in result["members"].values() if i["up"]] == active


def rejected(s, links, raw, node="hosta"):
    try:
        return not matches(lacp.expected(s, node), lacp.bond(s, node, links, raw))
    except (ValueError, KeyError):
        return True


@pytest.mark.parametrize("old,new", [
    ("802.3ad", "active-backup"), ("MII Status: up", "MII Status: down"),
    ("layer3+4", "layer2"), ("LACP rate: fast", "LACP rate: slow"),
    ("Number of ports: 2", "Number of ports: 1"), ("Aggregator ID: 1", "Aggregator ID: 2"),
    ("Partner Mac Address", "Not a Partner"), ("System MAC address", "another"),
    ("Partner Key: 15", "Partner Key: 14"), ("port key: 15", "port key: 14"),
    ("oper key: 15", "oper key: 14"), ("port state: 63", "port state: 55"),
    ("port number: 2", "port number: 1"), ("Slave Interface: eth2", "Slave Interface: eth1"),
    ("system mac address: 02:00:00:00:06:aa", "system mac address: 02:00:00:00:06:bb"),
])
def test_proc_and_pdu_changes_are_detected(fabric, old, new):
    links, raw = inputs()
    assert old in raw
    assert rejected(Segment(fabric), links, raw.replace(old, new, 1))


def test_partner_port_alone_is_duplicated(fabric):
    links, raw = inputs()
    start, _, end = raw.rpartition("port number: 2")
    assert rejected(Segment(fabric), links, start + "port number: 1" + end)


@pytest.mark.parametrize("mutate", [
    lambda rows, bond, port: rows.pop("eth2"),
    lambda rows, bond, port: rows["eth1"].update(master="other"),
    lambda rows, bond, port: rows["eth1"]["flags"].remove("LOWER_UP"),
    lambda rows, bond, port: rows["bond0"].update(address="02:00:00:00:06:aa"),
    lambda rows, bond, port: bond.update(mode="balance-rr"),
    lambda rows, bond, port: bond.update(ad_lacp_rate="slow"),
    lambda rows, bond, port: bond.update(miimon=False),
    lambda rows, bond, port: bond["ad_info"].update(num_ports=True),
    lambda rows, bond, port: bond["ad_info"].update(aggregator=True),
    lambda rows, bond, port: bond["ad_info"].update(partner_mac="other"),
    lambda rows, bond, port: port.update(ad_aggregator_id=2),
    lambda rows, bond, port: port.update(state="BACKUP"),
    lambda rows, bond, port: port.update(ad_actor_oper_port_state=31),
    lambda rows, bond, port: port.update(ad_partner_oper_port_state=55),
])
def test_netlink_corroborates_both_active_slaves(fabric, mutate):
    links, raw = inputs()
    rows = {r["ifname"]: r for r in links}
    mutate(rows, rows["bond0"]["linkinfo"]["info_data"], rows["eth1"]["linkinfo"]["info_slave_data"])
    assert rejected(Segment(fabric), list(rows.values()), raw)


def test_member_must_be_down_on_both_ends(fabric):
    s = Segment(fabric, "member2-down")
    for n in ("leaf2", "hosta"):
        assert rejected(s, *inputs("steady", n), node=n)
    links, raw = inputs("down2", "leaf2")
    next(r for r in links if r["ifname"] == "eth3")["flags"].append("UP")
    assert rejected(s, links, raw, "leaf2")
