import copy

import pytest

from scripts import mh_plan
from scripts.convergence import matches
from scripts.multihoming import Segment
from tests.unit.mh_samples import RECORDS, SCENARIOS, manifest
from scripts.verify import Session


@pytest.fixture(scope="module")
def fabric(tmp_path_factory):
    return manifest(tmp_path_factory.mktemp("mh"))


class Pilot(Session):
    def __init__(self, phase):
        self.phase = phase

    def exec(self, node, *args, timeout=10):
        words = args[2:] if args[0] == "vtysh" else args
        key = "-".join(words).replace(" ", "-")
        return RECORDS[f"{self.phase}/{node}/{key}"]


@pytest.mark.parametrize("phase", ["down1", "down2", "prefer2"])
def test_exact_change_and_fast_proof_goals(fabric, phase):
    s = Segment(fabric, SCENARIOS[phase])
    change = mh_plan.change(s)
    if phase == "prefer2":
        base = ("vtysh", "-c", "configure terminal", "-c", "interface bond0", "-c")
        assert change.node == "leaf1"
        assert change.apply == (*base, "evpn mh es-df-pref 50")
        assert change.restore == (*base, "evpn mh es-df-pref 500")
        goals = {"df"}
    else:
        assert change.node == "leaf" + phase[-1]
        assert change.apply == ("ip", "link", "set", "dev", "eth3", "down")
        assert change.restore == (*change.apply[:-1], "up")
        goals = {"carrier", "ead", "group"}
    checks = mh_plan.observations(s)
    assert checks.keys() == goals
    for read in checks.values():
        expect, seen = read(Pilot(phase))
        assert matches(expect, seen)
        before, unchanged = read(Pilot("steady"))
        assert before == expect and not matches(expect, unchanged)


def test_only_the_rendered_member_may_be_cut(fabric):
    m = copy.deepcopy(fabric)
    next(r for r in m["links"] if r["b"] == "hosta" and r["a"] == "leaf1")["a_if"] = "eth5"
    m["multihoming"]["attachments"]["leaf1"]["port"] = "eth5"
    assert mh_plan.change(Segment(m, "member1-down")).apply[-2] == "eth5"


@pytest.mark.parametrize("damage", [
    lambda m, mh: m.update(overlay="none"),
    lambda m, mh: m.update(lab="03-evpn-bridging"),
    lambda m, mh: m["nodes"]["leaf3"].update(role="host"),
    lambda m, mh: m["nodes"]["hosta"].update(role="leaf"),
    lambda m, mh: m["nodes"]["hosta"].update(ip=m["nodes"]["hostb"]["ip"]),
    lambda m, mh: mh.update(bond="br0"),
    lambda m, mh: mh.update(lower_preference=100),
    lambda m, mh: mh.update(lower_preference=False),
    lambda m, mh: mh.update(lower_preference="50"),
    lambda m, mh: mh["attachments"]["leaf1"].update(port="eth1"),
    lambda m, mh: mh["attachments"]["leaf1"].update(member="eth2"),
    lambda m, mh: mh["attachments"]["leaf2"].update(preference=500),
    lambda m, mh: mh["attachments"]["leaf2"].update(port="eth3 up"),
    lambda m, mh: m["links"].append(m["links"][-1]),
    lambda m, mh: m.update(links=[row for row in m["links"] if row["b"] != "hosta"]),
])
def test_refuse_a_wrong_target_before_observing_or_changing_anything(fabric, damage):
    m = copy.deepcopy(fabric)
    damage(m, m["multihoming"])
    with pytest.raises(ValueError):
        mh_plan.change(Segment(m, "member1-down"))


def test_a_baseline_has_no_action(fabric):
    with pytest.raises(ValueError):
        mh_plan.change(Segment(fabric))
