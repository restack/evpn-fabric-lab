import json
import tarfile

import pytest

from scripts import verify_mh_fdb as fdb
from scripts.multihoming import Segment
from tests.unit.mh_samples import FIXTURES, manifest


@pytest.fixture(scope="module")
def fabric(tmp_path_factory):
    return manifest(tmp_path_factory.mktemp("native"), dataplane="native")


@pytest.fixture(scope="module")
def recorded():
    with tarfile.open(FIXTURES / "zebra-report.tar.xz") as archive:
        return {name: archive.extractfile(name).read() for name in archive.getnames()
                if "/leaf1/mh.forwarding/tc-" in name}


@pytest.fixture
def filters(recorded):
    return {hook: json.loads(recorded[next(path for path in recorded if path.endswith(f"-{hook}.json"))])
            for hook in ("ingress", "egress")}


def test_only_the_survivor_removes_its_filters(fabric, filters):
    healthy = Segment(fabric)
    down = Segment(fabric, "member1-down")
    fdb.native_filters(healthy, "leaf1", **filters)
    fdb.native_filters(down, "leaf1", **filters)
    fdb.native_filters(down, "leaf2", [], [])
    with pytest.raises(ValueError):
        fdb.native_filters(healthy, "leaf2", [], [])
    with pytest.raises(ValueError):
        fdb.native_filters(down, "leaf2", **filters)
    with pytest.raises(ValueError):
        fdb.native_filters(down, "leaf2", [], filters["egress"])


@pytest.mark.parametrize("mutate", [
    lambda mark, known, drop: mark["keys"].update(enc_src_ip="10.254.0.14"),
    lambda mark, known, drop: mark["keys"].update(enc_key_id=10011),
    lambda mark, known, drop: mark["keys"].update(ip_proto="udp"),
    lambda mark, known, drop: mark["actions"][0].update(mark=1),
    lambda mark, known, drop: mark["actions"][0].update(mask="ffffffff"),
    lambda mark, known, drop: mark["actions"][0]["control_action"].update(type="drop"),
    lambda mark, known, drop: known.update(indev="eth1"),
    lambda mark, known, drop: known["keys"].update(dst_mac="00:00:00:00:00:00"),
    lambda mark, known, drop: known["keys"].update(l2_miss=False),
    lambda mark, known, drop: known["keys"].update(l2_miss=1),
    lambda mark, known, drop: known["actions"][0]["control_action"].update(type="drop"),
    lambda mark, known, drop: drop.update(indev="eth2"),
    lambda mark, known, drop: drop["fw"].update(mark="0x80000000"),
    lambda mark, known, drop: drop["fw"].update(mask="0xffffffff"),
    lambda mark, known, drop: drop["actions"].append(dict(drop["actions"][0])),
    lambda mark, known, drop: drop["actions"][0]["prob"].update(val=1),
    lambda mark, known, drop: drop["actions"][0]["stats"].update(drops=-1),
])
def test_selective_peer_policy(fabric, filters, mutate):
    ingress, egress = filters["ingress"], filters["egress"]
    mutate(ingress[1]["options"], egress[1]["options"], egress[3]["options"])
    with pytest.raises(ValueError):
        fdb.native_filters(Segment(fabric), "leaf1", **filters)


def test_extra_missing_or_reordered_rules_are_rejected(fabric, filters):
    mark, egress = filters["ingress"], filters["egress"]
    for incoming, outgoing in ((mark, egress[2:]), (mark, egress[2:] + egress[:2]), (mark * 2, egress)):
        with pytest.raises(ValueError):
            fdb.native_filters(Segment(fabric), "leaf1", incoming, outgoing)
