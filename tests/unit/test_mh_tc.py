import json
import tarfile

import pytest

from scripts import verify_mh_fdb as fdb
from scripts.multihoming import Segment
from tests.integration import lab06
from tests.unit.mh_samples import FIXTURES, manifest


@pytest.mark.parametrize("node,queue,hold", [
    ("spine2", "process_queue (null)", 50),
    ("leaf3", "process_queue (null)", 50),
    ("leaf1", "route_node processing", 10),
    ("leaf2", "route_node processing", None),
])
def test_router_queue_holds_are_observed_on_the_running_daemons(tmp_path, fabric, node, queue, hold):
    from scripts.lab import multihoming_state

    for name, spec in fabric["nodes"].items():
        commands = dict(multihoming_state(fabric, name))
        if spec["role"] == "host":
            assert "work-queues.txt" not in commands
            continue
        assert commands["work-queues.txt"] == ("vtysh", "-c", "show work-queues")
        (tmp_path / name).mkdir()
        zebra = 0 if name in fabric["multihoming"]["attachments"] else 10
        (tmp_path / name / "work-queues.txt").write_text(
            f"Work queue statistics for zebra:\n  0  {zebra}  16 0 27 4 61 3 route_node processing\n"
            "Work queue statistics for bgpd:\n  0  50  0 0 0 1 0 0 label callbacks\n"
            "  0   0  28 0 5 5 58 2 process_queue (null)\n"
        )
    lab06.check_queues(tmp_path, fabric)
    file = tmp_path / node / "work-queues.txt"
    lines = []
    for line in file.read_text().splitlines():
        if not line.endswith(queue):
            lines.append(line)
        elif hold is not None:
            lines.append(f"  0 {hold}  28 0 5 5 58 2 {queue}")
    file.write_text("\n".join(lines))
    with pytest.raises(AssertionError, match=node):
        lab06.check_queues(tmp_path, fabric)


@pytest.mark.parametrize("label", ["EVPN MAC updates", "Bridge port updates", "EVPN MAC errors", "Bridge port errors"])
def test_native_collection_detects_a_missing_update_or_kernel_error(tmp_path, label):
    for leaf in ("leaf1", "leaf2", "leaf3"):
        (tmp_path / leaf).mkdir()
        (tmp_path / leaf / "zebra-dplane.txt").write_text(
            "EVPN MAC updates:  3\nEVPN MAC errors: 0\n"
            f"Bridge port updates: {0 if leaf == 'leaf3' else 5}\nBridge port errors: 0\n"
        )
    lab06.check_updates(tmp_path)
    file = tmp_path / "leaf2/zebra-dplane.txt"
    rows = file.read_text().splitlines()
    value = 0 if label.endswith("updates") else 1
    file.write_text("\n".join(f"{label}: {value}" if row.startswith(label) else row for row in rows))
    with pytest.raises(AssertionError, match="leaf2"):
        lab06.check_updates(tmp_path)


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
