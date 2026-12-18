import json
import shutil
import tarfile

import pytest

from tests.integration import lab06
from tests.unit.mh_samples import FIXTURES, manifest


@pytest.fixture(scope="module")
def trials(tmp_path_factory):
    source = tmp_path_factory.mktemp("measured")
    with tarfile.open(FIXTURES / "trials.tar.xz") as archive:
        archive.extractall(source, filter="data")
    return source


@pytest.fixture(scope="module")
def fabric(tmp_path_factory):
    return manifest(tmp_path_factory.mktemp("fabric"))


def read(path):
    return json.loads(path.read_bytes())


def save(path, obj):
    path.write_text(json.dumps(obj))


def baseline(root):
    [base] = (root / "verify").iterdir()
    return base, {"phase": "pre", "passed": True, "checks": read(base / "checks.json")}


def test_recorded_verification_replays_every_check(trials, fabric):
    _, event = baseline(trials)
    assert len(event["checks"]) == 87
    lab06.check_verify(trials, fabric, event)


@pytest.mark.parametrize("damage", [
    "member", "omitted", "duplicated", "wrong peer", "attempt", "foreign evidence",
    "ES", "actor", "DF", "broadcast", "capture", "counters", "next hop",
])
def test_verification_rejects_changed_records(tmp_path, trials, fabric, damage):
    shutil.copytree(trials / "verify", tmp_path / "verify")
    base, event = baseline(tmp_path)
    rows = event["checks"]
    wire = base / "hosta/mh.wire"
    if damage == "member":
        rows[-1]["observed"]["udp_by_member"] = {"eth2": 40}
    elif damage == "omitted":
        rows.pop(3)
    elif damage == "duplicated":
        rows.append(rows[0])
    elif damage == "wrong peer":
        rows[0]["node"] = "leaf2"
    elif damage == "attempt":
        rows[-1]["attempts"] = 2
    elif damage == "foreign evidence":
        other = base.with_name("foreign")
        source = tmp_path / rows[0]["evidence"]
        other = other / source.relative_to(base)
        other.parent.mkdir(parents=True)
        shutil.copyfile(source, other)
        rows[0]["evidence"] = str(other.relative_to(tmp_path))
    elif damage == "ES":
        save(base / "leaf1/mh.control/show-evpn-es-detail-json.json", [])
    elif damage == "actor":
        [bond] = (base / "hosta/mh.lacp").glob("*.txt")
        bond.write_text("")
    elif damage == "DF":
        rows[-1]["observed"]["df_member"] = "eth2"
    elif damage == "broadcast":
        (wire / "ping-1104.log").write_text("")
    elif damage == "capture":
        shutil.copyfile(wire / "hosta-eth1.pcap", wire / "hosta-eth2.pcap")
    elif damage == "counters":
        save(wire / "captures.json", {})
    else:
        save(base / "leaf3/mh.forwarding/ip-j-nexthop-show.json", [])
    save(base / "checks.json", rows)
    with pytest.raises((AssertionError, KeyError, ValueError)):
        lab06.check_verify(tmp_path, fabric, event)
