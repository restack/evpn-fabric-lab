import copy
import tarfile
from collections import Counter

import pytest

from scripts import verify_mh_wire as wire
from scripts.multihoming import Segment
from tests.integration import lab05
from tests.unit.mh_samples import FIXTURES, manifest
from scripts import verify_mh, verify_mh_fdb as fdb, verify_mh_routes as routes


@pytest.fixture(scope="module")
def recorded(tmp_path_factory):
    root = tmp_path_factory.mktemp("native")
    with tarfile.open(FIXTURES / "native.tar.xz") as archive:
        archive.extractall(root, filter="data")
    [directory] = (root / "verify").iterdir()
    from tests.integration.convergence_states import read
    rows = read(directory / "checks.json")
    fabric = manifest(tmp_path_factory.mktemp("fabric"), dataplane="native")
    return root, directory, fabric, {(c["id"], c["node"]): c for c in rows}


def test_frr_election_passes_without_linux_forwarding_support(recorded):
    root, _, fabric, checks = recorded
    session = lab05.Replay(root, fabric, checks)
    result = verify_mh._check(session, "mh.control", Segment(fabric), routes)
    assert result["passed"]
    assert result["observed"]["leaf1"]["segment"]["df"] is True
    assert result["observed"]["leaf2"]["segment"]["df"] is False


def test_missing_remote_mac_group_binding_fails(recorded):
    root, _, fabric, checks = recorded
    session = lab05.Replay(root, fabric, checks)
    session.saved = lab05.files(root, checks["mh.forwarding", "leaf3"])
    with pytest.raises(ValueError, match="bridge MACs"):
        fdb.measure(session, Segment(fabric), "leaf3")
    assert "A nexthop fdb cannot be dynamic" in (FIXTURES / "native-zebra.log").read_text()


def test_non_df_linux_bond_still_floods(recorded):
    root, _, fabric, checks = recorded
    session = lab05.Replay(root, fabric, checks)
    session.saved = lab05.files(root, checks["mh.forwarding", "leaf2"])
    table = session.vtysh("leaf2", "show evpn mac vni 10010 json")
    rows = session.iproute_json("leaf2", "bridge", "-d", "fdb", "show")
    ports = session.iproute_json("leaf2", "bridge", "-d", "link", "show")
    seen = fdb.forwarding(Segment(fabric), "leaf2", table, rows, ports=ports)
    assert not session.saved
    assert seen["flood"] is True
    assert fdb.expected(Segment(fabric), "leaf2")["flood"] is False


def test_native_captures_show_both_duplicate_delivery_and_reflection(recorded):
    _, directory, fabric, _ = recorded
    s = Segment(copy.deepcopy(fabric))
    folder = directory / "hosta/mh.wire"
    rows = wire.packets(s, folder)
    remote = Counter(p["icmp_seq"] for tap, p in rows
                     if tap == ("hosta", "bond0") and p.get("icmp_id") == wire.FROM_B)
    assert remote == {1: 2, 2: 2, 3: 2}
    originated = Counter((p["icmp_id"], p["icmp_seq"]) for tap, p in rows
                         if tap == ("hosta", "bond0") and p.get("icmp_id") in wire.FROM_A)
    assert len(originated) == 12 and set(originated.values()) == {2}
    with pytest.raises(ValueError):
        wire.judge(s, rows)
    with pytest.raises(ValueError):
        wire.replay(s, folder)


def test_real_mac_proxy_advertisement_from_the_second_cold_deployment(tmp_path):
    from tests.integration.convergence_states import read

    s = Segment(manifest(tmp_path))
    table = read(FIXTURES / "proxy-route.json")
    assert routes.routes(s, "leaf1", table) == routes.expected_routes(s)

