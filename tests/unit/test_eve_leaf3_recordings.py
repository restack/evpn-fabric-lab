import json
import re
from pathlib import Path

import pytest

from scripts import eve_plan
from scripts.runtime import Run
from scripts.verify import Session
from scripts.verify_capture import decode_wire, frames
from scripts.verify_l2 import _hosts, _type2, _type3
from scripts.verify_overlay import ZERO_MAC, _fdb, _reflected
from scripts.verify_underlay import nodes

LEAF3 = Path(__file__).resolve().parents[1] / "fixtures" / "eve" / "leaf3"
REMOTES = {"before": ["leaf2"], "joined": ["leaf2", "leaf3"], "left": ["leaf2"]}


def dumps(phase):
    return [json.loads((LEAF3 / phase / f"leaf1.{name}.json").read_text()) for name in ("evpn-routes", "fdb")]


def judge(tmp_path, phase, routes, fdb):
    (tmp_path / "manifest.json").write_text(eve_plan.plan("03-evpn-l2", "leaf3")["manifest.json"])
    run = Run(tmp_path)
    run.exec = lambda node, *argv, timeout: json.dumps(routes)
    session = Session(run, 0)
    manifest, remotes = session.manifest, REMOTES[phase]
    leaves = nodes(manifest, "leaf")
    expected = sorted(
        [[manifest["nodes"][leaf]["rd"], _type3(manifest, leaf)] for leaf in ["leaf1", *remotes]]
        + [[manifest["nodes"][leaf]["rd"], _type2(manifest, host)] for leaf in leaves for host in _hosts(manifest, leaf)]
    )
    found = sorted([rd, key] for rd, table in routes.items() if isinstance(table, dict) for key in table if key[0] == "[")
    imet = {remote: _reflected(session, "eve.leaf3-imet", "leaf1", remote, 3, _type3(manifest, remote))
            for remote in leaves if remote != "leaf1"}
    hosts = sorted(manifest["nodes"][host]["mac"] for host in nodes(manifest, "host"))
    flood = [(row["dst"], row["ifname"], row["src_vni"]) for row in _fdb(fdb, ZERO_MAC)]
    return {
        "routes": found == expected,
        "imet": all(check["passed"] is (remote in remotes) for remote, check in imet.items())
        and all(check["observed"]["paths"] == [] for remote, check in imet.items() if remote not in remotes),
        "flood": flood == [(manifest["nodes"][remote]["vtep"], "vx0", manifest["vni"]) for remote in remotes],
        "hosts": sorted({row["mac"] for row in fdb if row["state"] != "permanent"}) == hosts,
    }


@pytest.mark.parametrize("phase", REMOTES)
def test_leaf3_joins_and_leaves_the_flood_list_while_the_two_hosts_stay(tmp_path, phase):
    assert judge(tmp_path, phase, *dumps(phase)) == {"routes": True, "imet": True, "flood": True, "hosts": True}


def drop_spine2(routes, fdb):
    route = routes["10.255.0.14:10010"]["[3]:[0]:[32]:[10.254.0.14]"]
    route["paths"] = [group for group in route["paths"] if group[0]["peer"]["peerId"] != "10.255.0.2"]


def stale_flood(routes, fdb):
    fdb.append({**next(row for row in fdb if row["mac"] == ZERO_MAC), "dst": "10.254.0.14"})


def wrong_next_hop(routes, fdb):
    routes["10.255.0.14:10010"]["[3]:[0]:[32]:[10.254.0.14]"]["paths"][0][0]["nexthops"][0]["ip"] = "10.254.0.12"


def lost_host(routes, fdb):
    del routes["10.255.0.12:10010"]["[2]:[0]:[48]:[02:00:00:00:10:12]"]
    fdb[:] = [row for row in fdb if row["mac"] != "02:00:00:00:10:12"]


@pytest.mark.parametrize(("phase", "change", "broken"), [
    ("joined", drop_spine2, {"imet"}),
    ("joined", wrong_next_hop, {"imet"}),
    ("left", stale_flood, {"flood"}),
    ("before", lost_host, {"routes", "hosts"}),
])
def test_a_changed_dump_fails_the_replay(tmp_path, phase, change, broken):
    routes, fdb = dumps(phase)
    change(routes, fdb)
    assert {key for key, passed in judge(tmp_path, phase, routes, fdb).items() if not passed} == broken


def test_three_vni_10010_arp_broadcasts_from_hosta_reach_leaf3():
    manifest = json.loads(eve_plan.plan("03-evpn-l2", "leaf3")["manifest.json"])
    hosta, hostb = manifest["nodes"]["hosta"], manifest["nodes"]["hostb"]
    broadcast = {
        "outer_src": manifest["nodes"]["leaf1"]["vtep"], "outer_dst": manifest["nodes"]["leaf3"]["vtep"], "dport": 4789,
        "vni": manifest["vni"], "inner_src_mac": hosta["mac"], "inner_dst_mac": "ff:ff:ff:ff:ff:ff", "inner_vlan": None,
        "kind": "arp-request", "inner_src": hosta["ip"], "inner_dst": hostb["ip"],
    }
    captured = {port: [decode_wire(frame) for frame in frames((LEAF3 / "joined" / f"leaf3-bcast-{port}.pcap").read_bytes())]
                for port in ("eth1", "eth2")}
    assert captured["eth1"] == []
    assert [{key: packet[key] for key in broadcast} for packet in captured["eth2"]] == [broadcast] * 3
    arping = (LEAF3 / "joined" / "arping.txt").read_text()
    assert re.search(r"^Sent 3 probes \(3 broadcast\(s\)\)$", arping, re.M)
    assert re.search(r"^Received 3 response\(s\)$", arping, re.M)
    assert arping.count(f"Unicast reply from {hostb['ip']} [{hostb['mac'].upper()}]") == 3
