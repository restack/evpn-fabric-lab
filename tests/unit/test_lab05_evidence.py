import json

import pytest
import test_tenant_gateways
import test_verify_tenants_wire
from test_verify_arp import arp
from test_verify_capture import tunnel
from test_verify_static import FakeRun
from test_verify_tenants_routes import manifest as route_manifest, run_all

from scripts import verify_tenants, verify_tenants_wire as wire
from scripts.verify import Session
from tests.integration import lab05

gateway_network = test_tenant_gateways.network
capture_lab = test_verify_tenants_wire.lab


@pytest.mark.parametrize("case", ["routed", "stretched"])
@pytest.mark.parametrize("fault", ["receiver", "payload", "sequence"])
def test_replay_rejects_wrong_traffic_even_with_matching_sidecars(tmp_path, capture_lab, case, fault):
    m = test_verify_tenants_wire.manifest(case)
    capture_lab.frames = test_verify_tenants_wire.traffic(m)
    win = wire.window(m)
    streams = [stream for stream in win.streams if stream.flow.answered]
    first, other = [stream.flow.hops[-1].taps[0] for stream in streams]
    session = Session(FakeRun(tmp_path, {}, m), 0)

    def record():
        capture_lab.started.clear()
        capture_lab.finished.clear()
        [check] = wire.checks(session)
        for name, result in check["observed"]["stimuli"].items():
            node = next((s.flow.host for s in win.streams if s.name == name), name.split()[0])
            log = session.dir / node / wire.CHECK_ID / (name.replace(" ", "-") + ".txt")
            log.write_text(f"{result['transmitted']} packets transmitted, {result['received']} received")
        return json.loads(json.dumps(check))

    good = record()
    lab05.replay_wire(tmp_path, m, good)
    packets = capture_lab.frames[other]
    if fault == "receiver":
        packets[-1] = capture_lab.frames[first][-1]
    elif fault == "payload":
        packets[0] = packets[0][:-1] + bytes([packets[0][-1] ^ 1])
    else:
        packets[0] = packets[2]
    record()
    with pytest.raises(AssertionError):
        lab05.replay_wire(tmp_path, m, good)


def test_captures_reject_extra_broadcast_in_other_tenant_vni(tmp_path, capture_lab):
    m = test_verify_tenants_wire.manifest("stretched")
    capture_lab.frames = test_verify_tenants_wire.traffic(m)
    nodes = m["nodes"]
    request = arp(1, nodes["hosta"], nodes["hostb"])
    for vni in (10010, 10110):
        capture_lab.frames[wire.Tap("leaf1", "eth1", True)].append(
            tunnel(request, nodes["leaf1"]["vtep"], nodes["leaf2"]["vtep"], vni=vni))
    session = Session(FakeRun(tmp_path, {}, m), 0)
    [check] = wire.checks(session)
    with pytest.raises(AssertionError):
        lab05.captures(m, lab05.files(tmp_path, check), check["observed"], wire.window(m).taps, traffic=True)


@pytest.mark.parametrize("reply", [1, 3], ids=["gateway", "host"])
def test_replay_checks_gateway_mac_per_access_port(gateway_network, reply):
    session, frames = gateway_network
    check = verify_tenants.gateways(session)
    lab05.replay_gateways(session.run.path, session.manifest, check)
    a, b = session.manifest["tenancy"]["tenants"]
    leaf = next(iter(a["access"]))
    frames[leaf, b["access"][leaf]["port"]][reply] = frames[leaf, a["access"][leaf]["port"]][reply]
    verify_tenants.gateways(session)
    with pytest.raises(AssertionError):
        lab05.replay_gateways(session.run.path, session.manifest, check)


def test_replay_rejects_a_duplicated_local_gateway_echo(gateway_network):
    session, frames = gateway_network
    check = verify_tenants.gateways(session)
    packets = frames["leaf1", "eth6"]
    packets[-1] = packets[-3]
    verify_tenants.gateways(session)
    with pytest.raises(AssertionError, match="hostc"):
        lab05.replay_gateways(session.run.path, session.manifest, check)


@pytest.mark.parametrize("case,fault", [("routed", "foreign"), ("routed", "rr"), ("stretched", "missing")])
def test_routes_replayed_against_raw_per_leaf_evidence(tmp_path, case, fault):
    m = route_manifest(case)
    checks = {(c["id"], c["node"]): c for c in run_all(tmp_path, m=m)}
    lab05.replay_routes(tmp_path, m, checks)
    leaf = next(iter(m["tenancy"]["tenants"][0]["access"]))
    check = checks["tenants.vrf-bgp", leaf]
    if fault == "rr":
        detail = next(tmp_path / item for item in check["evidence"].split() if "-32-json" in item)
        raw = json.loads(detail.read_text())
        raw["paths"][-1]["peer"] = raw["paths"][0]["peer"]
        detail.write_text(json.dumps(raw))
    elif fault == "foreign":
        a, b = check["observed"].values()
        [paths] = a["paths"].values()
        paths[-1]["importedFrom"] = next(iter(b["paths"].values()))[0]["importedFrom"]
        check["expected"] = check["observed"]
    else:
        check["evidence"] = check["evidence"].split()[0]
    with pytest.raises(AssertionError):
        lab05.replay_routes(tmp_path, m, checks)
