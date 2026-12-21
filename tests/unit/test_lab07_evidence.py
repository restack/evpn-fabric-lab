import json

import pytest
import test_verify_irb_wire as captures
import test_verify_tenants_wire as tenant_captures
from test_verify_capture import arp_request, echo, pcap, tunnel
from test_verify_static import FakeRun

from scripts import fault_probe, render, verify_convergence, verify_tenants, verify_tenants_wire
from scripts.verify import Session
from scripts.verify_capture import decode_access, decode_wire, frames
from tests.integration import lab07

lab = captures.lab


@pytest.fixture
def manifest(tmp_path):
    return render.render("07-failure-convergence", "baseline", tmp_path)


def test_exact_lab07_layout(tmp_path, manifest, monkeypatch):
    def passing(self, kind, node, *args, **kwargs):
        return {"id": kind, "node": node, "passed": True}

    monkeypatch.setattr(Session, "check", passing)
    checks = verify_tenants.checks(Session(FakeRun(tmp_path, {}, manifest), 0))
    assert len(checks) == 127
    assert {(c["id"], c["node"]) for c in checks} == lab07.layout(manifest)
    for invalid in (checks[:-1], checks + checks[:1], [*checks[:-1], dict(checks[-1], node="border1")]):
        with pytest.raises(AssertionError):
            lab07.check_verify(tmp_path, manifest, {"checks": invalid})


@pytest.fixture
def session(tmp_path, manifest, lab, monkeypatch):
    def ping(run, node, argv, log):
        src, dst = argv[-2:]
        count = int(argv[argv.index("-c") + 1])
        denied = dst == captures.REJECTED or node == "hostc" and dst == captures.APPROVED
        received = 0 if denied else count
        pattern = f"PATTERN: 0x{argv[argv.index('-p') + 1]}\n" if "-p" in argv else ""
        log.write_text(f"{pattern}PING {dst} ({dst}) from {src} :\n{count} packets transmitted, {received} received\n")
        return {"exit": int(denied), "transmitted": count, "received": received}

    monkeypatch.setattr(fault_probe, "ping", ping)
    return Session(FakeRun(tmp_path, {}, manifest), 0)


def test_overlapping_unicast_allows_only_the_stretched_segments_background_arp(tmp_path, manifest, session, lab):
    packets = {tap.name: data for tap, data in tenant_captures.traffic(manifest).items()}
    request = arp_request(manifest["nodes"]["hoste"], manifest["nodes"]["hostf"])

    def record(vni):
        captures.feed(lab, {**packets, "leaf1 eth1": packets["leaf1 eth1"] + [tunnel(request, vni=vni)]})
        [check] = verify_tenants_wire.checks(session)
        return json.loads(json.dumps(check))

    good = record(10210)
    lab07.replay_wire(tmp_path, manifest, good)
    record(50001)
    with pytest.raises(AssertionError):
        lab07.replay_wire(tmp_path, manifest, good)


@pytest.fixture
def windows(manifest, lab, session):
    e, f, c = (manifest["nodes"][node] for node in ("hoste", "hostf", "hostc"))
    access, uplink, denied = [], [], []
    for seq in (1, 2, 3):
        request, reply = echo(e, f, seq=seq), echo(f, e, 0, seq=seq, flags=0)
        access.extend((request, reply))
        uplink.extend((tunnel(request, vni=10210), tunnel(reply, captures.LEAF2, captures.LEAF1, vni=10210)))
        denied.extend(echo(c, {"mac": "02:00:00:00:05:01", "ip": ip}, seq=seq)
                      for ip in (captures.APPROVED, captures.REJECTED))
    pin = captures.pin(captures.LEAF1, captures.LEAF2)
    captures.feed(lab, captures.B_EXTERNAL, {
        "leaf1 eth5": access, "leaf2 eth5": access, "leaf1 eth4": denied,
        "leaf1 eth1": [*uplink, pin], "leaf1 eth2": [pin],
    })
    checks = verify_convergence.captures(session)
    assert all(c["passed"] for c in checks), checks
    return json.loads(json.dumps(checks))


@pytest.mark.parametrize("index,owner,filename", [
    (0, "ce1", "eth1.pcap"),
    (0, "hosta", "ping-198.51.100.1.txt"),
    (1, "hostc", "ping-203.0.113.1.txt"),
    (1, "leaf1", "eth4.json"),
    (1, "leaf2", "eth5.log"),
])
def test_replay_requires_raw_capture_and_ping_evidence(tmp_path, manifest, session, windows, index, owner, filename):
    check = windows[index]
    lab07.replay_wire(tmp_path, manifest, check)
    (session.dir / owner / check["id"] / filename).write_text("[]")
    with pytest.raises(AssertionError):
        lab07.replay_wire(tmp_path, manifest, check)


@pytest.mark.parametrize("index", [0, 1])
def test_a_reply_in_place_of_a_pin_fails_even_with_matching_counts(tmp_path, manifest, session, windows, index):
    check = windows[index]
    lab07.replay_wire(tmp_path, manifest, check)
    path = session.dir / "leaf1" / check["id"] / "eth2"
    packets = frames(path.with_suffix(".pcap").read_bytes())
    packets[-1] = captures.answer(packets[-1], ttl=63)
    path.with_suffix(".pcap").write_bytes(pcap(packets))
    path.with_suffix(".json").write_text(json.dumps([decode_wire(p, with_ttl=True) for p in packets]))
    with pytest.raises(AssertionError):
        lab07.replay_wire(tmp_path, manifest, check)


@pytest.mark.parametrize("port", ["eth4", "eth5"])
def test_replay_rejects_duplicate_sequence_even_with_matching_sidecar(tmp_path, manifest, session, windows, port):
    check = windows[1]
    lab07.replay_wire(tmp_path, manifest, check)
    path = session.dir / "leaf1" / check["id"] / port
    packets = frames(path.with_suffix(".pcap").read_bytes())
    packets[0] = packets[2]
    path.with_suffix(".pcap").write_bytes(pcap(packets))
    path.with_suffix(".json").write_text(json.dumps([decode_access(p, with_ttl=True) for p in packets]))
    with pytest.raises(AssertionError):
        lab07.replay_wire(tmp_path, manifest, check)


def test_a_matching_ping_summary_cannot_make_the_ce_reachable_from_tenant_b(tmp_path, manifest, session, windows):
    check = windows[1]
    name = "192.168.10.11 to 203.0.113.1"
    log = session.dir / "hostc" / check["id"] / "ping-203.0.113.1.txt"
    log.write_text(log.read_text().replace("0 received", "3 received"))
    for ping in (check["observed"]["stimuli"][name], check["observed"]["flows"][name]["ping"]):
        ping.update(exit=0, received=3)
    with pytest.raises(AssertionError):
        lab07.replay_wire(tmp_path, manifest, check)
