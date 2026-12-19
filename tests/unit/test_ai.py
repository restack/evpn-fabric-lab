import json
import struct
from contextlib import nullcontext

import pytest

from scripts import ai_wire, lab, render, verify_ai
from scripts.runtime import Interrupted, Run
from scripts.verify_irb_wire import Tap
from tests.unit.test_render_ai import LAB
from tests.unit.test_verify_capture import A, B, ether, ipv4, tunnel


@pytest.fixture
def run(tmp_path):
    render.render(LAB, "sample", tmp_path)
    return Run(tmp_path)


def tcp(flow, reply, ttl, marker=None, seq=0):
    src, dst = (flow.dst, flow.src) if reply else (flow.src, flow.dst)
    ports = (8080, 32123) if reply else (32123, 8080)
    payload = b"HTTP/1.0 200 OK\r\n\r\nhostb /health/api/1\n" if reply else b"GET /health/api/1 HTTP/1.1\r\n\r\n"
    segment = struct.pack("!HHIIBBHHH", *ports, seq, 0, 0x50, 0x18, 100, 0, 0) + (marker or payload)
    return ether(B["mac"], A["mac"], ipv4(src, dst, 6, segment, ttl=ttl))


@pytest.mark.parametrize("damage", ["vni", "vtep", "missing", "duplicate", "leak", "identity", "truncated", "ttl"])
def test_api_needs_both_directions_in_the_correct_tenant(run, damage):
    api, control, _, _ = ai_wire.flows(run.manifest)
    uplink = Tap("leaf1", "eth2", True)
    seen = {api.client: [], api.server: [], uplink: [], control.server: []}
    for reply in (False, True):
        for port in (api.client, api.server):
            ttl = 64 if reply == (port == api.server) else 62
            seen[port].append(ai_wire.decode(tcp(api, reply, ttl), port))
        a, b, vni = api.tunnel
        vx = tunnel(tcp(api, reply, 63), b if reply else a, a if reply else b, vni=vni)
        seen[uplink].append(ai_wire.decode(vx, uplink))
    assert not ai_wire.trace((api,), seen, {1: "during"})
    match damage:
        case "vni":
            seen[uplink][0]["vni"] = control.tunnel[2]
        case "vtep":
            seen[uplink][1]["outer_dst"] = b
        case "missing":
            seen[api.server].pop()
        case "duplicate":
            seen[api.client] *= 2
        case "leak":
            seen[control.server] = seen[api.server]
        case "identity":
            wrong = b"HTTP/1.0 200 OK\r\n\r\nhostd /health/api/1\n"
            seen[api.client][1] = ai_wire.decode(tcp(api, True, 62, wrong), api.client)
        case "truncated":
            seen[uplink][1] = ai_wire.decode(vx[:-1], uplink)
        case "ttl":
            seen[api.server][0]["inner_ttl"] = 64
    assert ai_wire.trace((api,), seen, {1: "during"})


@pytest.fixture
def exchange(run):
    api, control, _, _ = ai_wire.flows(run.manifest)
    uplink = Tap("leaf1", "eth1", True)
    a, b, vni = api.tunnel
    response = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhostb /health/api/1\n"
    seen = {}
    hops = ((api.server, 62, 64, []), (uplink, 63, 63, [17]), (api.client, 64, 62, [4, 46, 59]))
    for tap, request_ttl, ttl, cuts in hops:
        request = tcp(api, False, request_ttl)
        if tap.uplink:
            request = tunnel(request, a, b, vni=vni)
        seen[tap] = [dict(ai_wire.decode(request, tap), time=1)]
        for start, end in zip([0, *cuts], [*cuts, len(response)], strict=True):
            frame = tcp(api, True, ttl, response[start:end], (0xFFFFFFF0 + start) % (1 << 32))
            if tap.uplink:
                frame = tunnel(frame, b, a, vni=vni)
            seen[tap].append(dict(ai_wire.decode(frame, tap), time=1 + end / 1000))
    return api, control, uplink, seen


def test_http_reply_may_be_segmented_differently_at_each_hop(exchange):
    api, control, uplink, seen = exchange
    for packet in seen[uplink][1:]:
        data = bytes.fromhex(packet["tcp_payload"]).replace(b"hostb /health/api", b"hostd /health/control")
        seen[uplink].append(dict(packet, vni=control.tunnel[2], tcp_payload=data.hex()))
    assert ai_wire.trace((api,), seen, {1: "before"}) == []
    assert ai_wire.timeline(api, seen, [{"seq": 1}]) == [{"seq": 1, "send": 1, "reply": 1.065}]


@pytest.mark.parametrize("damage", ["status", "identity", "duplicate", "wrong-port", "hidden-body"])
def test_client_needs_a_single_complete_http_reply(exchange, damage):
    api, _, _, seen = exchange
    parts = seen[api.client]
    match damage:
        case "status":
            parts[2]["tcp_payload"] = bytes.fromhex(parts[2]["tcp_payload"]).replace(b"200", b"500").hex()
        case "identity":
            parts[3]["tcp_payload"] = bytes.fromhex(parts[3]["tcp_payload"]).replace(b"ostb", b"ostd").hex()
        case "duplicate":
            parts.insert(2, parts[1])
        case "wrong-port":
            for p in parts[1:]:
                p["tcp_dst"] += 1
        case "hidden-body":
            extra = bytes.fromhex(seen[api.server][1]["tcp_payload"]).replace(b"hostb", b"hostd")
            parts.insert(1, dict(parts[1], tcp_seq=parts[1]["tcp_seq"] - len(extra), tcp_payload=extra.hex()))
    assert ai_wire.timeline(api, seen, [{"seq": 1}]) == [{"seq": 1, "send": 1, "reply": None}]
    assert ai_wire.trace((api,), seen, {1: "before"})


@pytest.mark.parametrize(("field", "delta"), [
    ("tcp_seq", 1), ("tcp_seq", -1), ("tcp_dst", 1), ("tcp_src", 1), ("tcp_ack", 1),
    ("inner_ttl", -1), ("vni", 1),
])
def test_http_segments_need_contiguous_sequences_and_the_same_connection(exchange, field, delta):
    api, _, uplink, seen = exchange
    seen[uplink][-1][field] += delta
    assert ai_wire.trace((api,), seen, {1: "before"})


@pytest.mark.parametrize("damage", [
    "duplicate", "missing", "address", "vtep", "tap", "extra-tap", "sequence", "connection", "changed-header",
])
def test_http_reply_requires_one_intact_response_on_each_hop(exchange, damage):
    api, _, uplink, seen = exchange
    parts = seen[uplink]
    first, last = parts[1:]
    match damage:
        case "duplicate":
            parts.append(last)
        case "missing":
            parts.pop()
        case "address":
            last["inner_dst"] = api.dst
        case "vtep":
            last["outer_src"] = last["outer_dst"]
        case "tap":
            seen[Tap("leaf1", "eth2", True)] = [parts.pop()]
        case "extra-tap":
            seen[Tap("leaf1", "eth2", True)] = [first]
        case "sequence":
            seen[api.server][1]["tcp_seq"] += 1
        case "connection":
            for p in parts[1:]:
                p["tcp_dst"] += 1
        case "changed-header":
            last["tcp_payload"] = bytes.fromhex(last["tcp_payload"]).replace(b"plain", b"other").hex()
    assert ai_wire.trace((api,), seen, {1: "before"})


@pytest.mark.parametrize("leak", ["server", "management", "api", "reply", "missing"])
def test_dark_interval_needs_request_only_at_sender(run, leak):
    api, _, backend, mgmt = ai_wire.flows(run.manifest)
    request = {"kind": "icmp-echo-request", "icmp_id": 1004, "icmp_seq": 1, "inner_ttl": 64,
               "inner_src": backend.src, "inner_dst": backend.dst}
    seen = {backend.client: [request], backend.server: [], mgmt.client: [], api.client: []}
    assert not ai_wire.trace((backend,), seen, {4: "during"})
    if leak == "missing":
        seen[backend.client].clear()
    elif leak == "reply":
        seen[backend.client].append({**request, "kind": "icmp-echo-reply", "inner_src": backend.dst, "inner_dst": backend.src})
    else:
        port = {"server": backend.server, "management": mgmt.client, "api": api.client}[leak]
        seen[port].append(request)
    assert ai_wire.trace((backend,), seen, {4: "during"})


@pytest.mark.parametrize("damage", ["late", "gap", "duplicate", "partial", "missing", "clock", "sequence", "error", "slow-loss"])
def test_recovery_requires_a_timed_streak_and_three_actual_losses(damage):
    rows, timeline = [], []
    for seq in range(1, 10):
        lost = seq in (4, 5, 6)
        rows.append({"start": seq, "end": seq + 0.2, "seq": seq, "reply": not lost, "loss": lost, "duplicates": 0})
        timeline.append({"seq": seq, "send": seq + 0.05, "reply": None if lost else seq + 0.1})
    passed, summary = verify_ai.assess(rows, timeline, True, 6.5)
    assert passed and summary["recovery_s"] == pytest.approx(0.6) and summary["lost"] == [4, 5, 6]
    repair = 6.5
    match damage:
        case "late":
            repair = 4
        case "gap":
            rows[-1]["reply"] = False
        case "duplicate":
            rows[0]["duplicates"] = 1
        case "partial":
            rows.pop()
        case "missing":
            timeline[0]["send"] = None
        case "clock":
            timeline[2]["reply"] = 2.9
        case "sequence":
            rows[4]["seq"] = 4
        case "error":
            rows[4]["loss"] = False
        case "slow-loss":
            rows[4]["end"] = rows[4]["start"] + verify_ai.DEADLINE + 0.01
    assert not verify_ai.assess(rows, timeline, True, repair)[0]


@pytest.mark.parametrize("fail_restore", [False, True])
def test_interrupt_during_loss_always_attempts_repair_and_records_failure(run, monkeypatch, fail_restore):
    commands = []
    dev = ai_wire.attachment(run.manifest, "hostb")["b_if"]

    def execute(node, *argv, **kwargs):
        assert node == "backend"
        if argv[:3] == ("ip", "link", "set"):
            commands.append(argv)
            if fail_restore and argv[-1] == "up":
                raise RuntimeError("restore failed")
            return ""
        up = not commands or commands[-1][-1] == "up"
        if "link" in argv:
            return json.dumps([{"ifname": dev, "flags": ["UP", "LOWER_UP"] if up else []}])
        routes = [{"dev": "eth1", "dst": "10.9.0.0/31"}, {"dev": dev, "dst": "10.9.0.2/31"}]
        return json.dumps(routes if up else routes[:1])

    def sample(run, flow, seq):
        if seq == 4:
            raise KeyboardInterrupt
        return {"seq": seq, "reply": True, "duplicates": 0}

    monkeypatch.setattr(run, "exec", execute)
    monkeypatch.setattr(verify_ai, "sample", sample)
    monkeypatch.setattr(verify_ai, "INTERVAL", 0)
    monkeypatch.setattr(verify_ai.convergence_capture, "Capture", lambda *a, **k: nullcontext())
    with pytest.raises(Interrupted) as exc:
        verify_ai.fault(run, "backend-link-down")
    assert commands == [("ip", "link", "set", "dev", dev, direction) for direction in ("down", "up")]
    checks = exc.value.checks
    assert next(c for c in checks if c["id"] == "fault.restore")["passed"] is not fail_restore
    base = {"command": "fault", "attempt": "1", "scenario": "backend-link-down"}
    lab.write_json(run.path / "results.json", {"events": [{**base, "phase": "pre", "passed": True},
                                                           {**base, "phase": "inject", "checks": checks}]})
    if fail_restore:
        with pytest.raises(RuntimeError, match="redeploy"):
            lab.require_repaired(run)
    else:
        lab.require_repaired(run)
