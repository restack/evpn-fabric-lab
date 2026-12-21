import json
from pathlib import Path

from scripts import convergence, verify_ce, verify_convergence, verify_static, verify_tenants_links
from scripts import verify_irb_wire as irb, verify_tenants_wire as tenants
from scripts.tenants import LEAVES
from scripts.verify_capture import capture_frames_and_status, decode_access, decode_wire
from scripts.verify_underlay import host_ping, nodes, ping_counts
from tests.integration import lab04, lab05


def layout(manifest):
    border = manifest["irb"]["external"]["border"]
    wanted = {(kind, node) for kind, node in lab04.layout(manifest)
              if kind.startswith(("underlay.", "overlay.", "ce.")) or kind in ("irb.type5-routes", "irb.wire.external")}
    wanted.update(("irb.type5-paths", node) for node in nodes(manifest, "spine", "leaf"))
    wanted.update(("tenants.link-mtu", node) for node in nodes(manifest, "spine", "ce"))
    wanted.update({
        ("convergence.mobility-host", "hostf"), ("convergence.stretched-ping", "hoste"),
        ("convergence.wire.stretched", LEAVES[0]), (tenants.CHECK_ID, LEAVES[0]),
        ("tenants.gateway-arp", ",".join(LEAVES)), ("irb.vrf-paths", border),
        (f"tenants.isolation.{manifest['irb']['vrf']}", border),
    })
    for tenant in manifest["tenancy"]["tenants"]:
        for leaf, row in tenant["access"].items():
            wanted.add((f"tenants.isolation.{tenant['vrf']}", leaf))
            wanted.add(("tenants.gateway", row["host"]))
    for leaf in nodes(manifest, "leaf"):
        wanted.update((f"tenants.{name}", leaf) for name in ("vni", "links", "type2", "type3", "macs", "flood"))
        prefix = "irb" if leaf == border else "tenants"
        wanted.update((f"{prefix}.{name}", leaf) for name in
                      ("vrf-bgp", "vrf-fib", "vrf-kernel", "rmac-neighbors", "rmac-fdb"))
    return wanted


def captures(saved, observed, taps, *, isolation):
    assert observed["timely"] is True and 0 <= observed["stimuli_s"] < irb.WINDOW_S
    assert set(observed["taps"]) == {tap.name for tap in taps}
    seen = {}
    for tap in taps:
        pcap, log, decoded = (saved.pop((tap.node, f"{tap.iface}.{suffix}")) for suffix in ("pcap", "log", "json"))
        text = log.read_text()
        listening = f"listening on {tap.iface}," in text.partition("\n")[0]
        frames, status = capture_frames_and_status(listening, pcap.read_bytes(), text)
        assert status["complete"] and {**status, "malformed": 0} == observed["taps"][tap.name], tap
        decode = decode_wire if tap.uplink else decode_access
        packets = [tenants.decode(frame, tap) if isolation else decode(frame, with_ttl=True) for frame in frames]
        assert None not in packets and packets == json.loads(decoded.read_text()), tap
        if tap.uplink and not isolation:
            irb.decode_pins(packets, frames)
        seen[tap] = packets
    return seen


def ping(saved, owner, filename, src, dst, count, pattern=None):
    log = saved.pop((owner, filename + ".txt")).read_text()
    header = lab04.PING.search(log)
    assert header and header.groups() == (dst, src), (owner, filename)
    if pattern:
        assert f"PATTERN: 0x{pattern}" in log.splitlines(), owner
    sent, received = ping_counts(log)
    assert sent == count and 0 <= received <= count, (owner, filename)
    return {"ran": True, "exit": int(received == 0), "transmitted": sent, "received": received}


def replay_irb(window, seen, observed):
    flows, stray, pinned = irb._trace(window, seen)
    assert not stray, stray
    assert observed["stray"] == [] and observed["unpinned"] == []
    assert all(pinned[pin.tap] == 1 for pin in window.pins)
    requests = {pin.tap.name: pinned[pin.tap] for pin in window.pins}
    # Older summaries counted both directions. The raw requests are mandatory in either format.
    both = {pin.tap.name: sum(p["proto"] == 1 for p in seen[pin.tap]) for pin in window.pins}
    assert observed["pinned"] in (requests, both)
    extra = window.extra(seen)
    assert extra == window.expected and extra.items() <= observed.items(), extra
    for flow in window.flows:
        report = flows[flow.name]
        report["ping"] = observed["stimuli"][flow.name]
        assert report["ping"]["received"] == (irb.ECHOES if flow.answered else 0), flow.name
        assert report["echo_id"] is not None and not report["foreign"] and not report["mismatched"], report
        assert report["echoes"] == {hop.name: {"request": irb.SEQS, "reply": irb.SEQS if flow.answered else []}
                                    for hop in flow.hops}, report
    assert flows == observed["flows"]


def replay_wire(path, manifest, check):
    saved, observed = lab05.files(path, check), check["observed"]
    isolation = check["id"] == tenants.CHECK_ID
    stimuli = {}
    if isolation:
        window = tenants.window(manifest)
        assert check["expected"] == tenants.expected(manifest)
        assert set(observed["streams"]) == {f"{t['vrf']} unicast" for t in manifest["tenancy"]["tenants"]}
        for stream in window.streams:
            flow = stream.flow
            stimuli[stream.name] = ping(saved, flow.host, stream.name.replace(" ", "-"), flow.src, flow.dst,
                                        irb.ECHOES, stream.pattern)
    else:
        ext = manifest["irb"]["external"]
        if check["id"] == "convergence.wire.stretched":
            window = verify_convergence.stretched(manifest)
            wanted = {("hoste", manifest["nodes"]["hostf"]["ip"], True),
                      ("hostc", ext["approved_ip"], False), ("hostc", ext["rejected_ip"], False)}
        else:
            window = irb._external(manifest, irb._sides(manifest)[0])
            wanted = {("hosta", ext["approved_ip"], True), ("hosta", ext["rejected_ip"], False)}
        assert {(flow.host, flow.dst, flow.answered) for flow in window.flows} == wanted
        assert check["expected"] == irb._expected(window)
        for flow in window.flows:
            stimuli[flow.name] = ping(saved, flow.host, f"ping-{flow.dst}", flow.src, flow.dst, irb.ECHOES)
    for pin in window.pins:
        name = f"{pin.tap.name} pin"
        filename = name.replace(" ", "-") if isolation else f"pin-{pin.tap.iface}"
        stimuli[name] = ping(saved, pin.tap.node, filename, pin.src, pin.dst, 1, tenants.PIN_PATTERN if isolation else None)
    assert observed["stimuli"] == stimuli
    seen = captures(saved, observed, window.taps, isolation=isolation)
    assert not saved, saved
    if isolation:
        passed, replay = tenants.judge(manifest, seen, observed)
        assert passed and convergence.matches(replay, observed), replay["streams"]
    else:
        replay_irb(window, seen, observed)


def check_verify(path: Path, manifest: dict, event: dict) -> None:
    convergence.validate(manifest)
    checks = {(c["id"], c["node"]): c for c in event["checks"]}
    wanted = layout(manifest)
    assert len(checks) == len(event["checks"]), "duplicate check"
    assert checks.keys() == wanted, checks.keys() ^ wanted
    stamps = {Path(item).parts[:2] for c in checks.values() for item in c["evidence"].split()}
    assert len(stamps) == 1, stamps
    for (kind, node), check in checks.items():
        assert check["passed"] is True and check["evidence"].split(), (kind, node)
        if kind == "tenants.gateway-arp":
            lab05.replay_gateways(path, manifest, check)
        elif ".wire." in kind:
            replay_wire(path, manifest, check)
        else:
            assert {owner for owner, _ in lab05.files(path, check)} == {node}, (kind, node)

    lab05.replay_fabric(path, manifest, checks)
    session = lab05.Replay(path, manifest, checks)
    ext = manifest["irb"]["external"]
    verify_static.link_mtu(session, "tenants.link-mtu", ext["ce"])
    list(verify_tenants_links.checks(session, ext["border"]))
    verify_convergence.mobility_host(session)
    host_ping(session, "convergence.stretched-ping", "hoste", "hostf")
    list(verify_ce.checks(session))
