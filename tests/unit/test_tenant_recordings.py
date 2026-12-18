import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import verify_tenants_wire as wire
from scripts.render import render
from scripts.verify_capture import frames
from scripts.verify_irb_wire import Tap
from scripts.verify_tenants_routes import vrf_imports

ROOT = Path(__file__).parents[1] / "fixtures" / "tenants"


def capture(tmp_path, case, lab):
    manifest = render(lab, "replay", tmp_path)
    directory = ROOT / case
    evidence = json.loads((directory / "evidence.json").read_text())
    seen = {}
    for tap in wire.window(manifest).taps:
        pcap = directory / f"{tap.node}-{tap.iface}.pcap"
        seen[tap] = [wire.decode(frame, tap) for frame in frames(pcap.read_bytes())]
    return manifest, seen, evidence


@pytest.mark.parametrize("case,lab", [("routed", "05-multi-tenancy"), ("stretched", "05-multi-tenancy-stretched")])
def test_simultaneous_receivers(tmp_path, case, lab):
    manifest, seen, evidence = capture(tmp_path, case, lab)
    passed, report = wire.judge(manifest, seen, evidence)
    assert passed, report
    for tenant, port, pattern in (("tenant-a", "eth3", "aa"), ("tenant-b", "eth4", "cc")):
        for kind in (["unicast", "broadcast"] if case == "stretched" else ["unicast"]):
            stream = report["streams"][f"{tenant} {kind}"]
            assert stream["echoes"][f"leaf2 {port}"]["request"] == [1, 2, 3]
            for payload in stream["payloads"].values():
                assert len(payload) == 112 and payload[32:] == pattern * 40

    packet = next(p for p in seen[Tap("leaf2", "eth4")] if p["kind"] == "icmp-echo-request")
    payload = bytearray.fromhex(packet["icmp_payload"])
    payload[0] ^= 1
    packet["icmp_payload"] = payload.hex()
    passed, report = wire.judge(manifest, seen, evidence)
    assert not passed
    assert report["streams"]["tenant-b unicast"]["mismatched"]
    assert not report["streams"]["tenant-a unicast"]["mismatched"]


@pytest.mark.parametrize("leak", ["receiver", "wrong-vni", "unknown-vni", "reply-destination"])
def test_extra_arp_copy_outside_its_segment_fails(tmp_path, leak):
    manifest, seen, evidence = capture(tmp_path, "stretched", "05-multi-tenancy-stretched")
    uplink = Tap("leaf1", "eth1", True)
    kind = "arp-reply" if leak == "reply-destination" else "arp-request"
    packet = next(p.copy() for p in seen[uplink] if p["kind"] == kind and p["vni"] == 10010)
    tap = uplink
    if leak == "receiver":
        tap = Tap("leaf2", "eth4")
        packet = next(p for p in seen[Tap("leaf2", "eth3")] if p["inner_dst_mac"] == wire.BROADCAST
                      and p["kind"] == "arp-request")
    elif leak == "reply-destination":
        packet["inner_dst_mac"] = manifest["nodes"]["hostc"]["mac"]
    else:
        packet["vni"] = 10110 if leak == "wrong-vni" else 43210
    seen[tap].append(packet)
    for key in ("frames", "received", "captured"):
        evidence["taps"][tap.name][key] += 1
    passed, report = wire.judge(manifest, seen, evidence)
    assert not passed
    assert report["stray"] == [{"tap": tap.name, **packet}]


def test_non_best_foreign_import(tmp_path):
    manifest = render("05-multi-tenancy", "replay", tmp_path)
    replies = json.loads((ROOT / "foreign-import.json").read_text())
    session = SimpleNamespace(manifest=manifest, vtysh=lambda leaf, command: replies[command])
    a, b = manifest["tenancy"]["tenants"]
    prefix = "192.168.20.12/32"
    paths = replies[f"show bgp vrf tenant-a ipv4 unicast {prefix} json"]["paths"]
    assert [p["vni"] for p in paths if p.get("bestpath", {}).get("overall")] == ["10020/50001"]
    passed, report = vrf_imports(session, "leaf1", a)
    assert not passed
    assert [p["vni"] for p in report["paths"][prefix]].count("10120/50002") == 2
    assert vrf_imports(session, "leaf1", b)[0]
