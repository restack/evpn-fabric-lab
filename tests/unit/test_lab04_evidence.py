import copy
import ipaddress
import json
import struct
from collections import Counter

import pytest
from test_timing_evidence import marks, record

from scripts.verify_capture import capture_frames_and_status, decode_access, decode_wire
from tests.integration import lab04
from tests.integration import test_labs as labs

LABS = {"routed": "04-symmetric-irb", "external": "04-irb-external", "stretched": "04-irb-stretched"}
RRS = ["10.255.0.1", "10.255.0.2"]
HOSTA, HOSTB = "02:00:00:00:10:11", "02:00:00:00:10:12"
RMAC1, RMAC2, RMAC3 = "02:00:00:00:04:01", "02:00:00:00:04:02", "02:00:00:00:04:03"
BORDER_MAC, CE_MAC, ANYCAST = "02:00:00:00:04:04", "02:00:00:00:04:05", "02:00:00:00:00:0a"
TYPE5 = "[5]:[0]:[24]:[203.0.113.0]"
UPLINKS = {("leaf1", "eth1"), ("leaf1", "eth2")}
COMMON = """
underlay.bgp-sessions leaf1 leaf2 spine1 spine2
underlay.bgp-routes leaf1 leaf2 spine1 spine2
underlay.kernel-routes leaf1 leaf2 spine1 spine2
underlay.bgp-ecmp leaf1 leaf2
underlay.zebra-ecmp leaf1 leaf2
underlay.kernel-ecmp leaf1 leaf2
underlay.route-get leaf1 leaf2
underlay.ping-router leaf1 leaf2
underlay.ping-vtep leaf1 leaf2
overlay.evpn-sessions leaf1 leaf2 spine1 spine2
irb.link-mtu spine1 spine2
irb.vni leaf1 leaf2
irb.links leaf1 leaf2
irb.isolation leaf1 leaf2
irb.imet leaf1 leaf2
irb.gateway hosta hostb
irb.local-mac leaf1 leaf2
irb.type5-routes leaf1 leaf2 spine1 spine2
irb.wire.hosts leaf1
"""
REAL = {
    "routed": COMMON + """
irb.gateway-ping hosta hostb
irb.type2-macip leaf1 leaf2
irb.vrf-bgp leaf1 leaf2
irb.vrf-fib leaf1 leaf2
irb.vrf-kernel leaf1 leaf2
irb.rmac-neighbors leaf1 leaf2
irb.rmac-fdb leaf1 leaf2
""",
    "stretched": COMMON + """
irb.anycast-fdb leaf1 leaf2
overlay.flood-list leaf1 leaf2
irb.wire.gateways leaf1,leaf2
overlay.type2-paths leaf1 leaf2
overlay.remote-mac leaf1 leaf2
""",
    "external": """
irb.link-mtu ce1 spine1 spine2
underlay.bgp-sessions border1 leaf1 leaf2 spine1 spine2
underlay.bgp-routes border1 leaf1 leaf2 spine1 spine2
underlay.kernel-routes border1 leaf1 leaf2 spine1 spine2
underlay.bgp-ecmp.leaf1 border1 leaf2
underlay.zebra-ecmp.leaf1 border1 leaf2
underlay.kernel-ecmp.leaf1 border1 leaf2
underlay.route-get.leaf1 border1 leaf2
underlay.bgp-ecmp.leaf2 border1 leaf1
underlay.zebra-ecmp.leaf2 border1 leaf1
underlay.kernel-ecmp.leaf2 border1 leaf1
underlay.route-get.leaf2 border1 leaf1
underlay.bgp-ecmp.border1 leaf1 leaf2
underlay.zebra-ecmp.border1 leaf1 leaf2
underlay.kernel-ecmp.border1 leaf1 leaf2
underlay.route-get.border1 leaf1 leaf2
underlay.ping-router.leaf1 border1 leaf2
underlay.ping-vtep.leaf1 border1 leaf2
underlay.ping-router.leaf2 border1 leaf1
underlay.ping-vtep.leaf2 border1 leaf1
underlay.ping-router.border1 leaf1 leaf2
underlay.ping-vtep.border1 leaf1 leaf2
overlay.evpn-sessions border1 leaf1 leaf2 spine1 spine2
irb.vni border1 leaf1 leaf2
irb.links border1 leaf1 leaf2
irb.isolation border1 leaf1 leaf2
irb.imet border1 leaf1 leaf2
irb.gateway-ping hosta hostb
irb.gateway hosta hostb
irb.local-mac leaf1 leaf2
irb.type5-routes border1 leaf1 leaf2 spine1 spine2
irb.type2-macip border1 leaf1 leaf2
irb.vrf-bgp border1 leaf1 leaf2
irb.vrf-fib border1 leaf1 leaf2
irb.vrf-kernel border1 leaf1 leaf2
irb.rmac-neighbors border1 leaf1 leaf2
irb.rmac-fdb border1 leaf1 leaf2
irb.type5-paths leaf1 leaf2
ce.session border1 ce1
ce.policy border1 ce1
ce.originate ce1
ce.local-ping ce1
ce.import border1
ce.return border1 ce1
irb.wire.hosts leaf1
irb.wire.external leaf1
""",
}


def fabric(case):
    stretched, external = case == "stretched", case == "external"
    nodes = {f"spine{i}": {"role": "spine", "router_id": rr} for i, rr in enumerate(RRS, 1)}
    links = []
    for i, (leaf, rmac) in enumerate((("leaf1", RMAC1), ("leaf2", RMAC2), ("border1", RMAC3))[:3 if external else 2], 1):
        nodes[leaf] = {"role": "leaf", "router_id": f"10.255.0.1{i}", "vtep": f"10.254.0.1{i}", "rmac": rmac,
                       "l3rd": f"10.255.0.1{i}:50001"}
        links += [{"a": spine, "a_if": f"eth{i}", "a_ip": f"10.0.{i}.{2 * j}", "b": leaf, "b_if": f"eth{j + 1}",
                   "b_ip": f"10.0.{i}.{2 * j + 1}", "mtu": 1600} for j, spine in enumerate(("spine1", "spine2"))]
    access = {}
    for leaf, host, vlan, last, mac in (("leaf1", "hosta", 10, 11, HOSTA), ("leaf2", "hostb", 10 if stretched else 20, 12, HOSTB)):
        nodes[host] = {"role": "host", "ip": f"192.168.{vlan}.{last}", "mac": mac}
        nodes[leaf]["rd"] = f"{nodes[leaf]['router_id']}:100{vlan}"
        links.append({"a": leaf, "a_if": "eth5", "a_ip": None, "b": host, "b_if": "eth7", "b_ip": None, "mtu": 1500})
        access[leaf] = {"host": host, "vlan": vlan, "vni": 10000 + vlan, "rt": f"65530:100{vlan}", "svi": f"vlan{vlan}",
                        "subnet": f"192.168.{vlan}.0/24", "gateway": f"192.168.{vlan}.1",
                        "gateway_mac": ANYCAST if stretched else nodes[leaf]["rmac"],
                        "gw_if": "gw10" if stretched else f"vlan{vlan}"}
    ext = None
    if external:
        nodes["ce1"] = {"role": "ce", "router_id": "10.255.0.21", "asn": 65201}
        links.append({"a": "border1", "a_if": "eth6", "a_ip": "10.1.0.0", "b": "ce1", "b_if": "eth2", "b_ip": "10.1.0.1",
                      "mtu": 1500})
        ext = {"border": "border1", "ce": "ce1", "approved": "203.0.113.0/24", "rejected": "198.51.100.0/24",
               "approved_ip": "203.0.113.1", "rejected_ip": "198.51.100.1", "return_prefix": "192.168.10.11/32",
               "border_mac": BORDER_MAC, "ce_mac": CE_MAC}
    irb = {"case": case, "vrf": "tenant-a", "table": 1001, "l3vni": 50001, "l3vlan": 4001, "l3svi": "vlan4001",
           "l3rt": "65530:50001", "access": access, "external": ext}
    return {"lab": LABS[case], "overlay": "ibgp", "nodes": nodes, "links": links, "irb": irb}


def real(case):
    return Counter((check, node) for line in REAL[case].splitlines() if line for check, *names in [line.split()]
                   for node in names)


@pytest.mark.parametrize("case", LABS)
def test_layout_is_the_previewed_verify_plus_the_link_mtu_ids(case):
    manifest = fabric(case)
    lab04.check_case(manifest)
    assert lab04.layout(manifest) == real(case)


@pytest.mark.parametrize("case,change", [
    ("routed", lambda m: m["irb"].update(case="stretched")),
    ("routed", lambda m: m["nodes"].update(ce1={"role": "ce"})),
    ("external", lambda m: m["irb"].update(external=None)),
    ("stretched", lambda m: m.update(lab=LABS["routed"])),
])
def test_a_manifest_from_another_case_is_rejected(case, change):
    manifest = fabric(case)
    change(manifest)
    with pytest.raises(AssertionError):
        lab04.check_case(manifest)


def evidence(check_id, node, file="reply.json"):
    return f"verify/s/{node}/{check_id}/{file}"


def event_for(case, change=None):
    checks = [{"id": check, "node": node, "evidence": evidence(check, node)} for check, node in real(case).elements()]
    if change:
        change(checks)
    return {"checks": checks}


@pytest.mark.parametrize("change", [
    lambda checks: checks.pop(),
    lambda checks: checks.append(dict(checks[0])),
    lambda checks: checks[0].update(node="spine9"),
    lambda checks: next(c for c in checks if c["id"] == "underlay.bgp-ecmp.leaf2").update(id="underlay.bgp-ecmp"),
], ids=["missing", "repeated", "other-node", "unsuffixed-ecmp"])
def test_a_check_missing_repeated_or_on_another_node_fails_the_layout(change):
    with pytest.raises(AssertionError, match="underlay|irb|ce"):
        lab04.check_verify(None, fabric("external"), event_for("external", change))


@pytest.mark.parametrize("file", [evidence("irb.vni", "leaf2"), evidence("irb.imet", "leaf1"), "verify/t/leaf1/irb.vni/x.json"])
def test_evidence_saved_under_another_node_check_or_session_fails(file):
    def change(checks):
        next(c for c in checks if (c["id"], c["node"]) == ("irb.vni", "leaf1"))["evidence"] += f" {file}"

    with pytest.raises(AssertionError):
        lab04.check_verify(None, fabric("routed"), event_for("routed", change))


def reflected(nexthop, rts, **extra):
    return [{"peer": rr, "nexthop": nexthop, "rts": rts, **extra} for rr in RRS]


def seen_for(case):
    manifest = fabric(case)
    info, irb = manifest["nodes"], manifest["irb"]
    leaves = list(irb["access"]) + (["border1"] if irb["external"] else [])
    routers = ("spine1", "spine2", *leaves)
    lo = sorted(f"{info[n][key]}/32" for n in routers for key in ("router_id", "vtep") if info[n].get(key))
    seen = {(f"underlay.{kind}-routes", n): {"routes": list(lo)} for n in routers for kind in ("bgp", "kernel")}
    origin = {leaf: (info[leaf]["rd"], f"[3]:[0]:[32]:[{info[leaf]['vtep']}]", info[leaf]["vtep"], irb["access"][leaf]["rt"])
              for leaf in irb["access"]}
    for viewer in leaves:
        seen["irb.imet", viewer] = {
            rd: {prefix: [{"peer": "0.0.0.0", "nexthop": vtep, "rts": [rt]}] if leaf == viewer else reflected(vtep, [rt])}
            for leaf, (rd, prefix, vtep, rt) in origin.items()}
    for n in routers:
        seen["irb.type5-routes", n] = {"10.255.0.13:50001": [TYPE5]} if irb["external"] else {}
    for access in irb["access"].values():
        seen["irb.gateway", access["host"]] = {"gateway": access["gateway"], "mac": access["gateway_mac"]}
    if case == "stretched":
        seen["overlay.type2-paths", "leaf1"] = {"paths": reflected("10.254.0.12", ["65530:10010"])}
        seen["overlay.type2-paths", "leaf2"] = {"paths": reflected("10.254.0.11", ["65530:10010"])}
        return manifest, seen
    macip = {
        "leaf1": ("[2]:[0]:[48]:[02:00:00:00:10:11]:[32]:[192.168.10.11]", "10.255.0.11:10010", "10.254.0.11", "65530:10010", RMAC1),
        "leaf2": ("[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12]", "10.255.0.12:10020", "10.254.0.12", "65530:10020", RMAC2),
    }
    host = {"leaf1": "192.168.10.11/32", "leaf2": "192.168.20.12/32"}
    for viewer in leaves:
        seen["irb.type2-macip", viewer] = {
            prefix: {"rds": [rd], "paths": reflected(vtep, sorted([rt, "65530:50001"]), rmacs=[rmac])}
            for leaf, (prefix, rd, vtep, rt, rmac) in macip.items() if leaf != viewer}
        routes = {host[leaf]: macip[leaf][2] for leaf in macip if leaf != viewer}
        if irb["external"]:
            routes["203.0.113.0/24"] = "10.1.0.1" if viewer == "border1" else "10.254.0.13"
        seen["irb.vrf-kernel", viewer] = {prefix: [{"gateway": gateway}] for prefix, gateway in routes.items()}
    if irb["external"]:
        for leaf in irb["access"]:
            seen["irb.type5-paths", leaf] = {TYPE5: {"rds": ["10.255.0.13:50001"], "paths": reflected(
                "10.254.0.13", ["65530:50001"], rmacs=[RMAC3], aspath=[{"type": "as-sequence", "list": [65201]}])}}
        seen["ce.originate", "ce1"] = {"advertised": ["198.51.100.0/24", "203.0.113.0/24"]}
        seen["ce.import", "border1"] = {"received": {"198.51.100.0/24": {}, "203.0.113.0/24": {}},
                                        "accepted": {"203.0.113.0/24": []}, "counters": {"filteredPrefixCounter": 1}}
        seen["ce.return", "border1"] = {"advertised": ["192.168.10.11/32"]}
        seen["ce.return", "ce1"] = {"learned": {"192.168.10.11/32": [{"nexthops": ["10.1.0.0"]}]}}
    return manifest, seen


@pytest.mark.parametrize("case", LABS)
def test_real_shaped_routes_pass(case):
    lab04.check_routes(*seen_for(case))


def put(key, value):
    return lambda seen: seen[key].update(value)


ROUTE_FAULTS = {
    "ce-prefix-in-underlay": ("external", lambda s: s["underlay.bgp-routes", "leaf1"]["routes"].append("203.0.113.0/24")),
    "remote-loopback-missing": ("routed", lambda s: s["underlay.kernel-routes", "leaf1"]["routes"].remove("10.254.0.12/32")),
    "imet-with-l3-rt": ("routed", lambda s: s["irb.imet", "leaf1"]["10.255.0.12:10020"]["[3]:[0]:[32]:[10.254.0.12]"][0]
                        .update(rts=["65530:10020", "65530:50001"])),
    "imet-single-reflector": ("stretched", lambda s: s["irb.imet", "leaf2"]["10.255.0.11:10010"]
                              ["[3]:[0]:[32]:[10.254.0.11]"].pop()),
    "type5-in-routed": ("routed", put(("irb.type5-routes", "spine1"), {"10.255.0.13:50001": [TYPE5]})),
    "rejected-type5": ("external", lambda s: s["irb.type5-routes", "leaf2"]["10.255.0.13:50001"]
                       .append("[5]:[0]:[24]:[198.51.100.0]")),
    "macip-without-l3-rt": ("routed", lambda s: s["irb.type2-macip", "leaf1"]
                            ["[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12]"]["paths"][1].update(rts=["65530:10020"])),
    "macip-wrong-rmac": ("external", lambda s: s["irb.type2-macip", "border1"]
                         ["[2]:[0]:[48]:[02:00:00:00:10:11]:[32]:[192.168.10.11]"]["paths"][0].update(rmacs=[RMAC3])),
    "own-host-reflected": ("routed", lambda s: s["irb.type2-macip", "leaf2"].update(
        {"[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12]": {}})),
    "stretched-l3-rt": ("stretched", lambda s: s["overlay.type2-paths", "leaf1"]["paths"][0]
                        .update(rts=["65530:10010", "65530:50001"])),
    "rejected-imported": ("external", put(("irb.vrf-kernel", "leaf1"), {"198.51.100.0/24": [{"gateway": "10.254.0.13"}]})),
    "external-via-handoff-on-leaf": ("external", put(("irb.vrf-kernel", "leaf2"), {"203.0.113.0/24": [{"gateway": "10.1.0.1"}]})),
    "gateway-mac": ("routed", put(("irb.gateway", "hostb"), {"mac": RMAC1})),
    "two-anycast-macs": ("stretched", put(("irb.gateway", "hostb"), {"mac": RMAC2})),
    "type5-wrong-rmac": ("external", lambda s: s["irb.type5-paths", "leaf1"][TYPE5]["paths"][1].update(rmacs=[RMAC2])),
    "type5-no-as-path": ("external", lambda s: s["irb.type5-paths", "leaf2"][TYPE5]["paths"][0].update(aspath=[])),
    "ce-sends-one": ("external", put(("ce.originate", "ce1"), {"advertised": ["203.0.113.0/24"]})),
    "border-accepts-both": ("external", lambda s: s["ce.import", "border1"]["accepted"].update({"198.51.100.0/24": []})),
    "nothing-filtered": ("external", put(("ce.import", "border1"), {"counters": {"filteredPrefixCounter": 0}})),
    "extra-return": ("external", put(("ce.return", "border1"), {"advertised": ["192.168.10.0/24"]})),
    "return-not-via-border": ("external", lambda s: s["ce.return", "ce1"]["learned"]["192.168.10.11/32"][0]
                              .update(nexthops=["10.1.0.9"])),
}


@pytest.mark.parametrize("fault", ROUTE_FAULTS)
def test_route_evidence_with_one_wrong_outcome_fails(fault):
    case, change = ROUTE_FAULTS[fault]
    manifest, seen = seen_for(case)
    change(seen)
    with pytest.raises(AssertionError):
        lab04.check_routes(manifest, seen)


def ipv4(src, dst, payload, ttl, proto=1, df=True):
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 1, 0x4000 if df else 0, ttl, proto, 0)
    return header + ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed + payload


def frame(packet):
    request = packet["leg"] == "request"
    icmp = struct.pack("!BBHHH", 8 if request else 0, 0, 0, 7, packet["seq"]) + packet.get("payload", bytes(64))
    ip = ipv4(packet["src"], packet["dst"], icmp, packet["ttl"], df=request)
    inner = bytes.fromhex(packet["dmac"].replace(":", "") + packet["smac"].replace(":", "")) + b"\x08\x00" + ip
    if "vni" not in packet:
        return inner
    body = bytes([0x08, 0, 0, 0]) + packet["vni"].to_bytes(3, "big") + b"\0" + inner
    udp = struct.pack("!HHHH", 49152, 4789, 8 + len(body), 0) + body
    outer = ipv4(packet["outer_src"], packet["outer_dst"], udp, 64, proto=17, df=False)
    return bytes.fromhex("aac1ab000001aac1ab000002") + b"\x08\x00" + outer


def pcap(records):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 256, 1)
    for raw in records:
        out += struct.pack("<IIII", 0, 0, min(len(raw), 256), len(raw)) + raw[:256]
    return out


def echoes(src, dst, smac, dmac, ttls, answered=True, **outer):
    found = []
    for seq in lab04.SEQS:
        tunnel = {"vni": outer["vni"], "outer_src": outer["near"], "outer_dst": outer["far"]} if outer else {}
        found.append({"leg": "request", "seq": seq, "src": src, "dst": dst, "smac": smac, "dmac": dmac, "ttl": ttls[0],
                      **tunnel})
        if answered:
            back = {"vni": outer["vni"], "outer_src": outer["far"], "outer_dst": outer["near"]} if outer else {}
            found.append({"leg": "reply", "seq": seq, "src": dst, "dst": src, "smac": dmac, "dmac": smac, "ttl": ttls[1],
                          **back})
    return found


def external_taps():
    approved, rejected = ("192.168.10.11", "203.0.113.1"), ("192.168.10.11", "198.51.100.1")
    handoff = echoes(*approved, BORDER_MAC, CE_MAC, (62, 64))
    pin = dict(leg="request", seq=1, src="10.254.0.11", dst="10.254.0.13", smac=RMAC1, dmac=RMAC3,
               ttl=64, payload=bytes(range(56)))
    return {
        ("leaf1", "eth5"): echoes(*approved, HOSTA, RMAC1, (64, 62)) + echoes(*rejected, HOSTA, RMAC1, (64,), answered=False),
        ("leaf1", "eth1"): echoes(*approved, RMAC1, RMAC3, (63, 63), near="10.254.0.11", far="10.254.0.13", vni=50001) + [pin],
        ("leaf1", "eth2"): [pin.copy()],
        ("border1", "eth6"): handoff,
        ("ce1", "eth2"): copy.deepcopy(handoff),
    }


def write_window(path, taps, received=None):
    files = []
    for (node, iface), packets in taps.items():
        records = [frame(packet) for packet in packets]
        log = (f"tcpdump: listening on {iface}, link-type EN10MB (Ethernet), snapshot length 256 bytes\n"
               f"{len(records)} packets captured\n{len(records)} packets received by filter\n0 packets dropped by kernel\n")
        decode = decode_wire if (node, iface) in UPLINKS else decode_access
        decoded = [decode(record, with_ttl=True) for record in records]
        for kind, data in (("pcap", pcap(records)), ("log", log), ("json", json.dumps(decoded))):
            files.append(evidence("irb.wire.external", node, f"{iface}.{kind}"))
            target = path / files[-1]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data) if isinstance(data, bytes) else target.write_text(data)
    for dst, got in (received or {"203.0.113.1": 3, "198.51.100.1": 0}).items():
        files.append(evidence("irb.wire.external", "hosta", f"ping-{dst}.txt"))
        (path / files[-1]).parent.mkdir(parents=True, exist_ok=True)
        (path / files[-1]).write_text(f"PING {dst} ({dst}) from 192.168.10.11 : 1472(1500) bytes of data.\n"
                                      f"3 packets transmitted, {got} received\n")
    statuses = {}
    for node, iface in taps:
        text = (path / evidence("irb.wire.external", node, f"{iface}.log")).read_text()
        raw = (path / evidence("irb.wire.external", node, f"{iface}.pcap")).read_bytes()
        statuses[f"{node} {iface}"] = {**capture_frames_and_status(True, raw, text)[1], "malformed": 0}
    return {"id": "irb.wire.external", "node": "leaf1", "observed": {"taps": statuses}, "evidence": " ".join(files)}


def test_the_external_window_replays_paired_echoes_at_every_hop(tmp_path):
    lab04.replay_wire(tmp_path, fabric("external"), write_window(tmp_path, external_taps()))


WIRE_FAULTS = {
    "no-uplink-pin": lambda taps: taps["leaf1", "eth2"].clear(),
    "reverse-only": lambda taps: taps["leaf1", "eth2"][0].update(leg="reply", src="10.254.0.13", dst="10.254.0.11"),
    "bridged-ttl-at-access": lambda taps: taps["leaf1", "eth5"][1].update(ttl=64),
    "routed-twice-at-handoff": lambda taps: taps["ce1", "eth2"][0].update(ttl=61),
    "l2-vni-on-uplink": lambda taps: taps["leaf1", "eth1"][2].update(vni=10010),
    "wrong-remote-rmac": lambda taps: taps["leaf1", "eth1"][0].update(dmac=RMAC2),
    "swapped-tunnel": lambda taps: taps["leaf1", "eth1"][1].update(outer_src="10.254.0.11", outer_dst="10.254.0.13"),
    "unpaired-reply": lambda taps: taps["ce1", "eth2"].pop(3),
    "duplicate-across-uplinks": lambda taps: taps["leaf1", "eth2"].append(taps["leaf1", "eth1"][0]),
    "rejected-on-uplink": lambda taps: taps["leaf1", "eth1"].append(
        {**taps["leaf1", "eth1"][0], "dst": "198.51.100.1"}),
    "rejected-at-ce": lambda taps: taps["ce1", "eth2"].append({**taps["ce1", "eth2"][0], "dst": "198.51.100.1"}),
    "rejected-answered": lambda taps: taps["leaf1", "eth5"].append(
        {**taps["leaf1", "eth5"][1], "src": "198.51.100.1", "seq": 1}),
}


@pytest.mark.parametrize("fault", WIRE_FAULTS)
def test_a_packet_off_the_routed_path_fails_the_replay(tmp_path, fault):
    taps = external_taps()
    WIRE_FAULTS[fault](taps)
    with pytest.raises(AssertionError):
        lab04.replay_wire(tmp_path, fabric("external"), write_window(tmp_path, taps))


def json_differs(path):
    saved = path / evidence("irb.wire.external", "border1", "eth6.json")
    decoded = json.loads(saved.read_text())
    decoded[0]["inner_ttl"] = 63
    saved.write_text(json.dumps(decoded))


def kernel_dropped(path):
    log = path / evidence("irb.wire.external", "leaf1", "eth1.log")
    log.write_text(log.read_text().replace("0 packets dropped", "1 packets dropped"))


def truncated(path):
    trace = path / evidence("irb.wire.external", "ce1", "eth2.pcap")
    trace.write_bytes(trace.read_bytes()[:-10])


@pytest.mark.parametrize("spoil", [json_differs, kernel_dropped, truncated])
def test_a_trace_that_does_not_match_its_capture_fails(tmp_path, spoil):
    check = write_window(tmp_path, external_taps())
    spoil(tmp_path)
    with pytest.raises((AssertionError, ValueError)):
        lab04.replay_wire(tmp_path, fabric("external"), check)


@pytest.mark.parametrize("received", [{"203.0.113.1": 2, "198.51.100.1": 0}, {"203.0.113.1": 3, "198.51.100.1": 1}])
def test_a_ping_log_that_disagrees_with_the_capture_fails(tmp_path, received):
    with pytest.raises(AssertionError):
        lab04.replay_wire(tmp_path, fabric("external"), write_window(tmp_path, external_taps(), received))


def test_a_missing_tap_fails(tmp_path):
    taps = external_taps()
    del taps["leaf1", "eth2"]
    with pytest.raises(AssertionError):
        lab04.replay_wire(tmp_path, fabric("external"), write_window(tmp_path, taps))


SCENARIOS = {"l3vni-unbind": "routed", "l3rt-mismatch": "routed", "type5-withdraw": "external"}
ENDS = {
    "l3vni-unbind": {"probe": ("hosta", "192.168.10.11", "192.168.20.12", "outage"),
                     "control": ("leaf1", "10.254.0.11", "10.254.0.12", "uninterrupted")},
    "type5-withdraw": {"probe": ("hosta", "192.168.10.11", "203.0.113.1", "outage"),
                       "control": ("hosta", "192.168.10.11", "192.168.20.12", "uninterrupted")},
}
ENDS["l3rt-mismatch"] = ENDS["l3vni-unbind"]


def fault_event(path, scenario, ends=None):
    ends = ends or ENDS[scenario]
    targets = {flow: (dst, outcome) for flow, (_, _, dst, outcome) in ends.items()}
    checks = record(path, targets, marks())
    for flow, (node, src, _, _) in ends.items():
        log = path / f"{flow}.log"
        log.write_text("pid 7\n" + log.read_text().replace("from 10.254.0.11 ", f"from {src} "))
        for window in labs.WINDOWS:
            checks[f"fault.{flow}.{window}"].update(id=f"fault.{flow}.{window}", node=node)
    for check_id in lab04.STATE:
        checks[check_id] = {"id": check_id, "node": "leaf1", "passed": True}
    return {"scenario": scenario, "checks": list(checks.values())}, {check["id"]: check for check in checks.values()}


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_lab04_streams_replay_from_their_own_source(tmp_path, scenario):
    manifest = fabric(SCENARIOS[scenario])
    streams = lab04.streams(manifest, scenario)
    assert streams == ENDS[scenario]
    event, checks = fault_event(tmp_path, scenario)
    labs.replay_streams(tmp_path, checks, {flow: (dst, outcome) for flow, (_, _, dst, outcome) in streams.items()})
    lab04.check_fault(tmp_path, manifest, event)


def test_the_external_probe_replays_only_against_the_approved_address(tmp_path):
    _, checks = fault_event(tmp_path, "type5-withdraw")
    with pytest.raises(AssertionError):
        labs.replay_streams(tmp_path, checks, {"probe": ("192.168.20.12", "outage"), "control": ("192.168.20.12", "uninterrupted")})


def other_address(ends):
    return {**ends, "control": ("hosta", "192.168.10.11", "10.254.0.12", "uninterrupted")}


def other_node(ends):
    return {**ends, "control": ("leaf2", *ends["control"][1:])}


@pytest.mark.parametrize("scenario", SCENARIOS)
@pytest.mark.parametrize("swap", [other_address, other_node])
def test_a_stream_from_another_source_fails(tmp_path, scenario, swap):
    event, _ = fault_event(tmp_path, scenario, swap(ENDS[scenario]))
    with pytest.raises(AssertionError):
        lab04.check_fault(tmp_path, fabric(SCENARIOS[scenario]), event)


@pytest.mark.parametrize("missing", lab04.STATE)
def test_a_fault_without_its_state_or_restore_check_fails(tmp_path, missing):
    event, _ = fault_event(tmp_path, "type5-withdraw")
    event["checks"] = [check for check in event["checks"] if check["id"] != missing]
    with pytest.raises(AssertionError):
        lab04.check_fault(tmp_path, fabric("external"), event)


def test_a_scenario_of_another_case_has_no_streams():
    with pytest.raises(AssertionError):
        lab04.streams(fabric("routed"), "type5-withdraw")
    with pytest.raises(AssertionError):
        lab04.streams(fabric("stretched"), "l3vni-unbind")
