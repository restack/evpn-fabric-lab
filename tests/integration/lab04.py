import json
import re
from collections import Counter
from ipaddress import ip_network
from pathlib import Path
from typing import NamedTuple

from scripts import verify_irb_wire as irb
from scripts.fault_wire import edge
from scripts.runtime import LABS
from scripts.verify_capture import capture_frames_and_status, decode_access, decode_wire
from scripts.verify_underlay import loopbacks, node_links, nodes, ping_counts

SEQS = (1, 2, 3)
TTL = 64
ECHO = {"icmp-echo-request": "request", "icmp-echo-reply": "reply"}
FIELDS = ("inner_src", "inner_dst", "inner_src_mac", "inner_dst_mac", "inner_ttl", "outer_src", "outer_dst", "vni")
PAIRS = ("bgp-ecmp", "zebra-ecmp", "kernel-ecmp", "route-get", "ping-router", "ping-vtep")
VRF = ("irb.type2-macip", "irb.vrf-bgp", "irb.vrf-fib", "irb.vrf-kernel", "irb.rmac-neighbors", "irb.rmac-fdb")
STATE = ("fault.inject", "fault.restore", "fault.state.before", "fault.state.during", "fault.state.after")
PING = re.compile(r"^PING (\S+) \(\S+\) from (\S+) ", re.M)


class Hop(NamedTuple):
    taps: frozenset
    macs: tuple[str, str]
    ttls: tuple[int, int | None]
    tunnel: tuple[str, str, int] | None = None


class Flow(NamedTuple):
    host: str
    src: str
    dst: str
    hops: tuple[Hop, ...]


def sides(manifest):
    irb = manifest["irb"]
    return [(edge(manifest, irb["access"][leaf]["host"]), irb["access"][leaf]) for leaf in sorted(irb["access"])]


def check_case(manifest):
    irb, external = manifest["irb"], manifest["irb"]["external"]
    assert irb["case"] == LABS[manifest["lab"]].case and manifest["overlay"] == "ibgp", irb["case"]
    assert (irb["case"] == "external") == bool(external), external
    edges = {external["border"], external["ce"]} if external else set()
    assert set(nodes(manifest, "leaf", "ce")) == set(irb["access"]) | edges, sorted(manifest["nodes"])


def layout(manifest):
    irb, external = manifest["irb"], manifest["irb"]["external"]
    leaves, access = nodes(manifest, "leaf"), sorted(irb["access"])
    hosts = [irb["access"][leaf]["host"] for leaf in access]
    found = Counter()

    def add(ids, where):
        found.update((check, node) for check in ids for node in where)

    add(("irb.link-mtu",), nodes(manifest, "spine", "ce"))
    add(("underlay.bgp-sessions", "underlay.bgp-routes", "underlay.kernel-routes", "overlay.evpn-sessions",
         "irb.type5-routes"), nodes(manifest, "spine", "leaf"))
    for leaf in leaves:
        for remote in set(leaves) - {leaf}:
            add([f"underlay.{name}" + (f".{remote}" if len(leaves) > 2 else "") for name in PAIRS], [leaf])
    add(("irb.vni", "irb.links", "irb.isolation", "irb.imet"), leaves)
    add(("irb.local-mac",), access)
    add(("irb.gateway",), hosts)
    add(("irb.wire.hosts",), access[:1])
    if irb["case"] == "stretched":
        add(("irb.anycast-fdb", "overlay.flood-list"), leaves)
        add(("overlay.type2-paths", "overlay.remote-mac"), access)
        add(("irb.wire.gateways",), [",".join(access)])
    else:
        add(("irb.gateway-ping",), hosts)
        add(VRF, leaves)
    if external:
        add(("irb.type5-paths",), access)
        add(("ce.session", "ce.policy", "ce.return"), [external["border"], external["ce"]])
        add(("ce.import",), [external["border"]])
        add(("ce.originate", "ce.local-ping"), [external["ce"]])
        add(("irb.wire.external",), access[:1])
    return found


def check_verify(path, manifest, event):
    found, wanted = Counter((check["id"], check["node"]) for check in event["checks"]), layout(manifest)
    assert found == wanted, (sorted((found - wanted).elements()), sorted((wanted - found).elements()))
    items = [Path(item).parts for check in event["checks"] for item in check["evidence"].split()]
    assert len({parts[:2] for parts in items}) == 1 and {len(parts) for parts in items} == {5}, sorted(set(items))[:3]
    for check in event["checks"]:
        owners = {Path(item).parts[2:4] for item in check["evidence"].split()}
        assert check["id"].startswith("irb.wire.") or owners == {(check["node"], check["id"])}, (check["id"], owners)
    check_routes(manifest, {(check["id"], check["node"]): check["observed"] for check in event["checks"]})
    for check in event["checks"]:
        if check["id"].startswith("irb.wire."):
            replay_wire(path, manifest, check)


def paths(rows, *keys):
    return [[row[key] for key in keys] for row in rows]


def check_routes(manifest, seen):
    irb, info, external = manifest["irb"], manifest["nodes"], manifest["irb"]["external"]
    leaves, routers = nodes(manifest, "leaf"), nodes(manifest, "spine", "leaf")
    rrs = sorted(info[spine]["router_id"] for spine in nodes(manifest, "spine"))
    hosts = {leaf: info[access["host"]] for leaf, access in irb["access"].items()}
    fabric = {prefix for node in routers for prefix in loopbacks(manifest, node)}
    for node in routers:
        remote = {prefix for leaf in leaves if leaf != node for prefix in loopbacks(manifest, leaf)}
        for kind in ("bgp", "kernel"):
            assert remote <= set(seen[f"underlay.{kind}-routes", node]["routes"]) <= fabric, (kind, node)

    for viewer in leaves:
        imet = {rd: {prefix: paths(rows, "peer", "nexthop", "rts") for prefix, rows in found.items()}
                for rd, found in seen["irb.imet", viewer].items()}
        assert imet == {
            info[leaf]["rd"]: {f"[3]:[0]:[32]:[{info[leaf]['vtep']}]": [
                [peer, info[leaf]["vtep"], [access["rt"]]] for peer in (["0.0.0.0"] if leaf == viewer else rrs)]}
            for leaf, access in irb["access"].items()
        }, viewer

    type5 = None
    if external:
        approved = ip_network(external["approved"])
        type5 = f"[5]:[0]:[{approved.prefixlen}]:[{approved.network_address}]"
    for node in routers:
        assert seen["irb.type5-routes", node] == ({info[external["border"]]["l3rd"]: [type5]} if external else {}), node

    for access in irb["access"].values():
        resolved = seen["irb.gateway", access["host"]]
        assert (resolved["gateway"], resolved["mac"]) == (access["gateway"], access["gateway_mac"]), access["host"]
    if irb["case"] == "stretched":
        assert len({(access["gateway"], access["gateway_mac"]) for access in irb["access"].values()}) == 1
        for leaf, access in irb["access"].items():
            (remote,) = set(irb["access"]) - {leaf}
            rows = seen["overlay.type2-paths", leaf]["paths"]
            assert paths(rows, "peer", "nexthop", "rts") == [[rr, info[remote]["vtep"], [access["rt"]]] for rr in rrs], leaf
        return

    for viewer in leaves:
        macip = seen["irb.type2-macip", viewer]
        want = {f"[2]:[0]:[48]:[{host['mac']}]:[32]:[{host['ip']}]": leaf for leaf, host in hosts.items() if leaf != viewer}
        assert sorted(macip) == sorted(want), viewer
        for prefix, leaf in want.items():
            rts = sorted([irb["access"][leaf]["rt"], irb["l3rt"]])
            assert macip[prefix]["rds"] == [info[leaf]["rd"]], (viewer, prefix)
            assert paths(macip[prefix]["paths"], "peer", "nexthop", "rts", "rmacs") == [
                [rr, info[leaf]["vtep"], rts, [info[leaf]["rmac"]]] for rr in rrs], (viewer, prefix)
        routes = {f"{host['ip']}/32": info[leaf]["vtep"] for leaf, host in hosts.items() if leaf != viewer}
        if external:
            [handoff] = [link.peer_ip for link in node_links(manifest, external["border"]) if link.peer == external["ce"]]
            routes[external["approved"]] = handoff if viewer == external["border"] else info[external["border"]]["vtep"]
        kernel = {prefix: [row["gateway"] for row in rows] for prefix, rows in seen["irb.vrf-kernel", viewer].items()}
        assert kernel == {prefix: [gateway] for prefix, gateway in routes.items()}, viewer
    if external:
        check_ce(manifest, seen, type5, rrs)


def check_ce(manifest, seen, type5, rrs):
    external, info = manifest["irb"]["external"], manifest["nodes"]
    border, ce = external["border"], external["ce"]
    for leaf in manifest["irb"]["access"]:
        route = seen["irb.type5-paths", leaf][type5]
        assert route["rds"] == [info[border]["l3rd"]], leaf
        assert paths(route["paths"], "peer", "nexthop", "rts", "rmacs", "aspath") == [
            [rr, info[border]["vtep"], [manifest["irb"]["l3rt"]], [info[border]["rmac"]],
             [{"type": "as-sequence", "list": [info[ce]["asn"]]}]] for rr in rrs], leaf
    both = sorted([external["approved"], external["rejected"]])
    imported = seen["ce.import", border]
    assert seen["ce.originate", ce]["advertised"] == both and sorted(imported["received"]) == both, ce
    assert list(imported["accepted"]) == [external["approved"]] and imported["counters"]["filteredPrefixCounter"] == 1, border
    assert seen["ce.return", border]["advertised"] == [external["return_prefix"]], border
    [address] = [link.peer_ip for link in node_links(manifest, ce) if link.peer == border]
    learned = seen["ce.return", ce]["learned"]
    assert {prefix: [row["nexthops"] for row in rows] for prefix, rows in learned.items()} == {
        external["return_prefix"]: [[address]]}, (ce, learned)


def model(manifest, check_id):
    irb, info = manifest["irb"], manifest["nodes"]
    (a, sa), (b, sb) = sides(manifest)

    def access(side):
        return frozenset({(side.leaf, side.access)})

    def uplinks(side):
        return frozenset((side.leaf, iface) for iface in side.uplinks)

    if check_id == "irb.wire.gateways":
        flows = [Flow(side.host, side.ip, seg["gateway"], (Hop(access(side), (side.mac, seg["gateway_mac"]), (TTL, TTL)),))
                 for side, seg in ((a, sa), (b, sb))]
        lan = access(a) | access(b)
        return flows, lan | uplinks(a) | uplinks(b), {sa["gateway"]: lan, sa["gateway_mac"]: lan}
    first = Hop(access(a), (a.mac, sa["gateway_mac"]), (TTL, TTL - 2))
    if check_id == "irb.wire.hosts":
        if irb["case"] == "stretched":
            macs = (a.mac, b.mac)
            hops = (Hop(access(a), macs, (TTL, TTL)), Hop(uplinks(a), macs, (TTL, TTL), (a.vtep, b.vtep, sa["vni"])),
                    Hop(access(b), macs, (TTL, TTL)))
        else:
            hops = (first, Hop(uplinks(a), (info[a.leaf]["rmac"], info[b.leaf]["rmac"]), (TTL - 1, TTL - 1),
                               (a.vtep, b.vtep, irb["l3vni"])), Hop(access(b), (sb["gateway_mac"], b.mac), (TTL - 2, TTL)))
        return [Flow(a.host, a.ip, b.ip, hops)], access(a) | uplinks(a) | access(b), {}
    assert check_id == "irb.wire.external", check_id
    ext = irb["external"]
    border, ce = ext["border"], ext["ce"]
    handoff = [frozenset((node, link.interface) for link in node_links(manifest, node) if link.peer == peer)
               for node, peer in ((border, ce), (ce, border))]
    approved = Flow(a.host, a.ip, ext["approved_ip"], (
        first,
        Hop(uplinks(a), (info[a.leaf]["rmac"], info[border]["rmac"]), (TTL - 1, TTL - 1),
            (a.vtep, info[border]["vtep"], irb["l3vni"])),
        *(Hop(taps, (ext["border_mac"], ext["ce_mac"]), (TTL - 2, TTL)) for taps in handoff),
    ))
    rejected = Flow(a.host, a.ip, ext["rejected_ip"], (first._replace(ttls=(TTL, None)),))
    return [approved, rejected], access(a) | uplinks(a) | handoff[0] | handoff[1], {ext["rejected_ip"]: access(a)}


def replay_wire(path, manifest, check):
    flows, taps, guarded = model(manifest, check["id"])
    files = {Path(item).parts[2:]: path / item for item in check["evidence"].split()}
    assert {owner for owner, _, _ in files} == {node for node, _ in taps} | {flow.host for flow in flows}, check["id"]
    assert {check_id for _, check_id, _ in files} == {check["id"]}, check["id"]
    statuses = check["observed"]["taps"]
    assert sorted(statuses) == sorted(f"{node} {iface}" for node, iface in taps), check["id"]
    seen = {}
    for node, iface in taps:
        pcap, log, saved = (files[node, check["id"], f"{iface}.{kind}"] for kind in ("pcap", "log", "json"))
        text = log.read_text()
        records, status = capture_frames_and_status(f"listening on {iface}," in text.partition("\n")[0], pcap.read_bytes(), text)
        (peer,) = [link.peer for link in node_links(manifest, node) if link.interface == iface]
        decode = decode_wire if manifest["nodes"][peer]["role"] == "spine" else decode_access
        seen[node, iface] = [decode(record, with_ttl=True) for record in records]
        assert status["complete"] and status.items() <= statuses[f"{node} {iface}"].items(), (check["id"], node, iface)
        assert None not in seen[node, iface] and json.loads(saved.read_text()) == seen[node, iface], (check["id"], node, iface)
        if decode is decode_wire and check["id"] != "irb.wire.hosts":
            if check["id"] == "irb.wire.external":
                remote = manifest["irb"]["external"]["border"]
            else:
                (remote,) = [side.leaf for side, _ in sides(manifest) if side.leaf != node]
            endpoints = (manifest["nodes"][node]["vtep"], manifest["nodes"][remote]["vtep"])
            irb.decode_pins(seen[node, iface], records)
            requests = [p["pin"] for p in seen[node, iface] if irb.pin_request(p, *endpoints)]
            assert len(requests) == 1, (check["id"], node, iface, requests)

    for flow in flows:
        answered = flow.hops[0].ttls[1] is not None
        log = files[flow.host, check["id"], f"ping-{flow.dst}.txt"].read_text()
        assert ping_counts(log) == (len(SEQS), len(SEQS) if answered else 0), (check["id"], flow.dst)
        for hop in flow.hops:
            near, far, vni = hop.tunnel or (None, None, None)
            want = Counter()
            for seq in SEQS:
                want[("request", seq, flow.src, flow.dst, *hop.macs, hop.ttls[0], near, far, vni)] += 1
                if answered:
                    want[("reply", seq, flow.dst, flow.src, *hop.macs[::-1], hop.ttls[1], far, near, vni)] += 1
            got = Counter((ECHO[packet["kind"]], packet["icmp_seq"], *(packet.get(key) for key in FIELDS))
                          for tap in hop.taps for packet in seen[tap]
                          if packet.get("kind") in ECHO and {packet["inner_src"], packet["inner_dst"]} == {flow.src, flow.dst})
            assert got == want, (check["id"], flow.dst, sorted(hop.taps), sorted((got - want).elements()),
                                 sorted((want - got).elements()))

    vnis = {hop.tunnel[2] for flow in flows for hop in flow.hops if hop.tunnel}
    tunnelled = {packet["vni"] for packets in seen.values() for packet in packets if "vni" in packet}
    assert tunnelled == vnis or not vnis, (check["id"], tunnelled)
    leaks = [(tap, packet) for tap, packets in seen.items() for packet in packets
             for value, allowed in guarded.items() if tap not in allowed and value in packet.values()]
    assert not leaks, (check["id"], leaks[:3])
    if check["id"] == "irb.wire.gateways":
        for flow in flows:
            (hop,) = flow.hops
            (tap,) = hop.taps
            answers = [p for p in seen[tap] if p["kind"] == "arp-reply" and (p["inner_src"], p["inner_dst"]) == (flow.dst, flow.src)]
            macs = {p["inner_src_mac"] for p in seen[tap] if p["inner_src"] == flow.dst}
            assert answers and macs == {hop.macs[1]}, (flow.host, macs)


def streams(manifest, scenario):
    assert scenario in LABS[manifest["lab"]].scenarios, scenario
    (a, _), (b, _) = sides(manifest)
    if scenario == "type5-withdraw":
        return {"probe": (a.host, a.ip, manifest["irb"]["external"]["approved_ip"], "outage"),
                "control": (a.host, a.ip, b.ip, "uninterrupted")}
    return {"probe": (a.host, a.ip, b.ip, "outage"), "control": (a.leaf, a.vtep, b.vtep, "uninterrupted")}


def check_fault(path, manifest, event):
    checks = {check["id"]: check for check in event["checks"]}
    assert len(checks) == len(event["checks"]) and set(STATE) <= checks.keys(), sorted(set(STATE) - checks.keys())
    for flow, (node, src, dst, _) in streams(manifest, event["scenario"]).items():
        assert {check["node"] for check in event["checks"] if check["id"].startswith(f"fault.{flow}.")} == {node}, flow
        stream = json.loads((path / checks[f"fault.{flow}.clock"]["evidence"]).read_text())
        header = PING.search((path / stream["log"]).read_text(errors="replace"))
        assert header and header.groups() == (dst, src), (flow, header and header.groups())
