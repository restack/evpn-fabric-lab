import json
import re
from pathlib import Path

from scripts import verify_irb, verify_overlay, verify_static, verify_tenants_links, verify_underlay
from scripts import verify_tenants_routes as routes, verify_tenants_wire as wire
from scripts.tenants import LEAVES, pair
from scripts.verify import Session
from scripts.verify_capture import capture_frames_and_status, decode_access
from scripts.verify_irb_wire import BROADCAST, WINDOW_S, Tap
from scripts.verify_tenants import gateway_echoes, gateway_frames, gateway_ping
from scripts.verify_underlay import PING, PING_COUNT, nodes, ping_counts


def command_name(*words):
    return re.sub(r"[^A-Za-z0-9.]+", "-", " ".join(words)).strip("-")[:120]


def files(path, check):
    saved = {}
    for item in check["evidence"].split():
        parts = Path(item).parts
        assert len(parts) == 5 and ".." not in parts, item
        root, _, node, kind, name = parts
        assert root == "verify" and kind == check["id"], item
        assert (node, name) not in saved and (path / item).is_file(), item
        saved[node, name] = path / item
    return saved


def captures(manifest, saved, observed, taps, traffic=False):
    owners = {mac: tenant["vrf"] for tenant in manifest["tenancy"]["tenants"]
              for row in tenant["access"].values()
              for mac in (row["gateway_mac"], manifest["nodes"][row["host"]]["mac"])}
    ports = {Tap(leaf, row["port"]): tenant["vrf"] for tenant in manifest["tenancy"]["tenants"]
             for leaf, row in tenant["access"].items()}
    tunnels = {row["vni"]: tenant["vrf"] for tenant in manifest["tenancy"]["tenants"]
               for row in tenant["access"].values()}
    assert observed["timely"] is True and 0 <= observed["stimuli_s"] < WINDOW_S
    assert set(observed["taps"]) == {tap.name for tap in taps}
    seen = {}
    for tap in taps:
        pcap, log, sidecar = (saved.pop((tap.node, f"{tap.iface}.{suffix}")) for suffix in ("pcap", "log", "json"))
        text = log.read_text()
        listening = f"listening on {tap.iface}," in text.partition("\n")[0]
        frames, status = capture_frames_and_status(listening, pcap.read_bytes(), text)
        assert status["complete"] and {**status, "malformed": 0} == observed["taps"][tap.name], tap
        packets = [wire.decode(frame, tap) if traffic else decode_access(frame, with_ttl=True) for frame in frames]
        assert None not in packets and packets == json.loads(sidecar.read_text()), tap
        if tap.uplink:
            for packet in packets:
                if packet.get("kind") in ("arp-request", "arp-reply"):
                    assert manifest["tenancy"]["case"] == "stretched", tap
                    sender = owners[packet["inner_src_mac"]]
                    assert sender == tunnels.get(packet["vni"]), tap
                    if packet["inner_dst_mac"] != BROADCAST:
                        assert owners[packet["inner_dst_mac"]] == sender, tap
        else:
            macs = {p[key] for p in packets for key in ("inner_src_mac", "inner_dst_mac")}
            assert {owners[mac] for mac in macs & owners.keys()} == {ports[tap]}, tap
        seen[tap] = packets
    return seen


def replay_wire(path, manifest, check):
    win = wire.window(manifest)
    saved, observed = files(path, check), check["observed"]
    seen = captures(manifest, saved, observed, win.taps, traffic=True)
    kinds = ("unicast", "broadcast") if manifest["tenancy"]["case"] == "stretched" else ("unicast",)
    assert len(seen) == 6
    assert set(observed["streams"]) == {
        f"{tenant['vrf']} {kind}" for tenant in manifest["tenancy"]["tenants"] for kind in kinds
    }
    probes = {s.name: s.flow.host for s in win.streams}
    probes.update({f"{p.tap.name} pin": p.tap.node for p in win.pins})
    for name, node in probes.items():
        log = saved.pop((node, name.replace(" ", "-") + ".txt"))
        ping = observed["stimuli"][name]
        assert ping_counts(log.read_text()) == (ping["transmitted"], ping["received"]), name
    assert not saved, saved
    passed, replay = wire.judge(manifest, seen, observed)
    assert passed, replay["streams"]
    assert json.loads(json.dumps(replay)) == observed
    assert check["expected"] == wire.expected(manifest)


def replay_gateways(path, manifest, check):
    ports = {Tap(leaf, row["port"]): row for tenant in manifest["tenancy"]["tenants"]
             for leaf, row in tenant["access"].items()}
    saved, observed = files(path, check), check["observed"]
    seen = captures(manifest, saved, observed, ports)
    assert not wire.stray_arp(manifest, seen)
    addresses = {row["gateway"] for row in ports.values()}
    resolution, stimuli = {}, {}
    legacy = any(name.startswith("ping-") for _, name in saved)
    for tap, row in ports.items():
        host, gw = row["host"], row["gateway"]
        node = manifest["nodes"][host]
        ip, mac = node["ip"], node["mac"]
        resolution[host] = [
            {"kind": "arp-request", "src": ip, "dst": gw, "src_mac": mac, "dst_mac": BROADCAST, "vlan": None},
            {"kind": "arp-reply", "src": gw, "dst": ip, "src_mac": row["gateway_mac"], "dst_mac": mac, "vlan": None},
        ]
        assert gateway_frames(seen[tap], addresses) == resolution[host], host
        assert gateway_echoes(seen[tap], node, row), host
        stimuli[host] = {"src": ip, "dst": gw, "transmitted": PING_COUNT, "received": PING_COUNT}
        flush = command_name("ip", "neigh", "flush", "to", gw, "dev", row["host_if"])
        saved.pop((host, flush + ".txt"))
        command = (*PING, "-I", ip, gw) if legacy else gateway_ping(ip, gw, row["host_if"])
        log = saved.pop((host, command_name(*command) + ".txt"))
        assert ping_counts(log.read_text()) == (PING_COUNT, PING_COUNT), host
    assert not saved, saved
    assert observed["resolution"] == resolution and observed["stimuli"] == stimuli
    assert check["expected"] == {"resolution": resolution, "stimuli": stimuli, "timely": True, "window_s": WINDOW_S}


class Replay(Session):
    def __init__(self, path, manifest, checks):
        self.path, self.manifest, self.checks = path, manifest, checks

    def check(self, kind, node, expected, probe):
        check = self.checks[kind, node]
        self.saved = files(self.path, check)
        passed, observed = probe()
        assert passed and not self.saved, (kind, node, observed)
        assert check["expected"] == expected and check["observed"] == observed, (kind, node)
        return check

    def exec(self, node, *argv):
        words = argv[2:] if argv[:2] == ("vtysh", "-c") else argv
        name = command_name(*words)
        if error := self.saved.pop((node, name + ".err"), None):
            raise RuntimeError(error.read_text().strip())
        suffix = ".json" if "-j" in words or "json" in words[-1].split() else ".txt"
        key = node, name + suffix
        assert key in self.saved, key
        return self.saved.pop(key).read_text()


def replay_fabric(path, manifest, checks):
    session = Replay(path, manifest, checks)
    list(verify_underlay.checks(session))
    for spine in nodes(manifest, "spine"):
        verify_static.link_mtu(session, "tenants.link-mtu", spine)
    for router in nodes(manifest, "spine", "leaf"):
        verify_overlay._sessions(session, router)
    for leaf in LEAVES:
        list(verify_tenants_links.checks(session, leaf))
    for tenant in manifest["tenancy"]["tenants"]:
        for row in tenant["access"].values():
            verify_irb.gateway(session, row, check_id="tenants.gateway")
    list(routes.checks(session))


def layout(manifest):
    tenants = pair(manifest)
    wanted = {(wire.CHECK_ID, LEAVES[0]), ("tenants.gateway-arp", ",".join(LEAVES))}
    wanted.update(("tenants.link-mtu", node) for node in nodes(manifest, "spine"))
    wanted.update(("tenants.gateway", row["host"]) for tenant in tenants for row in tenant["access"].values())
    for node in nodes(manifest, "spine", "leaf"):
        wanted.update((kind, node) for kind in ("underlay.bgp-sessions", "underlay.bgp-routes",
                                                "underlay.kernel-routes", "overlay.evpn-sessions"))
    for leaf in LEAVES:
        wanted.update((f"underlay.{name}", leaf) for name in
                      ("bgp-ecmp", "zebra-ecmp", "kernel-ecmp", "route-get", "ping-router", "ping-vtep"))
        wanted.update((f"tenants.{name}", leaf) for name in
                      ("vni", "links", "type2", "type3", "type5", "macs", "flood", "vrf-bgp", "vrf-fib",
                       "vrf-kernel", "rmac-neighbors", "rmac-fdb"))
        for tenant in tenants:
            wanted.add((f"tenants.isolation.{tenant['vrf']}", leaf))
            if manifest["tenancy"]["case"] == "stretched":
                wanted.add((f"tenants.anycast-fdb.{tenant['vrf']}", leaf))
    return wanted


def check_verify(path, manifest, event):
    checks = {(c["id"], c["node"]): c for c in event["checks"]}
    wanted = layout(manifest)
    assert len(checks) == len(event["checks"]), "duplicate check"
    assert checks.keys() == wanted, checks.keys() ^ wanted
    stamps = {Path(item).parts[:2] for c in checks.values() for item in c["evidence"].split()}
    assert len(stamps) == 1, stamps
    for (kind, node), check in checks.items():
        assert check["passed"], (kind, node)
        if kind == wire.CHECK_ID:
            replay_wire(path, manifest, check)
        elif kind == "tenants.gateway-arp":
            replay_gateways(path, manifest, check)
        else:
            assert {owner for owner, _ in files(path, check)} == {node}, (kind, node)
            if kind.startswith("tenants."):
                assert check["expected"] == check["observed"], (kind, node)
    replay_fabric(path, manifest, checks)
