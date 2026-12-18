import json
import time
from collections import Counter
from pathlib import Path

from scripts import fault_evpn, verify_arp
from scripts.fault import LEAF, REMOTE, undo
from scripts.fault_imet import ARPING_COUNT, MIN_PAIRS, arping_counts, unicast_pairs
from scripts.fault_wire import edge
from scripts.lab import check_identity, now, open_run, require_running, write_json
from scripts.verify_capture import capture_frames_and_status, decode_access, decode_wire
from scripts.verify_overlay import ZERO_MAC
from scripts.verify_underlay import nodes

LAB = "03-evpn-l2"
COLD_S = 45
COLD = "cold-imet.json"
BROADCAST = "ff:ff:ff:ff:ff:ff"
PHASES = ("before", "during", "after")
REFLECTED = ("overlay.type3-paths", "overlay.type2-paths", "svi.macip-paths", "svi.macip-absent-before",
             "svi.macip-withdrawn")
L2_LAYOUT = {
    "router": ("underlay.bgp-sessions", "underlay.bgp-routes", "underlay.kernel-routes", "overlay.evpn-sessions",
               "l2.vxlan-inventory"),
    "leaf": ("underlay.bgp-ecmp", "underlay.zebra-ecmp", "underlay.kernel-ecmp", "underlay.route-get",
             "underlay.ping-router", "underlay.ping-vtep", "l2.svd", "l2.no-svi", "l2.local-vni", "overlay.type3-paths",
             "overlay.flood-list", "l2.routes-before-traffic", "l2.tunnels-before-traffic", "l2.routes-after-traffic",
             "l2.tunnels-after-traffic"),
    "remote": ("overlay.type2-paths", "overlay.remote-mac"),
    "host": ("overlay.host-ping",),
    "exchange": ("arp.first-exchange",),
}
SVI_LAYOUT = {
    "leaf": ("svi.state-before", "svi.non-routing", "svi.setup", "svi.ready", "svi.suppress-on", "svi.state-after"),
    "local": ("svi.local-neighbor",),
    "remote": ("svi.macip-absent-before", "svi.macip-paths", "svi.remote-neighbor", "svi.macip-withdrawn"),
    "host": ("svi.local-ping",),
    "exchange": ("arp.svi-exchange", "arp.suppressed-exchange"),
    "leaves": ("svi.arp-with-svi", "svi.arp-suppressed", "svi.restore"),
}


def attached(manifest, leaf):
    return [host for host in nodes(manifest, "host") if edge(manifest, host).leaf == leaf]


def layout(manifest, learn):
    leaves, hosts = nodes(manifest, "leaf"), nodes(manifest, "host")
    scopes = {
        "router": nodes(manifest, "spine", "leaf"),
        "leaf": leaves,
        "local": [leaf for leaf in leaves for _ in attached(manifest, leaf)],
        "remote": [leaf for leaf in leaves for host in hosts if host not in attached(manifest, leaf)],
        "host": hosts,
        "exchange": [edge(manifest, hosts[0]).leaf],
        "leaves": [",".join(leaves)],
    }
    tables = (L2_LAYOUT, SVI_LAYOUT) if learn else (L2_LAYOUT,)
    return Counter((check, node) for table in tables for scope, ids in table.items() for check in ids
                   for node in scopes[scope])


def cold_commands(manifest):
    return {"routes": ("vtysh", "-c", "show bgp l2vpn evpn route detail json"),
            "zebra": ("vtysh", "-c", f"show evpn vni {manifest['evpn']['vni']} json"),
            "fdb": ("bridge", "-j", "fdb", "show")}


def cold_view(manifest, leaf, replies):
    info, evpn = manifest["nodes"], manifest["evpn"]
    [remote] = [other for other in nodes(manifest, "leaf") if other != leaf]
    vtep, macs = info[remote]["vtep"], {info[host]["mac"] for host in nodes(manifest, "host")}
    routes, zebra, fdb = replies["routes"], replies["zebra"], replies["fdb"]
    imet = routes.get(info[remote]["rd"], {}).get(f"[3]:[0]:[32]:[{vtep}]", {})
    paths = [path for group in imet.get("paths", []) for path in (group if isinstance(group, list) else [group])]
    expected = {
        "imet": [[rr, vtep, True] for rr in sorted(info[spine]["router_id"] for spine in nodes(manifest, "spine"))],
        "type2": [], "her": [{"ip": vtep, "flood": "HER"}], "zebra_macs": 0,
        "flood": [{"ifname": evpn["vxlan"], "dst": vtep, "src_vni": evpn["vni"]}], "host_rows": [],
    }
    observed = {
        "imet": sorted([path["peer"]["peerId"], path["nexthops"][0]["ip"], path["valid"]] for path in paths),
        "type2": sorted(prefix for table in routes.values() if isinstance(table, dict) for prefix in table
                        if prefix.startswith("[2]:")),
        "her": zebra.get("remoteVteps"),
        "zebra_macs": zebra.get("numMacs"),
        "flood": [{key: row.get(key) for key in ("ifname", "dst", "src_vni")} for row in fdb if row["mac"] == ZERO_MAC],
        "host_rows": [row for row in fdb if row["mac"] in macs],
    }
    return {"expected": expected, "observed": observed, "passed": observed == expected}


def record_cold(path):
    run = open_run(path, LAB)
    check_identity(run)
    require_running(run)
    commands, start = cold_commands(run.manifest), time.monotonic()
    while True:
        replies = {leaf: {name: json.loads(run.exec(leaf, *argv)) for name, argv in commands.items()}
                   for leaf in nodes(run.manifest, "leaf")}
        cold = all(cold_view(run.manifest, leaf, reply)["passed"] for leaf, reply in replies.items())
        if cold or time.monotonic() - start >= COLD_S:
            break
        time.sleep(0.5)
    write_json(path / COLD, {"at": now(), "waited_s": round(time.monotonic() - start, 3),
                             "commands": {name: " ".join(argv) for name, argv in commands.items()}, "replies": replies})


def check_cold(path, manifest, first):
    saved = json.loads((path / COLD).read_text())
    assert saved["commands"] == {name: " ".join(argv) for name, argv in cold_commands(manifest).items()}
    assert sorted(saved["replies"]) == nodes(manifest, "leaf")
    for leaf, replies in saved["replies"].items():
        view = cold_view(manifest, leaf, replies)
        assert view["passed"], (leaf, view)
    assert first["command"] == "verify"
    for check in first["checks"]:
        if check["id"] == "l2.routes-before-traffic":
            assert not [key for _, key in check["observed"]["routes"] if key.startswith("[2]:")], check
        if check["id"] == "l2.tunnels-before-traffic":
            assert {row["mac"] for row in check["observed"]["destinations"]} == {ZERO_MAC}, check


def rr_paths(manifest, origin):
    evpn, info = manifest["evpn"], manifest["nodes"][origin]
    return [{"peer": rr, "nexthop": info["vtep"], "rts": [evpn["rt"]], "originator": info["router_id"],
             "clusters": [rr], "locPrf": evpn["local_preference"], "valid": True}
            for rr in sorted(manifest["nodes"][spine]["router_id"] for spine in nodes(manifest, "spine"))]


def type2(manifest, origin, with_ip=False):
    hosts = [manifest["nodes"][host] for host in attached(manifest, origin)]
    macs = [f"[2]:[0]:[48]:[{host['mac']}]" for host in hosts]
    return sorted(macs + [f"{mac}:[32]:[{host['ip']}]" for mac, host in zip(macs, hosts) if with_ip])


def replay_tap(tap, access, pcap, log):
    text = log.read_text()
    listening = f"listening on {tap}," in text.partition("\n")[0]
    records, status = capture_frames_and_status(listening, pcap.read_bytes(), text)
    assert status["complete"], (tap, status)
    decode = decode_access if tap == access else decode_wire
    return [decode(record) for record in records], status


def replay_arp(path, manifest, check):
    a = edge(manifest, nodes(manifest, "host")[0])
    taps = (a.access, *a.uplinks)
    files = {Path(item).name: path / item for item in check["evidence"].split() if Path(item).parts[-3] == a.leaf}
    assert check["node"] == a.leaf and sorted(check["expected"]["captures"]) == sorted(taps), check["id"]
    assert set(files) == {"decoded.json", *(f"{tap}.{kind}" for tap in taps for kind in ("pcap", "log"))}, check["id"]
    statuses, decoded = {}, {}
    for tap in taps:
        decoded[tap], statuses[tap] = replay_tap(tap, a.access, files[f"{tap}.pcap"], files[f"{tap}.log"])
    assert json.loads(files["decoded.json"].read_text()) == json.loads(json.dumps(decoded)), check["id"]
    seen = check["observed"]
    passed, replayed = verify_arp._judge(check["expected"], a.access, statuses, decoded, seen["neighbor"], seen["ping"],
                                         seen["stimulus_s"])
    assert passed and json.loads(json.dumps(replayed)) == seen, check["id"]
    crossed = 0 if check["id"] == "arp.suppressed-exchange" else 1
    copies = {leg: want["copies"] for leg, want in check["expected"]["arp"].items()}
    assert copies == dict.fromkeys(("request", "reply"), {"access": 1, "fabric": crossed}), check["id"]


def svi_undo(manifest, leaf):
    evpn, ifname = manifest["evpn"], manifest["svi"]["ifname"]
    return [[leaf, "bridge", "link", "set", "dev", evpn["vxlan"], "neigh_suppress", "off"],
            [leaf, "ip", "link", "del", "dev", ifname],
            [leaf, "bridge", "vlan", "del", "dev", evpn["bridge"], "vid", str(evpn["vlan"]), "self"]]


def check_reflected(manifest, check):
    [origin] = [leaf for leaf in nodes(manifest, "leaf") if manifest["nodes"][leaf]["rd"] == check["expected"]["rd"]]
    seen, wanted = check["observed"], rr_paths(manifest, origin)
    paths = sorted(seen["paths"], key=lambda path: path["peer"])
    assert origin != check["node"] and len(paths) == len(wanted), check
    assert all(want.items() <= path.items() for want, path in zip(wanted, paths)), check
    routes = {
        "overlay.type3-paths": [f"[3]:[0]:[32]:[{manifest['nodes'][origin]['vtep']}]"],
        "overlay.type2-paths": type2(manifest, origin),
        "svi.macip-paths": type2(manifest, origin, with_ip=True),
    }
    if check["id"] in routes:
        assert seen["prefixes"] == routes[check["id"]], check
    else:
        assert seen["macip"] == [], check


def svi_states(event):
    return {when: {c["node"]: c["observed"] for c in event["checks"] if c["id"] == f"svi.state-{when}"}
            for when in ("before", "after")}


def check_cleanup(manifest, event):
    [restore] = [check for check in event["checks"] if check["id"] == "svi.restore"]
    done = [[e["node"], *e["argv"]] for e in restore["observed"]["events"] if e["ok"] and "skipped" not in e]
    assert done == restore["expected"]["undone"], restore
    assert sorted(done) == sorted(cmd for leaf in nodes(manifest, "leaf") for cmd in svi_undo(manifest, leaf)), done
    states = svi_states(event)
    assert states["before"] == states["after"] and sorted(states["after"]) == nodes(manifest, "leaf"), states


def check_verify(path, manifest, event, learn):
    found, wanted = Counter((check["id"], check["node"]) for check in event["checks"]), layout(manifest, learn)
    assert found == wanted, (sorted((found - wanted).elements()), sorted((wanted - found).elements()))
    for check in event["checks"]:
        if check["id"] in REFLECTED:
            check_reflected(manifest, check)
        elif check["id"].startswith("arp."):
            replay_arp(path, manifest, check)
    if learn:
        check_cleanup(manifest, event)


def check_repeats(events):
    states = [svi_states(event) for event in events if event["command"] == "verify"]
    for earlier, later in zip(states, states[1:]):
        assert earlier["after"] == later["before"], (earlier["after"], later["before"])


def streams(scenario):
    return {"probe": ("hostb", "ip", "uninterrupted" if scenario == "imet-withdraw" else "outage"),
            "control": (REMOTE, "router_id" if scenario == "vtep-withdraw" else "vtep", "uninterrupted")}


def transitions(manifest, scenario):
    info, spines = manifest["nodes"], nodes(manifest, "spine")
    remote = info[REMOTE]
    imet, macs = f"[3]:[0]:[32]:[{remote['vtep']}]", [info[host]["mac"] for host in attached(manifest, REMOTE)]
    routes = [imet, *(f"[2]:[0]:[48]:[{mac}]" for mac in macs)]
    forgotten = {f"{LEAF}/vni/{route}" for route in routes} | {f"{LEAF}/zebra/her", f"{LEAF}/zebra/macs",
                                                               f"{LEAF}/fdb/{ZERO_MAC}"}
    forgotten |= {f"{LEAF}/{layer}/{mac}" for layer in ("macs", "fdb") for mac in macs}
    vtep = f"{remote['vtep']}/32"
    return {
        "imet-withdraw": {f"{node}/{key}" for node in (LEAF, REMOTE)
                          for key in (f"evpn/{remote['rd']}/{imet}", f"vni/{imet}", f"fdb/{ZERO_MAC}")}
        | {f"{LEAF}/zebra/her", f"{REMOTE}/config/vni"},
        "rt-mismatch": forgotten | {f"{LEAF}/rt/import", f"{LEAF}/config/vni"},
        "vtep-withdraw": forgotten | {f"{LEAF}/evpn/{remote['rd']}", f"{LEAF}/underlay/{vtep}", f"{LEAF}/routes/{vtep}",
                                      f"{REMOTE}/config/origination"}
        | {f"{spine}/evpn/{remote['rd']}/{route}" for spine in spines for route in routes},
    }[scenario]


def check_states(path, manifest, scenario, checks):
    fabric = fault_evpn.Fabric.from_manifest(manifest, LEAF, REMOTE)
    views, folders = {}, {}
    for phase in PHASES:
        check = checks[f"fault.state.{phase}"]
        value = check["observed"]["value"]
        views[phase] = json.loads((path / value["view"]).read_text())
        folder = folders[phase] = (path / check["expected"]["view"]).parent
        assert value["mismatch"] == {} and views[phase] == json.loads((path / check["expected"]["view"]).read_text())
        assert sorted(check["node"].split(",")) == sorted(views[phase]), check["node"]
        expected = fault_evpn.expect(fabric, scenario, phase)
        assert views[phase] == expected, (scenario, phase)
        commands = fault_evpn.commands_for(expected, manifest["evpn"]["vni"])
        raw = {}
        for node, layers in commands.items():
            files = {layer: folder / node / fault_evpn.response_file(layer, argv) for layer, argv in layers.items()}
            assert set(files.values()) == set((folder / node).iterdir()), (phase, node)
            raw[node] = {layer: file.read_text() for layer, file in files.items()}
        assert fault_evpn.observe(raw, fabric, commands) == views[phase], (scenario, phase)
    assert views["before"] == views["after"]
    for leaf in nodes(manifest, "leaf"):
        config = f"{leaf}/show-running-config.txt"
        assert (folders["before"] / config).read_bytes() == (folders["after"] / config).read_bytes(), config
    changed = set(fault_evpn.diff(views["before"], views["during"]))
    assert changed == transitions(manifest, scenario), sorted(changed ^ transitions(manifest, scenario))
    return changed


def check_imet(path, manifest, check):
    a, b = (edge(manifest, host) for host in nodes(manifest, "host"))
    seen, observed = {}, check["observed"]
    assert check["node"] == a.leaf and sorted(observed["taps"]) == sorted((a.access, *a.uplinks))
    for tap, status in observed["taps"].items():
        seen[tap], replayed = replay_tap(tap, a.access, path / status["pcap"], path / status["log"])
        assert replayed.items() <= status.items() and status["malformed"] == 0 and None not in seen[tap], tap
        assert json.loads((path / status["decoded"]).read_text()) == seen[tap], tap
    asked = {"kind": "arp-request", "inner_src_mac": a.mac, "inner_dst_mac": BROADCAST, "inner_src": a.ip,
             "inner_dst": b.ip}

    def count(taps, **fields):
        return sum(fields.items() <= packet.items() for tap in taps for packet in seen[tap] if packet)

    vni = manifest["evpn"]["vni"]
    assert count([a.access], **asked) == observed["broadcasts"] >= ARPING_COUNT
    assert count(a.uplinks, **asked) == observed["crossed"] == 0
    wire = [packet for tap in a.uplinks for packet in seen[tap]]
    assert len(unicast_pairs(a, b, vni, seen[a.access], wire)) == observed["echo_pairs"] >= MIN_PAIRS
    arping = observed["arping"]
    assert observed["timely"] and arping["exit"] == 1
    assert arping_counts((path / arping["log"]).read_text()) == (arping["sent"], arping["received"])
    assert arping["received"] is not None and arping["received"] <= observed["unicast_requests"]


def check_fault(path, manifest, event):
    scenario, checks = event["scenario"], {check["id"]: check for check in event["checks"]}
    extra = {"imet-withdraw": "fault.imet-broadcast", "vtep-withdraw": "fault.path.unreachable"}.get(scenario)
    required = {"fault.inject", "fault.restore", *(f"fault.state.{phase}" for phase in PHASES), *([extra] if extra else [])}
    assert len(checks) == len(event["checks"]) and required <= checks.keys(), sorted(required - checks.keys())
    changed = check_states(path, manifest, scenario, checks)
    inject, restore = checks["fault.inject"], checks["fault.restore"]
    assert {key.split("/")[0] for key in changed if "/config/" in key} == {inject["node"]}
    applied, restored = inject["expected"], restore["observed"]["restored"]
    assert [event["ok"] for event in inject["observed"]] == [True] * len(applied)
    assert restored == restore["expected"]["restored"] and [line[-1] for line in restored] == [
        undo(line[-1]) for line in reversed(applied)]
    tenant = checks["fault.probe.fault"]["observed"]
    if scenario == "imet-withdraw":
        check_imet(path, manifest, checks[extra])
        assert tenant["lost"] == 0 and tenant["replied"] == tenant["probes"] >= 20
    else:
        assert tenant["dark"]["probes"] >= 3 and tenant["dark"]["replied"] == 0
    for phase in ("fault", "repair"):
        control = checks[f"fault.control.{phase}"]["observed"]
        assert control["probes"] >= 20 and control["lost"] == 0
