import contextlib
import copy
import json
import struct
import subprocess
import types

import pytest
import yaml

from scripts import lab as lab_module, render
from scripts.verify import Session
from scripts.verify_underlay import PING
from tests.integration import test_imet_join as join
from tests.unit.test_lab import FakeHost
from tests.unit.test_verify_overlay import FakeRun, ether, ip, mac, pcap, vxlan

LEAVES = {"leaf1": ("10.255.0.11", "10.254.0.11"), "leaf2": ("10.255.0.12", "10.254.0.12"), "leaf3": ("10.255.0.14", "10.254.0.14")}
SPINES = {"10.255.0.1": "spine1", "10.255.0.2": "spine2"}
EXISTING, ALL = ["leaf1", "leaf2"], ["leaf1", "leaf2", "leaf3"]
ROUTES = ("vtysh", "-c", "show bgp l2vpn evpn route detail type 3 json")
ZEBRA = ("vtysh", "-c", "show evpn vni 10010 json")
FDB = ("bridge", "-j", "fdb", "show")
CONFIG = ("vtysh", "-c", "show running-config")
ARPING = ("arping", "-b", "-s", "192.168.10.11", "-c", "3", "-w", "4", "-I", "eth1", "192.168.10.12")
ZERO, BROADCAST = "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"
A, B = ("02:00:00:00:10:11", "192.168.10.11"), ("02:00:00:00:10:12", "192.168.10.12")
RECORDED_FRAME = bytes.fromhex(
    "aac1ab674522aac1ab4afae008004500004e5bc700003f1109c40afe000b0afe000ee6d212b5003afe1f0800000000271a00"
    "ffffffffffff02000000101108060001080006040001020000001011c0a80a0bffffffffffffc0a80a0c"
)
RECORDED_ARPING = (
    "ARPING 192.168.10.12 from 192.168.10.11 eth1\n"
    + "Unicast reply from 192.168.10.12 [02:00:00:00:10:12]  0.701ms\n" * 3
    + "Sent 3 probes (3 broadcast(s))\nReceived 3 response(s)\n"
)
FLOOD = {
    "before": {"leaf1": ["10.254.0.12"], "leaf2": ["10.254.0.11"]},
    "joined": {"leaf1": ["10.254.0.12", "10.254.0.14"], "leaf2": ["10.254.0.11", "10.254.0.14"],
               "leaf3": ["10.254.0.11", "10.254.0.12"]},
    "left": {"leaf1": ["10.254.0.12"], "leaf2": ["10.254.0.11"]},
}


@pytest.fixture(scope="module")
def original():
    return yaml.safe_load(render.INVENTORY.read_text())


@pytest.fixture(scope="module")
def manifest(original, tmp_path_factory):
    out = tmp_path_factory.mktemp("join")
    (out / "fabric.yaml").write_text(yaml.safe_dump(join.with_leaf3(original)))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(render, "INVENTORY", out / "fabric.yaml")
        patch.setitem(render.SHAPE, "leaf3", "leaf")
        return render.render("03-evpn-l2", "t", out / "run")


def reflected(origin, rr, **changes):
    router_id, vtep = LEAVES[origin]
    path = {
        "aspath": {"string": "Local", "segments": [], "length": 0}, "origin": "IGP", "locPrf": 175, "valid": True,
        "multipath": True, "extendedCommunity": {"string": "RT:65530:10010 ET:8"}, "originatorId": router_id,
        "clusterList": {"list": [rr]}, "pmsi": {"tunnelType": "Ingress Replication", "label": 10010, "id": vtep},
        "nexthops": [{"ip": vtep, "hostname": SPINES[rr], "afi": "ipv4", "metric": 0, "accessible": True, "used": True}],
        "peer": {"peerId": rr, "routerId": rr, "hostname": SPINES[rr], "type": "external"},
    }
    return [{**path, **changes}]


def local(origin):
    router_id, vtep = LEAVES[origin]
    return [{
        "vni": "10010", "aspath": {"string": "Local", "segments": [], "length": 0}, "origin": "IGP", "weight": 32768,
        "valid": True, "sourced": True, "local": True, "extendedCommunity": {"string": "ET:8 RT:65530:10010"},
        "pmsi": {"tunnelType": "Ingress Replication", "label": 10010, "id": vtep},
        "nexthops": [{"ip": vtep, "hostname": origin, "afi": "ipv4", "metric": 0, "accessible": True, "used": True}],
        "peer": {"peerId": "0.0.0.0", "routerId": router_id},
    }]


def imet(origin, paths):
    router_id, vtep = LEAVES[origin]
    rd, prefix = f"{router_id}:10010", f"[3]:[0]:[32]:[{vtep}]"
    route = {"prefix": prefix, "prefixLen": 352, "rd": rd, "routeType": 3, "ethTag": 0, "ipLen": 32, "ip": vtep,
             "pathCount": len(paths), "multiPathCount": len(paths), "paths": paths, "flags": {"bestPathExists": True}}
    return {"rd": rd, prefix: route, "numRoutes": 1}


def flood_row(vtep, **changes):
    return {"mac": ZERO, "ifname": "vx0", "dst": vtep, "src_vni": 10010, "flags": ["self"], "state": "permanent", **changes}


def recorded(phase):
    members = ALL if phase == "joined" else EXISTING
    responses = {("hosta", ARPING): RECORDED_ARPING,
                 ("hosta", (*PING, "-I", A[1], B[1])): "3 packets transmitted, 3 received, 0% packet loss, time 405ms\n"}
    for leaf in members:
        routes = {f"{LEAVES[leaf][0]}:2": {}}
        for origin in members:
            paths = [local(origin)] if origin == leaf else [reflected(origin, rr) for rr in SPINES]
            routes[f"{LEAVES[origin][0]}:10010"] = imet(origin, paths)
        if phase == "left":
            routes["10.255.0.14:10010"] = {}
        remotes = [LEAVES[other][1] for other in members if other != leaf]
        responses[leaf, ROUTES] = {**routes, "numPrefix": len(members), "numPaths": 2 * len(members) - 1}
        responses[leaf, ZEBRA] = {
            "vni": 10010, "type": "L2", "vlan": 10, "bridge": "br0", "tenantVrf": "default", "vxlanInterface": "vx0",
            "vtepIp": LEAVES[leaf][1], "numRemoteVteps": len(remotes),
            "remoteVteps": [{"ip": vtep, "flood": "HER"} for vtep in reversed(remotes)],
        }
        responses[leaf, FDB] = [
            {"mac": "33:33:00:00:00:01", "ifname": "br0", "flags": ["self"], "state": "permanent"},
            {"mac": "8e:97:b9:80:d6:1d", "ifname": "vx0", "vlan": 10, "flags": [], "master": "br0", "state": "permanent"},
            *(flood_row(vtep) for vtep in remotes),
            {"mac": "aa:c1:ab:f1:c2:7d", "ifname": "eth3", "vlan": 10, "flags": [], "master": "br0", "state": "permanent"},
        ]
        responses[leaf, CONFIG] = f"Building configuration...\n\nCurrent configuration:\n!\nfrr version 10.7.1_git\nhostname {leaf}\n!\nend\n"
    return responses


def judge(tmp_path, manifest, responses, members, configs=None):
    return join.membership(Session(FakeRun(tmp_path, responses, manifest), 0), members, configs or {})


def failed(checks):
    return sorted({(check["id"], check["node"]) for check in checks if not check["passed"]})


def test_leaf3_takes_its_reserved_identity_and_subnets_only_under_the_scoped_shape(original, monkeypatch):
    grown = join.with_leaf3(original)

    assert original == yaml.safe_load(render.INVENTORY.read_text())
    assert "leaf3" not in grown["reserved"]["nodes"]
    assert not {"10.0.0.12/31", "10.0.0.14/31"} & set(grown["reserved"]["subnets"])
    with pytest.raises(ValueError, match="six lab nodes"):
        render.parse_inventory(grown)
    monkeypatch.setitem(render.SHAPE, "leaf3", "leaf")
    fabric = render.parse_inventory(grown)
    leaf3 = fabric.nodes["leaf3"]
    assert (leaf3.asn, str(leaf3.router_id), str(leaf3.vtep)) == (65104, "10.255.0.14", "10.254.0.14")
    assert [(port.name, port.peer, str(port.ip), str(port.peer_ip)) for port in fabric.ports("leaf3")] == [
        ("eth1", "spine1", "10.0.0.13", "10.0.0.12"), ("eth2", "spine2", "10.0.0.15", "10.0.0.14"),
    ]
    assert [(spine, port.name) for spine in SPINES.values() for port in fabric.ports(spine) if port.peer == "leaf3"] == [
        ("spine1", "eth3"), ("spine2", "eth3"),
    ]


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (lambda inventory: inventory["reserved"]["nodes"].pop("leaf3"), KeyError),
        (lambda inventory: inventory["reserved"]["subnets"].remove("10.0.0.14/31"), ValueError),
    ],
    ids=["leaf3-not-reserved", "subnet-not-reserved"],
)
def test_leaf3_needs_its_reservation_and_both_subnets(original, change, error):
    inventory = copy.deepcopy(original)
    change(inventory)
    with pytest.raises(error):
        join.with_leaf3(inventory)


def test_the_scoped_patch_keeps_inventory_validation(original, monkeypatch):
    grown = join.with_leaf3(original)
    grown["nodes"]["leaf3"]["vtep"] = "10.254.0.12"
    monkeypatch.setitem(render.SHAPE, "leaf3", "leaf")
    with pytest.raises(ValueError, match="overlaps"):
        render.parse_inventory(grown)


def test_the_scoped_render_adds_only_leaf3_and_its_uplinks(manifest):
    assert manifest["nodes"]["leaf3"] == {
        "role": "leaf", "asn": 65104, "router_id": "10.255.0.14", "vtep": "10.254.0.14", "rd": "10.255.0.14:10010",
    }
    assert sorted(manifest["nodes"]) == sorted([*render.SHAPE, "leaf3"])
    assert [(link["a"], link["a_if"], link["a_ip"], link["b_if"], link["b_ip"]) for link in manifest["links"] if link["b"] == "leaf3"] == [
        ("spine1", "eth3", "10.0.0.12", "eth1", "10.0.0.13"), ("spine2", "eth3", "10.0.0.14", "eth2", "10.0.0.15"),
    ]
    assert "leaf3" not in render.SHAPE and render.INVENTORY == render.ROOT / "inventory" / "fabric.yaml"


@pytest.mark.parametrize("phase", ["before", "joined", "left"])
def test_recorded_phases_pass_with_the_member_flood_lists(tmp_path, manifest, phase):
    members = ALL if phase == "joined" else EXISTING
    checks = judge(tmp_path, manifest, recorded(phase), members)

    assert failed(checks) == []
    assert {c["node"]: [vtep["ip"] for vtep in c["observed"]["zebra"]] for c in checks if c["id"] == "overlay.flood-list"} == FLOOD[phase]
    assert sorted((c["node"], c["expected"]["rd"]) for c in checks if c["id"] == "overlay.type3-paths") == sorted(
        (leaf, f"{LEAVES[remote][0]}:10010") for leaf in members for remote in members if remote != leaf
    )
    assert sorted(c["node"] for c in checks if c["id"] == "join.type3-withdrawn") == ([] if phase == "joined" else EXISTING)
    assert sorted(c["node"] for c in checks if c["id"] == "join.frr-config") == EXISTING


def leaf3_route(responses, leaf):
    return responses[leaf, ROUTES]["10.255.0.14:10010"]["[3]:[0]:[32]:[10.254.0.14]"]


def set_path(leaf, **changes):
    def change(responses):
        leaf3_route(responses, leaf)["paths"][0] = reflected("leaf3", "10.255.0.1", **changes)
    return change


def move_rd(responses):
    routes = responses["leaf1", ROUTES]
    routes["10.255.0.14:2"] = routes.pop("10.255.0.14:10010")


def zebra_vteps(leaf, vteps):
    def change(responses):
        responses[leaf, ZEBRA].update(numRemoteVteps=len(vteps), remoteVteps=vteps)
    return change


def readvertise(rd):
    def change(responses):
        responses["leaf2", ROUTES][rd] = imet("leaf3", [reflected("leaf3", rr) for rr in SPINES])
    return change


@pytest.mark.parametrize(
    ("phase", "change", "expected"),
    [
        ("joined", lambda r: leaf3_route(r, "leaf1")["paths"].pop(), [("overlay.type3-paths", "leaf1")]),
        ("joined", set_path("leaf2", extendedCommunity={"string": "RT:65530:10011 ET:8"}), [("overlay.type3-paths", "leaf2")]),
        ("joined", set_path("leaf1", nexthops=[{"ip": "10.254.0.13"}]), [("overlay.type3-paths", "leaf1")]),
        ("joined", set_path("leaf1", peer={}), [("overlay.type3-paths", "leaf1")]),
        ("joined", move_rd, [("overlay.type3-paths", "leaf1")]),
        ("joined", lambda r: r["leaf1", FDB][3].pop("src_vni"), [("overlay.flood-list", "leaf1")]),
        ("joined", lambda r: r["leaf2", FDB].__setitem__(3, flood_row("10.254.0.14", ifname="vxlan10010")),
         [("overlay.flood-list", "leaf2")]),
        ("joined", zebra_vteps("leaf2", [{"ip": "10.254.0.14", "flood": "-"}, {"ip": "10.254.0.11", "flood": "HER"}]),
         [("overlay.flood-list", "leaf2")]),
        ("joined", zebra_vteps("leaf2", [{"ip": "10.254.0.11", "flood": "HER"}]), [("overlay.flood-list", "leaf2")]),
        ("joined", lambda r: r["leaf3", ZEBRA].pop("remoteVteps"), [("overlay.flood-list", "leaf3")]),
        ("joined", lambda r: r.__setitem__(("leaf3", FDB), {}), [("overlay.flood-list", "leaf3")]),
        ("left", readvertise("10.255.0.14:10010"), [("join.type3-withdrawn", "leaf2")]),
        ("left", readvertise("10.255.0.14:2"), [("join.type3-withdrawn", "leaf2")]),
        ("left", lambda r: r.__setitem__(("leaf1", ROUTES), {}), [("join.type3-withdrawn", "leaf1"), ("overlay.type3-paths", "leaf1")]),
        ("left", lambda r: r.__setitem__(("leaf1", ROUTES), {"numPrefix": 0, "numPaths": 0}),
         [("join.type3-withdrawn", "leaf1"), ("overlay.type3-paths", "leaf1")]),
        ("left", lambda r: r["leaf1", ROUTES]["10.255.0.11:10010"].pop("[3]:[0]:[32]:[10.254.0.11]"), [("join.type3-withdrawn", "leaf1")]),
        ("left", lambda r: r["leaf1", FDB].append(flood_row("10.254.0.14")), [("overlay.flood-list", "leaf1")]),
        ("left", zebra_vteps("leaf2", [{"ip": "10.254.0.14", "flood": "HER"}, {"ip": "10.254.0.11", "flood": "HER"}]),
         [("overlay.flood-list", "leaf2")]),
        ("left", lambda r: r.__setitem__(("leaf1", CONFIG), r["leaf1", CONFIG].replace("!\nend", "vni 10014\n!\nend")),
         [("join.frr-config", "leaf1")]),
    ],
    ids=[
        "one-reflector", "wrong-rt", "wrong-next-hop", "path-without-peer", "wrong-rd", "kernel-without-src-vni",
        "kernel-other-device", "zebra-not-her", "zebra-misses-leaf3", "zebra-without-remote-vteps", "fdb-not-a-list",
        "imet-still-under-rd", "imet-under-another-rd", "empty-table", "metadata-only-table", "own-imet-missing", "stale-kernel-flood", "stale-zebra-flood", "config-changed",
    ],
)
def test_a_wrong_or_malformed_reading_fails_only_its_gate(tmp_path, manifest, phase, change, expected):
    configs = {c["node"]: c["observed"]["sha256"] for c in judge(tmp_path, manifest, recorded("before"), EXISTING)
               if c["id"] == "join.frr-config"}
    responses = recorded(phase)
    change(responses)

    assert failed(judge(tmp_path, manifest, responses, ALL if phase == "joined" else EXISTING, configs)) == expected


def arp_in_vxlan(outer_src="10.254.0.11", vni=10010, src=A, target=B[1], to=BROADCAST):
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, mac(src[0]), ip(src[1]), mac(BROADCAST), ip(target))
    return vxlan(outer_src, "10.254.0.14", vni, ether(to, src[0], 0x0806, arp))


def tcpdump_log(iface, frames, dropped=0):
    return (f"tcpdump: listening on {iface}, link-type EN10MB (Ethernet), snapshot length 256 bytes\n"
            f"{frames} packets captured\n{frames} packets received by filter\n{dropped} packets dropped by kernel\n")


@pytest.fixture
def taps(monkeypatch):
    wire = {"eth1": {"frames": []}, "eth2": {"frames": [RECORDED_FRAME] * 3}}

    class FakeCapture:
        def __init__(self, container, iface, seconds, *, bpf):
            assert (container, seconds) == ("clab-efl-e3-t-leaf3", join.CAPTURE_S)
            assert bpf == "udp port 4789 and src host 10.254.0.11 and dst host 10.254.0.14"
            self.iface, self.listening = iface, wire[iface].get("listening", True)

        def finish(self):
            tap = wire[self.iface]
            data = pcap(tap["frames"])
            return data[:tap.get("cut", len(data))], tap.get("log", tcpdump_log(self.iface, len(tap["frames"])))

    monkeypatch.setattr(join, "Capture", FakeCapture)
    return wire


def broadcast(tmp_path, manifest, responses=None):
    return join.broadcast(Session(FakeRun(tmp_path, responses or recorded("joined"), manifest), 0))


def test_the_recorded_broadcast_reaches_leaf3_with_a_complete_sample(tmp_path, manifest, taps):
    check = broadcast(tmp_path, manifest)

    assert check["passed"] and check["node"] == "leaf3"
    assert check["observed"]["broadcasts_sent"] == check["observed"]["matched"] == 3
    assert {iface: (tap["complete"], tap["matched"]) for iface, tap in check["observed"]["taps"].items()} == {
        "eth1": (True, 0), "eth2": (True, 3),
    }
    assert sorted(path.rsplit("/", 1)[1] for path in check["evidence"].split()) == [
        "arping-b-s-192.168.10.11-c-3-w-4-I-eth1-192.168.10.12.txt",
        "broadcast-eth1.log", "broadcast-eth1.pcap", "broadcast-eth2.log", "broadcast-eth2.pcap",
    ]


def test_a_broadcast_split_across_both_uplinks_passes(tmp_path, manifest, taps):
    taps["eth1"]["frames"], taps["eth2"]["frames"] = [arp_in_vxlan()], [arp_in_vxlan(), RECORDED_FRAME]
    assert broadcast(tmp_path, manifest)["passed"]


@pytest.mark.parametrize(
    "change",
    [
        lambda taps: taps["eth2"].update(frames=[arp_in_vxlan(vni=10011)] * 3),
        lambda taps: taps["eth2"].update(frames=[arp_in_vxlan(outer_src="10.254.0.12")] * 3),
        lambda taps: taps["eth2"].update(frames=[arp_in_vxlan(src=(B[0], "192.168.10.13"))] * 3),
        lambda taps: taps["eth2"].update(frames=[arp_in_vxlan(target="192.168.10.13")] * 3),
        lambda taps: taps["eth2"].update(frames=[arp_in_vxlan(to=B[0])] * 3),
        lambda taps: taps["eth1"].update(frames=[vxlan("10.254.0.11", "10.254.0.14", 10010, b"short", dport=4790)]),
        lambda taps: taps["eth2"].update(frames=[RECORDED_FRAME] * 2),
        lambda taps: taps["eth2"].update(log=tcpdump_log("eth2", 3, dropped=1)),
        lambda taps: taps["eth2"].update(cut=-10),
        lambda taps: taps["eth1"].update(listening=False),
    ],
    ids=["wrong-vni", "other-vtep", "other-source", "other-target", "unicast", "undecodable", "missing-frame",
         "dropped", "truncated-pcap", "tap-not-listening"],
)
def test_a_broadcast_sample_that_is_wrong_or_incomplete_fails(tmp_path, manifest, taps, change):
    change(taps)
    assert not broadcast(tmp_path, manifest)["passed"]


def test_no_broadcast_is_sent_before_every_tap_listens(tmp_path, manifest, taps):
    taps["eth2"]["listening"] = False
    responses = {key: value for key, value in recorded("joined").items() if key != ("hosta", ARPING)}

    check = broadcast(tmp_path, manifest, responses)

    assert not check["passed"] and check["observed"]["broadcasts_sent"] is None and "error" not in check


def test_arping_without_its_broadcast_count_fails(tmp_path, manifest, taps):
    responses = recorded("joined")
    responses["hosta", ARPING] = RECORDED_ARPING.replace("Sent 3 probes (3 broadcast(s))\n", "")
    assert not broadcast(tmp_path, manifest, responses)["passed"]


class Lab(FakeRun):
    def __init__(self, path, manifest, phases):
        super().__init__(path, {}, manifest)
        self.phases, self.actions = phases, []

    def exec(self, node, *argv, timeout=10):
        if argv[:3] == ("ip", "link", "set"):
            self.actions.append((node, *argv[3:]))
            self.responses = self.phases.pop(0)
            return ""
        return super().exec(node, *argv, timeout=timeout)


def test_the_experiment_toggles_only_leaf3_and_summarises_each_phase(tmp_path, manifest, taps, monkeypatch):
    monkeypatch.setattr(join, "CONVERGE_S", 0)
    lab = Lab(tmp_path, manifest, [recorded(phase) for phase in FLOOD])

    join.experiment(lab)

    assert lab.actions == [("leaf3", "dev", "vx0", "down"), ("leaf3", "dev", "vx0", "up"), ("leaf3", "dev", "vx0", "down")]
    summary = json.loads((tmp_path / "join.json").read_text())
    assert (summary["leaf"], summary["vtep"], summary["vni"]) == ("leaf3", "10.254.0.14", 10010)
    assert {phase: entry["members"] for phase, entry in summary["phases"].items()} == {
        "before": EXISTING, "joined": ALL, "left": EXISTING,
    }
    for entry in summary["phases"].values():
        assert entry["failed"] == [] and all(check["passed"] for check in entry["checks"])
        saved = json.loads((tmp_path / entry["evidence"] / "checks.json").read_text())
        assert [(c["id"], c["node"]) for c in saved] == [(c["id"], c["node"]) for c in entry["checks"]]
    assert ("join.broadcast", "leaf3") in [(c["id"], c["node"]) for c in summary["phases"]["joined"]["checks"]]
    assert ("join.host-ping", "hosta") in [(c["id"], c["node"]) for c in summary["phases"]["left"]["checks"]]


def test_a_failed_phase_stops_the_experiment_and_keeps_its_summary(tmp_path, manifest, taps, monkeypatch):
    monkeypatch.setattr(join, "CONVERGE_S", 0)
    joined = recorded("joined")
    joined["leaf1", FDB].pop(3)
    lab = Lab(tmp_path, manifest, [recorded("before"), joined, recorded("left")])

    with pytest.raises(AssertionError, match="joined"):
        join.experiment(lab)

    assert [action[-1] for action in lab.actions] == ["down", "up"]
    summary = json.loads((tmp_path / "join.json").read_text())
    assert list(summary["phases"]) == ["before", "joined"]
    assert summary["phases"]["joined"]["failed"] == [["overlay.flood-list", "leaf1"]]


def test_lab_up_rejects_an_existing_run_with_the_phrase_the_guard_reads(tmp_path, monkeypatch):
    monkeypatch.setattr(lab_module.preflight, "run", lambda lab, require_images: {"passed": True, "checks": []})
    monkeypatch.setattr(lab_module, "carrying", lambda name: [])
    (tmp_path / "03-evpn-l2" / "j3taken").mkdir(parents=True)
    with pytest.raises(RuntimeError, match=join.REJECTED):
        lab_module.up("03-evpn-l2", "j3taken", tmp_path, 1)

    monkeypatch.setattr(lab_module, "carrying", lambda name: [{"Name": f"/clab-{name}-leaf1"}])
    with pytest.raises(RuntimeError, match=join.REJECTED):
        lab_module.up("03-evpn-l2", "j3running", tmp_path, 1)
    assert not (tmp_path / "03-evpn-l2" / "j3running").exists()


RUN_ID = "j3" + "ab" * 5
PASSED = {"passed": True, "checks": []}


@pytest.fixture
def host(tmp_path, monkeypatch):
    fake = FakeHost()
    monkeypatch.setattr(subprocess, "run", fake)
    monkeypatch.setattr(lab_module.preflight, "run", lambda lab, require_images: PASSED)
    monkeypatch.setattr(join, "ARTIFACTS", tmp_path / "artifacts")
    monkeypatch.setattr(join, "secrets", types.SimpleNamespace(token_hex=lambda nbytes: "ab" * nbytes))
    monkeypatch.setattr(join, "resources", lambda name: (set(), set(), set()))
    monkeypatch.setattr(join, "host_veths", lambda: {"links": []})
    monkeypatch.setattr(join, "record_host_veths", lambda path, before: [])
    return fake


def run_json():
    return join.ARTIFACTS / join.LAB / RUN_ID / "run.json"


def rival_takes_the_run_id(monkeypatch, host, ours):
    rival = {}

    def preflight(lab, require_images):
        monkeypatch.setattr(lab_module.preflight, "run", lambda lab, require_images: PASSED)
        with contextlib.suppress(RuntimeError):
            lab_module.up(join.LAB, RUN_ID, join.ARTIFACTS, 0)
        rival.update({"run.json": run_json().read_text(), "containers": copy.deepcopy(host.containers)})
        return ours()

    monkeypatch.setattr(lab_module.preflight, "run", preflight)
    return rival


@pytest.mark.parametrize(
    ("deploys", "ours", "error"),
    [(False, lambda: PASSED, "already exists"), (True, lambda: PASSED, "Docker already has containers")],
    ids=["run-directory-taken", "containers-taken"],
)
def test_teardown_leaves_a_rival_run_of_the_same_run_id_alone(tmp_path, monkeypatch, host, deploys, ours, error):
    host.deploy_code, host.deploy_creates = (0, True) if deploys else (1, False)
    rival = rival_takes_the_run_id(monkeypatch, host, ours)

    with pytest.raises(RuntimeError, match=error):
        join.test_a_third_vtep_joins_and_leaves_the_vni(tmp_path, monkeypatch)

    assert json.loads(rival["run.json"])["state"] == ("up" if deploys else "failed")
    assert (run_json().read_text(), host.containers) == (rival["run.json"], rival["containers"])
    assert host.clab_calls("destroy") == []


def exits_1(host):
    host.deploy_code = 1


def is_interrupted(host):
    containerlab = host.containerlab

    def deploy_then_interrupt(argv, verb, rest):
        done = containerlab(argv, verb, rest)
        if verb == "deploy":
            raise KeyboardInterrupt
        return done

    host.containerlab = deploy_then_interrupt


@pytest.mark.parametrize(
    ("deploy", "error"), [(exits_1, RuntimeError), (is_interrupted, KeyboardInterrupt)], ids=["deploy-fails", "deploy-interrupted"],
)
def test_a_run_this_test_created_is_torn_down_when_its_deploy_fails_or_is_interrupted(tmp_path, monkeypatch, host, deploy, error):
    deploy(host)

    with pytest.raises(error):
        join.test_a_third_vtep_joins_and_leaves_the_vni(tmp_path, monkeypatch)

    assert len(host.clab_calls("deploy")) == len(host.clab_calls("destroy")) == 1
    assert json.loads(run_json().read_text())["state"] == "down" and host.containers == {}
