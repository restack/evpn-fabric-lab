import copy
import json
import re
import shlex
from pathlib import Path

import pytest
from test_verify_capture import A, LEAF1, LEAF2, pcap, tunnel
from test_verify_capture import echo as icmp
from test_verify_l2 import OWN_MAC, route_table
from test_verify_static import ping_output, tcpdump_log

from scripts import eve_verify
from scripts.eve_verify import EveError, attached, baseline, canonical_mac, detached
from scripts.render import render
from scripts.runtime import Run

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
RECORDED = json.loads((FIXTURES / "leaf2-evpn.json").read_text())
LAB = "03-evpn-l2"
VPCS = {"mac": "00:50:79:66:68:00", "ip": "192.168.10.31"}
HOSTB = "02:00:00:00:10:12"
LEAF1_RD, LEAF2_RD = "10.255.0.11:10010", "10.255.0.12:10010"
TYPE2 = "vtysh -c 'show bgp l2vpn evpn route detail type 2 json'"
TYPE3 = "vtysh -c 'show bgp l2vpn evpn route detail type 3 json'"
ROUTES = "vtysh -c 'show bgp l2vpn evpn route detail json'"
VNI = "vtysh -c 'show evpn vni 10010 json'"
MACS = "vtysh -c 'show evpn mac vni 10010 json'"
FDB = "bridge -j fdb show"
VX0 = "bridge -j fdb show dev vx0"
PING = shlex.join(("ping", "-n", "-c", "5", "-i", "0.2", "-w", "3", "-M", "do", "-s", "56", "-I", A["ip"], VPCS["ip"]))
SWAP = {"10.255.0.11": "10.255.0.12", "10.254.0.11": "10.254.0.12", "02:00:00:00:10:11": HOSTB}
SWAP.update({value: key for key, value in SWAP.items()})


def mirror(reply):
    return json.loads(re.sub("|".join(map(re.escape, SWAP)), lambda match: SWAP[match[0]], json.dumps(reply)))


def renamed(reply, old, new):
    return json.loads(json.dumps(reply).replace(old, new))


def prefix(mac):
    return f"[2]:[0]:[48]:[{mac}]"


def views(manifest):
    leaf2 = copy.deepcopy(RECORDED)
    leaf1 = mirror(RECORDED)
    leaf2[FDB].append({"mac": OWN_MAC["leaf2"], "ifname": "vx0", "vlan": 10, "flags": [], "master": "br0",
                       "state": "permanent"})
    for leaf, view in (("leaf1", leaf1), ("leaf2", leaf2)):
        view[ROUTES] = route_table(manifest, leaf, learned=True, svi=False)
    return {"leaf1": leaf1, "leaf2": leaf2, "hosta": {PING: ping_output(A["ip"], VPCS["ip"], 56, 5, 5)}}


def add_vpcs(state, mac=VPCS["mac"]):
    leaf1, leaf2 = state["leaf1"], state["leaf2"]
    remote = leaf1[TYPE2][LEAF2_RD]
    remote[prefix(mac)] = renamed(remote[prefix(HOSTB)], HOSTB, mac)
    remote["numRoutes"] += 1
    for view in (leaf1, leaf2):
        table = view[ROUTES][LEAF2_RD]
        table[prefix(mac)] = renamed(table[prefix(HOSTB)], HOSTB, mac)
        view[FDB] += [renamed(row, HOSTB, mac) for row in view[FDB] if row["mac"] == HOSTB]
        view[MACS]["macs"][mac] = renamed(view[MACS]["macs"][HOSTB], HOSTB, mac)
        view[MACS]["numMacs"] += 1
    [local] = [row for row in leaf2[FDB] if row["mac"] == mac and row["ifname"] == "eth3"]
    local["ifname"] = "eth4"
    leaf2[MACS]["macs"][mac]["intf"] = "eth4"


def request(seq):
    return icmp(A, VPCS, seq=seq, size=56)


def reply(seq):
    return icmp(VPCS, A, 0, seq=seq, size=56, flags=0)


def traffic():
    return {
        "eth4": [frame for seq in range(1, 6) for frame in (request(seq), reply(seq))],
        "eth1": [tunnel(request(seq)) for seq in (1, 2, 3)] + [tunnel(reply(seq), LEAF2, LEAF1) for seq in (1, 2)],
        "eth2": [tunnel(request(seq)) for seq in (4, 5)] + [tunnel(reply(seq), LEAF2, LEAF1) for seq in (3, 4, 5)],
    }


class Lab:
    def __init__(self, tmp_path, monkeypatch):
        self.manifest = render(LAB, "t3", tmp_path / "run")
        self.run = Run(tmp_path / "run")
        self.directory = self.run.path / "eve"
        self.state = views(self.manifest)
        self.traffic = traffic()
        self.logs = {}
        self.filters = {}
        self.calls = []
        lab = self

        class FakeCapture:
            def __init__(self, container, iface, seconds, *, bpf):
                assert (container, seconds) == ("clab-efl-e3-t3-leaf2", eve_verify.CAPTURE_SECONDS)
                lab.filters[iface] = bpf
                self.iface, self.listening = iface, True

            def finish(self):
                frames = lab.traffic.get(self.iface, [])
                return pcap(frames), lab.logs.get(self.iface, tcpdump_log(self.iface, len(frames)))

        monkeypatch.setattr(self.run, "exec", self.exec)
        monkeypatch.setattr(eve_verify, "Capture", FakeCapture)
        monkeypatch.setattr(eve_verify, "TIMEOUTS", dict.fromkeys(eve_verify.TIMEOUTS, 0))

    def exec(self, node, *argv, timeout=10):
        command = shlex.join(argv)
        self.calls.append((node, command))
        view = self.state[node]
        if command == VX0 and VX0 not in view:
            return json.dumps([{k: v for k, v in row.items() if k != "ifname"}
                               for row in view[FDB] if row["ifname"] == "vx0"])
        if command not in view:
            raise RuntimeError(f"{node}: unexpected command {command}")
        reply = view[command]
        return reply if isinstance(reply, str) else json.dumps(reply)

    def attach(self, mac=VPCS["mac"]):
        add_vpcs(self.state, mac)

    def detach(self):
        self.state = views(self.manifest)

    def record(self, phase):
        return json.loads((self.directory / f"{phase}.json").read_text())

    def failed(self, phase, call, *args):
        with pytest.raises(EveError, match=f"EVE {phase} failed"):
            call(self.run, self.directory, *args)
        return sorted((row["id"], row["node"]) for row in self.record(phase)["failed"])

    def checks(self, phase):
        session = self.run.path / self.record(phase)["session"]
        return {(c["id"], c["node"]): c for c in json.loads((session / "checks.json").read_text())}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    return Lab(tmp_path, monkeypatch)


@pytest.fixture
def ready(lab):
    baseline(lab.run, lab.directory)
    lab.attach()
    return lab


def test_attach_cycle_saves_evidence_and_claims_only_what_it_checked(lab):
    baseline(lab.run, lab.directory)
    lab.attach()
    attached(lab.run, lab.directory, VPCS["mac"].upper())
    lab.detach()
    detached(lab.run, lab.directory, VPCS["mac"])

    record = lab.record("attached")
    assert (record["passed"], record["complete"], record["mac"], record["failed"]) == (True, True, VPCS["mac"], [])
    assert record["claims"]["not_verified"] == ["EVE-side ARP capture", "VPCS-initiated ping to hosta"]
    assert {"eve.type2-paths", "eve.remote-mac", "eve.local-mac", "eve.vpcs-capture"} <= set(record["claims"]["verified"])
    assert record["summary"]["remote_vteps"] == {"leaf1": ["10.254.0.12"], "leaf2": ["10.254.0.11"]}
    assert record["summary"]["imet_paths"]["leaf1"] == [["10.255.0.1", "10.254.0.12"], ["10.255.0.2", "10.254.0.12"]]
    assert [lab.record(phase)["passed"] for phase in ("baseline", "detached")] == [True, True]
    assert VPCS["mac"] not in lab.record("baseline")["summary"]["macs"]
    session = lab.run.path / record["session"]
    for name in ("leaf1/eve.routes/show-bgp-l2vpn-evpn-route-detail-json.json",
                 "leaf1/eve.learned-macs/bridge-j-fdb-show-dev-vx0.json",
                 "leaf2/eve.local-mac/bridge-j-fdb-show.json",
                 "leaf2/eve.vpcs-capture/eth4.pcap", "leaf2/eve.vpcs-capture/eth1.pcap",
                 "leaf2/eve.vpcs-capture/eth2.pcap", "checks.json", "record.json"):
        assert (session / name).is_file(), name
    assert lab.filters == {"eth4": "arp or icmp", "eth1": f"ip and host {LEAF2} and host {LEAF1}",
                           "eth2": f"ip and host {LEAF2} and host {LEAF1}"}


def test_capture_pairs_each_echo_once_across_asymmetric_uplinks(ready):
    attached(ready.run, ready.directory, VPCS["mac"])
    check = ready.checks("attached")["eve.vpcs-capture", "leaf2"]
    observed = check["observed"]
    assert (observed["paired"], observed["vnis"], observed["mismatched"]) == ([1, 2, 3, 4, 5], [10010], [])
    assert observed["echoes"]["eth1"] == {"request": [1, 2, 3], "reply": [1, 2]}
    assert observed["echoes"]["eth2"] == {"request": [4, 5], "reply": [3, 4, 5]}
    assert check["expected"]["request"]["outer_src"] == LEAF1
    assert check["expected"]["access"]["reply"]["inner_dst_mac"] == A["mac"]


def test_detach_without_a_check_needs_no_vpcs(lab):
    baseline(lab.run, lab.directory)
    detached(lab.run, lab.directory, None)
    assert lab.record("detached")["mac"] is None
    assert not any(node == "hosta" for node, _ in lab.calls)


@pytest.mark.parametrize("mac", ["01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "00-50-79-66-68-00",
                                 "00:50:79:66:68", "0:50:79:66:68:00", " 00:50:79:66:68:00", None])
def test_only_a_colon_separated_unicast_mac_is_accepted(ready, mac):
    before = list(ready.calls)
    with pytest.raises(EveError, match="EVE_MAC"):
        attached(ready.run, ready.directory, mac)
    assert ready.calls == before
    assert not (ready.directory / "attached.json").exists()


def test_canonical_mac_lowercases():
    assert canonical_mac("00:50:79:AB:68:0F") == "00:50:79:ab:68:0f"


def test_other_labs_and_outside_directories_are_refused(lab, tmp_path):
    with pytest.raises(EveError, match="outside the run directory"):
        baseline(lab.run, tmp_path / "elsewhere")
    lab.run.manifest = {**lab.run.manifest, "lab": "02-static-vxlan"}
    with pytest.raises(EveError, match="supports 03-evpn-l2 only"):
        baseline(lab.run, lab.directory)


def test_check_needs_a_passing_baseline(lab):
    lab.attach()
    failed = lab.failed("attached", attached, VPCS["mac"])
    assert failed[:2] == [("eve.baseline-record", "leaf2"), ("eve.mac-new", "leaf2")]
    assert ("eve.vpcs-capture", "leaf2") in failed
    assert ("hosta", PING) not in lab.calls


def test_check_rejects_a_baseline_from_an_ended_attachment(lab):
    baseline(lab.run, lab.directory)
    detached(lab.run, lab.directory, None)
    lab.attach()
    assert lab.failed("attached", attached, VPCS["mac"])[0] == ("eve.baseline-record", "leaf2")
    assert lab.checks("attached")["eve.baseline-record", "leaf2"]["observed"]["detached_since"] is True


def test_check_rejects_a_mac_already_present_at_baseline(ready):
    ready.attach(OWN_MAC["leaf2"])
    assert ("eve.mac-new", "leaf2") in ready.failed("attached", attached, OWN_MAC["leaf2"])
    assert ready.checks("attached")["eve.mac-new", "leaf2"]["observed"]["seen_at_baseline"] is True


def test_check_rejects_a_host_mac(ready):
    assert ("eve.mac-new", "leaf2") in ready.failed("attached", attached, HOSTB)


def test_check_rejects_a_host_mac_that_aged_out_before_baseline(lab):
    for view in (lab.state["leaf1"], lab.state["leaf2"]):
        view[FDB] = [row for row in view[FDB] if row["mac"] != HOSTB]
        del view[MACS]["macs"][HOSTB]
        view[MACS]["numMacs"] -= 1
        del view[ROUTES][LEAF2_RD][prefix(HOSTB)]
    baseline(lab.run, lab.directory)
    assert ("eve.mac-new", "leaf2") in lab.failed("attached", attached, HOSTB)
    assert lab.checks("attached")["eve.mac-new", "leaf2"]["observed"] == {
        "mac": HOSTB, "seen_at_baseline": False, "host_mac": True}


def test_baseline_rejects_a_leftover_learned_mac(lab):
    lab.attach()
    assert lab.failed("baseline", baseline) == [
        ("eve.learned-macs", "leaf1"), ("eve.learned-macs", "leaf2"), ("eve.routes", "leaf1"), ("eve.routes", "leaf2")]


@pytest.mark.parametrize(("change", "failed"), [
    (lambda s: s["leaf1"][TYPE2][LEAF2_RD][prefix(VPCS["mac"])]["paths"].pop(), "eve.type2-paths"),
    (lambda s: s["leaf1"][TYPE2][LEAF2_RD][prefix(VPCS["mac"])]["paths"][1][0]["peer"].update(peerId="10.255.0.1"),
     "eve.type2-paths"),
    (lambda s: s["leaf1"][TYPE2][LEAF2_RD][prefix(VPCS["mac"])]["paths"][0][0]["nexthops"][0].update(ip=LEAF1),
     "eve.type2-paths"),
    (lambda s: s["leaf1"][TYPE2][LEAF2_RD][prefix(VPCS["mac"])]["paths"][0][0].update(vni="10020"),
     "eve.type2-paths"),
    (lambda s: s["leaf1"][TYPE2].update({LEAF1_RD: {prefix(VPCS["mac"]): s["leaf1"][TYPE2][LEAF2_RD].pop(
        prefix(VPCS["mac"]))}}), "eve.type2-paths"),
], ids=["one-reflector", "same-reflector-twice", "wrong-next-hop", "wrong-vni", "wrong-rd"])
def test_check_needs_the_mac_only_route_from_leaf2_via_both_reflectors(ready, change, failed):
    change(ready.state)
    found = ready.failed("attached", attached, VPCS["mac"])
    assert {(failed, "leaf1"), ("eve.vpcs-capture", "leaf2")} <= set(found)
    assert ("hosta", PING) not in ready.calls


def test_check_rejects_a_mac_ip_route_for_the_vpcs(ready):
    table = ready.state["leaf1"][ROUTES][LEAF2_RD]
    table[prefix(VPCS["mac"]) + ":[32]:[192.168.10.31]"] = table[prefix(VPCS["mac"])]
    assert ("eve.routes", "leaf1") in ready.failed("attached", attached, VPCS["mac"])


@pytest.mark.parametrize(("change", "failed"), [
    (lambda s: s["leaf2"][FDB][-1].update(ifname="eth3"), ("eve.local-mac", "leaf2")),
    (lambda s: s["leaf2"][FDB][-1].update(state="static"), ("eve.local-mac", "leaf2")),
    (lambda s: s["leaf2"][FDB][-1].update(vlan=20), ("eve.local-mac", "leaf2")),
    (lambda s: s["leaf2"][FDB].pop(), ("eve.local-mac", "leaf2")),
    (lambda s: s["leaf2"][MACS]["macs"][VPCS["mac"]].update(intf="eth3"), ("eve.local-mac", "leaf2")),
    (lambda s: s["leaf2"][MACS]["macs"][VPCS["mac"]].update(isDuplicate=0), ("eve.local-mac", "leaf2")),
    (lambda s: s["leaf2"][MACS].update(numMacs=2), ("eve.local-mac", "leaf2")),
    (lambda s: s["leaf1"][FDB].append({**s["leaf1"][FDB][-1], "dst": LEAF1}), ("eve.remote-mac", "leaf1")),
    (lambda s: s["leaf1"][FDB][-1].update(src_vni=10020), ("eve.remote-mac", "leaf1")),
    (lambda s: s["leaf1"][FDB].append({**s["leaf2"][FDB][-1], "ifname": "eth3"}), ("eve.remote-mac", "leaf1")),
    (lambda s: s["leaf1"][MACS]["macs"][VPCS["mac"]].update(remoteVtep=LEAF1), ("eve.remote-mac", "leaf1")),
], ids=["leaf2-port", "leaf2-static", "leaf2-vlan", "leaf2-unlearned", "zebra-port", "zebra-duplicate",
        "zebra-count", "leaf1-two-destinations", "leaf1-vni", "leaf1-local-copy", "leaf1-zebra-vtep"])
def test_check_needs_one_dynamic_leaf2_entry_and_one_leaf1_tunnel(ready, change, failed):
    change(ready.state)
    assert failed in ready.failed("attached", attached, VPCS["mac"])
    assert ("hosta", PING) not in ready.calls


def test_check_rejects_a_vx0_dump_that_contradicts_the_full_fdb(ready):
    ready.state["leaf1"][VX0] = [{k: v for k, v in row.items() if k != "ifname"}
                                 for row in ready.state["leaf1"][FDB] if row["ifname"] == "vx0" and "dst" not in row]
    assert ready.failed("attached", attached, VPCS["mac"]) == [("eve.remote-mac", "leaf1"), ("eve.vpcs-capture", "leaf2")]


def test_check_needs_the_route_in_the_full_rib_and_no_zebra_neighbors(ready):
    del ready.state["leaf1"][ROUTES][LEAF2_RD][prefix(VPCS["mac"])]
    ready.state["leaf2"][VNI]["numArpNd"] = 1
    assert ready.failed("attached", attached, VPCS["mac"]) == [
        ("eve.routes", "leaf1"), ("eve.routes", "leaf2"), ("eve.vpcs-capture", "leaf2")]


def test_check_keeps_the_original_imet_set_and_flood_list(ready):
    route = ready.state["leaf1"][TYPE3][LEAF2_RD]["[3]:[0]:[32]:[10.254.0.12]"]
    route["paths"].pop()
    zebra = ready.state["leaf1"][VNI]
    zebra["remoteVteps"].append({"ip": "10.254.0.13", "flood": "HER"})
    zebra["numRemoteVteps"] = 2
    failed = ready.failed("attached", attached, VPCS["mac"])
    assert {("eve.imet", "leaf1"), ("overlay.flood-list", "leaf1")} <= set(failed)


def test_check_rejects_imet_that_contradicts_the_recorded_baseline(ready):
    record = ready.record("baseline")
    record["summary"]["imet"]["leaf1"]["rds"].append("10.255.0.13:10010")
    (ready.directory / "baseline.json").write_text(json.dumps(record))
    assert ready.failed("attached", attached, VPCS["mac"]) == [("eve.imet", "leaf1"), ("eve.vpcs-capture", "leaf2")]
    assert "differs from the baseline" in ready.checks("attached")["eve.imet", "leaf1"]["error"]


def test_check_rejects_a_baseline_without_a_summary(ready):
    record = ready.record("baseline")
    del record["summary"]
    (ready.directory / "baseline.json").write_text(json.dumps(record))
    assert ready.failed("attached", attached, VPCS["mac"])[:2] == [
        ("eve.baseline-record", "leaf2"), ("eve.mac-new", "leaf2")]


def drop(iface, seq, kind):
    def change(lab):
        lab.traffic[iface] = [frame for frame in lab.traffic[iface] if frame != kind(seq) and frame != tunnel(
            kind(seq), *((LEAF1, LEAF2) if kind is request else (LEAF2, LEAF1)))]
    return change


def tagged(lab):
    lab.traffic["eth4"] = [frame[:12] + b"\x81\x00\x00\x0a" + frame[12:] for frame in lab.traffic["eth4"]]


def duplicated(lab):
    lab.traffic["eth2"].append(tunnel(request(1)))


def wrong_vni(lab):
    lab.traffic["eth1"] = [tunnel(request(seq), vni=10020) for seq in (1, 2, 3)] + lab.traffic["eth1"][3:]


def wrong_target(lab):
    other = {**VPCS, "mac": "00:50:79:66:68:01"}
    lab.traffic["eth4"][-1] = icmp(other, A, 0, seq=5, size=56, flags=0)


def lossy(lab):
    lab.state["hosta"][PING] = ping_output(A["ip"], VPCS["ip"], 56, 5, 4)


def dropped(lab):
    lab.logs["eth1"] = tcpdump_log("eth1", 5, dropped=1)


@pytest.mark.parametrize("change", [
    drop("eth1", 3, request), drop("eth2", 4, reply), drop("eth4", 2, reply), tagged, duplicated, wrong_vni,
    wrong_target, lossy, dropped,
], ids=["uplink-request", "uplink-reply", "access-reply", "tagged-access", "duplicate-request", "wrong-vni",
        "wrong-vpcs-mac", "ping-loss", "capture-drop"])
def test_capture_rejects_missing_duplicated_or_misaddressed_echoes(ready, change):
    change(ready)
    assert ready.failed("attached", attached, VPCS["mac"]) == [("eve.vpcs-capture", "leaf2")]
    assert "eve.vpcs-capture" not in ready.record("attached")["claims"]["verified"]


def test_capture_rejects_a_capture_that_never_listened(ready, monkeypatch):
    class Deaf:
        def __init__(self, container, iface, seconds, *, bpf):
            self.iface, self.listening = iface, iface != "eth2"

        def finish(self):
            return b"", f"tcpdump: {self.iface}: No such device exists\n"

    monkeypatch.setattr(eve_verify, "Capture", Deaf)
    assert ready.failed("attached", attached, VPCS["mac"]) == [("eve.vpcs-capture", "leaf2")]
    assert ("hosta", PING) not in ready.calls


@pytest.mark.parametrize("mac", [VPCS["mac"], None])
def test_detach_rejects_a_route_or_entry_left_behind(ready, mac):
    failed = ready.failed("detached", detached, mac)
    assert {("eve.learned-macs", "leaf1"), ("eve.learned-macs", "leaf2"), ("eve.routes", "leaf1"),
            ("eve.routes", "leaf2")} <= set(failed)
    assert (("eve.mac-absent", "leaf1") in failed) is (mac is not None)


STRAY = "00:50:79:66:68:07"


def stray_fdb(view):
    view[FDB].append({"mac": STRAY, "ifname": "eth3", "vlan": 10, "flags": [], "master": "br0", "state": ""})


def stray_vx0(view):
    view[VX0] = [{k: v for k, v in row.items() if k != "ifname"} for row in view[FDB] if row["ifname"] == "vx0"]
    view[VX0].append({"mac": STRAY, "vlan": 10, "flags": ["extern_learn"], "master": "br0", "state": ""})


def stray_zebra(view):
    view[MACS]["macs"][STRAY] = {"type": "remote", "remoteVtep": LEAF1, "localSequence": 0, "remoteSequence": 0,
                                 "detectionCount": 0, "isDuplicate": False}
    view[MACS]["numMacs"] += 1


@pytest.mark.parametrize("change", [stray_fdb, stray_vx0, stray_zebra])
def test_detach_rejects_an_unknown_extra_mac_even_without_a_check(ready, change):
    ready.detach()
    change(ready.state["leaf2"])
    assert ready.failed("detached", detached, None) == [("eve.learned-macs", "leaf2")]


def test_detach_waits_for_the_baseline_imet(ready):
    ready.detach()
    ready.state["leaf1"][TYPE3][LEAF2_RD]["[3]:[0]:[32]:[10.254.0.12]"]["paths"].pop(0)
    assert ready.failed("detached", detached, VPCS["mac"]) == [("eve.imet", "leaf1")]


def test_detach_rejects_a_missing_baseline(lab):
    assert lab.failed("detached", detached, None) == [("eve.baseline-record", "leaf2")]
