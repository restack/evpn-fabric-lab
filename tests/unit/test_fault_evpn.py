import copy
import itertools
import json
import signal
import threading

import pytest

from scripts import fault, fault_evpn, fault_probe
from scripts.render import render
from scripts.runtime import handle_termination

SCENARIOS = ("imet-withdraw", "rt-mismatch", "vtep-withdraw")
ZERO = "00:00:00:00:00:00"


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    for name in ("CONVERGENCE_TIMEOUT_S", "EVPN_WITHDRAW_DEADLINE_S", "POLL_S"):
        monkeypatch.setattr(fault, name, 0)
    monkeypatch.setattr(fault_probe, "RESTORE_BOUND_S", 0)


@pytest.fixture(scope="module")
def rendered(tmp_path_factory):
    return render("03-evpn-l2", "t", tmp_path_factory.mktemp("render"))


def alternative(m):
    text = json.dumps(m)
    for old, new in (("65530", "64999"), ("10010", "20020"), ("10.254.0.", "172.31.9."), ("10.255.0.", "172.31.8."),
                     ("02:00:00:00:10:", "02:aa:bb:cc:dd:"), ('"eth3"', '"eth7"'), ('"vx0"', '"vxlan7"'),
                     ('"br0"', '"bridge7"'), ('"vlan10"', '"svi30"'), ("10.0.0.", "10.9.0.")):
        text = text.replace(old, new)
    out = json.loads(text)
    out["evpn"]["vlan"] = 30
    return out


class Net:
    def __init__(self, path, manifest):
        self.path, self.manifest = path, copy.deepcopy(manifest)
        m, rt = self.manifest, manifest["evpn"]["rt"]
        self.leaves = sorted(n for n, v in m["nodes"].items() if v["role"] == "leaf")
        self.rrs = sorted(v["router_id"] for v in m["nodes"].values() if v["role"] == "spine")
        self.flood = set(self.leaves)
        self.imports = {leaf: [rt] for leaf in self.leaves}
        self.exports = {leaf: [rt] for leaf in self.leaves}
        self.networks = {leaf: [f"{m['nodes'][leaf]['router_id']}/32", f"{m['nodes'][leaf]['vtep']}/32"]
                         for leaf in self.leaves}
        self.lines = {(leaf, scope): [] for leaf in self.leaves for scope in ("ipv4", "evpn", "vni")}
        self.svi, self.patches, self.fail, self.calls = False, {}, {}, []

    def apply(self, scenario, alt=None):
        local, remote = self.leaves
        if scenario == "imet-withdraw":
            self.flood.discard(remote)
            self.lines[remote, "vni"].append("flooding disable")
        elif scenario == "rt-mismatch":
            self.imports[local] = [alt]
        else:
            self.networks[remote].remove(f"{self.node(remote)['vtep']}/32")

    def node(self, name):
        return self.manifest["nodes"][name]

    def hosts(self, leaf):
        links = self.manifest["links"]
        return {self.node(link["b"])["mac"]: link["a_if"] for link in links if link["a"] == leaf
                and self.node(link["b"])["role"] == "host"}

    def up(self, leaf):
        return f"{self.node(leaf)['vtep']}/32" in self.networks[leaf]

    def imported(self, viewer, origin):
        return origin == viewer or (self.up(origin) and bool(set(self.exports[origin]) & set(self.imports[viewer])))

    def prefixes(self, origin):
        t3 = [f"[3]:[0]:[32]:[{self.node(origin)['vtep']}]"] if origin in self.flood else []
        return t3 + [f"[2]:[0]:[48]:[{mac}]" for mac in self.hosts(origin)]

    def entry(self, origin, peer, detail=True, valid=True):
        hop = {"ip": self.node(origin)["vtep"], "afi": "ipv4", "used": True}
        community = {"string": " ".join(["ET:8", *(f"RT:{rt}" for rt in self.exports[origin])])}
        if not detail:
            return [{"valid": valid, "peerId": peer, "extendedCommunity": community, "nexthops": [hop]}]
        return [{"valid": valid, "extendedCommunity": community, "nexthops": [{**hop, "accessible": valid}],
                 "peer": {"peerId": peer, "routerId": peer}}]

    def counted(self, routes):
        return {**routes, "numPrefix": len(routes), "numPaths": sum(len(r["paths"]) for r in routes.values())}

    def table(self, viewer):
        out = {}
        for origin in self.leaves:
            spine = viewer not in self.leaves
            peers = ([self.node(origin)["router_id"]] if spine else ["0.0.0.0"] if origin == viewer
                     else self.rrs if self.up(origin) else [])
            routes = {p: {"prefix": p, "paths": [self.entry(origin, peer, valid=self.up(origin) or not spine)
                                                 for peer in peers]} for p in self.prefixes(origin) if peers}
            rd = self.node(origin)["rd"]
            out[rd] = {"rd": rd, **routes, "numRoutes": len(routes)} if routes else {}
        prefixes = [r for routes in out.values() for k, r in routes.items() if k.startswith("[")]
        return {**out, "numPrefix": len(prefixes), "numPaths": sum(len(r["paths"]) for r in prefixes)}

    def vni_table(self, viewer):
        levels = ({}, {})
        for origin in (o for o in self.leaves if self.imported(viewer, o)):
            peers = ["(unspec)"] if origin == viewer else self.rrs
            for p in self.prefixes(origin):
                levels[p.startswith("[2]")][p] = {"prefix": p, "paths": [self.entry(origin, peer, False) for peer in peers]}
        return {**self.counted(levels[0]), "macTable": self.counted(levels[1])}

    def remote_vteps(self, viewer):
        return [self.node(o)["vtep"] for o in self.leaves if o != viewer and o in self.flood and self.imported(viewer, o)]

    def macs(self, viewer):
        evpn = self.manifest["evpn"]
        macs = {mac: {"type": "local", "intf": port, "vlan": evpn["vlan"]} for mac, port in self.hosts(viewer).items()}
        for origin in (o for o in self.leaves if o != viewer and self.imported(viewer, o)):
            macs |= {mac: {"type": "remote", "remoteVtep": self.node(origin)["vtep"]} for mac in self.hosts(origin)}
        return macs

    def zebra(self, viewer):
        e, her = self.manifest["evpn"], self.remote_vteps(viewer)
        out = {"vni": e["vni"], "type": "L2", "vlan": e["vlan"], "bridge": e["bridge"], "vxlanInterface": e["vxlan"],
               "vtepIp": self.node(viewer)["vtep"], "numMacs": len(self.macs(viewer)), "numArpNd": 2 if self.svi else 0,
               "numRemoteVteps": len(her)}
        return out | ({"remoteVteps": [{"ip": ip, "flood": "HER"} for ip in her]} if her else {})

    def fdb(self, viewer):
        e = self.manifest["evpn"]
        rows = [{"mac": "02:f5:cb:4f:4d:cf", "ifname": e["vxlan"], "vlan": e["vlan"], "flags": [], "master": e["bridge"],
                 "state": "permanent"}]
        rows += [{"mac": mac, "ifname": port, "vlan": e["vlan"], "flags": [], "master": e["bridge"], "state": ""}
                 for mac, port in self.hosts(viewer).items()]
        for mac, entry in self.macs(viewer).items():
            if entry["type"] == "remote":
                rows += [{"mac": mac, "ifname": e["vxlan"], "vlan": e["vlan"], "flags": ["extern_learn"], "master": e["bridge"]},
                         {"mac": mac, "ifname": e["vxlan"], "dst": entry["remoteVtep"], "src_vni": e["vni"],
                          "flags": ["self", "extern_learn"], "state": ""}]
        if viewer in self.flood:
            rows += [{"mac": ZERO, "ifname": e["vxlan"], "dst": ip, "src_vni": e["vni"], "flags": ["self"],
                      "state": "permanent"} for ip in self.remote_vteps(viewer)]
        return rows

    def underlay(self, viewer):
        hops = [link["a_ip"] for link in self.manifest["links"] if link["b"] == viewer and link["a"].startswith("spine")]
        remote = next(leaf for leaf in self.leaves if leaf != viewer)
        prefixes = [p for p in self.networks[remote]]
        bgp = {p: [{"valid": True, "bestpath": True, "nexthops": [{"ip": hops[0]}]},
                   {"valid": True, "multipath": True, "nexthops": [{"ip": hops[1]}]}] for p in prefixes}
        legs = [{"gateway": link["a_ip"], "dev": link["b_if"], "weight": 1, "flags": []}
                for link in self.manifest["links"] if link["b"] == viewer and link["a"].startswith("spine")]
        kernel = [{"dst": p.removesuffix("/32"), "nhid": 21, "protocol": "bgp", "flags": [], "nexthops": legs}
                  for p in prefixes]
        return {"routerId": self.node(viewer)["router_id"], "routes": bgp}, [{"dst": "10.0.0.0/31", "dev": "eth1"}, *kernel]

    def config(self, leaf):
        n, e = self.node(leaf), self.manifest["evpn"]
        vni = [f"rd {n['rd']}", *(f"route-target import {rt}" for rt in self.imports[leaf]),
               *(f"route-target export {rt}" for rt in self.exports[leaf]), *self.lines[leaf, "vni"]]
        return "\n".join(["Building configuration...", "!", f"router bgp {n['asn']}", f" bgp router-id {n['router_id']}",
                          " !", " address-family ipv4 unicast", *(f"  network {p}" for p in self.networks[leaf]),
                          *(f"  {line}" for line in self.lines[leaf, "ipv4"]), " exit-address-family", " !",
                          " address-family l2vpn evpn", "  advertise-all-vni", *(f"  {line}" for line in self.lines[leaf, "evpn"]),
                          f"  vni {e['vni']}", *(f"   {line}" for line in vni), "  exit-vni", " exit-address-family",
                          "exit", "!", "end", ""])

    def respond(self, node, cmd):
        e = self.manifest["evpn"]
        if node.startswith("spine"):
            return {"show bgp l2vpn evpn route detail json": self.table}[cmd](node)
        links = [{"ifname": name} for name in ("lo", e["bridge"], e["vxlan"], "eth1", "eth2", *self.hosts(node).values())]
        vlans = [{"ifname": port, "vlans": [{"vlan": e["vlan"], "flags": ["PVID", "Egress Untagged"]}]}
                 for port in self.hosts(node).values()] + [{"ifname": e["vxlan"], "vlans": [{"vlan": e["vlan"]}]}]
        if self.svi:
            links.append({"ifname": self.manifest["svi"]["ifname"]})
            vlans.append({"ifname": e["bridge"], "vlans": [{"vlan": e["vlan"]}]})
        macs = self.macs(node)
        return {
            "show bgp l2vpn evpn summary json": lambda: {"peers": {rr: {"state": "Established"} for rr in self.rrs}},
            f"show bgp l2vpn evpn vni {e['vni']} json": lambda: {"vni": e["vni"], "type": "L2", "rd": self.node(node)["rd"],
                                                               "importRts": self.imports[node], "exportRts": self.exports[node]},
            "show bgp l2vpn evpn route detail json": lambda: self.table(node),
            f"show bgp vni {e['vni']} json": lambda: self.vni_table(node),
            f"show evpn vni {e['vni']} json": lambda: self.zebra(node),
            f"show evpn mac vni {e['vni']} json": lambda: {"numMacs": len(macs), "macs": macs} if macs else {},
            "show bgp ipv4 unicast json": lambda: self.underlay(node)[0],
            "show running-config": lambda: self.config(node),
            "bridge -j fdb show": lambda: self.fdb(node),
            "ip -j link show": lambda: links,
            "bridge -j vlan show": lambda: vlans,
            "ip -j route show": lambda: self.underlay(node)[1],
        }[cmd]()

    def exec(self, node, *argv, timeout=10):
        cmd = argv[2] if argv[0] == "vtysh" else " ".join(argv)
        self.calls.append((node, cmd))
        if (node, cmd) in self.fail:
            raise RuntimeError(self.fail[node, cmd])
        data = self.respond(node, cmd)
        data = self.patches.get((node, cmd), lambda d: d)(data)
        return data if isinstance(data, str) else json.dumps(data)


def lab(tmp_path, manifest, scenario):
    return fault.FaultRun(Net(tmp_path, manifest), scenario)


def retry(run):
    return fault.FaultRun(run.run, run.scenario)


def mismatch(run):
    value = run.checks[-1]["observed"]["value"]
    return value.get("error") or value["mismatch"]


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_an_interrupt_during_state_dispatch_cannot_be_retried_as_a_read_error(tmp_path, rendered, monkeypatch, signum):
    run = lab(tmp_path, rendered, "rt-mismatch")
    submit = fault_evpn.ThreadPoolExecutor.submit

    def interrupt_before_relocking(pool, *args):
        monkeypatch.setattr(fault_evpn.ThreadPoolExecutor, "submit", submit)
        lock = threading.Lock()
        with lock:
            lock.release()
            signal.raise_signal(signum)
            lock.acquire()
        return submit(pool, *args)

    monkeypatch.setattr(fault_evpn.ThreadPoolExecutor, "submit", interrupt_before_relocking)
    with handle_termination(), pytest.raises(KeyboardInterrupt):
        fault_evpn.check_state(run, "before")
    assert not run.run.calls


@pytest.mark.parametrize("scenario", SCENARIOS)
@pytest.mark.parametrize("inventory", ["rendered", "alternative"])
def test_each_fault_moves_from_baseline_to_its_own_state_and_back(tmp_path, rendered, scenario, inventory):
    m = rendered if inventory == "rendered" else alternative(rendered)
    run = lab(tmp_path, m, scenario)
    assert fault_evpn.check_state(run, "before"), mismatch(run)
    assert not fault_evpn.check_state(retry(run), "during")
    run.run.apply(scenario, fault_evpn.alt_rt(m["evpn"]))
    assert fault_evpn.check_state(run, "during"), mismatch(run)
    assert not fault_evpn.check_state(retry(run), "after")
    run.run.__init__(run.run.path, m)
    assert fault_evpn.check_state(run, "after"), mismatch(run)
    assert [c["id"] for c in run.checks] == [f"fault.state.{p}" for p in ("before", "during", "after")]


@pytest.mark.parametrize("scenario,other", list(itertools.permutations(SCENARIOS, 2)))
def test_no_fault_passes_for_another(tmp_path, rendered, scenario, other):
    run = lab(tmp_path, rendered, scenario)
    run.run.apply(other, fault_evpn.alt_rt(rendered["evpn"]))
    assert not fault_evpn.check_state(run, "during")


def test_imet_withdrawal_names_every_layer_it_changes(tmp_path, rendered):
    run = lab(tmp_path, rendered, "imet-withdraw")
    run.run.apply("imet-withdraw")
    run.run.flood.add("leaf2")
    assert not fault_evpn.check_state(run, "during")
    imet = "[3]:[0]:[32]:[10.254.0.12]"
    assert sorted(mismatch(run)) == sorted([
        "leaf1/evpn/10.255.0.12:10010/" + imet, "leaf1/vni/" + imet, "leaf1/zebra/her", f"leaf1/fdb/{ZERO}",
        "leaf2/evpn/10.255.0.12:10010/" + imet, "leaf2/vni/" + imet, f"leaf2/fdb/{ZERO}"])
    assert mismatch(run)["leaf1/zebra/her"] == {"expected": [], "observed": [["10.254.0.12", "HER"]]}


def test_vtep_withdrawal_requires_both_spines_and_the_router_id_anchor(tmp_path, rendered):
    run = lab(tmp_path, rendered, "vtep-withdraw")
    run.run.apply("vtep-withdraw")
    t2 = "spine2/evpn/10.255.0.12:10010/[2]:[0]:[48]:[02:00:00:00:10:12]"

    def still_valid(table):
        for group in table["10.255.0.12:10010"]["[2]:[0]:[48]:[02:00:00:00:10:12]"]["paths"]:
            group[0].update(valid=True)
            group[0]["nexthops"][0]["accessible"] = True
        return table

    run.run.patches["spine2", "show bgp l2vpn evpn route detail json"] = still_valid
    assert not fault_evpn.check_state(run, "during")
    assert list(mismatch(run)) == [t2]
    assert mismatch(run)[t2]["observed"][0] | {"valid": False, "accessible": False} == mismatch(run)[t2]["expected"][0]
    run = retry(run)
    run.run.patches = {("leaf1", "ip -j route show"): lambda routes: [r for r in routes if r["dst"] != "10.255.0.12"]}
    assert not fault_evpn.check_state(run, "during")
    assert mismatch(run) == {"leaf1/routes/10.255.0.12/32": {"expected": [["10.0.0.0", "eth1"], ["10.0.0.2", "eth2"]],
                                                              "observed": None}}


def test_global_paths_judge_each_reflector(tmp_path, rendered):
    run = lab(tmp_path, rendered, "rt-mismatch")

    def one_inaccessible(table):
        table["10.255.0.12:10010"]["[3]:[0]:[32]:[10.254.0.12]"]["paths"][1][0]["nexthops"][0]["accessible"] = False
        return table

    run.run.patches["leaf1", "show bgp l2vpn evpn route detail json"] = one_inaccessible
    assert not fault_evpn.check_state(run, "before")
    [(key, values)] = mismatch(run).items()
    assert key == "leaf1/evpn/10.255.0.12:10010/[3]:[0]:[32]:[10.254.0.12]"
    assert {row["peer"]: row["accessible"] for row in values["observed"]} == {"10.255.0.1": True, "10.255.0.2": False}


@pytest.mark.parametrize("scenario,setup,keys", [
    ("rt-mismatch", lambda net, alt: net.imports["leaf1"].append(alt), ["leaf1/config/vni", "leaf1/rt/import"]),
    ("rt-mismatch", lambda net, alt: net.imports["leaf2"].append(alt), ["leaf2/config/vni", "leaf2/rt/import"]),
    ("imet-withdraw", lambda net, alt: net.lines["leaf2", "evpn"].append("flooding head-end-replication"),
     ["leaf2/config/flooding"]),
    ("imet-withdraw", lambda net, alt: net.lines["leaf1", "vni"].append("flooding head-end-replication"),
     ["leaf1/config/vni"]),
    ("vtep-withdraw", lambda net, alt: net.lines["leaf2", "ipv4"].append("redistribute connected"),
     ["leaf2/config/origination"]),
    ("imet-withdraw", lambda net, alt: net.networks["leaf1"].remove("10.255.0.11/32"), ["leaf1/config/origination"]),
])
def test_before_refuses_foreign_intent_that_restore_would_erase(tmp_path, rendered, scenario, setup, keys):
    run = lab(tmp_path, rendered, scenario)
    setup(run.run, fault_evpn.alt_rt(rendered["evpn"]))
    assert not fault_evpn.check_state(run, "before")
    assert sorted(mismatch(run)) == keys


def test_existing_flooding_disable_or_missing_vtep_network_block_the_baseline(tmp_path, rendered):
    run = lab(tmp_path, rendered, "imet-withdraw")
    run.run.apply("imet-withdraw")
    assert not fault_evpn.check_state(run, "before")
    assert mismatch(run)["leaf2/config/vni"]["observed"][0] == "flooding disable"
    run = lab(tmp_path, rendered, "vtep-withdraw")
    run.run.apply("vtep-withdraw")
    assert not fault_evpn.check_state(run, "before")
    assert mismatch(run)["leaf2/config/origination"] == {"expected": ["network 10.254.0.12/32", "network 10.255.0.12/32"],
                                                         "observed": ["network 10.255.0.12/32"]}


def test_leftover_svi_fails_the_l2_baseline(tmp_path, rendered):
    run = lab(tmp_path, rendered, "imet-withdraw")
    run.run.svi = True
    assert not fault_evpn.check_state(run, "before")
    assert mismatch(run)["leaf1/links"] == {"expected": ["br0", "vx0"], "observed": ["br0", "vlan10", "vx0"]}
    assert {"leaf1/vlans/br0", "leaf2/zebra/arp_nd"} <= set(mismatch(run))


def drop(key):
    def edit(data):
        del data[key]
        return data
    return edit


def drop_prefix(table):
    del table["10.255.0.12:10010"]["[3]:[0]:[32]:[10.254.0.12]"]
    return table


def drop_valid(table):
    del table["10.255.0.12:10010"]["[3]:[0]:[32]:[10.254.0.12]"]["paths"][0][0]["valid"]
    return table


@pytest.mark.parametrize("detail", [True, False], ids=["global", "per-vni"])
@pytest.mark.parametrize("edit,diagnostic", [
    (lambda p: p["extendedCommunity"].update(string="RT:65530:10010 ET:80"), "ET:8"),
    (lambda p: p["nexthops"].append({"ip": "10.254.0.99"}), "nexthops"),
    (lambda p: p.update(valid=1), "valid"),
])
def test_check_both_imet_paths_before_any_fault(tmp_path, rendered, detail, edit, diagnostic):
    run = lab(tmp_path, rendered, "rt-mismatch")
    cmd = "show bgp l2vpn evpn route detail json" if detail else "show bgp vni 10010 json"

    def damage_second_path(reply):
        table = reply["10.255.0.12:10010"] if detail else reply
        edit(table["[3]:[0]:[32]:[10.254.0.12]"]["paths"][1][0])
        return reply

    run.run.patches["leaf1", cmd] = damage_second_path
    assert not fault_evpn.check_state(run, "before")
    error = mismatch(run)
    assert cmd in error and "10.255.0.2" in error and diagnostic in error


@pytest.mark.parametrize("node,cmd,edit,error", [
    ("leaf1", "show evpn vni 10010 json", drop("numRemoteVteps"), "leaf1 `show evpn vni 10010 json`: KeyError: 'numRemoteVteps'"),
    ("leaf1", "show evpn vni 10010 json", drop("remoteVteps"), "KeyError: 'remoteVteps'"),
    ("leaf1", "show evpn vni 10010 json", lambda d: {**d, "numRemoteVteps": 0}, "numRemoteVteps 0 disagrees with 1"),
    ("leaf1", "show evpn vni 10010 json", lambda d: {**d, "numRemoteVteps": True},
     "numRemoteVteps True is not a nonnegative integer"),
    ("leaf2", "show bgp vni 10010 json", drop("macTable"), "leaf2 `show bgp vni 10010 json`: KeyError: 'macTable'"),
    ("leaf1", "show bgp l2vpn evpn route detail json", drop_prefix,
     "numPrefix 4 and numPaths 6 disagree with 3 prefixes and 4 paths"),
    ("leaf1", "show bgp l2vpn evpn route detail json", drop_valid, "KeyError: 'valid'"),
    ("leaf1", "show evpn mac vni 10010 json", lambda d: {**d, "numMacs": 3}, "numMacs 3 disagrees with 2 MAC entries"),
    ("leaf2", "bridge -j fdb show", lambda d: "", "leaf2 `bridge -j fdb show`: JSONDecodeError"),
    ("leaf1", "show bgp ipv4 unicast json", drop("routes"), "KeyError: 'routes'"),
    ("leaf1", "show running-config", lambda text: text.replace("router bgp 65101", "router bgp 1"),
     "no `router bgp 65101` block"),
    ("leaf2", "show running-config", lambda text: text.replace("  vni 10010", "  vni 1"), "KeyError: 'vni 10010'"),
])
def test_missing_or_inconsistent_data_fails_closed(tmp_path, rendered, node, cmd, edit, error):
    run = lab(tmp_path, rendered, "imet-withdraw")
    run.run.patches[node, cmd] = edit
    assert not fault_evpn.check_state(run, "before")
    assert error in mismatch(run)


def test_empty_mac_table_is_judged_as_no_macs(tmp_path, rendered):
    run = lab(tmp_path, rendered, "imet-withdraw")
    run.run.patches["leaf1", "show evpn mac vni 10010 json"] = lambda data: {}
    assert not fault_evpn.check_state(run, "before")
    assert sorted(mismatch(run)) == ["leaf1/macs/02:00:00:00:10:11", "leaf1/macs/02:00:00:00:10:12"]


def test_alt_rt_needs_a_32_bit_assigned_field_and_a_new_value():
    assert fault_evpn.alt_rt({"asn": 65530, "vni": 10010, "rt": "65530:10010"}) == "65530:10011"
    for evpn in ({"asn": 4200000000, "vni": 10010, "rt": "4200000000:10010"},
                 {"asn": 65530, "vni": 10010, "rt": "65530:10011"}):
        with pytest.raises(ValueError, match="2-octet ASN"):
            fault_evpn.alt_rt(evpn)


def test_unsafe_alternate_rt_fails_before_any_command(tmp_path, rendered):
    m = copy.deepcopy(rendered)
    m["evpn"]["rt"] = f"{m['evpn']['asn']}:{m['evpn']['vni'] + 1}"
    run = lab(tmp_path, m, "rt-mismatch")
    assert not fault_evpn.check_state(run, "before")
    assert "2-octet ASN" in run.checks[-1]["observed"]["error"]
    assert run.run.calls == []


def test_saves_compared_views_and_raw_responses(tmp_path, rendered):
    run = lab(tmp_path, rendered, "vtep-withdraw")
    run.run.fail["spine2", "show bgp l2vpn evpn route detail json"] = "spine2: `vtysh` exited 1: daemon down"
    assert not fault_evpn.check_state(run, "before")
    check = run.checks[-1]
    assert check["node"] == "leaf1,leaf2,spine1,spine2"
    assert check["observed"]["value"] == {"error": "spine2: `vtysh` exited 1: daemon down"}
    failed = run.dir / "fault.state.before"
    error = failed / "spine2" / "show-bgp-l2vpn-evpn-route-detail-json.err"
    assert error.read_text().startswith("spine2:")
    assert json.loads((failed / "observed.json").read_text()) is None
    run.run.fail = {}
    run = retry(run)
    assert fault_evpn.check_state(run, "before")
    assert error.read_text().startswith("spine2:")
    folder = run.dir / "fault.state.before"
    check = run.checks[-1]
    assert check["evidence"] == run.rel("fault.state.before.json")
    assert check["expected"] == {"view": run.rel("fault.state.before/expected.json"), "mismatch": {}}
    expected, observed = (json.loads((folder / name).read_text()) for name in ("expected.json", "observed.json"))
    assert expected == observed and set(observed) == {"leaf1", "leaf2", "spine1", "spine2"}
    raw = {path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.parent != folder}
    assert {"leaf1/ip-j-route-show.json", "leaf2/show-running-config.txt", "spine1/show-bgp-l2vpn-evpn-route-detail-json.json",
            "leaf2/show-bgp-vni-10010-json.json"} <= raw
    assert len(raw) == len(run.run.calls) // 2 == 24
    assert json.loads((folder / "leaf1" / "show-evpn-vni-10010-json.json").read_text())["numRemoteVteps"] == 1


@pytest.mark.parametrize("node,edit,changed", [
    ("leaf1", lambda text: text.replace("  advertise-all-vni\n", "  advertise-all-vni\n  route-target import 65530:10011\n"),
     ["+  route-target import 65530:10011"]),
    ("leaf2", lambda text: text.replace("  exit-vni\n", "  exit-vni\n  vni 10011\n  exit-vni\n"), ["+  vni 10011", "+  exit-vni"]),
    ("leaf2", lambda text: text.removesuffix("\n"), ["-"]),
], ids=["global import RT", "empty vni block", "final newline"])
def test_after_needs_each_running_config_as_saved_before(tmp_path, rendered, node, edit, changed):
    run = lab(tmp_path, rendered, "rt-mismatch")
    assert fault_evpn.check_state(run, "before"), mismatch(run)
    calls = len(run.run.calls)
    run.run.patches[node, "show running-config"] = edit
    assert not fault_evpn.check_state(run, "after")
    name = f"{node}/show-running-config.txt"
    [(key, lines)] = mismatch(run).items()
    assert key == name and lines[:2] == [f"--- {run.rel('fault.state.before/' + name)}",
                                         f"+++ {run.rel('fault.state.after/' + name)}"]
    assert [line for line in lines[2:] if not line.startswith("@@")] == changed
    assert [c["id"] for c in run.checks] == ["fault.state.before", "fault.state.after"] and len(run.run.calls) == 2 * calls


@pytest.mark.parametrize("saved", [None, b"\xff"], ids=["missing", "not text"])
def test_after_fails_closed_without_a_readable_config_from_before(tmp_path, rendered, saved):
    run = lab(tmp_path, rendered, "imet-withdraw")
    assert fault_evpn.check_state(run, "before"), mismatch(run)
    before = run.dir / "fault.state.before" / "leaf2" / "show-running-config.txt"
    before.unlink() if saved is None else before.write_bytes(saved)
    assert not fault_evpn.check_state(run, "after")
    assert mismatch(run).startswith("leaf2 has no readable running config saved before the fault: ")
    assert (run.dir / "fault.state.after" / "leaf2" / "show-running-config.txt").read_text() == run.run.config("leaf2")


def files(root):
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in root.rglob("*") if path.is_file()}


def test_a_repeated_phase_keeps_the_first_evidence_and_fails_closed(tmp_path, rendered):
    run = lab(tmp_path, rendered, "rt-mismatch")
    assert fault_evpn.check_state(run, "before"), mismatch(run)
    saved, calls = files(run.dir), len(run.run.calls)
    assert {"fault.state.before.json", "fault.state.before/expected.json", "fault.state.before/observed.json"} <= set(saved)
    assert not fault_evpn.check_state(run, "before")
    assert files(run.dir) == saved
    assert len(run.run.calls) == calls
    assert run.checks[-1]["evidence"] == run.rel("fault.state.before")


@pytest.mark.parametrize("target", ["directory", "dangling"])
def test_a_symlinked_phase_folder_is_never_written_through(tmp_path, rendered, target):
    run = lab(tmp_path, rendered, "vtep-withdraw")
    outside = tmp_path / "outside"
    if target == "directory":
        outside.mkdir()
    (run.dir / "fault.state.during").symlink_to(outside, target_is_directory=True)
    assert not fault_evpn.check_state(run, "during")
    assert not outside.exists() or list(outside.iterdir()) == []
    assert (run.dir / "fault.state.during").is_symlink()
    assert run.run.calls == [] and [path.name for path in run.dir.iterdir()] == ["fault.state.during"]


def test_polls_until_the_withdrawal_lands(tmp_path, rendered, monkeypatch):
    monkeypatch.setattr(fault, "EVPN_WITHDRAW_DEADLINE_S", 30)
    run = lab(tmp_path, rendered, "vtep-withdraw")
    exec_ = run.run.exec

    def late(node, *argv, timeout=10):
        if len(run.run.calls) == 48:
            run.run.apply("vtep-withdraw")
        return exec_(node, *argv, timeout=timeout)

    run.run.exec = late
    assert fault_evpn.check_state(run, "during"), mismatch(run)
    assert len(run.run.calls) == 72
