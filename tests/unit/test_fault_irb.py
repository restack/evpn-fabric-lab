import copy
import json
import signal
import time
from ipaddress import ip_network
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import fault, fault_irb, fault_probe
from scripts.fault import fault as run_fault

ROOT = Path(__file__).resolve().parents[1]
RRS = {"spine1": "10.255.0.1", "spine2": "10.255.0.2"}
ROUTED, EXTERNAL = ("l3vni-unbind", "l3rt-mismatch"), ("type5-withdraw",)


def manifest(case="routed"):
    lab, slug = {"routed": ("04-symmetric-irb", "i4a"), "external": ("04-irb-external", "i4b")}[case]
    leaves = {"leaf1": ("10.255.0.11", "10.254.0.11", 65101, "10010", "01"),
              "leaf2": ("10.255.0.12", "10.254.0.12", 65102, "10020", "02")}
    nodes = {s: {"role": "spine", "asn": 65000, "router_id": rid, "vtep": None} for s, rid in RRS.items()}
    nodes |= {leaf: {"role": "leaf", "asn": asn, "router_id": rid, "vtep": vtep, "rd": f"{rid}:{vni}",
                     "rmac": f"02:00:00:00:04:{n}", "l3rd": f"{rid}:50001"}
              for leaf, (rid, vtep, asn, vni, n) in leaves.items()}
    nodes |= {"hosta": {"role": "host", "ip": "192.168.10.11", "mac": "02:00:00:00:10:11"},
              "hostb": {"role": "host", "ip": "192.168.20.12", "mac": "02:00:00:00:10:12"}}
    fabric = [("leaf1", "leaf2", "border1")[i // 2] for i in range(6 if case == "external" else 4)]
    links = [{"a": f"spine{i % 2 + 1}", "a_if": f"eth{i // 2 + 1}", "a_ip": f"10.0.0.{2 * i}", "b": leaf,
              "b_if": f"eth{i % 2 + 1}", "b_ip": f"10.0.0.{2 * i + 1}", "mtu": 1600} for i, leaf in enumerate(fabric)]
    links += [{"a": leaf, "a_if": "eth3", "a_ip": None, "b": host, "b_if": "eth1", "b_ip": None, "mtu": 1500}
              for leaf, host in (("leaf1", "hosta"), ("leaf2", "hostb"))]
    access = {leaf: {"host": host, "vlan": vlan, "vni": 10000 + vlan, "rt": f"65530:{10000 + vlan}", "svi": f"vlan{vlan}",
                     "subnet": f"192.168.{vlan}.0/24", "gateway": f"192.168.{vlan}.1",
                     "gateway_mac": nodes[leaf]["rmac"], "gw_if": f"vlan{vlan}"}
              for leaf, host, vlan in (("leaf1", "hosta", 10), ("leaf2", "hostb", 20))}
    irb = {"case": case, "vrf": "tenant-a", "table": 1001, "l3vni": 50001, "l3vlan": 4001, "l3svi": "vlan4001",
           "l3rt": "65530:50001", "access": access, "external": None}
    if case == "external":
        nodes["border1"] = {"role": "leaf", "asn": 65103, "router_id": "10.255.0.13", "vtep": "10.254.0.13",
                            "rmac": "02:00:00:00:04:03", "l3rd": "10.255.0.13:50001"}
        nodes["ce1"] = {"role": "ce", "router_id": "10.255.0.21", "asn": 65201, "vtep": None}
        links.append({"a": "border1", "a_if": "eth3", "a_ip": "10.1.0.0", "b": "ce1", "b_if": "eth1", "b_ip": "10.1.0.1",
                      "mtu": 1500})
        irb["external"] = {"border": "border1", "ce": "ce1", "approved": "203.0.113.0/24", "rejected": "198.51.100.0/24",
                           "approved_ip": "203.0.113.1", "rejected_ip": "198.51.100.1",
                           "return_prefix": "192.168.10.11/32", "border_mac": "02:00:00:00:04:04",
                           "ce_mac": "02:00:00:00:04:05"}
    return {"lab": lab, "run_id": "t", "name": f"efl-{slug}-t", "overlay": "ibgp", "vni": 10010, "nodes": nodes,
            "links": links, "irb": irb,
            "evpn": {"asn": 65530, "rt": "65530:10010", "local_preference": 175, "vlan": 10, "vni": 10010,
                     "bridge": "br0", "vxlan": "vx0"}}


def tenant(m, scenario):
    return fault_irb.Tenant.from_manifest(m, scenario, "leaf1", "leaf2")


def path(peer, vtep, communities, vni, local=False):
    hop = {"ip": vtep, "hostname": "spine1", "afi": "ipv4", "metric": 0, "accessible": True, "used": True}
    row = {"vni": vni, "aspath": {"string": "", "segments": [], "length": 0}, "origin": "IGP", "valid": True,
           "extendedCommunity": {"string": " ".join(communities)}, "nexthops": [hop],
           "peer": {"peerId": peer, "routerId": peer, "type": "external"}}
    return row | ({"local": True, "weight": 32768} if local else {"locPrf": 175, "originatorId": vtep})


class Irb:
    def __init__(self, path, m):
        self.path, self.manifest = path, m
        self.t = tenant(m, "type5-withdraw" if m["irb"]["case"] == "external" else "l3vni-unbind")
        self.ext, self.nodes = self.t.external, m["nodes"]
        self.bound = {r.name: True for r in self.t.routers()}
        self.imports = {r.name: [self.t.l3rt] for r in self.t.routers()}
        self.networks = [self.ext.approved, self.ext.rejected] if self.ext else []
        self.calls, self.streams, self.fail, self.garble, self.ignore = [], {}, {}, {}, set()
        self.signal_on, self.reach, self.during_fail, self.during_signal = None, {}, None, None
        self.baseline = {node: self.config(node) for node in self.configs()}

    def container(self, node):
        return f"clab-{self.manifest['name']}-{node}"

    def configs(self):
        return [r.name for r in self.t.routers()] + ([self.ext.ce] if self.ext else [])

    def access(self):
        return (self.t.local, self.t.remote)

    def imports_l3(self, viewer, exporter):
        return self.bound[viewer] and self.bound[exporter] and self.t.l3rt in self.imports[viewer]

    def vrf_routes(self, viewer):
        routes = {f"{a.ip}/32": a.leaf for a in self.access() if a.leaf.name != viewer and self.imports_l3(viewer, a.leaf.name)}
        if self.ext and self.ext.approved in self.networks and viewer != self.ext.border.name and \
                self.imports_l3(viewer, self.ext.border.name):
            routes[self.ext.approved] = self.ext.border
        return routes

    def macip_path(self, a, peer, local=False):
        bound = self.bound[a.leaf.name]
        communities = ["ET:8", f"RT:{a.rt}", *([f"RT:{self.t.l3rt}", f"Rmac:{a.leaf.rmac}"] if bound else [])]
        return path(peer, a.leaf.vtep, communities, f"{a.vni}/{self.t.l3vni}" if bound else str(a.vni), local)

    def evpn(self, viewer):
        out = {}
        for a in self.access():
            peers = ["0.0.0.0"] if a.leaf.name == viewer else list(RRS.values())
            mac = f"[2]:[0]:[48]:[{a.mac}]"
            routes = {mac: [[path(p, a.leaf.vtep, ["ET:8", f"RT:{a.rt}"], str(a.vni), p == "0.0.0.0")] for p in peers],
                      a.macip: [[self.macip_path(a, p, p == "0.0.0.0")] for p in peers],
                      f"[3]:[0]:[32]:[{a.leaf.vtep}]": [[{**path(p, a.leaf.vtep, ["ET:8", f"RT:{a.rt}"], None),
                                                          "pmsi": {"tunnelType": "Ingress Replication"}}] for p in peers]}
            out[a.rd] = {"rd": a.rd, **{k: {"prefix": k, "paths": v} for k, v in routes.items()}, "numRoutes": 3}
        if self.ext:
            x, t5 = self.ext, self.ext.type5
            out[x.border.l3rd] = {}
            if x.approved in self.networks:
                rows = [[path(p, x.border.vtep, [f"RT:{self.t.l3rt}", "ET:8", f"Rmac:{x.border.rmac}"], str(self.t.l3vni))]
                        for p in RRS.values()]
                out[x.border.l3rd] = {"rd": x.border.l3rd, t5: {"prefix": t5, "paths": rows}, "numRoutes": 1}
        prefixes = [r for t in out.values() for k, r in t.items() if k.startswith("[")]
        return {**out, "numPrefix": len(prefixes), "numPaths": sum(len(r["paths"]) for r in prefixes)}

    def rib(self, viewer):
        router = next(r for r in self.t.routers() if r.name == viewer)
        routes = {prefix: [{"valid": True, "pathFrom": "external", "peerId": rr, "locPrf": 175, "path": "",
                            "nexthops": [{"ip": origin.vtep, "afi": "ipv4", "used": True}]} for rr in RRS.values()]
                  for prefix, origin in self.vrf_routes(viewer).items()}
        if self.ext and viewer == self.ext.border.name and self.ext.approved in self.networks:
            routes[self.ext.approved] = [{"valid": True, "peerId": self.ext.ce_ip, "path": "65201",
                                          "nexthops": [{"ip": self.ext.ce_ip, "afi": "ipv4", "used": True}]}]
        return {"vrfId": 4, "vrfName": self.t.vrf, "routerId": router.router_id, "localAS": router.asn, "routes": routes,
                "totalRoutes": len(routes), "totalPaths": sum(map(len, routes.values())), "numRoutes": len(routes)}

    def fib(self, viewer):
        rows = [{"type": "unreachable", "dst": "default", "metric": 4278198272, "flags": []}]
        for a in self.access():
            if a.leaf.name == viewer:
                rows.append({"dst": a.subnet, "dev": a.gw_if, "protocol": "kernel", "scope": "link", "prefsrc": a.gateway})
        if self.ext and viewer == self.ext.border.name:
            rows.append({"dst": "10.1.0.0/31", "dev": self.ext.border_if, "protocol": "kernel", "scope": "link"})
            if self.ext.approved in self.networks:
                rows.append({"dst": self.ext.approved, "gateway": self.ext.ce_ip, "dev": self.ext.border_if,
                             "protocol": "bgp", "metric": 20})
        for prefix, origin in self.vrf_routes(viewer).items():
            rows.append({"dst": prefix.removesuffix("/32"), "nhid": 29, "gateway": origin.vtep, "dev": self.t.l3svi,
                         "protocol": "bgp", "metric": 20, "flags": ["onlink"]})
        return rows

    def vni(self, viewer):
        router = next(r for r in self.t.routers() if r.name == viewer)
        l3 = {"vni": self.t.l3vni, "type": "L3", "inKernel": "True", "rd": router.l3rd, "rmac": router.rmac,
              "importRTs": self.imports[viewer], "exportRTs": [self.t.l3rt]}
        auto = f"{router.asn}:{self.t.l3vni}"
        l2 = {"vni": self.t.l3vni, "type": "L2", "inKernel": "True", "rd": f"{router.router_id}:4",
              "importRTs": [auto], "exportRTs": [auto]}
        return {"advertiseAllVnis": "Enabled", "numVnis": 2, str(self.t.l3vni): l3 if self.bound[viewer] else l2}

    def vrfs(self, viewer):
        router = next(r for r in self.t.routers() if r.name == viewer)
        rows = [{"vrf": self.t.vrf, "vni": self.t.l3vni, "vxlanIntf": "vx0", "sviIntf": self.t.l3svi, "state": "Up",
                 "routerMac": router.rmac}]
        return {"vrfs": rows if self.bound[viewer] else []}

    def config(self, node):
        head = f"Building configuration...\n\nCurrent configuration:\n!\nfrr version 10.7.1_git\nhostname {node}\n!\n"
        if self.ext and node == self.ext.ce:
            nets = "".join(f"  network {n}\n" for n in sorted(self.networks, key=ip_network))
            return (head + f"router bgp {self.ext.ce_asn}\n bgp router-id 10.255.0.21\n neighbor {self.ext.border_ip} "
                    f"remote-as 65103\n !\n address-family ipv4 unicast\n{nets}  neighbor {self.ext.border_ip} "
                    "prefix-list RETURN in\n exit-address-family\nexit\n!\nend\n")
        r = next(r for r in self.t.routers() if r.name == node)
        vrf = f"vrf {self.t.vrf}\n" + (f" vni {self.t.l3vni}\n" if self.bound[node] else "") + "exit-vrf\n!\n"
        default = (f"router bgp {r.asn}\n bgp router-id {r.router_id}\n !\n address-family ipv4 unicast\n"
                   f"  network {r.vtep}/32\n  network {r.router_id}/32\n exit-address-family\n !\n"
                   " address-family l2vpn evpn\n  advertise-all-vni\n  vni 10010\n   rd x\n  exit-vni\n"
                   " exit-address-family\nexit\n!\n")
        advertise = "  advertise ipv4 unicast route-map APPROVED-ONLY\n" if self.ext and node == self.ext.border.name else ""
        rts = "".join(f"  route-target import {rt}\n" for rt in self.imports[node])
        tenant_bgp = (f"router bgp {r.asn} vrf {self.t.vrf}\n bgp router-id {r.router_id}\n !\n address-family l2vpn evpn\n"
                      f"{advertise}  rd {r.l3rd}\n{rts}  route-target export {self.t.l3rt}\n exit-address-family\nexit\n!\n")
        return head + vrf + default + tenant_bgp + "end\n"

    def configure(self, node, context, command):
        if command in self.ignore:
            return
        negate, words = command.startswith("no "), command.removeprefix("no ").split()
        asn = self.ext.ce_asn if self.ext and node == self.ext.ce else self.nodes[node]["asn"]
        match context, words:
            case ((vrf,), ["vni", vni]) if vrf == f"vrf {self.t.vrf}" and int(vni) == self.t.l3vni:
                self.bound[node] = not negate
            case ((router, "address-family l2vpn evpn"), ["route-target", "import", rt]) \
                    if router == f"router bgp {asn} vrf {self.t.vrf}":
                self.toggle(self.imports[node], rt, not negate)
            case ((router, "address-family ipv4 unicast"), ["network", prefix]) if router == f"router bgp {asn}":
                self.toggle(self.networks, prefix, not negate)
            case _:
                raise AssertionError(f"unexpected config on {node}: {context} {command}")

    @staticmethod
    def toggle(items, item, present):
        if present and item not in items:
            items.append(item)
        elif not present and item in items:
            items.remove(item)

    def faulted(self):
        return any(self.config(node) != text for node, text in self.baseline.items())

    def changes(self):
        return [call for call in self.calls if "configure terminal" in call]

    def reply(self, node, argv):
        vrf = self.t.vrf
        x = self.ext
        match argv:
            case ("vtysh", "-c", "show running-config"):
                return self.config(node)
            case ("vtysh", "-c", "show vrf vni json"):
                return self.vrfs(node)
            case ("vtysh", "-c", "show bgp l2vpn evpn vni json"):
                return self.vni(node)
            case ("vtysh", "-c", "show bgp l2vpn evpn route detail json"):
                return self.evpn(node)
            case ("vtysh", "-c", cmd) if cmd == f"show bgp vrf {vrf} ipv4 unicast json":
                return self.rib(node)
            case ("ip", "-j", "route", "show", "vrf", name) if name == vrf:
                return self.fib(node)
            case ("vtysh", "-c", cmd) if cmd == f"show bgp vrf {vrf} ipv4 unicast summary json" and node == x.border.name:
                return {"vrfName": vrf, "peers": {x.ce_ip: {"remoteAs": 65201, "state": "Established", "pfxRcd": 1}}}
            case ("vtysh", "-c", "show bgp ipv4 unicast summary json") if node == x.ce:
                return {"vrfName": "default", "peers": {x.border_ip: {"remoteAs": 65103, "state": "Established"}}}
            case ("vtysh", "-c", cmd) if node == x.ce and cmd == (f"show bgp ipv4 unicast neighbors {x.border_ip} "
                                                                  "advertised-routes json"):
                routes = {n: {"addrPrefix": n.split("/")[0], "network": n, "nextHop": "0.0.0.0", "valid": True}
                          for n in sorted(self.networks)}
                return {"bgpLocalRouterId": "10.255.0.21", "advertisedRoutes": routes, "totalPrefixCounter": len(routes)}
            case ("ip", "-j", "route", "show") if node == x.ce:
                ret = {"dst": x.return_prefix.removesuffix("/32"), "nhid": 8, "gateway": x.border_ip, "dev": x.ce_if,
                       "protocol": "bgp", "metric": 20, "flags": []}
                return [{"dst": "10.1.0.0/31", "dev": x.ce_if, "protocol": "kernel", "scope": "link"},
                        {"dst": "203.0.113.0/24", "dev": "ext0", "protocol": "kernel", "scope": "link"}, ret]
        raise AssertionError(f"unexpected command on {node}: {argv}")

    def exec(self, node, *argv, timeout=10):
        self.calls.append((node, *argv))
        line = f"{node} {' '.join(argv)}"
        if self.signal_on and self.signal_on[0] == line:
            signal.raise_signal(self.signal_on[1])
        for text, exc in self.fail.items():
            if text in line:
                raise exc
        if line in self.garble:
            return self.garble[line]
        if argv[0] in ("vtysh", "ip") and "configure terminal" not in argv and self.faulted():
            if self.during_signal:
                signum, self.during_signal = self.during_signal, None
                signal.raise_signal(signum)
            if self.during_fail:
                raise self.during_fail
        match argv:
            case ("kill", "-INT", pid):
                self.streams[int(pid)].stop()
                return ""
            case ("ping", "-c", "2", "-i", "0.2", "-W", "1", "-I", _, _):
                return "2 packets transmitted, 2 received, 0% packet loss\n"
            case ("vtysh", "-c", "configure terminal", *rest) if rest[::2] == ["-c"] * (len(rest) // 2):
                *context, command = rest[1::2]
                self.configure(node, tuple(context), command)
                return ""
        out = self.reply(node, argv)
        return out if isinstance(out, str) else json.dumps(out)

    def answer(self, node, dst):
        if (node, dst) in self.reach:
            return self.reach[node, dst]()
        local, remote = self.access()
        if dst == remote.ip:
            return f"{remote.ip}/32" in self.vrf_routes("leaf1") and f"{local.ip}/32" in self.vrf_routes("leaf2")
        if self.ext and dst == self.ext.approved_ip:
            return self.ext.approved in self.vrf_routes("leaf1")
        return True


class Ping:
    def __init__(self, fabric, argv, stdout=None, **_):
        self.fabric, self.node, self.dst = fabric, argv[2].rsplit("-", 1)[1], argv[-1]
        self.payload, self.log = int(argv[argv.index("-s") + 1]), Path(stdout.name)
        self.src, self.returncode = argv[argv.index("-I") + 1], None
        self.pid = 100 + len(fabric.streams)
        fabric.streams[self.pid] = self
        self.log.write_text(f"pid {self.pid}\n")
        self.seq, self.answered = 0, True
        self.start = fault_probe.time.monotonic()

    def sample_until(self, end):
        with self.log.open("a") as out:
            while (sent := self.start + (self.seq + 0.5) * fault_probe.INTERVAL_S) < end:
                if not self.answered:
                    out.write(f"[{sent:.6f}] no answer yet for icmp_seq={self.seq}\n")
                self.seq += 1
                self.answered = self.fabric.answer(self.node, self.dst)
                if self.answered:
                    out.write(f"[{sent + 0.00005:.6f}] {self.payload + 8} bytes from {self.dst}: icmp_seq={self.seq} ttl=62 "
                              "time=0.05 ms\n")

    def stop(self):
        with self.log.open("a") as out:
            out.write(f"\n{self.seq} packets transmitted\n")
        self.returncode = 0

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        assert self.returncode is not None
        return self.returncode


def simulate_pings(monkeypatch, fabric):
    now = 0.0

    def advance(seconds):
        nonlocal now
        now += seconds
        for stream in fabric.streams.values():
            if stream.poll() is None:
                stream.sample_until(now)

    clock = SimpleNamespace(time=lambda: now, monotonic=lambda: now, sleep=advance,
                            strftime=time.strftime, gmtime=time.gmtime)
    monkeypatch.setattr(fault, "time", clock)
    monkeypatch.setattr(fault_probe, "time", clock)
    for name, value in dict(INTERVAL_S=0.01, REPLY_DEADLINE_S=0.1, SUSTAINED_REPLIES=5, RECOVERY_BOUND_S=0.5,
                            RESTORE_BOUND_S=1.0, SETTLE_S=0.05).items():
        monkeypatch.setattr(fault_probe, name, value)
    for name, value in dict(OUTAGE_HOLD_S=0.2, POLL_S=0.01, BASELINE_DEADLINE_S=2.0, CONVERGENCE_TIMEOUT_S=0.3,
                            EVPN_WITHDRAW_DEADLINE_S=0.5).items():
        monkeypatch.setattr(fault, name, value)


@pytest.fixture
def make(tmp_path, monkeypatch):
    def make(m):
        fabric = Irb(tmp_path, m)
        simulate_pings(monkeypatch, fabric)
        monkeypatch.setattr(fault_probe.subprocess, "Popen", lambda argv, **kw: Ping(fabric, argv, **kw))
        return fabric

    return make


def case_of(scenario):
    return "external" if scenario in EXTERNAL else "routed"


def by_id(checks):
    return {c["id"]: c for c in checks}


def measure(lab, phase):
    passed = fault_irb.check_state(lab, tenant(lab.run.manifest, lab.scenario), phase, 0)
    return passed, lab.checks[-1]


def fresh(make, scenario):
    fabric = make(manifest(case_of(scenario)))
    return fabric, fault.FaultRun(fabric, scenario)


VRF_EVPN = ("router bgp 65101 vrf tenant-a", "address-family l2vpn evpn")
APPLY = {"l3vni-unbind": [("leaf1", ("vrf tenant-a",), "no vni 50001")],
         "l3rt-mismatch": [("leaf1", VRF_EVPN, "route-target import 65530:50011"),
                           ("leaf1", VRF_EVPN, "no route-target import 65530:50001")],
         "type5-withdraw": [("ce1", ("router bgp 65201", "address-family ipv4 unicast"), "no network 203.0.113.0/24")]}


def undo(command):
    return command[3:] if command.startswith("no ") else f"no {command}"


def inject(fabric, scenario):
    for node, context, command in APPLY[scenario]:
        fabric.configure(node, context, command)


@pytest.mark.parametrize("scenario", ROUTED + EXTERNAL)
def test_each_fault_moves_the_measured_state_and_back_to_identical_configs(make, scenario):
    fabric, lab = fresh(make, scenario)
    assert measure(lab, "before")[0]
    inject(fabric, scenario)
    assert measure(lab, "during")[0]
    for node, context, command in reversed(APPLY[scenario]):
        fabric.configure(node, context, undo(command))
    passed, check = measure(lab, "after")
    assert passed, check
    folder = lab.dir / "fault.state.after"
    assert json.loads((folder / "observed.json").read_text()) == json.loads((folder / "expected.json").read_text())
    for node, text in fabric.baseline.items():
        assert (folder / node / "show-running-config.txt").read_text() == text


def test_withdrawal_evidence_dates_the_first_read_separately_from_the_first_match(make, monkeypatch):
    scenario = "type5-withdraw"
    fabric, lab = fresh(make, scenario)
    lab.origin, lab.since = 40.0, 42.1
    now = 42.1
    fetch = fault_irb.fetch

    def read(run, commands):
        nonlocal now
        now += 0.04
        return fetch(run, commands)

    def advance(interval):
        nonlocal now
        now += interval
        inject(fabric, scenario)

    monkeypatch.setattr(fault_irb, "fetch", read)
    monkeypatch.setattr(fault, "time", SimpleNamespace(monotonic=lambda: now, sleep=advance))
    assert fault_irb.check_state(lab, tenant(fabric.manifest, scenario), "during", 1)
    check = lab.checks[-1]
    saved = json.loads((fabric.path / check["evidence"]).read_text())
    assert saved["observed"] == check["observed"] == {
        "value": {"mismatch": {}, "view": lab.rel("fault.state.during/observed.json")},
        "attempts": 2, "first_at_s": 2.14, "at_s": 2.19, "after_s": 0.09,
    }


@pytest.mark.parametrize("scenario", ROUTED + EXTERNAL)
def test_an_ignored_change_fails_the_during_state(make, scenario):
    fabric, lab = fresh(make, scenario)
    fabric.ignore = {command for _, _, command in APPLY[scenario]}
    inject(fabric, scenario)
    passed, check = measure(lab, "during")
    assert not passed and check["observed"]["value"]["mismatch"]


def expected(scenario):
    t = tenant(manifest(case_of(scenario)), scenario)
    return fault_irb.expect(t, "before"), fault_irb.expect(t, "during")


def changed(before, during, node):
    return {layer for layer in before[node] if before[node][layer] != during[node][layer]}


def test_unbinding_leaf1_loses_both_imported_host_routes_and_keeps_bs_global_route():
    before, view = expected("l3vni-unbind")
    leaf1, leaf2 = view["leaf1"], view["leaf2"]
    assert changed(before, view, "leaf1") == {"vrf", "vni", "rib", "fib", "config"}
    assert changed(before, view, "leaf2") == {"evpn", "rib", "fib"}
    assert leaf1["vrf"] == {} and leaf1["vni"] == {"type": "L2", "import": ["65101:50001"], "export": ["65101:50001"]}
    assert leaf1["rib"]["routes"] == leaf2["rib"]["routes"] == {} and leaf1["config"]["vrf"] == []
    assert sorted(leaf1["fib"]) == ["192.168.10.0/24", "default"] and sorted(leaf2["fib"]) == ["192.168.20.0/24", "default"]
    b_route = leaf1["evpn"]["10.255.0.12:10020"]["[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12]"]
    assert {(r["vni"], tuple(r["rts"]), tuple(r["rmac"])) for r in b_route} == {
        ("10020/50001", ("65530:10020", "65530:50001"), ("02:00:00:00:04:02",))}
    a_route = leaf2["evpn"]["10.255.0.11:10010"]["[2]:[0]:[48]:[02:00:00:00:10:11]:[32]:[192.168.10.11]"]
    assert {(r["peer"], r["vni"], tuple(r["rts"]), tuple(r["rmac"])) for r in a_route} == {
        (rr, "10010", ("65530:10010",), ()) for rr in RRS.values()}


def test_an_import_mismatch_on_leaf1_loses_only_bs_host_route_on_leaf1():
    before, view = expected("l3rt-mismatch")
    assert changed(before, view, "leaf1") == {"vni", "rib", "fib", "config"} and not changed(before, view, "leaf2")
    leaf1 = view["leaf1"]
    assert leaf1["vni"]["import"] == ["65530:50011"] and leaf1["vni"]["export"] == ["65530:50001"]
    assert leaf1["rib"]["routes"] == {} and "192.168.20.12/32" not in leaf1["fib"]
    assert leaf1["config"]["evpn"] == ["rd 10.255.0.11:50001", "route-target export 65530:50001",
                                       "route-target import 65530:50011"]


def test_withdrawing_the_approved_network_keeps_the_ce_session_return_route_and_internal_routes():
    before, view = expected("type5-withdraw")
    assert changed(before, view, "ce1") == {"advertised", "config"}
    assert changed(before, view, "border1") == {"rib", "fib"}
    ce, border = view["ce1"], view["border1"]
    assert ce["sessions"] == {"10.1.0.0": "Established"} and border["sessions"] == {"10.1.0.1": "Established"}
    assert ce["advertised"] == ["198.51.100.0/24"] and ce["config"]["origination"] == ["network 198.51.100.0/24"]
    assert ce["routes"] == {"192.168.10.11/32": ["unicast", "bgp", "eth1", "10.1.0.0"]}
    assert before["border1"]["fib"]["203.0.113.0/24"] == ["unicast", "bgp", "eth3", "10.1.0.1"]
    assert sorted(border["rib"]["routes"]) == ["192.168.10.11/32", "192.168.20.12/32"]
    for leaf, other, rd in (("leaf1", "192.168.20.12/32", "10.255.0.12:10020"),
                            ("leaf2", "192.168.10.11/32", "10.255.0.11:10010")):
        assert changed(before, view, leaf) == {"evpn", "rib", "fib"}
        assert list(view[leaf]["rib"]["routes"]) == [other] and "203.0.113.0/24" not in view[leaf]["fib"]
        assert list(view[leaf]["evpn"]) == [rd]
        assert before[leaf]["evpn"]["10.255.0.13:50001"] == {"[5]:[0]:[24]:[203.0.113.0]": [
            {"peer": rr, "nexthop": "10.254.0.13", "rts": ["65530:50001"], "valid": True, "accessible": True,
             "rmac": ["02:00:00:00:04:03"], "vni": "50001"} for rr in RRS.values()]}


def test_the_measured_leaf1_replies_parse_to_the_routed_baseline():
    replies = json.loads((ROOT / "fixtures" / "irb-leaf1.json").read_text())
    t = tenant(manifest(), "l3vni-unbind")
    layers = ("vrf", "vni", "fib")
    commands = {"leaf1": {layer: fault_irb.command(layer, t, "leaf1") for layer in layers}}
    raw = {"leaf1": {layer: json.dumps(replies[" ".join(argv[2:] if argv[0] == "vtysh" else argv)])
                     for layer, argv in commands["leaf1"].items()}}
    before = fault_irb.expect(t, "before")["leaf1"]
    assert fault_irb.observe(raw, t, commands)["leaf1"] == {layer: before[layer] for layer in layers}


@pytest.mark.parametrize("scenario,line,reply,error", [
    ("l3vni-unbind", "leaf2 vtysh -c show bgp l2vpn evpn route detail json", '{"numPrefix": 1', "JSONDecodeError"),
    ("l3vni-unbind", "leaf1 vtysh -c show bgp vrf tenant-a ipv4 unicast json",
     '{"vrfName": "tenant-a", "routerId": "10.255.0.11", "routes": {}, "totalRoutes": 1, "totalPaths": 2}',
     "totalRoutes 1 and totalPaths 2 disagree"),
    ("l3rt-mismatch", "leaf1 vtysh -c show bgp l2vpn evpn vni json", '{"numVnis": 1}', "KeyError: '50001'"),
    ("type5-withdraw", "ce1 vtysh -c show running-config", "", "no `router bgp 65201` block"),
    ("type5-withdraw", "ce1 vtysh -c show bgp ipv4 unicast neighbors 10.1.0.0 advertised-routes json",
     '{"advertisedRoutes": {}, "totalPrefixCounter": 2}', "totalPrefixCounter 2 disagrees"),
    ("type5-withdraw", "leaf2 vtysh -c show bgp l2vpn evpn route detail json", '{"numPrefix": 1, "numPaths": 2}',
     "numPrefix 1 and numPaths 2 disagree with 0 prefixes and 0 paths"),
    ("l3vni-unbind", "leaf2 ip -j route show vrf tenant-a",
     '[{"dst": "default", "type": "unreachable"}, {"dst": "default", "type": "blackhole"}]', "two routes to default"),
])
def test_a_reply_with_a_broken_shape_fails_the_state_and_names_its_command(make, scenario, line, reply, error):
    fabric, lab = fresh(make, scenario)
    fabric.garble[line] = reply
    passed, check = measure(lab, "before")
    message = check["observed"]["value"]["error"]
    assert not passed and error in message and line.split(" ", 1)[1].removeprefix("vtysh -c ") in message


EMPTY = {
    "leaf1 ip -j route show vrf tenant-a": [],
    "leaf1 vtysh -c show bgp l2vpn evpn route detail json": {"numPrefix": 0, "numPaths": 0},
    "border1 vtysh -c show bgp vrf tenant-a ipv4 unicast json": {"vrfName": "tenant-a", "routerId": "10.255.0.13",
                                                                  "routes": {}, "totalRoutes": 0, "totalPaths": 0},
}


@pytest.mark.parametrize("scenario,line", [("l3vni-unbind", "leaf1 ip -j route show vrf tenant-a"),
                                           ("type5-withdraw", "leaf1 vtysh -c show bgp l2vpn evpn route detail json"),
                                           ("type5-withdraw", "border1 vtysh -c show bgp vrf tenant-a ipv4 unicast json")])
def test_an_empty_table_cannot_prove_a_withdrawal(make, scenario, line):
    fabric, lab = fresh(make, scenario)
    inject(fabric, scenario)
    fabric.garble[line] = json.dumps(EMPTY[line])
    passed, check = measure(lab, "during")
    assert not passed and check["observed"]["value"]["mismatch"]


@pytest.mark.parametrize("scenario,change", [
    ("l3rt-mismatch", lambda f: f.imports["leaf1"].append("65530:50011")),
    ("l3rt-mismatch", lambda f: f.imports["leaf1"].append("65530:50099")),
    ("l3vni-unbind", lambda f: f.imports["leaf2"].append("65530:50002")),
    ("type5-withdraw", lambda f: f.networks.append("192.0.2.0/24")),
    ("type5-withdraw", lambda f: f.bound.update(border1=False)),
])
def test_an_unexpected_import_origination_or_binding_fails_the_before_state(make, scenario, change):
    fabric, lab = fresh(make, scenario)
    change(fabric)
    passed, check = measure(lab, "before")
    assert not passed and check["observed"]["value"]["mismatch"]


def rewrite(fabric, line, change):
    node, argv = line.split(" ", 1)
    reply = json.loads(fabric.exec(node, *(argv.split(" ", 2) if argv.startswith("vtysh") else argv.split())))
    fabric.garble[line] = json.dumps(change(reply))


@pytest.mark.parametrize("scenario,line,change", [
    ("l3rt-mismatch", "leaf1 vtysh -c show bgp vrf tenant-a ipv4 unicast json",
     lambda r: {**r, "routes": {p: [{k: v for k, v in path.items() if k != "valid"} for path in paths]
                                for p, paths in r["routes"].items()}}),
    ("type5-withdraw", "ce1 ip -j route show",
     lambda r: [*r, {"type": "blackhole", "dst": "default", "flags": []}]),
])
def test_an_invalid_path_or_a_ce_default_fails_the_before_state(make, scenario, line, change):
    fabric, lab = fresh(make, scenario)
    rewrite(fabric, line, change)
    passed, check = measure(lab, "before")
    assert not passed and check["observed"]["value"]["mismatch"]


def test_a_running_config_that_differs_outside_the_watched_lines_fails_the_after_state(make):
    fabric, lab = fresh(make, "l3rt-mismatch")
    assert measure(lab, "before")[0]
    original = fabric.config
    fabric.config = lambda node: original(node).replace("hostname leaf1\n", "hostname leaf1\nlog syslog\n")
    passed, check = measure(lab, "after")
    assert not passed and list(check["observed"]["value"]["mismatch"]) == ["leaf1/show-running-config.txt"]


def test_each_phase_is_measured_once_per_fault_run(make):
    fabric, lab = fresh(make, "l3vni-unbind")
    assert measure(lab, "before")[0]
    passed, check = measure(lab, "before")
    assert not passed and "already exists" in check["observed"]["error"]


DELETE = object()


def edit(m, path, value):
    m = copy.deepcopy(m)
    *parents, key = path.split(".")
    target = m
    for name in parents:
        target = target[name]
    if value is DELETE:
        del target[key]
    else:
        target[key] = value
    return m


@pytest.mark.parametrize("scenario,path,value,error", [
    ("type5-withdraw", "irb.case", "routed", "irb.case 'external'"),
    ("l3vni-unbind", "irb.case", "external", "irb.case 'routed'"),
    ("l3vni-unbind", "overlay", "static", "overlay 'ibgp'"),
    ("l3rt-mismatch", "irb.l3vni", 10010, "is also an L2 VNI"),
    ("l3rt-mismatch", "evpn.asn", 0, "cannot form a route target"),
    ("l3rt-mismatch", "irb.access.leaf2.host", "leaf2", "'leaf2' is not a host node"),
    ("l3rt-mismatch", "irb.access.border1", {}, "irb.access names"),
    ("l3rt-mismatch", "nodes.leaf1.rmac", DELETE, "KeyError: 'rmac'"),
    ("l3vni-unbind", "irb.external", {"border": "border1"}, "has an external block"),
    ("type5-withdraw", "irb.external.ce", "border1", "'border1' is not a ce node"),
    ("type5-withdraw", "irb.external.approved", "198.51.100.0/25", "overlap"),
    ("type5-withdraw", "irb.external.approved", "192.168.20.0/24", "overlap"),
    ("type5-withdraw", "irb.external.approved", "10.1.0.0/30", "overlap"),
    ("type5-withdraw", "irb.external.approved_ip", "198.51.100.1", "must hold 198.51.100.1"),
    ("type5-withdraw", "irb.external.return_prefix", "192.168.10.0/24", "must be hosta's 192.168.10.11/32"),
    ("type5-withdraw", "links", [], "not enough values to unpack"),
])
def test_an_inventory_that_could_hit_other_state_is_refused(scenario, path, value, error):
    with pytest.raises(ValueError) as raised:
        tenant(edit(manifest(case_of(scenario)), path, value), scenario)
    assert error in str(raised.value)


@pytest.mark.parametrize("changes,alternate", [
    ({}, "65530:50011"),
    ({"irb.l3rt": "65530:50011"}, "65530:50012"),
    ({"irb.l3vni": 49992}, "65530:50003"),
    ({"irb.l3vni": 65535}, "65530:65545"),
    ({"evpn.asn": 4200000000}, "4200000000:50011"),
    ({"evpn.asn": 4200000000, "irb.l3vni": 65535}, "4200000000:65534"),
])
def test_the_alternate_import_is_a_free_route_target_in_range(changes, alternate):
    m = manifest()
    for path, value in changes.items():
        m = edit(m, path, value)
    assert tenant(m, "l3rt-mismatch").alternate == alternate


def conf(*lines):
    return ("vtysh", "-c", "configure terminal", *(arg for line in lines for arg in ("-c", line)))


CE_V4 = ("router bgp 65201", "address-family ipv4 unicast")
APPLIED = {
    "l3vni-unbind": [("leaf1", *conf("vrf tenant-a", "no vni 50001")), ("leaf1", *conf("vrf tenant-a", "vni 50001"))],
    "l3rt-mismatch": [("leaf1", *conf(*VRF_EVPN, "route-target import 65530:50011")),
                      ("leaf1", *conf(*VRF_EVPN, "no route-target import 65530:50001")),
                      ("leaf1", *conf(*VRF_EVPN, "route-target import 65530:50001")),
                      ("leaf1", *conf(*VRF_EVPN, "no route-target import 65530:50011"))],
    "type5-withdraw": [("ce1", *conf(*CE_V4, "no network 203.0.113.0/24")), ("ce1", *conf(*CE_V4, "network 203.0.113.0/24"))],
}
FLOWS = {"l3vni-unbind": (("hosta", "192.168.10.11", "192.168.20.12"), ("leaf1", "10.254.0.11", "10.254.0.12")),
         "l3rt-mismatch": (("hosta", "192.168.10.11", "192.168.20.12"), ("leaf1", "10.254.0.11", "10.254.0.12")),
         "type5-withdraw": (("hosta", "192.168.10.11", "203.0.113.1"), ("hosta", "192.168.10.11", "192.168.20.12"))}


def failed(checks):
    return sorted(c["id"] for c in checks if not c["passed"])


def saved(fabric, scenario, name):
    return json.loads(next((fabric.path / "faults" / scenario).glob(f"*/{name}")).read_text())


def restored(fabric):
    return {node: fabric.config(node) for node in fabric.baseline} == fabric.baseline


@pytest.mark.parametrize("scenario", ROUTED + EXTERNAL)
def test_each_fault_breaks_its_probe_beside_an_unbroken_control_and_restores_every_config(make, scenario):
    fabric = make(manifest(case_of(scenario)))
    checks = by_id(run_fault(fabric, scenario))
    assert not failed(checks.values()) and restored(fabric)
    assert fabric.changes() == APPLIED[scenario]
    order = list(checks)
    assert (order.index("fault.state.before") < order.index("fault.inject") < order.index("fault.state.during")
            < order.index("fault.restore") < order.index("fault.state.after"))
    half = len(APPLIED[scenario]) // 2
    assert checks["fault.restore"]["expected"]["restored"] == [list(call) for call in APPLIED[scenario][half:]]
    streams = sorted(fabric.streams.values(), key=lambda s: s.pid)
    assert [(s.node, s.src, s.dst) for s in streams] == list(FLOWS[scenario])
    assert all(s.poll() == 0 for s in streams)
    warm = [call for call in fabric.calls if call[1] == "ping"]
    assert warm == [("hosta", "ping", "-c", "2", "-i", "0.2", "-W", "1", "-I", "192.168.10.11", "192.168.10.1"),
                    ("hostb", "ping", "-c", "2", "-i", "0.2", "-W", "1", "-I", "192.168.20.12", "192.168.20.1")]
    assert checks["fault.gateway"]["observed"] == saved(fabric, scenario, "events.json")[:2]
    tenant, control = checks["fault.probe.fault"], checks["fault.control.fault"]
    assert tenant["observed"]["dark"]["replied"] == 0 and tenant["observed"]["dark"]["probes"] >= fault_probe.MIN_OUTAGE_PROBES
    assert control["observed"]["lost"] == 0 and saved(fabric, scenario, "control.json")["timing"]["expect"] == "uninterrupted"
    assert saved(fabric, scenario, "probe.json")["timing"]["expect"] == "outage"


@pytest.mark.parametrize("lab,scenario,error", [
    ("04-symmetric-irb", "type5-withdraw", "does not apply to lab '04-symmetric-irb'"),
    ("04-irb-external", "l3vni-unbind", "does not apply to lab '04-irb-external'"),
    ("04-irb-stretched", "l3rt-mismatch", "does not apply to lab '04-irb-stretched'"),
    ("03-evpn-l2", "l3vni-unbind", "does not apply to lab '03-evpn-l2'"),
    ("04-irb-external", "type5-withdraw", "needs overlay 'ibgp' and irb.case 'external'"),
])
def test_an_irb_fault_runs_only_in_its_own_case_before_touching_the_lab(make, lab, scenario, error):
    fabric = make(manifest())
    fabric.manifest["lab"] = lab
    with pytest.raises(ValueError, match=error):
        run_fault(fabric, scenario)
    assert fabric.calls == [] and not (fabric.path / "faults").exists()


def test_a_missing_ce_endpoint_is_refused_before_touching_the_lab(make):
    fabric = make(manifest("external"))
    del fabric.manifest["nodes"]["ce1"]
    with pytest.raises(ValueError, match="'ce1' is not a ce node"):
        run_fault(fabric, "type5-withdraw")
    assert fabric.calls == [] and not (fabric.path / "faults").exists()


@pytest.mark.parametrize("scenario,change", [
    ("l3rt-mismatch", lambda f: f.imports["leaf1"].append("65530:50011")),
    ("l3vni-unbind", lambda f: f.imports["leaf2"].append("65530:50099")),
    ("type5-withdraw", lambda f: f.networks.append("192.0.2.0/24")),
])
def test_an_unexpected_before_state_refuses_every_change(make, scenario, change):
    fabric = make(manifest(case_of(scenario)))
    change(fabric)
    checks = run_fault(fabric, scenario)
    assert failed(checks) == ["fault.state.before"] and fabric.changes() == []


@pytest.mark.parametrize("scenario", ROUTED + EXTERNAL)
def test_a_change_that_does_not_take_effect_fails_its_state_and_its_outage(make, scenario):
    fabric = make(manifest(case_of(scenario)))
    fabric.ignore = {line for *_, line in APPLIED[scenario]}
    checks = by_id(run_fault(fabric, scenario))
    assert failed(checks.values()) == ["fault.probe.fault", "fault.state.during"]
    assert fabric.changes() == APPLIED[scenario] and checks["fault.state.after"]["passed"]


def test_a_failed_second_change_restores_both_in_reverse_and_records_the_after_state(make):
    fabric = make(manifest())
    fabric.fail = {"no route-target import 65530:50001": RuntimeError("leaf1: vtysh exited 1: % Unknown command")}
    checks = by_id(run_fault(fabric, "l3rt-mismatch"))
    assert "Unknown command" in checks["fault.error"]["observed"]
    events = [e for e in saved(fabric, "l3rt-mismatch", "events.json") if "configure terminal" in e["argv"]]
    assert [(e["argv"][-1], e["ok"]) for e in events] == [
        ("route-target import 65530:50011", True), ("no route-target import 65530:50001", False),
        ("route-target import 65530:50001", True), ("no route-target import 65530:50011", True)]
    assert checks["fault.restore"]["passed"] and checks["fault.state.after"]["passed"] and restored(fabric)


@pytest.mark.parametrize("scenario", ROUTED + EXTERNAL)
def test_a_during_observer_that_raises_restores_then_records_the_after_state(make, scenario):
    fabric = make(manifest(case_of(scenario)))
    fabric.during_fail = OSError("No space left on device")
    checks = run_fault(fabric, scenario)
    order = [c["id"] for c in checks]
    assert order.index("fault.restore") < order.index("fault.error") < order.index("fault.state.after")
    assert by_id(checks)["fault.error"]["observed"] == "OSError: No space left on device"
    assert by_id(checks)["fault.state.after"]["passed"] and "fault.state.during" not in order and restored(fabric)


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
@pytest.mark.parametrize("scenario", ROUTED + EXTERNAL)
def test_an_interrupt_while_the_fault_holds_restores_and_hands_over_the_checks(make, scenario, signum):
    fabric = make(manifest(case_of(scenario)))
    fabric.during_signal = signum
    with pytest.raises(KeyboardInterrupt) as interrupted:
        run_fault(fabric, scenario)
    assert restored(fabric) and fabric.changes() == APPLIED[scenario]
    assert all(s.poll() == 0 for s in fabric.streams.values())
    checks = by_id(interrupted.value.checks)
    assert checks["fault.restore"]["passed"] and "fault.state.after" not in checks
    assert saved(fabric, scenario, "checks.json") == json.loads(json.dumps(interrupted.value.checks))


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_a_signal_during_the_first_restore_cannot_skip_the_second(make, signum):
    handler = signal.getsignal(signum)
    fabric = make(manifest())
    fabric.signal_on = (" ".join(APPLIED["l3rt-mismatch"][2]), signum)
    with pytest.raises(KeyboardInterrupt) as interrupted:
        run_fault(fabric, "l3rt-mismatch")
    assert fabric.changes() == APPLIED["l3rt-mismatch"] and restored(fabric)
    assert signal.getsignal(signum) == handler
    assert by_id(interrupted.value.checks)["fault.restore"]["passed"]


def test_a_control_lost_during_the_withdrawal_fails_only_the_control(make):
    fabric = make(manifest("external"))
    fabric.reach["hosta", "192.168.20.12"] = lambda: not fabric.faulted()
    checks = run_fault(fabric, "type5-withdraw")
    assert failed(checks) == ["fault.control.fault"] and restored(fabric)


def test_an_alternate_inventory_drives_every_command_and_endpoint(make):
    m = manifest("external")
    m["irb"] |= {"vrf": "blue", "l3vni": 50101, "l3rt": "64900:50101"}
    m["evpn"]["asn"] = 64900
    m["nodes"]["leaf1"]["asn"] = 65111
    m["nodes"]["ce1"]["asn"] = 65299
    m["nodes"]["hosta"]["ip"] = "192.168.10.21"
    m["irb"]["external"] |= {"approved": "192.0.2.0/24", "approved_ip": "192.0.2.9", "return_prefix": "192.168.10.21/32"}
    fabric = make(m)
    assert not failed(run_fault(fabric, "type5-withdraw")) and restored(fabric)
    assert fabric.changes() == [("ce1", *conf("router bgp 65299", "address-family ipv4 unicast", f"{word}network 192.0.2.0/24"))
                                for word in ("no ", "")]
    assert [(s.node, s.src, s.dst) for s in sorted(fabric.streams.values(), key=lambda s: s.pid)] == [
        ("hosta", "192.168.10.21", "192.0.2.9"), ("hosta", "192.168.10.21", "192.168.20.12")]
    routed = edit(edit(manifest(), "irb", m["irb"] | {"case": "routed", "external": None}), "evpn", m["evpn"])
    routed["nodes"] = {**routed["nodes"], "leaf1": m["nodes"]["leaf1"], "hosta": m["nodes"]["hosta"]}
    fabric = make(routed)
    fabric.calls = []
    assert not failed(run_fault(fabric, "l3rt-mismatch")) and restored(fabric)
    path = ("router bgp 65111 vrf blue", "address-family l2vpn evpn")
    assert fabric.changes() == [("leaf1", *conf(*path, line)) for line in (
        "route-target import 64900:50111", "no route-target import 64900:50101",
        "route-target import 64900:50101", "no route-target import 64900:50111")]


@pytest.mark.parametrize("scenario", ROUTED + EXTERNAL)
def test_gateway_pings_and_changes_are_timed_on_the_probe_stream_clock(make, scenario):
    fabric = make(manifest(case_of(scenario)))
    run_fault(fabric, scenario)
    marks = saved(fabric, scenario, "probe.json")["timing"]["marks"]
    rel = {name: marks[name] - marks["start"] for name in ("inject", "injected", "repair", "repaired")}
    events = saved(fabric, scenario, "events.json")
    warm, changes = events[:2], [e for e in events if "configure terminal" in e["argv"]]
    assert [e["argv"][0] for e in warm] == ["ping", "ping"] and 0 <= warm[0]["start_s"] <= warm[1]["end_s"] <= rel["inject"]
    half = len(changes) // 2
    assert all(rel["inject"] - 0.001 <= e["start_s"] <= e["end_s"] <= rel["injected"] + 0.001 for e in changes[:half])
    assert all(rel["repair"] - 0.001 <= e["start_s"] <= e["end_s"] <= rel["repaired"] + 0.001 for e in changes[half:])


@pytest.mark.parametrize("scenario", ROUTED + EXTERNAL)
def test_a_host_that_cannot_reach_its_gateway_refuses_every_change(make, scenario):
    fabric = make(manifest(case_of(scenario)))
    fabric.fail = {"hostb ping -c 2": RuntimeError("hostb: `ping -c 2 ...` exited 1: 2 packets transmitted, 0 received")}
    checks = by_id(run_fault(fabric, scenario))
    assert failed(checks.values()) == ["fault.gateway"] and fabric.changes() == []
    assert [e["ok"] for e in checks["fault.gateway"]["observed"]] == [True, False]
    assert "exited 1" in checks["fault.gateway"]["observed"][1]["error"] and "fault.state.before" not in checks
