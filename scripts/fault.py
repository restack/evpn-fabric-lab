from __future__ import annotations

import importlib
import json
import re
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from scripts import fault_irb as irb
from scripts import fault_parse as parse
from scripts import fault_probe as probe
from scripts import fault_static as static
from scripts import fault_tenants as tenants
from scripts import fault_wire
from scripts.runtime import LABS, Interrupted, handle_termination
from scripts.verify_static import ICMP_IPV4_HEADERS, VXLAN_IPV4_OVERHEAD, ZERO_MAC

if TYPE_CHECKING:
    from scripts.runtime import Run

LEAF, REMOTE = "leaf1", "leaf2"
BASELINE_DEADLINE_S = 10.0
CAPTURE_S = 2.0
REROUTE_CAPTURE_S = 4.0
EVPN_WITHDRAW_DEADLINE_S = 15.0
OUTAGE_HOLD_S = 3.0
POLL_S = 0.2
MIN_TRACE_PAIRS = 3
CONVERGENCE_TIMEOUT_S = 3.0
PIN_COUNT = 3
PIN_CAPTURE_S = 6.0
PHASES = ("inject", "injected", "repair", "repaired")
FLUSH_PMTU = ("ip", "route", "flush", "cache")
L2_FAULTS = ("imet-withdraw", "rt-mismatch", "vtep-withdraw")
STATEFUL = (*L2_FAULTS, *irb.FAULTS, tenants.SCENARIO)
GATEWAY_PING = ("ping", "-c", "2", "-i", "0.2", "-W", "1")


@dataclass(frozen=True)
class Uplink:
    leaf_if: str
    spine: str
    spine_if: str
    next_hop: str


@dataclass(frozen=True)
class Action:
    node: str
    apply: tuple[str, ...]
    restore: tuple[str, ...]
    configure: tuple[tuple[str, ...], ...] = ()
    owned: Callable[[], bool] | None = None

    @property
    def commands(self) -> tuple[tuple[str, ...], ...]:
        return (self.apply, *self.configure)


def cut_link(node: str, iface: str) -> Action:
    cmd = ("ip", "link", "set", "dev", iface)
    return Action(node, (*cmd, "down"), (*cmd, "up"))


def vtyconf(*lines: str) -> tuple[str, ...]:
    return ("vtysh", "-c", "configure terminal", *(arg for line in lines for arg in ("-c", line)))


def vty(asn: int, *lines: str) -> tuple[str, ...]:
    return vtyconf(f"router bgp {asn}", *lines)


def undo(line: str) -> str:
    return line[3:] if line.startswith("no ") else f"no {line}"


@dataclass(frozen=True)
class RepairGuard:
    action: Action
    wait: Callable[[], object]


@dataclass
class Plan:
    expect: probe.Outcome
    actions: list[Action]
    during: Callable[[], object]
    after: Callable[[], object]
    cleanup: tuple[tuple[str, tuple[str, ...]], ...] = ()
    guard: RepairGuard | None = None


def legs(uplinks) -> list[list[str]]:
    return sorted(([u.next_hop, u.leaf_if] for u in uplinks), key=str)


def irb_flows(t: irb.Tenant) -> tuple[tuple[str, str, str], tuple[str, str, str]]:
    a, b = t.local, t.remote
    if t.external:
        return (a.host, a.ip, t.external.approved_ip), (a.host, a.ip, b.ip)
    return (a.host, a.ip, b.ip), (a.leaf.name, a.leaf.vtep, b.leaf.vtep)


class FaultRun:
    def __init__(self, run: Run, scenario: str):
        m, nodes = run.manifest, run.manifest["nodes"]
        self.convergence = bool(m.get("convergence") or m.get("multihoming"))
        self.tenant = (irb.Tenant.from_manifest(m, scenario, LEAF, REMOTE)
                       if scenario in irb.FAULTS and not self.convergence else None)
        self.tenants = tenants.Fabric.from_manifest(m) if scenario == tenants.SCENARIO else None
        self.run, self.overlay, self.scenario = run, m["overlay"], scenario
        self.uplinks = tuple(sorted((Uplink(link["b_if"], link["a"], link["a_if"], link["a_ip"]) for link in m["links"]
                                     if link["b"] == LEAF and nodes[link["a"]]["role"] == "spine"),
                                    key=lambda u: u.leaf_if))
        self.local, self.remote, self.asn = nodes[LEAF]["vtep"], nodes[REMOTE]["vtep"], nodes[LEAF]["asn"]
        self.rr = {u.spine: nodes[u.spine]["router_id"] for u in self.uplinks}
        if self.overlay == "none":
            self.probe = (LEAF, self.local, self.remote)
        else:
            self.probe = ("hosta", nodes["hosta"]["ip"], nodes["hostb"]["ip"])
        self.control = (LEAF, self.local, self.remote) if self.overlay == "static" else None
        if scenario in L2_FAULTS:
            ends = "router_id" if scenario == "vtep-withdraw" else "vtep"
            self.control = (LEAF, nodes[LEAF][ends], nodes[REMOTE][ends])
        if self.tenant:
            self.probe, self.control = irb_flows(self.tenant)
        self.patterns = {}
        if self.tenants:
            self.probe, self.control = [(t.local.host, t.local.ip, t.remote.ip) for t in self.tenants.tenants]
            self.patterns = dict(zip(("probe", "control"), self.tenants.patterns, strict=True))
        self.static = m.get("static")
        self.payload, self.pmtu = probe.PAYLOAD_BYTES, None
        if scenario == "mtu-too-small":
            self.payload, self.pmtu = static.access_mtu(m, self.probe[0]) - ICMP_IPV4_HEADERS, "probe"
        self.remote_mac = nodes["hostb"].get("mac")
        attempts = run.path / "faults" / scenario
        attempts.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%SZ-", time.gmtime())
        self.dir = Path(tempfile.mkdtemp(prefix=stamp, dir=attempts))
        self.checks: list[dict] = []
        self.events: list[dict] = []
        self.origin = self.since = time.monotonic()

    def rel(self, name: str) -> str:
        return str((self.dir / name).relative_to(self.run.path))

    def save(self, name: str, data: object) -> str:
        (self.dir / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
        return self.rel(name)

    def add(self, check_id: str, passed: object, node: str, expected: object, observed: object,
            evidence: str | None = None) -> bool:
        if evidence is None:
            evidence = self.save(f"{check_id}.json", {"expected": expected, "observed": observed})
        self.checks.append({"id": check_id, "passed": bool(passed), "node": node,
                            "expected": expected, "observed": observed, "evidence": evidence})
        return bool(passed)

    def error(self, exc: Exception, check_id: str = "fault.error") -> None:
        self.add(check_id, False, LEAF, "the scenario runs to completion", f"{type(exc).__name__}: {exc}")

    def json(self, node: str, *argv: str) -> object:
        return json.loads(self.run.exec(node, *argv) or "null")

    def act(self, node: str, argv: tuple[str, ...], strict: bool = True,
            owned: Callable[[], bool] | None = None) -> bool:
        event = {"node": node, "argv": list(argv), "start_s": round(time.monotonic() - self.origin, 3), "ok": None}
        self.events.append(event)
        try:
            if owned is not None and not owned():
                event.update(ok=False, skipped="not created by this fault")
                return False
            self.run.exec(node, *argv)
            event["ok"] = True
        except Exception as exc:
            event.update(ok=False, error=str(exc))
            if strict:
                raise
        finally:
            event["end_s"] = round(time.monotonic() - self.origin, 3)
        return event["ok"]

    def warm_gateways(self) -> bool:
        if self.convergence:
            m = self.run.manifest
            ports = (t["access"][leaf] for t in m["tenancy"]["tenants"] for leaf in (LEAF, REMOTE))
            targets = [(p["host"], m["nodes"][p["host"]]["ip"], p["gateway"]) for p in ports]
        elif self.tenant or self.tenants:
            warmed = self.tenants.tenants if self.tenants else (self.tenant,)
            targets = [(a.host, a.ip, a.gateway) for t in warmed for a in (t.local, t.remote)]
        else:
            return True
        pings = [(host, (*GATEWAY_PING, "-I", ip, gw)) for host, ip, gw in targets]
        first = len(self.events)
        for node, argv in pings:
            self.act(node, argv, strict=False)
        return self.add("fault.gateway", all(e["ok"] for e in self.events[first:]), ",".join(node for node, _ in pings),
                        {"exit": 0, "pings": [[node, *argv] for node, argv in pings]}, self.events[first:])

    def poll_check(self, check_id: str, node: str, expected: object, observe: Callable[[], object],
                   ok: Callable[[object], bool] | None = None, deadline: float | None = None) -> bool:
        ok = ok or (lambda seen: seen == expected)
        deadline = CONVERGENCE_TIMEOUT_S if deadline is None else deadline
        start = time.monotonic()
        attempts = 0
        while True:
            attempts += 1
            try:
                seen = observe()
            except (RuntimeError, ValueError) as exc:
                seen = {"error": str(exc)}
            passed, now = ok(seen), time.monotonic()
            if attempts == 1:
                first = now
            if passed or now - start >= deadline:
                break
            time.sleep(POLL_S)
        return self.add(check_id, passed, node, expected, {
            "value": seen, "attempts": attempts, "first_at_s": round(first - self.origin, 3),
            "at_s": round(now - self.origin, 3), "after_s": round(now - self.since, 3),
        })

    def nexthops(self) -> dict:
        prefix = f"{self.remote}/32"
        return {"frr": parse.frr_nexthops(self.json(LEAF, "vtysh", "-c", f"show ip route {prefix} json"), prefix),
                "kernel": parse.kernel_nexthops(self.json(LEAF, "ip", "-j", "route", "show", prefix),
                                                self.json(LEAF, "ip", "-j", "nexthop", "show"))}

    def carrier(self, uplinks) -> dict:
        return {u.leaf_if: self.json(LEAF, "ip", "-j", "link", "show", "dev", u.leaf_if)[0]["operstate"]
                for u in uplinks}

    def evpn_paths(self) -> list:
        return parse.evpn_paths(self.json(LEAF, "vtysh", "-c", "show bgp l2vpn evpn route type 2 json"),
                                self.remote_mac)

    def sessions(self, afi: str, node: str = LEAF) -> dict:
        return parse.peer_states(self.json(node, "vtysh", "-c", f"show bgp {afi} summary json"))

    def fdb(self) -> list:
        return parse.remote_fdb(self.json(LEAF, "bridge", "-j", "fdb", "show"), self.remote_mac)

    def trace_uplink(self, check_id: str, uplinks, rerouting: bool = False) -> Uplink | None:
        _, src, dst = self.probe
        size = probe.ICMP_LENGTH
        caps = probe.capture(self.run, LEAF, [u.leaf_if for u in uplinks], "icmp or udp port 4789",
                             REROUTE_CAPTURE_S if rerouting else CAPTURE_S, self.dir, check_id)
        seen, sent, answered = {}, set(), set()
        for iface, (out, err) in caps.items():
            found = [e for e in parse.echoes(out) if e["length"] == size]
            req = {(e["id"], e["seq"]) for e in found if e["kind"] == "request" and (e["src"], e["dst"]) == (src, dst)}
            rep = {(e["id"], e["seq"]) for e in found if e["kind"] == "reply" and (e["src"], e["dst"]) == (dst, src)}
            sent, answered = sent | req, answered | rep
            seqs = [seq for _, seq in req | rep]
            seen[iface] = {"requests": len(req), "replies": len(rep), "capture_ran": parse.capture_ran(err, iface),
                           "seqs": [min(seqs), max(seqs)] if seqs else None,
                           "capture": self.rel(f"{check_id}-{LEAF}-{iface}.txt")}
        used = [u for u in uplinks if seen[u.leaf_if]["requests"]]
        hit = used[0] if len(used) == 1 and seen[used[0].leaf_if]["requests"] >= MIN_TRACE_PAIRS else None
        passed = ((hit or rerouting) and len(sent & answered) >= MIN_TRACE_PAIRS
                  and all(s["capture_ran"] for s in seen.values()))
        expected = {"uplinks_carrying_requests": "at least 1" if rerouting else 1, "min_packets": MIN_TRACE_PAIRS,
                    "min_answered_requests": MIN_TRACE_PAIRS, "replies_on": "any traced uplink",
                    "every_capture_ran": True, "probe": {"src": src, "dst": dst, "icmp_length": size}}
        self.add(check_id, passed, LEAF, expected,
                 {"uplinks": seen, "answered": len(sent & answered),
                  "unanswered_seqs": sorted(seq for _, seq in sent - answered),
                  "carrier": hit.leaf_if if passed and hit else None})
        return hit if passed else None

    def pin_uplinks(self, check_id: str) -> bool:
        tags = {u.leaf_if: probe.ICMP_LENGTH + 10 * (i + 1) for i, u in enumerate(self.uplinks)}
        pings = {iface: ["ping", "-n", "-c", str(PIN_COUNT), "-i", "0.1", "-W", "1", "-s", str(length - 8),
                         "-I", iface, "-I", self.local, self.remote] for iface, length in tags.items()}
        after_s = round(time.monotonic() - self.since, 3)
        cap = probe.capture_pings(self.run, LEAF, f"icmp and host {self.local} and host {self.remote}", pings,
                                  PIN_CAPTURE_S, self.dir, check_id)
        members = parse.pinned(cap["stdout"], tags, self.local, self.remote)
        for iface, m in members.items():
            ran = cap["pings"].get(iface)
            m["ping"] = ran and {**ran, "log": self.rel(f"{check_id}-{LEAF}-{iface}.txt")}
        counts = parse.capture_counts(cap["stderr"])
        passed = (len(members) == 2 and cap["ready"] and parse.capture_ran(cap["stderr"], "any")
                  and counts.get("dropped by kernel") == 0
                  and all(m["ping"] and m["ping"]["exit"] in (0, 1) and m["ping"]["transmitted"] == PIN_COUNT
                          and m["requests_out"] == m["answered"] == PIN_COUNT and not m["misrouted"]
                          for m in members.values()))
        expected = {"src": self.local, "dst": self.remote, "replies_in": "any of " + ", ".join(tags),
                    "uplinks": {iface: {"icmp_length": length, "requests_out": PIN_COUNT, "answered": PIN_COUNT,
                                        "misrouted": []} for iface, length in tags.items()},
                    "ping": {"exit": [0, 1], "transmitted": PIN_COUNT,
                             "received": "not judged, SO_BINDTODEVICE drops replies that return on the other uplink"},
                    "capture": {"on": "any", "listening_before_pings": True, "dropped by kernel": 0}}
        return self.add(check_id, passed, LEAF, expected,
                        {"after_s": after_s, "ready": cap["ready"], "ready_s": cap["ready_s"], "pings_s": cap["pings_s"],
                         "tcpdump": counts, "capture": self.rel(f"{check_id}-{LEAF}-any.txt"), "uplinks": members})

    def tunnels(self, node: str) -> dict:
        return static.tunnels(self.run.manifest, self.json(node, "ip", "-d", "-j", "link", "show"),
                              self.json(node, "bridge", "-j", "fdb", "show"))

    def owns(self, node: str, name: str, mac: str) -> bool:
        return any(link.get("ifname") == name and link.get("address") == mac
                   for link in self.json(node, "ip", "-j", "link", "show"))

    def mtus(self) -> dict:
        ends = static.fabric_ends(self.run.manifest)
        seen = {node: {link["ifname"]: link.get("mtu") for link in self.json(node, "ip", "-j", "link", "show")}
                for node in dict.fromkeys(node for node, _, _ in ends)}
        _, a, b = self.probe
        vteps = {LEAF: (self.local, self.remote), REMOTE: (self.remote, self.local)}
        paths = {f"{node}:{iface}": (node, *vteps[node], iface) for node, iface, _ in ends if node in vteps}
        paths |= {"hosta": ("hosta", a, b, None), "hostb": ("hostb", b, a, None)}
        return {"mtu": {f"{node}:{iface}": seen[node].get(iface) for node, iface, _ in ends},
                "pmtu": {key: static.route_mtu(self.json(node, "ip", "-j", "route", "get", dst, "from", src,
                                                         *(("oif", dev) if dev else ())), dst, src, dev)
                         for key, (node, src, dst, dev) in paths.items()}}

    def underlay_plan(self, expect: probe.Outcome, actions: list[Action], failed: list[Uplink], extra=()) -> Plan:
        survivors = [u for u in self.uplinks if u not in failed]

        def during() -> None:
            self.poll_check("fault.link.carrier", LEAF, {u.leaf_if: "DOWN" for u in failed}, lambda: self.carrier(failed))
            if survivors:
                self.poll_check("fault.ecmp.survivor", LEAF, {"frr": legs(survivors), "kernel": legs(survivors)},
                                self.nexthops)
                self.trace_uplink("fault.uplink.survivor", survivors)
            for check in extra:
                check()

        def after() -> None:
            self.poll_check("fault.ecmp.restored", LEAF, {"frr": legs(self.uplinks), "kernel": legs(self.uplinks)},
                            self.nexthops, deadline=probe.RESTORE_BOUND_S)
            self.trace_uplink("fault.uplink.after-repair", self.uplinks, rerouting=True)
            self.pin_uplinks("fault.forwarding.restored")

        return Plan(expect, actions, during, after)

    def unreachable(self) -> bool:
        return self.poll_check("fault.path.unreachable", LEAF, f"route get {self.remote} from {self.local} fails",
                               lambda: self.json(LEAF, "ip", "-j", "route", "get", self.remote, "from", self.local),
                               ok=lambda seen: isinstance(seen, dict) and parse.no_route(seen.get("error", "")))

    def isolated(self) -> None:
        self.unreachable()
        out, err = probe.capture(self.run, LEAF, ["any"], f"dst host {self.remote}", OUTAGE_HOLD_S, self.dir,
                                 "fault.path.no-leak")["any"]
        leaked, ran, counts = parse.packets(out), parse.capture_ran(err, "any"), parse.capture_counts(err)
        silent = {"captured": 0, "received by filter": 0, "dropped by kernel": 0}
        self.add("fault.path.no-leak", ran and counts == silent and not leaked, LEAF,
                 {"packets_to": self.remote, "on": "any leaf1 interface", "count": 0, "capture_ran": True,
                  "tcpdump": silent},
                 {"count": len(leaked), "first": [r["text"] for r in leaked[:5]], "capture_ran": ran, "tcpdump": counts},
                 self.rel(f"fault.path.no-leak-{LEAF}-any.txt"))
        spine = self.uplinks[0].spine
        try:
            out = self.run.exec(spine, "ping", "-n", "-c", "5", "-i", "0.2", "-W", "1", self.remote, timeout=15)
        except RuntimeError as exc:
            out = str(exc)
        (self.dir / "fault.control.txt").write_text(out)
        m = re.search(r"(\d+) packets transmitted, (\d+) received", out)
        got = {"transmitted": int(m[1]), "received": int(m[2])} if m else {"error": out[-300:]}
        self.add("fault.control", got == {"transmitted": 5, "received": 5}, spine,
                 {"dst": self.remote, "transmitted": 5, "received": 5}, got, self.rel("fault.control.txt"))


def plan_active_uplink(lab: FaultRun) -> Plan | None:
    u = lab.trace_uplink("fault.uplink.in-use", lab.uplinks)
    return u and lab.underlay_plan("recover", [cut_link(u.spine, u.spine_if)], [u])


def plan_both_uplinks(lab: FaultRun) -> Plan:
    return lab.underlay_plan("outage", [cut_link(u.spine, u.spine_if) for u in lab.uplinks], list(lab.uplinks),
                             [lab.isolated])


def plan_spine(lab: FaultRun) -> Plan | None:
    u = lab.trace_uplink("fault.uplink.in-use", lab.uplinks)
    if not u:
        return None
    links = [link for link in lab.run.manifest["links"] if link["a"] == u.spine]
    actions = [cut_link(u.spine, link["a_if"]) for link in links]
    peers = {link["b_ip"] for link in links}
    offline = ("Active", "Connect", "Idle")
    extra = [lambda: lab.poll_check("fault.spine.isolated", u.spine, {"peers": sorted(peers), "states": offline},
                                    lambda: lab.sessions("ipv4 unicast", u.spine),
                                    ok=lambda seen: set(seen) == peers and all(s in offline for s in seen.values()))]
    if lab.overlay != "none":
        other = next(rid for spine, rid in lab.rr.items() if spine != u.spine)
        extra.append(lambda: lab.poll_check("fault.evpn.surviving-path", LEAF, [[other, lab.remote]], lab.evpn_paths,
                                            deadline=EVPN_WITHDRAW_DEADLINE_S))
    return lab.underlay_plan("recover", actions, [u], extra)


def plan_overlay_peer(lab: FaultRun) -> Plan | None:
    down, up = (lab.rr[u.spine] for u in lab.uplinks)
    both = sorted([[down, lab.remote], [up, lab.remote]], key=str)
    if not lab.poll_check("fault.evpn.baseline", LEAF, both, lab.evpn_paths, deadline=0):
        return None
    fdb = lab.fdb()
    if not lab.add("fault.fdb.baseline", fdb and all(e[1] == lab.remote for e in fdb), LEAF,
                   {"mac": lab.remote_mac, "dst": lab.remote}, fdb):
        return None
    action = Action(LEAF, vty(lab.asn, f"neighbor {down} shutdown"), vty(lab.asn, f"no neighbor {down} shutdown"))

    def during() -> None:
        lab.poll_check("fault.bgp.overlay-down", LEAF, {down: "Idle (Admin)", up: "Established"},
                       lambda: lab.sessions("l2vpn evpn"))
        lab.poll_check("fault.bgp.underlay-up", LEAF, {u.next_hop: "Established" for u in lab.uplinks},
                       lambda: lab.sessions("ipv4 unicast"))
        lab.poll_check("fault.evpn.surviving-path", LEAF, [[up, lab.remote]], lab.evpn_paths)
        lab.poll_check("fault.fdb.unchanged", LEAF, fdb, lab.fdb)
        lab.poll_check("fault.ecmp.intact", LEAF, {"frr": legs(lab.uplinks), "kernel": legs(lab.uplinks)}, lab.nexthops)

    def after() -> None:
        lab.poll_check("fault.bgp.overlay-restored", LEAF,
                       {"sessions": {down: "Established", up: "Established"}, "paths": both},
                       lambda: {"sessions": lab.sessions("l2vpn evpn"), "paths": lab.evpn_paths()},
                       deadline=probe.RESTORE_BOUND_S)

    return Plan("uninterrupted", [action], during, after)


def run_observer(lab: FaultRun, node: str, name: str, prefix: str, observe: Callable[[], object]) -> None:
    first = len(lab.checks)
    observe()
    if not any(c["id"].startswith(prefix) for c in lab.checks[first:]):
        lab.add("fault.observer", False, node, f"the {name} observer records {prefix}* checks", "none recorded")


def static_plan(lab: FaultRun, node: str, read: Callable[[], object], baseline: object, faulted: object,
                actions: list[Action], cleanup: tuple[tuple[str, tuple[str, ...]], ...] = (),
                changed: Callable[[object], bool] | None = None) -> Plan | None:
    if not lab.poll_check("fault.state.before", node, baseline, read, deadline=0):
        return None

    def during() -> None:
        lab.poll_check("fault.state.during", node, faulted, read, ok=changed)
        run_observer(lab, node, "wire", "fault.wire.", lambda: fault_wire.observe(lab, lab.scenario))

    return Plan("outage", actions, during, lambda: lab.poll_check("fault.state.after", node, baseline, read), cleanup)


def plan_flood_entry(lab: FaultRun) -> Plan | None:
    vxlan = lab.static["vxlan"]
    row = (ZERO_MAC, "dev", vxlan, "dst", lab.remote)
    baseline = static.baseline_tunnels(lab.run.manifest, LEAF)
    faulted = {**baseline, vxlan: {**baseline[vxlan], "flood": []}}
    return static_plan(lab, LEAF, lambda: lab.tunnels(LEAF), baseline, faulted,
                       [Action(LEAF, ("bridge", "fdb", "del", *row), ("bridge", "fdb", "append", *row))])


def plan_vni_mismatch(lab: FaultRun) -> Plan | None:
    m, s = lab.run.manifest, lab.static
    vxlan, spare = static.tunnel_names(m)
    baseline = static.baseline_tunnels(m, REMOTE)
    tunnel, mac = baseline[vxlan], static.spare_mac()
    faulted = {vxlan: {**tunnel, "up": False}, spare: {**tunnel, "vni": m["vni"] + 1}}
    add = ("ip", "link", "add", spare, "address", mac, "mtu", str(tunnel["mtu"]), "master", s["bridge"], "type", "vxlan",
           "id", str(m["vni"] + 1), "local", lab.remote, "dstport", str(s["port"]), "nolearning", "df", s["df"])
    configure = (("bridge", "fdb", "append", ZERO_MAC, "dev", spare, "dst", lab.local),
                 ("ip", "link", "set", "dev", spare, "up", "type", "bridge_slave", "learning", "off"))
    actions = [Action(REMOTE, add, ("ip", "link", "del", "dev", spare), configure,
                      owned=lambda: lab.owns(REMOTE, spare, mac)),
               Action(REMOTE, ("ip", "link", "set", "dev", vxlan, "down"), ("ip", "link", "set", "dev", vxlan, "up"))]
    return static_plan(lab, REMOTE, lambda: lab.tunnels(REMOTE), baseline, faulted, actions)


def plan_mtu_too_small(lab: FaultRun) -> Plan | None:
    ends = static.fabric_ends(lab.run.manifest)
    lowered = static.access_mtu(lab.run.manifest, LEAF)
    actions = [Action(node, ("ip", "link", "set", "dev", iface, "mtu", str(lowered)),
                      ("ip", "link", "set", "dev", iface, "mtu", str(mtu))) for node, iface, mtu in ends]
    flushed = (LEAF, REMOTE, "hosta", "hostb")
    paths = [f"{node}:{iface}" for node, iface, _ in ends if node in (LEAF, REMOTE)] + ["hosta", "hostb"]
    baseline = {"mtu": {f"{node}:{iface}": mtu for node, iface, mtu in ends}, "pmtu": dict.fromkeys(paths)}
    lowered_mtus, learned = dict.fromkeys(baseline["mtu"], lowered), [None, lowered - VXLAN_IPV4_OVERHEAD]
    faulted = {"mtu": lowered_mtus, "pmtu": {"hosta": learned, "others": "recorded"}}
    nodes = ",".join(sorted({node for node, _, _ in ends} | set(flushed)))
    return static_plan(lab, nodes, lab.mtus, baseline, faulted, actions, tuple((node, FLUSH_PMTU) for node in flushed),
                       changed=lambda seen: seen.get("mtu") == lowered_mtus and seen.get("pmtu", {}).get("hosta") in learned)


def l2_plan(lab: FaultRun, expect: probe.Outcome, node: str, path: tuple[str, ...], lines: list[str],
            extra: Callable[[], object] = lambda: None) -> Plan | None:
    state = importlib.import_module("scripts.fault_evpn").check_state
    if not state(lab, "before"):
        return None
    asn = lab.run.manifest["nodes"][node]["asn"]

    def during() -> None:
        if state(lab, "during"):
            extra()

    return Plan(expect, [Action(node, vty(asn, *path, line), vty(asn, *path, undo(line))) for line in lines], during,
                lambda: state(lab, "after"))


def vni_block(lab: FaultRun) -> tuple[str, str]:
    return "address-family l2vpn evpn", f"vni {lab.run.manifest['evpn']['vni']}"


def plan_imet_withdraw(lab: FaultRun) -> Plan | None:
    imet = importlib.import_module("scripts.fault_imet")
    return l2_plan(lab, "uninterrupted", REMOTE, vni_block(lab), ["flooding disable"],
                   lambda: run_observer(lab, lab.probe[0], "IMET", "fault.imet-broadcast", lambda: imet.observe(lab)))


def plan_rt_mismatch(lab: FaultRun) -> Plan | None:
    evpn = lab.run.manifest["evpn"]
    alternate = importlib.import_module("scripts.fault_evpn").alt_rt(evpn)
    return l2_plan(lab, "outage", LEAF, vni_block(lab), [f"route-target import {alternate}",
                                                         f"no route-target import {evpn['rt']}"])


def plan_vtep_withdraw(lab: FaultRun) -> Plan | None:
    return l2_plan(lab, "outage", REMOTE, ("address-family ipv4 unicast",), [f"no network {lab.remote}/32"],
                   lab.unreachable)


def irb_plan(lab: FaultRun, actions: list[Action]) -> Plan | None:
    t = lab.tenant
    if not irb.check_state(lab, t, "before"):
        return None
    return Plan("outage", actions, lambda: irb.check_state(lab, t, "during", EVPN_WITHDRAW_DEADLINE_S),
                lambda: irb.check_state(lab, t, "after", probe.RESTORE_BOUND_S))


def plan_l3vni_unbind(lab: FaultRun) -> Plan | None:
    t = lab.tenant
    vrf = f"vrf {t.vrf}"
    return irb_plan(lab, [Action(t.local.leaf.name, vtyconf(vrf, f"no vni {t.l3vni}"), vtyconf(vrf, f"vni {t.l3vni}"))])


def plan_l3rt_mismatch(lab: FaultRun) -> Plan | None:
    t = lab.tenant
    path = (f"router bgp {t.local.leaf.asn} vrf {t.vrf}", "address-family l2vpn evpn")
    lines = [f"route-target import {t.alternate}", f"no route-target import {t.l3rt}"]
    return irb_plan(lab, [Action(t.local.leaf.name, vtyconf(*path, line), vtyconf(*path, undo(line))) for line in lines])


def plan_type5_withdraw(lab: FaultRun) -> Plan | None:
    x = lab.tenant.external
    path, line = (f"router bgp {x.ce_asn}", "address-family ipv4 unicast"), f"no network {x.approved}"
    return irb_plan(lab, [Action(x.ce, vtyconf(*path, line), vtyconf(*path, undo(line)))])


def plan_tenant_import_withdraw(lab: FaultRun) -> Plan | None:
    fab = lab.tenants
    if not tenants.check_state(lab, fab, "before"):
        return None
    a = fab.tenants[0]
    path = (f"router bgp {a.local.leaf.asn} vrf {a.vrf}", "address-family l2vpn evpn")
    lines = [f"route-target import {a.alternate}", f"no route-target import {a.l3rt}"]
    actions = [Action(a.local.leaf.name, vtyconf(*path, line), vtyconf(*path, undo(line))) for line in lines]
    return Plan("outage", actions, lambda: tenants.check_state(lab, fab, "during", EVPN_WITHDRAW_DEADLINE_S),
                lambda: tenants.check_state(lab, fab, "after", probe.RESTORE_BOUND_S))


SCENARIOS: dict[str, Callable[[FaultRun], Plan | None]] = {
    "active-uplink-down": plan_active_uplink,
    "both-uplinks-down": plan_both_uplinks,
    "spine-down": plan_spine,
    "overlay-peer-down": plan_overlay_peer,
    "flood-entry-down": plan_flood_entry,
    "vni-mismatch": plan_vni_mismatch,
    "mtu-too-small": plan_mtu_too_small,
    "imet-withdraw": plan_imet_withdraw,
    "rt-mismatch": plan_rt_mismatch,
    "vtep-withdraw": plan_vtep_withdraw,
    "l3vni-unbind": plan_l3vni_unbind,
    "l3rt-mismatch": plan_l3rt_mismatch,
    "type5-withdraw": plan_type5_withdraw,
    tenants.SCENARIO: plan_tenant_import_withdraw,
}


def _await_streaks(lab: FaultRun, streams: dict[str, probe.Stream], phase: str, since: float, deadline: float) -> None:
    for name, stream in streams.items():
        if not stream.wait_streak(since, probe.SUSTAINED_REPLIES, deadline) and lab.convergence:
            lab.error(TimeoutError(f"{name} did not sustain {probe.SUSTAINED_REPLIES} replies during {phase}"),
                      f"fault.{name}.{phase}.timeout")


def _restore(lab: FaultRun, plan: Plan, applied: list[Action]) -> list[list[str]]:
    expected = []
    if not applied:
        return expected

    def act(node, argv, owned=None):
        expected.append([node, *argv])
        lab.act(node, argv, strict=False, owned=owned)

    guard = plan.guard
    try:
        if guard:
            act(guard.action.node, guard.action.apply)
        for action in reversed(applied):
            act(action.node, action.restore, action.owned)
        for node, argv in plan.cleanup:
            act(node, argv)
        if guard:
            try:
                guard.wait()
            except Exception as exc:
                lab.error(exc, "fault.guard.error")
    finally:
        if guard:
            act(guard.action.node, guard.action.restore)
    return expected


def _inject(lab: FaultRun, streams: dict[str, probe.Stream], plan: Plan, *, recovery_bound_s: float | None = None) -> None:
    stream = streams["probe"]
    stopped = [name for name, s in streams.items() if s.proc.poll() is not None]
    if stopped:
        raise RuntimeError(f"the {' and '.join(stopped)} stream exited before injection")
    applied: list[Action] = []
    failure: Exception | None = None
    nodes = ",".join(sorted({a.node for a in plan.actions}))
    try:
        lab.since = stream.mark("inject")
        start = len(lab.events)
        for action in plan.actions:
            applied.append(action)
            for argv in action.commands:
                lab.act(action.node, argv)
        lab.since = stream.mark("injected")
        lab.add("fault.inject", True, nodes, [[a.node, *argv] for a in plan.actions for argv in a.commands],
                lab.events[start:])
        plan.during()
        if plan.expect == "outage":
            time.sleep(max(0.0, stream.marks["injected"] + probe.SETTLE_S + OUTAGE_HOLD_S - time.monotonic()))
        else:
            bound = probe.RECOVERY_BOUND_S if recovery_bound_s is None else recovery_bound_s
            deadline = (stream.marks["inject"] + bound
                        + (probe.SUSTAINED_REPLIES + 1) * probe.INTERVAL_S + probe.REPLY_DEADLINE_S)
            _await_streaks(lab, streams, "fault", stream.marks["injected"], deadline)
    except Exception as exc:
        if not applied or (lab.scenario not in STATEFUL and not lab.convergence):
            raise
        failure = exc
    finally:
        with handle_termination(defer=True):
            lab.since = stream.mark("repair")
            first = len(lab.events)
            expected = _restore(lab, plan, applied)
            stream.mark("repaired")
            done = lab.events[first:]
            restored = [[e["node"], *e["argv"]] for e in done if e["ok"]]
            lab.add("fault.restore", restored == expected, nodes, {"restored": expected},
                    {"restored": restored, "events": done})
            if lab.convergence and applied:
                try:
                    plan.after()
                except Exception as exc:
                    lab.error(exc, "fault.after.error")
    if failure is not None:
        lab.error(failure)
        if lab.convergence:
            return
        try:
            plan.after()
        except Exception as exc:
            lab.error(exc, "fault.after.error")
        return
    if not lab.convergence:
        plan.after()
    repair = stream.marks["repair"]
    deadline = repair + probe.RESTORE_BOUND_S + (probe.SUSTAINED_REPLIES + 1) * probe.INTERVAL_S + probe.REPLY_DEADLINE_S
    _await_streaks(lab, streams, "repair", repair, deadline)


def _record(lab: FaultRun, streams: dict[str, probe.Stream], plan: Plan | None) -> None:
    with handle_termination(defer=True):
        for name, s in streams.items():
            try:
                s.stop()
            except Exception as exc:
                lab.add(f"fault.{name}.stopped", False, s.node, "the ping stream stops", f"{type(exc).__name__}: {exc}")
        expect = {"probe": plan.expect if plan else "recover", "control": "uninterrupted"}
        phases = {k: v for k, v in streams["probe"].marks.items() if k in PHASES} if streams else {}
        for name, s in streams.items():
            timing = {"wall_minus_monotonic_s": s.wall_minus_monotonic, "marks": {**s.marks, **phases}, "expect": expect[name]}
            result = probe.assess(s.probes(), timing["marks"], timing["expect"])
            exited = s.exited_early
            evidence = lab.save(f"{name}.json", {"log": lab.rel(f"{name}.log"), "exited_early": exited, "result": result,
                                                 "timing": timing})
            for window, (passed, expected, observed) in result.items():
                lab.add(f"fault.{name}.{window}", passed and exited is None, s.node,
                        {**expected, "ping_exit_before_stop": None}, {**observed, "ping_exit_before_stop": exited},
                        evidence)
        lab.save("events.json", lab.events)
        lab.save("checks.json", lab.checks)


def fault(run: Run, scenario: str) -> list[dict]:
    spec = LABS.get(run.manifest.get("lab"))
    if spec and spec.kubernetes:
        from scripts import fault_kube

        return fault_kube.run(run, scenario)
    if spec and spec.ai:
        from scripts import verify_ai

        return verify_ai.fault(run, scenario)
    if spec and spec.multihoming:
        from scripts import fault_mh

        return fault_mh.run(run, scenario)
    if spec and spec.convergence:
        from scripts import fault_convergence

        return fault_convergence.run(run, scenario)
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown fault scenario {scenario!r}; expected one of: {', '.join(SCENARIOS)}")
    lab_name, overlay = run.manifest.get("lab"), run.manifest.get("overlay")
    if (spec is None or run.manifest.get("convergence") or run.manifest.get("multihoming")
            or scenario not in spec.scenarios or overlay != spec.overlay
            or scenario in L2_FAULTS and not (overlay == "ibgp" and spec.svi and run.manifest.get("svi"))):
        raise ValueError(f"{scenario} does not apply to lab {lab_name!r} with overlay {overlay!r}")
    lab = FaultRun(run, scenario)
    streams: dict[str, probe.Stream] = {}
    plan = None
    try:
        with handle_termination():
            try:
                if lab.tenants and not tenants.check_configs(lab, "before"):
                    raise RuntimeError("cannot save both running configurations before the tenant fault")
                node, src, dst = lab.probe
                pattern = {"pattern": lab.patterns["probe"]} if lab.patterns else {}
                streams["probe"] = probe.Stream(run, node, src, dst, lab.dir / "probe.log", lab.payload, lab.pmtu, **pattern)
                lab.origin = lab.since = streams["probe"].marks["start"]
                if lab.control:
                    node, src, dst = lab.control
                    pattern = {"pattern": lab.patterns["control"]} if lab.patterns else {}
                    streams["control"] = probe.Stream(run, node, src, dst, lab.dir / "control.log", **pattern)
                warmed = lab.warm_gateways()
                for name, s in streams.items():
                    if not s.wait_streak(lab.origin, probe.SUSTAINED_REPLIES, lab.origin + BASELINE_DEADLINE_S):
                        raise TimeoutError(f"{name} baseline did not stabilize before the injection deadline")
                plan = SCENARIOS[scenario](lab) if warmed else None
                if plan:
                    _inject(lab, streams, plan)
            except Exception as exc:
                lab.error(exc)
            finally:
                with handle_termination(defer=True):
                    if lab.tenants:
                        try:
                            tenants.check_configs(lab, "restored")
                        except Exception as exc:
                            lab.error(exc, "fault.config.restored")
                    _record(lab, streams, plan)
    except KeyboardInterrupt as exc:
        raise Interrupted(lab.checks) from exc
    return lab.checks
