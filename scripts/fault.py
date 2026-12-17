from __future__ import annotations

import json
import re
import secrets
import signal
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING

from scripts import fault_parse as parse
from scripts import fault_probe as probe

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


def cut_spine_link(node: str, iface: str) -> Action:
    cmd = ("ip", "link", "set", "dev", iface)
    return Action(node, (*cmd, "down"), (*cmd, "up"))


@dataclass
class Plan:
    expect: probe.Outcome
    actions: list[Action]
    during: Callable[[], object]
    after: Callable[[], object]


def legs(uplinks) -> list[list[str]]:
    return sorted(([u.next_hop, u.leaf_if] for u in uplinks), key=str)


class FaultRun:
    def __init__(self, run: Run, scenario: str):
        m, nodes = run.manifest, run.manifest["nodes"]
        self.run, self.overlay = run, m["overlay"]
        self.uplinks = tuple(sorted((Uplink(link["b_if"], link["a"], link["a_if"], link["a_ip"]) for link in m["links"]
                                     if link["b"] == LEAF and nodes[link["a"]]["role"] == "spine"),
                                    key=lambda u: u.leaf_if))
        self.local, self.remote, self.asn = nodes[LEAF]["vtep"], nodes[REMOTE]["vtep"], nodes[LEAF]["asn"]
        self.rr = {u.spine: nodes[u.spine]["router_id"] for u in self.uplinks}
        if self.overlay == "none":
            self.probe = (LEAF, self.local, self.remote)
        else:
            self.probe = ("hosta", nodes["hosta"]["ip"], nodes["hostb"]["ip"])
        self.remote_mac = nodes["hostb"].get("mac")
        uid = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(2)
        self.dir = run.path / "faults" / scenario / uid
        self.dir.mkdir(parents=True)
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

    def json(self, node: str, *argv: str) -> object:
        return json.loads(self.run.exec(node, *argv) or "null")

    def act(self, node: str, argv: tuple[str, ...], strict: bool = True) -> bool:
        event = {"node": node, "argv": list(argv), "start_s": round(time.monotonic() - self.origin, 3), "ok": None}
        self.events.append(event)
        try:
            self.run.exec(node, *argv)
            event["ok"] = True
        except Exception as exc:
            event.update(ok=False, error=str(exc))
            if strict:
                raise
        finally:
            event["end_s"] = round(time.monotonic() - self.origin, 3)
        return event["ok"]

    def poll_check(self, check_id: str, node: str, expected: object, observe: Callable[[], object],
                   ok: Callable[[object], bool] | None = None, deadline: float | None = None) -> bool:
        ok = ok or (lambda seen: seen == expected)
        deadline = CONVERGENCE_TIMEOUT_S if deadline is None else deadline
        start = time.monotonic()
        while True:
            try:
                seen = observe()
            except (RuntimeError, ValueError) as exc:
                seen = {"error": str(exc)}
            passed, now = ok(seen), time.monotonic()
            if passed or now - start >= deadline:
                break
            time.sleep(POLL_S)
        return self.add(check_id, passed, node, expected,
                        {"value": seen, "at_s": round(now - self.origin, 3), "after_s": round(now - self.since, 3)})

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

    def isolated(self) -> None:
        self.poll_check("fault.path.unreachable", LEAF, f"route get {self.remote} from {self.local} fails",
                        lambda: self.json(LEAF, "ip", "-j", "route", "get", self.remote, "from", self.local),
                        ok=lambda seen: isinstance(seen, dict) and parse.no_route(seen.get("error", "")))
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
    return u and lab.underlay_plan("recover", [cut_spine_link(u.spine, u.spine_if)], [u])


def plan_both_uplinks(lab: FaultRun) -> Plan:
    return lab.underlay_plan("outage", [cut_spine_link(u.spine, u.spine_if) for u in lab.uplinks], list(lab.uplinks),
                             [lab.isolated])


def plan_spine(lab: FaultRun) -> Plan | None:
    u = lab.trace_uplink("fault.uplink.in-use", lab.uplinks)
    if not u:
        return None
    links = [link for link in lab.run.manifest["links"] if link["a"] == u.spine]
    actions = [cut_spine_link(u.spine, link["a_if"]) for link in links]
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
    vty = ("vtysh", "-c", "configure terminal", "-c", f"router bgp {lab.asn}", "-c")
    action = Action(LEAF, (*vty, f"neighbor {down} shutdown"), (*vty, f"no neighbor {down} shutdown"))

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


SCENARIOS: dict[str, Callable[[FaultRun], Plan | None]] = {
    "active-uplink-down": plan_active_uplink,
    "both-uplinks-down": plan_both_uplinks,
    "spine-down": plan_spine,
    "overlay-peer-down": plan_overlay_peer,
}


def _interrupt(signum, frame):
    raise KeyboardInterrupt(f"signal {signum}")


@contextmanager
def _handling(handler: Callable[[int, object], object], *signums: int) -> Iterator[None]:
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = {signum: signal.signal(signum, handler) for signum in signums}
    try:
        yield
    finally:
        for signum, old in previous.items():
            signal.signal(signum, old)


def _inject(lab: FaultRun, stream: probe.Stream, plan: Plan) -> None:
    applied: list[Action] = []
    nodes = ",".join(sorted({a.node for a in plan.actions}))
    try:
        lab.since = stream.mark("inject")
        for action in plan.actions:
            applied.append(action)
            lab.act(action.node, action.apply)
        lab.since = stream.mark("injected")
        lab.add("fault.inject", True, nodes, [[a.node, *a.apply] for a in plan.actions], lab.events[-len(applied):])
        plan.during()
        if plan.expect == "outage":
            time.sleep(max(0.0, stream.marks["injected"] + probe.SETTLE_S + OUTAGE_HOLD_S - time.monotonic()))
        else:
            stream.wait_streak(stream.marks["injected"], probe.SUSTAINED_REPLIES, stream.marks["inject"] + probe.RECOVERY_BOUND_S
                               + (probe.SUSTAINED_REPLIES + 1) * probe.INTERVAL_S + probe.REPLY_DEADLINE_S)
    finally:
        deferred: list[int] = []
        with _handling(lambda signum, frame: deferred.append(signum), signal.SIGINT, signal.SIGTERM):
            lab.since = stream.mark("repair")
            first = len(lab.events)
            for a in reversed(applied):
                lab.act(a.node, a.restore, strict=False)
            stream.mark("repaired")
            done = lab.events[first:]
            expected = [[a.node, *a.restore] for a in reversed(applied)]
            restored = [[e["node"], *e["argv"]] for e in done if e["ok"]]
            lab.add("fault.restore", restored == expected, nodes, {"restored": expected},
                    {"restored": restored, "events": done})
        if deferred:
            signal.raise_signal(deferred[0])
    plan.after()
    stream.wait_streak(stream.marks["repair"], probe.SUSTAINED_REPLIES, stream.marks["repair"] + probe.RESTORE_BOUND_S
                       + (probe.SUSTAINED_REPLIES + 1) * probe.INTERVAL_S + probe.REPLY_DEADLINE_S)


def fault(run: Run, scenario: str) -> list[dict]:
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown fault scenario {scenario!r}; expected one of: {', '.join(SCENARIOS)}")
    if scenario == "overlay-peer-down" and run.manifest.get("overlay") != "ibgp":
        raise ValueError(f"{scenario} needs the route-reflector overlay 'ibgp', not {run.manifest.get('overlay')!r}")
    lab = FaultRun(run, scenario)
    stream, plan = None, None
    with _handling(_interrupt, signal.SIGTERM):
        try:
            node, src, dst = lab.probe
            stream = probe.Stream(run, node, src, dst, lab.dir / "probe.log")
            lab.origin = lab.since = stream.marks["start"]
            if not stream.wait_streak(lab.origin, probe.SUSTAINED_REPLIES, lab.origin + BASELINE_DEADLINE_S):
                raise TimeoutError("probe baseline did not stabilize before the injection deadline")
            plan = SCENARIOS[scenario](lab)
            if plan:
                _inject(lab, stream, plan)
        except Exception as exc:
            lab.add("fault.error", False, LEAF, "the scenario runs to completion", f"{type(exc).__name__}: {exc}")
        finally:
            if stream:
                stream.stop()
                result = probe.assess(stream.probes(), stream.marks, plan.expect if plan else "recover")
                evidence = lab.save("probe.json", {"log": lab.rel("probe.log"), "result": result})
                for name, (passed, expected, observed) in result.items():
                    lab.add(f"fault.probe.{name}", passed, node, expected, observed, evidence)
            lab.save("events.json", lab.events)
            lab.save("checks.json", lab.checks)
    return lab.checks
