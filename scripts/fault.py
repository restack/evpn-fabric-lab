"""Inject one named fault into a deployed lab, measure a numbered probe stream and always restore.

The probe runs leaf1 VTEP -> leaf2 VTEP in Lab 01 and hosta -> hostb across the overlay in Phase 0.
A link fails by taking its spine end down, so leaf1's port loses carrier without an admin change.

- active-uplink-down: fail the leaf1 uplink that carries the probe; one ECMP next hop survives and
  traffic recovers within RECOVERY_BOUND while the fault holds.
- both-uplinks-down: fail both leaf1 uplinks; no reply and no packet toward leaf2's VTEP on any
  leaf1 interface until repair, while spine1 still reaches that VTEP.
- spine-down: take every link of the spine on the probe's path down and keep the spine running;
  the other spine carries the traffic.
- overlay-peer-down (route-reflector overlay only): shut leaf1's EVPN session to spine1; IPv4
  sessions, both underlay next hops, the remote FDB entry and the traffic stay up on the path
  reflected by spine2.
"""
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
BASELINE_DEADLINE = 10.0  # seconds for the stream to reach a stable baseline before any fault
CAPTURE = 2.0             # seconds of uplink capture that locate the probe
REROUTE_CAPTURE = 4.0
EVPN_WITHDRAW_DEADLINE = 15.0
OUTAGE_HOLD = 3.0         # seconds an outage is held while captures and the control flow run
POLL = 0.2


@dataclass(frozen=True)
class Uplink:
    leaf_if: str
    spine: str
    spine_if: str
    via: str  # the spine's link address, leaf1's next hop


@dataclass(frozen=True)
class Action:
    node: str
    apply: tuple[str, ...]
    restore: tuple[str, ...]


def link_down(node: str, iface: str) -> Action:
    cmd = ("ip", "link", "set", "dev", iface)
    return Action(node, (*cmd, "down"), (*cmd, "up"))


@dataclass
class Plan:
    expect: str  # uninterrupted, recover or outage, as judged by fault_probe.assess
    actions: list[Action]
    during: Callable[[], object]  # active checks while the fault holds
    after: Callable[[], object]   # checks once it is repaired


def legs(uplinks) -> list[list[str]]:
    return sorted(([u.via, u.leaf_if] for u in uplinks), key=str)


class Lab:
    """One fault run: fabric facts from the manifest, its evidence directory and the checks it records."""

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

    def poll(self, check_id: str, node: str, expected: object, observe: Callable[[], object],
             ok: Callable[[object], bool] | None = None, deadline: float | None = None) -> bool:
        """Observe until `ok` (default: equal to expected) or the deadline, then record the last observation."""
        ok = ok or (lambda seen: seen == expected)
        deadline = probe.RECOVERY_BOUND if deadline is None else deadline
        start = time.monotonic()
        while True:
            try:
                seen = observe()
            except (RuntimeError, ValueError) as exc:
                seen = {"error": str(exc)}
            passed, now = ok(seen), time.monotonic()
            if passed or now - start >= deadline:
                break
            time.sleep(POLL)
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

    def trace(self, check_id: str, uplinks, rerouting: bool = False) -> Uplink | None:
        _, src, dst = self.probe
        size = 8 + probe.PAYLOAD
        caps = probe.capture(self.run, LEAF, [u.leaf_if for u in uplinks], "icmp or udp port 4789",
                             REROUTE_CAPTURE if rerouting else CAPTURE, self.dir, check_id)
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
        hit = used[0] if len(used) == 1 and seen[used[0].leaf_if]["requests"] >= probe.STREAK else None
        passed = ((hit or rerouting) and len(sent & answered) >= probe.STREAK
                  and all(s["capture_ran"] for s in seen.values()))
        expected = {"uplinks_carrying_requests": "at least 1" if rerouting else 1, "min_packets": probe.STREAK,
                    "min_answered_requests": probe.STREAK, "replies_on": "any traced uplink",
                    "every_capture_ran": True, "probe": {"src": src, "dst": dst, "icmp_length": size}}
        self.add(check_id, passed, LEAF, expected,
                 {"uplinks": seen, "answered": len(sent & answered),
                  "unanswered_seqs": sorted(seq for _, seq in sent - answered),
                  "carrier": hit.leaf_if if passed and hit else None})
        return hit if passed else None

    def underlay_plan(self, expect: str, actions: list[Action], failed: list[Uplink], extra=()) -> Plan:
        survivors = [u for u in self.uplinks if u not in failed]

        def during() -> None:
            self.poll("fault.link.carrier", LEAF, {u.leaf_if: "DOWN" for u in failed}, lambda: self.carrier(failed),
                      ok=lambda seen: set(seen) == {u.leaf_if for u in failed} and "UP" not in seen.values())
            if survivors:
                self.poll("fault.ecmp.survivor", LEAF, {"frr": legs(survivors), "kernel": legs(survivors)},
                          self.nexthops)
                self.trace("fault.uplink.survivor", survivors)
            for check in extra:
                check()

        def after() -> None:
            self.poll("fault.ecmp.restored", LEAF, {"frr": legs(self.uplinks), "kernel": legs(self.uplinks)},
                      self.nexthops, deadline=probe.RESTORE_BOUND)
            self.trace("fault.uplink.after-repair", self.uplinks, rerouting=True)

        return Plan(expect, actions, during, after)

    def isolated(self) -> None:
        """Both uplinks are down: no route, no packet toward the remote VTEP, while a spine still reaches it."""
        self.poll("fault.path.unreachable", LEAF, f"route get {self.remote} from {self.local} fails",
                  lambda: self.json(LEAF, "ip", "-j", "route", "get", self.remote, "from", self.local),
                  ok=lambda seen: isinstance(seen, dict) and parse.no_route(seen.get("error", "")))
        out, err = probe.capture(self.run, LEAF, ["any"], f"dst host {self.remote}", OUTAGE_HOLD, self.dir,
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


def plan_active_uplink(lab: Lab) -> Plan | None:
    u = lab.trace("fault.uplink.in-use", lab.uplinks)
    return u and lab.underlay_plan("recover", [link_down(u.spine, u.spine_if)], [u])


def plan_both_uplinks(lab: Lab) -> Plan:
    return lab.underlay_plan("outage", [link_down(u.spine, u.spine_if) for u in lab.uplinks], list(lab.uplinks),
                             [lab.isolated])


def plan_spine(lab: Lab) -> Plan | None:
    u = lab.trace("fault.uplink.in-use", lab.uplinks)
    if not u:
        return None
    actions = [link_down(u.spine, link["a_if"]) for link in lab.run.manifest["links"] if link["a"] == u.spine]
    extra = [lambda: lab.poll("fault.spine.isolated", u.spine, {"frr": "answers", "established": []},
                              lambda: lab.sessions("ipv4 unicast", u.spine),
                              ok=lambda seen: bool(seen) and "error" not in seen and "Established" not in seen.values())]
    if lab.overlay != "none":
        other = next(rid for spine, rid in lab.rr.items() if spine != u.spine)
        extra.append(lambda: lab.poll("fault.evpn.surviving-path", LEAF, [[other, lab.remote]], lab.evpn_paths,
                                      deadline=EVPN_WITHDRAW_DEADLINE))
    return lab.underlay_plan("recover", actions, [u], extra)


def plan_overlay_peer(lab: Lab) -> Plan | None:
    down, up = (lab.rr[u.spine] for u in lab.uplinks)
    both = sorted([[down, lab.remote], [up, lab.remote]], key=str)
    if not lab.poll("fault.evpn.baseline", LEAF, both, lab.evpn_paths, deadline=0):
        return None
    fdb = lab.fdb()
    if not lab.add("fault.fdb.baseline", fdb and all(e[1] == lab.remote for e in fdb), LEAF,
                   {"mac": lab.remote_mac, "dst": lab.remote}, fdb):
        return None
    vty = ("vtysh", "-c", "configure terminal", "-c", f"router bgp {lab.asn}", "-c")
    action = Action(LEAF, (*vty, f"neighbor {down} shutdown"), (*vty, f"no neighbor {down} shutdown"))

    def during() -> None:
        lab.poll("fault.bgp.overlay-down", LEAF, {down: "not Established", up: "Established"},
                 lambda: lab.sessions("l2vpn evpn"),
                 ok=lambda seen: seen.get(up) == "Established" and not seen.get(down, "Established").startswith("Established"))
        lab.poll("fault.bgp.underlay-up", LEAF, {u.via: "Established" for u in lab.uplinks},
                 lambda: lab.sessions("ipv4 unicast"))
        lab.poll("fault.evpn.surviving-path", LEAF, [[up, lab.remote]], lab.evpn_paths)
        lab.poll("fault.fdb.unchanged", LEAF, fdb, lab.fdb)
        lab.poll("fault.ecmp.intact", LEAF, {"frr": legs(lab.uplinks), "kernel": legs(lab.uplinks)}, lab.nexthops)

    def after() -> None:
        lab.poll("fault.bgp.overlay-restored", LEAF,
                 {"sessions": {down: "Established", up: "Established"}, "paths": both},
                 lambda: {"sessions": lab.sessions("l2vpn evpn"), "paths": lab.evpn_paths()},
                 deadline=probe.RESTORE_BOUND)

    return Plan("uninterrupted", [action], during, after)


SCENARIOS: dict[str, Callable[[Lab], Plan | None]] = {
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


def _inject(lab: Lab, stream: probe.Stream, plan: Plan) -> None:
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
            time.sleep(max(0.0, stream.marks["injected"] + probe.SETTLE + OUTAGE_HOLD - time.monotonic()))
        else:
            stream.wait_streak(stream.marks["injected"], probe.SUSTAIN, stream.marks["inject"] + probe.RECOVERY_BOUND
                               + (probe.SUSTAIN + 1) * probe.INTERVAL + probe.REPLY_DEADLINE)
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
    stream.wait_streak(stream.marks["repair"], probe.SUSTAIN, stream.marks["repair"] + probe.RESTORE_BOUND
                       + (probe.SUSTAIN + 1) * probe.INTERVAL + probe.REPLY_DEADLINE)


def fault(run: Run, scenario: str) -> list[dict]:
    """Run one named fault against a deployed lab and return its checks. The fabric is restored even on
    errors and interrupts; evidence goes to faults/<scenario>/<id>/ under the run directory."""
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown fault scenario {scenario!r}; expected one of: {', '.join(SCENARIOS)}")
    if scenario == "overlay-peer-down" and run.manifest.get("overlay") != "ibgp":
        raise ValueError(f"{scenario} needs the route-reflector overlay 'ibgp', not {run.manifest.get('overlay')!r}")
    lab = Lab(run, scenario)
    stream, plan = None, None
    with _handling(_interrupt, signal.SIGTERM):
        try:
            node, src, dst = lab.probe
            stream = probe.Stream(run, node, src, dst, lab.dir / "probe.log")
            lab.origin = lab.since = stream.marks["start"]
            if stream.wait_streak(lab.origin, probe.SUSTAIN, lab.origin + BASELINE_DEADLINE):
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
