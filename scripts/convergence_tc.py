from __future__ import annotations

import json
from dataclasses import dataclass
from ipaddress import IPv4Address

from scripts import fault
from scripts.convergence import link
from scripts.convergence_fabric import SILENT, _links
from scripts.runtime import handle_termination
from scripts.verify_capture import VXLAN_PORT
from scripts.verify_underlay import nodes

DROP_PREF = 49152


@dataclass(frozen=True)
class Port:
    node: str
    dev: str
    local: str
    peer: str


def _ports(m: dict, scenario: str, spine: str) -> list[Port]:
    spines = nodes(m, "spine")
    if not m.get("convergence") or len(spines) != 2:
        raise ValueError("Expected the two-spine Lab 07 fabric")
    if scenario == "mtu-too-small":
        vteps = {leaf: str(IPv4Address(m["nodes"][leaf]["vtep"])) for leaf in ("leaf1", "leaf2")}
        return [Port(src, link(m, rr, src)["b_if"], vteps[src], vteps[dst])
                for src, dst in (("leaf1", "leaf2"), ("leaf2", "leaf1")) for rr in spines]
    if spine not in spines:
        raise ValueError(f"Invalid spine {spine!r}")
    row = link(m, spine, "leaf1")
    a, b = str(IPv4Address(row["a_ip"])), str(IPv4Address(row["b_ip"]))
    return [Port("leaf1", row["b_if"], b, a), Port(spine, row["a_if"], a, b)]


def _rows(session, node, *argv) -> list[dict]:
    rows = json.loads(session.exec(node, *argv))
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError(f"Invalid output from {node} {argv}: {rows!r}")
    return rows


def _filters(session, port, direction):
    return _rows(session, port.node, "tc", "-s", "-j", "filter", "show", "dev", port.dev, direction)


def _peers(session, port):
    return _rows(session, port.node, "vtysh", "-c", "show bfd peers json")


def _df(port: Port) -> tuple[str, ...]:
    return ("tc", "filter", "add", "dev", port.dev, "egress", "protocol", "ip", "flower",
            "src_ip", port.local, "dst_ip", port.peer, "ip_proto", "udp", "dst_port", str(VXLAN_PORT),
            "action", "pedit", "munge", "offset", "6", "u16", "set", "0x4000", "retain", "0x4000",
            "pipe", "action", "csum", "ip4h")


def _ingress(rows: list[dict]) -> str:
    if not rows:
        return "empty"
    # tc emits a classifier header followed by the rule with action statistics.
    header = {"protocol": "all", "pref": DROP_PREF, "kind": "matchall", "chain": 0}
    if len(rows) != 2 or rows[0] != header or any(rows[1].get(k) != v for k, v in header.items()):
        return "unexpected filter"
    action, = rows[1]["options"]["actions"]
    if action["kind"] != "gact" or action["control_action"]["type"] != "drop":
        return "unexpected action"
    if "prob" in action:
        prob = action["prob"]
        if prob.get("random_type") != "none" or type(prob.get("val")) is not int or prob["val"] != 0:
            return "unexpected probability override"
    packets, drops = action["stats"].get("packets"), action["stats"].get("drops")
    if type(packets) is not int or type(drops) is not int or packets != drops or drops <= 0:
        return "no valid drop count"
    return "matchall drop counted"


class Harness:
    def __init__(self, lab: fault.FaultRun):
        self.lab = lab
        self.ports: list[Port] = []
        self.undo: list[tuple[str, tuple[str, ...]]] = []
        self._cleanup_result: bool | None = True

    def _read_port(self, port: Port) -> dict:
        run = self.lab.run
        qdisc = _rows(run, port.node, "tc", "-j", "qdisc", "show", "dev", port.dev)
        state = {"qdisc": [row["kind"] for row in qdisc], "ingress": _filters(run, port, "ingress"),
                 "egress": _filters(run, port, "egress")}
        if self.lab.scenario in SILENT:
            config = run.exec(port.node, "vtysh", "-c", "show running-config").splitlines()
            asn = run.manifest["nodes"][port.node]["asn"]
            if f"router bgp {asn}" not in config or "end" not in config:
                raise ValueError(f"Incomplete BGP config for {port.node}")
            state["bfd_config"] = [line for line in config if "bfd" in line.split()]
            state["bfd"] = _peers(run, port)
        return state

    def _check(self, stage: str, events: list) -> bool:
        baseline = {"qdisc": ["noqueue"], "ingress": [], "egress": []}
        if self.lab.scenario in SILENT:
            baseline.update(bfd_config=[], bfd=[])
        expected, observed = {}, {}
        for port in self.ports:
            key = f"{port.node}/{port.dev}"
            expected[key] = baseline
            try:
                observed[key] = self._read_port(port)
            except Exception as exc:
                observed[key] = {"error": str(exc)}
        if failed := [e for e in events if e["ok"] is not True]:
            observed["failed_commands"] = failed
        routers = ",".join(sorted({p.node for p in self.ports}))
        return self.lab.add(f"fault.tc.{stage}", expected == observed, routers, expected, observed)

    def _install(self, node, command, restore):
        with handle_termination(defer=True):
            # A lost reply requires a port check but grants no ownership.
            self._cleanup_result = None
            if not self.lab.act(node, command):
                raise RuntimeError(f"Could not install {node} {command}")
            self.undo.append((node, restore))

    def prepare(self, spine: str) -> None:
        scenario, m = self.lab.scenario, self.lab.run.manifest
        if scenario not in (*SILENT, "mtu-too-small"):
            return
        self.ports = _ports(m, scenario, spine)
        if not self._check("preflight", []):
            raise ValueError("Lab 07 needs clean tc and BFD state")
        for p in self.ports:
            self._install(p.node, ("tc", "qdisc", "add", "dev", p.dev, "clsact"),
                          ("tc", "qdisc", "del", "dev", p.dev, "clsact"))
            if scenario == "mtu-too-small" and not self.lab.act(p.node, _df(p)):
                raise RuntimeError(f"Could not set outer DF on {p.node}/{p.dev}")
        if scenario == "bfd-link":
            for p in self.ports:
                asn = m["nodes"][p.node]["asn"]
                line = f"neighbor {p.peer} bfd"
                self._install(p.node, fault.vty(asn, line), fault.vty(asn, f"no {line}"))

    def cleanup(self) -> bool:
        """Caller defers termination through all reversals and evidence writes."""
        if self._cleanup_result is not None:
            return self._cleanup_result
        start = len(self.lab.events)
        while self.undo:
            node, command = self.undo.pop()
            self.lab.act(node, command, strict=False)
        self._cleanup_result = self._check("cleanup", self.lab.events[start:])
        return self._cleanup_result

    def actions(self) -> list[fault.Action]:
        if self.lab.scenario not in SILENT:
            return []
        actions = []
        for p in self.ports:
            args = ("dev", p.dev, "ingress", "protocol", "all", "pref", str(DROP_PREF))
            actions.append(fault.Action(p.node, ("tc", "filter", "add", *args, "matchall", "action", "drop"),
                                        ("tc", "filter", "del", *args)))
        return actions

    def measure(self, session, phase: str) -> tuple[dict, dict]:
        if self.lab.scenario not in SILENT or phase not in ("before", "during", "after"):
            raise ValueError("Expected a silent link or BFD phase")
        leaf, spine = self.ports
        dark = phase == "during"
        try:
            expected, observed = _links(session, spine.node, set(), True)
            for p in (leaf, spine):
                key = f"{p.node}/{p.dev}"
                bfd = {"interface": p.dev, "peer": p.peer, "local": p.local, "vrf": "default", "multihop": False,
                       "type": "dynamic", "status": "down" if dark else "up",
                       "diagnostic": "control detection time expired" if dark else "ok"}
                expected[key]["bfd"] = [bfd] if self.lab.scenario == "bfd-link" else []
                observed[key]["bfd"] = [{k: row.get(k) for k in bfd} for row in _peers(session, p)]
                expected[key]["ingress"] = "matchall drop counted" if dark else "empty"
                observed[key]["ingress"] = _ingress(_filters(session, p, "ingress"))
        except (LookupError, TypeError, AttributeError) as exc:
            raise ValueError(f"Invalid link evidence for {phase}: {exc}") from exc
        return expected, observed
