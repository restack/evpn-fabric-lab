from __future__ import annotations

import importlib
import ipaddress
import json
import re
import secrets
import signal
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, NamedTuple

from scripts.runtime import Interrupted
from scripts.verify_overlay import _path, _reflected
from scripts.verify_underlay import PING_COUNT, node_links, nodes, ping

if TYPE_CHECKING:
    from scripts.verify import Session

CONVERGE_S = 10.0
FORWARDING = "net.ipv4.conf.all.forwarding"
USABLE = ("DELAY", "PROBE", "REACHABLE", "STALE")
OURS, GONE = "ours", "gone"
RECORDED = ("forwarding", "bridge_mac")
IFNAME = re.compile(r"[A-Za-z0-9_-]{1,15}")
CLEAN = {
    "links": [],
    "addresses": [],
    "bridge_self_vlan": False,
    "neigh_suppress": False,
    "neigh_vlan_suppress": False,
    "zebra_svi": None,
}


class Step(NamedTuple):
    argv: tuple[str, ...]
    undo: tuple[str, ...] | None = None
    holds: Callable[[], str] | None = None


def checks(session: Session) -> list[dict]:
    stage = Stage(session)
    try:
        with _handling(_interrupt, signal.SIGTERM):
            stage.run()
    except KeyboardInterrupt as exc:
        raise Interrupted(stage.results) from exc
    return stage.results


class Stage:
    def __init__(self, session: Session) -> None:
        manifest = session.manifest
        self.session, self.evpn = session, manifest["evpn"]
        self.leaves = nodes(manifest, "leaf")
        self.ifname, self.addresses = _plan(manifest, self.leaves)
        hosts = nodes(manifest, "host")
        self.local = {leaf: [host for host in hosts if node_links(manifest, host)[0].peer == leaf] for leaf in self.leaves}
        self.pairs = [
            (leaf, remote, host)
            for leaf in self.leaves for remote in self.leaves if remote != leaf for host in self.local[remote]
        ]
        self.macs = {leaf: _random_mac() for leaf in self.leaves}
        self.tag = f"efl-svi:{session.dir.name}:{secrets.token_hex(4)}"
        self.results: list[dict] = []
        self.undo: list[tuple[str, Step]] = []
        self.events: dict[str, list[dict]] = {}
        self.planned: dict[str, list[list[str]]] = {}
        self.setup_reported: set[str] = set()
        self.recorded_state: dict[str, dict] = {}

    def run(self) -> None:
        if not self.before():
            return
        try:
            if self.setup() and self.learn():
                self.compare_arp()
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            self.once("svi.error", ",".join(self.leaves), "the SVI stage runs to completion", lambda: (False, message))
        finally:
            deferred: list[int] = []
            with _handling(lambda signum, frame: deferred.append(signum), signal.SIGINT, signal.SIGTERM):
                for leaf in self.events:
                    self.record_setup(leaf)
                self.restore()
            if deferred:
                signal.raise_signal(deferred[0])
        self.after()

    def before(self) -> bool:
        first = len(self.results)
        for leaf in self.leaves:
            self.once("svi.state-before", leaf, {**CLEAN, **dict.fromkeys(RECORDED, "recorded")},
                      lambda leaf=leaf: self.clean_before(leaf))
        for leaf, remote, host in self.pairs:
            self.macip("svi.macip-absent-before", leaf, remote, host)
        return all(check["passed"] for check in self.results[first:])

    def clean_before(self, leaf: str) -> tuple[bool, Any]:
        state = self.state(leaf)
        self.recorded_state[leaf] = {key: state[key] for key in RECORDED}
        return {key: value for key, value in state.items() if key not in RECORDED} == CLEAN, state

    def setup(self) -> bool:
        for leaf in self.leaves:
            done = self.setup_leaf(leaf)
            self.record_setup(leaf)
            if not done:
                return False
        return all([self.ready(leaf)["passed"] for leaf in self.leaves])

    def setup_leaf(self, leaf: str) -> bool:
        name, bridge, vid = self.ifname, self.evpn["bridge"], str(self.evpn["vlan"])
        vlan = ("dev", bridge, "vid", vid, "self")
        prepare = [
            Step(("bridge", "vlan", "add", *vlan), ("bridge", "vlan", "del", *vlan), lambda: self.self_vlan_holds(leaf)),
            Step(("ip", "link", "add", "link", bridge, "name", name, "address", self.macs[leaf], "type", "vlan", "id", vid),
                 ("ip", "link", "del", "dev", name), lambda: self.link_holds(leaf)),
            Step(("ip", "link", "set", "dev", name, "alias", self.tag)),
            Step(("ip", "link", "set", "dev", name, "address", self.recorded_state[leaf]["bridge_mac"])),
            Step(("sysctl", "-w", f"net.ipv6.conf.{name}.disable_ipv6=1")),
            Step(("sysctl", "-w", f"net.ipv4.conf.{name}.forwarding=0")),
        ]
        activate = [Step(("ip", "address", "add", self.addresses[leaf], "dev", name)), Step(("ip", "link", "set", "dev", name, "up"))]
        self.planned[leaf] = [list(step.argv) for step in prepare + activate]
        events = self.events.setdefault(leaf, [])
        return (
            all(self.act(leaf, step, events) for step in prepare)
            and self.non_routing(leaf)
            and all(self.act(leaf, step, events) for step in activate)
        )

    def act(self, node: str, step: Step, events: list[dict]) -> bool:
        if step.undo:
            self.undo.append((node, step))
        event = {"argv": list(step.argv), "ok": False}
        events.append(event)
        try:
            self.session.run.exec(node, *step.argv)
        except RuntimeError as exc:
            event["error"] = str(exc)
        else:
            event["ok"] = True
        return event["ok"]

    def record_setup(self, leaf: str) -> None:
        if leaf in self.setup_reported:
            return
        self.setup_reported.add(leaf)
        events, planned = self.events[leaf], self.planned[leaf]

        def probe() -> tuple[bool, Any]:
            self.session.save(leaf, "events.json", json.dumps(events, indent=2) + "\n")
            return [event["argv"] for event in events if event["ok"]] == planned, {"marker": self.marker(leaf), "events": events}

        self.once("svi.setup", leaf, {"marker": self.marker(leaf), "commands": planned}, probe)

    def marker(self, leaf: str) -> dict:
        return {"created_with_address": self.macs[leaf], "alias": self.tag}

    def non_routing(self, leaf: str) -> bool:
        keys = {**self.svi_keys(), "global_forwarding": FORWARDING}
        expected = {"forwarding": 0, "disable_ipv6": 1, "global_forwarding": self.recorded_state[leaf]["forwarding"]}

        def probe() -> tuple[bool, Any]:
            seen = self.sysctl(leaf, keys)
            return seen == expected, seen

        return self.once("svi.non-routing", leaf, expected, probe)["passed"]

    def ready(self, leaf: str) -> dict:
        expected = {
            **CLEAN,
            **self.recorded_state[leaf],
            "links": [{"ifname": self.ifname, "kind": "vlan", "id": self.evpn["vlan"], "link": self.evpn["bridge"],
                       "address": self.recorded_state[leaf]["bridge_mac"], "alias": self.tag, "operstate": "UP"}],
            "addresses": [f"{self.ifname} inet {self.addresses[leaf]}"],
            "bridge_self_vlan": True,
            "zebra_svi": self.ifname,
            "svi_sysctl": {"forwarding": 0, "disable_ipv6": 1},
        }

        def probe() -> tuple[bool, Any]:
            seen = {**self.state(leaf), "svi_sysctl": self.sysctl(leaf, self.svi_keys())}
            return seen == expected, seen

        return self.poll("svi.ready", leaf, expected, probe)

    def learn(self) -> bool:
        first = len(self.results)
        hosts = self.session.manifest["nodes"]
        for leaf in self.leaves:
            for host in self.local[leaf]:
                src, dst = hosts[host]["ip"], _ip(self.addresses[leaf])
                self.poll("svi.local-ping", host, {"src": src, "dst": dst, "received": PING_COUNT},
                          lambda host=host, src=src, dst=dst: ping(self.session, host, src, dst))
        for leaf in self.leaves:
            for host in self.local[leaf]:
                self.local_neighbor(leaf, host)
        for leaf, remote, host in self.pairs:
            with _bounded(self.session):
                self.results.append(_reflected(self.session, "svi.macip-paths", leaf, remote, 2, _macip(hosts[host])))
            self.remote_neighbor(leaf, remote, host)
        return all(check["passed"] for check in self.results[first:])

    def local_neighbor(self, leaf: str, host: str) -> dict:
        ip, mac = self.session.manifest["nodes"][host]["ip"], self.session.manifest["nodes"][host]["mac"]
        zebra = {"type": "local", "mac": mac, "state": "active", "isDuplicate": False}
        kernel = {"lladdr": mac, "extern_learn": False, "protocol": None}
        expected = {"ip": ip, "kernel": {**kernel, "state": f"one of {', '.join(USABLE)}"}, "zebra": zebra}

        def probe() -> tuple[bool, Any]:
            found = self.neighbors(leaf, ip)
            seen = {"ip": ip, "kernel": found, "zebra": self.arp_cache(leaf, ip, zebra)}
            fields = [{key: value for key, value in row.items() if key != "state"} for row in found]
            return fields == [kernel] and _usable(found[0]) and seen["zebra"] == zebra, seen

        return self.poll("svi.local-neighbor", leaf, expected, probe)

    def remote_neighbor(self, leaf: str, remote: str, host: str) -> dict:
        manifest = self.session.manifest
        ip, mac = manifest["nodes"][host]["ip"], manifest["nodes"][host]["mac"]
        zebra = {"type": "remote", "mac": mac, "remoteVtep": manifest["nodes"][remote]["vtep"], "state": "active",
                 "isDuplicate": False}
        expected = {"ip": ip, "kernel": [{"lladdr": mac, "extern_learn": True, "protocol": "zebra", "state": ["NOARP"]}],
                    "zebra": zebra}

        def probe() -> tuple[bool, Any]:
            seen = {"ip": ip, "kernel": self.neighbors(leaf, ip), "zebra": self.arp_cache(leaf, ip, zebra)}
            return seen == expected, seen

        return self.poll("svi.remote-neighbor", leaf, expected, probe)

    def compare_arp(self) -> None:
        if self.compare("with_svi") and self.suppress():
            self.compare("suppressed")

    def compare(self, mode: str) -> bool:
        arp = importlib.import_module("scripts.verify_arp")
        try:
            found = arp.checks(self.session, **{mode: True})
        except Interrupted as exc:
            self.results += exc.checks
            raise
        produced = found if isinstance(found, list) else []
        self.results += produced
        passed = bool(produced) and all(isinstance(check, dict) and check.get("passed") is True for check in produced)
        observed = {
            "returned": type(found).__name__,
            "checks": [[check.get("id"), check.get("node"), check.get("passed")] if isinstance(check, dict) else repr(check)[:80]
                       for check in produced],
        }

        def probe() -> tuple[bool, Any]:
            self.session.save(",".join(self.leaves), "arp-checks.json", json.dumps(observed, indent=2) + "\n")
            return passed, observed

        expected = {"verify_arp": {mode: True}, "checks": "at least one, every one passed"}
        return self.once(f"svi.arp-{mode.replace('_', '-')}", ",".join(self.leaves), expected, probe)["passed"]

    def suppress(self) -> bool:
        knob = ("bridge", "link", "set", "dev", self.evpn["vxlan"], "neigh_suppress")
        events: dict[str, list[dict]] = {}
        for leaf in self.leaves:
            step = Step((*knob, "on"), (*knob, "off"), lambda leaf=leaf: self.suppress_holds(leaf))
            self.act(leaf, step, events.setdefault(leaf, []))
        first = len(self.results)
        for leaf in self.leaves:

            def probe(leaf: str = leaf) -> tuple[bool, Any]:
                [event] = events[leaf]
                on = self.port(leaf)["neigh_suppress"]
                return event["ok"] and on is True, {"event": event, "neigh_suppress": on}

            self.once("svi.suppress-on", leaf, {"command": [*knob, "on"], "neigh_suppress": True}, probe)
        return all(check["passed"] for check in self.results[first:])

    def restore(self) -> None:
        if not self.undo:
            return
        touched = ",".join(sorted({node for node, _ in self.undo}))
        expected = [[node, *step.undo] for node, step in reversed(self.undo)]
        events: list[dict] = []

        def probe() -> tuple[bool, Any]:
            while self.undo:
                node, step = self.undo.pop()
                event = {"node": node, "argv": list(step.undo), "ok": False}
                events.append(event)
                try:
                    held = step.holds()
                    if held == OURS:
                        self.session.exec(node, *step.undo)
                    else:
                        event["skipped"] = held
                    event["ok"] = held in (OURS, GONE)
                except Exception as exc:
                    event["error"] = f"{type(exc).__name__}: {exc}"
            return all(event["ok"] for event in events), {"events": events}

        self.once("svi.restore", touched, {"undone": expected}, probe)

    def after(self) -> None:
        for leaf in self.leaves:
            expected = {**CLEAN, **self.recorded_state[leaf]}

            def probe(leaf: str = leaf, expected: dict = expected) -> tuple[bool, Any]:
                seen = self.state(leaf)
                return seen == expected, seen

            self.poll("svi.state-after", leaf, expected, probe)
        for leaf, remote, host in self.pairs:
            self.macip("svi.macip-withdrawn", leaf, remote, host)

    def macip(self, check_id: str, leaf: str, remote: str, host: str) -> dict:
        manifest = self.session.manifest
        rd, anchor = manifest["nodes"][remote]["rd"], _anchor(manifest["nodes"][host])
        expected = {"rd": rd, "anchor": anchor, "paths": _paths(manifest, remote), "macip": []}

        def probe() -> tuple[bool, Any]:
            table = _dict(self.session.vtysh(leaf, "show bgp l2vpn evpn route detail type 2 json"))
            rds = {key: routes for key, routes in table.items() if isinstance(routes, dict)}
            groups = _dig(rds.get(rd), anchor, "paths") or []
            if not isinstance(groups, list):
                raise TypeError(f"paths of {anchor} are {type(groups).__name__}, not a list")
            found = sorted(
                (_path(path) for group in groups for path in _dicts(group if isinstance(group, list) else [group])),
                key=lambda path: path["peer"],
            )
            macip = sorted(f"{key} {prefix}" for key, routes in rds.items() for prefix in routes
                           if prefix.startswith(anchor + ":"))
            return found == expected["paths"] and not macip, {"paths": found, "macip": macip}

        return self.poll(check_id, leaf, expected, probe)

    def state(self, leaf: str) -> dict:
        evpn, name = self.evpn, self.ifname
        links = self.links(leaf)
        port = _port(links, evpn["vxlan"])
        ips = {_ip(address) for address in self.addresses.values()}
        addresses = sorted(
            f"{link['ifname']} {addr['family']} {addr['local']}/{addr['prefixlen']}"
            for link in _dicts(self.session.iproute_json(leaf, "ip", "addr", "show"))
            for addr in _dicts(link["addr_info"])
            if link["ifname"] == name or addr["local"] in ips
        )
        zebra = _dict(self.session.vtysh(leaf, f"show evpn vni {evpn['vni']} json"))
        if zebra.get("vni") != evpn["vni"]:
            raise ValueError(f"`show evpn vni {evpn['vni']} json` described VNI {zebra.get('vni')!r}")
        svis = [_vlan(link) for link in links]
        return {
            "links": sorted(
                (svi for svi in svis
                 if svi["ifname"] == name or (svi["kind"], svi["link"], svi["id"]) == ("vlan", evpn["bridge"], evpn["vlan"])),
                key=json.dumps,
            ),
            "addresses": addresses,
            "bridge_self_vlan": self.self_vlan(leaf),
            "neigh_suppress": port["neigh_suppress"],
            "neigh_vlan_suppress": port["neigh_vlan_suppress"],
            "zebra_svi": zebra.get("sviInterface"),
            "forwarding": self.sysctl(leaf, {"forwarding": FORWARDING})["forwarding"],
            "bridge_mac": _dig(_one(links, evpn["bridge"]), "address"),
        }

    def links(self, leaf: str) -> list[dict]:
        return _dicts(self.session.iproute_json(leaf, "ip", "-d", "link", "show"))

    def self_vlan(self, leaf: str) -> bool:
        bridge = self.evpn["bridge"]
        rows = _dicts(self.session.iproute_json(leaf, "bridge", "vlan", "show"))
        return self.evpn["vlan"] in [_dig(vlan, "vlan") for row in rows if row["ifname"] == bridge for vlan in _dicts(row["vlans"])]

    def port(self, leaf: str) -> dict:
        return _port(self.links(leaf), self.evpn["vxlan"])

    def svi_keys(self) -> dict[str, str]:
        return {"forwarding": f"net.ipv4.conf.{self.ifname}.forwarding", "disable_ipv6": f"net.ipv6.conf.{self.ifname}.disable_ipv6"}

    def sysctl(self, leaf: str, keys: dict[str, str]) -> dict[str, int]:
        lines = self.session.exec(leaf, "sysctl", "-n", *keys.values()).splitlines()
        if len(lines) != len(keys) or not all(re.fullmatch(r"-?\d+", line.strip()) for line in lines):
            raise ValueError(f"`sysctl -n {' '.join(keys.values())}` printed {lines!r}")
        return {label: int(line) for label, line in zip(keys, lines)}

    def neighbors(self, leaf: str, ip: str) -> list[dict]:
        return [
            {"lladdr": row.get("lladdr"), "extern_learn": "extern_learn" in row, "protocol": row.get("protocol"),
             "state": row.get("state")}
            for row in _dicts(self.session.iproute_json(leaf, "ip", "neigh", "show"))
            if row.get("dev") == self.ifname and row.get("dst") == ip
        ]

    def arp_cache(self, leaf: str, ip: str, fields: dict) -> dict | None:
        table = _dict(self.session.vtysh(leaf, f"show evpn arp-cache vni {self.evpn['vni']} json"))
        entry = table.get(ip)
        return None if entry is None else {key: _dig(entry, key) for key in fields}

    def self_vlan_holds(self, leaf: str) -> str:
        return OURS if self.self_vlan(leaf) else GONE

    def link_holds(self, leaf: str) -> str:
        found = [link for link in self.links(leaf) if link["ifname"] == self.ifname]
        if not found:
            return GONE
        address, alias = _dig(found[0], "address"), _dig(found[0], "ifalias")
        if address == self.macs[leaf] or alias == self.tag:
            return OURS
        return f"{self.ifname} has address {address!r} and alias {alias!r}, neither marks this stage"

    def suppress_holds(self, leaf: str) -> str:
        return OURS if self.port(leaf)["neigh_suppress"] is True else GONE

    def once(self, check_id: str, node: str, expected: Any, probe: Callable[[], tuple[bool, Any]]) -> dict:
        result = self.session.check(check_id, node, expected, probe, retry=False)
        self.results.append(result)
        return result

    def poll(self, check_id: str, node: str, expected: Any, probe: Callable[[], tuple[bool, Any]]) -> dict:
        with _bounded(self.session):
            result = self.session.check(check_id, node, expected, probe)
        self.results.append(result)
        return result


def _plan(manifest: dict, leaves: list[str]) -> tuple[str, dict[str, str]]:
    svi = manifest.get("svi")
    ifname = svi.get("ifname") if isinstance(svi, dict) else None
    addresses = svi.get("addresses") if isinstance(svi, dict) else None
    if (
        not isinstance(ifname, str) or not IFNAME.fullmatch(ifname)
        or not isinstance(addresses, dict) or sorted(addresses) != leaves
        or not all(isinstance(address, str) and "/" in address for address in addresses.values())
    ):
        raise ValueError(f"manifest svi must name one interface and one IPv4 address/prefix per leaf {leaves}, got {svi!r}")
    return ifname, {leaf: str(ipaddress.IPv4Interface(addresses[leaf])) for leaf in leaves}


def _paths(manifest: dict, remote: str) -> list[dict]:
    evpn, origin = manifest["evpn"], manifest["nodes"][remote]
    return [
        {"peer": rr, "nexthop": origin["vtep"], "rts": [evpn["rt"]], "originator": origin["router_id"],
         "clusters": [rr], "locPrf": evpn["local_preference"], "valid": True}
        for rr in sorted(manifest["nodes"][spine]["router_id"] for spine in nodes(manifest, "spine"))
    ]


def _anchor(host: dict) -> str:
    return f"[2]:[0]:[48]:[{host['mac']}]"


def _macip(host: dict) -> str:
    return f"{_anchor(host)}:[32]:[{host['ip']}]"


def _ip(address: str) -> str:
    return str(ipaddress.IPv4Interface(address).ip)


def _vlan(link: dict) -> dict:
    return {
        "ifname": link["ifname"],
        "kind": _dig(link, "linkinfo", "info_kind"),
        "id": _dig(link, "linkinfo", "info_data", "id"),
        "link": _dig(link, "link"),
        "address": _dig(link, "address"),
        "alias": _dig(link, "ifalias"),
        "operstate": _dig(link, "operstate"),
    }


def _one(links: list[dict], ifname: str) -> dict:
    found = [link for link in links if link["ifname"] == ifname]
    if len(found) != 1:
        raise LookupError(f"expected one {ifname} link, found {len(found)}")
    return found[0]


def _port(links: list[dict], vxlan: str) -> dict:
    port = _dig(_one(links, vxlan), "linkinfo", "info_slave_data")
    if not isinstance(port, dict):
        raise LookupError(f"{vxlan} reports no bridge port data")
    return port


def _random_mac() -> str:
    octets = bytearray(secrets.token_bytes(6))
    octets[0] = octets[0] & 0xFC | 0x02
    return ":".join(f"{octet:02x}" for octet in octets)


def _usable(neighbor: dict) -> bool:
    state = neighbor["state"]
    return isinstance(state, list) and bool(state) and all(flag in USABLE for flag in state)


def _dig(value: Any, *keys: str) -> Any:
    for key in keys:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise TypeError(f"expected a JSON object holding {key!r}, got {type(value).__name__}")
        value = value.get(key)
    return value


def _dict(value: Any) -> dict:
    if not isinstance(value, dict):
        raise TypeError(f"expected a JSON object, got {type(value).__name__}")
    return value


def _dicts(value: Any) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise TypeError(f"expected a JSON list of objects, got {json.dumps(value)[:80]}")
    return value


@contextmanager
def _bounded(session: Session) -> Iterator[None]:
    saved, session.deadline = session.deadline, time.monotonic() + CONVERGE_S
    try:
        yield
    finally:
        session.deadline = saved


def _interrupt(signum: int, frame: object) -> None:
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
