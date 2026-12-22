from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

from scripts import eve_verify, lab
from scripts.runtime import Run, check_lab, check_run_id, handle_termination, tail

LAB = "03-evpn-l2"
LEAF, LEAF_IF, LEAF_BRIDGE = "leaf2", "eth4", "br0"
BRIDGE = "br-efl"
SYSFS = Path("/sys/class/net")
PROCSYS = Path("/proc/sys/net/ipv6/conf")
MTU, VLAN, VNI = 1500, 10, 10010
CREATE_TIMEOUT = 60
CHECKABLE = ("attached", "checking", "checked")
IDENTITY = ("ifindex", "link_index", "address")
_IFNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
_LOCAL6 = (ipaddress.ip_network("fe80::/10"), ipaddress.ip_network("ff00::/8"))


def host_port(run_id: str) -> str:
    return f"v{run_id}"


def locate(lab_name: str | None, run_id: str | None, artifacts: Path) -> Path:
    if check_lab(lab_name or "") != LAB:
        raise ValueError(f"EVE attachment supports only LAB={LAB}, not {lab_name}")
    if not run_id:
        raise ValueError(f"set RUN_ID to the {LAB} run to use; EVE commands never pick a run for you")
    path = artifacts / LAB / check_run_id(run_id)
    if not (path / "run.json").is_file():
        raise RuntimeError(f"no run {run_id!r} of {LAB} in {artifacts / LAB}")
    return path


@contextmanager
def bridge_locked(*, required: bool = True):
    try:
        fd = os.open(SYSFS / BRIDGE, os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        if required:
            raise RuntimeError(f"host bridge {BRIDGE} does not exist") from None
        yield
        return
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError(f"another EVE command is using {BRIDGE}") from None
        yield
    finally:
        os.close(fd)


def rows(text: str, source: str, *, empty: bool = False) -> list[dict]:
    data = json.loads(text) if text.strip() else None
    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data) or not (data or empty):
        raise ValueError(f"{source} printed {text.strip()[:80]!r}, not a JSON list of interfaces")
    return data


def host(*argv: str, empty: bool = False) -> list[dict]:
    try:
        proc = subprocess.run(list(argv), capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"`{shlex.join(argv)}` on the host failed: {exc}") from exc
    if proc.returncode:
        raise RuntimeError(f"`{shlex.join(argv)}` on the host exited {proc.returncode}: {tail(proc.stderr) or 'no output'}")
    return rows(proc.stdout, f"`{shlex.join(argv)}` on the host", empty=empty)


def by_name(links: list[dict], source: str) -> dict[str, dict]:
    names = [link.get("ifname") for link in links]
    if any(not isinstance(name, str) or not name for name in names) or len(set(names)) != len(links):
        raise ValueError(f"{source} returned missing or duplicate interface names")
    return dict(zip(names, links))


def observe_host(nic: str, port: str) -> dict:
    links = by_name(host("ip", "-j", "link", "show"), "host ip link")
    for name in (BRIDGE, port):
        if name in links:
            links[name] = host("ip", "-d", "-j", "link", "show", "dev", name)[0]
    return {
        "links": {name: links[name] for name in (BRIDGE, nic, port) if name in links},
        "ports": sorted(name for name, row in links.items() if row.get("master") == BRIDGE),
    }


def observe_leaf(run: Run) -> dict:
    links = rows(run.exec(LEAF, "ip", "-d", "-j", "link", "show"), f"{LEAF} ip link")
    vlans = rows(run.exec(LEAF, "bridge", "-j", "vlan", "show"), f"{LEAF} bridge vlan")
    addrs = rows(run.exec(LEAF, "ip", "-j", "addr", "show"), f"{LEAF} ip addr")
    return {
        "links": by_name(links, f"{LEAF} ip link"),
        "vlans": {row.get("ifname"): row.get("vlans") for row in vlans},
        "addrs": {row.get("ifname"): row.get("addr_info") or [] for row in addrs},
    }


def kind(row: dict | None) -> str | None:
    return ((row or {}).get("linkinfo") or {}).get("info_kind")


def up(row: dict | None) -> bool:
    return "UP" in ((row or {}).get("flags") or [])


def unicast(mac: object) -> bool:
    try:
        return eve_verify.canonical_mac(mac) == mac
    except eve_verify.EveError:
        return False


def veth(row: dict | None) -> bool:
    if kind(row) != "veth" or not unicast(row.get("address")):
        return False
    indexes, nsid = (row.get("ifindex"), row.get("link_index")), row.get("link_netnsid")
    return all(type(value) is int and value > 0 for value in indexes) and type(nsid) is int and nsid >= 0


def pair(seen_host: dict, seen_leaf: dict, port: str, interface: str = LEAF_IF) -> dict | None:
    a, b = seen_host["links"].get(port), seen_leaf["links"].get(interface)
    if not veth(a) or not veth(b) or a["link_index"] != b["ifindex"] or b["link_index"] != a["ifindex"]:
        return None
    return {"host": {key: a.get(key) for key in IDENTITY}, "leaf": {key: b.get(key) for key in IDENTITY}}


def uplinks(devices: tuple[str, ...], quiet: tuple[str, ...]) -> list[str]:
    problems = []
    for dev in devices:
        for row in host("ip", "-j", "addr", "show", "dev", dev):
            for addr in row.get("addr_info") or []:
                if dev in quiet or addr.get("family") != "inet6" or addr.get("scope") != "link":
                    problems.append(f"{dev} has address {addr.get('local')}/{addr.get('prefixlen')}")
    for family in ("-4", "-6") if PROCSYS.is_dir() else ("-4",):
        for route in host("ip", family, "-j", "route", "show", "table", "all", empty=True):
            devs = {route.get("dev"), *((hop or {}).get("dev") for hop in route.get("nexthops") or [])} & set(devices)
            try:
                local = family == "-6" and any(ipaddress.ip_network(route.get("dst", ""), strict=False).subnet_of(net) for net in _LOCAL6)
            except ValueError:
                local = False
            if devs and not local:
                problems.append(f"{family} route {route.get('dst')} uses {', '.join(sorted(devs))}")
    return problems


def ipv6_knob(dev: str) -> str:
    if not PROCSYS.is_dir():
        return "1"
    try:
        return (PROCSYS / dev / "disable_ipv6").read_text().strip()
    except OSError as exc:
        return f"unreadable: {exc}"


def ipv6_problem(dev: str) -> str | None:
    value = ipv6_knob(dev)
    if value == "1":
        return None
    if value == "0":
        return f"{dev} has IPv6 enabled (net.ipv6.conf.{dev}.disable_ipv6=0)"
    return f"net.ipv6.conf.{dev}.disable_ipv6 is {value!r}, not 0 or 1"


def isolation(seen_host: dict, nic: str, ports: list[str]) -> list[str]:
    problems = []
    bridge, card = seen_host["links"].get(BRIDGE), seen_host["links"].get(nic)
    info = ((bridge or {}).get("linkinfo") or {}).get("info_data") or {}
    if kind(bridge) != "bridge" or bridge.get("master") or not up(bridge):
        problems.append(f"host bridge {BRIDGE} must be an up Linux bridge that is not enslaved")
    elif (info.get("stp_state"), info.get("mcast_querier")) != (0, 0):
        problems.append(f"host bridge {BRIDGE} must have STP and the multicast querier off, "
                        f"found stp_state {info.get('stp_state')} and mcast_querier {info.get('mcast_querier')}")
    if (card or {}).get("master") != BRIDGE or not up(card):
        problems.append(f"EVE_NIC {nic} must be up on {BRIDGE}")
    if seen_host["ports"] != sorted(ports):
        problems.append(f"{BRIDGE} ports are {seen_host['ports']}, expected {sorted(ports)}")
    quiet = (BRIDGE, *sorted(set(ports) - {nic}))
    problems += [problem for dev in quiet if (problem := ipv6_problem(dev))]
    return problems + uplinks((BRIDGE, *sorted(ports)), quiet)


def owned(run: Run, state: dict, seen_host: dict, seen_leaf: dict, *, node: str = LEAF, interface: str = LEAF_IF) -> list[str]:
    port, leaf = host_port(run.run_id), lab.owned_by(run).get(node) or {}
    if (not state.get("pair") or not state.get("container") or leaf.get("Id") != state["container"] or not leaf.get("State", {}).get("Running")
            or pair(seen_host, seen_leaf, port, interface) != state["pair"] or seen_host["links"][port].get("master") != BRIDGE):
        return [f"{port} and {node} {interface} are not the recorded pair {state.get('pair')} on {BRIDGE} in the original container"]
    return []


def silence(port: str, *, recovery_hint: str = "then run make eve-detach and make eve-attach again") -> list[str]:
    value = ipv6_knob(port)
    if value == "1":
        return []
    if value != "0":
        return [f"net.ipv6.conf.{port}.disable_ipv6 is {value!r}, not 0 or 1; nothing was written"]
    argv = ["sudo", "-n", "sysctl", "-qw", f"net.ipv6.conf.{port}.disable_ipv6=1"]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=10, check=False)
        if not proc.returncode:
            return []
        detail = f"exited {proc.returncode}: {tail(proc.stderr) or 'no output'}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        detail = f"failed: {exc}"
    return [f"{port} has IPv6 enabled and `{shlex.join(argv)}` {detail}. This command never prompts: "
            f"allow exactly that command or run sudo -v in this terminal, {recovery_hint}"]


def bridge_ports(seen_leaf: dict) -> list[str]:
    return sorted(name for name, row in seen_leaf["links"].items() if row.get("master") == LEAF_BRIDGE)


def access_ports(run: Run) -> list[str]:
    roles = run.manifest["nodes"]
    found = [link[f"{x}_if"] for link in run.manifest["links"] for x, y in (("a", "b"), ("b", "a"))
             if link[x] == LEAF and roles[link[y]].get("role") == "host"]
    return sorted([run.manifest["evpn"]["vxlan"], *found])


def leaf_problems(run: Run, seen_leaf: dict) -> list[str]:
    problems = [f"{LEAF} already has {LEAF_IF}"] if LEAF_IF in seen_leaf["links"] else []
    bridge = seen_leaf["links"].get(LEAF_BRIDGE)
    if kind(bridge) != "bridge" or ((bridge.get("linkinfo") or {}).get("info_data") or {}).get("vlan_filtering") != 1:
        problems.append(f"{LEAF} {LEAF_BRIDGE} is not a VLAN-aware bridge")
    if bridge_ports(seen_leaf) != access_ports(run):
        problems.append(f"{LEAF} {LEAF_BRIDGE} ports are {bridge_ports(seen_leaf)}, expected {access_ports(run)}")
    return problems


def attached_problems(run: Run, seen_host: dict, seen_leaf: dict, state: dict) -> list[str]:
    port = host_port(run.run_id)
    a, b = seen_host["links"][port], seen_leaf["links"][LEAF_IF]
    problems = isolation(seen_host, state["nic"], [state["nic"], port])
    if not up(a) or a.get("mtu") != MTU:
        problems.append(f"host port {port} must be up with MTU {MTU}")
    if b.get("operstate") != "UP" or b.get("mtu") != MTU:
        problems.append(f"{LEAF} {LEAF_IF} must be UP with MTU {MTU}")
    if seen_leaf["addrs"].get(LEAF_IF):
        problems.append(f"{LEAF} {LEAF_IF} must have no addresses, found {seen_leaf['addrs'][LEAF_IF]}")
    vlans = [(row.get("vlan"), sorted(row.get("flags") or [])) for row in seen_leaf["vlans"].get(LEAF_IF) or []]
    if vlans != [(VLAN, ["Egress Untagged", "PVID"])]:
        problems.append(f"{LEAF} {LEAF_IF} VLANs are {vlans}, expected only {VLAN} PVID untagged")
    if bridge_ports(seen_leaf) != sorted([*access_ports(run), LEAF_IF]):
        problems.append(f"{LEAF} {LEAF_BRIDGE} ports are {bridge_ports(seen_leaf)}")
    return problems


def reserved_macs(run: Run, seen_host: dict, seen_leaf: dict) -> set[str]:
    nodes = run.manifest["nodes"]
    macs = {spec.get("mac") for spec in nodes.values()}
    macs.update(row.get("address") for row in (*seen_host["links"].values(), *seen_leaf["links"].values()))
    for leaf in sorted(node for node, spec in nodes.items() if spec.get("role") == "leaf" and node != LEAF):
        macs.update(row.get("address") for row in rows(run.exec(leaf, "ip", "-j", "link", "show"), f"{leaf} ip link"))
    record = lab.read_json(run.path / "eve" / "baseline.json") or {}
    summary = record.get("summary") if isinstance(record, dict) else None
    if isinstance(summary, dict) and isinstance(summary.get("macs"), list):
        macs.update(summary["macs"])
    return {mac.lower() for mac in macs if isinstance(mac, str)}


def inputs(run: Run) -> dict:
    lab.check_identity(run)
    data = lab.read_json(run.path / "run.json", {})
    inputs = data.get("inputs") or {}
    changed = sorted(name for name, digest in inputs.items() if lab.sha256(run.path / name) != digest)
    if changed or lab.digest(inputs) != data.get("input_hash"):
        raise RuntimeError(f"rendered inputs of {run.name} changed since make up ({', '.join(changed) or 'input hash'})")
    return data


def identity(run: Run) -> dict:
    data = inputs(run)
    evpn = run.manifest.get("evpn") or {}
    if (evpn.get("vlan"), evpn.get("vni"), evpn.get("bridge")) != (VLAN, VNI, LEAF_BRIDGE) or LEAF not in run.manifest["nodes"]:
        raise RuntimeError(f"{run.path / 'manifest.json'} is not the {LAB} layout with {LEAF} and VLAN {VLAN} on VNI {VNI}")
    return data


def events(run: Run) -> list:
    return (lab.read_json(run.path / "results.json") or {}).get("events", [])


def require_verified(run: Run, state: dict | None) -> None:
    done = events(run)
    last = done[-1] if done else {}
    again = f"run make verify LAB={LAB} RUN_ID={run.run_id} first"
    if last.get("command") != "verify" or last.get("passed") is not True:
        raise RuntimeError(f"the last lifecycle event of {run.name} is not a passing make verify; {again}")
    if state and state.get("state") == "detached" and len(done) <= state.get("events", len(done)):
        raise RuntimeError(f"no make verify has passed since the last EVE detach; {again}")


def state_file(run: Run) -> Path:
    return run.path / "eve" / "state.json"


def load_state(run: Run) -> dict | None:
    data = lab.read_json(state_file(run))
    if data is None and not state_file(run).exists():
        return None
    expected = (run.lab, run.run_id, run.name, host_port(run.run_id))
    if not isinstance(data, dict) or (data.get("lab"), data.get("run_id"), data.get("name"), data.get("port")) != expected:
        raise RuntimeError(f"{state_file(run)} does not describe {run.name}; inspect it before acting")
    check_nic(data.get("nic"), data["port"])
    cycle = data.get("cycle")
    if not isinstance(cycle, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", cycle):
        raise RuntimeError(f"{state_file(run)} has an invalid attachment cycle. Inspect it before acting")
    directory = run.path / "eve" / cycle
    if directory.is_symlink() or not directory.is_dir():
        raise RuntimeError(f"cannot find the original attachment directory {directory}")
    return data


def save(run: Run, data: dict, state: str, detail: str | None = None, **fields) -> None:
    data.update(fields, state=state)
    data.setdefault("history", []).append({"at": lab.now(), "state": state, "detail": detail})
    lab.write_json(state_file(run), data)


def evidence(path: Path, name: str, **data) -> None:
    lab.write_json(path / name, {"at": lab.now(), **data})


def recovery(run: Run, proven: bool) -> str:
    scope, port = f"LAB={LAB} RUN_ID={run.run_id}", host_port(run.run_id)
    detach, down = f"make eve-detach {scope}", f"make collect and make down {scope}"
    if proven:
        return f"inspect it, then run {detach}, or recover with {down}"
    return (f"nothing proves that {port} and {LEAF} {LEAF_IF} are the owned pair, so make eve-detach and make down delete neither; "
            f"leave any unproven link alone and inspect it. Once both "
            f"{port} and {LEAF} {LEAF_IF} are absent rerun {detach} or make down {scope} to record the cleanup")


def create(log: Path, container: str, port: str, interface: str = LEAF_IF) -> int:
    argv = ["containerlab", "tools", "veth", "create", "-a", f"{container}:{interface}", "-b", f"bridge:{BRIDGE}:{port}", "-m", str(MTU)]
    with log.open("a") as out:
        out.write(f"# {lab.now()}\n$ {shlex.join(argv)}\n")
        out.flush()
        try:
            return subprocess.run(
                argv, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, process_group=0, timeout=CREATE_TIMEOUT, check=False
            ).returncode
        except FileNotFoundError:
            out.write("containerlab not found on PATH\n")
            return 127
        except subprocess.TimeoutExpired:
            out.write(f"timed out after {CREATE_TIMEOUT}s\n")
            return 124


def check_nic(nic: str | None, port: str) -> None:
    if not isinstance(nic, str) or not _IFNAME.fullmatch(nic) or nic in (BRIDGE, port):
        raise ValueError(f"invalid EVE_NIC {nic!r}; expected the dedicated interface name on {BRIDGE}")


def attach(lab_name: str | None, run_id: str | None, nic: str | None, artifacts: Path) -> str:
    path = locate(lab_name, run_id, artifacts)
    port = host_port(path.name)
    check_nic(nic, port)
    with lab.locked(path), bridge_locked():
        run = lab.open_run(path, LAB)
        data = identity(run)
        if data.get("state") != "up":
            raise RuntimeError(f"{run.name} is {data.get('state')}, not up")
        previous = load_state(run)
        if previous and previous.get("state") not in lab.EVE_CLEAN:
            raise RuntimeError(f"{run.name} already has an EVE attachment in state {previous.get('state')}; {recovery(run, bool(previous.get('pair')))}")
        require_verified(run, previous)
        lab.require_running(run)
        if problems := lab.unready(run):
            raise RuntimeError(f"{run.name} is not ready: {'; '.join(problems)}")
        container = lab.owned_by(run)[LEAF]["Id"]
        cycle = run.path / "eve" / lab.stamp()
        cycle.mkdir(parents=True)

        def isolated(name: str) -> None:
            seen_host, seen_leaf = observe_host(nic, port), observe_leaf(run)
            problems = isolation(seen_host, nic, [nic]) + leaf_problems(run, seen_leaf)
            problems += [f"host port {port} already exists"] if port in seen_host["links"] else []
            evidence(cycle, name, host=seen_host, leaf=seen_leaf, problems=problems)
            if problems:
                raise RuntimeError(f"refusing to attach {run.name}: {'; '.join(problems)}; evidence {cycle}")

        isolated("before.json")
        eve_verify.baseline(run, run.path / "eve")
        isolated("create.json")
        state = {
            "lab": run.lab, "run_id": run.run_id, "name": run.name, "input_hash": data["input_hash"], "container": container,
            "nic": nic, "port": port, "cycle": cycle.name, "bound": False, "history": (previous or {}).get("history", []),
        }
        with handle_termination(defer=True):
            save(run, state, "attaching", f"creating {LEAF}:{LEAF_IF} to {BRIDGE}:{port}")
            settle(run, state, cycle, create(cycle / "create.log", run.container(LEAF), port))
        with handle_termination(defer=True):
            problems = bind(run, state, cycle)
            if problems:
                save(run, state, "created", "not attached: " + "; ".join(problems))
                raise RuntimeError(f"{LEAF} {LEAF_IF} was created but not attached: {'; '.join(problems)}; evidence {cycle}; "
                                   f"remove it with make eve-detach LAB={LAB} RUN_ID={run.run_id}")
            save(run, state, "attached", f"{LEAF} {LEAF_IF} on {LEAF_BRIDGE} VLAN {VLAN} untagged, {port} on {BRIDGE}")
    return (
        f"{LEAF} {LEAF_IF} of {run.name} is on {LEAF_BRIDGE} VLAN {VLAN} untagged and reaches {BRIDGE} as {port}. Evidence: {cycle}\n"
        f"Next: give the VPCS 192.168.10.31/24 with no gateway, ping {run.manifest['nodes']['hosta']['ip']}, read its MAC with show ip, "
        f"then run: make eve-check LAB={LAB} RUN_ID={run.run_id} EVE_MAC=..."
    )


def settle(run: Run, state: dict, cycle: Path, code: int) -> None:
    port = state["port"]
    try:
        seen_host, seen_leaf = observe_host(state["nic"], port), observe_leaf(run)
    except (RuntimeError, ValueError) as exc:
        save(run, state, "ambiguous", f"containerlab exited {code}; the result could not be observed: {exc}")
        raise RuntimeError(f"could not observe the result of creating {port}: {exc}; {recovery(run, False)}") from exc
    found = pair(seen_host, seen_leaf, port)
    evidence(cycle, "created.json", returncode=code, host=seen_host, leaf=seen_leaf, pair=found)
    if not code and found and seen_host["links"][port].get("master") == BRIDGE:
        save(run, state, "created", "containerlab exited 0", pair=found)
        return
    if port not in seen_host["links"] and LEAF_IF not in seen_leaf["links"]:
        save(run, state, "aborted", f"containerlab exited {code} and created nothing")
        raise RuntimeError(f"containerlab exited {code} and created nothing; see {cycle / 'create.log'}")
    save(run, state, "ambiguous", f"containerlab exited {code}; {port} and {LEAF} {LEAF_IF} are not a proven pair")
    raise RuntimeError(f"could not prove that {port} on {BRIDGE} and {LEAF} {LEAF_IF} form one pair; evidence {cycle}; {recovery(run, False)}")


def bind(run: Run, state: dict, cycle: Path) -> list[str]:
    nic, port = state["nic"], state["port"]
    try:
        seen_host, seen_leaf = observe_host(nic, port), observe_leaf(run)
        problems = owned(run, state, seen_host, seen_leaf) or silence(port)
        if not problems:
            seen_host, seen_leaf = observe_host(nic, port), observe_leaf(run)
            problems = owned(run, state, seen_host, seen_leaf) or isolation(seen_host, nic, [nic, port])
        if problems:
            evidence(cycle, "host-bind.json", host=seen_host, problems=problems)
            return problems
        run.exec(LEAF, "sysctl", "-w", f"net.ipv6.conf.{LEAF_IF}.disable_ipv6=1")
        listed = rows(run.exec(LEAF, "ip", "-j", "addr", "show", "dev", LEAF_IF), f"{LEAF} ip addr")
        if addrs := [addr for row in listed for addr in row.get("addr_info") or []]:
            return [f"{LEAF} {LEAF_IF} still has addresses {addrs} with IPv6 disabled"]
        save(run, state, "created", f"binding {LEAF} {LEAF_IF} to {LEAF_BRIDGE} with {port} IPv6-silent", bound=True)
        run.exec(LEAF, "ip", "link", "set", "dev", LEAF_IF, "master", LEAF_BRIDGE)
        run.exec(LEAF, "bridge", "vlan", "add", "dev", LEAF_IF, "vid", str(VLAN), "pvid", "untagged")
        run.exec(LEAF, "ip", "link", "set", "dev", LEAF_IF, "up")
        seen_host, seen_leaf = observe_host(state["nic"], state["port"]), observe_leaf(run)
    except (RuntimeError, ValueError) as exc:
        return [str(exc)]
    problems = owned(run, state, seen_host, seen_leaf) or attached_problems(run, seen_host, seen_leaf, state)
    evidence(cycle, "bound.json", host=seen_host, leaf=seen_leaf, problems=problems)
    return problems


def check(lab_name: str | None, run_id: str | None, mac: str | None, artifacts: Path) -> str:
    path = locate(lab_name, run_id, artifacts)
    mac = eve_verify.canonical_mac(mac)
    with lab.locked(path), bridge_locked():
        run = lab.open_run(path, LAB)
        identity(run)
        state = load_state(run)
        if not state or state.get("state") not in CHECKABLE:
            raise RuntimeError(f"{run.name} has no attached EVE link to check (state {(state or {}).get('state')}); "
                               f"run make eve-attach LAB={LAB} RUN_ID={run.run_id} EVE_NIC=... first")
        if state["state"] == "checked" and state.get("mac") != mac:
            raise RuntimeError(f"{run.name} already passed eve-check with {state.get('mac')}; detach before using {mac}")
        lab.require_running(run)
        cycle = run.path / "eve" / state["cycle"]
        seen_host, seen_leaf = observe_host(state["nic"], state["port"]), observe_leaf(run)
        lost = owned(run, state, seen_host, seen_leaf)
        problems = lost or attached_problems(run, seen_host, seen_leaf, state)
        reserved = mac in reserved_macs(run, seen_host, seen_leaf)
        evidence(cycle, f"check-{lab.stamp()}.json", mac=mac, reserved=reserved, host=seen_host, leaf=seen_leaf, problems=problems)
        if problems:
            raise RuntimeError(f"the EVE link of {run.name} is not as attached: {'; '.join(problems)}; {recovery(run, not lost)}")
        if reserved:
            raise ValueError(f"EVE_MAC {mac} belongs to the lab or was present at baseline; use the MAC that VPCS prints with show ip")
        save(run, state, "checking", f"checking VPCS {mac}", mac=mac, macs=sorted({*state.get("macs", []), mac}))
        try:
            eve_verify.attached(run, run.path / "eve", mac)
        except Exception as exc:
            save(run, state, "attached", f"eve-check failed for {mac}: {exc}", check={"passed": False, "mac": mac, "error": str(exc)})
            raise RuntimeError(f"eve-check failed for {mac}: {exc}") from exc
        save(run, state, "checked", f"VPCS {mac} verified", check={"passed": True, "mac": mac})
    return f"PASS eve-check: VPCS {mac} is learned and reachable through {LEAF} {LEAF_IF} of {run.name}. Evidence: {run.path / 'eve'}"


def detach(lab_name: str | None, run_id: str | None, artifacts: Path) -> str:
    path = locate(lab_name, run_id, artifacts)
    port = host_port(path.name)
    with lab.locked(path), bridge_locked(required=False):
        run = lab.open_run(path, LAB)
        lab.check_identity(run)
        state = load_state(run)
        if not state or state.get("state") in lab.EVE_CLEAN:
            if port in {row.get("ifname") for row in host("ip", "-j", "link", "show")}:
                raise RuntimeError(f"host port {port} exists but no EVE attachment of {run.name} is recorded; it was left alone")
            return f"{run.name} has no EVE attachment; nothing to remove"
        cycle = run.path / "eve" / state["cycle"]
        alive, present = unlink(run, state, cycle, "detach")
        clean = closed(state)
        save(run, state, clean, "removed" if present else "nothing left to remove", events=len(events(run)))
        again = f"run make verify LAB={LAB} RUN_ID={run.run_id} before more tests or another attach"
        if not alive:
            return f"{run.name} no longer has its EVE link ({LEAF} is not the running container that eve-attach used). Evidence: {cycle}"
        try:
            eve_verify.detached(run, run.path / "eve", state.get("mac"))
        except Exception as exc:
            save(run, state, clean, f"post-detach verification failed: {exc}", detach_check={"passed": False, "error": str(exc)})
            raise RuntimeError(f"the EVE link is gone but post-detach verification failed: {exc}; {again}") from exc
        save(run, state, clean, "post-detach verification passed", detach_check={"passed": True})
    return f"removed {LEAF} {LEAF_IF} and {port} from {run.name}; {again}. Evidence: {cycle}"


@contextmanager
def teardown(run: Run):
    with bridge_locked(required=False):
        state = load_state(run)
        if not state or state.get("state") in lab.EVE_CLEAN:
            raise RuntimeError(f"the attachment record of {run.name} changed during teardown")
        port, cycle = state["port"], run.path / "eve" / state["cycle"]
        _, present = unlink(run, state, cycle, "down")
        yield
        try:
            seen_host = observe_host(state["nic"], port)
            problem = f"host port {port} is still present after make down destroyed {run.name}" if port in seen_host["links"] else None
        except (RuntimeError, ValueError) as exc:
            seen_host, problem = None, f"the host could not be read after make down destroyed {run.name}: {exc}"
        evidence(cycle, f"down-{lab.stamp()}.json", host=seen_host, problem=problem)
        if problem:
            save(run, state, "ambiguous", problem)
            lab.record(run.path, "failed", detail=problem)
            raise RuntimeError(f"{problem}; {run.name} is not marked down; evidence {cycle}; {recovery(run, False)}")
        save(run, state, closed(state), "removed by make down before destroy" if present else "nothing left at make down")


def closed(state: dict) -> str:
    return "aborted" if state.get("bound") is False else "detached"


def unlink(run: Run, state: dict, cycle: Path, command: str) -> tuple[bool, bool]:
    port, owned = state["port"], lab.owned_by(run).get(LEAF)
    running = bool(owned and owned.get("State", {}).get("Running"))
    alive = running and owned["Id"] == state.get("container")
    seen_host = observe_host(state["nic"], port)
    seen_leaf = observe_leaf(run) if running else {"links": {}, "vlans": {}, "addrs": {}}
    evidence(cycle, f"{command}-{lab.stamp()}.json", alive=alive, host=seen_host, leaf=seen_leaf)
    present = port in seen_host["links"] or LEAF_IF in seen_leaf["links"]
    if present:
        remove(run, state, seen_host, seen_leaf, cycle)
    return alive, present


def remove(run: Run, state: dict, seen_host: dict, seen_leaf: dict, cycle: Path) -> None:
    port = host_port(run.run_id)
    if problems := owned(run, state, seen_host, seen_leaf):
        save(run, state, "ambiguous", "; ".join(problems))
        raise RuntimeError(f"{'; '.join(problems)}; nothing was deleted; evidence {cycle}; {recovery(run, False)}")
    with handle_termination(defer=True):
        save(run, state, "detaching", f"deleting {LEAF} {LEAF_IF} (ifindex {state['pair']['leaf']['ifindex']})")
        run.exec(LEAF, "ip", "link", "del", "dev", LEAF_IF)
        after_host, after_leaf = observe_host(state["nic"], port), observe_leaf(run)
        evidence(cycle, f"removed-{lab.stamp()}.json", host=after_host, leaf=after_leaf)
        if port in after_host["links"] or LEAF_IF in after_leaf["links"]:
            save(run, state, "ambiguous", f"{port} or {LEAF} {LEAF_IF} is still present after deletion")
            raise RuntimeError(f"{port} or {LEAF} {LEAF_IF} is still present after deletion; evidence {cycle}; {recovery(run, True)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m scripts.eve", description=f"Attach an EVE-NG VPCS to {LEAF} of a running {LAB} run.")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("attach", "check", "detach"):
        cmd = sub.add_parser(command)
        cmd.add_argument("--lab", default=os.environ.get("LAB") or None, help="lab name (env LAB)")
        cmd.add_argument("--run-id", default=os.environ.get("RUN_ID") or None, help="run ID (env RUN_ID)")
        if command == "attach":
            cmd.add_argument("--nic", default=os.environ.get("EVE_NIC") or None, help=f"dedicated NIC on {BRIDGE} (env EVE_NIC)")
        if command == "check":
            cmd.add_argument("--mac", default=os.environ.get("EVE_MAC") or None, help="VPCS MAC from show ip (env EVE_MAC)")
    args = parser.parse_args(argv)
    try:
        if args.command == "attach":
            print(attach(args.lab, args.run_id, args.nic, lab.ARTIFACTS))
        elif args.command == "check":
            print(check(args.lab, args.run_id, args.mac, lab.ARTIFACTS))
        else:
            print(detach(args.lab, args.run_id, lab.ARTIFACTS))
        return 0
    except KeyboardInterrupt:
        print(f"eve-{args.command} interrupted", file=sys.stderr)
        return 130
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
