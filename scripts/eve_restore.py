from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path

DOCKER = ("docker", "-H", "tcp://127.0.0.1:4243")
LAB = "03-evpn-l2"
EVE_IDS = {
    "base": {"spine1": 1, "spine2": 2, "leaf1": 3, "leaf2": 4, "hosta": 5, "hostb": 6},
    "leaf3": {"spine1": 1, "spine2": 2, "leaf1": 3, "leaf2": 4, "leaf3": 5, "hosta": 6, "hostb": 7},
}
ROLES = {"spine1": "spine", "spine2": "spine", "leaf1": "leaf", "leaf2": "leaf", "leaf3": "leaf", "hosta": "host", "hostb": "host"}
IMAGES = {"router": "evpn-fabric-lab/frr:10.7.1-1", "host": "evpn-fabric-lab/host:0.15-1-eve-abscmd"}
HOST_CMD = ["/bin/sleep", "infinity"]
CAPS = ["CAP_NET_ADMIN", "CAP_SYS_ADMIN"]
ISOLATION = {"Privileged": False, "NetworkMode": "none", "PidMode": "", "IpcMode": "private", "UTSMode": "", "UsernsMode": ""}
DAEMONS = ("watchfrr", "mgmtd", "zebra", "bgpd", "staticd")
RECORD = ".eve-plan.json"
HEAD = ["#!/bin/sh", "set -eux"]
SYSCTL = {"router": "sysctl -w net.ipv4.ip_forward=1", "host": "sysctl -w net.ipv6.conf.eth1.disable_ipv6=1"}
FRR_TAIL = ["cp /efl/frr.conf /etc/frr/frr.conf", "chown frr:frr /etc/frr/frr.conf", "vtysh -C -f /etc/frr/frr.conf",
            "/usr/lib/frr/frrinit.sh start"]
LINUX = re.compile(r"(ip|bridge)( [A-Za-z0-9_.:/-]+)+")
ADDRESS = re.compile(r"ip address add (\S+) dev (\S+)")
PREFIX_LIST = re.compile(r"ip prefix-list (\S+)(?: seq (\d+))? ((?:permit|deny) .+)")
SKIP = {"", "!", "end", "exit", "exit-vrf", "exit-vni", "exit-address-family"}
BLOCKS = ("router bgp ", "route-map ")
STATIC = ("ip route ", "ipv6 route ")
VTYSH_ERROR = re.compile(r"line \d+: ")
CONTAINER = re.compile(r"[0-9a-f]{64}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
PORT = re.compile(r"eth[1-9][0-9]?")
STAGED = "/tmp/efl-frr.conf"
FIXED = {"lo", "eth0"}
FRESH_MTU = 1500
FABRIC_MTU = 1600
TIMEOUT = 120
SHOWN = 3


class Stop(Exception):
    pass


@dataclass
class Node:
    name: str
    eve_id: int
    role: str
    ports: dict[str, int]
    addresses: set[str]
    access: list[str]
    vtep: str | None = None
    mac: str | None = None
    script: bytes = b""
    readback: tuple[str, str] = ("", "")
    frr: bytes = b""
    view: dict[str, list[str]] = field(default_factory=dict)
    container: str = ""

    @property
    def router(self) -> bool:
        return self.role != "host"


@dataclass
class Plan:
    profile: str
    nodes: list[Node]
    bridge: str
    vxlan: str
    vni: int
    access_mtu: int


def call(argv: list[str], data: bytes) -> tuple[int, str, str]:
    if tuple(argv[:len(DOCKER)]) != DOCKER:
        raise ValueError(f"refusing to run {argv[:1]}: only `{' '.join(DOCKER)}` commands are allowed")
    try:
        proc = subprocess.run(argv, input=data, capture_output=True, timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return 124, "", f"no answer within {TIMEOUT} s; the command may still be running in the container"
    except OSError as error:
        return 127, "", str(error)
    return proc.returncode, proc.stdout.decode(errors="replace"), proc.stderr.decode(errors="replace")


def last(text: str) -> str:
    lines = [line for line in text.splitlines() if line.strip()]
    return " | ".join(lines[-3:])[-400:] or "no output"


class Eve:
    def __init__(self, run=call):
        self.run, self.changed, self.configured = run, [], []

    def docker(self, *args: str, data: bytes = b"", what: str, both: bool = False) -> str:
        code, out, err = self.run([*DOCKER, *args], data)
        if code:
            raise Stop(f"{what} failed with exit {code}: {last(err or out)}")
        return f"{out}\n{err}" if both else out

    def exec(self, node: Node, *argv: str, data: bytes | None = None, both: bool = False) -> str:
        if not CONTAINER.fullmatch(node.container):
            raise Stop(f"{node.name} has no verified container ID")
        flags = ["-i"] if data is not None else []
        return self.docker("exec", *flags, node.container, *argv, data=data or b"", what=f"{node.name}: `{' '.join(argv)}`",
                           both=both)

    def recovery(self) -> str:
        if self.configured:
            return (f"FRR configuration was sent to {', '.join(self.configured)}. Do not rerun on this lab: in EVE stop "
                    "only this lab and keep it for inspection, import a fresh copy of the verified ZIP into another folder, "
                    "start that lab, and run --mode full with its new lab ID.")
        if self.changed:
            return (f"Network state was changed on {', '.join(self.changed)} only. In EVE stop and start those nodes, which "
                    "clears their network state and keeps saved FRR configuration, then rerun the same command.")
        return "No node's network or FRR state was changed."


def json_list(text: str, what: str) -> list[dict]:
    try:
        rows = json.loads(text)
    except ValueError:
        rows = None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise Stop(f"{what} printed {text.strip()[:80]!r}, not a JSON list")
    return rows


def load(directory: Path) -> Plan:
    try:
        record = json.loads((directory / RECORD).read_bytes())
    except (OSError, ValueError) as error:
        raise Stop(f"cannot read {directory / RECORD} ({error}); run this inside the unpacked plan directory") from None
    if not isinstance(record, dict):
        raise Stop(f"{RECORD} is not the record make eve-plan writes")

    def sealed(name: str) -> bytes:
        try:
            data = (directory / name).read_bytes()
        except OSError as error:
            raise Stop(f"cannot read {name}: {error}") from None
        if record.get(name) != hashlib.sha256(data).hexdigest():
            raise Stop(f"{name} does not match {RECORD}: it was edited or comes from another plan; unpack a fresh copy")
        return data

    try:
        manifest = json.loads(sealed("manifest.json"))
        profile = manifest["run_id"]
        ids = EVE_IDS[profile] if manifest["lab"] == LAB else {}
        if set(manifest["nodes"]) != set(ids) or any(manifest["nodes"][name]["role"] != ROLES[name] for name in ids):
            raise KeyError(profile)
        routers = [name for name in ids if ROLES[name] != "host"]
        files = {"manifest.json", "wiring.md", *(f"{name}/bootstrap.sh" for name in ids), *(f"{name}/frr.conf" for name in routers)}
        if set(record) != files:
            raise Stop(f"{RECORD} does not list exactly the files of the {profile} plan (differs in {sorted(set(record) ^ files)})")
        evpn = manifest["evpn"]
        [prefix] = {address.split("/")[1] for address in manifest["svi"]["addresses"].values()}
        [access_mtu] = {link["mtu"] for link in manifest["links"] if link["a_ip"] is None}
        nodes = [planned(name, eve_id, manifest, prefix, sealed) for name, eve_id in ids.items()]
        return Plan(profile, nodes, evpn["bridge"], evpn["vxlan"], evpn["vni"], access_mtu)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise Stop(f"manifest.json is not the {LAB} base or leaf3 EVE plan") from None


def planned(name: str, eve_id: int, manifest: dict, prefix: str, sealed) -> Node:
    spec = manifest["nodes"][name]
    node = Node(name, eve_id, ROLES[name], {}, set(), [], spec.get("vtep"), spec.get("mac"))
    if node.router:
        node.addresses |= {f"lo {ip}/32" for ip in (spec["router_id"], node.vtep) if ip}
    for link in manifest["links"]:
        for side in ("a", "b"):
            if link[side] == name:
                port, ip, mtu = link[f"{side}_if"], link[f"{side}_ip"], link["mtu"]
                if not PORT.fullmatch(str(port)) or port in node.ports or type(mtu) is not int \
                        or mtu != (FABRIC_MTU if ip else FRESH_MTU):
                    raise Stop(f"manifest.json gives {name} port {port!r} MTU {mtu!r}; this tool only restores ethN ports "
                               f"at {FABRIC_MTU} on routed links and {FRESH_MTU} on access links")
                node.ports[port] = mtu
                if ip:
                    node.addresses.add(f"{port} {ip}/31")
                elif node.router:
                    node.access.append(port)
                else:
                    node.addresses.add(f"{port} {spec['ip']}/{prefix}")
    node.script, node.readback = linux_part(node, sealed(f"{name}/bootstrap.sh"))
    if node.router:
        node.frr = sealed(f"{name}/frr.conf")
        node.view = effective(node.frr.decode(errors="replace"))
        if not node.view["router bgp"]:
            raise Stop(f"{name}/frr.conf has no `router bgp` line")
    return node


def linux_part(node: Node, data: bytes) -> tuple[bytes, tuple[str, str]]:
    drift = f"{node.name}/bootstrap.sh has drifted from the shape this tool restores"
    tail, sysctl = (FRR_TAIL, SYSCTL["router"]) if node.router else ([], SYSCTL["host"])
    lines = data.decode(errors="replace").split("\n")
    end = len(lines) - 1 - len(tail)
    body = lines[2:end]
    if lines[:2] != HEAD or lines[-1] != "" or lines[end:-1] != tail or body.count(sysctl) != 1:
        raise Stop(f"{drift}: expected `{HEAD[1]}`, one `{sysctl}`" + (" and the four-line FRR start" if tail else ""))
    body.remove(sysctl)
    odd = [line for line in body if not LINUX.fullmatch(line)]
    if odd:
        raise Stop(f"{drift}: unexpected line {odd[0]!r}")
    planned = {f"{match[2]} {match[1]}" for match in map(ADDRESS.fullmatch, body) if match}
    if planned != node.addresses:
        raise Stop(f"{drift}: its addresses {sorted(planned)} differ from manifest.json {sorted(node.addresses)}")
    mtu = [f"ip link set dev {port} mtu {value}" for port, value in node.ports.items() if value != FRESH_MTU]
    key, value = sysctl.split()[-1].split("=")
    return "\n".join([*HEAD, *body, *mtu, ""]).encode(), ("/proc/sys/" + key.replace(".", "/"), value)


def kind(row: dict | None) -> str | None:
    return ((row or {}).get("linkinfo") or {}).get("info_kind")


def observe(eve: Eve, node: Node) -> tuple[dict[str, dict], set[str]]:
    links = {row.get("ifname"): row for row in json_list(eve.exec(node, "ip", "-d", "-j", "link", "show"), f"{node.name} ip link")}
    rows = json_list(eve.exec(node, "ip", "-j", "addr", "show"), f"{node.name} ip addr")
    addresses = {f"{row.get('ifname')} {info.get('local')}/{info.get('prefixlen')}" for row in rows for info in row.get("addr_info") or []}
    if {row.get("ifname") for row in rows} != set(links) or "lo 127.0.0.1/8" not in addresses:
        raise Stop(f"{node.name}: `ip -j addr show` does not list every interface with 127.0.0.1/8 on lo")
    return links, addresses - {"lo 127.0.0.1/8"}


def identity(row: dict, node: Node, tag: str, image: str) -> str:
    config, host, state = row.get("Config") or {}, row.get("HostConfig") or {}, row.get("State") or {}
    checks = {
        "a full container ID": CONTAINER.fullmatch(str(row.get("Id"))),
        "state running": state.get("Status") == "running" and state.get("Running") is True,
        f"hostname {node.name}": config.get("Hostname") == node.name,
        f"image {tag}": config.get("Image") == tag,
        f"the local {tag} image ID {image}": row.get("Image") == image,
        f"capabilities {CAPS} added": sorted(host.get("CapAdd") or []) == CAPS,
        **{f"{key} {value!r}": host.get(key) == value for key, value in ISOLATION.items()},
    }
    failed = [label for label, ok in checks.items() if not ok]
    if failed:
        raise Stop(f"{node.name} (EVE node {node.eve_id}) lacks: {'; '.join(failed)}")
    return row["Id"]


def containers(eve: Eve, plan: Plan, lab_id: str) -> None:
    prefix = f"{lab_id}-0-"
    wanted = {f"{prefix}{node.eve_id}": node for node in plan.nodes}
    listed = eve.docker("ps", "-a", "--no-trunc", "--filter", f"name={lab_id}", "--format", "{{.Names}}", what="listing the lab")
    found = {name for name in listed.split() if name.startswith(prefix)}
    if found != set(wanted):
        raise Stop(f"lab {lab_id} pod 0 has containers {sorted(found) or 'none'}, but the {plan.profile} plan needs exactly "
                   f"{sorted(wanted)}; check the lab ID and profile and start every node in EVE")
    tags = sorted({IMAGES["router" if node.router else "host"] for node in plan.nodes})
    images = {tag: row for row in json_list(eve.docker("image", "inspect", *tags, what="inspecting the images"), "docker image inspect")
              for tag in row.get("RepoTags") or []}
    if any(tag not in images or not IMAGE_ID.fullmatch(str(images[tag].get("Id"))) for tag in tags) \
            or (images[IMAGES["host"]].get("Config") or {}).get("Cmd") != HOST_CMD:
        raise Stop(f"the local images must be {' and '.join(tags)} with sha256 IDs, the host image with command {HOST_CMD}")
    rows = json_list(eve.docker("inspect", "--type", "container", *wanted, what="inspecting the lab containers"), "docker inspect")
    for row in rows:
        node = wanted.get(str(row.get("Name")).removeprefix("/"))
        if node is None or node.container:
            raise Stop(f"docker inspect returned an unexpected container {row.get('Name')!r}")
        tag = IMAGES["router" if node.router else "host"]
        node.container = identity(row, node, tag, images[tag].get("Id"))
    if any(not node.container for node in plan.nodes):
        raise Stop("docker inspect did not return every lab container")


def daemons(eve: Eve, node: Node) -> None:
    first = [line.split()[0] for line in eve.exec(node, "ps", "-e", "-o", "args").splitlines()[1:] if line.strip()]
    counts = {daemon: first.count(f"/usr/lib/frr/{daemon}") for daemon in DAEMONS}
    if set(counts.values()) != {1}:
        raise Stop(f"{node.name} runs FRR daemons {counts}, not exactly one of each; never start a second FRR")


def sections(text: str) -> dict[tuple[str, ...], list[str]]:
    tree: dict[tuple[str, ...], list[str]] = {}
    stack: list[tuple[int, str]] = []
    for raw in text.splitlines():
        line = " ".join(raw.split())
        if line in SKIP:
            continue
        depth = len(raw) - len(raw.lstrip())
        while stack and stack[-1][0] >= depth:
            stack.pop()
        tree.setdefault(tuple(header for _, header in stack), []).append(line)
        stack.append((depth, line))
    return tree


def prefix_lists(lines: list[str]) -> dict[str, list[str]]:
    rules = [match for line in lines if (match := PREFIX_LIST.fullmatch(line))]
    lists: dict[str, list[str]] = {}
    for rule in sorted(rules, key=lambda rule: int(rule[2] or 0)):
        lists.setdefault(rule[1], []).append(rule[3])
    return lists


def ipv4_policy(lines: list[str], peer: str) -> list[str]:
    defaults = {f"neighbor {peer} activate", f"neighbor {peer} soft-reconfiguration inbound"}
    return sorted(line for line in lines if line not in defaults)


def effective(text: str, peer: str | None = None) -> dict[str, list[str]]:
    tree = sections(text)
    top = tree.get((), [])
    view = {block.strip(): sorted(line for line in top if line.startswith(block)) for block in BLOCKS}
    view.update({f"ip prefix-list {name}": entries for name, entries in prefix_lists(top).items()})
    if peer:
        view["global"] = sorted(line for line in top if line.startswith(("frr defaults ", "hostname ", "log file ")))
        view["static routes"] = [line for body in tree.values() for line in body if line.startswith(STATIC)]
    for path, lines in tree.items():
        if not path or not path[0].startswith(BLOCKS):
            continue
        ipv4 = len(path) == 2 and path[1] == "address-family ipv4 unicast"
        view[" > ".join(path)] = ipv4_policy(lines, peer) if peer and ipv4 else sorted(lines)
    return view


def running(eve: Eve, node: Node, peer: str | None = None) -> dict[str, list[str]]:
    return effective(eve.exec(node, "vtysh", "-c", "show running-config"), peer)


def drift(node: Node, found: dict[str, list[str]]) -> str:
    problems = []
    for key in dict.fromkeys([*node.view, *found]):
        want, got = node.view.get(key, []), found.get(key, [])
        if want != got:
            missing, extra = [line for line in want if line not in got], [line for line in got if line not in want]
            if not missing and not extra:
                missing, extra = want, got
            problems.append(f"in `{key}` expected {missing or 'none'}, found {extra or 'none'}")
    more = f" and {len(problems) - SHOWN} more" if len(problems) > SHOWN else ""
    return f"{node.name} FRR does not match {node.name}/frr.conf: {'; '.join(problems[:SHOWN])}{more}" if problems else ""


def precheck(eve: Eve, plan: Plan, lab_id: str, mode: str) -> None:
    containers(eve, plan, lab_id)
    for node in plan.nodes:
        if eve.exec(node, "hostname").strip() != node.name:
            raise Stop(f"{node.name}: the container reports another hostname")
        links, addresses = observe(eve, node)
        added = {plan.bridge, plan.vxlan} & set(links)
        expected = FIXED | set(node.ports)
        if set(links) - added != expected or any(kind(links[name]) != "veth" for name in expected - {"lo"}):
            raise Stop(f"{node.name} (EVE node {node.eve_id}) has interfaces {sorted(links)}, but the {plan.profile} plan "
                       f"needs exactly {sorted(expected)} with veth ports; check the lab ID and profile")
        dirty = sorted(addresses) + [f"{name} exists" for name in sorted(added)]
        dirty += [f"{port} MTU {links[port].get('mtu')}" for port in node.ports if links[port].get("mtu") != FRESH_MTU]
        if dirty:
            raise Stop(f"{node.name} is not freshly started ({'; '.join(dirty)}); other nodes may be too, as this check stops "
                       "at the first. Restart each node restored since its last start, or in EVE stop and start every node of "
                       "this lab, and only this lab, which keeps its containers and saved FRR configuration; then rerun")
        path, value = node.readback
        if eve.exec(node, "cat", path).strip() != value:
            raise Stop(f"{node.name}: {path} must already read {value}, because this tool leaves out the plan's sysctl line")
        if not node.router:
            continue
        daemons(eve, node)
        config = running(eve, node)
        if mode == "full" and config["router bgp"]:
            raise Stop(f"{node.name} FRR already has `{config['router bgp'][0]}`, so this is not a fresh import; after a "
                       "stop/start use --mode linux")
        problem = drift(node, config) if mode == "linux" else ""
        if problem:
            raise Stop(f"{problem}; --mode linux needs the configuration that --mode full saved, and a freshly imported lab "
                       "needs --mode full")


def vtysh(eve: Eve, node: Node, *args: str) -> str:
    output = eve.exec(node, "vtysh", *args, both=True)
    errors = [line for line in output.splitlines() if VTYSH_ERROR.match(line)]
    if errors:
        raise Stop(f"{node.name}: `vtysh {' '.join(args)}` reported {errors[0]!r}")
    return output


def verify(eve: Eve, plan: Plan, node: Node) -> None:
    links, addresses = observe(eve, node)
    leaf = node.role == "leaf"
    expected = FIXED | set(node.ports) | ({plan.bridge, plan.vxlan} if leaf else set())
    problems = [f"interfaces {sorted(links)}"] if set(links) != expected else []
    problems += [f"addresses {sorted(addresses)}"] if addresses != node.addresses else []
    problems += [f"{port} MTU {links.get(port, {}).get('mtu')}" for port, mtu in node.ports.items()
                 if links.get(port, {}).get("mtu") != mtu]
    problems += [f"{port} down" for port in node.ports if "UP" not in (links.get(port, {}).get("flags") or [])]
    problems += [f"{port} MAC {links.get(port, {}).get('address')}" for port in node.ports
                 if node.mac and links.get(port, {}).get("address") != node.mac]
    if leaf:
        vxlan = links.get(plan.vxlan) or {}
        info = (vxlan.get("linkinfo") or {}).get("info_data") or {}
        if kind(vxlan) != "vxlan" or vxlan.get("master") != plan.bridge or info.get("local") != node.vtep \
                or vxlan.get("mtu") != plan.access_mtu or kind(links.get(plan.bridge)) != "bridge":
            problems.append(f"{plan.vxlan} is not the plan's VXLAN port in {plan.bridge}")
        problems += [f"{port} outside {plan.bridge}" for port in node.access if links.get(port, {}).get("master") != plan.bridge]
        vnis = json_list(eve.exec(node, "bridge", "-j", "vni", "show"), f"{node.name} bridge vni")
        if not any(row.get("ifname") == plan.vxlan and any(v.get("vni") == plan.vni for v in row.get("vnis") or []) for row in vnis):
            problems.append(f"VNI {plan.vni} missing on {plan.vxlan}")
    if problems:
        raise Stop(f"{node.name} does not match the plan after its Linux part: {'; '.join(problems)}")


def restore(directory: Path, lab_id: str, mode: str, check_only: bool, eve: Eve) -> None:
    plan = load(directory)
    print(f"plan {plan.profile}: {len(plan.nodes)} nodes, files match {RECORD}")
    precheck(eve, plan, lab_id, mode)
    print(f"checked lab {lab_id} pod 0: " + ", ".join(f"{node.eve_id} {node.name} {node.container[:12]}" for node in plan.nodes))
    if check_only:
        print(f"check only: ready for --mode {mode}; nothing was changed")
        return
    routers = [node for node in plan.nodes if node.router]
    if mode == "full":
        for node in routers:
            if eve.exec(node, "tee", STAGED, data=node.frr) != node.frr.decode(errors="replace"):
                raise Stop(f"{node.name}: {STAGED} does not hold the plan's frr.conf")
            vtysh(eve, node, "-C", "-f", STAGED)
        print(f"validated frr.conf with vtysh -C on {', '.join(node.name for node in routers)}")
    for node in plan.nodes:
        eve.changed.append(node.name)
        eve.exec(node, "sh", "-s", data=node.script)
        verify(eve, plan, node)
        print(f"linux {node.name}: addresses, MTU and ports match the plan")
    if mode == "full":
        for node in routers:
            eve.configured.append(node.name)
            vtysh(eve, node, "-f", STAGED)
            if "saved to /etc/frr/" not in vtysh(eve, node, "-c", "write memory"):
                raise Stop(f"{node.name}: `write memory` did not report a saved configuration")
            daemons(eve, node)
            problem = drift(node, running(eve, node))
            if problem:
                raise Stop(f"after vtysh -f, {problem}")
            print(f"frr {node.name}: applied, saved, one daemon each")
    print(f"restore --mode {mode} of lab {lab_id} ({plan.profile}) done; this checked node state only, not sessions or traffic")


def main(argv: list[str] | None = None, run=call) -> int:
    parser = argparse.ArgumentParser(prog="restore.py", description=f"Restore the {LAB} EVE plan in the current directory onto "
                                     "the running nodes of one EVE lab in pod 0.")
    parser.add_argument("--lab-id", required=True, help="the EVE lab UUID, lowercase, exactly as EVE shows it")
    parser.add_argument("--mode", required=True, choices=("full", "linux"),
                        help="full right after an import, linux after a stop/start of a lab restored with full")
    parser.add_argument("--check", action="store_true", help="run only the read-only checks")
    args = parser.parse_args(argv)
    try:
        canonical = str(uuid.UUID(args.lab_id))
    except ValueError:
        canonical = None
    if canonical != args.lab_id:
        parser.error(f"--lab-id {args.lab_id!r} is not a lowercase 8-4-4-4-12 UUID")
    eve = Eve(run)
    try:
        restore(Path.cwd(), args.lab_id, args.mode, args.check, eve)
    except Stop as error:
        print(f"restore.py: {error}", file=sys.stderr)
        print(f"restore.py: {eve.recovery()}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("restore.py: interrupted; a command already sent to a node may still finish inside it.", file=sys.stderr)
        print(f"restore.py: {eve.recovery()}", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
