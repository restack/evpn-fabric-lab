from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import importlib
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import time
import traceback
from collections.abc import Callable
from contextlib import contextmanager, nullcontext
from pathlib import Path

import yaml

from scripts import preflight
from scripts.runtime import ARTIFACTS, LABS, ROOT, SCENARIOS, Interrupted, Run, check_lab, check_run_id, docker, tail, topology_name

BUILD = ROOT / "build"
ACTIVE = ("deploying", "up", "failed")
EVE_LAB, EVE_CLEAN = "03-evpn-l2", ("detached", "aborted")
LIFECYCLE_FILES = {".lock", "run.json", "results.json", "preflight.json", "deploy.log", "destroy.log"}
CHECK_TYPES = {"id": str, "passed": bool, "node": str, "evidence": str}
DEPLOY_TIMEOUT = 600
DESTROY_TIMEOUT = 300

KERNEL_STATE = (
    ("ip-link.json", ("ip", "-d", "-j", "link", "show")),
    ("ip-addr.json", ("ip", "-j", "addr", "show")),
    ("ip-route.json", ("ip", "-j", "route", "show", "table", "all")),
    ("ip-nexthop.json", ("ip", "-j", "nexthop", "show")),
    ("ip-neigh.json", ("ip", "-j", "neigh", "show")),
    ("bridge-fdb.json", ("bridge", "-j", "fdb", "show")),
    ("bridge-vlan.json", ("bridge", "-j", "vlan", "show")),
    ("sysctl.txt", ("sysctl", "net.ipv4.ip_forward", "net.ipv4.fib_multipath_hash_policy")),
)
FRR_STATE = (
    ("frr-version.txt", "show version"),
    ("frr-daemons.txt", "show daemons"),
    ("frr-running-config.txt", "show running-config"),
    ("frr-bgp-summary.json", "show bgp vrf all summary json"),
    ("frr-bgp-ipv4.json", "show bgp ipv4 unicast json"),
    ("frr-route.json", "show ip route json"),
)
BGP_EVPN = (
    ("frr-evpn-summary.json", "show bgp l2vpn evpn summary json"),
    ("frr-evpn-routes.json", "show bgp l2vpn evpn route detail json"),
)
OVERLAY_STATE = {
    "none": (),
    "static": BGP_EVPN,
    "ibgp": BGP_EVPN + (
        ("frr-evpn-vni.json", "show evpn vni detail json"),
        ("frr-evpn-mac.json", "show evpn mac vni all json"),
    ),
}
TENANT_KERNEL = (
    ("ip-rule.json", ("ip", "-j", "rule", "show")),
    ("bridge-vni.json", ("bridge", "-j", "vni", "show")),
    ("bridge-vlan-tunnel.json", ("bridge", "-j", "vlan", "tunnelshow")),
)
TENANT_FRR = (
    ("frr-vrf-vni.json", "show vrf vni json"),
    ("frr-bgp-evpn-vni.json", "show bgp l2vpn evpn vni json"),
    ("frr-evpn-rmac.json", "show evpn rmac vni all json"),
)
PEER_ROUTES = {"accepted": "routes", "received": "received-routes", "advertised": "advertised-routes"}
ARP_EXCHANGES = {
    "arp.first-exchange": ("the first ARP", ""),
    "arp.svi-exchange": ("ARP", " with the temporary SVIs up"),
    "arp.suppressed-exchange": ("ARP", " with ARP suppression on"),
}
ROUTE_KINDS = {
    "overlay.type2-paths": "MAC-only Type 2", "svi.macip-paths": "MAC/IP Type 2", "overlay.type3-paths": "IMET Type 3",
    "irb.type2-macip": "MAC/IP Type 2", "irb.type5-paths": "IP prefix Type 5", "tenants.type2": "Type 2",
}
CONVERGENCE_CONTROLS = {
    "active-uplink-down": "C to local gateway", "spine-down": "C to local gateway", "overlay-peer-down": "C to local gateway",
    "silent-link": "C to local gateway", "bfd-link": "C to local gateway",
    "vtep-down": "A to approved CE", "l3rt-mismatch": "C to D", "mtu-too-small": "small A to B",
    "vni-mismatch": "A to B", "mac-move": "A to B", "type5-withdraw": "A to B",
}
CONTROL_FLOWS = {
    "vtep-withdraw": "router ID control probes", "type5-withdraw": "internal host control probes",
    "tenant-import-withdraw": "other tenant C to D control probes",
}


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ-") + secrets.token_hex(2)


def new_run_id() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%y%m%d") + secrets.token_hex(3)


def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default


def write_json(path: Path, data) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True, default=repr) + "\n")
    os.replace(tmp, path)


def record(path: Path, state: str, detail: str | None = None, **fields) -> None:
    data = read_json(path / "run.json", {})
    data.update(fields, state=state)
    data.setdefault("history", []).append({"at": now(), "state": state, "detail": detail})
    write_json(path / "run.json", data)


def sha256(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def input_files(path: Path) -> dict[str, str | None]:
    files = (p for p in sorted(path.rglob("*")) if p.is_file())
    return {p.relative_to(path).as_posix(): sha256(p) for p in files if p.relative_to(path).as_posix() not in LIFECYCLE_FILES}


def digest(files: dict[str, str | None]) -> str:
    return hashlib.sha256("".join(f"{h}  {name}\n" for name, h in sorted(files.items())).encode()).hexdigest()


@contextmanager
def locked(path: Path):
    with open(path / ".lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError(f"another lifecycle command is running on {path}") from None
        yield


def resolve(lab: str, run_id: str | None, artifacts: Path) -> Path | None:
    if run_id:
        path = artifacts / lab / check_run_id(run_id)
        if not (path / "run.json").is_file():
            raise RuntimeError(f"no run {run_id!r} of {lab} in {artifacts / lab}")
        return path
    active = sorted(p.parent for p in (artifacts / lab).glob("*/run.json") if read_json(p, {}).get("state") in ACTIVE)
    if len(active) > 1:
        raise RuntimeError(f"{lab} has several active runs ({', '.join(p.name for p in active)}); set RUN_ID")
    return active[0] if active else None


def open_run(path: Path, lab: str) -> Run:
    run = Run(path)
    if (run.lab, run.run_id) != (lab, path.name):
        raise RuntimeError(f"{run.path / 'manifest.json'} describes {run.lab}/{run.run_id}, not {lab}/{path.name}")
    return run


def check_topology(path: Path, name: str) -> dict:
    topo = yaml.safe_load(path.read_text()) or {}
    body = topo.get("topology") or {}
    nodes, defaults = body.get("nodes") or {}, body.get("defaults") or {}
    groups, kinds = body.get("groups") or {}, body.get("kinds") or {}
    mgmt = topo.get("mgmt") or {}
    problems = []
    if topo.get("name") != name:
        problems.append(f"name is {topo.get('name')!r}, expected {name!r}")
    if mgmt.get("network", f"{name}-mgmt") != f"{name}-mgmt":
        problems.append(f"mgmt.network {mgmt['network']!r} is not {name}-mgmt")
    if mgmt.get("skip-when-unused") is not True:
        problems.append("mgmt.skip-when-unused is not true")
    for node, spec in nodes.items():
        spec = spec or {}
        layers = (spec, groups.get(spec.get("group")), kinds.get(spec.get("kind", defaults.get("kind"))), defaults)
        mode = next((layer["network-mode"] for layer in layers if layer and "network-mode" in layer), None)
        if mode != "none":
            problems.append(f"node {node} uses network-mode {mode!r}, expected 'none'")
    for link in body.get("links") or []:
        ends = link.get("endpoints") or []
        owners = [end.split(":", 1)[0] if isinstance(end, str) else (end or {}).get("node") for end in ends]
        if link.get("type", "veth") != "veth" or len(owners) != 2 or any(owner not in nodes for owner in owners):
            problems.append(f"link {ends} is not a veth between two lab nodes")
    if problems:
        raise RuntimeError(f"{path} is unsafe to deploy: " + "; ".join(problems))
    return topo


def check_identity(run: Run) -> None:
    recorded = read_json(run.path / "run.json", {}).get("inputs", {})
    changed = [name for name in ("topology.clab.yml", "manifest.json") if not recorded.get(name) or sha256(run.path / name) != recorded[name]]
    if changed:
        raise RuntimeError(f"{', '.join(changed)} in {run.path} changed since make up or were never recorded; refusing to modify {run.name}")
    check_topology(run.topology, run.name)


def network_exists(name: str) -> bool:
    return docker("network", "inspect", name, timeout=30).returncode == 0


def carrying(name: str) -> list[dict]:
    ids: set[str] = set()
    for selector in (f"label=containerlab={name}", f"name=clab-{name}-"):
        proc = docker("ps", "-aq", "--no-trunc", "--filter", selector, timeout=60)
        if proc.returncode:
            raise RuntimeError(f"docker ps --filter {selector} exited {proc.returncode}: {tail(proc.stderr)}")
        ids.update(proc.stdout.split())
    if not ids:
        return []
    proc = docker("inspect", *sorted(ids), timeout=60)
    try:
        containers = json.loads(proc.stdout)
    except json.JSONDecodeError:
        containers = []
    # A container removed between ps and inspect is left out and reported as "no such object: <id>".
    errors = proc.stderr.lower().splitlines()
    unexplained = [i for i in sorted(ids - {c.get("Id") for c in containers}) if not any("no such" in e and i in e for e in errors)]
    if unexplained:
        raise RuntimeError(
            f"docker inspect exited {proc.returncode} without describing listed containers "
            f"{', '.join(i[:12] for i in unexplained)}: {tail(proc.stderr) or 'no output'}"
        )
    prefix = f"clab-{name}-"
    return [
        c for c in containers
        if (c.get("Config", {}).get("Labels") or {}).get("containerlab") == name or c.get("Name", "").lstrip("/").startswith(prefix)
    ]


def survey(run: Run) -> tuple[dict[str, dict], list[str]]:
    owned, foreign = {}, []
    for c in carrying(run.name):
        name = c.get("Name", "").lstrip("/")
        labels = c.get("Config", {}).get("Labels") or {}
        node, topo = labels.get("clab-node-name", ""), labels.get("clab-topo-file")
        if (
            labels.get("containerlab") == run.name
            and node in run.manifest["nodes"]
            and name == run.container(node)
            and topo
            and Path(topo).resolve() == run.topology
        ):
            owned[node] = c
        else:
            foreign.append(f"{name} (containerlab={labels.get('containerlab')!r}, clab-topo-file={topo!r})")
    return owned, foreign


def owned_by(run: Run) -> dict[str, dict]:
    owned, foreign = survey(run)
    if foreign:
        raise RuntimeError(
            f"refusing to act on {run.name}: containers carry its name but were not deployed from "
            f"{run.topology}: {', '.join(foreign)}"
        )
    return owned


def require_running(run: Run) -> None:
    owned = owned_by(run)
    down = [node for node in run.manifest["nodes"] if not owned.get(node, {}).get("State", {}).get("Running")]
    if down:
        raise RuntimeError(f"{run.name} is not fully running (missing or stopped: {', '.join(down)}); see make collect or make down")


def eve_attached(path: Path) -> bool:
    state = read_json(path / "eve" / "state.json", {"state": "detached"})
    return not isinstance(state, dict) or state.get("state") not in EVE_CLEAN


def require_detached(run: Run) -> None:
    if eve_attached(run.path):
        raise RuntimeError(
            f"{run.name} has an EVE attachment that is not detached; run make eve-detach LAB={run.lab} RUN_ID={run.run_id} "
            "first, or recover with make collect and make down"
        )


def unready(run: Run) -> list[str]:
    try:
        owned = owned_by(run)
    except RuntimeError as exc:
        return [str(exc)]
    wanted = {node: set() for node in run.manifest["nodes"]}
    for link in run.manifest.get("links", []):
        wanted[link["a"]].add(link["a_if"])
        wanted[link["b"]].add(link["b_if"])
    problems = []
    for node, ifnames in wanted.items():
        state = owned.get(node, {}).get("State")
        if not state:
            problems.append(f"{node}: container {run.container(node)} does not exist")
            continue
        if not state.get("Running"):
            problems.append(f"{node}: container is {state.get('Status')}")
            continue
        try:
            links = {link["ifname"]: link.get("operstate") for link in json.loads(run.exec(node, "ip", "-j", "link", "show"))}
            problems += [f"{node}: {name} is {links.get(name, 'missing')}" for name in sorted(ifnames) if links.get(name) != "UP"]
            if run.manifest["nodes"][node].get("role") != "host":
                daemons = run.exec(node, "vtysh", "-c", "show daemons").split()
                problems += [f"{node}: FRR {daemon} is not running" for daemon in ("zebra", "bgpd") if daemon not in daemons]
        except (RuntimeError, ValueError) as exc:
            problems.append(str(exc))
    return problems


def wait_ready(run: Run, timeout: float) -> list[str]:
    deadline = time.monotonic() + timeout
    while True:
        problems = unready(run)
        remaining = deadline - time.monotonic()
        if not problems or remaining <= 0:
            return problems
        time.sleep(min(2.0, remaining))


def containerlab(log: Path, *argv: str, timeout: float) -> int:
    with log.open("a") as out:
        out.write(f"\n# {now()}\n$ containerlab {shlex.join(argv)}\n")
        out.flush()
        try:
            return subprocess.run(
                ["containerlab", *argv], stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=timeout, check=False
            ).returncode
        except FileNotFoundError:
            out.write("containerlab not found on PATH\n")
            return 127
        except subprocess.TimeoutExpired:
            out.write(f"timed out after {timeout}s\n")
            return 124


def vni_state(vni: int) -> tuple[tuple[str, str], ...]:
    return (
        (f"frr-bgp-vni-{vni}.json", f"show bgp vni {vni} json"),
        (f"frr-bgp-evpn-vni-{vni}.json", f"show bgp l2vpn evpn vni {vni} json"),
        (f"frr-evpn-vni-{vni}.json", f"show evpn vni {vni} json"),
    )


def irb_state(manifest: dict, node: str) -> list[tuple[str, tuple[str, ...]]]:
    irb, role = manifest["irb"], manifest["nodes"][node].get("role")
    vrf, l3vni, external = irb["vrf"], irb["l3vni"], irb["external"] or {}
    links = manifest["links"]
    if "eve_ce" in manifest:
        links = [*links, manifest["eve_ce"]["link"]]
    def routes(table: str, command: str, peer: str, kinds: tuple[str, ...]) -> list[tuple[str, str]]:
        [ip] = [link[f"{y}_ip"] for link in links for x, y in (("a", "b"), ("b", "a")) if (link[x], link[y]) == (node, peer)]
        return [(f"{table}-{peer}-{kind}.json", f"{command} neighbors {ip} {PEER_ROUTES[kind]} json") for kind in kinds]

    kernel, shows = [], []
    if role == "ce":
        shows = routes("frr-bgp-ipv4", "show bgp ipv4 unicast", external["border"], ("accepted", "advertised"))
    elif role == "leaf":
        kernel = [
            *TENANT_KERNEL,
            (f"ip-route-vrf-{vrf}.json", ("ip", "-j", "route", "show", "vrf", vrf)),
            (f"ip-neigh-vrf-{vrf}.json", ("ip", "-j", "neigh", "show", "vrf", vrf)),
        ]
        vnis = [l3vni, *([irb["access"][node]["vni"]] if node in irb["access"] else [])]
        shows = [
            *TENANT_FRR,
            (f"frr-bgp-vrf-{vrf}-ipv4.json", f"show bgp vrf {vrf} ipv4 unicast json"),
            (f"frr-route-vrf-{vrf}.json", f"show ip route vrf {vrf} json"),
            *[(f"frr-evpn-vni-{vni}.json", f"show evpn vni {vni} json") for vni in vnis],
        ]
        if node == external.get("border"):
            shows += routes(f"frr-bgp-vrf-{vrf}-ipv4", f"show bgp vrf {vrf} ipv4 unicast", external["ce"], tuple(PEER_ROUTES))
    return kernel + [(file, ("vtysh", "-c", command)) for file, command in shows]


def tenants_state(manifest: dict, node: str) -> list[tuple[str, tuple[str, ...]]]:
    if manifest["nodes"][node].get("role") != "leaf":
        return []
    tenancy = manifest["tenancy"]
    kernel, shows = list(TENANT_KERNEL), list(TENANT_FRR)
    vnis = set()
    for tenant in tenancy["tenants"]:
        vrf, access = tenant["vrf"], tenant["access"]
        kernel += [
            (f"ip-route-vrf-{vrf}.json", ("ip", "-j", "route", "show", "vrf", vrf)),
            (f"ip-neigh-vrf-{vrf}.json", ("ip", "-j", "neigh", "show", "vrf", vrf)),
        ]
        shows += [
            (f"frr-bgp-vrf-{vrf}-ipv4.json", f"show bgp vrf {vrf} ipv4 unicast json"),
            (f"frr-route-vrf-{vrf}.json", f"show ip route vrf {vrf} json"),
        ]
        vnis.add(tenant["l3vni"])
        if node in access:
            vnis.add(access[node]["vni"])
        if tenancy["case"] == "routed":
            for peer, segment in access.items():
                if peer != node:
                    ip = manifest["nodes"][segment["host"]]["ip"]
                    shows.append((f"frr-bgp-vrf-{vrf}-ipv4-{ip}-32.json",
                                  f"show bgp vrf {vrf} ipv4 unicast {ip}/32 json"))
    shows += [command for vni in sorted(vnis) for command in vni_state(vni)]
    return kernel + [(file, ("vtysh", "-c", command)) for file, command in shows]


def convergence_state(manifest: dict, node: str) -> list[tuple[str, tuple[str, ...]]]:
    external = manifest["irb"]["external"]
    if node in (external["border"], external["ce"]):
        commands = irb_state(manifest, node)
    else:
        commands = tenants_state(manifest, node)
    if manifest["nodes"][node]["role"] == "leaf":
        vni = manifest["convergence"]["vni"]
        shows = (*vni_state(vni), (f"frr-evpn-mac-{vni}.json", f"show evpn mac vni {vni} json"))
        commands += [(file, ("vtysh", "-c", command)) for file, command in shows]
    return commands


def kubernetes_state(manifest: dict, node: str) -> list[tuple[str, tuple[str, ...]]]:
    irb = manifest["irb"]
    if node in (irb["external"]["border"], irb["external"]["ce"]):
        return irb_state(manifest, node)
    commands = tenants_state(manifest, node)
    if node in irb["access"]:
        peer = manifest["nodes"][irb["access"][node]["host"]]["ip"]
        neighbor = f"show bgp vrf {irb['vrf']} ipv4 unicast neighbors {peer}"
        for kind, command in PEER_ROUTES.items():
            commands.append((f"worker-{kind}.json", ("vtysh", "-c", f"{neighbor} {command} json")))
    return commands


def multihoming_state(manifest: dict, node: str) -> list[tuple[str, tuple[str, ...]]]:
    mh, evpn = manifest["multihoming"], manifest["evpn"]
    role = manifest["nodes"][node]["role"]
    commands = []
    if node == "hosta" or node in mh["attachments"]:
        commands.append(("bonding.txt", ("cat", f"/proc/net/bonding/{mh['bond']}")))
    if role != "host":
        commands.append(("frr.log", ("cat", "/tmp/frr.log")))
        if "queue_hold_ms" in mh:
            commands.append(("work-queues.txt", ("vtysh", "-c", "show work-queues")))
    if role == "leaf":
        shows = (
            *vni_state(evpn["vni"]),
            ("frr-evpn-es.json", "show evpn es detail json"),
            ("frr-bgp-evpn-es.json", "show bgp l2vpn evpn es detail json"),
        )
        commands += [(file, ("vtysh", "-c", command)) for file, command in shows]
        commands += [
            ("bridge-link.json", ("bridge", "-j", "-d", "link", "show")),
            ("bridge-fdb-detail.json", ("bridge", "-j", "-d", "fdb", "show")),
            ("bridge-vlan-tunnel.json", ("bridge", "-j", "vlan", "tunnelshow")),
            ("bridge-vni.json", ("bridge", "-j", "vni", "show")),
        ]
        if mh["dataplane"] == "linux-assist":
            commands.append(("mh-sync.log", ("cat", "/tmp/mh-sync.log")))
        else:
            commands.append(("zebra-dplane.txt", ("vtysh", "-c", "show zebra dplane")))
        if node in mh["attachments"]:
            commands.append(("tc-ingress.json", ("tc", "-s", "-j", "filter", "show", "dev", evpn["vxlan"], "ingress")))
            if mh["dataplane"] == "native":
                commands.append(("tc-egress.json", ("tc", "-s", "-j", "filter", "show", "dev", mh["bond"], "egress")))
    return commands


def optional_diagnostics(manifest: dict, node: str) -> dict[str, tuple[str, ...]]:
    commands = {}
    if node == "leaf1" or manifest["nodes"][node]["role"] == "spine":
        commands["frr-bfd-peers.json"] = ("vtysh", "-c", "show bfd peers json")
    for link in manifest["links"]:
        if link["b"] not in ("leaf1", "leaf2") or node not in (link["a"], link["b"]):
            continue
        dev = link["a_if"] if node == link["a"] else link["b_if"]
        commands[f"tc-{dev}-qdisc.json"] = ("tc", "-j", "qdisc", "show", "dev", dev)
        for direction in ("ingress", "egress"):
            commands[f"tc-{dev}-{direction}.json"] = ("tc", "-s", "-j", "filter", "show", "dev", dev, direction)
    return commands


def snapshot(run: Run, dest: Path, owned: dict[str, dict]) -> list[dict]:
    frr = FRR_STATE + OVERLAY_STATE[run.manifest.get("overlay", "none")]
    leaf = frr + vni_state(run.manifest["vni"]) if LABS[run.lab].svi else frr
    shows = {"host": (), "leaf": leaf, "ce": FRR_STATE}
    index = []
    for node, spec in run.manifest["nodes"].items():
        container = owned.get(node)
        if container is None:
            index.append({"node": node, "file": None, "argv": None, "returncode": None, "error": "container missing"})
            continue
        (dest / node).mkdir(parents=True, exist_ok=True)
        commands = [("docker-logs.txt", None)]
        optional = {}
        if container["State"].get("Running"):
            commands += list(KERNEL_STATE)
            commands += [(file, ("vtysh", "-c", command)) for file, command in shows.get(spec.get("role"), frr)]
            if LABS[run.lab].convergence:
                commands += convergence_state(run.manifest, node)
                optional = optional_diagnostics(run.manifest, node)
                commands += optional.items()
            elif LABS[run.lab].case:
                commands += irb_state(run.manifest, node)
            elif LABS[run.lab].kubernetes:
                commands += kubernetes_state(run.manifest, node)
            elif LABS[run.lab].tenant_case:
                commands += tenants_state(run.manifest, node)
            elif LABS[run.lab].multihoming:
                commands += multihoming_state(run.manifest, node)
        for file, argv in commands:
            args = ("logs", "--tail", "200", run.container(node)) if argv is None else ("exec", run.container(node), *argv)
            try:
                proc = docker(*args, timeout=30)
                code, text = proc.returncode, proc.stdout + (proc.stderr if proc.returncode or argv is None else "")
            except RuntimeError as exc:
                code, text = None, f"{exc}\n"
            (dest / node / file).write_text(text)
            index.append({"node": node, "file": f"{node}/{file}", "argv": ["docker", *args], "returncode": code})
            if file in optional:
                index[-1]["optional"] = True
    write_json(dest / "containers.json", {
        node: {"name": c.get("Name"), "image": c.get("Image"), "state": c.get("State"), "labels": c["Config"].get("Labels")}
        for node, c in owned.items()
    })
    write_json(dest / "index.json", index)
    return index


def diagnose(run: Run, reason: str, problems: list[str]) -> Path:
    dest = run.path / "diagnostics" / f"{stamp()}-{reason}"
    dest.mkdir(parents=True)
    write_json(dest / "problems.json", {"reason": reason, "problems": problems, "at": now()})
    try:
        snapshot(run, dest, survey(run)[0])
    except RuntimeError as exc:
        (dest / "error.txt").write_text(f"{exc}\n")
    return dest


def up(lab: str, run_id: str | None, artifacts: Path, ready_timeout: float, *,
       on_created: Callable[[Path], None] | None = None, eve_ce: bool = False) -> Run:
    run_id = run_id or new_run_id()
    name = topology_name(lab, run_id)
    report = preflight.run(lab, require_images=True)
    if not report["passed"]:
        failed = [f"{c['id']} (expected {c['expected']}, observed {c['observed']})" for c in report["checks"] if c["required"] and not c["passed"]]
        raise RuntimeError("preflight failed: " + "; ".join(failed))
    taken = [c.get("Name", "").lstrip("/") for c in carrying(name)]
    if taken:
        raise RuntimeError(f"Docker already has containers for {name} ({', '.join(taken)}); choose another RUN_ID")
    if LABS[lab].kubernetes:
        from scripts import kube

        kube.ensure_free(name)
    path = artifacts / lab / run_id
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.mkdir()
    except FileExistsError:
        raise RuntimeError(f"run {run_id} of {lab} already exists at {path}; choose another RUN_ID") from None
    if on_created is not None:
        on_created(path)
    with locked(path):
        write_json(path / "preflight.json", report)
        record(path, "rendering", lab=lab, run_id=run_id, name=name, created_at=now())
        try:
            render = importlib.import_module("scripts.render").render
            if eve_ce:
                render(lab, run_id, path, eve_ce=True)
            else:
                render(lab, run_id, path)
            run = open_run(path, lab)
            topo = check_topology(run.topology, name)
            if set(topo["topology"]["nodes"]) != set(run.manifest["nodes"]):
                raise RuntimeError("topology nodes differ from manifest nodes")
        except Exception as exc:
            record(path, "down", detail=f"render rejected: {exc}")
            raise RuntimeError(f"render of {lab} run {run_id} failed, nothing deployed: {exc}") from exc
        inputs = input_files(path)
        record(path, "deploying", topology=str(run.topology), inputs=inputs, input_hash=digest(inputs))
        print(f"deploying {name} from {run.topology} (log {path / 'deploy.log'})", flush=True)
        code = containerlab(path / "deploy.log", "deploy", "--skip-labdir-acl", "--topo", str(run.topology), timeout=DEPLOY_TIMEOUT)
        problems = [f"containerlab deploy exited {code}:\n{tail((path / 'deploy.log').read_text())}"] if code else wait_ready(run, ready_timeout)
        if not problems and LABS[lab].kubernetes:
            try:
                kube.up(run)
            except (OSError, ValueError, RuntimeError) as exc:
                problems.append(f"kind setup failed: {exc}")
        if problems:
            where = diagnose(run, "up", problems)
            record(path, "failed", detail="; ".join(problems))
            raise RuntimeError(
                f"{name} is not ready:\n  " + "\n  ".join(problems)
                + f"\ndiagnostics: {where}\nclean up with: make down LAB={lab} RUN_ID={run_id}"
            )
        record(path, "up", ready_at=now())
    return run


def down(lab: str, run_id: str | None, artifacts: Path) -> str:
    path = resolve(lab, run_id, artifacts)
    if path is None:
        return f"{lab} has no active run; nothing to remove"
    with locked(path):
        attached = lab == EVE_LAB and eve_attached(path)
        if read_json(path / "run.json", {}).get("state") == "down" and not attached:
            return f"{lab} run {path.name} is already down; evidence kept in {path}"
        if not (path / "manifest.json").is_file():
            if attached:
                raise RuntimeError(f"{path} has an open EVE attachment. Please restore the manifest before cleanup")
            leftovers = [c.get("Name", "").lstrip("/") for c in carrying(topology_name(lab, path.name))]
            if leftovers:
                raise RuntimeError(
                    f"{path / 'manifest.json'} is missing, so nothing proves {', '.join(leftovers)} belong to this run; "
                    "restore the manifest or remove them yourself"
                )
            record(path, "down", detail="no manifest, and no container carries the run's name")
            return f"{lab} run {path.name} has no manifest and nothing in Docker carries its name"
        run = open_run(path, lab)
        owned = owned_by(run)
        if owned or attached or LABS[lab].kubernetes or "eve_ce" in run.manifest:
            check_identity(run)
        if "eve_ce" in run.manifest:
            from scripts import eve_ce

            eve_ce.disconnect(run, owned)
        if LABS[lab].kubernetes:
            from scripts import kube

            kube.down(run)
        teardown = nullcontext()
        if attached:
            from scripts import eve

            teardown = eve.teardown(run)
        with teardown:
            if owned:
                code = containerlab(
                    path / "destroy.log", "destroy", "--cleanup", "--keep-mgmt-net", "--topo", str(run.topology), timeout=DESTROY_TIMEOUT
                )
                try:
                    remaining, foreign = survey(run)
                    left = ", ".join([run.container(node) for node in remaining] + foreign)
                except RuntimeError as exc:
                    left = f"unknown, {exc}"
                if code or left:
                    record(path, "failed", detail=f"destroy exited {code}; remaining: {left or 'none'}")
                    raise RuntimeError(f"containerlab destroy exited {code}; still present: {left or 'nothing'}; see {path / 'destroy.log'}")
        record(path, "down", detail=f"removed {len(owned)} containers")
        network = f"{run.name}-mgmt"
        note = f"; Docker network {network} exists and was left alone" if network_exists(network) else ""
    return f"{run.name} is down; evidence kept in {path}{note}"


def well_formed(check) -> bool:
    return (
        isinstance(check, dict)
        and {"expected", "observed"} <= check.keys()
        and all(isinstance(check.get(key), kind) for key, kind in CHECK_TYPES.items())
    )


def echo_legs(echoes: dict) -> str | None:
    if not all(isinstance(seen, dict) and isinstance(seen.get("request"), list) and isinstance(seen.get("reply"), list)
               for seen in echoes.values()):
        return None
    return ", ".join(f"{dev} {len(seen['request'])}/{len(seen['reply'])}" for dev, seen in echoes.items())


def matched(echoes: dict) -> int | None:
    if echo_legs(echoes) is None:
        return None
    return sum(len(seen["request"]) + len(seen["reply"]) for seen in echoes.values())


def request_hops(flow: object) -> list[tuple[str, str, str, int]]:
    hops = flow.get("hops") if isinstance(flow, dict) else None
    rows = []
    for name, legs in hops.items() if isinstance(hops, dict) else ():
        match legs:
            case {"request": {"inner_src_mac": str(src), "inner_dst_mac": str(dst), "inner_ttl": int(ttl)}}:
                rows.append((name, src, dst, ttl))
            case _:
                return []
    return sorted(rows, key=lambda row: (-row[3], row[0]))


def carried(rows: list[tuple[str, str, str, int]]) -> str:
    groups: dict[tuple[str, str, int], list[str]] = {}
    for name, *hop in rows:
        groups.setdefault(tuple(hop), []).append(name)
    return "; ".join(f"{src} -> {dst} TTL {ttl} at {', '.join(names)}" for (src, dst, ttl), names in groups.items())


def resolved(flows: dict, resolution: dict) -> list[str]:
    parts = []
    for name in sorted(flows):
        match flows[name]:
            case {"host": str(host), "hops": {**hops}} if len(hops) == 1:
                [(tap, legs)] = hops.items()
            case _:
                return []
        match legs, resolution.get(host):
            case {"request": {"inner_dst": str(gateway)}}, {"replies": [[str(mac), str()]]}:
                parts.append(f"{host} ({gateway} at {mac} on {tap})")
            case _:
                return []
    return parts


def stretched_line(flows: dict, seen: dict, vni: int) -> str | None:
    if flows.keys() != seen.keys():
        return None
    answered, blocked = [], []
    for name in sorted(flows):
        match flows[name], seen[name]:
            case {"host": str(host)}, {"ping": {"transmitted": int(sent), "received": int(got)}} if sent > 0:
                line = f"{host} ({name}) received {got}/{sent} replies"
                if got == sent:
                    answered.append(f"{line} on VNI {vni}")
                elif got == 0:
                    blocked.append(line)
    if len(seen) == 3 and len(answered) == 1 and len(blocked) == 2:
        return ". ".join(answered + blocked)
    return None


def external_line(node: str, flows: dict, seen: dict, vni: int, taps: dict) -> str | None:
    answered, blocked = [], []
    for name in sorted(seen):
        match seen[name]:
            case {"ping": {"transmitted": int(sent), "received": 0}, "errors": int(errors), "echoes": {**echoes}} if (
                others := sorted(taps.keys() - echoes.keys())
            ):
                blocked.append(f"The ping from {name} got 0/{sent} replies and {errors} ICMP errors, "
                               f"and no packet to or from that address reached {', '.join(others)}")
            case {"ping": {"transmitted": int(sent), "received": int(got)}, "echoes": {**echoes}} if (
                sent == got and (count := matched(echoes))
            ):
                path = ", ".join(row[0] for row in request_hops(flows.get(name))) or ", ".join(sorted(echoes))
                answered.append(f"{node} matched {count} echo packets for the ping from {name} at {path} (VNI {vni} on the uplinks)")
    return f"{answered[0]}. {blocked[0]}" if len(seen) == 2 and len(answered) == len(blocked) == 1 else None


def route_line(node: str, check_id: str, prefix: str, rd: str, paths: list) -> str | None:
    if not paths or not all(
        isinstance(path, dict) and isinstance(path.get("rts"), list) and path["rts"] and isinstance(path.get("rmacs", []), list)
        and all(isinstance(value, str) for value in (path.get("nexthop"), path.get("peer"), *path["rts"], *path.get("rmacs", [])))
        for path in paths
    ):
        return None
    rts = sorted({rt for path in paths for rt in path["rts"]})
    rmacs = sorted({rmac for path in paths for rmac in path.get("rmacs", [])})
    vteps = ", ".join(sorted({path["nexthop"] for path in paths}))
    peers = ", ".join(path["peer"] for path in paths)
    rmac = f", router MAC {', '.join(rmacs)}" if rmacs else ""
    return (
        f"{node} received {ROUTE_KINDS[check_id]} route {prefix} with RD {rd}, RT{'s' if len(rts) > 1 else ''} {', '.join(rts)}"
        f"{rmac} and VTEP {vteps}, reflected by {peers}"
    )


def tenants_gateway_line(node: str, resolution: dict) -> str | None:
    parts = []
    for host, frames in resolution.items():
        match frames:
            case [{"kind": "arp-request", "src": str(src), "dst": str(dst)},
                  {"kind": "arp-reply", "src": str(gateway), "dst": str(receiver), "src_mac": str(mac)}] if (
                gateway == dst and receiver == src
            ):
                parts.append(f"{host} ({gateway} at {mac})")
            case _:
                return None
    return f"{node} captured gateway ARP replies for {', '.join(parts)}" if parts else None


def tenants_bgp_line(node: str, tenants: dict) -> str | None:
    parts, empty = [], []
    for vrf, table in tenants.items():
        match table:
            case {"rib": {}, "paths": {}} if table["rib"] == table["paths"] == {}:
                empty.append(vrf)
                continue
            case {"rib": {**rib}, "paths": {**routes}} if routes and routes.keys() == rib.keys():
                pass
            case _:
                return None
        for prefix, paths in routes.items():
            if not isinstance(paths, list) or not paths:
                return None
            rds, vnis, hops = set(), set(), set()
            for path in paths:
                match path:
                    case {"importedFrom": str(rd), "vni": str(vni), "valid": True, "nexthops": [*nexthops]} if nexthops:
                        rds.add(rd)
                        vnis.add(vni)
                    case _:
                        return None
                for hop in nexthops:
                    match hop:
                        case {"ip": str(ip), "accessible": True}:
                            hops.add(ip)
                        case _:
                            return None
            parts.append(f"{prefix} into {vrf} (RD {', '.join(sorted(rds))}, VNI {', '.join(sorted(vnis))}, "
                         f"{len(paths)} paths via {', '.join(sorted(hops))})")
    if empty and not parts:
        return f"{node} has no imported IPv4 BGP routes in {', '.join(empty)}"
    return f"{node} imported {'; '.join(parts)}" if parts and not empty else None


def tenants_wire_line(node: str, streams: dict, seen: dict) -> str | None:
    if not streams or streams.keys() != seen.keys():
        return None
    lines = []
    for name, stream in streams.items():
        match stream, seen[name]:
            case {"host": str(host), "pattern": str(pattern), "hops": {**hops}}, {
                "echoes": {**echoes}, "mismatched": [], "payloads": {**payloads}
            } if len(pattern) == 2 and hops and echoes.keys() == hops.keys():
                pass
            case _:
                return None
        fabric = [leg["request"] for leg in hops.values()
                  if isinstance(leg, dict) and isinstance(leg.get("request"), dict) and "vni" in leg["request"]]
        receivers = [tap for tap in hops if not tap.startswith(f"{node} ")]
        match fabric, receivers:
            case [{"vni": int(vni), "inner_src": str(src), "inner_dst": str(dst)}], [str(receiver)]:
                pass
            case _:
                return None
        requests, replies = None, None
        for legs in echoes.values():
            match legs:
                case {"request": [*asked], "reply": [*answered]} if asked:
                    if requests is None:
                        requests, replies = asked, answered
                    if (asked, answered) != (requests, replies):
                        return None
                case _:
                    return None
        if replies not in ([], requests) or not all(isinstance(seq, int) for seq in requests):
            return None
        if set(payloads) != {str(seq) for seq in requests}:
            return None
        if not all(isinstance(payload, str) and len(payload) == 112 and payload[32:] == pattern * 40
                   for payload in payloads.values()):
            return None
        lines.append(f"{node} matched {name} pattern {pattern} from {host} ({src}) to {dst} at {receiver} in VNI {vni}: "
                     f"{len(requests)} requests, {len(replies)} replies at each of {len(echoes)} capture points")
    return "\n  ".join([*lines, "No mismatched or stray packets were observed in the capture window"])


def irb_outage(expected: dict, window: dict) -> str:
    match expected, window:
        case {"settle_s": float(settle)}, {"dark": {"lost": int(lost), "probes": int(count)}}:
            summary = f", {lost}/{count} after {settle:g} s of settling"
        case _:
            return ""
    errors = window.get("first_error_by_source")
    if isinstance(errors, dict) and errors and all(
        isinstance(error, dict) and isinstance(error.get("at_s"), (float, int)) for error in errors.values()
    ):
        reported = sorted(errors.items(), key=lambda item: item[1]["at_s"])
        sources = ", ".join(f"{source} at {error['at_s']:.3f} s" for source, error in reported)
        summary += f"\n  First ICMP errors since probe start came from {sources}"
    return summary


def multihoming_line(check: dict) -> str | None:
    node = check["node"]
    match check["id"], check["observed"]:
        case "mh.lacp", {"partner": str(partner), "ports": int(ports)} if node == "hosta":
            return f"{node} has {ports} active LACP ports with partner {partner}"
        case "mh.forwarding", {"esi": str(esi), "remote": str(mac), "gateways": [str(a), str(b)]}:
            return f"{node} forwards {mac} on ESI {esi} via {a}, {b}"
        case "mh.wire" | "fault.wire", {
            "vni": int(vni), "udp_by_member": {**counts}, "df_member": str(dev), "broadcasts_to_bond": int(rx),
            "broadcasts_from_bond": int(tx), "reflections": int(reflected),
        } if counts and all(isinstance(port, str) and type(n) is int for port, n in counts.items()):
            legs = ", ".join(f"{count} UDP packets on {port}" for port, count in sorted(counts.items()))
            return (
                f"VNI {vni} delivered {legs}. The bond received {rx} broadcasts once each via the DF on {dev} "
                f"and sent {tx} with {reflected} reflections"
            )
        case "fault.path-confirmation", {"probe": str(first), "control": str(second)}:
            return f"{node} sent probe replies on {first} and control replies on {second} before injection"
        case str(key), {"after_s": float(delay), "attempts": int(attempts)} if key.startswith("fault.detect."):
            changes = {
                "carrier": "carrier loss", "ead": "per-ES Type 1 withdrawal", "group": "FDB group change",
                "df": "DF change",
            }
            if change := changes.get(key.removeprefix("fault.detect.")):
                return f"{node} first observed the {change} {delay:.3f} s after injection began on poll {attempts}"
    return None


def observation(check: dict, lab: str, scenario: str | None) -> str | None:
    if check["id"].startswith("kube.http."):
        return ", ".join(
            f"{row['name']} lost {len(row['lost'])}/{row['requests']} requests"
            for row in check["observed"] if row["name"] != "baseline"
        )
    if check["id"] == "kube.cluster-steady":
        return "Both worker sessions stayed up with no BGP updates during the Cluster move"
    if check["id"] == "kube.control.fault":
        seen = check["observed"]
        return f"Client to border lost {seen['lost']}/{seen['probes']} control probes"
    if check["id"] == "kube.wire":
        seen = check["observed"]
        return (f"VIP via {seen['request_spine']} and {seen['ingress']} in VNI {seen['vni']}, "
                f"HTTP 200 from {seen['backend']} ({seen['pod']}), reply via {seen['reply_spine']}")
    if check["id"] == "kube.advertised":
        stage = f"{check['stage']} " if "stage" in check else ""
        paths = ", ".join(f"{node} {', '.join(prefixes)}" for node, prefixes in check["observed"].items())
        return f"{stage}Cilium advertised {paths}"
    node = check["node"]
    mh = LABS[lab].multihoming
    if mh and (line := multihoming_line(check)):
        return line
    if check["id"] in ("overlay.type3-paths", "overlay.flood-list", "irb.type2-macip", "irb.type5-paths") and node != "leaf1":
        return None
    match check["id"], check["expected"], check["observed"]:
        case str(key), {"prefix": str(prefix)}, {"nexthops": hops} if (
            key == "underlay.kernel-ecmp" or key.startswith("underlay.kernel-ecmp.")
        ):
            paths = ", ".join(f"{ip} on {dev}" for ip, dev in hops)
            return f"{node} reaches {prefix} via {paths}"
        case "overlay.vxlan-capture", _, {"vxlan_packets": counts}:
            vni = check["expected"]["flows"][0]["vni"]
            totals = ", ".join(f"{count} on {dev}" for dev, count in counts.items())
            return f"{node} captured VXLAN traffic for VNI {vni} ({totals})"
        case "static.vxlan-capture", _, {
            "ping": {"src": src, "dst": dst, "size": size}, "paired": paired, "vnis": [vni], "fragments": [], "echoes": echoes
        }:
            outer = check["expected"]["request"]
            legs = ", ".join(f"{dev} {len(seen['request'])}/{len(seen['reply'])}" for dev, seen in echoes.items())
            return (
                f"{node} paired {len(paired)} echoes from {src} to {dst} in VNI {vni} on UDP {outer['dport']}, "
                f"{size}-byte payloads in unfragmented {outer['outer_len']}-byte outer IPv4 packets (requests/replies {legs})"
            )
        case "ai.wire", _, {"flows": {"backend": {"lost": lost, "probes": count} as backend}}:
            detail = f"Back end lost {len(lost)}/{count} probes. Both HTTP tenants and management answered every probe."
            if "recovery_s" in backend:
                detail += f" First sustained reply {backend['recovery_s']:.3f} s after repair began."
            return detail
        case "fault.uplink.in-use", _, {"carrier": dev}:
            return f"{node} sent requests on {dev} before injection"
        case "fault.uplink.survivor", _, {"carrier": dev}:
            return f"{node} sent requests and received replies on {dev} during the fault"
        case "fault.forwarding.restored", _, {"uplinks": members}:
            counts = ", ".join(
                f"{dev} ({row['answered']}/{row['requests_out']})" for dev, row in sorted(members.items())
            )
            return f"{node} matched VTEP replies after repair for requests sent via {counts}"
        case "fault.evpn.surviving-path", _, {"value": [[peer, vtep]]}:
            return f"{node} retained the path from {peer} with next hop {vtep}"
        case "fault.probe.fault" | "fault.probe.repair" | "fault.control.fault" | "fault.control.repair", _, {
            "lost": lost, "probes": count, "duplicates": duplicates
        } as window:
            phase = "during the fault" if check["id"].endswith(".fault") else "after repair"
            flow = "probes"
            if mh:
                flow = "control probes to hosta" if check["id"].startswith("fault.control.") else "probes to hosta"
            elif check["id"].startswith("fault.control."):
                if LABS[lab].convergence and scenario in CONVERGENCE_CONTROLS:
                    flow = f"{CONVERGENCE_CONTROLS[scenario]} control probes"
                else:
                    flow = CONTROL_FLOWS.get(scenario, "VTEP control probes")
            line = f"{node} lost {lost}/{count} {flow} {phase} ({duplicates} duplicates)"
            if (LABS[lab].case or LABS[lab].tenant_case) and check["id"] == "fault.probe.fault":
                line += irb_outage(check["expected"], window)
            if pending := window.get("replied_after_repair"):
                answered = sum(last - first + 1 for first, last in pending)
                line += f", {answered} answered within the deadline after repair began"
            if window.get("recovered") and window.get("recovery_s") is not None:
                line += f", first sustained reply after {window['recovery_s']:.3f} s"
            return line
        case "fault.wire.arp-unanswered", {"tap": tap, "arp_requests": {"from": src, "for": dst}}, {
            "arp_requests": int(asks), "replies": 0
        }:
            return f"{node} captured {asks} ARP requests from {src} for {dst} on {tap} and no answer"
        case "fault.wire.no-vxlan-from-host", {"taps": [*taps], "vxlan_from": {"ip": src}}, {
            "frames": 0, "unreadable": 0, "uplinks_live": True
        }:
            return f"{node} sent no VXLAN frame from {src} on live uplinks {', '.join(taps)}"
        case "fault.wire.baseline-vni-arrives", {"taps": [*taps], "echo_requests": {"vni": vni, "inner": [src, dst]}}, {
            "echo_requests": int(count)
        }:
            return f"{node} received {count} echo requests from {src} to {dst} in VNI {vni} (total across {', '.join(taps)})"
        case "fault.wire.not-delivered", {"tap": tap, "frames_from": {"ip": src}, "tap_alive": {"reverse_requests": [peer, _]}}, {
            "frames": 0, "reverse_requests": [*alive]
        }:
            return f"{node} captured 0 frames from {src} and {len(alive)} echo requests from {peer} on {tap}"
        case "fault.wire.large-requests", {
            "tap": tap, "echo_requests": {"from": src, "to": dst, "inner_len": size, "inner_df": True}
        }, {"requests": int(count), "frag_needed": [*errors]} if all(
            isinstance(error, dict) and "next_hop_mtu" in error for error in errors
        ):
            line = f"{node} captured {count} echo requests from {src} to {dst} on {tap} ({size}-byte IPv4 packets, DF set)"
            if errors:
                mtus = ", ".join(str(mtu) for mtu in sorted({error["next_hop_mtu"] for error in errors}))
                line += f". {len(errors)} matching ICMP fragmentation-needed errors reported MTU {mtus}"
            return line
        case "fault.wire.nothing-large-crosses", {"taps": [*taps], "outer_len_over": size}, {
            "frames": 0, "fragments": 0, "uplinks_live": True
        }:
            return f"{node} captured no VTEP IPv4 packet over {size} bytes and no fragments on live uplinks {', '.join(taps)}"
        case "arp.first-exchange" | "arp.svi-exchange" | "arp.suppressed-exchange", {
            "arp": {"request": {"fabric": {"vni": vni}}}
        }, {
            "ping": {"src": src, "dst": dst, "size": size},
            "arp": {"request": {"access": int(asked), "fabric": int(asked_vni)},
                    "reply": {"access": int(answered), "fabric": int(answered_vni)}},
            "paired": [*paired],
            "echoes": {**echoes},
        } if legs := echo_legs(echoes):
            what, when = ARP_EXCHANGES[check["id"]]
            return (
                f"{node} matched {what} from {src} for {dst}{when} (requests/replies on access {asked}/{answered}, "
                f"in VNI {vni} on the uplinks {asked_vni}/{answered_vni}), then paired {len(paired)} echoes "
                f"with {size}-byte payloads (requests/replies {legs})"
            )
        case "overlay.type2-paths" | "svi.macip-paths" | "overlay.type3-paths", {"rd": str(rd), "prefix": str(prefix)}, {
            "paths": [*paths]
        } if LABS[lab].svi:
            return route_line(node, check["id"], prefix, rd, paths)
        case "irb.type2-macip" | "irb.type5-paths", _, {**routes} if len(routes) == 1:
            match next(iter(routes.items())):
                case str(prefix), {"rds": [str(rd)], "paths": [*paths]}:
                    return route_line(node, check["id"], prefix, rd, paths)
        case "tenants.gateway", _, {"gateway": str(gateway), "mac": str(mac), "dev": str(dev), "learned": True}:
            return f"{node} learned gateway {gateway} at {mac} on {dev}"
        case "tenants.gateway-arp", _, {"resolution": {**resolution}}:
            return tenants_gateway_line(node, resolution)
        case "tenants.vrf-bgp", _, {**tenants}:
            return tenants_bgp_line(node, tenants)
        case "tenants.type2", _, {**routes} if node == "leaf1":
            lines = []
            for rd, entries in routes.items():
                if not isinstance(entries, dict):
                    return None
                for prefix, paths in entries.items():
                    if not isinstance(paths, list) or not paths or not all(isinstance(path, dict) for path in paths):
                        return None
                    if any(path.get("peer") == "0.0.0.0" for path in paths):
                        continue
                    if LABS[lab].tenant_case == "routed" and ":[32]:" not in prefix:
                        continue
                    line = route_line(node, check["id"], prefix, rd, paths)
                    if line is None:
                        return None
                    lines.append(line)
            return "\n  ".join(lines) or None
        case "convergence.wire.stretched", {"flows": {**flows}}, {
            "flows": {**seen}, "vnis": [int(vni)], "stray": [], "unpinned": []
        }:
            return stretched_line(flows, seen, vni)
        case "tenants.wire.isolation", {"streams": {**streams}}, {"streams": {**seen}, "stray": [], "unpinned": []}:
            return tenants_wire_line(node, streams, seen)
        case "ce.import", _, {
            "received": {**received}, "accepted": {**accepted}, "rejected_in_vrf": False,
            "counters": {"totalPrefixCounter": int(total), "filteredPrefixCounter": int(filtered)},
        } if accepted and accepted.keys() < received.keys():
            rejected = ", ".join(sorted(received.keys() - accepted.keys()))
            return (
                f"{node} accepted {', '.join(sorted(accepted))} from the CE, filtered {filtered} of {total} received prefixes "
                f"and kept {rejected} out of the VRF table"
            )
        case "ce.return", _, {"imported": [_, *_] as imported, "best": 1, "advertised": [str(prefix)], "total": 1} if all(
            isinstance(path, dict) and path.get("valid") is True and isinstance(path.get("peer"), str)
            and isinstance(path.get("nexthops"), list) and all(isinstance(hop, str) for hop in path["nexthops"])
            for path in imported
        ):
            hops = ", ".join(sorted({hop for path in imported for hop in path["nexthops"]}))
            peers = ", ".join(path["peer"] for path in imported)
            return f"{node} imported {prefix} via VTEP {hops}, reflected by {peers}, and advertised only that prefix to the CE"
        case "ce.return", _, {"learned": {**learned}, "kernel": [*routes]}:
            match [route for route in routes if isinstance(route, dict) and route.get("protocol") == "bgp"]:
                case [{"dst": str(dst), "gateway": str(gateway), "dev": str(dev)}] if dst in learned:
                    return f"{node} installed the return route {dst} via {gateway} on {dev}"
        case "irb.wire.hosts", {"flows": {**flows}}, {"flows": {**seen}, "vnis": [int(vni)]} if len(seen) == 1:
            [(name, flow)] = seen.items()
            match flow:
                case {"echoes": {**echoes}} if count := matched(echoes):
                    line = f"{node} matched {count} echo packets for the ping from {name} (VNI {vni} on the uplinks)"
                    rows = request_hops(flows.get(name))
                    return f"{line}. Requests carried {carried(rows)}" if rows else line
        case "irb.wire.gateways", {"flows": {**flows}}, {"resolution": {**resolution}, "through_vxlan": [], "unpinned": []} if (
            parts := resolved(flows, resolution)
        ):
            return f"{node} answered ARP for the gateway locally for {' and '.join(parts)}. No gateway packet crossed the live uplinks"
        case "irb.wire.external" | "eve.wire.external", {"flows": {**flows}}, {"flows": {**seen}, "vnis": [int(vni)], "leaks": [], "taps": {**taps}}:
            return external_line(node, flows, seen, vni, taps)
        case "overlay.flood-list", _, {
            "zebra": [{"ip": str(dst), "flood": "HER"}], "fdb": [{"dst": fdb_dst, "ifname": str(dev), "src_vni": int(vni)}]
        } if LABS[lab].svi and fdb_dst == dst:
            return f"{node} has a HER flood entry to {dst} for VNI {vni} on {dev}"
        case "fault.path-confirmation", _, {"spine": str(spine)} if LABS[lab].convergence:
            return f"{node} probe requests used {spine} just before injection"
        case str(key), _, {"after_s": float(delay), "attempts": int(attempts)} if (
            LABS[lab].convergence and key.startswith("fault.detect.")
        ):
            change = key.removeprefix("fault.detect.")
            return f"{node} first observed the {change} change {delay:.3f} s after injection began on poll {attempts}"
        case "fault.paths.probe" | "fault.paths.control", _, {"sequences": int(count), "errors": []} if (
            (LABS[lab].convergence or mh) and (path := check.get("evidence"))
        ):
            flow = check["id"].removeprefix("fault.paths.")
            return f"{node} sent {count} {flow} sequences. Request and reply paths are in {path}"
        case "fault.state.during", _, {"value": {"view": str(view)}} as state if (
            (LABS[lab].svi or LABS[lab].case or LABS[lab].tenant_case or mh) and view.startswith(f"faults/{scenario}/")
        ):
            line = f"{node} state during the fault is saved in {view}"
            match state:
                case {"after_s": float(delay), "attempts": int(attempts)} if LABS[lab].case or LABS[lab].tenant_case or mh:
                    origin = "began" if LABS[lab].convergence or mh else "finished"
                    line += f" (matched {delay:.3f} s after injection {origin} on poll {attempts})"
            return line
        case "fault.state.after", _, {"after_s": float(delay), "attempts": int(attempts)} if (
            LABS[lab].case or LABS[lab].tenant_case or mh
        ):
            return f"{node} matched the restored state {delay:.3f} s after repair began on poll {attempts}"
        case "svi.restore", _, {"events": [*events]} if LABS[lab].svi and (ran := sum(
            isinstance(event, dict) and event.get("ok") is True and "skipped" not in event for event in events
        )):
            return f"{node} ran {ran} commands to undo the SVI experiment"
        case "fault.imet-broadcast", {
            "broadcasts": {"tap": tap, "inner_src": src, "inner_dst": dst}, "crossed": {"taps": [*taps]},
            "echo_pairs": {"vni": vni},
        }, {
            "broadcasts": int(broadcasts), "crossed": int(crossed), "echo_pairs": int(pairs),
            "unicast_requests": int(unicast), "replies": int(replies),
        }:
            line = (
                f"{node} captured {broadcasts} broadcast ARP requests from {src} for {dst} on {tap} and {crossed} in VXLAN "
                f"on {', '.join(taps)}. {pairs} echo pairs of the running probe crossed VNI {vni} in the same window"
            )
            if unicast:
                line += f", and {dst} answered {replies} of {unicast} unicast ARP requests"
            return line
    return None


def run_step(run: Run, step: dict, produce) -> dict:
    if LABS[run.lab].multihoming:
        print(f"Experimental EVPN multihoming ({run.manifest['multihoming']['dataplane']})", flush=True)
    event = {**step, "started_at": now(), "checks": [], "error": None}
    interrupted = None
    try:
        checks = produce()
        if isinstance(checks, list):
            event["checks"] = checks
        else:
            event["error"] = f"expected a list of checks, got {type(checks).__name__}"
    except Interrupted as exc:
        event["checks"], event["error"], interrupted = exc.checks, "interrupted", exc
    except KeyboardInterrupt as exc:
        event["error"], interrupted = "interrupted", exc
    except Exception as exc:
        event["error"] = f"{type(exc).__name__}: {exc}"
        event["traceback"] = traceback.format_exc()
    checks = event["checks"]
    malformed = [i for i, check in enumerate(checks) if not well_formed(check)]
    if malformed and not event["error"]:
        event["error"] = f"malformed checks at positions {malformed}"
    if not checks and not event["error"]:
        event["error"] = "no checks were returned"
    event["finished_at"] = now()
    event["passed"] = not event["error"] and all(check["passed"] is True for check in checks)
    results = read_json(run.path / "results.json") or {"lab": run.lab, "run_id": run.run_id, "name": run.name, "events": []}
    results["events"].append(event)
    write_json(run.path / "results.json", results)

    label = " ".join(str(event[key]) for key in ("command", "scenario", "phase") if event.get(key))
    passed = sum(1 for check in checks if isinstance(check, dict) and check.get("passed") is True)
    if interrupted:
        print(f"INTERRUPTED {label}: {len(checks)} checks completed, {passed} passed", flush=True)
    else:
        print(f"{'PASS' if event['passed'] else 'FAIL'} {label}: {passed}/{len(checks)} checks passed", flush=True)
    for check in checks:
        if well_formed(check) and check["passed"]:
            if line := observation(check, run.lab, step.get("scenario")):
                print(f"  {line}")
        elif isinstance(check, dict):
            detail = check.get("error") or repr(check.get("observed"))
            print(
                f"  FAIL {check.get('id')} on {check.get('node')}: expected {check.get('expected')!r}, "
                f"observed {detail} ({check.get('evidence')})"
            )
    if interrupted:
        raise interrupted
    if event["error"]:
        print(f"  error: {event['error']}")
    return event


def verify_step(run: Run, timeout: float, **options):
    return lambda: importlib.import_module("scripts.verify").verify(run, timeout=timeout, **options)


def not_injected():
    raise RuntimeError("baseline verification failed, so the fault was not injected")


def require_repaired(run: Run) -> None:
    pending = {}
    for event in read_json(run.path / "results.json", {}).get("events", []):
        if event["command"] != "fault":
            continue
        attempt = event["attempt"]
        if event["phase"] == "pre" and event["passed"]:
            pending[attempt] = event["scenario"]
        if event["phase"] != "inject" or attempt not in pending:
            continue
        checks = {c["id"]: c["passed"] for c in event["checks"] if isinstance(c, dict) and "id" in c and "passed" in c}
        required = {"fault.restore", "fault.state.after"} if LABS[run.lab].ai else {"fault.config.restored"}
        if "fault.inject" in checks or "fault.restore" in checks or checks.get("fault.path-confirmation") is True:
            required.update(("fault.restore", "fault.state.after"))
        if checks.get("fault.tc.preflight"):
            required.add("fault.tc.cleanup")
        errors = {"fault.after.error", "fault.config.error", "fault.tc.error"}
        if not errors.intersection(checks) and all(checks.get(key) is True for key in required):
            del pending[attempt]
    if pending:
        attempt, scenario = next(iter(pending.items()))
        raise RuntimeError(f"unconfirmed cleanup for {scenario} ({attempt}). Collect, run make down and redeploy with a new RUN_ID")


def fault(run: Run, scenario: str, timeout: float) -> bool:
    spec = LABS[run.lab]
    if spec.convergence or spec.multihoming or spec.kubernetes or spec.ai:
        require_repaired(run)
    step = {"command": "fault", "scenario": scenario, "attempt": stamp()}
    options = {"learn": False} if LABS[run.lab].svi else {}
    events = [run_step(run, {**step, "phase": "pre"}, verify_step(run, timeout, **options))]
    try:
        inject = (lambda: importlib.import_module("scripts.fault").fault(run, scenario)) if events[0]["passed"] else not_injected
        events.append(run_step(run, {**step, "phase": "inject"}, inject))
    finally:
        events.append(run_step(run, {**step, "phase": "post"}, verify_step(run, timeout, **options)))
    return all(event["passed"] for event in events)


def collect(run: Run) -> tuple[Path, list[str]]:
    owned = owned_by(run)
    dest = run.path / "collect" / stamp()
    dest.mkdir(parents=True)
    state = read_json(run.path / "run.json", {})
    recorded = state.get("inputs", {})
    current = {name: sha256(run.path / name) for name in recorded}
    image_ids = sorted({c["Image"] for c in owned.values()})
    proc = docker("image", "inspect", *image_ids, timeout=60) if image_ids else None
    digests = {image["Id"]: image.get("RepoDigests") for image in json.loads(proc.stdout or "[]")} if proc else {}
    missing = [node for node in run.manifest["nodes"] if not owned.get(node, {}).get("State", {}).get("Running")]
    write_json(dest / "metadata.json", {
        "lab": run.lab,
        "run_id": run.run_id,
        "name": run.name,
        "topology": str(run.topology),
        "collected_at": now(),
        "state": state.get("state"),
        "input_hash": state.get("input_hash"),
        "input_hash_now": digest(current),
        "inputs_changed": sorted(name for name in recorded if current[name] != recorded[name]),
        "versions": preflight.read_versions(),
        "host": preflight.host_versions(),
        "nodes": {
            node: {
                "container": run.container(node),
                "status": c["State"].get("Status"),
                "image": c["Config"].get("Image"),
                "image_id": c["Image"],
                "repo_digests": digests.get(c["Image"]),
            }
            for node, c in owned.items()
        },
        "not_running": missing,
    })
    index = snapshot(run, dest, owned)
    failed = [f"{entry['file']}: `{shlex.join(entry['argv'])}` exited {entry['returncode']}"
              for entry in index if entry["file"] and entry["returncode"] != 0 and not entry.get("optional")]
    if LABS[run.lab].kubernetes:
        from scripts import kube

        try:
            failed += kube.collect(run, dest / "kubernetes")
        except (OSError, RuntimeError) as exc:
            failed.append(str(exc))
        if failed:
            write_json(dest / "collection-errors.json", failed)
    return dest, [f"{node} is not running" for node in missing] + failed


def render_preview(lab: str, run_id: str, build: Path) -> Path:
    dest = build / lab
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    importlib.import_module("scripts.render").render(lab, run_id, dest)
    check_topology(dest / "topology.clab.yml", topology_name(lab, run_id))
    Run(dest)
    return dest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m scripts.lab", description="Manage an isolated Containerlab run.")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("preflight", "render", "up", "verify", "fault", "collect", "down"):
        cmd = sub.add_parser(command)
        cmd.add_argument("--lab", default=os.environ.get("LAB") or None, help="lab name (env LAB)")
        cmd.add_argument("--run-id", default=os.environ.get("RUN_ID") or None, help="run ID (env RUN_ID)")
        if command == "fault":
            cmd.add_argument("--scenario", default=os.environ.get("SCENARIO") or None, help="fault scenario (env SCENARIO)")
        if command == "up":
            cmd.add_argument("--timeout", type=float, default=120, help="readiness deadline in seconds")
        if command in ("verify", "fault"):
            cmd.add_argument("--timeout", type=float, default=45, help="verification deadline in seconds")
    args = parser.parse_args(argv)
    try:
        return dispatch(args)
    except KeyboardInterrupt:
        print(f"{args.command} interrupted", file=sys.stderr)
        return 130
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def dispatch(args: argparse.Namespace) -> int:
    lab = check_lab(args.lab or "")
    run_id = check_run_id(args.run_id) if args.run_id else None
    if args.command == "preflight":
        report = preflight.run(lab, require_images=False)
        for check in report["checks"]:
            verdict = "ok" if check["passed"] else ("FAIL" if check["required"] else "warn")
            print(f"{verdict:4} {check['id']}: {check['observed']} (expected {check['expected']})")
        (ARTIFACTS / lab).mkdir(parents=True, exist_ok=True)
        write_json(ARTIFACTS / lab / "preflight.json", report)
        return 0 if report["passed"] else 1
    if args.command == "render":
        dest = render_preview(lab, run_id or "preview", BUILD)
        print(f"rendered {lab} into {dest} (input hash {digest(input_files(dest))})")
        return 0
    if args.command == "up":
        run = up(lab, run_id, ARTIFACTS, args.timeout)
        print(f"{run.name} is up. RUN_ID={run.run_id} artifacts={run.path}")
        return 0
    if args.command == "down":
        print(down(lab, run_id, ARTIFACTS))
        return 0
    if args.command == "fault":
        if not SCENARIOS[lab]:
            raise ValueError(f"{lab} has no fault scenarios")
        if args.scenario not in SCENARIOS[lab]:
            raise ValueError(f"SCENARIO {args.scenario!r} is not one of {lab}'s scenarios: {', '.join(SCENARIOS[lab])}")
    path = resolve(lab, run_id, ARTIFACTS)
    if path is None:
        raise RuntimeError(f"{lab} has no active run; start one with make up LAB={lab}")
    with locked(path):
        run = open_run(path, lab)
        check_identity(run)
        if args.command == "collect":
            dest, problems = collect(run)
            print(f"collected {run.name} into {dest}")
            for problem in problems:
                print(f"error: {problem}", file=sys.stderr)
            return 1 if problems else 0
        if "eve_ce" in run.manifest:
            raise RuntimeError(f"{run.name} uses an external EVE router; use make eve-ce-check LAB={lab} RUN_ID={run.run_id}")
        if lab == EVE_LAB:
            require_detached(run)
        require_running(run)
        if args.command == "verify":
            return 0 if run_step(run, {"command": "verify", "phase": "baseline"}, verify_step(run, args.timeout))["passed"] else 1
        return 0 if fault(run, args.scenario, args.timeout) else 1


if __name__ == "__main__":
    sys.exit(main())
