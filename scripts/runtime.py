from __future__ import annotations

import json
import re
import shlex
import signal
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "artifacts"
VERSIONS = ROOT / "versions.env"


@dataclass(frozen=True)
class LabSpec:
    slug: str
    overlay: str
    kernel_modules: tuple[str, ...]
    scenarios: tuple[str, ...]
    kernel_options: tuple[str, ...] = ()
    svi: bool = False
    case: Literal["routed", "external", "stretched"] | None = None
    tenant_case: Literal["routed", "stretched"] | None = None
    convergence: bool = False
    multihoming: bool = False
    kubernetes: bool = False
    ai: bool = False


LINK_FAULTS = ("active-uplink-down", "both-uplinks-down", "spine-down")
MH_FAULTS = ("member1-down", "member2-down", "df-preference")
CORE_CONVERGENCE = (
    "active-uplink-down", "spine-down", "overlay-peer-down", "vtep-down", "l3rt-mismatch",
    "vni-mismatch", "mtu-too-small", "mac-move", "type5-withdraw",
)
OPTIONAL_CONVERGENCE = ("silent-link", "bfd-link")
CONVERGENCE_POLLS = {
    "active-uplink-down": ("carrier", "peer", "route"),
    "spine-down": ("carrier", "peer", "route"),
    "overlay-peer-down": ("peer", "route"),
    "silent-link": ("peer", "route"),
    "bfd-link": ("bfd", "peer", "route"),
    "vtep-down": ("peer", "route"),
    "type5-withdraw": ("route",),
    "l3rt-mismatch": ("route",),
    "mac-move": (),
    "mtu-too-small": (),
    "vni-mismatch": (),
}
IRB_MODULES = ("veth", "bridge", "vxlan", "8021q", "vrf")
IRB_OPTIONS = ("CONFIG_BRIDGE_VLAN_FILTERING", "CONFIG_NET_L3_MASTER_DEV")
LABS = {
    "00-compatibility": LabSpec(
        "p0", "ibgp", ("veth", "bridge", "vxlan"), (*LINK_FAULTS, "overlay-peer-down"), ("CONFIG_BRIDGE_VLAN_FILTERING",)
    ),
    "01-l3-clos": LabSpec("l1", "none", ("veth",), LINK_FAULTS),
    "02-static-vxlan": LabSpec("l2", "static", ("veth", "bridge", "vxlan"), ("flood-entry-down", "vni-mismatch", "mtu-too-small")),
    "03-evpn-l2": LabSpec(
        "e3", "ibgp", ("veth", "bridge", "vxlan", "8021q"), ("imet-withdraw", "rt-mismatch", "vtep-withdraw"),
        ("CONFIG_BRIDGE_VLAN_FILTERING",), svi=True,
    ),
    "04-symmetric-irb": LabSpec("i4a", "ibgp", IRB_MODULES, ("l3vni-unbind", "l3rt-mismatch"), IRB_OPTIONS, case="routed"),
    "04-irb-external": LabSpec("i4b", "ibgp", IRB_MODULES, ("type5-withdraw",), IRB_OPTIONS, case="external"),
    "04-irb-stretched": LabSpec("i4c", "ibgp", (*IRB_MODULES, "macvlan"), (), IRB_OPTIONS, case="stretched"),
    "05-multi-tenancy": LabSpec("t5r", "ibgp", IRB_MODULES, ("tenant-import-withdraw",), IRB_OPTIONS, tenant_case="routed"),
    "05-multi-tenancy-stretched": LabSpec("t5s", "ibgp", (*IRB_MODULES, "macvlan"), (), IRB_OPTIONS, tenant_case="stretched"),
    "06-evpn-multihoming": LabSpec(
        "m6", "ibgp", ("veth", "bridge", "vxlan", "bonding", "sch_ingress", "cls_flower", "act_gact"),
        MH_FAULTS, ("CONFIG_BRIDGE_VLAN_FILTERING",), multihoming=True,
    ),
    "07-failure-convergence": LabSpec(
        "f7", "ibgp", IRB_MODULES, CORE_CONVERGENCE + OPTIONAL_CONVERGENCE, IRB_OPTIONS, tenant_case="routed", convergence=True,
    ),
    "08-kubernetes-cilium": LabSpec(
        "k8", "ibgp", IRB_MODULES, ("service-withdraw", "pod-cidr", "session-down", "worker-down", "active-uplink-down"),
        IRB_OPTIONS, tenant_case="routed", kubernetes=True,
    ),
    "09-ai-datacenter-fabric": LabSpec(
        "ai9", "ibgp", IRB_MODULES, ("backend-link-down",), IRB_OPTIONS, tenant_case="routed", ai=True,
    ),
}
SCENARIOS = {lab: spec.scenarios for lab, spec in LABS.items()}
_RUN_ID = re.compile(r"[a-z0-9]{1,12}")


class Interrupted(KeyboardInterrupt):
    def __init__(self, checks: list[dict]) -> None:
        super().__init__("interrupted")
        self.checks = checks


@contextmanager
def handle_termination(*, defer: bool = False) -> Iterator[list[int]]:
    pending: list[int] = []
    if threading.current_thread() is not threading.main_thread():
        yield pending
        return

    def handle(signum: int, frame: object) -> None:
        if defer:
            pending.append(signum)
        else:
            raise KeyboardInterrupt(f"signal {signum}")

    previous = {}
    try:
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            if signal.getsignal(signum) != signal.SIG_IGN:
                previous[signum] = signal.signal(signum, handle)
        yield pending
    finally:
        for signum, old in previous.items():
            signal.signal(signum, old)
    if pending:
        signal.raise_signal(pending[0])


def check_lab(lab: str) -> str:
    if lab not in LABS:
        raise ValueError(f"unknown LAB {lab!r}; expected one of: {', '.join(LABS)}")
    return lab


def check_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id):
        raise ValueError(f"invalid RUN_ID {run_id!r}; expected 1-12 lower-case letters or digits")
    return run_id


def topology_name(lab: str, run_id: str) -> str:
    return f"efl-{LABS[check_lab(lab)].slug}-{check_run_id(run_id)}"


def read_versions(path: Path = VERSIONS) -> dict[str, str]:
    pins = {}
    for line in path.read_text().splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and not key.startswith("#"):
            pins[key.strip()] = value.strip()
    return pins


def tail(text: str, lines: int = 20) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def docker(*argv: str, timeout: float) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["docker", *argv],
            capture_output=True,
            text=True,
            errors="replace",
            stdin=subprocess.DEVNULL,
            process_group=0,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("docker CLI not found on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"`docker {shlex.join(argv)}` timed out after {timeout:g}s") from exc


class Run:
    def __init__(self, path: Path) -> None:
        self.path = Path(path).resolve()
        manifest = json.loads((self.path / "manifest.json").read_text())
        expected = topology_name(manifest.get("lab", ""), manifest.get("run_id", ""))
        if manifest.get("name") != expected or not isinstance(manifest.get("nodes"), dict):
            raise ValueError(f"{self.path / 'manifest.json'}: expected name {expected!r} and a nodes mapping")
        self.manifest = manifest

    @property
    def lab(self) -> str:
        return self.manifest["lab"]

    @property
    def run_id(self) -> str:
        return self.manifest["run_id"]

    @property
    def name(self) -> str:
        return self.manifest["name"]

    @property
    def topology(self) -> Path:
        return self.path / "topology.clab.yml"

    def container(self, node: str) -> str:
        if node not in self.manifest["nodes"]:
            raise ValueError(f"{node!r} is not a node of {self.name}")
        return f"clab-{self.name}-{node}"

    def exec(self, node: str, *argv: str, timeout: float = 10) -> str:
        if not argv:
            raise ValueError("exec needs a command")
        container = self.container(node)
        command = shlex.join(argv)
        try:
            proc = docker("exec", container, *argv, timeout=timeout)
        except RuntimeError as exc:
            raise RuntimeError(f"{node}: `{command}` in {container}: {exc}") from exc
        if proc.returncode != 0:
            detail = tail(proc.stderr) or tail(proc.stdout) or "no output"
            raise RuntimeError(f"{node}: `{command}` in {container} exited {proc.returncode}: {detail}")
        return proc.stdout
