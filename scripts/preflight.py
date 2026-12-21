from __future__ import annotations

import grp
import gzip
import json
import os
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Literal

from scripts.runtime import LABS, check_lab, read_versions

ModuleAvailability = Literal["loaded", "builtin", "module", "missing"]
KernelOption = Literal["enabled", "disabled", "unknown"]
PROBE_TIMEOUT = 30
SETTLE_TIMEOUT = 10
STRICT_LACP = "min_links 1, lacp_strict true"
STRICT_BOND = (
    "link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4 min_links 1 lacp_strict on\n"
    "link show dev bond0\n"
)


def output(*argv: str) -> str | None:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout.strip() if proc.returncode == 0 else None


def host_versions() -> dict[str, str | None]:
    return {
        "kernel": platform.release(),
        "python": platform.python_version(),
        "docker_server": output("docker", "version", "--format", "{{.Server.Version}}"),
        "containerlab": output("containerlab", "version", "--short"),
        "iproute2": output("ip", "-V"),
    }


def kernel_module(name: str, release: str, root: Path = Path("/")) -> ModuleAvailability:
    if (root / "sys/module" / name).is_dir():
        return "loaded"
    pattern = re.compile(rf"/{re.escape(name)}\.ko(\.\w+)?$")
    for listing, status in (("modules.builtin", "builtin"), ("modules.dep", "module")):
        try:
            lines = (root / "lib/modules" / release / listing).read_text().splitlines()
        except OSError:
            continue
        if any(pattern.search(line.split(":", 1)[0]) for line in lines):
            return status
    return "missing"


def kernel_option(name: str, release: str, root: Path = Path("/")) -> tuple[KernelOption, str]:
    sources = (f"boot/config-{release}", "proc/config.gz")
    for source in sources:
        try:
            data = (root / source).read_bytes()
            config = gzip.decompress(data) if source.endswith(".gz") else data
        except (OSError, EOFError, zlib.error):
            continue
        lines = set(config.decode(errors="replace").splitlines())
        for line, state in ((f"{name}=y", "enabled"), (f"{name}=m", "enabled"),
                            (f"# {name} is not set", "disabled"), (f"{name}=n", "disabled")):
            if line in lines:
                return state, f"{line} in /{source}"
        return "unknown", f"unknown: {name} absent from /{source}"
    return "unknown", f"unknown: no readable /{sources[0]} or /{sources[1]}"


def remove_probe(label: str) -> str:
    containers = output("docker", "ps", "-aq", "--no-trunc", "--filter", f"label={label}")
    if containers is None:
        return f"; could not look for a probe container labelled {label}"
    if not containers:
        return f"; no probe container labelled {label} listed yet"
    notes = []
    for container in containers.split():
        outcome = "removed" if output("docker", "rm", "-f", container) is not None else "could not remove"
        notes.append(f"; {outcome} probe container {container}")
    return "".join(notes)


def settle_probe(proc: subprocess.Popen, label: str) -> str:
    try:
        proc.communicate(timeout=SETTLE_TIMEOUT)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        return f"; killed the docker client after {SETTLE_TIMEOUT}s more{remove_probe(label)}"
    return f"; docker client exited {proc.returncode}{remove_probe(label)}" if proc.returncode else ""


def strict_lacp_readback(argv: tuple[str, ...], label: str) -> tuple[bool, str]:
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, errors="replace", process_group=0)
    except OSError as exc:
        return False, f"probe failed: {exc}"
    try:
        stdout, stderr = proc.communicate(STRICT_BOND, timeout=PROBE_TIMEOUT)
    except subprocess.TimeoutExpired:
        return False, f"probe timed out after {PROBE_TIMEOUT}s{settle_probe(proc, label)}"
    except BaseException:
        settle_probe(proc, label)
        raise
    if proc.returncode:
        error = stderr.strip().partition("\n")[0]
        return False, f"probe exited {proc.returncode}: {error}"
    try:
        [link] = json.loads(stdout)
        info = link["linkinfo"]["info_data"]
        values = {key: info[key] for key in ("min_links", "lacp_strict") if key in info}
    except (ValueError, KeyError, TypeError):
        return False, f"unreadable ip reply {stdout.strip()!r}"
    observed = ", ".join(f"{key} {json.dumps(values[key])}" if key in values else f"{key} absent"
                         for key in ("min_links", "lacp_strict"))
    min_links = values.get("min_links")
    return type(min_links) is int and min_links == 1 and values.get("lacp_strict") is True, observed


def has_network_namespaces(root: Path = Path("/")) -> bool:
    return (root / "proc/self/ns/net").exists()


def multipath_hash_policy(root: Path = Path("/")) -> str | None:
    try:
        return (root / "proc/sys/net/ipv4/fib_multipath_hash_policy").read_text().strip()
    except OSError:
        return None


def deploy_privilege(euid: int, clab: os.stat_result | None, groups: list[int], admins_gid: int | None) -> str | None:
    if euid == 0:
        return "running as root"
    setuid_root = clab is not None and clab.st_uid == 0 and bool(clab.st_mode & stat.S_ISUID)
    if setuid_root and admins_gid in groups:
        return "containerlab is setuid root and this process is in clab_admins"
    return None


def check(name: str, passed: bool, expected, observed, evidence: str, required: bool = True) -> dict:
    return {
        "id": f"preflight.{name}",
        "passed": passed,
        "node": "host",
        "expected": expected,
        "observed": observed,
        "evidence": evidence,
        "required": required,
    }


def kubectl_skew(client: str, node_image: str) -> dict:
    server = re.search(r":v(\d+)\.(\d+)\.\d+(?:@|$)", node_image)
    version = re.fullmatch(r"Client Version: v(\d+)\.(\d+)\.\d+(?:[-+][\w.+-]+)?", client)
    expected = "kubectl within one minor release of the pinned API server"
    supported = False
    if server:
        expected = f"kubectl within one minor release of Kubernetes {server[1]}.{server[2]}"
        if version:
            supported = version[1] == server[1] and abs(int(version[2]) - int(server[2])) <= 1
    return check("kubectl.skew", supported, expected, client, "kubectl version --client, versions.env KIND_NODE",
                 required=False)


def run(lab: str, root: Path = Path("/"), *, require_images: bool) -> dict:
    check_lab(lab)
    pins = read_versions()
    host = host_versions()
    clab = shutil.which("containerlab")
    try:
        admins_gid = grp.getgrnam("clab_admins").gr_gid
    except KeyError:
        admins_gid = None
    reason = deploy_privilege(os.geteuid(), os.stat(clab) if clab else None, os.getgroups(), admins_gid)
    netns = has_network_namespaces(root)
    hash_policy = multipath_hash_policy(root)
    checks = [
        check("python", sys.version_info >= (3, 11), ">=3.11", host["python"], "python3 --version"),
        check("docker", host["docker_server"] is not None, "reachable daemon", host["docker_server"],
              "docker version --format {{.Server.Version}}"),
        check("containerlab", host["containerlab"] == pins.get("CONTAINERLAB_VERSION"),
              pins.get("CONTAINERLAB_VERSION"), host["containerlab"], "containerlab version --short"),
        check("privilege", reason is not None, "root, or setuid containerlab and clab_admins membership",
              reason or f"euid {os.geteuid()}, containerlab {clab}, clab_admins gid {admins_gid}",
              "id; stat containerlab"),
        check("iproute2", host["iproute2"] is not None, "ip -V succeeds", host["iproute2"], "ip -V", required=False),
        check("kernel.netns", netns, "network namespaces (CONFIG_NET_NS)", "present" if netns else "missing",
              "/proc/self/ns/net"),
        check("kernel.multipath", hash_policy is not None, "IPv4 multipath routes (CONFIG_IP_ROUTE_MULTIPATH)",
              f"fib_multipath_hash_policy={hash_policy}" if hash_policy is not None else "missing",
              "/proc/sys/net/ipv4/fib_multipath_hash_policy"),
    ]
    spec = LABS[lab]
    if spec.kubernetes:
        for tool, args, version in (
            ("kind", ("version",), f"kind v{pins['KIND_VERSION']} "),
            ("kubectl", ("version", "--client"), "Client Version: v1."),
            ("helm", ("version", "--short"), "v3."),
            ("cilium", ("version", "--client"), f"cilium-cli: v{pins['CILIUM_CLI_VERSION']} "),
        ):
            observed = (output(tool, *args) or "").partition("\n")[0]
            available = observed.startswith(version)
            checks.append(check(tool, available, version.strip(), observed, " ".join((tool, *args))))
            if tool == "kubectl" and available:
                checks.append(kubectl_skew(observed, pins["KIND_NODE"]))
    modules = spec.kernel_modules
    options = spec.kernel_options
    images = ("FRR_IMAGE", "HOST_IMAGE")
    if spec.multihoming:
        from scripts import render, render_mh

        if render_mh.settings(render.load_inventory())["dataplane"] == "native":
            modules += ("cls_fw", "act_skbedit")
            options += ("CONFIG_NET_TC_SKB_EXT",)
            images += ("FRR_MH_IMAGE",)
    for module in modules:
        status = kernel_module(module, host["kernel"], root)
        checks.append(check(f"kernel.{module}", status != "missing", "loaded, builtin or module", status,
                            f"/sys/module/{module}, /lib/modules/{host['kernel']}/modules.{{builtin,dep}}"))
    for option in options:
        state, observed = kernel_option(option, host["kernel"], root)
        checks.append(check(f"kernel.{option}", state == "enabled", "y or m", observed,
                            f"/boot/config-{host['kernel']}, /proc/config.gz", required=state != "unknown"))
    image_ids = {}
    for key in images:
        image = pins.get(key, "")
        image_ids[key] = output("docker", "image", "inspect", "--format", "{{.Id}}", image) if image else None
        build = f"make build-images LAB={lab}" if key == "FRR_MH_IMAGE" else "make build-images"
        checks.append(check(f"image.{key}", image_ids[key] is not None, f"{image or key} built ({build})",
                            image_ids[key], f"docker image inspect {image}", required=require_images))
    if image_ids.get("FRR_MH_IMAGE") is not None and all(c["passed"] for c in checks if c["required"]):
        label = f"efl.preflight={secrets.token_hex(16)}"
        argv = ("docker", "run", "--rm", "-i", "--label", label, "--pull", "never", "--network", "none",
                "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--entrypoint", "ip", image_ids["FRR_MH_IMAGE"],
                "-j", "-d", "-batch", "-")
        supported, observed = strict_lacp_readback(argv, label)
        checks.append(check("bond.lacp_strict", supported, STRICT_LACP, observed,
                            f"{' '.join(argv)} with stdin:\n{STRICT_BOND}"))
    labs = output("docker", "ps", "--filter", "label=containerlab", "--format", '{{.Label "containerlab"}}')
    return {
        "lab": lab,
        "host": host,
        "pins": pins,
        "running_labs": sorted(set((labs or "").split())),
        "checks": checks,
        "passed": all(c["passed"] for c in checks if c["required"]),
    }
