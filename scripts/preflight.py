"""Read-only host capability probe for one lab. It never loads modules or changes the host."""

from __future__ import annotations

import grp
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from scripts.runtime import ROOT, check_lab

MODULES = {"00-compatibility": ("veth", "bridge", "vxlan"), "01-l3-clos": ("veth",)}


def read_versions(path: Path = ROOT / "versions.env") -> dict[str, str]:
    pins = {}
    for line in path.read_text().splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and not key.startswith("#"):
            pins[key.strip()] = value.strip()
    return pins


def output(*argv: str) -> str | None:
    """Stdout of a read-only probe, or None when the tool is missing or fails."""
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


def kernel_module(name: str, release: str, root: Path = Path("/")) -> str:
    """loaded, builtin, module (installed but not loaded) or missing."""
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


def privilege(euid: int, clab: os.stat_result | None, groups: list[int], admins_gid: int | None) -> str | None:
    """Why this process may deploy labs, or None when it may not."""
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


def run(lab: str, root: Path = Path("/"), require_images: bool = False) -> dict:
    """Standalone preflight runs before make build-images, so images are advisory unless required."""
    check_lab(lab)
    pins = read_versions()
    host = host_versions()
    clab = shutil.which("containerlab")
    try:
        admins_gid = grp.getgrnam("clab_admins").gr_gid
    except KeyError:
        admins_gid = None
    reason = privilege(os.geteuid(), os.stat(clab) if clab else None, os.getgroups(), admins_gid)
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
    ]
    for module in MODULES[lab]:
        status = kernel_module(module, host["kernel"], root)
        checks.append(check(f"kernel.{module}", status != "missing", "loaded, builtin or module", status,
                            f"/sys/module/{module}, /lib/modules/{host['kernel']}/modules.{{builtin,dep}}"))
    for key in ("FRR_IMAGE", "HOST_IMAGE"):
        image = pins.get(key, "")
        image_id = output("docker", "image", "inspect", "--format", "{{.Id}}", image) if image else None
        checks.append(check(f"image.{key}", image_id is not None, f"{image} built (make build-images)",
                            image_id, f"docker image inspect {image}", required=require_images))
    labs = output("docker", "ps", "--filter", "label=containerlab", "--format", '{{.Label "containerlab"}}')
    return {
        "lab": lab,
        "host": host,
        "pins": pins,
        "running_labs": sorted(set((labs or "").split())),
        "checks": checks,
        "passed": all(c["passed"] for c in checks if c["required"]),
    }
