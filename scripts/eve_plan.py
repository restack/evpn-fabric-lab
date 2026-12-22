from __future__ import annotations

import argparse
import difflib
import os
import shutil
import sys
import tempfile
from pathlib import Path

from scripts import render
from scripts.runtime import ROOT

LAB = "03-evpn-l2"
PROFILES = ("base", "leaf3")
OUT = ROOT / "build" / "eve"
SKIPPED = ("topology.clab.yml",)
NONE = "-"


def inventory(profile: str, data: dict | None = None) -> tuple[dict, dict[str, str]]:
    data = render.load_inventory() if data is None else data
    if profile == "leaf3":
        return render.with_leaf3(data), {**render.SHAPE, render.LEAF3: "leaf"}
    return data, render.SHAPE


def rendered(profile: str, data: dict | None) -> tuple[render.Fabric, dict, dict[str, str]]:
    grown, shape = inventory(profile, data)
    fabric = render.parse_inventory(grown, shape)
    manifest, files = render.build(LAB, profile, grown, shape)
    return fabric, manifest, {name: text for name, text in files.items() if name not in SKIPPED}


def table(header: tuple[str, ...], rows: list[tuple]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    return lines + ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]


def cabling(fabric: render.Fabric) -> list[tuple]:
    rows = []
    for index, link in enumerate(fabric.links, 1):
        segment = str(link.subnet) if link.subnet else f"VLAN {fabric.vlan} untagged, VNI {fabric.vni}"
        rows.append((index, link.a, link.a_if, "", link.b, link.b_if, "", link.mtu, segment))
    return rows


def interfaces(fabric: render.Fabric, manifest: dict) -> list[tuple]:
    ends = {}
    for link in fabric.links:
        ends[link.a, link.a_if] = (link.b, link.b_if, link.mtu)
        ends[link.b, link.b_if] = (link.a, link.a_if, link.mtu)
    rows = []
    for node in fabric.nodes.values():
        if isinstance(node, render.Router):
            rows.append((node.name, "lo", NONE, ", ".join(f"{ip}/32" for ip in node.loopbacks), NONE, NONE, NONE))
        for port in fabric.ports(node.name):
            peer, peer_if, mtu = ends[node.name, port.name]
            if port.ip is not None:
                address, vni = f"{port.ip}/{port.prefixlen}", NONE
            elif node.role == "host":
                address, vni = f"{node.ip}/{fabric.subnet.prefixlen}", fabric.vni
            else:
                address, vni = NONE, fabric.vni
            rows.append((node.name, port.name, mtu, address, vni, node.mac if node.role == "host" else NONE, f"{peer} {peer_if}"))
        if node.role == "leaf":
            evpn = manifest["evpn"]
            rows.append((node.name, evpn["vxlan"], fabric.access_mtu, NONE, evpn["vni"], NONE, f"local {node.vtep}"))
    return rows


def changes(profile: str, base: dict[str, str], files: dict[str, str]) -> list[str]:
    lines = ["", "## Changes from base", ""]
    new = sorted(name for name in files if name not in base)
    lines.append(f"New files: {', '.join(new)}")
    for name in sorted(files):
        if name in base and name != "manifest.json" and base[name] != files[name]:
            diff = difflib.unified_diff(base[name].splitlines(), files[name].splitlines(), f"base/{name}", f"{profile}/{name}", lineterm="", n=0)
            lines += ["", f"### {name}", "", "```diff", *diff, "```"]
    return lines


def wiring(profile: str, fabric: render.Fabric, manifest: dict, files: dict[str, str], base: dict[str, str] | None) -> str:
    nodes = []
    for node in fabric.nodes.values():
        spec = manifest["nodes"][node.name]
        owned = ", ".join(name for name in sorted(files) if name.startswith(f"{node.name}/"))
        nodes.append((node.name, node.role, spec.get("asn", NONE), spec.get("router_id", NONE), spec.get("vtep") or NONE,
                      spec.get("rd", NONE), owned, ""))
    lines = [
        f"# {LAB} EVE-NG wiring: {profile}",
        "",
        f"Rendered from inventory/fabric.yaml by scripts/render.py with `make eve-plan LAB={LAB} EVE_PROFILE={profile}`: "
        f"{len(fabric.nodes)} nodes, {len(fabric.links)} links.",
        "Interface names are the Linux names the node files configure. Fill the empty EVE columns with the node IDs "
        "and ports EVE shows; this plan does not assign them.",
        "",
        "## Nodes",
        "",
        *table(("Node", "Role", "ASN", "Router ID", "VTEP", "RD", "Files", "EVE ID"), nodes),
        "",
        "## Cabling",
        "",
        *table(("#", "A node", "A interface", "A EVE port", "B node", "B interface", "B EVE port", "MTU", "Segment"),
               cabling(fabric)),
        "",
        "## Interfaces",
        "",
        *table(("Node", "Interface", "MTU", "IP/prefix", "VNI", "MAC", "Peer"), interfaces(fabric, manifest)),
    ]
    if base is not None:
        lines += changes(profile, base, files)
    return "\n".join(lines) + "\n"


def plan(lab: str, profile: str, data: dict | None = None) -> dict[str, str]:
    if lab != LAB:
        raise ValueError(f"EVE plans support only LAB={LAB}, not {lab!r}")
    if profile not in PROFILES:
        raise ValueError(f"unknown EVE_PROFILE {profile!r}; expected one of: {', '.join(PROFILES)}")
    fabric, manifest, files = rendered(profile, data)
    base = rendered("base", data)[2] if profile != "base" else None
    return {**files, "wiring.md": wiring(profile, fabric, manifest, files, base)}


def write(files: dict[str, str], out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{out.name}-", dir=out.parent))
    try:
        for relative, text in files.items():
            path = staging / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        if out.exists():
            shutil.rmtree(out)
        staging.rename(out)
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"Render the EVE-NG wiring plan for {LAB}.")
    parser.add_argument("--lab", default=os.environ.get("LAB", ""), help="lab name (env LAB)")
    parser.add_argument("--profile", default=os.environ.get("EVE_PROFILE") or "base", help="base or leaf3 (env EVE_PROFILE)")
    parser.add_argument("--out", type=Path, help="output directory, default build/eve/<lab>/<profile>")
    args = parser.parse_args(argv)
    try:
        files = plan(args.lab, args.profile)
    except ValueError as error:
        parser.error(str(error))
    out = args.out or OUT / LAB / args.profile
    write(files, out)
    print(out / "wiring.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
