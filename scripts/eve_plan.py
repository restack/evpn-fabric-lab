from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import sys
import tempfile
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from scripts import render
from scripts.runtime import ROOT

LAB = "03-evpn-l2"
PROFILES = ("base", "leaf3")
OUT = ROOT / "build" / "eve"
SKIPPED = ("topology.clab.yml",)
WIRING = "wiring.md"
RECORD = ".eve-plan.json"
ROUTED_PREFIX = 31
NONE = "-"


def rendered(profile: str, data: dict) -> tuple[dict, dict[str, str]]:
    shape = render.SHAPE
    if profile == "leaf3":
        data, shape = render.with_leaf3(data), {**render.SHAPE, render.LEAF3: "leaf"}
    manifest, files = render.build(LAB, profile, data, shape)
    return manifest, {name: text for name, text in files.items() if name not in SKIPPED}


def endpoints(manifest: dict) -> dict[tuple[str, str], dict]:
    found: dict[tuple[str, str], dict] = {}
    for index, link in enumerate(manifest["links"], 1):
        for side, other in (("a", "b"), ("b", "a")):
            end = (link[side], link[f"{side}_if"])
            if end[0] not in manifest["nodes"]:
                raise ValueError(f"link {index}: unknown node {end[0]!r}")
            if end in found:
                raise ValueError(f"link {index}: {end[0]} {end[1]} is already cabled by link {found[end]['index']}")
            found[end] = {"index": index, "ip": link[f"{side}_ip"], "peer": link[other], "peer_if": link[f"{other}_if"],
                          "mtu": link["mtu"]}
    return found


def subnet(link: dict) -> IPv4Network | None:
    if link["a_ip"] is None and link["b_ip"] is None:
        return None
    network = IPv4Network(f"{link['a_ip']}/{ROUTED_PREFIX}", strict=False)
    if [IPv4Address(link["a_ip"]), IPv4Address(link["b_ip"])] != list(network):
        raise ValueError(f"{link['a']} {link['a_if']} to {link['b']} {link['b_if']}: {link['a_ip']} and {link['b_ip']} "
                         f"are not the two ends of a /{ROUTED_PREFIX}")
    return network


def table(header: tuple[str, ...], rows: list[tuple]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    return lines + ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]


def tables(manifest: dict, files: dict[str, str]) -> tuple[list[tuple], list[tuple], list[tuple]]:
    ends = endpoints(manifest)
    nodes, evpn = manifest["nodes"], manifest["evpn"]
    access = f"VLAN {evpn['vlan']} untagged, VNI {evpn['vni']}"
    [access_mtu] = {link["mtu"] for link in manifest["links"] if subnet(link) is None}
    [host_prefix] = {address.split("/")[1] for address in manifest["svi"]["addresses"].values()}

    node_rows = []
    for name, spec in nodes.items():
        owned = ", ".join(path for path in sorted(files) if path.startswith(f"{name}/"))
        node_rows.append((name, spec["role"], spec.get("asn", NONE), spec.get("router_id", NONE), spec.get("vtep") or NONE,
                          spec.get("rd", NONE), owned, ""))
    cable_rows = [
        (index, link["a"], link["a_if"], "", link["b"], link["b_if"], "", link["mtu"], subnet(link) or access)
        for index, link in enumerate(manifest["links"], 1)
    ]
    port_rows = []
    for name, spec in nodes.items():
        role = spec["role"]
        if role != "host":
            loopbacks = [spec["router_id"], *([spec["vtep"]] if spec.get("vtep") else [])]
            port_rows.append((name, "lo", NONE, ", ".join(f"{ip}/32" for ip in loopbacks), NONE, NONE, NONE))
        for (node, port), end in ends.items():
            if node != name:
                continue
            if end["ip"] is not None:
                address, vni = f"{end['ip']}/{ROUTED_PREFIX}", NONE
            elif role == "host":
                address, vni = f"{spec['ip']}/{host_prefix}", evpn["vni"]
            else:
                address, vni = NONE, evpn["vni"]
            mac = spec["mac"] if role == "host" else NONE
            port_rows.append((name, port, end["mtu"], address, vni, mac, f"{end['peer']} {end['peer_if']}"))
        if role == "leaf":
            port_rows.append((name, evpn["vxlan"], access_mtu, NONE, evpn["vni"], NONE, f"local {spec['vtep']}"))
    return node_rows, cable_rows, port_rows


def changes(profile: str, base: dict[str, str], files: dict[str, str]) -> list[str]:
    lines = ["", "## Changes from base", "", f"New files: {', '.join(sorted(name for name in files if name not in base))}"]
    for name in sorted(files):
        if name in base and name != "manifest.json" and base[name] != files[name]:
            diff = difflib.unified_diff(base[name].splitlines(), files[name].splitlines(), f"base/{name}", f"{profile}/{name}",
                                        lineterm="", n=0)
            lines += ["", f"### {name}", "", "```diff", *diff, "```"]
    return lines


def wiring(profile: str, manifest: dict, files: dict[str, str], base: dict[str, str] | None) -> str:
    node_rows, cable_rows, port_rows = tables(manifest, files)
    lines = [
        f"# {LAB} EVE-NG wiring: {profile}",
        "",
        f"Rendered from inventory/fabric.yaml by scripts/render.py with `make eve-plan LAB={LAB} EVE_PROFILE={profile}`: "
        f"{len(manifest['nodes'])} nodes, {len(manifest['links'])} links.",
        "Interface names are the Linux names the node files configure. This plan does not assign EVE node IDs or ports.",
        "Copy this file to a name of your own before you fill the empty EVE columns. make eve-plan rewrites only the files "
        "it generated and refuses to overwrite one that was edited.",
        "",
        "## Nodes",
        "",
        *table(("Node", "Role", "ASN", "Router ID", "VTEP", "RD", "Files", "EVE ID"), node_rows),
        "",
        "## Cabling",
        "",
        *table(("#", "A node", "A interface", "A EVE port", "B node", "B interface", "B EVE port", "MTU", "Segment"), cable_rows),
        "",
        "## Interfaces",
        "",
        *table(("Node", "Interface", "MTU", "IP/prefix", "VNI", "MAC", "Peer"), port_rows),
    ]
    if base is not None:
        lines += changes(profile, base, files)
    return "\n".join(lines) + "\n"


def plan(lab: str, profile: str, data: dict | None = None) -> dict[str, str]:
    if lab != LAB:
        raise ValueError(f"EVE plans support only LAB={LAB}, not {lab!r}")
    if profile not in PROFILES:
        raise ValueError(f"unknown EVE_PROFILE {profile!r}; expected one of: {', '.join(PROFILES)}")
    data = render.load_inventory() if data is None else data
    manifest, files = rendered(profile, data)
    base = rendered("base", data)[1] if profile != "base" else None
    return {**files, WIRING: wiring(profile, manifest, files, base)}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def recorded(out: Path) -> dict:
    try:
        record = json.loads((out / RECORD).read_text())
    except (OSError, ValueError):
        return {}
    return record if isinstance(record, dict) else {}


def replace(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(temp, 0o644)
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise


def redirects(out: Path, names: list[str]) -> list[str]:
    anchor = OUT.parent
    directories = {anchor}
    for name in names:
        parts = (out / name).relative_to(anchor).parts[:-1]
        directories.update(anchor.joinpath(*parts[:depth]) for depth in range(1, len(parts) + 1))
    bad = {path for path in directories if path.is_symlink() or (path.exists() and not path.is_dir())}
    files = [
        name for name in names if not bad.intersection((out / name).parents)
        and ((out / name).is_symlink() or ((out / name).exists() and not (out / name).is_file()))
    ]
    return [f"{path} (not a plain directory)" for path in sorted(bad)] + [f"{name} (not a regular file under {out})" for name in files]


def record(files: dict[str, bytes]) -> bytes:
    return (json.dumps({name: digest(data) for name, data in sorted(files.items())}, indent=2) + "\n").encode()


def write(files: dict[str, str | bytes], out: Path,
          differs: str = "this plan and from the last one make eve-plan recorded") -> None:
    files = {name: data if isinstance(data, bytes) else data.encode() for name, data in files.items()}
    blocked = redirects(out, [*sorted(files), RECORD])
    if not blocked:
        previous = recorded(out)
        blocked = [
            f"{name} (differs from {differs})"
            for name, data in sorted(files.items())
            if (out / name).exists() and digest((out / name).read_bytes()) not in (previous.get(name), digest(data))
        ]
    if blocked:
        raise RuntimeError(f"refusing to overwrite in {out}: {'; '.join(blocked)}. "
                           "Keep your copy elsewhere and remove the file to regenerate it.")
    for name, data in files.items():
        replace(out / name, data)
    replace(out / RECORD, record(files))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"Render the EVE-NG wiring plan for {LAB} into build/eve/{LAB}/<profile>.")
    parser.add_argument("--lab", default=os.environ.get("LAB", ""), help="lab name (env LAB)")
    parser.add_argument("--profile", default=os.environ.get("EVE_PROFILE") or "base", help="base or leaf3 (env EVE_PROFILE)")
    args = parser.parse_args(argv)
    try:
        files = plan(args.lab, args.profile)
    except ValueError as error:
        parser.error(str(error))
    out = OUT / LAB / args.profile
    try:
        write(files, out)
    except (OSError, RuntimeError) as error:
        print(f"eve-plan: {error}", file=sys.stderr)
        return 1
    print(out / WIRING)
    return 0


if __name__ == "__main__":
    sys.exit(main())
