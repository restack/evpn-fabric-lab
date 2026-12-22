from __future__ import annotations

import argparse
import io
import json
import os
import stat
import sys
import tarfile
import zipfile
from pathlib import Path
from xml.etree import ElementTree

from scripts import eve_plan, render
from scripts.runtime import ROOT

LAB = eve_plan.LAB
EXPORT = "export"
HOST_SUFFIX = "-eve-abscmd"
HEADER = b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
ZIP_TIME = (1980, 1, 1, 0, 0, 0)
IDS = {
    "base": ("spine1", "spine2", "leaf1", "leaf2", "hosta", "hostb"),
    "leaf3": ("spine1", "spine2", "leaf1", "leaf2", "leaf3", "hosta", "hostb"),
}
LAB_KEYS = {"name", "version", "scripttimeout", "countdown", "linkwidth", "lock", "grid", "author", "sat"}
NODE_KEYS = {"id", "name", "type", "template", "image", "ethernet", "ram", "cpu", "console", "e0dhcp", "dock_ipv6", "delay",
             "sat", "icon", "width", "config", "left", "top"}
INTERFACE_KEYS = {"id", "name", "type", "network_id", "vid", "labelpos", "stub", "width", "curviness", "beziercurviness",
                  "round", "midpoint", "srcpos", "dstpos"}
NETWORK_KEYS = {"id", "smart", "native_vlan", "vlan8021ad", "type", "name", "left", "top", "style", "linkstyle", "color",
                "label", "visibility", "icon", "width", "hideme", "l2filter_lldp", "l2filter_stp", "l2filter_cisco",
                "l2filter_lacp"}
NODE_VALUES = {"type": "docker", "template": "docker", "ram": "512", "cpu": "1", "console": "telnet", "e0dhcp": "0",
               "dock_ipv6": "0", "delay": "0", "sat": "-1", "config": "0"}
INTERFACE_VALUES = {"type": "ethernet", "vid": "1"}
NETWORK_VALUES = {"type": "bridge", "smart": "0", "native_vlan": "1", "vlan8021ad": "0", "l2filter_lldp": "0",
                  "l2filter_stp": "0", "l2filter_cisco": "0", "l2filter_lacp": "0"}


def named(profile: str) -> str:
    return f"efl-native-{profile}"


def tracked(path: Path) -> bytes:
    where = path.relative_to(ROOT)
    linked = [ROOT.joinpath(*where.parts[:depth]) for depth in range(1, len(where.parts) + 1)]
    if not path.exists() and not path.is_symlink():
        raise ValueError(f"{where} is missing")
    if any(item.is_symlink() for item in linked) or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"{where} is not a regular file in the repository")
    return path.read_bytes()


def shape(item: ElementTree.Element, tag: str, keys: set[str], children: tuple[str, ...] | str = ()) -> list:
    label = f"<{item.tag}" + "".join(f' {key}="{item.get(key)}"' for key in ("id", "name") if key in item.attrib) + ">"
    if item.tag != tag:
        raise ValueError(f"{label} is not the expected <{tag}>")
    if set(item.attrib) != keys:
        raise ValueError(f"{label} attributes {sorted(set(item.attrib) ^ keys)} differ from the EVE export")
    found = [child.tag for child in item]
    if found != (list(children) if isinstance(children, tuple) else [children] * len(found)):
        raise ValueError(f"{label} holds {found}, not {children}")
    if (item.tail or "").strip() or (tag != "description" and (item.text or "").strip()):
        raise ValueError(f"{label} carries stray text")
    return list(item)


def expect(label: str, field: str, found: str | None, wanted: str) -> None:
    if found != wanted:
        raise ValueError(f"{label} {field} is {found!r}, expected {wanted!r}")


def pinned(label: str, item: ElementTree.Element, values: dict[str, str]) -> None:
    for field, wanted in values.items():
        expect(label, field, item.get(field), wanted)


def check(profile: str, data: bytes, manifest: dict, images: dict[str, str]) -> None:
    if not data.startswith(HEADER) or data.count(b"<?") != 1 or b"<!" in data:
        raise ValueError("the export must be plain EVE XML: one XML declaration, no DOCTYPE, entities or comments")
    try:
        root = ElementTree.fromstring(data.decode())
    except (UnicodeDecodeError, ElementTree.ParseError) as error:
        raise ValueError(f"the export is not valid UTF-8 XML: {error}") from None
    description, topology = shape(root, "lab", LAB_KEYS, ("description", "topology"))
    expect("<lab>", "name", root.get("name"), named(profile))
    shape(description, "description", set())
    found_nodes, found_networks = shape(topology, "topology", set(), ("nodes", "networks"))

    nodes, links, ends = manifest["nodes"], manifest["links"], eve_plan.endpoints(manifest)
    found, order = shape(found_nodes, "nodes", set(), "node"), IDS[profile]
    if sorted(order) != sorted(nodes) or [node.get("name") for node in found] != list(order):
        raise ValueError(f"nodes {[node.get('name') for node in found]} differ from the EVE IDs {list(order)} of the plan")
    attached: dict[str, list[tuple[str, str]]] = {}
    for number, (node, name) in enumerate(zip(found, order), 1):
        label, spec = f"node {name}", nodes[name]
        interfaces = shape(node, "node", NODE_KEYS, "interface")
        expect(label, "id", node.get("id"), str(number))
        pinned(label, node, NODE_VALUES)
        expect(label, "image", node.get("image"), images["host"] + HOST_SUFFIX if spec["role"] == "host" else images["router"])
        planned = sorted((int(port[3:]) for node_name, port in ends if node_name == name))
        ports = []
        for interface in interfaces:
            shape(interface, "interface", INTERFACE_KEYS)
            port = interface.get("id")
            if not (port.isdigit() and port == str(int(port)) and int(port) > 0):
                raise ValueError(f"{label} interface id {port!r} is not a connected port number (eth0 stays unconnected)")
            expect(f"{label} port {port}", "name", interface.get("name"), f"eth{port}")
            pinned(f"{label} port {port}", interface, INTERFACE_VALUES)
            ports.append(int(port))
            attached.setdefault(interface.get("network_id"), []).append((name, f"eth{port}"))
        if ports != planned:
            raise ValueError(f"{label} ports {ports} differ from the plan {planned}")
        expect(label, "ethernet", node.get("ethernet"), str(planned[-1] + 1))

    found = shape(found_networks, "networks", set(), "network")
    if len(found) != len(links):
        raise ValueError(f"{len(found)} networks differ from the plan's {len(links)} links")
    for index, (network, link) in enumerate(zip(found, links), 1):
        label = f"network {index}"
        shape(network, "network", NETWORK_KEYS)
        expect(label, "id", network.get("id"), str(index))
        pinned(label, network, NETWORK_VALUES)
        expect(label, "name", network.get("name"), f"L{index}-{link['a']}.{link['a_if']}-{link['b']}.{link['b_if']}")
        members = sorted(attached.get(str(index), []))
        if members != sorted([(link["a"], link["a_if"]), (link["b"], link["b_if"])]):
            raise ValueError(f"{label} joins {members}, not {link['a']} {link['a_if']} and {link['b']} {link['b_if']}")


def archive(name: str, data: bytes) -> bytes:
    info = zipfile.ZipInfo(name, ZIP_TIME)
    info.create_system, info.external_attr = 3, (stat.S_IFREG | 0o644) << 16
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as handle:
        handle.writestr(info, data)
    return buffer.getvalue()


def bundle(folder: str, files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:", format=tarfile.USTAR_FORMAT) as handle:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(f"{folder}/{name}")
            info.size, info.mode, info.mtime, info.uid, info.gid, info.uname, info.gname = len(data), 0o644, 0, 0, 0, "", ""
            handle.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def export(profile: str, plan: dict[str, str]) -> dict[str, bytes]:
    name = named(profile)
    source = tracked(ROOT / "labs" / LAB / "eve" / f"{name}.unl")
    images = render.load_images()
    check(profile, source, json.loads(plan["manifest.json"]), images)
    files = {path: text.encode() for path, text in plan.items()}
    setup = {
        **files,
        eve_plan.RECORD: eve_plan.record(files),
        "restore.py": tracked(ROOT / "scripts" / "eve_restore.py"),
        "host/Dockerfile": f'FROM {images["host"]}\nCMD ["/bin/sleep", "infinity"]\n'.encode(),
    }
    return {f"{name}.zip": archive(f"{name}.unl", source), f"{name}-setup.tar": bundle(name, setup)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"Package the EVE-NG export of {LAB} into build/eve/{LAB}/<profile>/{EXPORT}.")
    parser.add_argument("--lab", default=os.environ.get("LAB", ""), help="lab name (env LAB)")
    parser.add_argument("--profile", default=os.environ.get("EVE_PROFILE") or "base", help="base or leaf3 (env EVE_PROFILE)")
    args = parser.parse_args(argv)
    try:
        plan = eve_plan.plan(args.lab, args.profile)
    except ValueError as error:
        parser.error(str(error))
    out = eve_plan.OUT / LAB / args.profile / EXPORT
    try:
        artifacts = export(args.profile, plan)
        eve_plan.write(artifacts, out, "this export and from the last one make eve-export recorded")
    except (OSError, ValueError, RuntimeError) as error:
        print(f"eve-export: {error}", file=sys.stderr)
        return 1
    for name, data in artifacts.items():
        print(f"{eve_plan.digest(data)}  {out / name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
