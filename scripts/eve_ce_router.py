from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import uuid
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, ip_network
from pathlib import Path

if __package__:
    from scripts import eve_restore as base
else:
    import eve_restore as base

Stop = base.Stop
LAB = "04-irb-external"
NAME = "ce1"
EVE_ID = 1
PROG = "router.py"
FILES = {"router.py", "eve_restore.py", "manifest.json", f"{NAME}/frr.conf", f"{NAME}/bootstrap.sh"}
MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
LOCAL = "(unspec)"
ROUTE_KEYS = ("type", "table", "dst", "gateway", "dev", "protocol", "scope", "prefsrc")
SHOWN = 300


@dataclass
class Ce:
    node: base.Node
    asn: int
    border: str
    peer: str
    peer_asn: int
    border_mac: str
    port: str
    ip: str
    prefixes: tuple[str, str]
    returned: str
    image: str


class Eve(base.Eve):
    def recovery(self) -> str:
        if self.configured:
            return (f"FRR configuration was sent to {NAME}. Do not rerun on this lab: in EVE stop only this lab and keep it for "
                    f"inspection, build a fresh lab with one {NAME} node (EVE ID {EVE_ID}) whose eth1 alone is on an isolated "
                    "Cloud1, start it, and run --mode full with its new lab ID.")
        return super().recovery()


def canonical(value, kind=IPv4Address) -> str:
    if type(value) is not str or str(kind(value)) != value:
        raise ValueError(f"{value!r} is not a canonical {kind.__name__}")
    return value


def asn(value) -> int:
    if type(value) is not int or not 0 < value < 2 ** 32:
        raise ValueError(f"{value!r} is not an ASN")
    return value


def planned(manifest: dict) -> tuple[Ce, list[str], list[str]]:
    nodes, external = manifest["nodes"], manifest["irb"]["external"]
    spec, border = nodes[NAME], external["border"]
    if manifest["lab"] != LAB or external["ce"] != NAME or spec["role"] != "ce" or nodes[border]["role"] != "leaf":
        raise ValueError(NAME)
    image, supported = spec.get("image"), base.IMAGES["router"]
    if image != supported:
        raise Stop(f"manifest.json pins {NAME} to image {image!r}, but this tool supports only {supported}; set "
                   f"FRR_IMAGE={supported} in versions.env, run make eve-ce-plan and unpack the new plan")
    [link] = [row for row in manifest["links"] if NAME in (row["a"], row["b"])]
    side, other = ("a", "b") if link["a"] == NAME else ("b", "a")
    port, mtu = link[f"{side}_if"], link["mtu"]
    if border != "border1" or link[f"{other}_if"] != "eth3" or external["border_mac"] != "02:00:00:00:04:04":
        raise ValueError(border)
    if link[other] != border or port != "eth1" or type(mtu) is not int or mtu != base.FRESH_MTU:
        raise Stop(f"manifest.json cables {NAME} port {port!r} at MTU {mtu!r} to {link[other]!r}; this tool restores one eth1 "
                   f"port at MTU {base.FRESH_MTU} to {border}")
    ip, peer = canonical(link[f"{side}_ip"]), canonical(link[f"{other}_ip"])
    if sorted([IPv4Address(ip), IPv4Address(peer)]) != list(IPv4Network(f"{ip}/31", strict=False)):
        raise ValueError(ip)
    router_id, mac = canonical(spec["router_id"]), external["ce_mac"]
    if type(mac) is not str or not MAC.fullmatch(mac):
        raise ValueError(mac)
    prefixes = (canonical(external["approved"], IPv4Network), canonical(external["rejected"], IPv4Network))
    targets = []
    for key, prefix in zip(("approved_ip", "rejected_ip"), prefixes):
        network = IPv4Network(prefix)
        if IPv4Address(canonical(external[key])) not in network:
            raise ValueError(key)
        targets.append(f"{external[key]}/{network.prefixlen}")
    returned = canonical(external["return_prefix"], IPv4Network)
    addresses = {f"lo {router_id}/32", *(f"lo {target}" for target in targets), f"{port} {ip}/31"}
    node = base.Node(NAME, EVE_ID, "ce", {port: mtu}, addresses, [], None, mac)
    ce = Ce(node, asn(spec["asn"]), border, peer, asn(nodes[border]["asn"]), external["border_mac"], port, ip, prefixes, returned,
            image)
    linux = ["ip link set lo up", f"ip addr add {router_id}/32 dev lo", *(f"ip addr add {target} dev lo" for target in targets),
             f"ip link set {port} address {mac}", f"ip addr add {ip}/31 dev {port}", f"ip link set {port} up"]
    frr = ["frr defaults traditional", f"hostname {NAME}", "log file /tmp/frr.log informational",
           *(f"ip prefix-list SEND seq {index * 10} permit {prefix}" for index, prefix in enumerate(prefixes, 1)),
           f"ip prefix-list RETURN seq 10 permit {returned}", f"router bgp {ce.asn}", f" bgp router-id {router_id}",
           " timers bgp 3 9", f" neighbor {peer} remote-as {ce.peer_asn}", " address-family ipv4 unicast",
           *(f"  network {prefix}" for prefix in prefixes), f"  neighbor {peer} prefix-list SEND out",
           f"  neighbor {peer} prefix-list RETURN in", " exit-address-family", "exit"]
    return ce, linux, frr


def same(name: str, data: bytes, lines: list[str]) -> None:
    found = data.decode(errors="replace").split("\n")
    if found != lines:
        index = next((i for i, (a, b) in enumerate(zip(found, lines)) if a != b), min(len(found), len(lines)))
        got, want = (row[index] if index < len(row) else "<end of file>" for row in (found, lines))
        raise Stop(f"{name} line {index + 1} is {got!r}, but the CE template filled from manifest.json gives {want!r}")


def load(directory: Path) -> Ce:
    path = directory / base.RECORD
    try:
        record = json.loads(path.read_bytes())
    except (OSError, ValueError) as error:
        raise Stop(f"cannot read {path} ({error}); run this inside the unpacked plan directory") from None
    if not isinstance(record, dict) or set(record) != FILES:
        raise Stop(f"{base.RECORD} does not list exactly {sorted(FILES)}; unpack a fresh copy of the plan")

    def sealed(name: str) -> bytes:
        try:
            data = (directory / name).read_bytes()
        except OSError as error:
            raise Stop(f"cannot read {name}: {error}") from None
        if record[name] != hashlib.sha256(data).hexdigest():
            raise Stop(f"{name} does not match {base.RECORD}: it was edited or comes from another plan; unpack a fresh copy")
        return data

    sealed("router.py")
    sealed("eve_restore.py")
    try:
        ce, linux, frr = planned(json.loads(sealed("manifest.json")))
    except (KeyError, TypeError, ValueError, AttributeError):
        raise Stop(f"manifest.json is not the {LAB} plan with {NAME} cabled once to its border") from None
    same(f"{NAME}/bootstrap.sh", sealed(f"{NAME}/bootstrap.sh"), [*base.HEAD, *linux, *base.FRR_TAIL, ""])
    ce.node.frr = sealed(f"{NAME}/frr.conf")
    same(f"{NAME}/frr.conf", ce.node.frr, [*frr, ""])
    ce.node.script = "\n".join([*base.HEAD, *linux, ""]).encode()
    ce.node.view = base.effective(ce.node.frr.decode(), ce.peer)
    return ce


def image_id(output: str, tag: str) -> str:
    rows = base.json_list(output, "docker image inspect")
    if len(rows) == 1:
        tags, image = rows[0].get("RepoTags"), rows[0].get("Id")
        if isinstance(tags, list) and tag in tags and isinstance(image, str) and base.IMAGE_ID.fullmatch(image):
            return image
    raise Stop(f"the local image must be {tag} with a sha256 ID")


def frr_version(output: str) -> str:
    match = re.match(r"FRRouting (\S+)", output.strip())
    if not match:
        raise Stop("could not read the FRR version from `show version`")
    return match[1]


def container(eve: Eve, node: base.Node, lab_id: str, tag: str) -> str:
    name = f"{lab_id}-0-{EVE_ID}"
    listed = eve.docker("ps", "-a", "--no-trunc", "--filter", f"name={lab_id}", "--format", "{{.Names}}", what="listing the lab")
    found = sorted(item for item in listed.split() if item.startswith(f"{lab_id}-0-"))
    if found != [name]:
        raise Stop(f"lab {lab_id} pod 0 has containers {found or 'none'}, but this plan needs exactly {name} ({NAME}); check "
                   f"the lab ID and that {NAME} is the lab's only node")
    local = image_id(eve.docker("image", "inspect", tag, what="inspecting the image"), tag)
    rows = base.json_list(eve.docker("inspect", "--type", "container", name, what="inspecting the container"), "docker inspect")
    if len(rows) != 1 or rows[0].get("Name") != f"/{name}":
        raise Stop(f"docker inspect did not return exactly the container {name}")
    node.container = base.identity(rows[0], node, tag, local)
    return local


def precheck(eve: Eve, ce: Ce, lab_id: str, mode: str) -> str:
    node = ce.node
    image = container(eve, node, lab_id, ce.image)
    if eve.exec(node, "hostname").strip() != NAME:
        raise Stop(f"{NAME}: the container reports another hostname")
    links, addresses = base.observe(eve, node)
    expected = base.FIXED | set(node.ports)
    if set(links) != expected or any(base.kind(links[name]) != "veth" for name in expected - {"lo"}):
        raise Stop(f"{NAME} (EVE node {EVE_ID}) has interfaces {sorted(links)}, but the plan needs exactly {sorted(expected)} "
                   "with veth ports; check the lab ID and the node's interface count")
    if "LOWER_UP" in (links["eth0"].get("flags") or []):
        raise Stop(f"{NAME} eth0 has a carrier; leave eth0 unconnected in EVE so {NAME} reaches only Cloud1 on {ce.port}")
    if mode != "verify":
        dirty = sorted(addresses) + [f"{port} MTU {links[port].get('mtu')}" for port in node.ports
                                     if links[port].get("mtu") != base.FRESH_MTU]
        if dirty:
            raise Stop(f"{NAME} is not freshly started ({'; '.join(dirty)}). In EVE stop and start {NAME} only, which keeps its "
                       "container and saved FRR configuration, then rerun")
    base.daemons(eve, node)
    config = base.running(eve, node, ce.peer)
    if mode == "full" and config["router bgp"]:
        raise Stop(f"{NAME} FRR already has `{config['router bgp'][0]}`, so this is not a fresh lab; after a stop/start use "
                   "--mode linux")
    version = frr_version(eve.exec(node, "vtysh", "-c", "show version"))
    print(f"checked lab {lab_id} pod 0: {EVE_ID} {NAME} {node.container[:12]} image {ce.image} {image} FRR {version}")
    return base.drift(node, config) if mode != "full" else ""


def linux_state(eve: Eve, ce: Ce) -> None:
    base.verify(eve, base.Plan(LAB, [ce.node], "", "", 0, base.FRESH_MTU), ce.node)


def show(eve: Eve, node: base.Node, command: str) -> dict:
    output = eve.exec(node, "vtysh", "-c", command)
    try:
        reply = json.loads(output)
    except ValueError:
        reply = None
    if not isinstance(reply, dict):
        raise Stop(f"{NAME}: `vtysh -c '{command}'` printed {output.strip()[:80]!r}, not a JSON object")
    return reply


def pick(item: dict, *keys: str) -> dict:
    return {key: item[key] for key in keys if key in item}


def path(item: dict) -> dict:
    return {"peer": item["peerId"], "nexthops": [hop["ip"] for hop in item["nexthops"]], **pick(item, "path", "valid", "bestpath")}


def rib(entry: dict) -> dict:
    return {**pick(entry, "protocol", "selected", "installed"),
            "nexthops": [pick(hop, "ip", "interfaceName", "active", "fib") for hop in entry["nexthops"]]}


def route(item: dict) -> dict:
    dst = item["dst"]
    return {**pick(item, *ROUTE_KEYS), "dst": dst if dst == "default" else str(ip_network(dst))}


def expected(ce: Ce) -> dict:
    local = [{"peer": LOCAL, "nexthops": ["0.0.0.0"], "path": "", "valid": True, "bestpath": True}]
    connected = str(IPv4Network(f"{ce.ip}/31", strict=False))
    return {
        "session": {"vrfName": "default", "as": ce.asn,
                    "peers": {ce.peer: {"remoteAs": ce.peer_asn, "localAs": ce.asn, "state": "Established"}}},
        "neighbor": [ce.border_mac],
        "advertised": {"routes": sorted(ce.prefixes), "total": len(ce.prefixes)},
        "originated": {prefix: local for prefix in ce.prefixes},
        "learned": {ce.returned: [{"peer": ce.peer, "nexthops": [ce.peer], "path": str(ce.peer_asn), "valid": True,
                                   "bestpath": True}]},
        "rib": {ce.returned: [{"protocol": "bgp", "selected": True, "installed": True,
                               "nexthops": [{"ip": ce.peer, "interfaceName": ce.port, "active": True, "fib": True}]}]},
        "kernel": sorted([{"dst": connected, "dev": ce.port, "protocol": "kernel", "scope": "link", "prefsrc": ce.ip},
                          {"dst": ce.returned, "gateway": ce.peer, "dev": ce.port, "protocol": "bgp"}], key=lambda item: item["dst"]),
    }


def observed(eve: Eve, ce: Ce) -> dict:
    node = ce.node
    summary = show(eve, node, "show bgp ipv4 unicast summary json")
    sent = show(eve, node, f"show bgp ipv4 unicast neighbors {ce.peer} advertised-routes json")
    paths = {prefix: [path(item) for item in items] for prefix, items in show(eve, node, "show bgp ipv4 unicast json")["routes"].items()}
    table = show(eve, node, "show ip route json")
    kernel = base.json_list(eve.exec(node, "ip", "-j", "route", "show", "table", "all"), f"{NAME} ip route")
    neighbors = base.json_list(eve.exec(node, "ip", "-j", "neigh", "show", "dev", ce.port), f"{NAME} ip neigh")
    learned = {prefix: [item for item in items if item["peer"] != LOCAL] for prefix, items in paths.items()}
    return {
        "session": {"vrfName": summary["vrfName"], "as": summary["as"],
                    "peers": {ip: pick(row, "remoteAs", "localAs", "state") for ip, row in summary["peers"].items()}},
        "neighbor": [row.get("lladdr") for row in neighbors if row.get("dst") == ce.peer],
        "advertised": {"routes": sorted(sent["advertisedRoutes"]), "total": sent["totalPrefixCounter"]},
        "originated": {prefix: paths.get(prefix, []) for prefix in ce.prefixes},
        "learned": {prefix: items for prefix, items in learned.items() if items},
        "rib": {prefix: [rib(entry) for entry in entries] for prefix, entries in table.items()
                if any(entry["protocol"] not in ("connected", "local") for entry in entries)},
        "kernel": sorted((route(item) for item in kernel if item.get("table") != "local" and ":" not in item["dst"]),
                         key=lambda item: item["dst"]),
    }


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)[:SHOWN]


def verify(eve: Eve, ce: Ce) -> None:
    linux_state(eve, ce)
    want = expected(ce)
    try:
        found = observed(eve, ce)
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        raise Stop(f"{NAME}: FRR or ip printed JSON without the fields this check reads ({type(error).__name__}: {error})") from None
    problems = [f"{key} expected {compact(want[key])}, found {compact(found[key])}" for key in want if found[key] != want[key]]
    if problems:
        raise Stop(f"{NAME} routing does not match the plan: {'; '.join(problems)}. If hosta is not primed yet or BGP is still "
                   "converging, prime hosta and rerun --mode verify, which changes nothing")


def restore(directory: Path, lab_id: str, mode: str, check_only: bool, eve: Eve) -> None:
    ce = load(directory)
    node = ce.node
    print(f"plan {LAB} {NAME}: files match {base.RECORD}")
    problem = precheck(eve, ce, lab_id, mode)
    if problem and (mode != "verify" or check_only):
        raise Stop(f"{problem}. --mode {mode} needs the configuration --mode full saved, and a fresh lab needs --mode full")
    if check_only:
        print(f"check only: ready for --mode {mode}; nothing was changed")
        return
    if mode == "verify":
        if problem:
            print(f"policy {NAME}: {problem}", file=sys.stderr)
        else:
            print(f"policy {NAME}: SEND, RETURN and BGP configuration match the plan")
        verify(eve, ce)
        print(f"routing {NAME}: BGP to {ce.border} {ce.peer} AS {ce.peer_asn} Established, advertises exactly "
              f"{' and '.join(sorted(ce.prefixes))}, best {ce.returned} via {ce.peer} installed on {ce.port}; nothing was changed")
        if problem:
            raise Stop("Routing matches the plan but the CE configuration does not")
        return
    if mode == "full":
        if eve.exec(node, "tee", base.STAGED, data=node.frr) != node.frr.decode(errors="replace"):
            raise Stop(f"{NAME}: {base.STAGED} does not hold the plan's frr.conf")
        base.vtysh(eve, node, "-C", "-f", base.STAGED)
        print(f"validated frr.conf with vtysh -C on {NAME}")
    eve.changed.append(NAME)
    eve.exec(node, "sh", "-s", data=node.script)
    linux_state(eve, ce)
    print(f"linux {NAME}: addresses, MAC, MTU and {ce.port} up match the plan")
    if mode == "full":
        eve.configured.append(NAME)
        base.vtysh(eve, node, "-f", base.STAGED)
        if "saved to /etc/frr/" not in base.vtysh(eve, node, "-c", "write memory"):
            raise Stop(f"{NAME}: `write memory` did not report a saved configuration")
        base.daemons(eve, node)
        problem = base.drift(node, base.running(eve, node, ce.peer))
        if problem:
            raise Stop(f"after vtysh -f, {problem}")
        print(f"frr {NAME}: applied, saved, one daemon each")
    print(f"restore --mode {mode} of lab {lab_id} ({NAME}) done; this checked node state only, not the BGP session; once "
          f"{ce.border} is up and hosta primed, run --mode verify")


def main(argv: list[str] | None = None, run=base.call) -> int:
    parser = argparse.ArgumentParser(prog=PROG, description=f"Restore or verify the {LAB} {NAME} plan in the current directory on "
                                     f"EVE node {EVE_ID} of one EVE lab in pod 0.")
    parser.add_argument("--lab-id", required=True, help="the EVE lab UUID, lowercase, exactly as EVE shows it")
    parser.add_argument("--mode", required=True, choices=("full", "linux", "verify"),
                        help="full on a fresh lab, linux after a stop/start of a lab restored with full, verify to read the CE policy and routing state")
    parser.add_argument("--check", action="store_true", help="run only the read-only checks")
    args = parser.parse_args(argv)
    try:
        lab_id = str(uuid.UUID(args.lab_id))
    except ValueError:
        lab_id = None
    if lab_id != args.lab_id:
        parser.error(f"--lab-id {args.lab_id!r} is not a lowercase 8-4-4-4-12 UUID")
    eve = Eve(run)
    try:
        restore(Path.cwd(), args.lab_id, args.mode, args.check, eve)
    except Stop as error:
        print(f"{PROG}: {error}", file=sys.stderr)
        print(f"{PROG}: {eve.recovery()}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(f"{PROG}: interrupted; a command already sent to {NAME} may still finish inside it.", file=sys.stderr)
        print(f"{PROG}: {eve.recovery()}", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
