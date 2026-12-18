from __future__ import annotations

import json
from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv4Network

from scripts import fault_probe
from scripts.fault_wire import ICMP_IPV4_HEADERS, edge
from scripts.runtime import LABS
from scripts.tenants import pair


@dataclass(frozen=True)
class Flow:
    node: str
    src: str
    target: str
    dst: str
    pattern: str
    expect: fault_probe.Outcome = "uninterrupted"
    payload: int = fault_probe.PAYLOAD_BYTES
    pmtu: str | None = None
    launch_delay_s: float = 0.0


def matches(expected: object, observed: object) -> bool:
    return json.dumps(expected, sort_keys=True, allow_nan=False) == json.dumps(observed, sort_keys=True, allow_nan=False)


def link(m: dict, a: str, b: str) -> dict:
    (row,) = (x for x in m["links"] if x["a"] == a and x["b"] == b)
    return row


def validate(m: dict) -> None:
    try:
        if not LABS[m["lab"]].convergence or m["evpn"]["df"] != "set":
            raise ValueError("expected a Lab 07 convergence fabric with outer DF configured")
        tenants = pair(m)
        irb, segment, nodes = m["irb"], m["convergence"], m["nodes"]
        a = tenants[0]
        if irb["case"] != "external" or any(irb[key] != a[key] for key in ("vrf", "table", "l3vni", "l3rt", "l3svi", "l3vlan")):
            raise ValueError("the CE must be in the first routed tenant")
        for leaf, row in a["access"].items():
            attachment = {k: v for k, v in row.items() if k not in ("rd", "host_if", "port")}
            if irb["access"][leaf] != attachment:
                raise ValueError(f"IRB and tenant attachment differ on {leaf}")
        ext = irb["external"]
        if (ext["border"], ext["ce"], ext["return_prefix"]) != ("border1", "ce1", f"{nodes['hosta']['ip']}/32"):
            raise ValueError("expected a return route for hosta alone via border1")
        link(m, ext["border"], ext["ce"])
        if IPv4Network(ext["approved"]).overlaps(IPv4Network(ext["rejected"])) or any(
            IPv4Address(ext[key + "_ip"]) not in IPv4Network(ext[key]) for key in ("approved", "rejected")
        ):
            raise ValueError("invalid CE probe destinations")
        for leaf, host in (("leaf1", "hoste"), ("leaf2", "hostf"), ("border1", "hostf")):
            link(m, leaf, host)
        if len({row["mac"] for row in nodes.values() if row["role"] == "host"}) != 6:
            raise ValueError("the six host MAC addresses must be distinct")
        vnis = {row["vni"] for t in tenants for row in t["access"].values()} | {t["l3vni"] for t in tenants}
        asn = m["evpn"]["asn"]
        suffix = int(segment["bad_rt"].split(":")[1])
        for n in (segment["vni"], segment["bad_vni"], suffix):
            if type(n) is not int or not 1 <= n <= 65535 or n in vnis:
                raise ValueError(f"reserved or invalid VNI or RT suffix {n}")
            vnis.add(n)
        if segment["bad_rt"] != f"{asn}:{suffix}" or segment["rt"] != f"{asn}:{segment['vni']}":
            raise ValueError("inconsistent route target")
    except (KeyError, TypeError, AttributeError, IndexError) as exc:
        raise ValueError(f"incomplete Lab 07 manifest: {exc}") from exc


def flows(m: dict, scenario: str) -> dict[str, Flow]:
    validate(m)
    if scenario not in LABS[m["lab"]].scenarios:
        raise ValueError(f"unknown Lab 07 scenario {scenario!r}")
    a, c = m["tenancy"]["tenants"]
    nodes, ext = m["nodes"], m["irb"]["external"]

    def host(src, dst, pattern):
        return Flow(src, nodes[src]["ip"], dst, nodes[dst]["ip"], pattern)

    ab = host("hosta", "hostb", a["pattern"])
    ce = replace(ab, target=ext["ce"], dst=ext["approved_ip"])
    probe = ab
    control = Flow("hostc", nodes["hostc"]["ip"], "gateway", c["access"]["leaf1"]["gateway"], c["pattern"])
    match scenario:
        case "mac-move" | "vni-mismatch":
            probe, control = host("hoste", "hostf", "ee"), ab
        case "mtu-too-small":
            probe = replace(ab, payload=edge(m, "hosta").mtu - ICMP_IPV4_HEADERS, pmtu="probe")
            control = replace(ab, pattern="bb", launch_delay_s=fault_probe.INTERVAL_S / 2)
        case "type5-withdraw":
            probe, control = ce, ab
        case "l3rt-mismatch":
            control = host("hostc", "hostd", c["pattern"])
        case "vtep-down":
            control = ce
    if scenario in ("active-uplink-down", "spine-down", "mac-move", "silent-link", "bfd-link"):
        probe = replace(probe, expect="recover")
    elif scenario != "overlay-peer-down":
        probe = replace(probe, expect="outage")
    return {"probe": probe, "control": control}
