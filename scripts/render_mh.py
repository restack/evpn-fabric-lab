from dataclasses import replace

from scripts.render import Fabric, _fields, _int, _ip, _links, _list
from scripts.render_irb import _mac, _reserved

ATTACHMENTS = ("leaf1", "leaf2")


def _fabric(data: dict, fabric: Fabric, extra: list) -> Fabric:
    leaf = _reserved(data, "leaf3", "multihoming", vtep=True)
    if leaf.asn == fabric.overlay_asn or any(leaf.asn == n.asn for n in fabric.nodes.values() if n.role != "host"):
        raise ValueError("multihoming: leaf3 needs a distinct ASN")
    nodes = {**fabric.nodes, leaf.name: leaf}
    for node in nodes.values():
        for ip in ([node.ip] if node.role == "host" else node.loopbacks):
            if ip.is_multicast or ip.is_loopback or ip.is_reserved or ip.is_unspecified or ip.is_link_local:
                raise ValueError(f"multihoming: {node.name} needs a unicast address, got {ip}")
    base = [link for link in data["links"] if link["b"] != "hostb"]
    links = _links(base + extra, nodes, data["mtu"]["fabric"], fabric.access_mtu, "multihoming.links")
    additions = links[len(base):]
    if sorted((link.a, link.b) for link in additions) != [
        ("leaf2", "hosta"), ("leaf3", "hostb"), ("spine1", "leaf3"), ("spine2", "leaf3")
    ]:
        raise ValueError("multihoming.links: connect both spines to leaf3, leaf2 to hosta and leaf3 to hostb")
    uplinks = {str(link.subnet) for link in additions if link.subnet}
    if len(uplinks) != 2 or not uplinks.issubset(data["reserved"]["subnets"]):
        raise ValueError("multihoming.links: leaf3 needs two distinct reserved /31s")
    return replace(fabric, nodes=nodes, links=links)


def settings(data: dict) -> dict:
    spec = _fields(data.get("multihoming"), "multihoming",
                   ("dataplane", "system_mac", "es_id", "lower_preference", "attachments", "links"),
                   ("control_ip", "control_alternates"))
    if "control_alternates" in spec and "control_ip" not in spec:
        raise ValueError("multihoming.control_alternates requires control_ip")
    if spec["dataplane"] not in ("linux-assist", "native"):
        raise ValueError("multihoming.dataplane: expected linux-assist or native")
    return spec


def plan(data: dict, fabric: Fabric) -> tuple[Fabric, dict]:
    spec = settings(data)
    fabric = _fabric(data, fabric, _list(spec["links"], "multihoming.links"))
    system = _mac(spec["system_mac"], "multihoming.system_mac")
    es_id = _int(spec["es_id"], "multihoming.es_id", 1, 0xFFFFFF)
    lower = _int(spec["lower_preference"], "multihoming.lower_preference", 1, 65535)
    peers = _fields(spec["attachments"], "multihoming.attachments", ATTACHMENTS)
    attachments = {}
    for leaf in ATTACHMENTS:
        where = f"multihoming.attachments.{leaf}"
        peer = _fields(peers[leaf], where, ("mac", "preference"))
        link = next(link for link in fabric.links if link.a == leaf and link.b == "hosta")
        attachments[leaf] = {
            "mac": _mac(peer["mac"], f"{where}.mac"),
            "preference": _int(peer["preference"], f"{where}.preference", 1, 65535),
            "port": link.a_if, "member": link.b_if,
        }
    if not lower < attachments["leaf2"]["preference"] < attachments["leaf1"]["preference"]:
        raise ValueError("multihoming: expected lower_preference < leaf2 preference < leaf1 preference")
    macs = [system, *(p["mac"] for p in attachments.values()), *(n.mac for n in fabric.nodes.values() if n.role == "host")]
    if len(set(macs)) != len(macs):
        raise ValueError("multihoming: host, system and bond MACs must be distinct")
    mh = {
        "dataplane": spec["dataplane"], "bond": "bond0", "system_mac": system, "es_id": es_id,
        "esi": f"03:{system}:{es_id.to_bytes(3, 'big').hex(':')}",
        "lower_preference": lower, "attachments": attachments,
    }
    if spec["dataplane"] == "native":
        mh["lacp_strict"] = True
        mh["queue_hold_ms"] = 0
    if "control_ip" in spec:
        subnet = fabric.subnet
        used = {subnet.network_address, subnet.broadcast_address, fabric.nodes["hosta"].ip, fabric.nodes["hostb"].ip}

        def reserve(value: str, where: str) -> str:
            source = _ip(value, where)
            if (source not in subnet or source in used or source.is_multicast or source.is_loopback
                    or source.is_reserved or source.is_link_local):
                raise ValueError(f"{where}: expected a distinct host address in {subnet}")
            used.add(source)
            return str(source)

        mh["control_ip"] = reserve(spec["control_ip"], "multihoming.control_ip")
        alternates = _list(spec.get("control_alternates", []), "multihoming.control_alternates")
        if alternates:
            mh["control_alternates"] = [reserve(ip, f"multihoming.control_alternates[{i}]") for i, ip in enumerate(alternates)]
    return fabric, mh
