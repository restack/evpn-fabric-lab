from __future__ import annotations

from typing import TYPE_CHECKING

from scripts.convergence import matches
from scripts.multihoming import PES, Segment

if TYPE_CHECKING:
    from scripts.verify import Session

LACP_FORWARDING = 0x3F
BONDS = ("hosta", *PES)


def expected(s: Segment, node: str) -> dict:
    host = node == "hosta"
    actor, partner = s.nodes["hosta"]["mac"], s.mh["system_mac"]
    members = {}
    for index, pe in enumerate(PES, 1):
        if host or pe == node:
            port = s.ports[pe]["member" if host else "port"]
            active = pe in s.active
            members[port] = {"up": active, "admin": host or active}
            if active:
                members[port].update(actor_port=index, partner_port=index)
    count = len(s.active) if host else int(node in s.active)
    return {
        "system": actor if host else partner, "partner": (partner if host else actor) if count else None,
        "ports": count, "members": members,
    }


def _fields(text: str) -> dict:
    rows = {}
    for line in text.splitlines():
        key, _, value = line.strip().partition(":")
        if value:
            if key in rows:
                raise ValueError(f"duplicate bond field {key}")
            rows[key] = value.strip()
    return rows


def _check(where: str, data: dict, wanted: dict) -> None:
    observed = {key: data[key] for key in wanted}
    if not matches(wanted, observed):
        raise ValueError(f"{where} expected {wanted}, got {observed}")


def _port(pdu: str, mac: str, key: int, field: str) -> int:
    row = _fields(pdu)
    _check("LACP PDU", row, {
        "system mac address": mac, field: str(key), "port state": str(LACP_FORWARDING),
    })
    return int(row["port number"])


def _member(data: str, row: dict, system: str, aggregate: dict) -> dict:
    status, details = data.split("details actor lacp pdu:")
    name = row["ifname"]
    slave = row["linkinfo"]["info_slave_data"]
    up = "LOWER_UP" in row["flags"]
    _check(name, slave, {"state": "ACTIVE" if up else "BACKUP", "mii_status": "UP" if up else "DOWN"})
    result = {"admin": "UP" in row["flags"], "up": up}
    fields = _fields(status)
    _check(name, fields, {"MII Status": "up" if up else "down"})
    if up:
        actor, partner = details.split("details partner lacp pdu:")
        _check(name, slave, {
            "ad_aggregator_id": aggregate["aggregator"], "ad_actor_oper_port_state": LACP_FORWARDING,
            "ad_partner_oper_port_state": LACP_FORWARDING,
        })
        _check(name, fields, {"Aggregator ID": str(aggregate["aggregator"])})
        result["actor_port"] = _port(actor, system, aggregate["actor_key"], "port key")
        result["partner_port"] = _port(partner, aggregate["partner_mac"], aggregate["partner_key"], "oper key")
    return result


def bond(s: Segment, node: str, links: list, text: str) -> dict:
    name = s.mh["bond"]
    [master] = [r for r in links if r["ifname"] == name]
    config = master["linkinfo"]["info_data"]
    _check(node, config, {"mode": "802.3ad", "ad_lacp_rate": "fast", "miimon": 100, "xmit_hash_policy": "layer3+4"})
    head, *slaves = text.split("Slave Interface: ")
    fields = _fields(head)
    system = fields["System MAC address"]
    mac = s.nodes["hosta"]["mac"] if node == "hosta" else s.ports[node]["mac"]
    if master["address"] != mac or "UP" not in master["flags"]:
        raise ValueError(f"{node} expected {name} up with MAC {mac}")
    if node in PES:
        _check(node, config, {"ad_actor_system": system})
        if s.mh.get("lacp_strict"):
            if "lacp_strict" not in config:
                raise ValueError(f"{node} requires kernel and ip support for lacp_strict")
            _check(node, config, {"min_links": 1, "lacp_strict": True})
    aggregate = config.get("ad_info", {})
    _check(node, fields, {
        "Bonding Mode": "IEEE 802.3ad Dynamic link aggregation", "LACP rate": "fast", "LACP active": "on",
        "Transmit Hash Policy": "layer3+4 (1)", "MII Polling Interval (ms)": "100",
        "MII Status": "up" if aggregate else "down",
    })
    if aggregate:
        _check(node, aggregate, {
            "aggregator": int(fields["Aggregator ID"]), "num_ports": int(fields["Number of ports"]),
            "actor_key": int(fields["Actor Key"]), "partner_key": int(fields["Partner Key"]),
            "partner_mac": fields["Partner Mac Address"],
        })
    elif "no active aggregator" not in head or "Aggregator ID" in fields:
        raise ValueError(f"{node} inconsistent inactive bond")
    ports = {r["ifname"]: r for r in links if r.get("master") == name}
    members = {}
    for section in slaves:
        port, data = section.split("\n", 1)
        members[port] = _member(data, ports.pop(port), system, aggregate)
    if ports or ("LOWER_UP" in master["flags"]) != bool(aggregate):
        raise ValueError(f"{node} {name} slaves or carrier disagree with the active aggregator")
    return {
        "system": system, "partner": aggregate.get("partner_mac"), "ports": aggregate.get("num_ports", 0),
        "members": dict(sorted(members.items())),
    }


def measure(session: Session, s: Segment, node: str) -> dict:
    links = session.iproute_json(node, "ip", "-d", "link", "show")
    text = session.exec(node, "cat", f"/proc/net/bonding/{s.mh['bond']}")
    return bond(s, node, links, text)
