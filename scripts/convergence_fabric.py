"""Lab 07 peer, path and forwarding evidence for one convergence phase."""

from ipaddress import IPv4Address

from scripts.verify_irb_routes import _counted, _evpn_table, _flag, _row, _sorted, _type5_prefix
from scripts.verify_overlay import reflected_paths
from scripts.verify_tenants_routes import _remote_fdb
from scripts.verify_underlay import _prefix, _resolve, _usable, fabric_links, nodes

SILENT = ("silent-link", "bfd-link")


def _peers(session, node: str, family: str, down: set[str], admin: str | None = None) -> tuple[dict, dict]:
    m = session.manifest
    info, asn = m["nodes"], m["evpn"]["asn"]
    overlay = family == "l2vpn evpn"
    expected = {}
    for link in fabric_links(m, node):
        remote = info[link.peer]
        addr = remote["router_id"] if overlay else link.peer_ip
        state = "down" if link.peer in down else "Established"
        expected[addr] = {"localAs": asn if overlay else info[node]["asn"],
                          "remoteAs": asn if overlay else remote["asn"],
                          "state": "Idle (Admin)" if link.peer == admin else state}

    summary = session.vtysh(node, f"show bgp {family} summary json")
    if summary["routerId"] != info[node]["router_id"]:
        raise ValueError(f"Wrong router ID for {node} {family}")
    _counted(summary, {"peerCount": len(summary["peers"])}, family)
    observed = {}
    for addr, peer in summary["peers"].items():
        state = peer["state"]
        if state in ("Idle", "Connect", "Active"):
            state = "down"
        elif state not in ("Established", "Idle (Admin)", "OpenSent", "OpenConfirm"):
            raise ValueError(f"Unknown BGP state for {node} {addr}: {state!r}")
        observed[addr] = {"localAs": peer["localAs"], "remoteAs": peer["remoteAs"], "state": state}
    return expected, observed


def _selected(paths: list[dict]) -> None:
    best = 0
    for path in paths:
        chosen = _flag(path.get("bestpath", {}), "overall")
        best += chosen
        hop, = path["nexthops"]
        usable = _flag(path, "valid") and _flag(hop, "accessible") and _flag(hop, "used")
        if not usable or not (chosen or _flag(path, "multipath")):
            raise ValueError(f"Unusable path from {path['peer']['peerId']}")
    if best != 1:
        raise ValueError(f"Expected one best path, found {best}")


def _ecmp(session, surviving: set[str]) -> tuple[dict, dict]:
    m = session.manifest
    info = m["nodes"]
    prefix = f"{IPv4Address(info['leaf2']['vtep'])}/32"
    links = [link for link in fabric_links(m, "leaf1") if link.peer in surviving]
    expected = {
        "prefix": prefix,
        "bgp": _sorted({"peer": link.peer_ip, "routerId": info[link.peer]["router_id"], "nexthop": link.peer_ip,
                        "aspath": f"{info[link.peer]['asn']} {info['leaf2']['asn']}"} for link in links),
        "kernel": _sorted({"gateway": link.peer_ip, "dev": link.interface, "weight": 1} for link in links),
    }
    reply = session.vtysh("leaf1", f"show bgp ipv4 unicast {prefix} json")
    paths = reply["paths"]
    _counted(reply, {"pathCount": len(paths)}, "IPv4 BGP")
    _selected(paths)
    route, = session.iproute_json("leaf1", "ip", "route", "show", prefix)
    if _prefix(route["dst"]) != prefix or route["protocol"] != "bgp" or not _usable(route):
        raise ValueError(f"Expected a usable BGP kernel route for {prefix}, got {route}")
    if "nexthops" in route:
        legs = [(hop, hop["weight"]) for hop in route["nexthops"]]
    elif "gateway" in route:
        legs = [(route, 1)]
    else:
        legs = _resolve(route["nhid"], session.iproute_json("leaf1", "ip", "nexthop", "show"))
    if not all(_usable(hop) for hop, _ in legs):
        raise ValueError(f"Unusable kernel nexthop for {prefix}")
    return expected, {
        "prefix": reply["prefix"],
        "bgp": _sorted({"peer": p["peer"]["peerId"], "routerId": p["peer"]["routerId"],
                        "nexthop": p["nexthops"][0]["ip"], "aspath": p["aspath"]["string"]} for p in paths),
        "kernel": _sorted({"gateway": hop["gateway"], "dev": hop["dev"], "weight": w} for hop, w in legs),
    }


def _evpn(session, rrs: set[str]) -> tuple[dict, dict]:
    m = session.manifest
    info, tenant = m["nodes"], m["irb"]
    access, external = tenant["access"]["leaf2"], tenant["external"]
    host, border = info[access["host"]], external["border"]
    macip = f"[2]:[0]:[48]:[{host['mac']}]:[32]:[{host['ip']}]"
    approved = _type5_prefix(external["approved"])
    ce_path = [{"type": "as-sequence", "list": [info[external["ce"]]["asn"]]}]
    expected, observed = {}, {}
    for kind, origin, rd, prefix, vni, targets, aspath in (
        (2, "leaf2", info["leaf2"]["rd"], macip, f"{access['vni']}/{tenant['l3vni']}", [access["rt"]], []),
        (5, border, info[border]["l3rd"], approved, str(tenant["l3vni"]), [], ce_path),
    ):
        reflected = reflected_paths(m, origin, rts=[*targets, tenant["l3rt"]])
        expected[prefix] = {
            "rd": rd,
            "paths": [{**row, "vni": vni, "rmacs": [info[origin]["rmac"]], "aspath": aspath}
                      for row in reflected if row["peer"] in rrs],
        }
        table = _evpn_table(session, "leaf1", kind)
        matches = [(key, nlri) for key, entries in table.items() for nlri in entries if kind == 5 or nlri == prefix]
        if matches != [(rd, prefix)]:
            raise ValueError(f"Expected {rd} {prefix}, found {matches}")
        paths = table[rd][prefix]
        _selected(paths)
        if any(p["peer"]["routerId"] != p["peer"]["peerId"] for p in paths):
            raise ValueError(f"Inconsistent reflector ID for {prefix}")
        rows = [{**_row(path, vni), "vni": path["vni"]} for path in paths]
        observed[prefix] = {"rd": rd, "paths": sorted(rows, key=lambda row: row["peer"])}
    return expected, observed


def _fdb_rows(session) -> tuple[list, list]:
    m = session.manifest
    wanted = []
    for tenant in m["tenancy"]["tenants"]:
        origins = ["leaf2"]
        if tenant["vrf"] == m["irb"]["vrf"]:
            origins.append(m["irb"]["external"]["border"])
        for origin in origins:
            node = m["nodes"][origin]
            wanted.extend(_remote_fdb(m, node["rmac"], node["vtep"], tenant["l3vlan"], tenant["l3vni"]))
    macs = {row["mac"] for row in wanted}
    rows = session.iproute_json("leaf1", "bridge", "fdb", "show")

    def normalized(row):
        return {**row, "flags": sorted(row["flags"]), "state": row.get("state", "")}

    return _sorted(map(normalized, wanted)), _sorted(normalized(row) for row in rows if row["mac"] in macs)


def _links(session, spine: str, physical: set[str], silent: bool) -> tuple[dict, dict]:
    expected, observed = {}, {}
    for node in (spine, "leaf1") if silent else (spine,):
        links = fabric_links(session.manifest, node)
        if silent:
            links = [link for link in links if link.peer in (spine, "leaf1")]
        args = ("dev", links[0].interface) if silent else ()
        rows = session.iproute_json(node, "ip", "-d", "link", "show", *args)
        for link in links:
            row, = (r for r in rows if r["ifname"] == link.interface)
            flags = row["flags"]
            if not isinstance(flags, list):
                raise ValueError(f"Invalid link flags on {node} {link.interface}")
            key = f"{node}/{link.interface}"
            up = link.peer not in physical
            expected[key] = {"admin": up, "carrier": up, "state": "UP" if up else "DOWN"}
            observed[key] = {"admin": "UP" in flags, "carrier": "LOWER_UP" in flags, "state": row["operstate"]}
    return expected, observed


def measure(session, scenario: str, spine: str, phase: str, before: dict | None) -> tuple[dict, dict]:
    m = session.manifest
    if not m.get("convergence") or scenario not in ("active-uplink-down", "spine-down", "overlay-peer-down", *SILENT):
        raise ValueError(f"Unsupported Lab 07 fabric scenario: {scenario}")
    spines = set(nodes(m, "spine"))
    if phase not in ("before", "during", "after") or spine not in spines or len(spines) != 2:
        raise ValueError(f"Invalid phase or spine: {phase}, {spine}")

    fault = scenario if phase == "during" else None
    silent = fault in SILENT
    leaves = nodes(m, "leaf") if scenario == "spine-down" else ["leaf1"]
    underlay_down = fault and fault != "overlay-peer-down"
    physical = set(leaves) if fault in ("active-uplink-down", "spine-down") else set()
    try:
        checks = {"links": _links(session, spine, physical, silent)}
        for node in [spine, *leaves]:
            affected = set(leaves) if node == spine else {spine}
            checks[f"{node}.ipv4"] = _peers(session, node, "ipv4 unicast", affected if underlay_down else set())
            if not silent:
                admin = spine if node == "leaf1" and fault == "overlay-peer-down" else None
                checks[f"{node}.evpn"] = _peers(session, node, "l2vpn evpn", affected if fault else set(), admin)
        checks["leaf1.ecmp"] = _ecmp(session, spines - {spine} if underlay_down else spines)
        if not silent:
            rrs = {m["nodes"][name]["router_id"] for name in spines if not fault or name != spine}
            checks["leaf1.routes"] = _evpn(session, rrs)
            checks["leaf1.fdb"] = _fdb_rows(session)
    except (LookupError, TypeError, AttributeError) as exc:
        raise ValueError(f"Malformed fabric evidence for {scenario} {phase}: {exc}") from exc
    return {k: pair[0] for k, pair in checks.items()}, {k: pair[1] for k, pair in checks.items()}
