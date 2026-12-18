import json
from ipaddress import IPv4Address

from scripts import convergence_fabric as fabric
from scripts.convergence import link, validate
from scripts.verify_irb_routes import _evpn_table, _flag, _row, _sorted
from scripts.verify_overlay import reflected_paths
from scripts.verify_tenants_routes import _imports
from scripts.verify_underlay import fabric_links, nodes
from scripts.verify_vrf import UNREACHABLE_DEFAULT

_GOALS = {
    "active-uplink-down": ("carrier", "peer", "route"),
    "spine-down": ("carrier", "peer", "route"),
    "overlay-peer-down": ("peer", "route"),
    "silent-link": ("peer", "route"),
    "bfd-link": ("bfd", "peer", "route"),
    "vtep-down": ("peer", "route"),
    "type5-withdraw": ("route",),
    "l3rt-mismatch": ("route",),
    "mac-move": (),
    "mtu-too-small": (),
    "vni-mismatch": (),
}


def goals(m: dict, scenario: str, spine: str) -> tuple[str, ...]:
    validate(m)
    if scenario not in _GOALS or spine not in nodes(m, "spine"):
        raise ValueError(f"Invalid Lab 07 scenario or spine: {scenario}, {spine}")
    return _GOALS[scenario]


def _carrier(session, spine):
    dev = link(session.manifest, spine, "leaf1")["b_if"]
    row, = session.iproute_json("leaf1", "ip", "-d", "link", "show", "dev", dev)
    flags = row["flags"]
    if not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags):
        raise ValueError(f"Invalid link flags on leaf1/{dev}")
    return (
        {"ifname": dev, "operstate": "DOWN", "admin": True, "carrier": False, "no_carrier": True},
        {"ifname": row["ifname"], "operstate": row["operstate"], "admin": "UP" in flags,
         "carrier": "LOWER_UP" in flags, "no_carrier": "NO-CARRIER" in flags},
    )


def _bfd(session, spine):
    port = link(session.manifest, spine, "leaf1")
    expected = {"peer": port["a_ip"], "local": port["b_ip"], "interface": port["b_if"], "vrf": "default",
                "multihop": False, "type": "dynamic", "status": "down"}
    peers = json.loads(session.exec("leaf1", "vtysh", "-c", "show bfd peers json"))
    if not isinstance(peers, list):
        raise ValueError("Expected a BFD peer list")
    peer, = peers
    observed = {key: peer[key] for key in expected}
    _flag(observed, "multihop")
    if observed["status"] == "down" and peer["diagnostic"] != "control detection time expired":
        raise ValueError(f"Expected a local BFD timeout, got {peer['diagnostic']!r}")
    return expected, observed


def _kernel_row(row):
    if row.get("protocol") != "bgp":
        return row
    for key, minimum in (("nhid", 1), ("metric", 0), ("weight", 1)):
        if key in row and (type(row[key]) is not int or row[key] < minimum):
            raise ValueError(f"Invalid route {key}: {row[key]!r}")
    return {k: v for k, v in row.items() if k not in ("nhid", "metric")}


def _underlay(session, survivor):
    m = session.manifest
    target = str(IPv4Address(m["nodes"]["leaf2"]["vtep"]))
    port = link(m, survivor, "leaf1")
    expected = {"dst": target, "protocol": "bgp", "gateway": port["a_ip"], "dev": port["b_if"],
                "weight": 1, "flags": []}
    route, = session.iproute_json("leaf1", "ip", "route", "show", f"{target}/32")
    return expected, {"weight": 1, **_kernel_row(route)}


def _overlay(session, survivor):
    m = session.manifest
    tenant, origin = m["irb"], m["nodes"]["leaf2"]
    access = tenant["access"]["leaf2"]
    host = m["nodes"][access["host"]]
    prefix = f"[2]:[0]:[48]:[{host['mac']}]:[32]:[{host['ip']}]"
    vni = f"{access['vni']}/{tenant['l3vni']}"
    rr = m["nodes"][survivor]["router_id"]
    reflected = reflected_paths(m, "leaf2", rts=[access["rt"], tenant["l3rt"]])
    wanted, = (row for row in reflected if row["peer"] == rr)
    table = _evpn_table(session, "leaf1", 2)
    rd, = (key for key, entries in table.items() if prefix in entries)
    paths = table[rd][prefix]
    fabric._selected(paths)
    expected = {**wanted, "routerId": rr, "stale": False, "rmacs": [origin["rmac"]], "aspath": []}
    observed = _sorted({**_row(path, vni), "routerId": path["peer"]["routerId"], "stale": _flag(path, "stale")}
                       for path in paths)
    return {origin["rd"]: {prefix: [expected]}}, {rd: {prefix: observed}}


def _tenant(session, scenario):
    m = session.manifest
    tenant = m["irb"]
    local = tenant["access"]["leaf1"]
    expected = [
        UNREACHABLE_DEFAULT,
        {"dst": local["subnet"], "dev": local["gw_if"], "protocol": "kernel", "scope": "link",
         "prefsrc": local["gateway"], "flags": []},
    ]
    keep = {"vtep-down": tenant["external"]["border"], "type5-withdraw": "leaf2", "l3rt-mismatch": None}
    for prefix, origin in _imports(m, "leaf1", tenant).items():
        if origin == keep[scenario]:
            expected.append({"dst": prefix.removesuffix("/32"), "gateway": m["nodes"][origin]["vtep"],
                             "dev": tenant["l3svi"], "protocol": "bgp", "flags": ["onlink"]})
    rows = session.iproute_json("leaf1", "ip", "route", "show", "vrf", tenant["vrf"])
    return {tenant["vrf"]: _sorted(expected)}, {tenant["vrf"]: _sorted(map(_kernel_row, rows))}


def _peer(session, scenario, spine):
    m = session.manifest
    node = "leaf2" if scenario == "vtep-down" else "leaf1"
    spines = set(nodes(m, "spine"))
    uplinks = fabric_links(m, node)
    if len(uplinks) != 2 or {port.peer for port in uplinks} != spines:
        raise ValueError(f"Expected both spine uplinks on {node}")
    if scenario == "overlay-peer-down":
        return fabric._peers(session, node, "l2vpn evpn", {spine}, spine)
    down = spines if scenario == "vtep-down" else {spine}
    return fabric._peers(session, node, "ipv4 unicast", down)


def sample(session, scenario: str, spine: str, goal: str) -> tuple[dict, dict]:
    m = session.manifest
    if goal not in goals(m, scenario, spine):
        raise ValueError(f"Invalid observation {goal} for {scenario}")
    try:
        if goal == "carrier":
            return _carrier(session, spine)
        if goal == "bfd":
            return _bfd(session, spine)
        if goal == "peer":
            return _peer(session, scenario, spine)
        if scenario in ("vtep-down", "type5-withdraw", "l3rt-mismatch"):
            return _tenant(session, scenario)
        survivor, = set(nodes(m, "spine")) - {spine}
        if scenario == "overlay-peer-down":
            return _overlay(session, survivor)
        return _underlay(session, survivor)
    except (LookupError, TypeError, AttributeError) as exc:
        raise ValueError(f"Malformed {scenario} {goal} evidence: {exc}") from exc
