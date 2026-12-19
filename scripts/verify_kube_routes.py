from __future__ import annotations

from ipaddress import ip_interface, ip_network
from typing import TYPE_CHECKING, NamedTuple

from scripts import verify_ce as ce
from scripts import verify_irb_routes as irb
from scripts import verify_tenants_routes as tenants
from scripts.verify_underlay import _resolve, _usable, node_links, nodes
from scripts.verify_vrf import UNREACHABLE_DEFAULT, VRF_RULES

if TYPE_CHECKING:
    from scripts.verify import Session


class Source(NamedTuple):
    prefix: str
    peer: str
    asn: int
    dev: str


def checks(session: Session, origins: set[str], *, down: str | None = None,
           pod_cidrs: dict[str, str] | None = None, cut_spine: str | None = None) -> list[dict]:
    m = session.manifest
    tenant, config, info = m["irb"], m["kubernetes"], m["nodes"]
    ext, access = tenant["external"], tenant["access"]
    border, customer = ext["border"], ext["ce"]
    vip = f"{config['vip']}/32"
    if vip != ext["return_prefix"] or not origins <= access.keys() or down in origins:
        raise ValueError(f"Invalid VIP or worker origins: {vip}, {origins}, down={down}")
    if (down is not None and down not in access) or (cut_spine is not None and cut_spine not in nodes(m, "spine")):
        raise ValueError(f"Unknown worker leaf or spine: {down}, {cut_spine}")
    if pod_cidrs is not None and pod_cidrs.keys() != access.keys():
        raise ValueError("Expected one PodCIDR per worker")

    border_if, ce_ip = ce._port(m, border, customer)
    ce_if, border_ip = ce._port(m, customer, border)
    sources = {border: Source(ext["approved"], ce_ip, info[customer]["asn"], border_if)}
    results = []
    for leaf, segment in access.items():
        worker = Source(vip, info[segment["host"]]["ip"], config["worker_asn"], segment["svi"])
        if leaf in origins:
            sources[leaf] = worker
        rejected = [f"{config['rejected_vip']}/32"]
        if pod_cidrs is not None:
            rejected.append(pod_cidrs[leaf])
        results.append(_policy(session, leaf, worker, "SERVICE", "NO-ROUTES", "deny any"))
        results.append(_neighbor(session, leaf, worker, leaf in origins, rejected, [], down == leaf))

    results.append(_policy(session, border, sources[border], "APPROVED", "RETURN", f"permit {vip}"))
    advertised = [vip] if origins else []
    results.append(_neighbor(session, border, sources[border], True, [ext["rejected"]], advertised, False))
    for node in nodes(m, "spine", "leaf"):
        results.append(_type5(session, node, sources, cut_spine))
    other, = (t for t in m["tenancy"]["tenants"] if t["vrf"] != tenant["vrf"])
    for node in nodes(m, "leaf"):
        results.append(_vrf(session, node, tenant, sources, cut_spine))
        if node != border:
            results.append(_vrf(session, node, other, {}, None))
    local = ce.End(customer, info[customer]["asn"], ce_ip, ce_if)
    peer = ce.End(border, info[border]["asn"], border_ip, border_if)
    results.append(ce._session(session, local, peer, "default"))
    results.append(_customer(session, local, peer, bool(origins)))
    return results


def _policy(session: Session, node: str, source: Source, inbound: str, outbound: str, send: str) -> dict:
    m = session.manifest
    router = f"router bgp {m['nodes'][node]['asn']} vrf {m['irb']['vrf']}"
    neighbor = f"neighbor {source.peer} prefix-list"
    ipv4 = [f"{neighbor} {inbound} in", f"{neighbor} {outbound} out"]
    if node in m["irb"]["access"]:
        ipv4.append(f"neighbor {source.peer} weight 1")
    expected = {
        "prefix_lists": {inbound: [f"permit {source.prefix}"], outbound: [send]},
        "route_maps": {f"{inbound}-ONLY": [["permit", [f"match ip address prefix-list {inbound}"]]]},
        "ipv4": sorted(ipv4),
        "evpn": [f"advertise ipv4 unicast route-map {inbound}-ONLY"],
        "static": [],
    }
    return ce._policy(session, node, router, source.peer, expected)


def _best(prefix: str, path: dict) -> dict:
    if path["network"] != prefix or path["valid"] is not True or path["bestpath"] is not True:
        raise ValueError(f"Expected a valid best path, got {path}")
    return ce._path(path)


def _neighbor(session: Session, node: str, source: Source, active: bool, rejected: list[str],
              advertised: list[str], down: bool) -> dict:
    vrf = session.manifest["irb"]["vrf"]
    asn = session.manifest["nodes"][node]["asn"]
    peer, path = source.peer, str(source.asn)
    accepted = [source.prefix] if active else []
    expected = {
        "vrf": vrf, "as": asn, "peers": {peer: {
            "remoteAs": source.asn, "localAs": asn, "state": "down" if down else "Established",
            "pfxRcd": len(accepted), "pfxSnt": len(advertised),
        }},
    }
    if not down:
        expected.update(
            received={prefix: [peer, path] for prefix in rejected + accepted},
            accepted={prefix: [{"peer": peer, "nexthops": [peer], "path": path, "valid": True, "bestpath": True}]
                      for prefix in accepted},
            advertised=advertised,
        )

    def probe():
        command = f"show bgp vrf {vrf} ipv4 unicast"
        summary = session.vtysh(node, f"{command} summary json")
        peers = {}
        for ip, row in summary["peers"].items():
            state = row["state"]
            if state in ("Idle", "Idle (Admin)", "Active", "Connect"):
                state = "down"
            peers[ip] = {**ce._pick(row, "remoteAs", "localAs", "pfxRcd", "pfxSnt"), "state": state}
        observed = {"vrf": summary["vrfName"], "as": summary["as"], "peers": peers}
        if not down:
            neighbor = f"{command} neighbors {peer}"
            received = session.vtysh(node, f"{neighbor} received-routes json")
            admitted = session.vtysh(node, f"{neighbor} routes json")
            sent = session.vtysh(node, f"{neighbor} advertised-routes json")
            offers = irb._object(received["receivedRoutes"], "offers")
            routes = irb._object(admitted["routes"], "accepted routes")
            exports = irb._object(sent["advertisedRoutes"], "advertisements")
            counts = {"totalPrefixCounter": len(offers), "filteredPrefixCounter": len(rejected)}
            irb._counted(received, counts, "offers")
            irb._counted(admitted, {"totalRoutes": len(routes)}, "accepted routes")
            irb._counted(sent, {"totalPrefixCounter": len(exports)}, "advertisements")
            for table in (offers, exports):
                for prefix, row in table.items():
                    if row["network"] != prefix or row["valid"] is not True:
                        raise ValueError(f"Invalid advertisement for {prefix}: {row}")
            observed.update(
                received={prefix: [row["nextHop"], row["path"]] for prefix, row in offers.items()},
                accepted={prefix: [_best(prefix, row) for row in rows] for prefix, rows in routes.items()},
                advertised=sorted(exports),
            )
        return observed == expected, observed

    return session.check("kube.neighbor", node, expected, probe)


def _paths(m: dict, viewer: str, origin: str, cut: str | None) -> list[dict]:
    paths = tenants._paths(m, viewer, origin, [m["irb"]["l3rt"]])
    if cut and "leaf1" in (viewer, origin):
        if viewer == cut:
            return []
        paths = [p for p in paths if p["peer"] != m["nodes"][cut]["router_id"]]
    return paths


def _type5(session: Session, node: str, sources: dict[str, Source], cut: str | None) -> dict:
    m = session.manifest
    vni = str(m["irb"]["l3vni"])

    def table(lost):
        expected = {}
        for origin, source in sources.items():
            info = m["nodes"][origin]
            paths = _paths(m, node, origin, lost)
            if paths:
                aspath = [{"type": "as-sequence", "list": [source.asn]}]
                expected[info["l3rd"]] = {irb._type5_prefix(source.prefix): irb._sorted(
                    {**p, "rmacs": [info["rmac"]], "aspath": aspath} for p in paths
                )}
        return expected

    allowed = [table(None)]
    if cut:
        allowed.append(table(cut))

    def probe():
        observed = {
            rd: {prefix: irb._sorted(irb._row(path, vni) for path in paths) for prefix, paths in routes.items()}
            for rd, routes in irb._evpn_table(session, node, 5).items()
        }
        return observed in allowed, observed

    return session.check("kube.type5", node, {"vni": vni, "tables": allowed}, probe)


def _kernel_hops(route: dict, objects: list[dict]) -> list:
    if route.get("type", "unicast") != "unicast" or route["protocol"] != "bgp" or not _usable(route):
        raise ValueError(f"Unusable BGP route: {route}")
    if "nexthops" in route:
        hops = route["nexthops"]
    elif "gateway" in route:
        hops = [route]
    else:
        hops = [hop for hop, _ in _resolve(route["nhid"], objects)]
    if not hops or not all(_usable(hop) for hop in hops):
        raise ValueError(f"Unusable nexthops: {hops}")
    return sorted([hop["gateway"], hop["dev"], "onlink" in hop["flags"]] for hop in hops)


def _kernel(session: Session, node: str, vrf: str, hosts: set[str]) -> tuple[list, dict]:
    routes = session.iproute_json(node, "ip", "route", "show", "vrf", vrf)
    if [r for r in routes if r["dst"] == "default"] != [UNREACHABLE_DEFAULT]:
        raise ValueError(f"Expected only the unreachable default in {vrf}")
    objects = []
    if any(r.get("protocol") == "bgp" and "gateway" not in r and "nexthops" not in r for r in routes):
        objects = session.iproute_json(node, "ip", "nexthop", "show")
    kernel, links = {}, []
    for route in routes:
        if route["dst"] == "default":
            continue
        prefix = str(ip_network(route["dst"]))
        if route["protocol"] == "kernel":
            links.append([prefix, route["dev"]])
        elif prefix not in hosts:
            if prefix in kernel:
                raise ValueError(f"Duplicate kernel route for {prefix}")
            kernel[prefix] = _kernel_hops(route, objects)
    return links, kernel


def _expected_rib(m: dict, node: str, sources: dict[str, Source], cut: str | None) -> dict:
    local_prefix = sources[node].prefix if node in sources else None

    wanted, imports = {}, {}
    for origin, source in sources.items():
        paths = wanted.setdefault(source.prefix, [])
        for path in _paths(m, node, origin, cut):
            peer, hop = (source.peer, source.peer) if node == origin else (path["peer"], path["nexthop"])
            paths.append({"peer": peer, "nexthops": [hop], "path": str(source.asn), "valid": True})
            if source.prefix != local_prefix:
                imports.setdefault(source.prefix, []).append({
                    **ce._pick(path, "peer", "originator", "clusters", "locPrf", "valid"),
                    "importedFrom": m["nodes"][origin]["l3rd"], "vni": str(m["irb"]["l3vni"]),
                    "nexthops": [{"ip": hop, "accessible": True}],
                    "aspath": [{"type": "as-sequence", "list": [source.asn]}],
                })
    return {
        "routes": {prefix: irb._sorted(paths) for prefix, paths in wanted.items()},
        "imports": {prefix: irb._sorted(paths) for prefix, paths in imports.items()},
    }


def _vrf(session: Session, node: str, tenant: dict, sources: dict[str, Source], cut: str | None) -> dict:
    m, vrf = session.manifest, tenant["vrf"]
    hosts = {f"{m['nodes'][a['host']]['ip']}/32" for leaf, a in tenant["access"].items() if leaf != node}
    if node in tenant["access"]:
        segment = tenant["access"][node]
        connected = [segment["subnet"], segment["svi"]]
    else:
        connected = [str(ip_interface(f"{sources[node].peer}/31").network), sources[node].dev]

    allowed = [_expected_rib(m, node, sources, None)]
    if cut:
        allowed.append(_expected_rib(m, node, sources, cut))
    forwarding = {}
    for origin, source in sources.items():
        forwarding.setdefault(source.prefix, []).append([m["nodes"][origin]["vtep"], tenant["l3svi"], True])
    if node in sources:
        local = sources[node]
        forwarding[local.prefix] = [[local.peer, local.dev, False]]
    forwarding = {prefix: sorted(hops) for prefix, hops in forwarding.items()}
    expected = {"vrf": vrf, "rib": allowed, "connected": [connected], "nexthops": forwarding, "rules": VRF_RULES}

    def probe():
        bgp = irb.vrf_rib(session, node, vrf)
        learned = {
            "routes": {prefix: rows for prefix, rows in bgp.items() if prefix not in hosts},
            "imports": tenants._prefix_paths(session, node, vrf, allowed[0]["imports"]),
        }
        fib = {}
        for prefix, rows in irb.vrf_fib(session, node, tenant).items():
            if prefix in hosts:
                continue
            row, = rows
            if not (row["selected"] and row["installed"]
                    and row["protocol"] == "bgp" and row["table"] == tenant["table"]):
                raise ValueError(f"Invalid {vrf} FIB entry for {prefix}: {row}")
            fib[prefix] = sorted([h["ip"], h["interface"], h["onLink"]] for h in row["nexthops"])

        links, kernel = _kernel(session, node, vrf, hosts)
        rules = session.iproute_json(node, "ip", "rule", "show")
        observed = {"vrf": vrf, "rib": learned, "connected": links, "fib": fib, "kernel": kernel, "rules": rules}
        passed = learned in allowed and links == [connected] and rules == VRF_RULES and fib == kernel == forwarding
        return passed, observed

    return session.check(f"kube.vrf.{vrf}", node, expected, probe)


def _customer(session: Session, local: ce.End, peer: ce.End, active: bool) -> dict:
    m = session.manifest
    ext = m["irb"]["external"]
    client, = (link for link in node_links(m, local.node) if link.peer == "client")
    connected = str(ip_interface(f"{local.ip}/31").network)
    vip = ext["return_prefix"]
    bgp = {prefix: [{"peer": ce.LOCAL, "nexthops": ["0.0.0.0"], "path": "", "valid": True, "bestpath": True}]
           for prefix in (ext["approved"], ext["rejected"])}
    kernel = [
        {"dst": connected, "dev": local.interface, "protocol": "kernel", "scope": "link", "prefsrc": local.ip},
        {"dst": ext["approved"], "dev": client.interface, "protocol": "kernel",
         "scope": "link", "prefsrc": ext["approved_ip"]},
    ]
    fib = {}
    if active:
        bgp[vip] = [{"peer": peer.ip, "nexthops": [peer.ip], "path": f"{peer.asn} {m['kubernetes']['worker_asn']}",
                     "valid": True, "bestpath": True}]
        fib[vip] = [{
            "protocol": "bgp", "selected": True, "installed": True,
            "nexthops": [{"ip": peer.ip, "interfaceName": local.interface, "active": True, "fib": True}],
        }]
        kernel.append({"dst": vip, "gateway": peer.ip, "dev": local.interface, "protocol": "bgp"})
    expected = {"bgp": bgp, "fib": fib, "kernel": irb._sorted(kernel)}

    def probe():
        reply = session.vtysh(local.node, "show bgp ipv4 unicast json")
        routes = reply["routes"]
        irb._counted(reply, {"totalRoutes": len(routes), "totalPaths": sum(map(len, routes.values()))}, "CE BGP")
        zebra = session.vtysh(local.node, "show ip route json")
        table = session.iproute_json(local.node, "ip", "route", "show", "table", "all")
        forwarding = [row for row in table if ce._forwarding(row)]
        if not all(_usable(row) for row in forwarding):
            raise ValueError(f"Unusable CE route: {forwarding}")
        observed = {
            "fib": {prefix: [ce._rib(row) for row in rows] for prefix, rows in zebra.items()
                    if any(row["protocol"] not in irb.CONNECTED for row in rows)},
            "bgp": {prefix: [_best(prefix, path) for path in paths] for prefix, paths in routes.items()},
            "kernel": irb._sorted(ce._route(row) for row in forwarding),
        }
        return observed == expected, observed

    return session.check("kube.ce", local.node, expected, probe)
