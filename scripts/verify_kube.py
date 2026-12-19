from __future__ import annotations

import json
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Literal

from scripts import kube, verify_irb, verify_kube_routes, verify_kube_wire, verify_overlay, verify_tenants_links
from scripts import verify_underlay as underlay
from scripts.runtime import Interrupted, handle_termination, read_versions

if TYPE_CHECKING:
    from scripts.verify import Session


@dataclass(frozen=True)
class Phase:
    backend: str | None = "leaf1"
    policy: Literal["Local", "Cluster"] = "Local"
    fault: Literal["pod-cidr", "worker-down", "session-down"] | None = None
    cut_spine: str | None = None

    @property
    def down(self) -> str | None:
        return "leaf1" if self.fault in ("worker-down", "session-down") else None

    @property
    def origins(self) -> set[str]:
        selected = {"leaf1", "leaf2"} if self.policy == "Cluster" else {self.backend}
        return {leaf for leaf in selected if leaf is not None and leaf != self.down}


def _read(session: Session, api: kube.Client, name: str, *command: str) -> dict:
    try:
        text = api.call(*command, "-o", "json")
    except RuntimeError as exc:
        session.save("cluster", f"{name}.err", str(exc))
        raise
    session.save("cluster", f"{name}.json", text)
    return json.loads(text)


def _status(session: Session, api: kube.Client) -> dict:
    expected = {"chart": read_versions()["CILIUM_VERSION"], "cilium": [3, 3, 3], "cilium-operator": [1, 1, 1]}

    def probe():
        status = _read(session, api, "status", "cilium", "status")
        observed = {"chart": status["helm_chart_version"]}
        for key in ("cilium", "cilium-operator"):
            observed[key] = [status["pod_state"][key][field] for field in ("Desired", "Available", "Ready")]
        return observed == expected, observed

    return session.check("kube.status", "cluster", expected, probe)


def endpoints(slices: dict, uid: str, port: int) -> dict[str, str]:
    backend = {}
    if not slices["items"]:
        raise ValueError("missing EndpointSlice for api")
    for item in slices["items"]:
        owner, = item["metadata"]["ownerReferences"]
        if owner["kind"] != "Service" or owner["uid"] != uid or item["addressType"] != "IPv4":
            raise ValueError("EndpointSlice does not belong to the IPv4 api Service")
        entries = item["endpoints"]
        if entries is None:
            continue
        if not isinstance(entries, list):
            raise ValueError("expected an EndpointSlice endpoint list or null")
        for endpoint in entries:
            if endpoint["conditions"]["ready"] is not True:
                continue
            if endpoint["conditions"].get("terminating") or endpoint["targetRef"]["kind"] != "Pod":
                raise ValueError("unexpected ready endpoint")
            address, = endpoint["addresses"]
            node = endpoint["nodeName"]
            target, = item["ports"]
            if node in backend or target["protocol"] != "TCP" or target["port"] != port:
                raise ValueError("expected one ready backend and the configured TCP port")
            backend[node] = str(IPv4Address(address))
    return backend


def _service(session: Session, api: kube.Client, phase: Phase, state: dict) -> dict:
    config = session.manifest["kubernetes"]
    names = kube.workers(api.run.name)
    expected = {
        "uid": state["service_uid"], "policy": phase.policy, "vip": config["vip"], "denied": config["rejected_vip"],
        "backend": names[phase.backend] if phase.backend else None, "port": config["port"],
    }

    def probe():
        services = _read(session, api, "services", "kubectl", "get", "service", "api", "denied")
        entries = {svc["metadata"]["name"]: svc for svc in services["items"]}
        svc = entries["api"]
        slices = _read(session, api, "endpoints", "kubectl", "get", "endpointslices", "-l", "kubernetes.io/service-name=api")
        backends = endpoints(slices, svc["metadata"]["uid"], config["port"])
        for entry in entries.values():
            spec = entry["spec"]
            listener, = spec["ports"]
            if (spec["type"] != "LoadBalancer" or listener["port"] != config["port"]
                    or listener["protocol"] != "TCP" or listener["targetPort"] != config["port"]):
                raise ValueError("unexpected LoadBalancer listener")
        vip, = svc["status"]["loadBalancer"]["ingress"]
        denied, = entries["denied"]["status"]["loadBalancer"]["ingress"]
        observed = {
            "uid": svc["metadata"]["uid"], "policy": svc["spec"]["externalTrafficPolicy"], "vip": vip["ip"],
            "denied": denied["ip"], "backend": next(iter(backends), None), "port": svc["spec"]["ports"][0]["port"],
        }
        passed = observed == expected and len(backends) == int(phase.backend is not None)
        if phase.backend and passed:
            observed["pod"] = backends[expected["backend"]]
            passed = IPv4Address(observed["pod"]) in IPv4Network(state["pod_cidrs"][phase.backend])
        return passed, observed

    return session.check("kube.service", "cluster", expected, probe)


def advertisements(manifest: dict, phase: Phase, pod_cidrs: dict[str, str]) -> dict[str, list[str]]:
    config = manifest["kubernetes"]
    expected = {}
    for leaf, name in kube.workers(manifest["name"]).items():
        if leaf == phase.down:
            continue
        prefixes = [f"{config['rejected_vip']}/32"]
        if leaf in phase.origins:
            prefixes.append(f"{config['vip']}/32")
        if phase.fault == "pod-cidr":
            prefixes.append(pod_cidrs[leaf])
        expected[name] = sorted(prefixes)
    return expected


def bgp_state(manifest: dict, peers: dict, routes: dict, down: str | None) -> dict[str, list[str]]:
    names = kube.workers(manifest["name"])
    wanted = {name for leaf, name in names.items() if leaf != down}
    if not down:
        control = manifest["name"] + "-control-plane"
        if peers[control] != [] or routes[control] != []:
            raise ValueError("the control plane must not originate BGP routes")
        wanted.add(control)
    if set(peers) != wanted or set(routes) != wanted:
        raise ValueError("Cilium peer and advertisement results do not cover the selected nodes")
    asn = manifest["kubernetes"]["worker_asn"]
    observed = {}
    for leaf, name in names.items():
        if leaf == down:
            continue
        peer, = peers[name]
        family, = peer["families"]
        ip = manifest["irb"]["access"][leaf]["gateway"]
        if (peer["session-state"] != "established" or peer["local-asn"] != asn or peer["peer-address"] != ip
                or peer["peer-asn"] != manifest["nodes"][leaf]["asn"] or peer["peer-port"] != 179
                or peer["graceful-restart"].get("enabled", False) is not False
                or peer["applied-hold-time-seconds"] != 9 or peer["applied-keep-alive-time-seconds"] != 3
                or family["afi"] != "ipv4" or family["safi"] != "unicast" or family.get("received", 0)
                or family["advertised"] != len(routes[name])):
            raise ValueError(f"{name} has unexpected BGP state: {peer}")
        for route in routes[name]:
            path, = route["paths"]
            if (route["neighbor"] != ip or route["router-asn"] != asn
                    or path["family"] != {"afi": "ipv4", "safi": "unicast"}):
                raise ValueError(f"unexpected peer or family on {name}")
        observed[name] = sorted(row["prefix"] for row in routes[name])
    return observed


def _peering(session: Session, api: kube.Client, phase: Phase, state: dict) -> dict:
    manifest = session.manifest
    expected = advertisements(manifest, phase, state["pod_cidrs"])
    selected = ["--node", next(iter(expected))] if phase.down else []

    def probe():
        config = _read(session, api, "peer-config", "kubectl", "get", "ciliumbgppeerconfig", "fabric")
        if config["spec"]["gracefulRestart"]["enabled"] is not False:
            raise ValueError("graceful restart is enabled")
        peers = _read(session, api, "peers", "cilium", "bgp", "peers", *selected)
        routes = _read(session, api, "advertised", "cilium", "bgp", "routes", "advertised", "ipv4", "unicast", *selected)
        observed = bgp_state(manifest, peers, routes, phase.down)
        return observed == expected, observed

    return session.check("kube.advertised", "cluster", expected, probe)


def _nodes(session: Session, api: kube.Client, state: dict) -> dict:
    names = kube.workers(api.run.name)

    def probe():
        nodes = _read(session, api, "nodes", "kubectl", "get", "nodes")
        by_name = {n["metadata"]["name"]: n for n in nodes["items"]}
        cidrs, ips = {}, {}
        for leaf, name in names.items():
            node = by_name[name]
            if node["metadata"]["labels"]["efl-leaf"] != leaf:
                raise ValueError(f"{name} has the wrong leaf label")
            address, = [a["address"] for a in node["status"]["addresses"] if a["type"] == "InternalIP"]
            ips[leaf] = str(IPv4Address(address))
            cidrs[leaf] = node["spec"]["podCIDR"]
        return cidrs == state["pod_cidrs"] and len(set(ips.values())) == len(names), {"cidrs": cidrs, "ips": ips}

    return session.check("kube.nodes", "cluster", state["pod_cidrs"], probe)


def _return_path(session: Session, leaf: str, nodes: dict) -> dict:
    m = session.manifest
    worker = kube.workers(m["name"])[leaf]
    segment = m["irb"]["access"][leaf]
    other = "leaf2" if leaf == "leaf1" else "leaf1"
    paths = IPv4Network(m["kubernetes"]["interconnect"])
    local, peer = (1, 2) if leaf == "leaf1" else (2, 1)
    expected = {
        "client": [m["nodes"]["client"]["ip"], m["kubernetes"]["worker_if"], segment["gateway"], m["nodes"][segment["host"]]["ip"]],
        "pod": [str(IPv4Network(nodes["cidrs"][other])[1]), "pod0", str(paths[peer]), str(paths[local])],
        "snat": [nodes["ips"][other], "pod0", str(paths[peer]), str(paths[local])],
    }

    def probe():
        observed = {}
        for key, (address, *_) in expected.items():
            text = kube._docker("exec", worker, "ip", "-j", "-4", "route", "get", address)
            session.save(worker, f"to-{key}.json", text)
            row, = json.loads(text)
            observed[key] = [row[key] for key in ("dst", "dev", "gateway", "prefsrc")]
        return observed == expected, observed

    return session.check("kube.return-path", worker, expected, probe)


def controls(session: Session) -> list[dict]:
    m = session.manifest
    source = m["nodes"]["client"]["ip"]
    border, = (link["a_ip"] for link in m["links"] if link["b"] == m["irb"]["external"]["ce"])
    control = session.check("kube.client-border", "client", {"src": source, "dst": border},
                            lambda: underlay.ping(session, "client", source, border))
    rows = [control]
    for entry in m["tenancy"]["tenants"][1]["access"].values():
        node, gw = entry["host"], entry["gateway"]
        src = m["nodes"][node]["ip"]
        rows.append(session.check("kube.warm", node, gw, lambda: underlay.ping(session, node, src, gw)))
        rows.append(verify_irb.gateway(session, entry))
    rows.append(underlay.host_ping(session, "kube.tenant-b", "hostc", "hostd"))
    return rows


def observe(session: Session, api: kube.Client, phase: Phase) -> list[dict]:
    state = json.loads((api.run.path / "cluster.json").read_text())
    service = _service(session, api, phase, state)
    nodes = _nodes(session, api, state)
    rows = [service, nodes, _peering(session, api, phase, state)]
    for leaf in kube.workers(api.run.name):
        if nodes["passed"] and (phase.fault != "worker-down" or leaf != phase.down):
            rows.append(_return_path(session, leaf, nodes["observed"]))
    rows.extend(verify_kube_routes.checks(
        session, phase.origins, down=phase.down, cut_spine=phase.cut_spine,
        pod_cidrs=state["pod_cidrs"] if phase.fault == "pod-cidr" else None,
    ))
    rows.extend(controls(session))
    if not all(c["passed"] for c in rows):
        return rows
    rows.append(verify_kube_wire.blocked(session, "client", session.manifest["kubernetes"]["rejected_vip"]))
    rows.append(verify_kube_wire.blocked(session, "hostc", session.manifest["kubernetes"]["vip"]))
    if phase.origins:
        endpoint = service["observed"]
        rows.append(verify_kube_wire.trace(session, phase.origins, endpoint["backend"], endpoint["pod"], nodes["observed"]["ips"]))
    else:
        rows.append(verify_kube_wire.blocked(session, "client", session.manifest["kubernetes"]["vip"]))
    return rows


def checks(session: Session) -> list[dict]:
    m = session.manifest
    rows = []
    try:
        with handle_termination(), kube.client(session.run) as api:
            rows.append(_status(session, api))
            rows.extend(underlay.checks(session))
            for node in underlay.nodes(m, "spine", "leaf"):
                rows.append(verify_overlay._sessions(session, node))
            for leaf in underlay.nodes(m, "leaf"):
                rows.extend(verify_tenants_links.checks(session, leaf))
            rows.extend(observe(session, api, Phase()))
    except KeyboardInterrupt as exc:
        raise Interrupted(rows + getattr(exc, "checks", [])) from exc
    return rows
