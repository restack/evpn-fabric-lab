from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import yaml

from scripts.runtime import Run, docker, read_versions, tail

CLUSTER = "io.x-k8s.kind.cluster"
OWNER = "efl.topology"
MARKER = "/etc/efl-kind.yaml"


def _docker(*args: str, timeout: float = 30) -> str:
    result = docker(*args, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"docker {shlex.join(args)}: {tail(result.stderr) or result.returncode}")
    return result.stdout.strip()


def _network(name: str) -> dict | None:
    ids = _docker("network", "ls", "--no-trunc", "-q", "--filter", f"name=^{name}-control$").split()
    if not ids:
        return None
    network, = json.loads(_docker("network", "inspect", *ids))
    return network


def _containers(name: str) -> list[dict]:
    ids = _docker("ps", "-aq", "--no-trunc", "--filter", f"label={CLUSTER}={name}").split()
    return json.loads(_docker("inspect", *ids)) if ids else []


def ensure_free(name: str) -> None:
    if _containers(name) or _network(name):
        raise RuntimeError(f"kind cluster or control network already exists for {name}, choose another RUN_ID")


def workers(name: str) -> dict[str, str]:
    return {"leaf1": f"{name}-worker", "leaf2": f"{name}-worker2"}


def _owned(run: Run, *, require_running: bool) -> tuple[dict | None, dict[str, dict]]:
    network, items = _network(run.name), _containers(run.name)
    wanted = {f"{run.name}-control-plane", *workers(run.name).values()}
    if network and (network["Name"] != f"{run.name}-control" or (network["Labels"] or {}).get(OWNER) != str(run.topology)):
        raise RuntimeError(f"control network for {run.name} belongs to another deployment")
    found = {}
    for item in items:
        name = item["Name"].lstrip("/")
        mounts = {m["Destination"]: m["Source"] for m in item["Mounts"] if not m["RW"]}
        if (name not in wanted or not network or item["HostConfig"]["NetworkMode"] != network["Name"]
                or mounts.get(MARKER) != str(run.path / "kubernetes/kind.yaml")):
            raise RuntimeError(f"refusing to act on kind node {name} outside {run.path}")
        found[name] = item
    if require_running and (found.keys() != wanted or any(
        not c["State"]["Running"] or c["State"]["Paused"] for c in found.values()
    )):
        raise RuntimeError(f"{run.name} needs all three kind nodes running")
    return network, found


def down(run: Run) -> None:
    network, items = _owned(run, require_running=False)
    if items:
        _docker("rm", "-fv", *(item["Id"] for item in items.values()), timeout=120)
    if network:
        _docker("network", "rm", network["Id"])
    ensure_free(run.name)


@dataclass(frozen=True)
class Client:
    run: Run
    config: Path

    def call(self, tool: str, *args: str, timeout: float = 30, stdin: str | None = None) -> str:
        env = {
            **os.environ, "KUBECONFIG": str(self.config), "KIND_EXPERIMENTAL_PROVIDER": "docker",
            "KIND_EXPERIMENTAL_DOCKER_NETWORK": f"{self.run.name}-control",
        }
        command = [tool, *args]
        if tool in ("cilium", "kubectl", "helm"):
            context = "--kube-context" if tool == "helm" else "--context"
            command += ["--kubeconfig", str(self.config), context, f"kind-{self.run.name}"]
        try:
            result = subprocess.run(
                command, input=stdin, env=env, capture_output=True, text=True, errors="replace",
                timeout=timeout, process_group=0,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{shlex.join(command)} timed out after {timeout:g}s") from exc
        if result.returncode:
            raise RuntimeError(f"{shlex.join(command)} exited {result.returncode}: {tail(result.stderr)}")
        return result.stdout

    def kubectl(self, *args: str, timeout: float = 30) -> str:
        return self.call("kubectl", *args, timeout=timeout)


@contextmanager
def client(run: Run) -> Iterator[Client]:
    _owned(run, require_running=True)
    with tempfile.TemporaryDirectory(prefix="efl-kube-") as temp:
        api = Client(run, Path(temp) / "config")
        api.config.write_text(api.call("kind", "get", "kubeconfig", "--name", run.name))
        api.config.chmod(0o600)
        yield api


def collect(run: Run, dest: Path) -> list[str]:
    dest.mkdir(parents=True)
    commands = {
        "status": ("cilium", "status"),
        "peers": ("cilium", "bgp", "peers"),
        "advertised": ("cilium", "bgp", "routes", "advertised", "ipv4", "unicast"),
        "resources": ("kubectl", "get", "services,deployments,endpointslices,pods"),
        "bgp": ("kubectl", "get", "ciliumbgpnodeconfigs,ciliumbgppeerconfigs,ciliumbgpadvertisements"),
        "pool": ("kubectl", "get", "ciliumloadbalancerippools"),
        "values": ("helm", "get", "values", "cilium", "-n", "kube-system"),
    }
    errors = []
    with client(run) as api:
        for name, command in commands.items():
            try:
                output = api.call(*command, "-o", "json")
                (dest / f"{name}.json").write_text(output)
            except RuntimeError as exc:
                errors.append(str(exc))
        for leaf, name in workers(run.name).items():
            for table in ("addr", "route"):
                try:
                    output = _docker("exec", name, "ip", "-j", "-4", table, "show")
                    (dest / f"{leaf}-worker-{table}.json").write_text(output + "\n")
                except RuntimeError as exc:
                    errors.append(str(exc))
    return errors


def _check_subnet(m: dict, control: IPv4Network) -> None:
    config, irb = m["kubernetes"], m["irb"]
    prefixes = [config[key] for key in ("pod_cidr", "service_cidr", "vip", "rejected_vip", "interconnect")]
    prefixes += [row["subnet"] for row in irb["access"].values()]
    prefixes += [irb["external"]["approved"], irb["external"]["rejected"]]
    for prefix in prefixes:
        if control.overlaps(IPv4Network(prefix)):
            raise RuntimeError(f"kind control network {control} overlaps lab address space {prefix}")


def _veth(left: str, right: str, local: str, remote: str, image: str) -> None:
    _docker("run", "--rm", "--network", f"container:{left}", "--pid", f"container:{right}",
            "--privileged", image, "ip", "link", "add", local, "type", "veth", "peer", "name", remote, "netns", "1")


def _attach(api: Client, pins: dict) -> tuple[str, dict[str, str]]:
    run = api.run
    manifest = run.manifest
    kube, irb = manifest["kubernetes"], manifest["irb"]
    names = workers(run.name)
    control = f"{run.name}-control-plane"
    api.kubectl("wait", "--for=jsonpath={.spec.podCIDR}", "node", "--all", "--timeout=60s", timeout=75)
    nodes = json.loads(api.kubectl("get", "nodes", "-o", "json"))["items"]
    addresses, cidrs = {}, {}
    for node in nodes:
        name = node["metadata"]["name"]
        address, = [a["address"] for a in node["status"]["addresses"] if a["type"] == "InternalIP"]
        addresses[name] = str(IPv4Address(address))
        cidrs[name] = IPv4Network(node["spec"]["podCIDR"])
    blocks = list(cidrs.values())
    if (set(addresses) != {control, *names.values()} or len(set(blocks)) != 3
            or any(b.prefixlen != 24 or not b.subnet_of(IPv4Network(kube["pod_cidr"])) for b in blocks)
            or any(names.get(n["metadata"]["labels"].get("efl-leaf")) != n["metadata"]["name"]
                   for n in nodes if n["metadata"]["name"] != control)):
        raise RuntimeError("expected a control plane and two labeled workers with distinct PodCIDRs")
    iface, interconnect = kube["worker_if"], IPv4Network(kube["interconnect"])
    _veth(names["leaf1"], names["leaf2"], "pod0", "pod0", pins["HOST_IMAGE"])
    for index, (leaf, worker) in enumerate(names.items(), 1):
        access = irb["access"][leaf]
        tap = access["host"]
        host = manifest["nodes"][tap]
        width = IPv4Network(access["subnet"]).prefixlen
        mtu = str(next(link["mtu"] for link in manifest["links"] if link["b"] == tap))
        _veth(run.container(tap), worker, "toworker", iface, pins["HOST_IMAGE"])
        run.exec(tap, "ip", "link", "set", "toworker", "mtu", mtu, "master", "brworker", "up")
        _docker("exec", worker, "ip", "link", "set", iface, "mtu", mtu, "address", host["mac"], "up")
        _docker("exec", worker, "ip", "addr", "add", f"{host['ip']}/{width}", "dev", iface)
        _docker("exec", worker, "ip", "route", "add", irb["external"]["approved"], "via", access["gateway"], "dev", iface)
        _docker("exec", worker, "ip", "link", "set", "pod0", "up")
        _docker("exec", worker, "ip", "addr", "add", f"{interconnect[index]}/30", "dev", "pod0")
        peer = names[f"leaf{3 - index}"]
        for prefix in (str(cidrs[peer]), f"{addresses[peer]}/32"):
            _docker("exec", worker, "ip", "route", "add", prefix, "via", str(interconnect[3 - index]), "dev", "pod0")
        _docker("exec", worker, "ip", "route", "add", str(cidrs[control]), "via", addresses[control], "dev", "eth0")
        _docker("exec", control, "ip", "route", "add", str(cidrs[worker]), "via", addresses[worker], "dev", "eth0")
    return addresses[control], {leaf: str(cidrs[worker]) for leaf, worker in names.items()}


def up(run: Run) -> None:
    pins = read_versions()
    resources = run.path / "kubernetes"
    version = pins["CILIUM_VERSION"]
    ensure_free(run.name)
    _docker("network", "create", "--label", f"{OWNER}={run.topology}", f"{run.name}-control")
    network = _network(run.name)
    if not network:
        raise RuntimeError(f"missing Docker control network for {run.name}")
    for subnet in network["IPAM"]["Config"]:
        _check_subnet(run.manifest, IPv4Network(subnet["Subnet"]))
    with tempfile.TemporaryDirectory(prefix="efl-kube-") as temp:
        api = Client(run, Path(temp) / "config")
        config = yaml.safe_load((resources / "kind.yaml").read_text())
        for node in config["nodes"]:
            node["extraMounts"] = [{
                "hostPath": str(resources / "kind.yaml"), "containerPath": MARKER, "readOnly": True,
            }]
        print(f"creating kind cluster {run.name} on {network['Name']}", flush=True)
        api.call("kind", "create", "cluster", "--name", run.name, "--image", pins["KIND_NODE"], "--config", "-",
                 "--kubeconfig", str(api.config), "--retain", timeout=420, stdin=yaml.safe_dump(config))
        _owned(run, require_running=True)
        address, cidrs = _attach(api, pins)
        print(f"installing Cilium {version} and the two LoadBalancer Services", flush=True)
        api.call("helm", "pull", "cilium", "--repo", "https://helm.cilium.io", "--version", version,
                 "--destination", temp, timeout=120)
        chart = Path(temp) / f"cilium-{version}.tgz"
        if hashlib.sha256(chart.read_bytes()).hexdigest() != pins["CILIUM_CHART_SHA256"]:
            raise RuntimeError(f"Cilium {version} chart differs from the pin in versions.env")
        api.call("helm", "install", "cilium", str(chart), "--namespace", "kube-system", "--set",
                 f"k8sServiceHost={address}", "-f", str(resources / "values.yaml"), timeout=180)
        api.call("cilium", "status", "--wait", "--wait-duration", "6m", timeout=390)
        api.kubectl("apply", "-f", str(resources / "bgp.yaml"), "-f", str(resources / "services.yaml"), timeout=60)
        api.kubectl("rollout", "status", "deployment/backend-leaf1", "--timeout=120s", timeout=135)
        for name, key in (("api", "vip"), ("denied", "rejected_vip")):
            ip = run.manifest["kubernetes"][key]
            api.kubectl("wait", "--for=jsonpath={.status.loadBalancer.ingress[0].ip}=" + ip, "service", name,
                        "--timeout=90s", timeout=105)
        service = json.loads(api.kubectl("get", "service", "api", "-o", "json"))
        state = {"service_uid": service["metadata"]["uid"], "pod_cidrs": cidrs}
        (run.path / "cluster.json").write_text(json.dumps(state, indent=2) + "\n")
