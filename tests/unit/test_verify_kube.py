import json
import signal
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import kube, render
from scripts import verify_kube as verify
from scripts import verify_kube_wire as wire
from scripts.runtime import Run
from scripts.verify import Session
from scripts.verify_capture import frames
from scripts.verify_kube import Phase

FIXTURES = Path(__file__).parents[1] / "fixtures/kubernetes"
FIRST = "efl-k8-try02-worker"
SECOND = FIRST + "2"
POD = "10.240.1.212"
VIP = "172.30.80.10"
IPS = {"leaf1": "172.25.0.4", "leaf2": "172.25.0.3"}


def read(name):
    return json.loads((FIXTURES / f"{name}.json").read_text())


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    root = tmp_path_factory.mktemp("kube")
    render.render("08-kubernetes-cilium", "try02", root)
    return Run(root)


@pytest.fixture
def api(run):
    commands = {
        ("kubectl", "get", "service", "api", "denied"): "services",
        ("kubectl", "get", "endpointslices", "-l", "kubernetes.io/service-name=api"): "endpoints",
        ("kubectl", "get", "ciliumbgppeerconfig", "fabric"): "peer-config",
        ("cilium", "bgp", "peers"): "peers",
        ("cilium", "bgp", "routes", "advertised", "ipv4", "unicast"): "advertised",
    }
    data = {key: read(key) for key in commands.values()}

    def call(*args):
        assert args[-2:] == ("-o", "json")
        return json.dumps(data[commands[args[:-2]]])

    return SimpleNamespace(run=run, call=call, data=data)


@pytest.mark.parametrize("phase,origins", [
    (Phase(), {"leaf1"}), (Phase("leaf2"), {"leaf2"}), (Phase(None), set()),
    (Phase(policy="Cluster"), {"leaf1", "leaf2"}), (Phase("leaf2", "Cluster"), {"leaf1", "leaf2"}),
    (Phase(fault="worker-down"), set()), (Phase(fault="session-down"), set()),
    (Phase(fault="pod-cidr"), {"leaf1"}), (Phase(cut_spine="spine1"), {"leaf1"}),
])
def test_advertisements_follow_policy_and_the_peer_state(run, phase, origins):
    assert phase.origins == origins
    cidrs = read("cluster")["pod_cidrs"]
    prefixes = verify.advertisements(run.manifest, phase, cidrs)
    for leaf, worker in kube.workers(run.name).items():
        if leaf == phase.down:
            assert worker not in prefixes
            continue
        assert "172.30.80.11/32" in prefixes[worker]
        assert (f"{VIP}/32" in prefixes[worker]) == (leaf in origins)
        assert (cidrs[leaf] in prefixes[worker]) == (phase.fault == "pod-cidr")


def test_pinned_cli_and_endpoint_records(api):
    session = Session(api.run, 0)
    service = verify._service(session, api, Phase(), read("cluster"))
    assert service["passed"] and service["observed"]["pod"] == POD
    peers = verify._peering(session, api, Phase(), read("cluster"))
    assert peers["passed"]
    assert peers["observed"] == {FIRST: ["172.30.80.10/32", "172.30.80.11/32"], SECOND: ["172.30.80.11/32"]}
    assert all((api.run.path / f).is_file() for f in peers["evidence"].split())


@pytest.mark.parametrize("change", [
    "replaced", "owner", "port", "policy", "vip", "pod-cidr", "target", "terminating",
    "not-ready", "duplicate", "missing-slice", "missing-ready",
])
def test_service_requires_the_same_vip_uid_and_one_ready_backend(api, change):
    svc = api.data["services"]["items"][0]
    item = api.data["endpoints"]["items"][0]
    endpoint = item["endpoints"][0]
    match change:
        case "replaced":
            svc["metadata"]["uid"] = item["metadata"]["ownerReferences"][0]["uid"] = "replacement"
        case "owner":
            item["metadata"]["ownerReferences"][0]["uid"] = "foreign"
        case "port":
            item["ports"][0]["port"] += 1
        case "policy":
            svc["spec"]["externalTrafficPolicy"] = "Cluster"
        case "vip":
            svc["status"]["loadBalancer"]["ingress"][0]["ip"] = "172.30.80.11"
        case "pod-cidr":
            endpoint["addresses"] = ["10.240.2.4"]
        case "target":
            endpoint["targetRef"]["kind"] = "Node"
        case "terminating":
            endpoint["conditions"]["terminating"] = True
        case "not-ready":
            endpoint["conditions"]["ready"] = False
        case "duplicate":
            item["endpoints"].append(endpoint)
        case "missing-slice":
            api.data["endpoints"]["items"] = []
        case "missing-ready":
            del endpoint["conditions"]["ready"]
    assert not verify._service(Session(api.run, 0), api, Phase(), read("cluster"))["passed"]


@pytest.mark.parametrize("endpoints", [[], None])
def test_empty_endpoint_slice_requires_explicit_scale_to_zero(api, endpoints):
    item = api.data["endpoints"]["items"][0]
    item["endpoints"] = endpoints
    if endpoints is None:
        item["ports"] = None
    assert verify._service(Session(api.run, 0), api, Phase(None), read("cluster"))["passed"]
    assert not verify._service(Session(api.run, 0), api, Phase(), read("cluster"))["passed"]
    item["metadata"]["ownerReferences"][0]["uid"] = "foreign"
    assert not verify._service(Session(api.run, 0), api, Phase(None), read("cluster"))["passed"]


@pytest.mark.parametrize("bad", [{}, "", False, 0])
def test_malformed_endpoint_list_cannot_prove_withdrawal(api, bad):
    api.data["endpoints"]["items"][0]["endpoints"] = bad
    assert not verify._service(Session(api.run, 0), api, Phase(None), read("cluster"))["passed"]


@pytest.mark.parametrize("change", [
    "hold", "graceful", "config", "neighbor", "family", "asn", "withdraw", "extra", "control", "counter", "missing",
])
def test_advertisements_check_peer_identity_timers_and_both_negative_controls(api, change):
    peer = api.data["peers"][FIRST][0]
    offers = api.data["advertised"]
    match change:
        case "hold":
            peer["applied-hold-time-seconds"] = 90
        case "graceful":
            peer["graceful-restart"]["enabled"] = True
        case "config":
            api.data["peer-config"]["spec"]["gracefulRestart"]["enabled"] = True
        case "neighbor":
            offers[FIRST][0]["neighbor"] = "192.168.20.1"
        case "family":
            offers[SECOND][0]["paths"][0]["family"]["afi"] = "ipv6"
        case "asn":
            peer["peer-asn"] = 65000
        case "withdraw":
            offers[FIRST].pop()
            peer["families"][0]["advertised"] = 1
        case "extra":
            offers[SECOND][0]["prefix"] = VIP + "/32"
        case "control":
            offers[api.run.name + "-control-plane"] = offers[FIRST]
        case "counter":
            peer["families"][0]["advertised"] += 1
        case "missing":
            del offers[SECOND]
    assert not verify._peering(Session(api.run, 0), api, Phase(), read("cluster"))["passed"]


@pytest.fixture
def packets(run):
    result = {label: [] for label in wire.taps(run.manifest)}
    for path in FIXTURES.glob("*.pcap"):
        result[path.stem] = frames(path.read_bytes())
    return result


@pytest.mark.parametrize("failure", ["open", "finish", "save", "interrupt"])
def test_wire_closes_all_started_taps_on_error_or_interrupt(run, monkeypatch, failure):
    sources = wire.taps(run.manifest)
    ce = sources["handoff"]
    handoff = run.container(ce.node), ce.iface
    barrier = threading.Barrier(len(sources), timeout=5)
    closed, requested = [], []
    session = Session(run, 0)
    save = session.save

    class Tap:
        def __init__(self, container, iface, *args, **options):
            self.key = container, iface
            barrier.wait()
            if failure == "open" and self.key == handoff:
                raise OSError("capture open")

        @property
        def listening(self):
            if failure == "interrupt" and self.key == handoff and not closed:
                signal.raise_signal(signal.SIGINT)
            return True

        def finish(self):
            closed.append(self.key)
            if failure == "finish" and len(closed) == 1:
                raise RuntimeError("capture finish")
            return b"", "trace"

    def record(node, name, data):
        if failure == "save" and node == "wire" and len(closed) == 1:
            raise OSError("capture save")
        return save(node, name, data)

    monkeypatch.setattr(wire, "Capture", Tap)
    monkeypatch.setattr(session, "save", record)
    monkeypatch.setattr(wire, "request", lambda *argv: requested.append(argv))
    if failure == "interrupt":
        with pytest.raises(KeyboardInterrupt):
            wire.trace(session, {"leaf1"}, FIRST, POD, IPS)
        assert not requested and len(set(closed)) == len(closed) == len(sources)
        return
    result = wire.trace(session, {"leaf1"}, FIRST, POD, IPS)
    assert not result["passed"] and f"capture {failure}" in result["error"]
    assert len(requested) == int(failure != "open")
    assert len(set(closed)) == len(closed) == len(sources) - int(failure == "open")
    assert len([file for file in result["evidence"].split() if file.endswith(".pcap")]) == len(sources) - 1


def test_nonce_and_tcp_sequences_match_from_the_ce_to_the_worker(run, packets):
    assert wire.path(run.manifest, packets, read("curl"), {"leaf1"}, FIRST, POD, IPS) == {
        "ingress": "leaf1", "backend": FIRST, "pod": POD, "vni": 50001, "request_spine": "spine1",
        "reply_spine": "spine1", "remote_backend": False,
    }


@pytest.mark.parametrize("missing", [None, "leaf1-pod", "leaf2-pod", "wrong-snat"])
def test_remote_backend_requires_the_same_translated_exchange_on_both_ends_of_pod0(run, missing):
    packets = {label: [] for label in wire.taps(run.manifest)}
    for path in (FIXTURES / "remote").glob("*.pcap"):
        if path.stem != missing:
            packets[path.stem] = frames(path.read_bytes())
    ips = {**IPS, "leaf1": "172.25.0.5"} if missing == "wrong-snat" else IPS
    args = (run.manifest, packets, read("remote/curl"), {"leaf1", "leaf2"}, SECOND, "10.240.2.145", ips)
    if missing:
        with pytest.raises(ValueError):
            wire.path(*args)
    else:
        assert wire.path(*args)["remote_backend"] is True


@pytest.mark.parametrize("tap", ["handoff", "spine1", "leaf1", "leaf1-worker"])
def test_missing_or_truncated_http_data_invalidates_the_path(run, packets, tap):
    packets[tap] = [f[:-1] if b"GET /?efl" in f else f for f in packets[tap]]
    with pytest.raises(ValueError):
        wire.path(run.manifest, packets, read("curl"), {"leaf1"}, FIRST, POD, IPS)


@pytest.mark.parametrize("tap", ["leaf2", "leaf2-worker", "leaf1-management", "leaf2-management", "leaf1-pod"])
def test_duplicate_delivery_and_management_bypass_are_failures(run, packets, tap):
    packets[tap] = packets["leaf1"]
    with pytest.raises(ValueError):
        wire.path(run.manifest, packets, read("curl"), {"leaf1"}, FIRST, POD, IPS)


@pytest.mark.parametrize("change", ["nonce", "body", "status", "client", "port", "origin", "vni", "rmac", "sequence"])
def test_http_identity_and_tunnel_headers_are_part_of_the_proof(run, packets, change):
    curl = read("curl")
    origins = {"leaf1"}
    match change:
        case "nonce":
            curl["nonce"] = "stale"
        case "body":
            curl["body"] = SECOND
        case "status":
            curl["status"] = 404
        case "client":
            curl["src"] = "203.0.113.3"
        case "port":
            curl["src_port"] += 1
        case "origin":
            origins = {"leaf2"}
        case "vni" | "rmac" | "sequence":
            pos = {"vni": 48, "rmac": 50, "sequence": 88}[change]
            packets["spine1"] = [f[:pos] + bytes([f[pos] ^ 1]) + f[pos + 1:] for f in packets["spine1"]]
    with pytest.raises(ValueError):
        wire.path(run.manifest, packets, curl, origins, FIRST, POD, IPS)


@pytest.mark.parametrize("code,output,passed", [
    (7, "\n000 7 -1 ", True), (28, "\n000 28 -1 ", True), (28, "\n000 28 35820 203.0.113.2", False),
    (0, "error\n404 0 35820 203.0.113.2", False), (1, "", False), (125, "\n000 7 -1 ", False),
])
def test_docker_or_curl_failure_cannot_substitute_for_isolation(run, monkeypatch, code, output, passed):
    def docker(*args, timeout):
        assert args[args.index("--interface") + 1] == "eth1"
        return subprocess.CompletedProcess(args, code, output, "")

    monkeypatch.setattr(wire, "docker", docker)
    assert wire.blocked(Session(run, 0), "client", "172.30.80.11")["passed"] == passed
