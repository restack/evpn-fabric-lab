import json
import subprocess
from ipaddress import ip_interface
from itertools import permutations

import pytest

from scripts import verify as verify_module
from scripts import verify_underlay
from scripts.runtime import Run
from scripts.verify import Session, verify
from scripts.verify_underlay import fabric_links, node_links

LAB01 = {
    "lab": "01-l3-clos",
    "run_id": "t1",
    "name": "efl-l1-t1",
    "overlay": "none",
    "vni": 10010,
    "nodes": {
        "spine1": {"role": "spine", "asn": 65000, "router_id": "10.255.0.1", "vtep": None},
        "spine2": {"role": "spine", "asn": 65000, "router_id": "10.255.0.2", "vtep": None},
        "leaf1": {"role": "leaf", "asn": 65101, "router_id": "10.255.0.11", "vtep": "10.254.0.11"},
        "leaf2": {"role": "leaf", "asn": 65102, "router_id": "10.255.0.12", "vtep": "10.254.0.12"},
        "hosta": {"role": "host", "ip": None, "mac": None},
        "hostb": {"role": "host", "ip": None, "mac": None},
    },
    "links": [
        {"a": "spine1", "a_if": "eth1", "a_ip": "10.0.0.0", "b": "leaf1", "b_if": "eth1", "b_ip": "10.0.0.1", "mtu": 1600},
        {"a": "spine2", "a_if": "eth1", "a_ip": "10.0.0.2", "b": "leaf1", "b_if": "eth2", "b_ip": "10.0.0.3", "mtu": 1600},
        {"a": "spine1", "a_if": "eth2", "a_ip": "10.0.0.4", "b": "leaf2", "b_if": "eth1", "b_ip": "10.0.0.5", "mtu": 1600},
        {"a": "spine2", "a_if": "eth2", "a_ip": "10.0.0.6", "b": "leaf2", "b_if": "eth2", "b_ip": "10.0.0.7", "mtu": 1600},
        {"a": "leaf1", "a_if": "eth3", "a_ip": None, "b": "hosta", "b_if": "eth1", "b_ip": None, "mtu": 1500},
        {"a": "leaf2", "a_if": "eth3", "a_ip": None, "b": "hostb", "b_if": "eth1", "b_ip": None, "mtu": 1500},
    ],
}

LAB04 = {
    **LAB01,
    "irb": {"case": "external"},
    "nodes": {
        **LAB01["nodes"],
        "border1": {"role": "leaf", "asn": 65103, "router_id": "10.255.0.13", "vtep": "10.254.0.13"},
        "ce1": {"role": "ce", "asn": 65201, "router_id": "10.255.0.21", "vtep": None},
    },
    "links": [
        *LAB01["links"],
        {"a": "spine1", "a_if": "eth3", "a_ip": "10.0.0.8", "b": "border1", "b_if": "eth1", "b_ip": "10.0.0.9", "mtu": 1600},
        {"a": "spine2", "a_if": "eth3", "a_ip": "10.0.0.10", "b": "border1", "b_if": "eth2", "b_ip": "10.0.0.11", "mtu": 1600},
        {"a": "border1", "a_if": "eth3", "a_ip": "10.1.0.0", "b": "ce1", "b_if": "eth1", "b_ip": "10.1.0.1", "mtu": 1500},
    ],
}

PEERS = {
    "spine1": {"10.0.0.1": 65101, "10.0.0.5": 65102},
    "spine2": {"10.0.0.3": 65101, "10.0.0.7": 65102},
    "leaf1": {"10.0.0.0": 65000, "10.0.0.2": 65000},
    "leaf2": {"10.0.0.4": 65000, "10.0.0.6": 65000},
}
UPLINKS = {"leaf1": [("10.0.0.0", "eth1"), ("10.0.0.2", "eth2")], "leaf2": [("10.0.0.4", "eth1"), ("10.0.0.6", "eth2")]}
LOCAL = {"leaf1": ("10.255.0.11", "10.254.0.11"), "leaf2": ("10.255.0.12", "10.254.0.12")}
REMOTE = {"leaf1": LOCAL["leaf2"], "leaf2": LOCAL["leaf1"]}
AS_PATH = {"leaf1": "65000 65102", "leaf2": "65000 65101"}
SPINE_LOOPBACKS = {"spine1": "10.255.0.1/32", "spine2": "10.255.0.2/32"}
LEAF_LOOPBACKS = ["10.254.0.11/32", "10.254.0.12/32", "10.255.0.11/32", "10.255.0.12/32"]
PING_ARGS = ("ping", "-n", "-c", "3", "-i", "0.2", "-w", "3", "-I")
LINKS = ("ip", "-j", "-d", "link", "show")


def vtysh(command):
    return ("vtysh", "-c", command)


def ping_output(src, dst, sent=3, received=3):
    return (
        f"PING {dst} ({dst}) from {src} : 56(84) bytes of data.\n"
        + "".join(f"64 bytes from {dst}: icmp_seq={i} ttl=63 time=0.1 ms\n" for i in range(1, received + 1))
        + f"\n--- {dst} ping statistics ---\n{sent} packets transmitted, {received} received, 0% packet loss, time 402ms\n"
    )


class Fail:
    def __init__(self, stderr, returncode=1):
        self.stderr, self.returncode = stderr, returncode


def healthy_underlay():
    responses = {}
    for node, peers in PEERS.items():
        responses[node, vtysh("show bgp ipv4 unicast summary json")] = {
            "routerId": "x",
            "peers": {ip: {"remoteAs": asn, "state": "Established", "pfxRcd": 3} for ip, asn in peers.items()},
        }
        spines_known = [SPINE_LOOPBACKS[node]] if node in SPINE_LOOPBACKS else list(SPINE_LOOPBACKS.values())
        routes = sorted(LEAF_LOOPBACKS + spines_known)
        responses[node, vtysh("show bgp ipv4 unicast json")] = {"routerId": "x", "routes": {p: [{}] for p in routes}}
        responses[node, ("ip", "-j", "route", "show")] = [
            {"dst": "10.0.0.0/31", "dev": "eth1", "protocol": "kernel", "scope": "link"},
            *({"dst": p.removesuffix("/32"), "nhid": 20, "protocol": "bgp"} for p in routes),
        ]
        responses[node, vtysh("show bgp l2vpn evpn summary json")] = {}
        responses[node, LINKS] = [
            {"ifname": "lo", "link_type": "loopback"},
            {"ifname": "eth0", "linkinfo": {"info_kind": "veth"}},
            *({"ifname": link.interface, "linkinfo": {"info_kind": "veth"}} for link in node_links(LAB01, node)),
        ]
    for host in ("hosta", "hostb"):
        responses[host, ("ip", "-j", "addr", "show", "dev", "eth1")] = [
            {"ifname": "eth1", "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"], "addr_info": []}
        ]
    for leaf, hops in UPLINKS.items():
        responses.update(pair_replies(leaf, LOCAL[leaf], REMOTE[leaf], hops, AS_PATH[leaf]))
    return responses


def pair_replies(leaf, local, remote, hops, as_path):
    (router_id, vtep), (remote_router_id, remote_vtep) = local, remote
    prefix = f"{remote_vtep}/32"
    responses = {}
    responses[leaf, vtysh(f"show bgp ipv4 unicast {prefix} json")] = {
        "prefix": prefix,
        "paths": [
            {
                "aspath": {"string": as_path},
                "valid": True,
                "multipath": True,
                "bestpath": {"overall": True},
                "nexthops": [{"ip": hops[0][0]}],
            },
            {"aspath": {"string": as_path}, "valid": True, "multipath": True, "nexthops": [{"ip": hops[1][0]}]},
        ],
    }
    responses[leaf, vtysh(f"show ip route {prefix} json")] = {
        prefix: [
            {
                "protocol": "bgp",
                "selected": True,
                "installed": True,
                "nexthops": [{"ip": ip, "interfaceName": dev, "active": True, "fib": True} for ip, dev in hops],
            }
        ]
    }
    responses[leaf, ("ip", "-j", "route", "show", prefix)] = [
        {
            "dst": remote_vtep,
            "nhid": 25,
            "protocol": "bgp",
            "nexthops": [{"gateway": ip, "dev": dev, "weight": 1, "flags": []} for ip, dev in hops],
        }
    ]
    responses[leaf, ("ip", "-j", "nexthop", "show")] = [
        {"id": 25, "group": [{"id": 23}, {"id": 24}], "protocol": "zebra", "flags": []},
        {"id": 23, "gateway": hops[0][0], "dev": hops[0][1], "scope": "link", "protocol": "zebra", "flags": []},
        {"id": 24, "gateway": hops[1][0], "dev": hops[1][1], "scope": "link", "protocol": "zebra", "flags": []},
    ]
    responses[leaf, ("ip", "-j", "route", "get", remote_vtep, "from", vtep)] = [
        {"dst": remote_vtep, "from": vtep, "gateway": hops[1][0], "dev": hops[1][1], "flags": []}
    ]
    for src, dst in ((router_id, remote_router_id), (vtep, remote_vtep)):
        responses[leaf, (*PING_ARGS, src, dst)] = ping_output(src, dst)
    return responses


def fabric_replies(manifest):
    nodes = manifest["nodes"]
    routers = sorted(name for name, node in nodes.items() if node["role"] in ("spine", "leaf"))
    ports = {name: [] for name in routers}
    for link in manifest["links"]:
        if link["a"] in ports and link["b"] in ports:
            ports[link["a"]].append((link["a_if"], link["a_ip"], link["b"], link["b_ip"]))
            ports[link["b"]].append((link["b_if"], link["b_ip"], link["a"], link["a_ip"]))

    def own(name):
        return (nodes[name]["router_id"], nodes[name]["vtep"])

    responses = {}
    for node in routers:
        learned = [
            ip
            for other in routers
            if other != node and "leaf" in (nodes[node]["role"], nodes[other]["role"])
            for ip in own(other)
            if ip
        ]
        responses[node, vtysh("show bgp ipv4 unicast summary json")] = {
            "peers": {ip: {"remoteAs": nodes[peer]["asn"], "state": "Established"} for _, _, peer, ip in ports[node]}
        }
        routes = [ip for ip in own(node) if ip] + learned
        responses[node, vtysh("show bgp ipv4 unicast json")] = {"routes": {f"{ip}/32": [{}] for ip in routes}}
        responses[node, ("ip", "-j", "route", "show")] = [
            *(
                {"dst": str(ip_interface(f"{ip}/31").network), "dev": dev, "protocol": "kernel", "scope": "link"}
                for dev, ip, _, _ in ports[node]
            ),
            *({"dst": ip, "nhid": 25, "protocol": "bgp", "metric": 20} for ip in learned),
        ]
        if nodes[node]["role"] != "leaf":
            continue
        hops = sorted((ip, dev) for dev, _, _, ip in ports[node])
        spine_asn = nodes[ports[node][0][2]]["asn"]
        for remote in routers:
            if remote != node and nodes[remote]["role"] == "leaf":
                as_path = f"{spine_asn} {nodes[remote]['asn']}"
                responses.update(pair_replies(node, own(node), own(remote), hops, as_path))
    return responses


@pytest.fixture
def docker(monkeypatch):
    responses = {}

    def fake_run(argv, **kwargs):
        assert argv[:2] == ["docker", "exec"]
        node, command = argv[2].rsplit("-", 1)[1], tuple(argv[3:])
        reply = responses.get((node, command), Fail(f"unexpected command {command}", 127))
        if callable(reply):
            reply = reply()
        if isinstance(reply, Fail):
            return subprocess.CompletedProcess(argv, reply.returncode, "", reply.stderr)
        stdout = reply if isinstance(reply, str) else json.dumps(reply)
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return responses


def make_run(tmp_path, manifest=LAB01):
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    return Run(tmp_path)


def by_key(checks):
    return {(check["id"], check["node"]): check for check in checks}


def failed(checks):
    return sorted((check["id"], check["node"]) for check in checks if not check["passed"])


UNDERLAY_KEYS = sorted(
    [(f"underlay.{name}", node) for name in ("bgp-sessions", "bgp-routes", "kernel-routes") for node in PEERS]
    + [
        (f"underlay.{name}", leaf)
        for name in ("bgp-ecmp", "zebra-ecmp", "kernel-ecmp", "route-get", "ping-router", "ping-vtep")
        for leaf in UPLINKS
    ]
    + [("underlay.no-overlay", node) for node in PEERS]
    + [("underlay.host-unaddressed", host) for host in ("hosta", "hostb")]
)


def test_healthy_underlay_passes_every_check_with_evidence(tmp_path, docker):
    docker.update(healthy_underlay())
    run = make_run(tmp_path)

    checks = verify(run, timeout=0)

    assert sorted(by_key(checks)) == UNDERLAY_KEYS
    assert failed(checks) == []
    for check in checks:
        assert set(check) >= {"id", "passed", "node", "expected", "observed", "evidence"}
        for path in check["evidence"].split():
            assert (run.path / path).is_file()
    assert json.loads(json.dumps(checks)) == checks
    [saved] = (run.path / "verify").glob("*/checks.json")
    assert json.loads(saved.read_text()) == checks


def test_ecmp_checks_report_each_layer(tmp_path, docker):
    docker.update(healthy_underlay())

    checks = by_key(verify(make_run(tmp_path), timeout=0))

    assert checks["underlay.bgp-ecmp", "leaf1"]["observed"]["used"] == [
        ["10.0.0.0", "65000 65102"],
        ["10.0.0.2", "65000 65102"],
    ]
    assert checks["underlay.zebra-ecmp", "leaf2"]["observed"]["nexthops"] == [["10.0.0.4", "eth1"], ["10.0.0.6", "eth2"]]
    assert checks["underlay.kernel-ecmp", "leaf1"]["observed"] == {
        "nhid": 25,
        "nexthops": [["10.0.0.0", "eth1"], ["10.0.0.2", "eth2"]],
        "weights": [1, 1],
        "unusable": [],
    }
    assert checks["underlay.route-get", "leaf1"]["observed"] == {"nexthop": ["10.0.0.2", "eth2"]}
    assert checks["underlay.ping-vtep", "leaf2"]["observed"] == {
        "src": "10.254.0.12",
        "dst": "10.254.0.11",
        "transmitted": 3,
        "received": 3,
    }


def test_kernel_group_with_one_member_fails_only_kernel_ecmp(tmp_path, docker):
    docker.update(healthy_underlay())
    docker["leaf1", ("ip", "-j", "nexthop", "show")] = [
        {"id": 25, "group": [{"id": 23}]},
        {"id": 23, "gateway": "10.0.0.0", "dev": "eth1", "flags": []},
    ]

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == [("underlay.kernel-ecmp", "leaf1")]
    assert by_key(checks)["underlay.kernel-ecmp", "leaf1"]["observed"]["nexthops"] == [["10.0.0.0", "eth1"]]


def test_unresolvable_nhid_is_a_specific_error(tmp_path, docker):
    docker.update(healthy_underlay())
    docker["leaf2", ("ip", "-j", "nexthop", "show")] = []

    check = by_key(verify(make_run(tmp_path), timeout=0))["underlay.kernel-ecmp", "leaf2"]

    assert not check["passed"]
    assert check["error"] == "LookupError: nhid 25 is absent from `ip nexthop show`"


def test_session_set_must_match_exactly(tmp_path, docker):
    docker.update(healthy_underlay())
    docker["leaf1", vtysh("show bgp ipv4 unicast summary json")] = {
        "peers": {
            "10.0.0.0": {"remoteAs": 65000, "state": "Established"},
            "10.0.0.2": {"remoteAs": 65000, "state": "Active"},
            "10.255.0.1": {"remoteAs": 65530, "state": "Established"},
        }
    }

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == [("underlay.bgp-sessions", "leaf1")]
    observed = by_key(checks)["underlay.bgp-sessions", "leaf1"]["observed"]
    assert observed["10.0.0.2"]["state"] == "Active"
    assert "10.255.0.1" in observed


def test_tenant_route_and_default_route_are_leaks(tmp_path, docker):
    docker.update(healthy_underlay())
    rib = docker["leaf1", vtysh("show bgp ipv4 unicast json")]
    rib["routes"]["192.168.10.0/24"] = [{}]
    docker["leaf2", ("ip", "-j", "route", "show")].append({"dst": "default", "gateway": "172.20.0.1", "dev": "eth0"})

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == [("underlay.bgp-routes", "leaf1"), ("underlay.kernel-routes", "leaf2")]
    assert by_key(checks)["underlay.bgp-routes", "leaf1"]["observed"]["unexpected"] == ["192.168.10.0/24"]
    assert by_key(checks)["underlay.kernel-routes", "leaf2"]["observed"]["default"] is True


def test_missing_remote_loopback_fails_in_frr_and_kernel(tmp_path, docker):
    docker.update(healthy_underlay())
    del docker["spine1", vtysh("show bgp ipv4 unicast json")]["routes"]["10.254.0.12/32"]
    table = docker["spine1", ("ip", "-j", "route", "show")]
    table[:] = [route for route in table if route["dst"] != "10.254.0.12"]

    checks = by_key(verify(make_run(tmp_path), timeout=0))

    assert checks["underlay.bgp-routes", "spine1"]["observed"]["missing"] == ["10.254.0.12/32"]
    assert checks["underlay.kernel-routes", "spine1"]["observed"]["missing"] == ["10.254.0.12/32"]


def test_command_failure_becomes_a_failed_check(tmp_path, docker):
    docker.update(healthy_underlay())
    docker["spine2", vtysh("show bgp ipv4 unicast summary json")] = Fail("bgpd is not running")
    docker["leaf1", (*PING_ARGS, "10.254.0.11", "10.254.0.12")] = Fail("")
    run = make_run(tmp_path)

    checks = by_key(verify(run, timeout=0))

    session = checks["underlay.bgp-sessions", "spine2"]
    assert not session["passed"] and "bgpd is not running" in session["error"]
    assert (run.path / session["evidence"]).read_text().startswith("spine2: `vtysh -c")
    assert not checks["underlay.ping-vtep", "leaf1"]["passed"]
    assert checks["underlay.ping-router", "leaf1"]["passed"]


def test_partial_loss_inside_the_ping_deadline_still_needs_three_replies(tmp_path, docker):
    docker.update(healthy_underlay())
    docker["leaf2", (*PING_ARGS, "10.255.0.12", "10.255.0.11")] = ping_output("10.255.0.12", "10.255.0.11", 5, 3)
    docker["leaf1", (*PING_ARGS, "10.255.0.11", "10.255.0.12")] = ping_output("10.255.0.11", "10.255.0.12", 15, 2)

    checks = by_key(verify(make_run(tmp_path), timeout=0))

    assert checks["underlay.ping-router", "leaf2"]["passed"]
    assert not checks["underlay.ping-router", "leaf1"]["passed"]


def test_polls_until_the_condition_holds(tmp_path, docker, monkeypatch):
    docker.update(healthy_underlay())
    ready = docker["leaf2", vtysh("show bgp ipv4 unicast summary json")]
    replies = iter([{"peers": {}}, Fail("bgpd starting"), ready])
    docker["leaf2", vtysh("show bgp ipv4 unicast summary json")] = lambda: next(replies)
    sleeps = []
    monkeypatch.setattr(verify_module.time, "sleep", sleeps.append)

    check = by_key(verify(make_run(tmp_path), timeout=30))["underlay.bgp-sessions", "leaf2"]

    assert check["passed"] and check["attempts"] == 3
    assert sleeps == [1.0, 1.0]


def test_gives_up_at_the_deadline(tmp_path, docker, monkeypatch):
    docker.update(healthy_underlay())
    docker["leaf2", vtysh("show bgp ipv4 unicast summary json")] = {"peers": {}}
    clock = iter(range(0, 1000, 5))
    monkeypatch.setattr(verify_module.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(verify_module.time, "sleep", lambda seconds: None)

    check = by_key(verify(make_run(tmp_path), timeout=12))["underlay.bgp-sessions", "leaf2"]

    assert not check["passed"]
    assert check["observed"] == {}
    assert check["attempts"] >= 2


def test_each_verification_keeps_its_own_evidence(tmp_path, docker):
    docker.update(healthy_underlay())
    run = make_run(tmp_path)

    verify(run, timeout=0)
    verify(run, timeout=0)

    assert len(list((run.path / "verify").iterdir())) == 2


def test_remote_vtep_paths_need_the_exact_as_path(tmp_path, docker):
    docker.update(healthy_underlay())
    docker["leaf2", vtysh("show bgp ipv4 unicast 10.254.0.11/32 json")]["paths"][1]["aspath"]["string"] = "65000 65101 65101"

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == [("underlay.bgp-ecmp", "leaf2")]
    assert by_key(checks)["underlay.bgp-ecmp", "leaf2"]["observed"]["used"][1] == ["10.0.0.6", "65000 65101 65101"]


def test_lab01_rejects_evpn_peers_vxlan_devices_and_host_addresses(tmp_path, docker):
    docker.update(healthy_underlay())
    docker["spine1", vtysh("show bgp l2vpn evpn summary json")] = {"peers": {"10.255.0.11": {"state": "Active"}}}
    docker["leaf2", LINKS].append({"ifname": "vx0", "linkinfo": {"info_kind": "vxlan"}})
    docker["hosta", ("ip", "-j", "addr", "show", "dev", "eth1")] = [
        {"ifname": "eth1", "addr_info": [{"family": "inet", "local": "192.168.10.11", "prefixlen": 24}]}
    ]

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == [
        ("underlay.host-unaddressed", "hosta"),
        ("underlay.no-overlay", "leaf2"),
        ("underlay.no-overlay", "spine1"),
    ]
    observed = by_key(checks)
    assert observed["underlay.no-overlay", "spine1"]["observed"] == {"evpn_peers": ["10.255.0.11"], "vxlan": []}
    assert observed["underlay.no-overlay", "leaf2"]["observed"] == {"evpn_peers": [], "vxlan": ["vx0"]}
    assert observed["underlay.host-unaddressed", "hosta"]["observed"] == {"ifname": ["eth1"], "ipv4": ["192.168.10.11"]}


@pytest.mark.parametrize("reply", [[], [{}, {}, {}, {}], [{"ifname": "eth1"}], [{"ifname": "lo", "link_type": "loopback"}]])
def test_lab01_cannot_prove_absence_from_an_incomplete_link_dump(tmp_path, docker, reply):
    docker.update(healthy_underlay())
    docker["leaf1", LINKS] = reply

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == [("underlay.no-overlay", "leaf1")]
    evidence = by_key(checks)["underlay.no-overlay", "leaf1"]["evidence"]
    assert json.loads((tmp_path / evidence.split()[-1]).read_text()) == reply


@pytest.mark.parametrize(
    "extra",
    [
        {},
        {"ifname": "vx0"},
        {"ifname": "vx0", "linkinfo": {"info_kind": None}},
        {"ifname": "", "linkinfo": {"info_kind": "veth"}},
    ],
)
def test_lab01_rejects_unidentified_extra_links(tmp_path, docker, extra):
    docker.update(healthy_underlay())
    docker["spine1", LINKS].append(extra)

    assert failed(verify(make_run(tmp_path), timeout=0)) == [("underlay.no-overlay", "spine1")]


def test_lab01_absence_needs_the_evidence_fields(tmp_path, docker):
    docker.update(healthy_underlay())
    docker["leaf1", vtysh("show bgp l2vpn evpn summary json")] = {"routerId": "10.255.0.11", "neighbors": {}}
    docker["hostb", ("ip", "-j", "addr", "show", "dev", "eth1")] = [{"ifname": "eth1"}]

    checks = by_key(verify(make_run(tmp_path), timeout=0))

    assert checks["underlay.no-overlay", "leaf1"]["error"] == "KeyError: 'peers'"
    assert checks["underlay.host-unaddressed", "hostb"]["error"] == "KeyError: 'addr_info'"


@pytest.mark.parametrize(
    ("command", "reply", "check_id"),
    [
        ("show bgp ipv4 unicast summary json", [], "underlay.bgp-sessions"),
        ("show bgp ipv4 unicast summary json", {"peers": {"10.0.0.0": None}}, "underlay.bgp-sessions"),
        ("show bgp ipv4 unicast 10.254.0.12/32 json", [], "underlay.bgp-ecmp"),
        ("show bgp ipv4 unicast 10.254.0.12/32 json", {"paths": [None]}, "underlay.bgp-ecmp"),
    ],
)
def test_malformed_frr_data_fails_one_check_and_preserves_all_results(tmp_path, docker, command, reply, check_id):
    docker.update(healthy_underlay())
    docker["leaf1", vtysh(command)] = reply

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == [(check_id, "leaf1")]
    check = by_key(checks)[check_id, "leaf1"]
    assert check["error"]
    assert json.loads((tmp_path / check["evidence"]).read_text()) == reply
    assert json.loads(next(tmp_path.glob("verify/*/checks.json")).read_text()) == checks


@pytest.mark.parametrize("reply", ["", "null", "{}", '{"ifname": "vx0"}', "[null]", "[[]]"])
def test_iproute2_must_print_a_json_list(tmp_path, docker, reply):
    docker.update(healthy_underlay())
    docker["leaf1", LINKS] = reply
    docker["hostb", ("ip", "-j", "addr", "show", "dev", "eth1")] = reply

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == [("underlay.host-unaddressed", "hostb"), ("underlay.no-overlay", "leaf1")]
    assert "not a JSON list" in by_key(checks)["underlay.no-overlay", "leaf1"]["error"]


@pytest.mark.parametrize("summary", [None, [], {"peers": []}, {"peers": None}])
def test_lab01_evpn_absence_needs_an_object_with_a_peer_mapping(tmp_path, docker, summary):
    docker.update(healthy_underlay())
    docker["spine2", vtysh("show bgp l2vpn evpn summary json")] = summary
    docker["leaf2", vtysh("show bgp l2vpn evpn summary json")] = {"routerId": "10.255.0.12", "as": 65102, "peers": {}}

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == [("underlay.no-overlay", "spine2")]
    assert by_key(checks)["underlay.no-overlay", "spine2"]["error"].startswith("TypeError")


@pytest.mark.parametrize(
    "reply",
    [[], [{"ifname": "eth0", "addr_info": []}], [{"ifname": "eth1", "addr_info": {}}]],
    ids=["no-interface", "other-interface", "addr-info-object"],
)
def test_idle_host_needs_its_access_interface_with_addr_info(tmp_path, docker, reply):
    docker.update(healthy_underlay())
    docker["hosta", ("ip", "-j", "addr", "show", "dev", "eth1")] = reply
    docker["hostb", ("ip", "-j", "addr", "show", "dev", "eth1")] = [
        {"ifname": "eth1", "addr_info": [{"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"}]}
    ]

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == [("underlay.host-unaddressed", "hosta")]


def nexthop_objects(docker):
    return docker["leaf1", ("ip", "-j", "nexthop", "show")]


def inline_route(docker):
    [route] = docker["leaf1", ("ip", "-j", "route", "show", "10.254.0.12/32")]
    del route["nhid"]
    return route


UNUSABLE_ECMP = {
    "linkdown-member": lambda docker: nexthop_objects(docker)[2]["flags"].append("linkdown"),
    "dead-member": lambda docker: nexthop_objects(docker)[1]["flags"].append("dead"),
    "member-without-flags": lambda docker: nexthop_objects(docker)[2].pop("flags"),
    "unequal-group-weights": lambda docker: nexthop_objects(docker)[0]["group"][1].update(weight=3),
    "inline-linkdown": lambda docker: inline_route(docker)["nexthops"][0]["flags"].append("linkdown"),
    "inline-unequal-weights": lambda docker: inline_route(docker)["nexthops"][1].update(weight=2),
}


@pytest.mark.parametrize("fault", sorted(UNUSABLE_ECMP))
def test_kernel_ecmp_needs_usable_members_with_equal_weights(tmp_path, docker, fault):
    docker.update(healthy_underlay())
    UNUSABLE_ECMP[fault](docker)

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == [("underlay.kernel-ecmp", "leaf1")]


def test_kernel_ecmp_accepts_inline_paths_equal_explicit_weights_and_other_flags(tmp_path, docker):
    docker.update(healthy_underlay())
    group, first, _ = nexthop_objects(docker)
    group["group"] = [{"id": 23, "weight": 2}, {"id": 24, "weight": 2}]
    first["flags"] = ["onlink"]
    [route] = docker["leaf2", ("ip", "-j", "route", "show", "10.254.0.11/32")]
    del route["nhid"]

    checks = verify(make_run(tmp_path), timeout=0)

    assert failed(checks) == []
    assert by_key(checks)["underlay.kernel-ecmp", "leaf1"]["observed"]["weights"] == [2, 2]
    assert by_key(checks)["underlay.kernel-ecmp", "leaf2"]["observed"] == {
        "nhid": None,
        "nexthops": [["10.0.0.4", "eth1"], ["10.0.0.6", "eth2"]],
        "weights": [1, 1],
        "unusable": [],
    }


def underlay(path, manifest):
    path.mkdir(exist_ok=True)
    return list(verify_underlay.checks(Session(make_run(path, manifest), timeout=0)))


def evidence_names(checks):
    return [path.split("/", 2)[2] for check in checks for path in check["evidence"].split()]


PAIR_CHECKS = ("bgp-ecmp", "zebra-ecmp", "kernel-ecmp", "route-get", "ping-router", "ping-vtep")
THREE_VTEP_KEYS = sorted(
    [
        (f"underlay.{name}", node)
        for name in ("bgp-sessions", "bgp-routes", "kernel-routes")
        for node in ("border1", "leaf1", "leaf2", "spine1", "spine2")
    ]
    + [
        (f"underlay.{name}.{remote}", leaf)
        for name in PAIR_CHECKS
        for leaf, remote in permutations(("border1", "leaf1", "leaf2"), 2)
    ]
)


def test_ce_handoff_is_a_link_but_not_a_fabric_link():
    assert node_links(LAB04, "border1") == [
        ("eth1", "spine1", "10.0.0.8"),
        ("eth2", "spine2", "10.0.0.10"),
        ("eth3", "ce1", "10.1.0.1"),
    ]
    assert [link.peer for link in fabric_links(LAB04, "border1")] == ["spine1", "spine2"]
    assert node_links(LAB04, "ce1") == [("eth1", "border1", "10.1.0.0")]
    assert fabric_links(LAB04, "ce1") == []


def test_two_leaf_irb_case_keeps_the_lab01_check_ids_and_commands(tmp_path, docker):
    docker.update(fabric_replies(LAB01))

    plain = underlay(tmp_path / "plain", LAB01)
    irb = underlay(tmp_path / "irb", {**LAB01, "irb": {"case": "routed"}})

    assert failed(plain) == failed(irb) == []
    assert [(check["id"], check["node"]) for check in irb] == [(check["id"], check["node"]) for check in plain]
    absence = ("underlay.no-overlay", "underlay.host-unaddressed")
    assert sorted(by_key(irb)) == [key for key in UNDERLAY_KEYS if key[0] not in absence]
    assert evidence_names(irb) == evidence_names(plain)


def test_three_vteps_get_separate_checks_and_evidence_per_ordered_pair(tmp_path, docker):
    docker.update(fabric_replies(LAB04))

    checks = underlay(tmp_path, LAB04)

    assert failed(checks) == []
    assert sorted(by_key(checks)) == THREE_VTEP_KEYS
    assert len(checks) == len(THREE_VTEP_KEYS)
    evidence = [path for check in checks for path in check["evidence"].split()]
    assert len(evidence) == len(set(evidence))
    assert all((tmp_path / path).is_file() for path in evidence)
    keyed = by_key(checks)
    assert keyed["underlay.kernel-ecmp.border1", "leaf1"]["expected"]["prefix"] == "10.254.0.13/32"
    assert keyed["underlay.bgp-ecmp.leaf2", "border1"]["expected"]["used"] == [
        ["10.0.0.10", "65000 65102"],
        ["10.0.0.8", "65000 65102"],
    ]
    assert keyed["underlay.ping-vtep.leaf1", "border1"]["observed"] == {
        "src": "10.254.0.13",
        "dst": "10.254.0.11",
        "transmitted": 3,
        "received": 3,
    }
    assert keyed["underlay.bgp-sessions", "border1"]["expected"] == {
        "10.0.0.8": {"remoteAs": 65000, "state": "Established"},
        "10.0.0.10": {"remoteAs": 65000, "state": "Established"},
    }


def test_one_broken_pair_fails_only_its_own_checks(tmp_path, docker):
    docker.update(fabric_replies(LAB04))
    docker["leaf1", vtysh("show ip route 10.254.0.13/32 json")]["10.254.0.13/32"][0]["nexthops"].pop()
    docker["leaf2", (*PING_ARGS, "10.254.0.12", "10.254.0.13")] = ping_output("10.254.0.12", "10.254.0.13", 3, 0)

    checks = underlay(tmp_path, LAB04)

    assert failed(checks) == [("underlay.ping-vtep.border1", "leaf2"), ("underlay.zebra-ecmp.border1", "leaf1")]


def test_ce_session_in_the_default_vrf_is_an_underlay_leak(tmp_path, docker):
    docker.update(fabric_replies(LAB04))
    summary = docker["border1", vtysh("show bgp ipv4 unicast summary json")]
    summary["peers"]["10.1.0.1"] = {"remoteAs": 65201, "state": "Established"}

    checks = underlay(tmp_path, LAB04)

    assert failed(checks) == [("underlay.bgp-sessions", "border1")]


def add(route):
    return lambda table: table.append(route)


def edit(old, **change):
    return lambda table: next(route for route in table if route["dst"] == old).update(change)


def drop(dst):
    return lambda table: table.remove(next(route for route in table if route["dst"] == dst))


MAIN_TABLE_LEAKS = {
    "connected-tenant-subnet": ("leaf1", add({"dst": "192.168.10.0/24", "dev": "vlan10", "protocol": "kernel"})),
    "connected-ce-handoff": ("border1", add({"dst": "10.1.0.0/31", "dev": "eth3", "protocol": "kernel"})),
    "static-ce-prefix": ("border1", add({"dst": "203.0.113.0/24", "gateway": "10.1.0.1", "protocol": "static"})),
    "static-tenant-host": ("leaf2", add({"dst": "192.168.10.11", "dev": "vlan4001", "protocol": "static"})),
    "static-supernet": ("spine1", add({"dst": "192.168.0.0/16", "gateway": "10.0.0.1", "protocol": "static"})),
    "static-loopback": ("leaf2", add({"dst": "10.254.0.13", "gateway": "10.0.0.4", "protocol": "static", "metric": 100})),
    "manual-route": ("leaf1", add({"dst": "198.51.100.0/24", "gateway": "10.0.0.0", "dev": "eth1"})),
    "bgp-tenant-host": ("leaf1", add({"dst": "192.168.20.12", "nhid": 25, "protocol": "bgp"})),
    "bgp-ce-loopback": ("spine2", add({"dst": "10.255.0.21", "nhid": 25, "protocol": "bgp"})),
    "bgp-supernet": ("leaf2", add({"dst": "10.254.0.0/16", "nhid": 25, "protocol": "bgp"})),
    "wider-fabric-link": ("leaf1", edit("10.0.0.0/31", dst="10.0.0.0/30")),
    "wider-loopback": ("border1", edit("10.254.0.11", dst="10.254.0.10/31")),
    "missing-fabric-link": ("spine2", drop("10.0.0.10/31")),
}


@pytest.mark.parametrize("leak", sorted(MAIN_TABLE_LEAKS))
def test_irb_main_table_holds_only_fabric_links_and_loopbacks(tmp_path, docker, leak):
    node, change = MAIN_TABLE_LEAKS[leak]
    docker.update(fabric_replies(LAB04))
    change(docker[node, ("ip", "-j", "route", "show")])

    checks = underlay(tmp_path, LAB04)

    assert failed(checks) == [("underlay.kernel-routes", node)]


@pytest.mark.parametrize("case", ["routed", "stretched"])
@pytest.mark.parametrize("leak", ["connected-tenant-subnet", "static-tenant-host", "static-supernet"])
def test_tenant_routes_in_the_main_table_fail_isolation(tmp_path, docker, case, leak):
    manifest = {**LAB01, "tenancy": {"case": case}}
    docker.update(fabric_replies(manifest))
    node, change = MAIN_TABLE_LEAKS[leak]
    change(docker[node, ("ip", "-j", "route", "show")])

    assert failed(underlay(tmp_path, manifest)) == [("underlay.kernel-routes", node)]


def test_irb_kernel_routes_report_every_non_bgp_route(tmp_path, docker):
    docker.update(fabric_replies(LAB04))
    MAIN_TABLE_LEAKS["connected-ce-handoff"][1](docker["border1", ("ip", "-j", "route", "show")])

    check = by_key(underlay(tmp_path, LAB04))["underlay.kernel-routes", "border1"]

    assert check["expected"]["non_bgp"] == ["10.0.0.10/31", "10.0.0.8/31"]
    assert check["observed"]["non_bgp"] == ["10.0.0.10/31", "10.0.0.8/31", "10.1.0.0/31"]
    assert check["observed"]["unexpected"] == []


@pytest.mark.parametrize("leak", ["connected-tenant-subnet", "static-supernet", "wider-fabric-link"])
def test_main_table_outside_bgp_is_unchecked_without_irb(tmp_path, docker, leak):
    node, change = MAIN_TABLE_LEAKS[leak]
    docker.update(fabric_replies(LAB01))
    change(docker[node, ("ip", "-j", "route", "show")])

    checks = underlay(tmp_path, LAB01)

    assert failed(checks) == []
    assert "non_bgp" not in by_key(checks)["underlay.kernel-routes", node]["expected"]
