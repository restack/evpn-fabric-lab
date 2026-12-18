import json
from copy import deepcopy

import pytest

from scripts import verify_tenants_links
from scripts.verify import Session
from tests.unit.test_verify_vrf import BGP, LINKS, LOOKUP, ROUTES, Leaf


class Tenants(Leaf):
    def __init__(self, path, case="routed"):
        super().__init__(path)
        a = self.manifest.pop("irb")
        a.pop("case")
        a.pop("external")
        a["l3rds"] = {"leaf1": self.manifest["nodes"]["leaf1"].pop("l3rd")}
        a["access"]["leaf1"].update(port="eth3", rd=self.manifest["nodes"]["leaf1"].pop("rd"))
        substitutions = {"tenant-a": "tenant-b", "50001": "50002", "4001": "4002", "10010": "10110",
                         "vlan10": "vlan110", "eth3": "eth4", "hosta": "hostc"}

        def second(data):
            text = json.dumps(data)
            for old, new in substitutions.items():
                text = text.replace(old, new)
            return json.loads(text)

        b = second(a)
        b["table"] = 1002
        b["access"]["leaf1"].update(vlan=110, gateway_mac="02:00:00:00:05:01")
        self.manifest["tenancy"] = {"case": case, "tenants": [a, b]}
        self.manifest["links"].append(second(self.manifest["links"][-1]))
        self.manifest["nodes"]["hostc"] = {**self.manifest["nodes"]["hosta"], "mac": "02:00:00:00:11:11"}
        extra = second({key: value for key, value in self.replies.items() if key != LOOKUP})
        for row in extra[LINKS]:
            if row["ifname"] in ("tenant-b", "vlan4002", "vlan110", "eth4"):
                info = row["linkinfo"]
                for field in ("info_data", "info_slave_data"):
                    if "table" in info.get(field, {}):
                        info[field]["table"] = 1002
                if row["ifname"] == "vlan110":
                    row["address"] = b["access"]["leaf1"]["gateway_mac"]
                    info["info_data"]["id"] = 110
                self.replies[LINKS].append(row)
        self.replies["ip -j addr show"] += extra["ip -j addr show"]
        self.replies["show vrf vni json"]["vrfs"] += extra["show vrf vni json"]["vrfs"]
        self.replies[BGP].update({key: value for key, value in extra[BGP].items() if key.isdigit()})
        self.replies[BGP].update(numVnis=4, numL2Vnis=2, numL3Vnis=2)
        for command in ("show evpn vni 50002 json", "show evpn vni 10110 json", "ip -j route show vrf tenant-b"):
            self.replies[command] = extra[command]
        self.replies["show evpn vni 10110 json"]["vlan"] = 110
        for row in self.replies["bridge -j vlan show"]:
            if row["ifname"] in ("br0", "vx0"):
                row["vlans"] += [{"vlan": 110, "flags": []}, {"vlan": 4002, "flags": []}]
        self.replies["bridge -j vlan show"].append({
            "ifname": "eth4", "vlans": [{"vlan": 110, "flags": ["PVID", "Egress Untagged"]}],
        })
        self.replies["bridge -j vni show"][0]["vnis"] = [
            {"vni": 10010}, {"vni": 10110}, {"vni": 50001, "vniEnd": 50002},
        ]
        self.replies["bridge -j vlan tunnelshow"][0]["tunnels"] = [
            {"vlan": 10, "tunid": 10010}, {"vlan": 110, "tunid": 10110},
            {"vlan": 4001, "vlanEnd": 4002, "tunid": 50001, "tunidEnd": 50002},
        ]
        self.replies[LOOKUP.replace("tenant-a", "tenant-b")] = self.replies[LOOKUP]
        if case == "stretched":
            self.stretch()

    def stretch(self):
        self.manifest["nodes"]["leaf2"] = {"role": "leaf", "vtep": "10.254.0.12"}
        self.replies["bridge -j fdb show"] = []
        next(row for row in self.replies[LINKS] if row["ifname"] == "vx0")["linkinfo"]["info_slave_data"]["neigh_suppress"] = True
        for tenant, mac in zip(self.manifest["tenancy"]["tenants"], ("02:00:00:00:00:0a", "02:00:00:00:00:6e")):
            access = tenant["access"]["leaf1"]
            access.update(gateway_mac=mac, gw_if=f"gw{access['vlan']}")
            tenant["access"]["leaf2"] = {"vni": access["vni"]}
            svi = next(row for row in self.replies[LINKS] if row["ifname"] == access["svi"])
            svi["address"] = self.manifest["nodes"]["leaf1"]["rmac"]
            self.replies[LINKS].append({
                **deepcopy(svi), "ifname": access["gw_if"], "link": access["svi"], "address": mac,
                "linkinfo": {"info_kind": "macvlan", "info_data": {"mode": "private"},
                             "info_slave_kind": "vrf", "info_slave_data": {"table": tenant["table"]}},
            })
            addr = next(row for row in self.replies["ip -j addr show"] if row["ifname"] == access["svi"])
            addr["ifname"] = access["gw_if"]
            self.replies["ip -j addr show"].append({"ifname": access["svi"], "addr_info": []})
            self.replies[f"show evpn vni {access['vni']} json"].update(
                numRemoteVteps=1, remoteVteps=[{"ip": "10.254.0.12", "flood": "HER"}],
            )
            routes = self.replies[f"ip -j route show vrf {tenant['vrf']}"]
            routes[:] = [row for row in routes if row.get("protocol") != "bgp"]
            routes[1]["dev"] = access["gw_if"]
            self.forwarding[f"net.ipv4.conf.{access['svi']}.arp_ignore"] = 1
            self.replies["bridge -j fdb show"] += [
                {"mac": mac, "ifname": "br0", "vlan": access["vlan"], "flags": [], "master": "br0", "state": "permanent"},
                {"mac": mac, "ifname": "br0", "flags": ["self"], "state": "permanent"},
                {"mac": mac, "ifname": access["svi"], "flags": ["self"], "state": "permanent"},
            ]

    def test(self):
        return list(verify_tenants_links.checks(Session(self, 0), "leaf1"))


@pytest.mark.parametrize("case", ["routed", "stretched"])
def test_both_tenants_have_exact_bindings_links_and_guards(tmp_path, case):
    results = Tenants(tmp_path, case).test()
    assert all(row["passed"] for row in results), results
    assert len({row["id"] for row in results}) == len(results)
    assert {row["id"] for row in results} >= {"tenants.vni", "tenants.links", "tenants.isolation.tenant-a", "tenants.isolation.tenant-b"}
    assert all(row["evidence"] for row in results)


@pytest.mark.parametrize("command,path,value", [
    (BGP, ("50002", "rd"), "10.255.0.12:50002"),
    (BGP, ("50002", "importRTs"), ["65530:50001", "65530:50002"]),
    (BGP, ("10110", "exportRTs"), ["65530:10010"]),
    (BGP, ("50002", "rmac"), "02:00:00:00:05:01"),
    (BGP, ("50002", "originatorIp"), "10.254.0.12"),
    (BGP, ("numL3Vnis",), True),
    (BGP, ("10020",), {"vni": 10020}),
    ("show vrf vni json", ("vrfs",), []),
    ("show vrf vni json", ("vrfs", 1, "vrf"), "tenant-a"),
    ("show evpn vni 50002 json", ("l2Vnis",), [10010, 10110]),
    ("show evpn vni 10110 json", ("tenantVrf",), "tenant-a"),
    ("show evpn vni 10110 json", ("numRemoteVteps",), 1),
    ("bridge -j vni show", (0, "vnis", 2, "vniEnd"), 50003),
    ("bridge -j vlan tunnelshow", (0, "tunnels", 2, "tunidEnd"), 50003),
    ("bridge -j vlan tunnelshow", (0, "tunnels", 1, "tunid"), 10010),
    ("bridge -j vlan show", (3, "vlans", 0, "vlan"), 10),
    ("ip -j addr show", (3, "addr_info"), []),
    ("ip -j rule show", (1,), {"priority": 1000, "src": "all", "table": "main"}),
    ("ip -j route show vrf tenant-b", (0, "metric"), 1),
    ("ip -j route show vrf tenant-b", (1, "dev"), "vlan10"),
])
def test_rejects_wrong_tenant_or_foreign_records(tmp_path, command, path, value):
    run = Tenants(tmp_path)
    row = run.replies[command]
    for key in path[:-1]:
        row = row[key]
    row[path[-1]] = value
    assert any(not row["passed"] for row in run.test())


@pytest.mark.parametrize("command", [BGP, "show vrf vni json", "show evpn vni 50002 json", LINKS,
                                     "ip -j addr show", "bridge -j vni show", "bridge -j vlan show",
                                     "bridge -j vlan tunnelshow", "ip -j route show vrf tenant-b"])
def test_missing_or_duplicate_records_fail_closed(tmp_path, command):
    for mode in ("missing", "duplicate"):
        run = Tenants(tmp_path)
        rows = run.replies[command]
        if isinstance(rows, list):
            index = 1 if command == "ip -j route show vrf tenant-b" else -1
            rows.pop(index) if mode == "missing" else rows.append(deepcopy(rows[index]))
        else:
            rows.clear()
        assert any(not row["passed"] for row in run.test()), (command, mode)


@pytest.mark.parametrize("iface,field,value", [
    ("eth1", "mtu", 1500), ("eth4", "mtu", 1400), ("eth4", "master", "tenant-b"),
    ("vlan110", "master", "tenant-a"), ("vlan110", "address", "02:00:00:00:04:01"),
    ("vlan4002", "address", "02:00:00:00:05:01"), ("vlan4002", "inet6_addr_gen_mode", "eui64"),
])
def test_rejects_wrong_device_configuration(tmp_path, iface, field, value):
    run = Tenants(tmp_path)
    next(row for row in run.replies[LINKS] if row["ifname"] == iface)[field] = value
    assert any(not row["passed"] for row in run.test())


@pytest.mark.parametrize("value", [[], [{"dst": "10.255.0.1", "dev": "eth1"}], RuntimeError("Permission denied")])
def test_tenant_b_cannot_fall_back_to_main(tmp_path, value):
    run = Tenants(tmp_path)
    run.replies[LOOKUP.replace("tenant-a", "tenant-b")] = value
    failed = [row["id"] for row in run.test() if not row["passed"]]
    assert failed == ["tenants.isolation.tenant-b"]


@pytest.mark.parametrize("field", ["net.ipv4.ip_forward", "net.ipv4.conf.eth4.rp_filter",
                                   "net.ipv4.conf.tenant-b.rp_filter", "net.ipv4.conf.vlan4002.rp_filter",
                                   "net.ipv4.conf.vlan110.arp_ignore"])
def test_each_tenant_has_forwarding_and_sysctl_guards(tmp_path, field):
    run = Tenants(tmp_path, "stretched")
    run.forwarding[field] = 0 if field.endswith(("ip_forward", "arp_ignore")) else 1
    assert any(not row["passed"] for row in run.test())


@pytest.mark.parametrize("change", ["wrong-vlan", "remote", "missing", "extra-static", "bgp-default"])
def test_anycast_and_kernel_routes_cannot_cross_tenants(tmp_path, change):
    run = Tenants(tmp_path, "stretched")
    fdb = run.replies["bridge -j fdb show"]
    if change == "wrong-vlan":
        fdb[3]["vlan"] = 10
    elif change == "remote":
        fdb.append({**fdb[3], "ifname": "vx0", "dst": "10.254.0.12"})
    elif change == "missing":
        fdb.pop(3)
    else:
        run.replies[ROUTES].append({"dst": "default" if change == "bgp-default" else "203.0.113.0/24",
                                   "dev": "eth4", "protocol": "bgp" if change == "bgp-default" else "static"})
    assert any(not row["passed"] for row in run.test())


@pytest.mark.parametrize("destination", [None, "", 123])
def test_bgp_routes_need_a_destination_before_delegating_to_route_checks(tmp_path, destination):
    run = Tenants(tmp_path)
    route = {"protocol": "bgp", "dev": "vlan4002"}
    if destination is not None:
        route["dst"] = destination
    run.replies["ip -j route show vrf tenant-b"].append(route)
    assert [row["id"] for row in run.test() if not row["passed"]] == ["tenants.isolation.tenant-b"]


@pytest.mark.parametrize("case", ["routed", "stretched"])
def test_identifiers_and_addresses_come_from_the_manifest(tmp_path, case):
    run = Tenants(tmp_path, case)
    lookups = {key: run.replies.pop(key) for key in list(run.replies) if "route get" in key}
    replacements = {
        "tenant-a": "blue", "tenant-b": "green", "192.168.10.": "198.51.100.",
        "50001": "51001", "50002": "51002", "65530:": "65520:", "eth4": "eth5",
    }

    def replace(text):
        for old, new in replacements.items():
            text = text.replace(old, new)
        return text

    run.manifest = json.loads(replace(json.dumps(run.manifest)))
    run.replies = json.loads(replace(json.dumps(run.replies)))
    run.replies.update({replace(key): value for key, value in lookups.items()})
    results = run.test()
    assert all(row["passed"] for row in results), results
    assert {row["id"] for row in results} >= {"tenants.isolation.blue", "tenants.isolation.green"}


@pytest.mark.parametrize("command", ["bridge -j vni show", "bridge -j vlan tunnelshow", "bridge -j vlan show", LINKS])
def test_foreign_interfaces_cannot_hide_expected_inventory(tmp_path, command):
    run = Tenants(tmp_path)
    rows = run.replies[command]
    rows.append({**deepcopy(rows[0]), "ifname": "foreign"})
    assert [row["id"] for row in run.test() if not row["passed"]] == ["tenants.links"]


@pytest.mark.parametrize("change", ["missing", "duplicate", "foreign"])
def test_sysctl_records_are_exact(tmp_path, monkeypatch, change):
    run = Tenants(tmp_path)
    original = run.exec

    def altered(node, *args, timeout):
        reply = original(node, *args, timeout=timeout)
        if args[0] == "sysctl" and "net.ipv4.conf.tenant-b.rp_filter" in args:
            lines = reply.splitlines(keepends=True)
            if change == "missing":
                lines.pop()
            else:
                lines.append(lines[0] if change == "duplicate" else "net.ipv4.conf.foreign.rp_filter = 0\n")
            return "".join(lines)
        return reply

    monkeypatch.setattr(run, "exec", altered)
    assert [row["id"] for row in run.test() if not row["passed"]] == ["tenants.isolation.tenant-b"]
