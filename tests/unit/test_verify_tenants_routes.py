import copy

import pytest

from scripts import verify_tenants_routes as routes
from scripts.verify import Session
from tests.unit.test_verify_irb_routes import evpn_table, routed, stretched
from tests.unit.test_verify_overlay import FakeRun

FDB = ("bridge", "-j", "fdb", "show")


def command(text):
    return ("vtysh", "-c", text)


def manifest(case="routed"):
    m = routed() if case == "routed" else stretched()
    first = m.pop("irb")
    first.pop("external")
    first.pop("case")
    for leaf, access in first["access"].items():
        access.update(rd=m["nodes"][leaf].pop("rd"), port="eth3", host_if="eth1")
    first["l3rds"] = {leaf: m["nodes"][leaf].pop("l3rd") for leaf in first["access"]}
    second = copy.deepcopy(first)
    second.update(vrf="tenant-b", table=1002, l3vni=50002, l3vlan=4002, l3svi="vlan4002", l3rt="65530:50002")
    for leaf, access in second["access"].items():
        host = "hostc" if leaf == "leaf1" else "hostd"
        m["nodes"][host] = {**m["nodes"][access["host"]], "mac": f"02:00:00:00:11:{11 if leaf == 'leaf1' else 12}"}
        access.update(host=host, vlan=access["vlan"] + 100, vni=access["vni"] + 100, port="eth4")
        access.update(rd=f"{m['nodes'][leaf]['router_id']}:{access['vni']}", rt=f"65530:{access['vni']}")
        second["l3rds"][leaf] = f"{m['nodes'][leaf]['router_id']}:50002"
    m["tenancy"] = {"case": case, "tenants": [first, second]}
    m.pop("vni")
    for key in ("rt", "vni", "vlan"):
        m["evpn"].pop(key)
    return m


def overlay_responses(m):
    responses = {}
    for viewer in ("leaf1", "leaf2"):
        records, imet, fdb = [], [], []
        for tenant in m["tenancy"]["tenants"]:
            local = tenant["access"][viewer]
            macs = {}
            for leaf, access in tenant["access"].items():
                host, node = m["nodes"][access["host"]], m["nodes"][leaf]
                prefix = f"[2]:[0]:[48]:[{host['mac']}]"
                records.append((leaf, access["rd"], prefix, str(access["vni"]), [f"RT:{access['rt']}"], ()))
                imet.append((leaf, access["rd"], f"[3]:[0]:[32]:[{node['vtep']}]", str(access["vni"]),
                             [f"RT:{access['rt']}"], ()))
                if m["tenancy"]["case"] == "routed":
                    records.append((leaf, access["rd"], f"{prefix}:[32]:[{host['ip']}]",
                                    f"{access['vni']}/{tenant['l3vni']}",
                                    [f"RT:{access['rt']}", f"RT:{tenant['l3rt']}", f"Rmac:{node['rmac']}"], ()))
                if leaf == viewer:
                    macs[host["mac"]] = {"type": "local", "intf": access["port"], "vlan": access["vlan"],
                                         "isDuplicate": False}
                    fdb.append({"mac": host["mac"], "ifname": access["port"], "vlan": access["vlan"],
                                "master": "br0", "flags": [], "state": ""})
                elif m["tenancy"]["case"] == "stretched":
                    macs[host["mac"]] = {"type": "remote", "remoteVtep": node["vtep"], "isDuplicate": False}
                    fdb += [{"mac": host["mac"], "ifname": "vx0", "vlan": local["vlan"],
                             "master": "br0", "flags": ["extern_learn"], "state": ""},
                            {"mac": host["mac"], "ifname": "vx0", "dst": node["vtep"], "src_vni": local["vni"],
                             "flags": ["self", "extern_learn"], "state": ""},
                            {"mac": "00:00:00:00:00:00", "ifname": "vx0", "dst": node["vtep"],
                             "src_vni": local["vni"], "flags": ["self"], "state": "permanent"}]
            responses[viewer, command(f"show evpn mac vni {local['vni']} json")] = {"macs": macs, "numMacs": len(macs)}
        responses[viewer, command("show bgp l2vpn evpn route detail type 2 json")] = evpn_table(m, viewer, records)
        table = evpn_table(m, viewer, imet)
        for rd, entries in table.items():
            if not isinstance(entries, dict):
                continue
            for prefix, entry in entries.items():
                if not prefix.startswith("["):
                    continue
                for group in entry["paths"]:
                    for path in group:
                        path["pmsi"] = {"tunnelType": "Ingress Replication", "label": int(path["vni"]),
                                        "id": path["nexthops"][0]["ip"]}
        responses[viewer, command("show bgp l2vpn evpn route detail type 3 json")] = table
        responses[viewer, command("show bgp l2vpn evpn route detail type 5 json")] = {"numPrefix": 0, "numPaths": 0}
        responses[viewer, FDB] = fdb
    return responses


def run_overlay(tmp_path, case="routed", mutate=None):
    m = manifest(case)
    replies = vrf_responses(m, overlay_responses(m))
    if mutate:
        mutate(replies)
    session = Session(FakeRun(tmp_path, replies, m), timeout=0)
    return [row for row in routes.checks(session) if row["id"] in {
        "tenants.type3", "tenants.type2", "tenants.type5", "tenants.macs", "tenants.flood",
    }]


@pytest.mark.parametrize("case", ["routed", "stretched"])
def test_exact_global_routes_and_mac_forwarding(tmp_path, case):
    results = run_overlay(tmp_path, case)
    assert len(results) == 10
    assert all(row["passed"] for row in results), results
    assert len({(row["id"], row["node"]) for row in results}) == len(results)
    assert all(row["evidence"] for row in results)


@pytest.mark.parametrize("fault", ["rt", "vni", "rmac", "rr", "extra", "missing", "counter", "pmsi", "type5"])
def test_rejects_wrong_or_extra_global_routes(tmp_path, fault):
    def mutate(replies):
        kind = 3 if fault == "pmsi" else 5 if fault == "type5" else 2
        table = replies["leaf1", command(f"show bgp l2vpn evpn route detail type {kind} json")]
        if fault == "type5":
            table.update(numPrefix=1, numPaths=1)
            return
        rd = "10.255.0.12:10020"
        prefix = next(key for key in table[rd] if key.startswith("[") and (kind == 3 or ":[32]:" in key))
        path = table[rd][prefix]["paths"][0][0]
        if fault == "rt":
            path["extendedCommunity"]["string"] += " RT:65530:50002"
        elif fault == "vni":
            path["vni"] = "10120/50002"
        elif fault == "rmac":
            path["extendedCommunity"]["string"] = path["extendedCommunity"]["string"].replace("04:02", "05:02")
        elif fault == "rr":
            path["peer"]["peerId"] = "10.255.0.99"
        elif fault == "extra":
            table["10.255.0.99:10020"] = copy.deepcopy(table[rd])
            table["numPrefix"] += 2
            table["numPaths"] += 4
        elif fault == "missing":
            del table[rd][prefix]
            table["numPrefix"] -= 1
            table["numPaths"] -= 2
        elif fault == "counter":
            table["numPaths"] = 0
        elif fault == "pmsi":
            path["pmsi"]["label"] = 10120
    results = run_overlay(tmp_path, mutate=mutate)
    assert any(not row["passed"] for row in results)


@pytest.mark.parametrize("fault", ["wrong-port", "foreign-vlan", "remote-vtep", "extra-mac", "flood"])
def test_rejects_cross_tenant_fdb_and_mac_state(tmp_path, fault):
    def mutate(replies):
        entries = replies["leaf1", FDB]
        if fault == "wrong-port":
            next(row for row in entries if row["mac"] == "02:00:00:00:10:11")["ifname"] = "eth4"
        elif fault == "foreign-vlan":
            row = next(row for row in entries if row["mac"] == "02:00:00:00:10:12" and "vlan" in row)
            row["vlan"] = 110
        elif fault == "remote-vtep":
            next(row for row in entries if row["mac"] == "02:00:00:00:10:12" and "dst" in row)["dst"] = "10.254.0.99"
        elif fault == "extra-mac":
            table = replies["leaf1", command("show evpn mac vni 10010 json")]
            table["macs"]["02:00:00:00:11:12"] = {"type": "remote", "remoteVtep": "10.254.0.12", "isDuplicate": False}
            table["numMacs"] += 1
        elif fault == "flood":
            next(row for row in entries if row["mac"] == "00:00:00:00:00:00")["src_vni"] = 50001
    results = run_overlay(tmp_path, "stretched", mutate)
    assert any(not row["passed"] for row in results)


def vrf_responses(m, responses):
    for leaf, remote in (("leaf1", "leaf2"), ("leaf2", "leaf1")):
        origin = m["nodes"][remote]
        for tenant in m["tenancy"]["tenants"]:
            vrf = tenant["vrf"]
            bgp, fib, kernel, neighbors = {}, {}, [], []
            fib["0.0.0.0/0"] = [{"protocol": "kernel", "selected": True, "installed": True, "table": tenant["table"],
                                 "nexthops": [{"fib": True, "unreachable": True}]}]
            if m["tenancy"]["case"] == "routed":
                access = tenant["access"][remote]
                prefix = m["nodes"][access["host"]]["ip"] + "/32"
                peers = ["10.255.0.1", "10.255.0.2"]
                bgp[prefix] = [{"peerId": peer, "nexthops": [{"ip": origin["vtep"]}], "valid": True, "path": ""}
                               for peer in peers]
                details = [{"importedFrom": access["rd"], "vni": f"{access['vni']}/{tenant['l3vni']}",
                            "peer": {"peerId": peer}, "nexthops": [{"ip": origin["vtep"], "accessible": True}],
                            "originatorId": origin["router_id"], "clusterList": {"list": [peer]},
                            "locPrf": 175, "valid": True, "aspath": {"segments": []}}
                           for peer in peers]
                details[0]["bestpath"] = {"overall": True}
                responses[leaf, command(f"show bgp vrf {vrf} ipv4 unicast {prefix} json")] = {
                    "prefix": prefix, "pathCount": 2, "paths": details,
                }
                fib[prefix] = [{"protocol": "bgp", "selected": True, "installed": True, "table": tenant["table"],
                                "nexthops": [{"ip": origin["vtep"], "interfaceName": tenant["l3svi"],
                                              "fib": True, "onLink": True}]}]
                kernel.append({"dst": prefix.removesuffix("/32"), "gateway": origin["vtep"],
                               "dev": tenant["l3svi"], "protocol": "bgp", "flags": ["onlink"]})
                neighbors.append({"dst": origin["vtep"], "dev": tenant["l3svi"], "lladdr": origin["rmac"],
                                  "state": ["NOARP"], "extern_learn": None, "protocol": "zebra"})
                responses[leaf, FDB] += [
                    {"mac": origin["rmac"], "ifname": "vx0", "vlan": tenant["l3vlan"],
                     "master": "br0", "flags": ["extern_learn"]},
                    {"mac": origin["rmac"], "ifname": "vx0", "dst": origin["vtep"],
                     "src_vni": tenant["l3vni"], "flags": ["self", "extern_learn"]},
                ]
            responses[leaf, command(f"show bgp vrf {vrf} ipv4 unicast json")] = {
                "vrfName": vrf, "routes": bgp, "totalRoutes": len(bgp), "totalPaths": sum(map(len, bgp.values())),
            }
            responses[leaf, command(f"show ip route vrf {vrf} json")] = fib
            responses[leaf, ("ip", "-j", "route", "show", "vrf", vrf)] = kernel
            responses[leaf, ("ip", "-j", "neigh", "show", "vrf", vrf)] = neighbors
    return responses


def run_all(tmp_path, case="routed", mutate=None, m=None):
    m = m or manifest(case)
    replies = vrf_responses(m, overlay_responses(m))
    if mutate:
        mutate(replies)
    session = Session(FakeRun(tmp_path, replies, m), timeout=0)
    return list(routes.checks(session))


@pytest.mark.parametrize("case", ["routed", "stretched"])
def test_all_route_layers_after_warmup(tmp_path, case):
    results = run_all(tmp_path, case)
    assert len(results) == 20
    assert all(row["passed"] for row in results), results
    assert len({(row["id"], row["node"]) for row in results}) == len(results)
    assert all(row["evidence"] for row in results)


def foreign_import(replies):
    a = replies["leaf1", command("show bgp vrf tenant-a ipv4 unicast 192.168.20.12/32 json")]
    b = replies["leaf1", command("show bgp vrf tenant-b ipv4 unicast 192.168.20.12/32 json")]
    foreign = copy.deepcopy(b["paths"])
    for path in foreign:
        path.pop("bestpath", None)
    a["paths"] += foreign
    a["pathCount"] = 4


def test_foreign_nonbest_imports_fail_even_when_summary_and_bestpath_are_correct(tmp_path):
    results = run_all(tmp_path, mutate=foreign_import)
    (failed,) = [row for row in results if not row["passed"]]
    assert (failed["id"], failed["node"]) == ("tenants.vrf-bgp", "leaf1")
    paths = failed["observed"]["tenant-a"]["paths"]["192.168.20.12/32"]
    foreign = [path for path in paths if path["importedFrom"] == "10.255.0.12:10120"]
    assert len(foreign) == 2
    assert {path["peer"] for path in foreign} == {"10.255.0.1", "10.255.0.2"}
    assert {path["vni"] for path in foreign} == {"10120/50002"}
    assert "show-bgp-vrf-tenant-a-ipv4-unicast-192.168.20.12-32-json.json" in failed["evidence"]


def test_public_import_probe_reports_all_foreign_paths(tmp_path):
    m = manifest()
    replies = vrf_responses(m, overlay_responses(m))
    foreign_import(replies)
    session = Session(FakeRun(tmp_path, replies, m), timeout=0)
    passed, observed = routes.vrf_imports(session, "leaf1", m["tenancy"]["tenants"][0])
    assert not passed
    assert len(observed["paths"]["192.168.20.12/32"]) == 4


@pytest.mark.parametrize("field", ["importedFrom", "vni", "peer", "nexthops", "valid", "aspath", "clusterList"])
def test_import_detail_fails_closed_when_fields_disappear(tmp_path, field):
    def mutate(replies):
        detail = replies["leaf1", command("show bgp vrf tenant-a ipv4 unicast 192.168.20.12/32 json")]
        del detail["paths"][1][field]
    results = run_all(tmp_path, mutate=mutate)
    assert any(not row["passed"] and row["id"] == "tenants.vrf-bgp" for row in results)


@pytest.mark.parametrize("fault", ["missing-import", "extra-import", "fib-table", "fib-dev", "kernel-dev",
                                   "neighbor-mac", "neighbor-state", "rmac-vni", "rmac-vtep", "detail-count"])
def test_rejects_missing_and_cross_vrf_installations(tmp_path, fault):
    def mutate(replies):
        prefix = "192.168.20.12/32"
        if fault in ("missing-import", "extra-import"):
            table = replies["leaf1", command("show bgp vrf tenant-a ipv4 unicast json")]
            if fault == "missing-import":
                table.update(routes={}, totalRoutes=0, totalPaths=0)
            else:
                table["routes"]["198.51.100.1/32"] = copy.deepcopy(table["routes"][prefix])
                table.update(totalRoutes=2, totalPaths=4)
        elif fault.startswith("fib-"):
            row = replies["leaf1", command("show ip route vrf tenant-a json")][prefix][0]
            if fault == "fib-table":
                row["table"] = 1002
            else:
                row["nexthops"][0]["interfaceName"] = "vlan4002"
        elif fault == "kernel-dev":
            replies["leaf1", ("ip", "-j", "route", "show", "vrf", "tenant-a")][0]["dev"] = "vlan4002"
        elif fault.startswith("neighbor-"):
            row = replies["leaf1", ("ip", "-j", "neigh", "show", "vrf", "tenant-a")][0]
            row["lladdr" if fault == "neighbor-mac" else "state"] = "02:00:00:00:05:02" if fault == "neighbor-mac" else ["FAILED"]
        elif fault.startswith("rmac-"):
            row = next(row for row in replies["leaf1", FDB] if row.get("src_vni") == 50001)
            row["src_vni" if fault == "rmac-vni" else "dst"] = 50002 if fault == "rmac-vni" else "10.254.0.99"
        elif fault == "detail-count":
            replies["leaf1", command(f"show bgp vrf tenant-a ipv4 unicast {prefix} json")]["pathCount"] = 1
    results = run_all(tmp_path, mutate=mutate)
    assert any(not row["passed"] for row in results)


@pytest.mark.parametrize("case", ["routed", "stretched"])
@pytest.mark.parametrize("damage", ["empty", "foreign-default", "reachable", "table"])
def test_zebra_must_reject_the_default_in_each_tenant(tmp_path, case, damage):
    def mutate(replies):
        table = replies["leaf1", command("show ip route vrf tenant-b json")]
        defaults = table["0.0.0.0/0"]
        if damage == "empty":
            table.pop("0.0.0.0/0")
        elif damage == "foreign-default":
            defaults.append({"protocol": "bgp", "nexthops": [{"interfaceName": "vlan4001"}]})
        elif damage == "reachable":
            defaults[0]["nexthops"][0]["unreachable"] = False
        else:
            defaults[0]["table"] = 1001

    results = run_all(tmp_path, case, mutate)
    assert [(r["id"], r["node"]) for r in results if not r["passed"]] == [("tenants.vrf-fib", "leaf1")]


@pytest.mark.parametrize("field,value", [("valid", 1), ("selected", 1), ("installed", 1),
                                         ("onLink", 1), ("fib", "false")])
def test_route_flags_require_booleans(tmp_path, field, value):
    def mutate(replies):
        prefix = "192.168.20.12/32"
        if field == "valid":
            table = replies["leaf1", command("show bgp vrf tenant-a ipv4 unicast json")]
            table["routes"][prefix][-1][field] = value
        else:
            row = replies["leaf1", command("show ip route vrf tenant-a json")][prefix][0]
            target = row["nexthops"][0] if field in ("onLink", "fib") else row
            target[field] = value

    results = run_all(tmp_path, mutate=mutate)
    kind = "tenants.vrf-bgp" if field == "valid" else "tenants.vrf-fib"
    assert [(r["id"], r["node"]) for r in results if not r["passed"]] == [(kind, "leaf1")]


def test_stretched_rejects_unwanted_kernel_route(tmp_path):
    def mutate(replies):
        replies["leaf1", ("ip", "-j", "route", "show", "vrf", "tenant-a")].append(
            {"dst": "192.168.10.12", "gateway": "10.254.0.12", "dev": "vlan4001", "protocol": "bgp", "flags": ["onlink"]}
        )
    results = run_all(tmp_path, "stretched", mutate)
    assert any(row["id"] == "tenants.vrf-kernel" and not row["passed"] for row in results)


def test_vrf_and_host_address_overrides(tmp_path):
    m = manifest()
    m["tenancy"]["tenants"][0]["vrf"] = "customer-red"
    m["tenancy"]["tenants"][1]["vrf"] = "customer-blue"
    m["nodes"]["hostb"]["ip"] = "192.168.20.27"
    m["nodes"]["hostd"]["ip"] = "192.168.20.27"
    results = run_all(tmp_path, m=m)
    assert all(row["passed"] for row in results), results
    row = next(row for row in results if row["id"] == "tenants.vrf-bgp" and row["node"] == "leaf1")
    assert set(row["observed"]) == {"customer-red", "customer-blue"}
    assert set(row["observed"]["customer-red"]["paths"]) == {"192.168.20.27/32"}


@pytest.mark.parametrize("field,value", [
    ("importedFrom", "10.255.0.12:10120"), ("vni", "10120/50002"),
    ("peer", {"peerId": "10.255.0.99"}), ("valid", 1),
    ("nexthops", [{"ip": "10.254.0.12", "accessible": 1}]),
])
def test_each_nonbest_path_has_exact_import_identity(tmp_path, field, value):
    def mutate(replies):
        detail = replies["leaf1", command("show bgp vrf tenant-a ipv4 unicast 192.168.20.12/32 json")]
        detail["paths"][1][field] = value
    results = run_all(tmp_path, mutate=mutate)
    assert any(row["id"] == "tenants.vrf-bgp" and not row["passed"] for row in results)


@pytest.mark.parametrize("fault", ["vrf", "counter", "prefix", "paths"])
def test_bgp_evidence_boundaries_fail_closed(tmp_path, fault):
    def mutate(replies):
        if fault in ("vrf", "counter"):
            table = replies["leaf1", command("show bgp vrf tenant-a ipv4 unicast json")]
            table["vrfName" if fault == "vrf" else "totalPaths"] = "tenant-b" if fault == "vrf" else 0
        else:
            detail = replies["leaf1", command("show bgp vrf tenant-a ipv4 unicast 192.168.20.12/32 json")]
            detail["prefix" if fault == "prefix" else "paths"] = "192.168.10.11/32" if fault == "prefix" else {}
    results = run_all(tmp_path, mutate=mutate)
    assert any(row["id"] == "tenants.vrf-bgp" and not row["passed"] for row in results)


def test_route_probes_poll_until_converged_and_save_detail_evidence(tmp_path, monkeypatch):
    from scripts import verify

    m = manifest()
    replies = vrf_responses(m, overlay_responses(m))
    run = FakeRun(tmp_path, replies, m)
    execute = run.exec
    attempts = 0
    target = command("show bgp vrf tenant-a ipv4 unicast 192.168.20.12/32 json")

    def converge(node, *argv, **kwargs):
        nonlocal attempts
        if node == "leaf1" and argv == target:
            attempts += 1
            if attempts == 1:
                return '{"prefix":"192.168.20.12/32","pathCount":0,"paths":[]}'
        return execute(node, *argv, **kwargs)

    run.exec = converge
    monkeypatch.setattr(verify.time, "sleep", lambda seconds: None)
    results = list(routes.checks(Session(run, timeout=10)))
    assert all(row["passed"] for row in results), results
    row = next(row for row in results if (row["id"], row["node"]) == ("tenants.vrf-bgp", "leaf1"))
    assert row["attempts"] == 2
    assert attempts == 2
    assert "show-bgp-vrf-tenant-a-ipv4-unicast-192.168.20.12-32-json.json" in row["evidence"]


def test_reflected_path_default_preserves_single_tenant_callers():
    from scripts.verify_overlay import reflected_paths

    old = routed()
    paths = reflected_paths(old, "leaf2")
    assert paths == [
        {"peer": peer, "nexthop": "10.254.0.12", "rts": ["65530:10010"],
         "originator": "10.255.0.12", "clusters": [peer], "locPrf": 175, "valid": True}
        for peer in ("10.255.0.1", "10.255.0.2")
    ]
    assert reflected_paths(old, "leaf2", rts=["65530:50002", "65530:10120"])[0]["rts"] == [
        "65530:10120", "65530:50002",
    ]


def test_mac_duplicate_flag_rejects_integer_zero(tmp_path):
    def mutate(replies):
        table = replies["leaf1", command("show evpn mac vni 10010 json")]
        table["macs"]["02:00:00:00:10:11"]["isDuplicate"] = 0
    results = run_all(tmp_path, mutate=mutate)
    assert any(row["id"] == "tenants.macs" and row["node"] == "leaf1" and not row["passed"] for row in results)
