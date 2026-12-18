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
    replies = overlay_responses(m)
    if mutate:
        mutate(replies)
    session = Session(FakeRun(tmp_path, replies, m), timeout=0)
    return list(routes.checks(session))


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
