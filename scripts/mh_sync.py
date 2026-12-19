import json
import re
import subprocess
import sys
import time

POLL_SECONDS = 0.25
FLOOD = ("flood", "bcast_flood", "mcast_flood")
READ_ERRORS = (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError)


def run(*cmd):
    raw = subprocess.check_output(cmd, timeout=2)
    return json.loads(raw) if raw else None


def segment(esi):
    rows = run("vtysh", "-c", "show evpn es detail json")
    matches = [row for row in rows if row["esi"] == esi]
    return matches[0] if len(matches) == 1 else {}


def set_flood(bond, enabled):
    [port] = run("bridge", "-j", "-d", "link", "show", "dev", bond)
    if any(port[key] is not enabled for key in FLOOD):
        value = "on" if enabled else "off"
        run("bridge", "link", "set", "dev", bond, "flood", value, "bcast_flood", value, "mcast_flood", value)


def access(esi, bond):
    try:
        es = segment(esi)
        flags = set(es.get("flags", []))
        df = (es.get("accessPort") == bond and "nonDF" not in flags
              and {"local", "operUp", "df", "readyForBgp", "bridgePort"} <= flags)
    except READ_ERRORS:
        set_flood(bond, False)
        raise
    set_flood(bond, df)
    return {"flood": df}


def bindings(esi, vni, vlan, bridge, fdb):
    es = segment(esi)
    group = es.get("nexthopGroup")
    if type(group) is not int or group <= 0 or not {"remote", "nexthopGroupActive"} <= set(es["flags"]):
        return {}
    nexthops = run("ip", "-j", "nexthop", "show")
    if not any(n["id"] == group and n.get("protocol") == "zebra" and "fdb" in n and n.get("group") for n in nexthops):
        return {}
    learned = {row["mac"] for row in fdb if row.get("master") == bridge and row.get("vlan") == vlan
               and "extern_learn" in row["flags"]}
    table = run("vtysh", "-c", f"show evpn mac vni {vni} json")
    return {
        mac: group for mac, route in table.get("macs", {}).items()
        if mac in learned and re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)
        and mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 1
        and route.get("type") == "remote" and route.get("remoteEs") == esi and route.get("isDuplicate") is False
    }


def remote(esi, vni, vlan, vxlan, bridge, owned):
    fdb = run("bridge", "-j", "fdb", "show", "dev", vxlan)
    wanted = bindings(esi, vni, vlan, bridge, fdb)
    occupants = {row["mac"]: row for row in fdb if row.get("src_vni") == vni}

    def change(action, mac, group):
        run("bridge", "fdb", action, mac, "dev", vxlan, "self", "static", "src_vni", str(vni), "nhid", str(group))

    for mac, group in list(owned.items()):
        row = occupants.get(mac, {})
        if (row.get("nhid"), row.get("state"), row.get("flags")) != (group, "static", ["self"]):
            del owned[mac]
        elif wanted.get(mac) != group:
            change("del", mac, group)
            del owned[mac]
            del occupants[mac]
    for mac, group in wanted.items():
        if mac not in occupants:
            change("add", mac, group)
            owned[mac] = group
    return {"bindings": owned.copy()}


def follow(esi, vni, vlan, vxlan, bridge, bond=None):
    owned = {}
    previous = None
    while True:
        try:
            result = access(esi, bond) if bond else remote(esi, int(vni), int(vlan), vxlan, bridge, owned)
        except READ_ERRORS as exc:
            result = {"error": str(exc)}
        if result != previous:
            print(json.dumps({"at": time.monotonic(), **result}), flush=True)
            previous = result
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    follow(*sys.argv[1:])
