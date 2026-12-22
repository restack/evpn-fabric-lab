# Lab 03 · Learn the tunnel from EVPN routes

What replaces the static flood entry from Lab 02?

[Prepare the host](../../README.md#prepare-the-host) and start from the repository root. This lab uses the fabric, hosts and VNI 10010 of [Lab 02](../02-static-vxlan/README.md) with the [single VXLAN device](https://docs.frrouting.org/en/stable-10.7/evpn.html#single-vxlan-devices-svd) from [Phase 0](../00-compatibility/README.md). Each leaf runs [`advertise-all-vni`](https://docs.frrouting.org/en/stable-10.7/bgp.html#clicmd-advertise-all-vni) and sends its EVPN routes to both spines over iBGP. The spines reflect them to the other leaf. The bootstrap scripts install no remote FDB entries.

| Endpoint | Tenant address | Tenant MAC | Leaf and access port | VTEP | Route distinguisher |
| --- | --- | --- | --- | --- | --- |
| A (`hosta`) | `192.168.10.11/24` | `02:00:00:00:10:11` | leaf1 `eth3` | `10.254.0.11` | `10.255.0.11:10010` |
| B (`hostb`) | `192.168.10.12/24` | `02:00:00:00:10:12` | leaf2 `eth3` | `10.254.0.12` | `10.255.0.12:10010` |

Both leaves import and export route target (RT) `65530:10010`. The hosts have no default route. Traffic between A and B stays in `192.168.10.0/24` and is bridged. The pings to the temporary leaf addresses later in this lab end on the local leaf.

## Find leaf2 before the first ARP

Run every block in the same shell. The run ID starts with `e3` and adds the Unix time. Exporting it makes each `make` command select this deployment even when another Lab 03 run is active.

```bash
export LAB=03-evpn-l2 RUN_ID=e3$(date +%s)
make preflight
make render
make up
leaf1=clab-efl-e3-$RUN_ID-leaf1
run=artifacts/$LAB/$RUN_ID
```

Preflight also checks the `8021q` module for the temporary VLAN interfaces used later. `make up` waits for the links and daemons, but EVPN can still be converging. Wait up to 45 seconds for leaf1 to receive leaf2's Type 3 route from both spines and install its flood entry. The hosts stay idle.

```bash
python3 - "$leaf1" <<'PY'
import json
import subprocess
import sys
import time


def read(*argv):
    return json.loads(subprocess.check_output(["docker", "exec", sys.argv[1], *argv], timeout=5))


deadline = time.monotonic() + 45
while time.monotonic() < deadline:
    try:
        routes = read("vtysh", "-c", "show bgp l2vpn evpn route detail json")
        flood = [row.get("dst") for row in read("bridge", "-j", "fdb", "show", "dev", "vx0") if row["mac"] == "00:00:00:00:00:00"]
    except (subprocess.SubprocessError, ValueError):
        time.sleep(0.5)
        continue
    imet = routes.get("10.255.0.12:10010", {}).get("[3]:[0]:[32]:[10.254.0.12]", {})
    type2 = [key for rd in routes.values() if isinstance(rd, dict) for key in rd if key.startswith("[2]")]
    peers = sorted(p["peer"]["peerId"] for group in imet.get("paths", []) for p in group if p["valid"])
    if peers == ["10.255.0.1", "10.255.0.2"] and flood == ["10.254.0.12"]:
        print(f"leaf1 has leaf2's Type 3 from both spines, flood entry {flood} and {len(type2)} Type 2 routes")
        break
    time.sleep(0.5)
else:
    raise SystemExit("leaf1 is missing leaf2's Type 3 or its flood entry. Run make collect and check the EVPN sessions.")
PY
```

Expect `0 Type 2 routes`. No host has sent a frame yet. Read the same state from FRR, Zebra, the kernel and the run's configuration.

```bash
docker exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route detail type 3'
docker exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route type 2'
docker exec "$leaf1" vtysh -c 'show evpn vni 10010'
docker exec "$leaf1" bridge fdb show dev vx0
sed -n '/address-family l2vpn evpn/,/exit-address-family/p' "$run/leaf1/frr.conf"
grep -n 'bridge fdb' "$run/leaf1/bootstrap.sh" || echo "leaf1's bootstrap script adds no FDB entry"
```

- Leaf2's inclusive multicast Ethernet tag (IMET) route is `[3]:[0]:[32]:[10.254.0.12]` under RD `10.255.0.12:10010`. It carries RT `65530:10010`, next hop `10.254.0.12` and a PMSI tunnel of type ingress replication with label 10010. One path comes from each spine. Each path lists the extended communities `RT:65530:10010 ET:8`, and `ET:8` marks VXLAN encapsulation. `make verify` later saves the raw JSON under `$run/verify/<timestamp>/leaf1/overlay.type3-paths/`, where each next hop has `"accessible": true`.
- The Type 2 table is empty. Zebra lists remote VTEP `10.254.0.12` with flood type `HER`. HER is head-end replication. Zebra knows 0 MACs in the VNI.
- The all-zero row on `vx0` has `dst 10.254.0.12`, `src_vni 10010`, `self` and `permanent`.
- The FRR configuration names the RD and both RTs explicitly. The bootstrap script has no `bridge fdb` command.

In [Lab 02](../02-static-vxlan/README.md#inspect-the-tunnel-before-the-first-ping), the bootstrap script appended `00:00:00:00:00:00 dst 10.254.0.12 self permanent` to `vxlan10010`. Here Zebra installs the row from the Type 3 route. The kernel still prints `permanent` because Zebra installs flood rows with that state. The state means the bridge never ages the row out. The state does not show which process installed the row. The `imet-withdraw` fault below removes the row by withdrawing the route. See [EVPN route types](../../docs/concepts/evpn-route-types.md) for Types 2 and 3 and [RD, RT and VRF](../../docs/concepts/rd-rt-vrf.md) for the two identifiers.

## Learn B's MAC, then its IP address

```bash
make verify
docker exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route detail type 2'
docker exec "$leaf1" vtysh -c 'show bgp vni 10010'
docker exec "$leaf1" vtysh -c 'show evpn mac vni 10010'
docker exec "$leaf1" bridge fdb show dev vx0
```

Compare the `IMET Type 3` and `HER flood entry` lines in the output. Both must name the same VTEP, `10.254.0.12`. The first lists the two reflectors. The second identifies the tunnel device `vx0` and VNI 10010. In the [saved Type 3 paths](../../docs/concepts/evpn-route-types.md), the PMSI tunnel ID and label identify that VTEP and VNI.

Once both leaves have their flood rows, the verifier listens on leaf1's access port and both uplinks for A's first ARP request for B, followed by five full-size echoes. A flow can use just one uplink.

After the hosts ping each other, leaf1 holds the MAC-only route `[2]:[0]:[48]:[02:00:00:00:10:12]`. Both paths carry VNI 10010, RT `65530:10010` and next hop `10.254.0.12`. Zebra reports B as remote with `isDuplicate` set to `false`. The FDB has B's row with `dst 10.254.0.12` and `extern_learn`. A second row for B carries `vlan 10` and `master br0`.

With the L2 checks passed, `make verify` adds a temporary switched virtual interface (SVI) named `vlan10` on each leaf. Leaf1 uses `192.168.10.2/24` and leaf2 uses `192.168.10.3/24`. Each host pings its local SVI, so each leaf learns its own host's IP binding and advertises a MAC/IP route. A resolves B twice more, once with the SVIs up and once with [`neigh_suppress`](https://man7.org/linux/man-pages/man8/bridge.8.html) on `vx0`. Verification then turns suppression off and deletes the SVIs. The MAC/IP routes must disappear while both MAC-only paths remain.

| ARP line in the output | State on leaf1 before the request | Requests and replies on the uplinks |
| --- | --- | --- |
| `the first ARP` | On a fresh deployment, no Type 2 route for B and no SVI | 1/1 |
| `with the temporary SVIs up` | MAC-only and MAC/IP routes for B | 1/1 |
| `with ARP suppression on` | Both routes for B and `neigh_suppress on` | 0/0 |

Each line also pairs five echoes across the tunnel. Suppression kept A's ARP request for B off the fabric. The echoes still crossed the tunnel.

On repeated checks, including the checks around each fault, leaf1 can already have B's MAC-only route. To capture a fresh request, the verifier clears A's dynamic neighbor entry for B after all three captures start. A permanent entry stays in place and blocks the experiment.

Read the saved routes, the neighbor entry and the interface MACs. The script picks the latest verification that ran the SVI stage.

```bash
python3 - "$run" <<'PY'
import json
import sys
from pathlib import Path

sessions = sorted(Path(sys.argv[1], "verify").glob("*/leaf1/svi.macip-paths"))
if not sessions:
    sys.exit("No saved verification includes the SVI stage. Run make verify.")
leaf1 = sessions[-1].parent
print(leaf1)
for check in ("overlay.type2-paths", "svi.macip-paths", "svi.macip-withdrawn"):
    table = json.loads((leaf1 / check / "show-bgp-l2vpn-evpn-route-detail-type-2-json.json").read_text())
    routes = table.get("10.255.0.12:10010", {})
    print(check, {prefix: route["pathCount"] for prefix, route in routes.items() if prefix.startswith("[2]")})
neighbors = json.loads((leaf1 / "svi.remote-neighbor" / "ip-j-neigh-show.json").read_text())
print("svi.remote-neighbor", [entry for entry in neighbors if entry["dst"] == "192.168.10.12"])
links = json.loads((leaf1 / "svi.ready" / "ip-j-d-link-show.json").read_text())
print("svi.ready", {link["ifname"]: link["address"] for link in links if link["ifname"] in ("br0", "vlan10")})
PY
pcaps=$(ls -d "$run"/verify/*/leaf1/arp.suppressed-exchange | tail -n 1)
for port in eth3 eth1 eth2; do
    echo "== $port"
    docker exec -i "$leaf1" tcpdump -nn -e -r - < "$pcaps/$port.pcap"
done
```

- `svi.macip-paths` adds `[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.10.12]` with two paths. `svi.macip-withdrawn` has the MAC-only route again.
- Zebra installed `192.168.10.12` on leaf1's `vlan10` with B's MAC, state `NOARP` and protocol `zebra`. Suppression answers from this entry.
- On `eth3`, A's broadcast request gets a reply from `02:00:00:00:10:12`. Leaf1 answered locally. Neither that request nor its reply appears inside VXLAN on either uplink. Other ARP probes can still appear.

Each check keeps its files under `verify/<timestamp>/<node>/<check>/`. The three `arp.*` directories on leaf1 hold one capture per port and a `decoded.json` file.

`vlan10` and `br0` share one MAC, which can differ in your run. The verifier creates `vlan10` with a random address as an ownership marker, then gives it the bridge MAC. After its ping, A caches the SVI address. A later `make verify` in the same deployment creates a new `vlan10` with the same MAC, so the cached entry stays correct. The [VXLAN decision](../../docs/adr/0002-vxlan-device.md#why-lab-03-adds-the-svi-temporarily) explains the cleanup.

The SVIs exist only so the leaves learn IP bindings. They have IP forwarding disabled, no dedicated tenant IP-VRF and no gateway role. The FRR configuration does not enable `advertise-svi-ip`. Routing between subnets is outside this lab.

Suppression leaves the HER list in place. In a separate trial, leaf1 had no binding for `192.168.10.254`. With suppression on, all three ARP requests for that unused address crossed the fabric and received no answer. See the [measured EVPN bridging results](../../docs/compatibility.md#what-changed-with-evpn-bridging) for both comparisons.

## Break one EVPN dependency at a time

```bash
for scenario in imet-withdraw rt-mismatch vtep-withdraw; do
    make fault SCENARIO="$scenario" || break
done
```

Each fault command first verifies the L2 baseline without the SVI stage. It starts numbered host probes and a separate control ping, applies the change and restores it. Then it verifies the baseline again. It saves FRR and kernel state on both leaves before, during and after the change.

| Scenario | Change | Host stream from A to B | Control |
| --- | --- | --- | --- |
| `imet-withdraw` | Leaf2 sets [`flooding disable`](https://docs.frrouting.org/en/stable-10.7/bgp.html#evpn-bum-handling) under `vni 10010`. | Continues. Three broadcast ARP requests from A get no answer. | Ping from `10.254.0.11` to `10.254.0.12` |
| `rt-mismatch` | Leaf1 adds [import RT](https://docs.frrouting.org/en/stable-10.7/bgp.html#evpn-mac-vrf-l2vni-route-targets) `65530:10011`, then removes `65530:10010`. | Lost until repair | Ping from `10.254.0.11` to `10.254.0.12` |
| `vtep-withdraw` | Leaf2 removes `network 10.254.0.12/32` from IPv4 unicast. | Lost until repair | Ping from `10.255.0.11` to `10.255.0.12` |

The CLI prints the loss of each stream during the fault and after repair. The path ending in `fault.state.during/observed.json` is relative to `$run`. Compare leaf1's saved state in each phase.

```bash
python3 - "$run" <<'PY'
import json
import sys
from pathlib import Path

ZERO, MAC = "00:00:00:00:00:00", "02:00:00:00:10:12"
TYPE2, TYPE3 = f"[2]:[0]:[48]:[{MAC}]", "[3]:[0]:[32]:[10.254.0.12]"


def valid(paths):
    return sum(path["valid"] for path in paths)


for scenario in ("imet-withdraw", "rt-mismatch", "vtep-withdraw"):
    saved = sorted(Path(sys.argv[1], "faults", scenario).glob("*/fault.state.during/observed.json"))
    if not saved:
        print(scenario, "has no saved fault state")
        continue
    attempt = saved[-1].parent.parent
    print(attempt)
    for phase in ("before", "during", "after"):
        view = attempt / f"fault.state.{phase}" / "observed.json"
        if not view.exists():
            print(f"  {phase} is missing")
            continue
        leaf1 = json.loads(view.read_text())["leaf1"]
        remote, vni = leaf1["evpn"].get("10.255.0.12:10010", {}), leaf1["vni"]
        print(
            f"  {phase:6}",
            f"global {valid(remote.get(TYPE2, []))}/{valid(remote.get(TYPE3, []))}",
            f"VNI {valid(vni.get(TYPE2, []))}/{valid(vni.get(TYPE3, []))}",
            "HER", [vtep for vtep, _ in leaf1["zebra"]["her"]],
            "flood", [row["dst"] for row in leaf1["fdb"].get(ZERO, [])],
            "B", [row["dst"] for row in leaf1["fdb"].get(MAC, []) if row["dst"]],
            "VTEP next hops", len(leaf1["routes"].get("10.254.0.12/32") or []),
        )
    broadcast = attempt / "fault.imet-broadcast.json"
    if broadcast.exists():
        seen = json.loads(broadcast.read_text())["observed"]
        print("  ARP broadcasts on eth3", seen["broadcasts"], "on the uplinks", seen["crossed"], "echo pairs", seen["echo_pairs"])
PY
```

`global` and `VNI` count valid paths for B's Type 2 and leaf2's Type 3 route, in that order. Before and after each fault, leaf1 has 2/2 in both tables and two next hops to the VTEP. The HER list, the flood row and B's FDB row all point to `10.254.0.12`. Run `e3034747` showed these rows during the faults.

| Scenario | Global | VNI | HER and flood row | B's FDB row | VTEP next hops |
| --- | --- | --- | --- | --- | ---: |
| `imet-withdraw` | 2/0 | 2/0 | Empty | `10.254.0.12` | 2 |
| `rt-mismatch` | 2/2 | 0/0 | Empty | None | 2 |
| `vtep-withdraw` | 0/0 | 0/0 | Empty | None | 0 |

In `imet-withdraw`, leaf1 keeps B's Type 2 route and FDB row. The running host stream to B's known MAC shows that the tunnel still carries unicast. Only frames that need the flood list fail. In that run, three broadcast requests reached `eth3`, none crossed an uplink and 77 echo pairs crossed the tunnel in the same capture. In Lab 02 the same unicast stream depended on the all-zero row because leaf1 had no entry for B. [The static VXLAN concept](../../docs/concepts/vxlan.md#why-a-unicast-ping-still-needs-the-flood-entry) explains why.

The other two faults stop the tenant while both EVPN sessions on leaf1 stay established. They fail at different steps. In `rt-mismatch`, leaf1 still receives both paths for each of leaf2's routes and keeps them valid in the global table. The import RT no longer matches, so the routes never reach VNI 10010, Zebra or the FDB. In `vtep-withdraw`, leaf2 still advertises its router ID loopback, so the sessions stay up. The next hop `10.254.0.12` no longer resolves. Both spines keep leaf2's routes as invalid and stop reflecting them. Leaf1 loses them from every table and loses its route to the VTEP. [Read the withdrawal](../../docs/concepts/underlay-overlay.md#read-the-withdrawal) to print the spines' view of the same attempt.

## Read the evidence and clean up

```bash
make collect
make down
```

`make collect` saves a snapshot of every node while the lab is up. `make down` removes only this run and keeps `$run`. Each attempt has its own directory under `$run/faults/<scenario>/`.

| Question | Evidence in one attempt |
| --- | --- |
| Did every phase match its expected state? | `fault.state.<phase>/observed.json` and `expected.json`, with the raw FRR and kernel output beside them |
| Did each leaf recover its original configuration? | Compare `fault.state.before/<leaf>/show-running-config.txt` with `fault.state.after/<leaf>/show-running-config.txt`. The complete files must match. |
| How much did each stream lose, and when did it recover? | `probe.json` and `control.json`. See [how recovery is measured](../../docs/compatibility.md#how-recovery-is-measured). |
| Did broadcast stop at leaf1 during `imet-withdraw`? | `fault.imet-broadcast.json`, `imet-hosta-arping.txt` and `imet-leaf1-eth*.pcap` with decoded JSON |
| Was the VTEP unreachable during `vtep-withdraw`? | `fault.path.unreachable.json` records the failed route lookup on leaf1. |

The loop stops at the first failed fault so the next one cannot obscure its evidence.

- If the wait for Type 3 fails, check `show bgp l2vpn evpn summary` on leaf1 and the spines before host traffic.
- If you interrupt the first ARP exchange, the hosts may already have learned each other's addresses. Rerun `make verify` for a fresh request. Start a new deployment to observe the fabric before any tenant traffic.
- If you interrupt the SVI experiment, look for `svi.restore` in `$run/results.json`. A full cleanup runs six commands. An earlier interruption can leave fewer changes to undo.
- If you interrupt a fault, check `fault.restore` in the attempt's `checks.json` and the `post` result in `$run/results.json`.

After a failed repair, run `make collect`, then `make down`, and start a fresh run ID.

## Optional comparisons

The duplicate MAC comparison is optional. It gives both hosts one MAC, so this walkthrough does not run it. [One disposable run](../../docs/compatibility.md#duplicate-mac-observation) recorded FRR's detection on the pinned build.

`make test-integration` records `cold-imet.json` for both leaves before the first host frame. It also runs a [third-VTEP test](../../tests/integration/test_imet_join.py). Leaf3 brings `vx0` up and then down. Leaf1 and leaf2 add and remove its Type 3 route and flood row without a configuration change. The test saves `join.json` in its run directory.

To repeat the attached-MAC and third-VTEP experiments with EVE-NG Freemium, see [Lab 03 on EVE-NG](eve-ng.md).
