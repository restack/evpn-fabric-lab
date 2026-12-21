# Phase 0 · Does EVPN actually program the fabric?

A [route reflector](https://docs.frrouting.org/en/stable-10.7/bgp.html#route-reflector) can advertise a MAC without forwarding a single VXLAN packet. This lab follows host A's MAC from leaf1 through both reflectors to the forwarding database (FDB) on leaf2. Run [Lab 01](../01-l3-clos/README.md) independently to study the underlay.

## Start with a clean overlay

Complete [host setup and image builds](../../README.md#prepare-the-host). Keep the same shell for this walkthrough. The run ID below uses the current time to give the deployment its own names.

```bash
export LAB=00-compatibility RUN_ID=p0$(date +%s)
make preflight
make render
make up
leaf2=clab-efl-p0-$RUN_ID-leaf2
```

`make up` waits for the links and daemons. BGP can still be converging. Wait for leaf2 to receive leaf1's Type 3 route from both reflectors **before** sending any host traffic. This check uses the default inventory and sends no packets between hosts.

```bash
python3 - "$leaf2" <<'PY'
import json
import subprocess
import sys
import time

command = ["docker", "exec", sys.argv[1], "vtysh", "-c", "show bgp l2vpn evpn route detail json"]
deadline = time.monotonic() + 45
while time.monotonic() < deadline:
    routes = json.loads(subprocess.check_output(command, timeout=5))
    rd = routes.get("10.255.0.11:10010", {})
    if rd.get("[3]:[0]:[32]:[10.254.0.11]", {}).get("pathCount") == 2:
        print("leaf2 has both Type 3 paths")
        break
    time.sleep(0.5)
else:
    raise SystemExit("Missing Type 3 paths on leaf2. Run make collect and inspect the EVPN peers.")
PY
```

Inspect the EVPN table and the Linux bridge while the hosts are idle.

```bash
docker exec "$leaf2" vtysh -c 'show bgp l2vpn evpn summary'
docker exec "$leaf2" vtysh -c 'show bgp l2vpn evpn route detail type 3'
docker exec "$leaf2" vtysh -c 'show evpn vni 10010'
docker exec "$leaf2" bridge fdb show dev vx0
```

Leaf1 advertises a Type 3 inclusive multicast Ethernet tag (IMET) route. Leaf2 should receive it from both spines. The all-zero FDB entry points to `10.254.0.11` for head-end replication. This lets the first ARP request cross the fabric before the leaves know both host MACs.

## Trace a frame

```mermaid
flowchart LR
    a["A · 192.168.10.11"] -->|"untagged"| l1["leaf1 · VLAN 10"]
    l1 -->|"VNI 10010 · UDP 4789"| s["one ECMP spine"]
    s -->|"outer destination 10.254.0.12"| l2["leaf2 · VLAN 10"]
    l2 -->|"untagged"| b["B · 192.168.10.12"]
```

```bash
make verify
docker exec "$leaf2" vtysh -c 'show bgp l2vpn evpn route detail type 2'
docker exec "$leaf2" vtysh -c 'show evpn mac vni 10010'
docker exec "$leaf2" bridge fdb show dev vx0
```

Verification waits for the underlay, EVPN neighbors, Type 3 routes and flood entries. It then captures both uplinks of leaf1 as the hosts exchange ICMP traffic. Look for the following evidence on leaf2.

| Observation | Expected value for host A |
| --- | --- |
| MAC-only Type 2 route | `02:00:00:00:10:11` under RD `10.255.0.11:10010` |
| Route target and local preference | `65530:10010` and `175` on both paths |
| Originator and cluster | Originator `10.255.0.11`, cluster `10.255.0.1` or `10.255.0.2` according to the RR |
| AS path | Empty `aspath.segments` on both paths |
| Zebra and Linux | Remote VTEP `10.254.0.11`, externally learned MAC on `vx0` for VLAN 10 and VNI 10010 |
| Return packet | Outer destination `10.254.0.11`, inner destination `192.168.10.11` |

See the [BGP decision](../../docs/adr/0001-bgp-peering.md) for the FRR `external` path label and the [VXLAN decision](../../docs/adr/0002-vxlan-device.md) for the two MAC entries. For an offline example, decode [four captured packets](../../tests/fixtures/phase0.pcap) with `tcpdump -nn -e -v -r tests/fixtures/phase0.pcap`.

## Separate a lost route from a lost link

```bash
make fault SCENARIO=overlay-peer-down
make fault SCENARIO=active-uplink-down
make collect
make down
```

The first fault shuts the EVPN session from leaf1 to spine1. One reflected path to host B remains. Both IPv4 next hops and the remote FDB entry must survive, with no observed probe loss. The second fault uses a capture to find the active uplink, takes its spine end down and checks forwarding over the remaining link before repair. Each fault restores the configuration and repeats baseline verification.

`spine-down` and `both-uplinks-down` also work here. They use the faults described in [Lab 01](../01-l3-clos/README.md#test-each-failure) with host A to host B as the measured flow. When a spine loses both links, the EVPN route through its loopback can outlast the link event. The test waits for just the other spine's path before repair.

Inspect `artifacts/$LAB/$RUN_ID/verify/` for per-pass JSON, both pcaps and `vxlan-decoded.json`. The decoder records the inner VLAN, echo ID and sequence number. The inner frame should be untagged. Verification pairs requests and replies across both captures because each direction can use a different path. An empty capture on one link is normal when both directions use the other one.

## Withdraw one MAC while both sessions stay up

The second Phase 0 deployment in `make test-integration` exercises a withdrawal at the source. The [integration test](../../tests/integration/test_labs.py) temporarily disables learning on leaf1's access port before deleting host A's dynamic FDB entry. Otherwise a new frame from A can immediately teach the bridge the MAC again. The test restores learning even if the withdrawal check fails.

Inspect `origin/*.json` in the second run's artifacts. Each snapshot contains the two spines' EVPN tables, leaf2's table and the FDB on leaf2. Find RD `10.255.0.11:10010`.

| Stage | Type 2 paths per spine | Type 2 paths on leaf2 | FDB rows on leaf2 for A |
| --- | ---: | ---: | ---: |
| Before host traffic | 0 | 0 | 0 |
| After the first verification | 1 | 2 | 2 |
| While learning is off and the entry is deleted | 0 | 0 | 0 |
| After learning resumes and traffic returns | 1 | 2 | 2 |

At every stage the Type 3 route for `10.254.0.11` must still have one path on each spine and two paths on leaf2. Losing the VNI or a reflector session fails this check.
