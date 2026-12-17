# Compatibility and evidence

These observations come from one x86-64 Linux host. They cover [Phase 0](../labs/00-compatibility/README.md) and [Lab 01](../labs/01-l3-clos/README.md). They do not establish support for another kernel or FRR release.

## Tested stack

| Component | Observed during the run |
| --- | --- |
| Host | Ubuntu 24.04.5 LTS, Linux `7.0.0-44-generic`, x86-64, iproute2 6.1.0 |
| Runtime | Docker Engine 29.9.2, Buildx 0.38.1, Containerlab 0.78.0 |
| Access | Local Docker socket, setuid-root Containerlab with `clab_admins` membership |
| Automation | Python 3.11.13, GNU Make 4.3, [Python dependencies](../requirements.txt) |
| Routers | FRR `10.7.1_git` with bgpd and Zebra, iproute2 6.15.0 |
| Hosts | netshoot v0.15, iproute2 6.18.0 |
| Packet tools on both images | iputils ping 20250605, tcpdump 4.99.6, libpcap 1.10.6 |

[versions.env](../versions.env) pins both base image digests. The build copies the packet tools into the FRR image and normalizes timestamps. Docker can show the Unix epoch as the image creation date. Two uncached builds with this builder gave the same local image ID for each target. See `preflight.json` for the base pins and `collect/<timestamp>/metadata.json` for the running image IDs.

Preflight checks network namespaces, IPv4 multipath and available kernel modules, including built-in support. Phase 0 also checks `CONFIG_BRIDGE_VLAN_FILTERING`. An unreadable kernel configuration produces a warning. A known disabled option blocks deployment. These runs used veth pairs, IPv4 multipath with nexthop objects, VLAN filtering, a VXLAN device with `external vnifilter` and the bridge VLAN tunnel map.

## Read one packet

[The sample capture](../tests/fixtures/phase0.pcap) starts with an ARP request and reply from a clean Phase 0 run. The first ICMP request followed on leaf1's `eth1`. Run the following from the repository root.

```bash
tcpdump -nn -e -v -r tests/fixtures/phase0.pcap
```

| Observed field | Request | Reply |
| --- | --- | --- |
| Outer IPv4 | `10.254.0.11 → 10.254.0.12` | `10.254.0.12 → 10.254.0.11` |
| UDP destination and VNI | 4789, 10010 | 4789, 10010 |
| Inner IPv4 | `192.168.10.11 → 192.168.10.12` | `192.168.10.12 → 192.168.10.11` |
| ICMP ID and sequence | 47772, 1 | 47772, 1 |

A `ping -M do -s 1472` request carried 1472 bytes of payload, an 8-byte ICMP header and a 20-byte IPv4 header. Its inner IP length was 1500 bytes. Inner Ethernet, VXLAN, UDP and outer IPv4 added 50 bytes. The captured outer IP length was 1550, below the 1600-byte fabric MTU. The request had DF set on the inner header and clear on the outer header. The device reported `df unset`. The snapshot length of 256 bytes preserves these headers and trims the payload.

## How recovery is measured

The [fault runner](../scripts/fault.py) starts a source-bound numbered ping at a nominal 100 ms interval. It needs 20 consecutive replies before injection. The reply deadline is one second. Commands record start and end on the host monotonic clock. [Probe analysis](../scripts/fault_probe.py) maps ping's wall-clock stamps onto that clock, reconstructs send times using RTT and outstanding-probe reports, and flags interpolated sends. A change in clock offset above 50 ms invalidates the timing check.

- For a single link or spine failure, the first reply in a recovery streak of at least three must arrive within three seconds of starting injection. The surviving path must carry sustained traffic before repair. If bringing the link back causes a second gap, the same three-second limit applies from the start of repair.
- With both uplinks down, the runner allows one second to settle, then requires silence, a failed route lookup, no escaping packet and a working control from a spine. Recovery starts at repair. The restoration budget is 60 seconds.
- With one EVPN session shut, the host stream must show no loss. The surviving RR supplies the route while both IPv4 next hops remain installed.

The three- and 60-second limits are lab acceptance targets. The router configuration uses 3-second BGP keepalives and a 9-second hold time. A carrier failure allows an immediate link event. These tests do not simulate a silent drop with carrier up. The runner requires 20 consecutive replies to confirm sustained forwarding. Zero missed replies means there was no outage visible at the sampling interval. The corresponding `recovery_s` is `null`.

## What the probes saw

One `make test-integration` run at revision `0937a33` used host A to host B in Phase 0 and the two VTEP loopbacks in Lab 01. The table shows lost probes over total probes in each window. Times start at the first command in that window. A blank recovery time means no loss was observed. The two-uplink outage was held until repair.

| Lab | Scenario | Loss during fault | Recovery | Loss during repair | Recovery |
| --- | --- | ---: | ---: | ---: | ---: |
| Phase 0 | `overlay-peer-down` | 0/21 | | 0/22 | |
| Phase 0 | `active-uplink-down` | 1/22 | 0.213 s | 0/40 | |
| Phase 0 | `both-uplinks-down` | 39/39 | Held | 13/54 | 1.428 s |
| Phase 0 | `spine-down` | 0/76 | | 13/40 | 1.443 s |
| Lab 01 | `active-uplink-down` | 1/22 | 0.214 s | 0/40 | |
| Lab 01 | `both-uplinks-down` | 39/39 | Held | 12/51 | 1.340 s |
| Lab 01 | `spine-down` | 0/22 | | 11/41 | 1.260 s |

In the Phase 0 spine test, the runner first saw just the surviving reflector's Type 2 path 7.763 seconds after both links went down. All 76 probes during the fault received replies. The path count and packet delivery tell us different things. Check `fault.evpn.surviving-path.json` alongside `probe.json` to compare them. Both tests of spine isolation lost packets when the links came back.

## Why check both sides of a repair?

In a separate Lab 01 `spine-down` trace, the stream lost 0 of 22 probes during the cut and 11 of 32 after repair started. On leaf1 the two next hops returned before the restored spine had a route to leaf2. The first sustained reply came 1.267 seconds after the first repair command started.

These events came from `ip -ts monitor route nexthop` and `tcpdump -n -i any -tt icmp` on the four lab routers. Times are UTC on the shared host. The probe used ICMP ID 63502.

| Time | Observation |
| --- | --- |
| 17:46:12.992221 | Leaf1 installed the two-member group for `10.254.0.12` again. |
| 17:46:13.064527 to 17:46:14.103703 | Requests 63–73 entered spine2 on eth1. None appeared on its eth2 or at leaf2. |
| 17:46:14.190064 | Spine2 installed `10.254.0.12` via `10.0.0.7` on eth2. |
| 17:46:14.208743 | Request 74 left spine2 on eth2. The reply came back through spine1. |

The trace locates the gap. It does not establish why the two kernels installed the routes in that order. To inspect a new run, start the monitors in the router containers before `make fault`. Compare their timestamps with `probe.log`. The active spine, interface and sequence numbers can all change.

## Find the raw results

Each run has its own `artifacts/<lab>/<run-id>/` directory outside Git.

| File or directory | What to inspect |
| --- | --- |
| `run.json`, `manifest.json`, `topology.clab.yml` | Lifecycle history, input hashes, node addresses, links and the deployed configuration |
| `preflight.json`, `deploy.log`, `destroy.log` | Privileges, versions, image IDs and Containerlab diagnostics |
| `results.json` | Baseline and per-fault events with each expected result, observation, decision and evidence path |
| `verify/<timestamp>/` | FRR and kernel command output, pings and the Phase 0 VXLAN captures |
| `origin/` | On the second Phase 0 integration deployment, the two reflectors and leaf2 before traffic, after MAC learning, after withdrawal and after relearning |
| `faults/<scenario>/<attempt>/` | Probe logs, loss and recovery windows, uplink traces, injection and repair commands |
| `collect/<timestamp>/` | Version and configuration metadata, command index with exit codes and per-node snapshots |

A failed attempt stays in the history. Check the last event for the current result and the earlier events for a failed baseline or recovery. If a fault leaves the fabric degraded, save `make collect`, tear the run down and deploy a fresh ID.
