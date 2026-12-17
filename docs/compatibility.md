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

Preflight checks for available kernel modules, including built-in support. Deployment and verification exercise the actual features. These runs used veth pairs, IPv4 multipath with nexthop objects, VLAN filtering, a VXLAN device with `external vnifilter`, and the bridge VLAN tunnel map. There is no dependency on MPLS, VRFs, Kubernetes or a physical switch.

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

- For a single link or spine failure, the first reply in a recovery streak of at least three must arrive within three seconds of starting injection. The surviving path must carry sustained traffic before repair.
- With both uplinks down, the runner allows one second to settle, then requires silence, a failed route lookup, no escaping packet and a working control from a spine. Recovery starts at repair. The restoration budget is 60 seconds.
- With one EVPN session shut, the host stream must show no loss. The surviving RR supplies the route while both IPv4 next hops remain installed.

The three- and 60-second limits are lab acceptance targets. The router configuration uses 3-second BGP keepalives and a 9-second hold time. A carrier failure allows an immediate link event. These tests do not simulate a silent drop with carrier up. Zero missed replies means there was no outage visible at the sampling interval. It cannot establish instantaneous recovery.

## Find the raw results

Each run has its own `artifacts/<lab>/<run-id>/` directory outside Git.

| File or directory | What to inspect |
| --- | --- |
| `run.json`, `manifest.json`, `topology.clab.yml` | Lifecycle history, input hashes, node addresses, links and the deployed configuration |
| `preflight.json`, `deploy.log`, `destroy.log` | Privileges, versions, image IDs and Containerlab diagnostics |
| `results.json` | Baseline and per-fault events with each expected result, observation, decision and evidence path |
| `verify/<timestamp>/` | FRR and kernel command output, pings and the Phase 0 VXLAN captures |
| `faults/<scenario>/<attempt>/` | Probe logs, loss and recovery windows, uplink traces, injection and repair commands |
| `collect/<timestamp>/` | Version and configuration metadata, command index with exit codes and per-node snapshots |

A failed attempt stays in the history. Check the last event for the current result and the earlier events for a failed baseline or recovery. If a fault leaves the fabric degraded, save `make collect`, tear the run down and deploy a fresh ID.
