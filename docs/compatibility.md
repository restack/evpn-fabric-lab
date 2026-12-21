# Compatibility and evidence

These observations come from one x86-64 Linux host. They cover [Phase 0](../labs/00-compatibility/README.md), [Lab 01](../labs/01-l3-clos/README.md), [Lab 02](../labs/02-static-vxlan/README.md), [Lab 03](../labs/03-evpn-l2/README.md), the [three cases of Lab 04](../labs/04-symmetric-irb/README.md), [both cases of Lab 05](../labs/05-multi-tenancy/README.md), [experimental Lab 06](#experimental-multihoming), [Lab 07](../labs/07-failure-convergence/README.md), [Lab 08](../labs/08-kubernetes-cilium/README.md) and [Lab 09](../labs/09-ai-datacenter-fabric/README.md). A [kernel comparison](#other-kernels) repeated Phase 0 and Lab 06 on two more kernel builds. Other kernels and FRR releases remain untested.

## Tested stack

For a fresh installation, use the [Ubuntu VM walkthrough](clean-host.md). The [separate VM trials](integration-results.md#ubuntu-vm-runs) on guests A through D use the same kernel release and include the first deployment before Linux loaded VXLAN.

| Component | Observed during the run |
| --- | --- |
| Host | Ubuntu 24.04.5 LTS, Linux `7.0.0-44-generic`, x86-64, iproute2 6.1.0 |
| Runtime | Docker Engine 29.9.2, Buildx 0.38.1, Containerlab 0.78.0 |
| Access | Local Docker socket, setuid-root Containerlab with `clab_admins` membership |
| Automation | Python 3.11.13, GNU Make 4.3, [Python dependencies](../requirements.txt) |
| Routers | FRR `10.7.1_git` with bgpd and Zebra, plus bfdd on Lab 07's leaf1 and spines, iproute2 6.15.0 |
| Lab 06 native routers | FRR `10.7.1_git` with three Zebra patches and one bgpd patch, `ip` from iproute2 7.3.0, `tc` and `bridge` from 6.15.0 |
| Hosts | netshoot v0.15, iproute2 6.18.0, iputils arping 20250605 |
| Packet tools on both images | iputils ping 20250605, tcpdump 4.99.6, libpcap 1.10.6 |

[versions.env](../versions.env) pins both base image digests. The build copies the packet tools into the FRR image and normalizes timestamps. Docker can show the Unix epoch as the image creation date. Two uncached builds of the regular host and FRR targets on the original machine gave the same local image ID for each target. On the [clean VMs](clean-host.md#compare-image-ids), the image indexes differed. The [Lab 06 build](../images/frr-mh/README.md) also needs network access for its source and build dependencies. See `preflight.json` for the base pins and `collect/<timestamp>/metadata.json` for the running image IDs.

Preflight checks network namespaces, IPv4 multipath and available kernel modules, including built-in support. Lab 02 uses an ordinary bridge and a fixed VNI. Phase 0 and Labs 03 through 09 use a VLAN-filtering bridge, a VXLAN device with `external vnifilter` and a bridge VLAN tunnel map. A known disabled `CONFIG_BRIDGE_VLAN_FILTERING` blocks these EVPN deployments. An unreadable kernel configuration produces a warning.

Labs 03, 04, 05, 07, 08 and 09 check for `8021q` before creating VLAN interfaces. Labs 04, 05, 07, 08 and 09 also need `vrf` and `CONFIG_NET_L3_MASTER_DEV`. The stretched cases in Labs 04 and 05 require `macvlan` for the shared gateway. Lab 07 moves a host between two ports on a VLAN-filtering bridge. Its [MTU and silent-link faults](../labs/07-failure-convergence/README.md#change-the-fault) need additional Linux traffic control features. The runner checks the interfaces before it adds filters.

## Other kernels

Guest E in the [clean host guide](clean-host.md) ran Phase 0 and Lab 06 at `24b0fbd` on three kernel builds. It built the images once. Each kernel then booted its own copy of that disk with the same command line, Ubuntu 24.04.5 userspace, Docker, Containerlab and image IDs. Each kernel build came with its own modules, configuration and initramfs. Everything else on the disk stayed the same.

| Kernel | Package | Origin |
| --- | --- | --- |
| `7.0.0-44-generic` | `linux-image-generic-hwe-24.04` 7.0.0-44.44~24.04.1 | Ubuntu HWE, the [tested stack](#tested-stack) |
| `6.8.0-155-generic` | `linux-image-generic` 6.8.0-155.155 | Ubuntu 24.04 general availability (GA) kernel |
| `6.12.117+deb13-amd64` | `linux-image-6.12.117+deb13-amd64` 6.12.117-1 | Debian 13.8 build of the 6.12 series |

The [GA kernel](https://ubuntu.com/kernel/lifecycle) is Ubuntu's supported kernel for 24.04, not an upstream long-term release. The [kernel.org list](https://www.kernel.org/category/releases.html) includes 6.12 as a long-term series. The Debian package uses Debian's patches and configuration, so these results apply to that build only. It requires Debian's `linux-base`. We unpacked it into its copy of the disk and generated its initramfs inside the guest instead of installing it with dpkg.

Fractions count passed checks out of checks run. The other cells give outcomes.

| Step | 7.0.0-44 | 6.8.0-155 | 6.12.117+deb13 |
| --- | --- | --- | --- |
| Phase 0 checks from a cold boot, stock FRR | 39/39 | 39/39 | 39/39 |
| Phase 0 integration item, stock FRR | Passed, 4 faults | Passed, 4 faults | Passed, 4 faults |
| Lab 06 native preflight | Passed | Passed | Refused, `CONFIG_NET_TC_SKB_EXT` not set |
| Lab 06 native first verification checks, each of three rounds | 87/87 | 85/87, `mh.lacp` failed on leaf1 and leaf2 | Not deployed |
| Lab 06 native fault attempts | 9 | None | None |
| Lab 06 [strict report](../labs/06-evpn-multihoming/README.md#repeat-the-trials) | Complete, 9 of 9 attempts counted | Incomplete, no attempt counted | No run to report |
| Historical stock control, second verification checks | 83/87 | 83/87 | 83/87 |

Each cold deployment started with the veth and VXLAN modules unloaded. Preflight reported them as available modules. The integration runs are listed under [kernel comparison](integration-results.md#kernel-comparison).

On 6.8.0-155, `ip` from iproute2 7.3.0 created each attachment bond with `min_links 1 lacp_strict on` and exited successfully. The Netlink readback listed `min_links` and had no `lacp_strict` attribute. The verifier stops when the option is missing, so the runner never cut a member. All other checks passed in all three rounds, including the forwarding, flood and packet checks. The option controls carrier during [member repair](../images/frr-mh/README.md#member-repair). No trial on 6.8.0-155 cut or restored a member, so carrier behavior during failure and repair remains untested on that kernel.

The preflight at `24b0fbd` did not read the bond back, so it passed on 6.8.0-155. Later revisions add the [strict readback check](#experimental-multihoming). Guest E did not run that check. A separate [native recheck](integration-results.md#native-preflight-recheck) did.

On the Debian build, every preflight module check passed. Debian's configuration leaves `CONFIG_NET_TC_SKB_EXT` unset, and the native preflight requires it, so Lab 06 never deployed.

We probed each kernel inside a disposable container namespace with the lab images.

| Probe | 7.0.0-44 | 6.8.0-155 | 6.12.117+deb13 |
| --- | --- | --- | --- |
| `lacp_strict on` with iproute2 7.3.0 | Read back as `true` | Accepted, absent from the reply | Accepted, absent from the reply |
| Same option with iproute2 6.15.0 from the regular image | Rejected by `ip` | Rejected by `ip` | Rejected by `ip` |
| Flower `l2_miss`, `fw` and `skbedit` filters | Installed | Installed | Installed |
| Unknown unicast flooded to a bridge port, matching `l2_miss 1` | 3 of 3 | 3 of 3 | 0 of 3 |
| Known unicast, matching `l2_miss 0` | 3 of 3 | 3 of 3 | 3 of 3 |
| Nexthop group FDB entry, `dynamic` | Rejected | Rejected | Rejected |
| Same entry, `static` | Accepted | Accepted | Accepted |

The bonding sysfs directory did not list `lacp_strict` on any of the three kernels. Read the Netlink reply instead. The `l2_miss` probe checked that the bridge had not learned the unknown MAC and had learned the known one. Its result on the Debian build is consistent with the disabled option. We did not test a build that differs only in that option.

The historical stock control repeats the [recorded control](../tests/fixtures/README.md#unassisted-multihoming). It used revision `047da45`, recorded as `c12d185` before the history rewrite, with `dataplane: native` in a copy of the inventory and the regular FRR image. On all three kernels the second verification failed `l2.svd` on leaf2, `mh.forwarding` on leaf2 and leaf3 and `mh.wire`. Leaf3's Zebra logged `A nexthop fdb cannot be dynamic`. The first verification also failed `mh.control` because one MAC route had no best path yet. That revision predates the current verifier, inventory and FRR build. Compare the stock control across kernels, not with the native runs. The difference between the two profiles does not isolate the Zebra patches.

On 6.8.0-155, every module that Phase 0 and Lab 06 load came from `linux-modules-6.8.0-155-generic`. Only `vrf`, which Labs 04, 05, 07, 08 and 09 use, came from `linux-modules-extra-6.8.0-155-generic`. The cloud image does not include that package.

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

In [Lab 02's paired captures](concepts/vxlan.md#follow-one-packet-through-the-fabric), the inner packet is the same size. The static tunnel uses `df set`, so the outer IPv4 header also has DF set. The verifier captures VTEP traffic on both uplinks with an IPv4 filter that includes noninitial fragments.

## How recovery is measured

The [fault runner](../scripts/fault.py) starts a source-bound numbered ping at a nominal 100 ms interval. It needs 20 consecutive replies before injection. The reply deadline is one second. Commands record start and end on the host monotonic clock. [Probe analysis](../scripts/fault_probe.py) maps ping's wall-clock stamps onto that clock, reconstructs send times using RTT and outstanding-probe reports, and flags interpolated sends. A change in clock offset above 50 ms invalidates the timing check.

When a ping log must show continuous forwarding or recovery on a surviving path, a pause longer than one reply deadline between observed sends fails the fault or repair window. The check spans the phase boundary and covers the end of the window. Interpolated sends cannot fill the pause. Look for `probe_gap` in the result. The runner records missing observations separately from packet loss. Deliberate outages can stall transmission during ARP resolution and use the silence test below.

- For a single link or spine failure, the first reply in a recovery streak of at least three must arrive within three seconds of starting injection. The surviving path must carry sustained traffic before repair. If bringing the link back causes a second gap, the same three-second limit applies from the start of repair.
- With both uplinks down, the runner allows one second to settle, then requires silence, a failed route lookup, no escaping packet and a working control from a spine. Recovery starts at repair. The restoration budget is 60 seconds.
- With one EVPN session shut, the host stream must show no loss. The surviving RR supplies the route while both IPv4 next hops remain installed.
- In Lab 02, host A must lose contact with B while a separate ping from leaf1 to leaf2 continues to reach the remote VTEP. After a one-second settling period, at least three host probes must go unanswered. Recovery must start within 60 seconds of the first repair command and continue for 20 consecutive replies. Only the MTU fault uses full-size tenant probes. It also checks four small exchanges through the tunnel.
- In Lab 03, IMET withdrawal must stop broadcast ARP while the stream to B's known MAC continues without loss. The import RT and VTEP faults use the same outage and recovery criteria as Lab 02. A separate leaf-to-leaf stream must stay up. It uses the router ID loopbacks when the remote VTEP route is withdrawn and the VTEP loopbacks otherwise.
- In Lab 04, removing the L3VNI binding or changing the import RT must interrupt A's traffic to B while the VTEPs can still reach each other. Withdrawing the approved CE prefix must interrupt A's traffic to `203.0.113.1` while A keeps reaching B. The same settling and recovery limits apply as in Lab 02.
- In Lab 05, removing the import RT for `tenant-a` on leaf1 must interrupt A to B. C must still reach D in `tenant-b` using the same pair of IP addresses. Each host pings its gateway before injection. The same settling and recovery limits apply as in Lab 02.
- In Lab 07, [per-sequence replay](../scripts/convergence_paths.py) pairs each ping with captures from the source access port through the remote VTEP. The measurement uses those send and reply timestamps. A missing source sequence makes the path check fail, even if the remaining packets arrived. Polls time the first matching observation from injection start. The earliest matching poll gives an upper bound on the change.

Labs 02 through 05 and Lab 07 use the same injection and repair boundaries for both streams. Compare sequence counts within each stream. During an ARP stall, the host may send fewer numbered probes than the VTEP. Repeated `ping -O` notices for sequence N can precede a single successful send of N+1. When N+1 has no reply, the parser uses the last such notice to estimate its send time and includes it in `estimated_sends`.

A reply that misses the one-second deadline counts as lost and is also marked late. When testing an outage, a late reply to a probe sent after settling still disproves silence if the reply arrives before repair starts. A packet queued during ARP resolution can also receive a late reply after repair begins. That reply counts as a loss without disproving the outage.

A ping timestamp can precede transmission on the wire. In Lab 02 run `it7d7876857e`, probes 94 through 97 started during the VNI mismatch. Their replies arrived 0.247 seconds after repair began, within the one-second deadline. The original check counted those replies against the outage and left recovery time blank. With only ping timestamps, the runner now records these sequences in `replied_after_repair`. They remain successful in the overall totals. They count toward neither the three required losses after settling nor the recovery streak. Probe 98 was the first new request after repair. With source captures, the runner uses the actual wire times and still rejects an on-time reply to any probe sent in the settled outage.

To replay a run, read `timing` in `probe.json` and `control.json`. Subtract each stream's `wall_minus_monotonic_s` from its ping timestamps and use `marks` for the exact window boundaries. In Phase 0 through Lab 05, a probe sent at or after `stop` falls outside the measurement, even if the last ping summary includes it. Lab 07 records both `stop_requested` and the observed process exit (`stop`). The last packets between those marks count toward the stream totals. The displayed `marks_s` values round to milliseconds. Older runs with only these rounded values can differ by one probe at a boundary.

The runner compares the elapsed time from injection or repair to the first sustained reply against the limit before rounding. The JSON field `recovery_s` preserves that interval. The CLI rounds it to milliseconds. A displayed 3.000 s can therefore exceed a three-second limit. Runs through `76fcac2` rounded the reply timestamp before subtracting the start of the interval. Replaying those logs can change the displayed recovery time by one millisecond.

The recovery limits are lab acceptance targets. The router configuration uses 3-second BGP keepalives and a 9-second hold time. A carrier failure allows an immediate link event. The optional Lab 07 pair drops traffic with carrier up and gives both the BGP-only and BFD trials 15 seconds to recover before repair. The runner requires 20 consecutive replies to confirm sustained forwarding. Zero observed loss across both the preceding boundary and the measured interval yields a `null` recovery time. If the outage lasts through the last pre-repair packet, the runner still times the first sustained reply after repair, even when all new packets succeed.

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

The current runner also [tests each restored path](../labs/01-l3-clos/README.md#check-both-paths-after-repair) in all six underlay fault trials. The primary stream continues during this check, so a new run can record more probes in its repair window than this earlier sample. Each set of three tagged VTEP requests must elicit three matching replies. The timing and loss figures still come from the primary stream.

### Where the static tunnel stopped forwarding

[Lab 02](../labs/02-static-vxlan/README.md) ran all three scenarios in sequence at `435763c`, run `l2011001`. The host stream ran from A to B. The control ran from `10.254.0.11` to `10.254.0.12`. Counts show losses over numbered probes. Recovery time starts with the first repair command.

| Scenario | Host loss during fault | VTEP loss during fault | Host loss during repair | Host recovery |
| --- | ---: | ---: | ---: | ---: |
| `flood-entry-down` | 19/19 | 0/79 | 0/20 | 0.241 s |
| `vni-mismatch` | 79/80 | 0/80 | 0/20 | 0.066 s |
| `mtu-too-small` | 82/82 | 0/82 | 2/22 | 0.248 s |

The VTEP stream also lost no probes during repair. These are individual observations on one host. The packet captures cover eight seconds within each fault. The longer probe windows include the commands that change the configuration.

- Without the flood entry, eight ARP requests reached leaf1's access port. Neither uplink carried them to leaf2. Five late host replies missed the one-second deadline.
- Request 21 succeeded 43 ms after injection started, before leaf2 disabled VNI 10010. After the settling period, all 69 numbered probes went unanswered. Leaf2 received 77 requests in VNI 10010 during capture. None reached B's port. The four reverse probes from B left in VNI 10011.
- With the fabric MTU at 1500, leaf1 saw 77 full-size DF requests and 77 matching ICMP errors advertising 1450. [One recorded pair](../tests/fixtures/static-mtu.pcap) shows the request quoted in the error. The two uplinks carried four small exchanges, no oversized packets and no fragments. After restoration, the normal `ping -M do -s 1472` passed five times.

### Why check both uplinks after an MTU change?

In a separate experiment, we sent a 1550-byte IPv4 packet with DF set from one VTEP to the other, pinning it to one uplink. Only the far egress of the chosen spine had an MTU of 1500. We repeated this for both spines from each leaf. In all four trials the sending leaf still reported a cached path MTU of 1500 after the link returned to 1600. Both lookups on that leaf showed the exception. Both cleared after `ip route flush cache` inside its lab namespace.

The normal test restores spine interfaces before leaf interfaces. It checks both uplinks on each leaf and the route on each host before the fault and after cleanup. For leaf1, compare the `metrics` in these two lookups inside the container.

```bash
ip -j route get 10.254.0.12 from 10.254.0.11 oif eth1
ip -j route get 10.254.0.12 from 10.254.0.11 oif eth2
```

## What changed with EVPN bridging?

[Lab 03](../labs/03-evpn-l2/README.md) ran on revision `8cc4dcd`, run `e3034747`. Leaf1 captured A's ARP request for B and the matching reply on its access port. The table counts only those frames. Each of the three captures also paired five full-size echo requests with their replies across the tunnel.

| State on the leaves | Remote Type 2 for B on leaf1 | Access requests / replies | Uplink requests / replies |
| --- | --- | ---: | ---: |
| No SVI, after A and B exchanged frames | MAC only | 1 / 1 | 1 / 1 |
| Each host pinged its local SVI | MAC and MAC/IP | 1 / 1 | 1 / 1 |
| ARP suppression enabled on both VXLAN ports | MAC and MAC/IP | 1 / 1 | 0 / 0 |

The last request received an answer on leaf1. To see what still floods, we ran a separate comparison at `7a78e7c`, run `e3035450`. Both leaves had suppression enabled and knew B's binding. Neither knew `192.168.10.254`. A sent three broadcast ARP requests for that unused address. All three appeared on leaf1's access port, crossed VNI 10010 and reached leaf2's access port. None received an answer. This extra probe runs outside the normal verification sequence.

Removing the [temporary interfaces](adr/0002-vxlan-device.md#why-lab-03-adds-the-svi-temporarily) withdrew the MAC/IP routes. Each fault in run `e3034747` started and ended with the MAC-only routes and normal flooding.

| Scenario | Host loss during fault | Control loss during fault | Host loss during repair | Host recovery |
| --- | ---: | ---: | ---: | ---: |
| `imet-withdraw` | 0/82 | 0/82 | 0/20 | No loss |
| `rt-mismatch` | 38/39 | 0/39 | 0/20 | 0.059 s |
| `vtep-withdraw` | 38/39 | 0/39 | 2/22 | 0.311 s |

- With flooding disabled for VNI 10010 on leaf2, three broadcast requests reached leaf1. Neither uplink carried them. In the same eight-second capture, 77 unicast echo pairs crossed the tunnel. The probe counters span the longer interval between injection and repair.
- Changing leaf1's import RT left B's route valid in the global EVPN table. It disappeared from the VNI and the kernel FDB. Withdrawing the [VTEP loopback](concepts/underlay-overlay.md) made the next hop unreachable on both reflectors. Leaf1 lost the remote routes globally in this case.
- In each outage, one early probe succeeded and all 29 probes after the settling period failed. Both repairs restored traffic. All three control streams also stayed up during repair. Timings describe this run on the tested host.

### Why does Lab 03 capture four seconds?

The first exchange needs one ARP request, one reply and five ping pairs. In run `e31797567202`, the six-second capture on one uplink saved 12 frames while tcpdump counted 14. The verifier rejected the incomplete capture and skipped fault injection. The two missing frames cannot be identified from that file.

In eight follow-up trials with longer independent captures (run `e3041540`), we measured from A's first ARP request. The final ping reply arrived within 0.84 s. B sent a separate unicast ARP request for A at 5.02 to 5.51 s. The current four-second window ends before that exchange on this host.

All three captures must be ready before the ping starts. The ping must finish within the window, and the saved frame counts must match both tcpdump counters with zero drops. The IMET fault uses its own eight-second observation.

We checked 303 saved ARP exchanges from 51 deployments on this host. Each exchange had three capture files and three tcpdump logs. One of 136 six-second exchanges and one of 167 four-second exchanges had incomplete captures. These counts include development runs with different configurations, so they do not predict a failure rate on another host.

The four-second mismatch followed a cleanup experiment in run `e3042641`. On `eth2`, tcpdump reported one frame received and none saved. The other ports showed the ARP exchange and all five ping pairs. Verification failed because the missing frame could not be identified. Three full checks on a fresh deployment (`e3043100`) passed.

The Lab 05 regression at `a1428bc` encountered another incomplete Lab 03 capture in `itc87120c061`. The idle uplink reported two packets received and none saved. The other 84 checks passed, including SVI restoration. The same raw capture failed under the previous `78d3cf0` code. Without changing the verifier, two fresh deployments passed all 641 Lab 03 checks and three fault scenarios. The original failed attempt was retained.

If this happens, inspect the per-port `.log` and `.pcap` files under `verify/<timestamp>/leaf1/arp.*`. Run `make collect` before teardown. A repeat of `make verify` preserves the old files and starts a new ARP exchange. To observe the state before any host traffic, use a fresh deployment.

### Duplicate MAC observation

In a separate disposable deployment at `618f2fd`, run `e3030939`, both hosts used MAC `02:00:00:00:ee:03` with their distinct IP addresses. Each sent 12 broadcast ARP requests for an unused address. The streams started half a second apart and overlapped. Both leaves reported `isDuplicate: true` and `detectionCount: 5` in `show evpn mac vni 10010 json`. The original host MACs were restored before teardown.

This records duplicate detection on the pinned build. It does not test a controlled MAC move or prove traffic was blocked. Normal verification leaves the host MACs unchanged.

## What changed with symmetric IRB?

The [Lab 04 walkthrough](../labs/04-symmetric-irb/README.md) ran on revision `ffe3438`. Case A (`a1797591592`) and case B (`b1797591689`) routed 1,500-byte requests through VNI 50001. Each capture matched the same ICMP identifier and sequence on ingress, inside VXLAN and on egress. The router MACs replaced the host and gateway MACs inside the tunnel, and the inner TTL fell from 64 to 63 to 62. In case C (`c1797591795`), the two host MACs and TTL 64 crossed VNI 10010 unchanged. See the [packet and route examples](concepts/symmetric-irb.md).

| Fault | Lost during fault | Lost after settling | Control loss | Lost during repair | First sustained reply |
| --- | ---: | ---: | ---: | ---: | ---: |
| `l3vni-unbind` | 39/39 | 29/29 | 0/39 | 2/22 | 0.286 s |
| `l3rt-mismatch` | 38/39 | 29/29 | 0/39 | 1/21 | 0.148 s |
| `type5-withdraw` | 38/39 | 29/29 | 0/39 | 3/23 | 0.389 s |

The settled window starts one second after the last injection command finishes. All three controls also stayed up during repair. The last column measures forwarding from the start of repair. The runner checked both leaves' full running configurations against their pre-fault copies. In case B it also compared border1 and ce1. All eight pairs matched.

### When did the route disappear?

In the Type 5 run the withdrawal command started 2.153 seconds into A's probe stream. Ce1 finished removing the network at 2.188 seconds. A received its first ICMP host-unreachable reports from border1 (`10.1.0.0`) at 2.312 seconds and leaf1 (`192.168.10.1`) at 2.520 seconds. The second state poll finished 0.363 seconds after the command ended. By then both leaves had lost the external route and retained the internal host routes.

The poll time includes reading several routers. It bounds when the runner observed the change. The exact route deletion times are unknown. Compare `fault.state.during` and `fault.state.after` in `checks.json` with `first_error_by_source` in `probe.json`. Error arrivals use the probe clock. The estimated send time can differ from the true send time by a millisecond or more.

### What does the second CE filter stop?

In a separate case B deployment (`i4b101621cd` at `200525d`), ce1 first sent three full-size requests from `203.0.113.1` to A. All three returned. Allowing both /24s into border1's VRF still left just `203.0.113.0/24` in leaf1's Type 5 and tenant forwarding tables. Removing the export filter on `advertise ipv4 unicast` put both /24s in both tables. Restoring that filter removed the second route while the inbound policy still allowed both. After restoring the original inbound policy, all 113 checks passed again.

`make test-integration` repeats the [filter comparison](../tests/integration/irb_export.py) between two successful verifications on the second case B deployment. The test reads routing tables during the policy changes. It sends no tenant probes while both filters are open.

| Stage | Prefixes accepted from ce1 | CE prefixes in leaf1's Type 5 and forwarding tables |
| --- | ---: | ---: |
| Initial policy | 1 | 1 |
| Accept both on ingress | 2 | 1 |
| Remove the export filter | 2 | 2 |
| Restore the export filter | 2 | 1 |
| Restore the ingress filter | 1 | 1 |

The test polls until the expected counts hold for two seconds. A path marked for removal can still appear in FRR without a valid flag. That sample cannot establish withdrawal. The test also requires the second route to reach leaf1 within the two-second observation window when both filters are open. A slower result would leave too little evidence that the filter prevented export in the preceding stage. After the last change the entire border configuration must match the initial copy.

### Why capture for eight seconds?

The timer starts before opening the first tap. The last stimulus must finish before eight seconds elapse. In the walkthrough runs above, the longest A-to-B test on four taps took 0.621 seconds. The external test on five taps took up to 3.243 seconds, including the unanswered pings and two VTEP probes. The gateway test on six taps took 3.443 seconds. The remaining time allows for slower tap startup and scheduling. Each check requires complete captures. In the external and gateway tests a pinned VTEP request must also appear on every monitored uplink. ECMP can return the reply on a different port.

In an alternate case B deployment with a 9,000-byte access MTU (`i4b11240672`), all three host requests and replies crossed leaf1's `eth6`. On `eth7`, tcpdump counted one packet received by the filter, zero saved and zero kernel drops. The missing packet could not be identified. The verifier failed `irb.wire.hosts`. If this happens, compare the port's `.log` and `.pcap` under the failed check. Keep that attempt when repeating the verification.

## Does a successful gateway ping prove the gateway is local?

In two extra [Lab 04 case C](../labs/04-symmetric-irb/README.md#case-c--stretch-one-subnet-across-both-leaves) deployments, A moved from leaf1 to leaf2 with its IP, MAC and ARP cache intact. Each deployment gave A an extra port. The two ports were isolated on a host bridge. Only one leaf connected A to VLAN 10 at a time. Before the move, A learned `192.168.10.1` at `02:00:00:00:00:0a` on leaf1.

| Run | Gateway MAC on leaf2 | Replies to A with the cached MAC | Requests and replies through VNI 10010 |
| --- | --- | --- | --- |
| `mvd99f8dafa4` | Same as leaf1 | 3/3 | 0 and 0 |
| `mv244e0fd5fb` | `02:00:00:00:00:0b` | 3/3 | 3 and 3 |

In the second run, leaf2 used the new MAC on both `gw10` and the local VLAN 10 FDB entry. A still sent to the old MAC. Leaf2 encapsulated each request to `10.254.0.11` and leaf1 answered over the tunnel. The inner TTL stayed at 64. After clearing only A's gateway entry, A learned the local MAC in each run and all three new exchanges stayed on the access link.

The captures on leaf2's new access port and both uplinks matched ICMP IDs and sequence numbers. A separate VTEP request left on each uplink in every window. These moves used a temporary topology. The regular case C check resolves the gateway afresh on both hosts.

## Why check both sides of a repair?

In a separate Lab 01 `spine-down` trace, the stream lost 0 of 22 probes during the cut and 11 of 32 after repair started. On leaf1 the two next hops returned before the restored spine had a route to leaf2. The first sustained reply came 1.267 seconds after the first repair command started.

These events came from `ip -ts monitor route nexthop` and `tcpdump -n -i any -tt icmp` on the four lab routers. Times are UTC on the shared host. The probe used ICMP ID 63502.

| Time | Observation |
| --- | --- |
| 17:46:12.992221 | Leaf1 installed the two-member group for `10.254.0.12` again. |
| 17:46:13.064527 to 17:46:14.103703 | Requests 63–73 entered spine2 on eth1. None appeared on its eth2 or at leaf2. |
| 17:46:14.190064 | Spine2 installed `10.254.0.12` via `10.0.0.7` on eth2. |
| 17:46:14.208743 | Request 74 left spine2 on eth2. The reply came back through spine1. |

A second experiment compared `active-uplink-down` and `spine-down` on the same Lab 01 deployment. Both used spine1. The difference was whether spine1 kept its own route to `10.254.0.12/32`. Cutting just the link to leaf1 left that route in place. Cutting both links removed it.

| Observation during spine repair | UTC on the shared host |
| --- | --- |
| Before repair, leaf1's BGP table showed one valid path. Zebra still listed two next hops, one inactive. | 18:23:46.872 to 18:23:46.908 |
| Leaf1 regained carrier on eth1, then Linux installed the two-member group for `10.254.0.12`. | 18:23:46.961320 and 18:23:46.961586 |
| Zebra showed both next hops active. The BGP samples continued to show only the path via spine2. | First sample by 18:23:46.997, last single-path sample by 18:23:48.090 |
| Spine1 installed its route via `10.0.0.5` after receiving requests 63 through 74 with no matching egress. | 18:23:48.155768 |
| Request 75 left spine1. Leaf1 received the reply through spine2. | 18:23:48.239580 and 18:23:48.239603 |

The two-member route check passed 0.142 seconds after repair began. Forwarding recovered at 1.331 seconds. This explains why checking the route alone can miss a forwarding gap. The samples show the order of events. They do not identify the FRR code path responsible for that order.

To repeat the comparison, start `ip -ts monitor route nexthop link` and `tcpdump -n -i any -tt icmp` on leaf1 and both spines before `make fault`. On leaf1, sample `show bgp ipv4 unicast 10.254.0.12/32 json` and `show ip route 10.254.0.12/32 json` with `vtysh`. Compare the active flags and path counts with the packet timestamps in `probe.log`. The active spine, interface and sequence numbers can change.

## What changed with overlapping tenants?

The Lab 05 walkthrough ran both cases at `a1428bc`. Routed run `tcdf630a9fd` passed 64 baseline checks, 16 fault checks and 64 checks on each side of the fault. Stretched run `tc598fac4db` passed 68 checks. Both deployments were removed after collection.

During `tenant-import-withdraw`, tenant A lost all 29 probes sent in the settled outage window. Tenant B replied to all 39 probes sent during injection and the hold. The first ICMP error from A's gateway arrived 0.156 seconds after injection began. The successful route poll ended 0.110 seconds after the injection commands completed. These timestamps mark different observations. Forwarding recovered 0.137 seconds after the first repair command. Both leaves' full running configurations matched their saved copies.

The wire checks match all payload bytes, including the ping timestamp, across both tenants' access ports and the uplinks. They also reject a known host's ARP on another tenant's port or VNI. A successful overlapping-address ping alone does not prove isolation. See the [measured route and capture comparison](concepts/rd-rt-vrf.md).

Separate development runs used access MTUs of 9,000 bytes in the routed case and 1,280 bytes in the stretched case. They changed VRF names, tables, VLANs, VNIs, addresses and access ports. The routed fault also exercised an alternate-RT collision. These Lab 05 probes contain 84-byte IP packets. Those runs verify configuration propagation and isolation, not jumbo-packet forwarding.

## When does Lab 07 require a new deployment?

A successful ping can coexist with an unfinished cleanup. Before starting another fault, the [Lab 07 runner](../scripts/lab.py) checks the previous attempt's restoration evidence. If it reports `unconfirmed cleanup`, collect the evidence, bring the run down and choose a new `RUN_ID`.

Two experiments on the tested host show how to interpret the cleanup result.

| Run and commit | Interruption | Observed outcome |
| --- | --- | --- |
| `f734b1d9d48d` at `192b0e4` | Sent SIGTERM during a MAC move and SIGHUP during BFD detection | Both CLI processes exited with status 130. Each restored all six router configurations and passed 127 post-checks. The BFD trial removed its traffic control rules. Both timing results stayed incomplete. |
| `f7493f19b52d` at `1c822d5` | Simulated a lost success response after the second real `clsact` install | The runner removed the confirmed install on leaf1 `eth1`. It left the unconfirmed one on `eth2` untouched. The MTU change never ran. All 127 post-checks passed, but `fault.tc.cleanup` failed and the CLI refused the next fault. |

In a third run, `f783d59e581a` at `1c822d5`, the [MAC move](../labs/07-failure-convergence/README.md#move-f-from-leaf2-to-border1), VNI mismatch, MTU reduction and Type 5 withdrawal passed with changed ports, VLAN 123, VNI 12345, an external /32 and a 1,280-byte access MTU. The oversized request reached the spine as a 1,330-byte IPv4 packet. The spine's ICMP error advertised 1,280 bytes. Subsequent errors at A's access port advertised 1,230 bytes, leaving 50 bytes for encapsulation. All 38 small control probes returned while the MTU was reduced. These separate experiments stay outside the [repeated measurements](../labs/07-failure-convergence/measurements.md).

## How does a Service reach the CE?

[Lab 08](../labs/08-kubernetes-cilium/README.md) ran with kind 0.32.0, Kubernetes and kubectl 1.36.1, Helm 3.19.0, Cilium 1.20.6 and Cilium CLI 0.18.6. The runner checks the downloaded Helm chart against [its SHA-256 digest](../versions.env). kind runs without its default CNI and kube-proxy. Cilium uses native IPv4 routing, Kubernetes Pod allocation and kube-proxy replacement.

The 11 Containerlab nodes and three kind nodes used about 3.2 GiB in one `docker stats --no-stream` sample during the experiment. That observation excludes the host, image pulls and tools outside the containers. Leave room for startup and peak demand.

In [the recorded withdrawal](../tests/fixtures/README.md#kubernetes), the external client reached worker 2 after the Local move. Removing the last ready Pod withdrew the VIP from both the border and the CE. All 11 connection attempts in the zero-backend window failed. Two more failed after repair began, before three consecutive successful requests. The same Service UID and VIP survived every stage. The first Cluster capture entered leaf2 and reached worker 1. Both worker peers retained the same UPDATE counts across the Cluster move.

The request and reply can take different spines. In a separate uplink trial on that deployment the request crossed spine2 and the reply crossed spine1. With leaf1's uplink to spine2 down, both directions crossed spine1. Each probe opens a new TCP connection. This experiment tests new connections during convergence. It cannot establish whether a long-lived connection would survive.

The worker fault pauses userspace in the kind container. The namespace, kernel and attached interfaces remain present. The separate administrative session fault leaves the worker running. The [packet walkthrough](concepts/kubernetes-integration.md) explains the worker return routes and the per-tenant filters.

## Can the API survive a back-end outage?

In [Lab 09](../labs/09-ai-datacenter-fabric/README.md), the router lost its connected route to `10.9.0.2/31` while its port to B was down. In the [recorded outage](../tests/fixtures/README.md#lab-09-back-end-outage), the router returned ICMP network unreachable to A. Requests 4 through 6 never arrived at B. Reply 7 arrived 0.593 seconds after the repair command started. Replies 8 and 9 completed the required streak. The two HTTP services and the management path answered all nine probes each.

Both HTTP exchanges traversed leaf1 eth1 on that run. Check the listening banner, packet counters and kernel drops before interpreting an empty capture on eth2. An earlier run failed because tcpdump reported 92 packets received and only 90 captured on one uplink, even though all tracked probes behaved as expected. The runner keeps all ten taps open through the final 500 ms probe window and requires every packet count to agree.

All four paths share the same host. The [hardware discussion](concepts/ai-fabric.md#what-requires-hardware) covers the limits of this experiment.

## Find the raw results

Each run has its own `artifacts/<lab>/<run-id>/` directory outside Git.

| File or directory | What to inspect |
| --- | --- |
| `run.json`, `manifest.json`, `topology.clab.yml` | Lifecycle history, input hashes, node addresses, links and the deployed configuration |
| `preflight.json`, `deploy.log`, `destroy.log` | Privileges, versions, image IDs and Containerlab diagnostics |
| `results.json` | Baseline and per-fault events with each expected result, observation, decision and evidence path |
| `verify/<timestamp>/` | FRR and kernel output, pings and captures. In Lab 03, compare `leaf1/arp.first-exchange/`, `leaf1/arp.svi-exchange/` and `leaf1/arp.suppressed-exchange/`. |
| `cold-imet.json` | Lab 03 integration checks both leaves before the first tenant packet. |
| `join.json` | The separate third-VTEP test records VNI membership and points to the checks for each phase. |
| `export-filter/` | Case B's second integration deployment saves the four policy edits and five snapshots of the CE routes, Type 5 paths, tenant routes and border configuration. |
| `foreign-import/` | The second routed Lab 05 deployment saves both leaf configurations and every imported /32 path before, during and after the extra import on leaf1. |
| `fdb/` | Lab 02's second integration deployment records the FDB on both leaves before the first host ping and after verification. |
| `origin/` | On the second Phase 0 integration deployment, the two reflectors and leaf2 before traffic, after MAC learning, after withdrawal and after relearning |
| `host-veths.json` | Host veth interface indexes before and after each integration deployment. A new link can also come from an unrelated concurrent workload. |
| `faults/<scenario>/<attempt>/` | Probe logs, loss and recovery windows, uplink traces, injection and repair commands |
| `faults/<scenario>/<attempt>/fault.state.<phase>/` | Labs 03 through 05 save the raw command output and compare `observed.json` with `expected.json` before, during and after the change. |
| `faults/<scenario>/<attempt>/contract.json` | Lab 07 records both flows, reply deadlines, recovery bounds and poll budgets before the change. |
| `faults/<scenario>/<attempt>/fault.<flow>.baseline.timeout/commands.json` | If the probe or control cannot establish 20 consecutive replies, Lab 07 skips injection and records the three VTEPs' neighbors, routes, FDB and Type 2 and 5 tables. The reads share a ten-second budget. They show the state after the timeout, before verification can refresh it. |
| `faults/<scenario>/<attempt>/wire/` | Lab 07 captures 14 lab interfaces. Match frame numbers in `probe.paths.json` and `control.paths.json` to the request and reply pcaps. |
| `faults/<scenario>/<attempt>/fault.detect.*.json` | Each applicable Lab 07 timer records every poll and the command evidence for that poll. |
| `faults/<scenario>/<attempt>/fault.state.<phase>/<poll>/` | Lab 07 retains the scenario-specific FRR and kernel replies, expected and observed views. Compare the six router configurations in `fault.config.before/` and `fault.config.restored/`. |
| `faults/tenant-import-withdraw/<attempt>/fault.config.*/` | Lab 05 retains both leaves' running configurations before the first numbered probe and after rollback. |
| `verify/<timestamp>/<node>/irb.wire.*/` | Lab 04 saves a pcap, a tcpdump log and decoded frames per interface. Match ICMP identifier, sequence, direction and payload length before comparing the inner MACs, TTL and VNI. |
| `verify/<timestamp>/<node>/tenants.gateway-arp/` | Lab 05 captures ARP and gateway echo pairs on four access ports. |
| `verify/<timestamp>/<node>/tenants.wire.isolation/` | The Lab 05 traffic window covers both uplinks on leaf1 and both tenants' access ports on both leaves. Compare the full ICMP payload with the ingress frame for that sequence. |
| `collect/<timestamp>/` | Version and configuration metadata, command index with exit codes and per-node snapshots |

## Why are there two sets of packet counters?

The [pcap runners](../scripts/tcpdump.py) ask tcpdump for counters before sending the first probe. Read the second line of each tap's log. If the filter has already received more packets than tcpdump captured, the runner reopens that tap once. A second mismatch or a reported drop prevents the measurement from starting. Older logs have only the final counters.

[Fixed windows](../scripts/verify_capture.py) append the original startup log to the new log with a `startup:` prefix. [Continuous captures](../scripts/convergence_capture.py) in Labs 06, 07 and 09 save the initial files as `.log.startup` and `.pcap.startup`.

Once the experiment starts, the runner keeps every tap open through the measurement. The final captured and received counts must both equal the number of complete frames in the pcap, with zero drops. A mismatch invalidates the run even if every probe behaved as expected.

A failed attempt stays in the history. Check the last event for the current result and the earlier events for a failed baseline or recovery. If a fault leaves the fabric degraded, save `make collect`, tear the run down and deploy a fresh ID.

## Experimental multihoming

[Lab 06](../labs/06-evpn-multihoming/README.md) adds an 802.3ad bond, three
VTEPs and one Ethernet segment. The inventory defaults to `native`.
All five routers use [FRR 10.7.1 with local changes to Zebra and bgpd](../images/frr-mh/README.md).
The regular FRR image remains the default in other labs and in assisted mode.

Run `make build-images LAB=06-evpn-multihoming` before the live test.
Preflight checks for bonding, VLAN filtering, ingress qdiscs, flower
and gact. The native build also uses `cls_fw`, `act_skbedit` and
`CONFIG_NET_TC_SKB_EXT`. The host kernel must support flower's `l2_miss`
and the [bonding driver's `lacp_strict` option](https://www.kernel.org/doc/html/latest/networking/bonding.html).
The lab sets `min_links 1 lacp_strict on` on the attachment leaves.
Preflight cannot prove `l2_miss` support.
On Ubuntu's `6.8.0-155-generic` the command with `lacp_strict` succeeded and the Netlink readback omitted the option.
See [other kernels](#other-kernels).

For `lacp_strict`, native preflight reads the kernel's answer back.
After every other required check passes, it starts a temporary container from the inspected `FRR_MH_IMAGE` ID.
The container runs with `--network none`, so it gets its own network namespace with only loopback.
It has no lab volumes, no host network and only the `NET_ADMIN` capability.
Its `ip` creates a bond with the lab's settings and reads it back with `ip -j -d`.
The bond stays in the container's namespace, and Docker removes the container on exit.
The check `preflight.bond.lacp_strict` passes only for `min_links 1` and `lacp_strict true`.
A failed command, a timeout or an unreadable reply also fails it.
If `bonding` is not loaded yet, the kernel may load the module on the host.
On the [tested stack](#tested-stack) with `7.0.0-44-generic`, the check read back `min_links 1, lacp_strict true`.
In the [live recheck at `d4a3668`](integration-results.md#native-preflight-recheck), 6.8.0-155 failed it with `min_links 1, lacp_strict absent`.

The probe has 30 s to produce a verdict. A reply after that still counts as a timeout.
Preflight then gives the Docker client up to 10 s more, so `docker run --rm` can finish and remove the container.
A Ctrl-C waits for the same allowance before preflight stops.
If the client exits with an error in that time, or preflight has to kill it, preflight looks up the run's exact `efl.preflight` label and tries to remove each container listed.
That lookup and each removal can take up to 30 s more.
The `observed` text then names each container ID it found, or the label if the lookup failed or found none.
A daemon that is still unavailable, or a create that appears only after the lookup, can leave a probe container behind.

Each probe has its own label.
After a standalone `make preflight`, the label is in the check's `evidence` in `artifacts/$LAB/preflight.json`.
A rejected `make up` saves no report to a run directory, and the label from an earlier standalone run belongs to a different probe.
To list only one probe, replace `TOKEN` with the exact token from that attempt:

```bash
docker ps -a --no-trunc --filter 'label=efl.preflight=TOKEN'
```

Standalone `make preflight` warns and skips the probe while the native image is missing.
`make up` requires the image and the check before it creates a run directory.
Build the image and run preflight again.
A rebuild does not help a kernel that drops the option.
The probe tests one bond without members, so it says nothing about carrier during member repair.
`make verify` checks the installed flags, filters, bond settings and packets.

| Mode on this host | Who installs the forwarding state? | Evidence |
| --- | --- | --- |
| Default `native` | The lab's Zebra programs the remote MAC, bond flood flags and peer filters from EVPN events. | [Native trials](../labs/06-evpn-multihoming/measurements.md) |
| Optional `linux-assist` | The regular Zebra creates the group. A polling helper binds the MAC and copies the DF result. A static filter drops all traffic from the peer in the VNI. | [Earlier assisted trials](../labs/06-evpn-multihoming/assisted-measurements.md) |
| Stock FRR without assistance | Linux rejected the dynamic group binding. The bond flooded on both leaves and peer copies returned to the sender. | [Unmodified baseline](../tests/fixtures/README.md#unassisted-multihoming) |

The [concept guide](concepts/multihoming.md) follows the Type 1 per-ES
withdrawal while the per-EVI and Type 2 routes remain. Limit the native
experiment to one ES, one VNI, two IPv4 peers and one access bond per
attachment leaf. The bridge and filter updates take separate kernel
requests. A rejected write or daemon restart may require a fresh deployment.

`make collect` saves LACP state, EVPN ES views, FDB entries, nexthop groups,
bridge flags, filters and logs. In native mode, check each leaf's
`zebra-dplane.txt` for EVPN MAC and bridge-port errors. Use `work-queues.txt`
to check [queue holds](../images/frr-mh/README.md#how-quickly-the-peer-learns-of-a-df-change).
Compare router image IDs in `collect/<timestamp>/metadata.json` with
`preflight.json`. Both builds print the same version. Each fault retains ten packet captures,
two continuous ping logs, the state polls and all five routers' before
and restored configurations.
