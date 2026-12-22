# Integration results

In [Lab 08](../labs/08-kubernetes-cilium/README.md), the external client lost access to the Service when the last ready backend disappeared. In [Lab 09](../labs/09-ai-datacenter-fabric/README.md), both tenant APIs and the management path stayed reachable when the back-end link to host B went down. These Lab 08 and Lab 09 measurements came from [one Linux host](compatibility.md#tested-stack).

## Repeat the checks

Starting from an empty Ubuntu VM? Follow the [installation and first deployment](clean-host.md) before running the suite. The [VM runs](#ubuntu-vm-runs) below are separate from the earlier measurements on the original host.

After [preparing the host](../README.md#prepare-the-host), run the following from the repository root. Keep other Docker deployments idle until teardown finishes. Both integration options are needed to reproduce the full batch.

```bash
make test-static
make build-images LAB=06-evpn-multihoming
EFL_BFD=1 EFL_KUBERNETES=1 make test-integration
```

Each integration item compares the host veths before and after its deployments. After a reboot, the [kernel comparison](#kernel-comparison) guest had no veth module loaded. iproute2 6.1 then printed one empty object per link for `ip -j link show type veth`, and the check refused to start because those entries had no interface index. This happened on all three kernels. After a cold boot, load the module before running a selected item directly with pytest. On 7.0.0-44-generic, the Phase 0 item then passed in `it0446806e8a` and `itbc416d2adb`.

```bash
sudo modprobe veth
EFL_INTEGRATION=1 .venv/bin/python -m pytest -q -s tests/integration/test_labs.py -k 00-compatibility
```

To replay the [Service experiments](../tests/fixtures/README.md#kubernetes) and [back-end cut](../tests/fixtures/README.md#lab-09-back-end-outage) offline, install the Python dependencies and run the following command. The repository includes the two recordings marked **fixture** below. The other IDs identify measurements from the test host. A new deployment generates a new ID.

```bash
.venv/bin/python -m pytest -q tests/unit/test_kube_recordings.py tests/unit/test_ai_recordings.py
```

## Ubuntu VM runs

[Guests A through D](clean-host.md) ran Ubuntu 24.04.5 with Linux `7.0.0-44-generic`, Python 3.12.3, Docker Engine 29.9.2 and Containerlab 0.78.0. All four VMs shared one physical machine and kernel release. Guest E compared [three kernels](#kernel-comparison) on the same machine. GitHub Actions runs the offline checks separately.

| Guest | Revision | Command | Items | Deployments | Faults | Checks |
| --- | --- | --- | --- | ---: | ---: | ---: |
| A | runtime of `8b0ec75` | `EFL_BFD=1 EFL_KUBERNETES=1 make test-integration` | 16 passed, 3 failed | 30 | | |
| B | runtime of `8b0ec75` | `make test-integration` | 11 passed, 6 failed, 1 skipped | 26 | | |
| B | `4d8bb84` | `make test-integration` | 17 passed, 1 skipped | 30 | 54 | 14,393 |
| C | `ba43da9` | `EFL_BFD=1 EFL_KUBERNETES=1 make test-integration` | 19 passed | 33 | 69 | 19,182 |
| D | `ffd3d4a` | `EFL_BFD=1 EFL_KUBERNETES=1 make test-integration` | 19 passed | 33 | 69 | 19,182 |

In both B batches the skipped item was Lab 08, which runs only with `EFL_KUBERNETES=1`. B had no Kubernetes tools for its second batch. Without `EFL_BFD=1` the suite also leaves out the BFD variant of Lab 07, so B collected 18 items. C and D each collected 19.

Each check total includes the 29 checks from the third-VTEP experiment. Every deployment in the three passing batches ended down with no added or removed host veths and no leftover containers. A second pass replayed the saved evidence and checked the inputs and cleanup.

The passing batches on B and C each included nine native Lab 06 trials. The runner chose control address `192.168.10.25` on B and `192.168.10.24` on C. The caveats on transitions in the [Lab 06](../labs/06-evpn-multihoming/measurements.md) and [Lab 07](../labs/07-failure-convergence/measurements.md) measurements still apply.

The only runtime change from `ba43da9` to `4d8bb84` is the order of Lab 07 capture copies during replay. No full live run used `4d8bb84`. At that revision, replay rechecked all 27 Lab 07 fault attempts from B and all 37 from C against the unmodified original evidence. Each convergence report matched the original report from the same batch. The offline tests at `4d8bb84` passed 4,546 tests on each of Python 3.11, 3.12 and 3.13.

### Verifier regression

Guest D ran the full suite at [`ffd3d4a`](https://github.com/restack/evpn-fabric-lab/commit/ffd3d4ad72c052fbd65407ed8ca8aac5fa8dfaa4). We replayed the three cases below offline. The verifiers at [`feb5940`](https://github.com/restack/evpn-fabric-lab/commit/feb59403733393fae81f1e3ab1bb5494822b26eb) and `ffd3d4a` both accepted the original evidence. Only `feb5940` accepted the altered copies. The table counts live checks only.

- **Lab 01.** In `it6f14998389`, all 21 probes during the active uplink cut received replies. During repair, 12 of 98 probes were lost. Sustained replies resumed after 1.324 s. One send time was estimated. Delaying the recorded probes and repair by 5 s from injection onward preserved all 21 replies. The [probe check](../scripts/fault_probe.py) rejected the gap in coverage.
- **Lab 04.** Across eight capture windows, each of the 22 [pinned requests](../scripts/verify_irb_wire.py) appeared once on its intended uplink. Eleven replies used the other uplink. In `it47dd4cf331`, the request left `leaf1` on `eth2` and the reply returned on `eth1`. Substituting that reply for the request on `eth2` caused the check to fail.
- **Lab 06.** The [strict native report](../labs/06-evpn-multihoming/README.md#repeat-the-trials) counted all nine trials. In `it566efba5c7` and the other two fault runs, the final post check and the router snapshot shared the same second. The timestamps cannot show their order within that second. We moved the snapshot time one second earlier in each run, one run at a time. Each time, the report excluded just that run's three trials and marked the batch incomplete.

Lab 07 uses the same uplink check as Lab 04. All 312 requests appeared on the intended uplinks across 156 capture windows. The [convergence report](../labs/07-failure-convergence/README.md) replayed all 27 core trials and ten silent-link trials (five per BFD setting) without exclusions.

### First attempts

The first batches on A and B remain failed. These issues came up in the walkthroughs and those batches.

- **Lab 01.** A type-filtered link dump on a fresh boot could hide interface details. The [cold boot and negative control](clean-host.md#one-uplink-cut) cover the cases with no tunnel and with an unexpected tunnel.
- **Lab 05.** In `ita582d816df` on B, leaf2 asked for B's address 289.460 ms before B pinged its gateway. B learned the gateway MAC before the test and skipped its broadcast. Repeating the exchange on two tenant interfaces reproduced the failure. [Clearing the same gateway entry just before each ping](../scripts/verify_tenants.py) restored one broadcast and one local reply in four controlled trials.
- **Lab 06.** In three attempts on each of A and B, the two fixed sources shared one request path. The runner stopped before cutting a link. It now [chooses the control address from member captures](../labs/06-evpn-multihoming/README.md#choose-the-control-address) and checks both directions again under timed traffic.
- **Lab 07 limit.** The nine live scenarios in `it4e9acdff30` on B passed but replay rejected the 20 s limit recorded as `19.999999999999773`. At `ba43da9` the [poller](../scripts/convergence_state.py) saves the configured limit directly. Both the live deadline and the exact replay comparison still apply.
- **Lab 07 tie.** In `it015c02f95e` on B, two copies of the sequence 32 reply on distinct taps shared one microsecond capture stamp. Leaf enumeration placed them in reverse path order. At `4d8bb84` [path ordering](../scripts/convergence_paths.py) breaks such exact ties by path step. The other checks and the order of copies with different stamps are unchanged. Replaying the raw evidence at `4d8bb84` passed that trace.

### Kernel comparison

Guest E ran only the Phase 0 and Lab 06 items at `24b0fbd`, once per kernel, plus the separate veth test above. It built the images once (host `d6952d385658`, FRR `3be61a436b06`, Lab 06 FRR `5e03a1da452b`). Each kernel booted a separate copy of that disk. See [other kernels](compatibility.md#other-kernels) for the packages, results and probes.

| Kernel | Phase 0 item | Lab 06 items | Deployments | Faults | Checks run |
| --- | --- | --- | ---: | ---: | ---: |
| `7.0.0-44-generic` | Passed | 3 passed | 8 | 13 | 3,052 |
| `6.8.0-155-generic` | Passed | 3 failed at the first verification | 5 | 4 | 745, 6 failed |
| `6.12.117+deb13-amd64` | Passed | 3 failed at preflight | 2 | 4 | 484 |

The last three columns count the integration deployments only. The table excludes the cold Phase 0 deployments and the historical stock controls. Every deployment ended down. Each of the 15 integration deployments saved a host veth snapshot before and after. All 30 snapshots of `ip -j link show type veth` were empty lists, so the comparison found no veth added or removed.

The strict native report was complete on 7.0.0-44-generic and counted all nine attempts. On 6.8.0-155-generic it was incomplete because no fault ran. The 6.12 build had no Lab 06 run to report. A second pass on the host replayed the saved 7.0.0-44 and 6.8.0-155 evidence. Both strict reports matched the guest's reports byte for byte.

| Kernel | Cold Phase 0 | Phase 0 item | Lab 06 native | Stock control |
| --- | --- | --- | --- | --- |
| `7.0.0-44-generic` | `p01797859239` | `it1f061b5e23`, `it754b44f86f` | `it124a568268`, `itdb00d6bc77` and `itf521e7f009` with faults; `itc9b9feb184`, `itc9d87463b1` and `iteb5687efe2` for peer frames | `sc87cce526ee` |
| `6.8.0-155-generic` | `p01797860254` | `it2bbb3316ea`, `it814cdbcbaf` | `ita72ba806b7`, `itd003873073`, `it7f01eeea10` | `scd267c4a6e8` |
| `6.12.117+deb13-amd64` | `p01797860845` | `it02af053c3c`, `it970ba5f267` | `it63811a7fd7`, `it334b15b319` and `it12d05ddf38` stopped before deployment | `sc3325b88dd1` |

In a separate copy of the disk, `make build-images LAB=06-evpn-multihoming` rebuilt the images and changed all three local image IDs. The regular images kept their platform manifests and configurations. The Lab 06 image got a different configuration digest. None of the runs above used that rebuild.

### Native preflight recheck

A separate guest series on the same physical machine reran the Lab 06 preflight at `d4a3668`. Each of the three kernels booted its own overlay of one prepared guest disk. The images were exported from the host instead of rebuilt, so their IDs differ from guest E's (host `72b8eecde733`, FRR `9da685a1a8e4`, Lab 06 FRR `a9439279c2fd`). Only Lab 06 ran.

| Kernel | `make preflight` | `make up` | Lab 06 items |
| --- | --- | --- | --- |
| `7.0.0-44-generic` | Passed, `min_links 1, lacp_strict true` | Through the integration items | 3 passed |
| `6.8.0-155-generic` | Failed, `min_links 1, lacp_strict absent` | Refused, no run directory | Not run |
| `6.12.117+deb13-amd64` | Failed on `CONFIG_NET_TC_SKB_EXT`, no probe | Refused, no run directory | Not run |

Neither refused `make up` created a run directory or deployed a topology. On 7.0.0-44, `it0caeb1baf9`, `it0d8ed48e60` and `it385fa53351` ran three fault attempts each. `it6d0548c49b`, `it6e1c35d23c` and `ita5d19e8281` were clean redeployments. All six run preflights passed the check. The strict native report was complete and counted all nine attempts. Afterwards the guest had no containers, veths or extra network namespaces.

In 12 extra runs on 7.0.0-44, a test driver shortened the deadline to 0.04 to 0.08 s. Each reported a timeout, and Docker still removed the probe container. In 22 `make preflight` or `make up` runs interrupted with SIGINT, 6 of them twice, no probe container or run directory remained. Lab 06 faults still have not run on 6.8.0-155. Untested are a daemon that stays unavailable past the extra 10 s, SIGTERM or SIGKILL of the CLI, and timeouts or interrupts on the other two kernels.

### Mixed-AS EVPN recheck

A new Ubuntu 24.04 guest on `7.0.0-44-generic` rechecked the [mixed-AS EVPN sessions](adr/0001-bgp-peering.md#recheck-an-frr-upgrade) without changing FRR. It used the stock `frr:10.7.1-1` and `host:0.15-1` images exported from the host (FRR `9da685a1a8e4`, host `72b8eecde733`), with no Lab 06 image. The veth module was already loaded, and the guest had no veths before the first run.

At `fc817cf`, the Phase 0 walkthrough deployment `p01797888645` passed 39 of 39 baseline checks. Then `show bgp neighbors <peer> json` on all four routers recorded the eight EVPN session ends. Each had `remoteAs` and `localAs` 65530 and `nbrInternalLink: true` with no `nbrExternalLink` key. Route detail marked every received EVPN path `peer.type: "external"`.

At `72d2eb9`, the guest ran the two commands from the ADR. The four-item command ran twice with no change between attempts.

| Command | Result | Run IDs |
| --- | --- | --- |
| Four items, first attempt | Exit 1. Three items passed. Lab 03 stopped at its first verification with 84 of 86 checks passed. | Lab 03 `itf7f8c1e7d9` |
| Four items, repeat | Exit 0. All four items passed. | Phase 0 `itb642907cf4`, `it6092a453cd`. Lab 03 `it91f621438a`, `it3189a7ee90`. Lab 04 external `itbe1f617aba`, `it76e0d90b68`. Lab 04 stretched `it144783faaf`, `it5685ab5b99`. |
| `test_imet_join.py` | Exit 0. The before, joined and left phases passed 8, 12 and 9 checks. | `j3d022c0743d` |

In the first attempt, tcpdump on leaf1's `eth3` printed a fragment of its startup line where the verifier expected the packet counters. The verifier treated the capture as not listening and sent no ping. `arp.suppressed-exchange` and `svi.arp-suppressed` failed, and the Lab 03 faults did not run. The reflected Type 2 and Type 3 checks in that deployment passed. The cause of the fragment is unknown.

In the repeat and the IMET run, every reflected Type 2 and Type 3 path had empty `aspath.segments`, the original VTEP as next hop and the source leaf as originator. Each path had its reflector as cluster and local preference 175. Phase 0 `overlay-peer-down` and Lab 03 `vtep-withdraw` passed. In Lab 04 external, the Type 5 route for `203.0.113.0/24` kept the CE AS path `65201` through both reflectors. After the repeat and after the IMET run, the guest had no containers, veths or extra network namespaces.

## Lab 08

Each run moved the only ready backend from worker 1 to worker 2 without replacing the Service.

- With `externalTrafficPolicy: Local`, the advertising leaf followed the backend. In the combined run, one of 12 new connections failed during this move. Neither of the other runs lost a sampled request during the Local move.
- With `externalTrafficPolicy: Cluster`, both peers kept advertising throughout the move. Their connection, disconnection and received UPDATE counters stayed constant. All sampled requests during the Cluster move succeeded.

Three different changes withdrew the VIP. Scaling to zero removed the endpoint. Shutting down the FRR session left the backend running. Pausing worker 1 suspended its processes while the kernel and interfaces stayed up. The external client still reached the border in all three cases.

Each cell shows failed requests divided by all requests started during the change, including time spent running the command.

| Run | No backend | Session down | Worker paused |
| --- | ---: | ---: | ---: |
| **Fixture** `ita86f7c3a1b` | 11/11 | 9/9 | 11/11 |
| Combined `it53166c83ce` | 10/10 | 10/10 | 11/11 |
| Alternate `it2842d6c9a8` | 10/10 | 10/10 | 11/11 |

The separate [packet check](concepts/kubernetes-integration.md) tests the settled path. No sampled request failed when the leaf rejected the worker's PodCIDR or when the active uplink went down.

| Run | Backend restored (s) | Session restored (s) | Worker resumed (s) |
| --- | ---: | ---: | ---: |
| **Fixture** `ita86f7c3a1b` | 2.870 | 1.189 | 7.655 |
| Combined `it53166c83ce` | 1.654 | 2.677 | 7.077 |
| Alternate `it2842d6c9a8` | 1.342 | 2.502 | 7.412 |

Times start at the repair command and end at the first response in a streak of three correct responses. All three must finish within 45 seconds. Each request opens a new connection. The client starts requests at least 500 ms apart and waits up to two seconds per request. The measurements include Docker overhead. These samples cannot detect every short outage or show whether an existing connection survives.

The alternate inventory used VIP `10.219.11.99`, port `18080`, ASN `4200000011` and worker interface `fabric8`. It also changed the Pod, Service, interconnect and client networks. The measured request used spine1 before the cut and spine2 during it.

## Lab 09

Each round sent two tenant HTTP requests, one management echo and one back-end echo. In every run only back-end sequences 4 through 6 were lost. Both APIs returned the expected server identity and path nine times each. All nine management echoes returned. The router lost the connected route to host B and recovered it on repair.

| Run | First back-end reply after repair (s) |
| --- | ---: |
| **Fixture** `ai6241524928` | 0.593 |
| Standalone `it0c2e5d65ee` | 0.590 |
| Combined `it6947525591` | 0.588 |
| Alternate retry `sigf411bf5f` | 0.586 |

The timer starts at the repair command and ends at reply 7. Replies 8 and 9 confirm recovery. Rounds start roughly 600 ms apart with a 500 ms reply deadline. The measured interval includes the wait for the next probe.

The alternate run used HTTP port `9088`, VRF tables `3001` and `3002` and different interfaces and subnets. The runner restored the link after an intentional hangup. Only the complete retry appears here.

These paths share one kernel. See [what requires hardware](concepts/ai-fabric.md#what-requires-hardware) before applying the results to a GPU cluster.

## Native multihoming run

At `fb137d5`, the full command above passed 19 integration items on 33 fresh deployments. The totals include the 29 checks from the separate third-VTEP experiment. All deployments ended down with no added host veths. A second pass replayed the saved evidence and checked the inputs and cleanup.

| Scope | Deployments | Faults | Checks |
| --- | ---: | ---: | ---: |
| Phase 0 through Lab 05 | 19 | 17 | 3,620 |
| Lab 06 | 6 | 9 | 2,559 |
| Lab 07 | 4 | 37 | 10,776 |
| Lab 08 | 2 | 5 | 1,867 |
| Lab 09 | 2 | 1 | 351 |
| Total | 33 | 69 | 19,173 |

The [native Lab 06 measurements](../labs/06-evpn-multihoming/measurements.md) cover three deployments with faults and three clean redeployments for the peer traffic tests. Their nine fault attempts use the same recovery rule as the 37 [Lab 07 trials](../labs/07-failure-convergence/measurements.md). Each report counts only its own fabric.

Two of 19 integration items failed during the earlier full run at `4463325`. Lab 08 saw an empty EndpointSlice with `endpoints: null` in `it58249dd142`. The verifier now validates the Service owner and accepts the empty response. Lab 09 captured a complete HTTP reply in two TCP segments of 17 and 48 bytes in `itfe17bbe33e`. The verifier now checks the contiguous bytes on each hop and times the final segment. The response deadline and path checks stayed in place. Replaying the original samples reproduced both cases. Fresh runs of Labs 08 and 09 passed 2,218 checks at `f1d3ef6`.

The next full run at `aa9d1f2` caught an extra unicast ARP exchange in Lab 05 after restoring the import policy in `it33d85a4081`. Host D's request preceded its broadcast by 944.851 ms. The [gateway check](../scripts/verify_tenants.py) now clears all four hosts' gateway entries before opening the captures. It still requires exactly one broadcast request and one matching reply per port. Four new Lab 05 deployments passed 540 checks. The nine Lab 06 trials at `aa9d1f2` passed with a peak recovery of 2.754915 s. They remain separate from the table above.

The new full run used `it2745fe519f` and `itf8b89aac76` for Lab 08 and `it171b90a1c9` and `ita993ea516b` for Lab 09. The earlier samples in the tables above retain their original run IDs and timings.

## Combined run

This table records the earlier suite with assisted multihoming. For the
current six Lab 06 deployments and their checks, see the
[native measurements](../labs/06-evpn-multihoming/measurements.md).

At `7a566e0` all 17 integration items passed. The table counts each deployment once, including the separate third-VTEP experiment. It excludes walkthroughs, alternate inventories and interrupted trials.

| Scope | Deployments | Faults | Checks |
| --- | ---: | ---: | ---: |
| Phase 0 through Lab 05 | 19 | 17 | 3,620 |
| Lab 06 | 2 | 3 | 853 |
| Lab 07 | 4 | 37 | 10,776 |
| Lab 08 | 2 | 5 | 1,867 |
| Lab 09 | 2 | 1 | 351 |
| Total | 29 | 63 | 17,467 |

All deployments reached the `down` state. The teardown checks found no added host veths. Lab 06 used [experimental Linux assistance](../labs/06-evpn-multihoming/assisted-measurements.md). Lab 07 completed nine scenarios on each of three fabrics and five pairs of carrier-up cuts on a fourth. The median time to sustained replies after a silent cut was 8.131 seconds with the BGP timers and 1.129 seconds with BFD.

The first batch at `a700868` passed 11 of 17 items. Four Lab 02 requests received replies only after repair began. Lab 08 saw one second of rounding in the reported FRR session start. Two [incomplete captures](compatibility.md#why-are-there-two-sets-of-packet-counters) in Labs 06 and 07 still fail replay.

In two more Lab 07 attempts a reply went to the wrong VTEP during VNI repair. The [negative fixture](../tests/fixtures/README.md#lab-07-reply-on-the-wrong-path) preserves one such reply. After the runner began [waiting for both MAC entries](concepts/convergence.md#why-wait-for-both-mac-entries-on-vni-repair), none of the 267 probe sequences in three new attempts crossed the border.

## Lab 03 EVE-NG hybrid run

Run `e71797915111` demonstrates the first experiment in [Lab 03 on EVE-NG](../labs/03-evpn-l2/eve-ng.md). One VPCS on EVE Cloud1 joins VNI 10010 behind leaf2.

| Side | What ran |
| --- | --- |
| Containerlab | Ubuntu 24.04 VM, Linux 7.0.0-44-generic, Containerlab 0.78.0, revision `4cbbec5`, the pinned images |
| EVE-NG | A second VM installed from the official 7.4.0-2 ISO with a matching checksum. The licence summary read `unlicensed` with 2 admin accounts, which matches the Freemium description in Cookbook 7.4. Linux 7.1.1-eve-ksm+, VPCS 1.3 (0.8.1) from `eve-ng-vpcs` |
| Segment | A QEMU UDP socket pair between `EVE_NIC` on the Containerlab VM and EVE's second NIC `eth1`. Before the node started and after it stopped, `eth1` was the only port of `pnet1`. While the node ran, `pnet1` also held the VPCS-facing lab port. `br-efl`, `pnet1` and both NICs had no IP address |
| EVE lab | One VPCS node with its single port `eth0` on Cloud1 (`pnet1`). Native VLAN 1 inside EVE, untagged on the wire, no smart bridge |

Earlier trials connected a packaged VPCS on a separate Linux VM in place of EVE. Those were stand-ins. Run `e71797915111` was the first with EVE's own VPCS on a real Cloud1 tap.

| Step | Result |
| --- | --- |
| `make preflight`, `render`, `up`, `verify` | Exit 0. 86/86 checks |
| `make eve-attach` | Exit 0. The journal shows one sudo command, the sysctl that turned off IPv6 on the new host port |
| VPCS `ip 192.168.10.31/24`, `show ip`, `ping 192.168.10.11` | MAC `00:50:79:66:68:01`, 5/5 replies |
| `make eve-check EVE_MAC=00:50:79:66:68:01` | PASS, 14/14 checks |
| VPCS stopped, then `make eve-detach` | Exit 0. Post-detach checks 11/11. Leaf1 had no `vx0` entry and no Type 2 route for the VPCS MAC |
| `make verify`, `collect`, `down` | 86/86, exit 0, exit 0. Topology, manifest and input hash unchanged. No containers, veths or namespaces left |

While attached, leaf1's EVPN table grew from 4 to 5 prefixes and from 6 to 8 paths. The new route was `[2]:[0]:[48]:[00:50:79:66:68:01]` under RD `10.255.0.12:10010`, one path through each spine, next hop `10.254.0.12`. Leaf1 gained two FDB rows for that MAC, one on `br0` in VLAN 10 and one on `vx0` with `dst 10.254.0.12`. Leaf2 learned the MAC on `eth4`. Neither leaf changed its Type 3 routes or its flood list, which kept one remote VTEP each. The check's capture saw 10 frames on `eth4`, 10 on leaf2's `eth1` and none on `eth2`. Echoes 1 to 5 were paired in VNI 10010, with no fragments.

`make eve-check` verified the leaves and the hosta-to-VPCS echoes. The VPCS-initiated ping and the EVE side came from the VPCS console and two manual captures in EVE. The capture on the VPCS tap began after the node started. It held 27 frames, with 7 ARP frames, 10 echo requests, 10 replies and no IPv6. The capture on EVE's `eth1` began before the attach. It held the same 27 frames and 5 IPv6 frames. Three of those came from leaf2 `eth4` during pair creation, before binding. Two were router solicitations from the VPCS at node start. None of the five IPv6 frames on EVE's `eth1` used the host port's MAC.

This run has three limits.

- The Containerlab VM had passwordless sudo, so a missing sudo credential stayed untested.
- EVE's management interface was reachable only through local port forwards, and IPv6 was off on every EVE interface.
- The host-bridge layout remains untested. The native EVE Docker experiment has its [own record](#lab-03-native-eve-runs).

Confirmation run `e71797919325` repeated the experiment at `1d17ef3` against the same Cloud1 network. `make verify` passed 86/86 before the attach and after the detach. The VPCS and hosta each got 5 of 5 replies, `make eve-check` passed 14/14 and the detach checks passed with none failed. Leaf2 `eth4` carried 10 echo frames, and its uplinks split them 5 and 5. That run made no EVE-side tap recording, so the tap figures above come only from `e71797915111`.

To repeat it, follow the [guide](../labs/03-evpn-l2/eve-ng.md#add-a-mac-behind-leaf2) and compare your `$run/eve/*.json` summaries and both captures with the figures above. The guide's Python block prints the flood destinations and Type 3 paths for each phase.

To read the recorded frames offline, open `tests/fixtures/eve/vpcs-tap.pcap` with `tcpdump -nn -e -r`. The [replay test](../tests/unit/test_eve_recordings.py) runs the verifier's capture judge on the three recorded leaf2 captures, `eth4`, `eth1` and `eth2`. A separate test in the same file checks that the same ten echo frames appear on the VPCS tap, leaf2 `eth4` and leaf2's uplink. Run it with `.venv/bin/python -m pytest -q tests/unit/test_eve_recordings.py`.

## Lab 03 third VTEP on Containerlab

The separate seven-node control ran on Containerlab in the same Ubuntu VM. At revision `8d46904`, run `j335e79adf1d` deployed the `leaf3` inventory and ran [the third-VTEP test](../tests/integration/test_imet_join.py).

| Phase on leaf3 | Checks | Flood destinations on leaf1 | Broadcasts seen on leaf3 |
| --- | ---: | --- | ---: |
| `vx0` down | 8/8 | `10.254.0.12` | Not tested |
| `vx0` up | 12/12 | `10.254.0.12`, `10.254.0.14` | 3 of 3 |
| `vx0` down | 9/9 | `10.254.0.12` | Not tested |

Repeat it with `EFL_INTEGRATION=1 .venv/bin/python -m pytest -q -s tests/integration/test_imet_join.py`. The test saves `join.json` in its run directory.

## Lab 03 native EVE runs

These runs built the Lab 03 fabric from EVE-NG Docker nodes, as described in [Run the fabric on EVE Docker nodes](../labs/03-evpn-l2/eve-native.md). The manual runs at `4cbbec5` used a scratch helper and EVE's REST API. They found the EVE differences and produced the topology in the ZIP. The packaged trial at `1d17ef3` imported the delivered ZIPs and ran the packaged `restore.py` from the setup TARs with its `--check`, `full` and `linux` modes. Helpers did the unpacking and the checks after each restore. Results from one set do not stand in for the other. Both apply only to the versions below and to EVE's admin pod 0.

| Item | Value |
| --- | --- |
| EVE | 7.4.0-2 Freemium, the same VM as the [hybrid run](#lab-03-eve-ng-hybrid-run), kernel `7.1.1-eve-ksm+`, Docker 29.5.2 with `overlay2` |
| Router image | `evpn-fabric-lab/frr:10.7.1-1`, image ID `sha256:1152027d87c3…`, FRRouting 10.7.1, iproute2 6.15.0 |
| Host image | `evpn-fabric-lab/host:0.15-1-eve-abscmd`, image ID `sha256:ff198bb31d17…`, built on EVE from `evpn-fabric-lab/host:0.15-1` (`sha256:6a796919981e…`) with the same 15 layers |
| Nodes | EVE's unchanged `docker` template, not privileged, `NetworkMode none`, capabilities `NET_ADMIN` and `SYS_ADMIN`, 512 MB, port 0 unconnected, no Cloud or pnet network |

### Manual runs at 4cbbec5

The plans came from `make eve-plan` at revision `4cbbec5`, profiles `base` and `leaf3`. Every node, network, export and import went through EVE's documented REST API, one object at a time. A scratch helper applied the plan with the gates and steps that the walkthrough lists.

The first attempt showed four differences from Containerlab. EVE refused to start the pinned host image with `docker effective argv0 not absolute: sleep`. `sysctl -w` failed with `Read-only file system`. FRR was already running. Every port started at MTU 1500. The corrected flow uses the derived host image, reads the sysctls back, loads `frr.conf` into the running FRR and sets MTU 1600 on the fabric ports.

| Lab | Phase | Result |
| --- | --- | --- |
| Two-node smoke | Fresh | FRR running, VNI 10010 listed on a `vnifilter` VXLAN device, DF 1600-byte ping 3/3 after MTU 1600 |
| Two-node smoke | Stop and start | Container files and FRR's saved config kept, MTU back at 1500 |
| Two-node smoke | Export and import | ZIP with only the `.unl` file. New containers with no FRR config and MTU 1500 |
| `base` | Fresh, full apply | All sessions established. leaf2's Type 3 on leaf1 through both spines, flood list `10.254.0.12`. 8 fabric directions DF 1600-byte 2/2, hosta to hostb DF 1472 5/5 |
| `base` | Stop and start, Linux part only | Same state, DF 1472 5/5. Repeated once with captures: DF 1472 5/5, 8 of 8 fabric directions |
| `base` | Export, import, full apply | New lab UUID, same state, DF 1472 5/5 |
| `leaf3` | Fresh, stop and start, export and import | The same three phases each time, listed below |

During the DF 1472 pings in `base`, leaf1 captured 5 requests and 5 replies on `eth3` as 1514-byte frames. One uplink carried the same 10 in VNI 10010 between `10.254.0.11` and `10.254.0.12` as 1564-byte frames, and the other carried none. Nothing was fragmented. After the import and in the repeated restart, the access capture and the busy uplink each held 14 frames, the 10 echoes and 4 ARP frames. After the pings, leaf1 had hostb's MAC-only Type 2 route through both spines, two MACs in Zebra and no ARP or ND entries.

| leaf3 `vx0` | All-zero `vx0` rows on leaf1 | On leaf2 | leaf3's Type 3 on leaf1 and leaf2 | Type 2 routes on leaf1 |
| --- | --- | --- | --- | --- |
| down | `10.254.0.12` | `10.254.0.11` | absent | hosta's and hostb's only |
| up | `10.254.0.12`, `10.254.0.14` | `10.254.0.11`, `10.254.0.14` | two paths, next hop `10.254.0.14`, local preference 175 | hosta's and hostb's only |
| down | `10.254.0.12` | `10.254.0.11` | absent | hosta's and hostb's only |

While `vx0` was up, `arping` from hosta sent 3 broadcasts and received 3 replies, and leaf3 captured 3 ARP requests in VNI 10010 from `10.254.0.11`. After the last phase, hosta reached hostb 3/3. After restart and after import, 12 of 12 fabric directions passed DF 1600-byte pings and hosta to hostb passed DF 1472 5/5. The [leaf3 replay](../tests/unit/test_eve_leaf3_recordings.py) checks leaf1's recorded state from the reimported phase offline.

These runs have four limits. A scratch helper and EVE's REST API ran each step, so they are not a repository test. Each lab ran on one EVE VM. Leaf1 and leaf2 showed each new state at the first one-second poll, which is an observation and not a measured convergence time. Results from the pinned FRR stay separate from any FRR upgrade.

### Packaged trial at 1d17ef3

On 2026-12-22, the packaged trial imported the exported ZIPs, unpacked the setup TARs and ran the packaged `restore.py` on EVE. See the [original hashes](https://github.com/restack/evpn-fabric-lab/blob/v0.3.0/docs/integration-results.md#packaged-trial-at-1d17ef3) for `1d17ef3`. For a new run, use the [current setup TARs](#eve-verification-for-v031).

The import used the ZIPs from `74a3156`, which are byte-identical to the `1d17ef3` ZIPs. After a cold boot of the EVE VM, a REST API call created a new folder, and `POST /api/import` imported both ZIPs with `UNetLab file imported (80080)`. Each imported `.unl` was byte-identical to its ZIP entry. The first open through the API added the lab UUID and nothing else, and no container or runtime directory existed for either lab. Each `.unl` is byte-identical to the XML that EVE exported in the manual runs. The API listed 6 nodes and 6 bridge networks in `base` and 7 nodes and 8 in `leaf3`, with `eth0` unconnected and no other network type. The web interface import was not exercised.

On EVE, both TARs and ZIPs passed `sha256sum -c`. Both TARs carried the same `restore.py` and a `host/Dockerfile` byte-identical to the one that built the derived host image. Each lab ran after its own cold boot of the EVE VM, with no other lab running. Its nodes started through the API, and the guide's UUID listing printed exactly that lab's UUID, with 6 and then 7 running nodes.

| Lab | Step | Result |
| --- | --- | --- |
| `base` | `--mode linux --check` on the fresh import | Refused with exit 1 because FRR lacked `router bgp 65000`. No node changed |
| `base` | `--mode full --check`, then `--mode full` | Exit 0 in 1.65 s and 4.18 s. `vtysh -C` passed on the 4 routers, every node matched the plan and FRR was saved with one daemon each |
| `base` | `--mode full` again | Refused with exit 1 because spine1 was not freshly started. No node changed |
| `base` | Checks after `full` | All 8 BGP sessions established, with 2 underlay and 2 overlay neighbors on each node. leaf2's Type 3 on leaf1 through both spines with local preference 175. Flood list `10.254.0.12`. Fabric ports at MTU 1600. 8 of 8 fabric directions DF 1600-byte 2/2. hosta to hostb DF 1472 5/5 |
| `base` | Stop and start through the API, then `--mode full --check` | All 6 containers kept with MTU 1500 and no lab addresses. `full` refused with exit 1 because FRR already had `router bgp 65000` |
| `base` | `--mode linux --check`, then `--mode linux` | Exit 0 in 1.49 s and 2.41 s. One FRR daemon of each kind on every router. Same sessions, routes, MTU and pings as after `full` |
| `leaf3` | `--mode full --check`, `--mode full`, then `full` again | Exit 0, exit 0, then refused as not freshly started with no node changed |
| `leaf3` | Guide's `vx0` down step on leaf3 | Exit 0 after each restore |
| `leaf3` | Checks after `full` and again after stop, start and `--mode linux` | All 12 BGP sessions established, with 3 underlay and 3 overlay neighbors on each spine and 2 of each on each leaf. 12 of 12 fabric directions DF 1600-byte 2/2. hosta to hostb DF 1472 5/5. The three `vx0` phases matched the manual table |
| Both | Final stop through the API | Every node stopped and `/api/status` reported 0 Docker nodes |

Each DF 1472 capture on leaf1 held 14 frames on `eth3`, the 10 echoes as 1514-byte frames and 4 ARP frames. `eth1` carried the same 14 in VNI 10010, the echoes as 1564-byte frames, and `eth2` carried none. The inner echo requests had DF set, the outer packets did not, and nothing was fragmented. After the pings in `base`, leaf1 had hosta's local Type 2 route, hostb's MAC-only Type 2 route through both spines, two MACs in Zebra and no ARP or ND entries.

In `leaf3`, the flood list on leaf1 went from `10.254.0.12` to `10.254.0.12` and `10.254.0.14` and back, and leaf2's list changed the same way. Both leaves showed each new state at the first or second half-second poll, logged as 0 or 1 whole seconds. That is an observation, not a time bound. Leaf3's Type 3 route had two paths, one through each spine. In every phase, leaf1's and leaf2's Type 2 routes were exactly the two host MAC routes and leaf3 originated no Type 2 route. While `vx0` was up, `arping` sent 3 broadcasts and got 3 replies, and leaf3 captured 3 ARP requests in VNI 10010 on `eth1` and none on `eth2`. After the last phase, hosta reached hostb 3 of 3. Both rounds gave the same results.

The trial has six limits. Imports, first opens and node starts and stops went through the REST API, not the web interface. Helpers unpacked the TARs and ran the checks after each restore, so they are not a repository test, and the derived host image was already built. Only `base` ran the wrong-mode `--check` refusals, while both labs ran the repeated `full` refusal. Ctrl-C handling and the refusal of the base folder against the leaf3 lab were tested only with the unit tests' fake EVE. One node start in `base` failed when the scratch API helper logged in with an empty password, so no node started and that attempt was discarded. The start was then repeated and every result above comes from the repeated start. It ran on one EVE VM.

## Lab 04 external CE in EVE-NG

On 2026-12-22, [case B with a remote CE](../labs/04-symmetric-irb/eve-ng.md) ran at `06f6aef` as `ce406f6aef`. Containerlab 0.78.0 and Docker 29.9.2 ran seven nodes on Ubuntu with kernel `7.0.0-44-generic`. EVE-NG 7.4.0-2 Freemium ran ce1 alone in a generic Docker node on kernel `7.1.1-eve-ksm+`, with Python 3.12.3 for the helper. Both sides used `evpn-fabric-lab/frr:10.7.1-1` (FRR `10.7.1_git`). The second adapters of the VMs shared an isolated segment. The EVE node used port 1 on Cloud1 and had no connection on port 0.

| Step | Observation |
| --- | --- |
| Local control at `9f9e2c9`, run `ref9f9e2c9` | Eight Containerlab nodes. Baseline 113/113. The local `type5-withdraw` check passed 113/113 before withdrawal, 14/14 during it and 113/113 after repair. |
| Fresh EVE node | The six CE plan files matched at both ends. `full --check` and `full` passed. Another `full` refused before changing the running node. The CE check before hosta contacted its gateway failed on the missing return route. |
| After `make eve-ce-check` | 107/107 on the fabric. Border1 received both /24s, accepted only `203.0.113.0/24` and advertised only `192.168.10.11/32` back. Leaf1 saw one Type 5 prefix under RD `10.255.0.13:50001` with two paths via the two reflectors. The VTEP next hop was `10.254.0.13`. |
| On EVE | `router.py --mode verify` passed. AS 65201 had an established IPv4 session to AS 65103, advertised both test prefixes and installed the host route via `10.1.0.0` on eth1. Its neighbor MAC was `02:00:00:00:04:04`. |
| Stop ce1 | The Type 5 prefix and the corresponding tenant route disappeared on both access leaves and border1. This stopped the whole CE session. |
| Start the same ce1 | The saved FRR configuration remained. The fresh-node check refused. `linux --check` and `linux` restored the Linux state. Only the approved /24 came back. The fabric passed 107/107 and the CE check passed again. |
| Finish | Stopped ce1. Collection and teardown succeeded. No container, network namespace or veth remained in the Containerlab guest. Only the dedicated adapter remained on `br-efl`. The recorded deployment inputs were unchanged. |

The fabric check omits six local-CE checks and the CE tap. Its external capture ends at border1 eth3. In both runs the approved ping got 3/3 replies through VNI 50001. The rejected ping got 0/3 and did not cross either leaf1 uplink. Separate full-length captures on border1 eth3 and ce1 eth1 matched byte for byte in each run. Each held three 1,514-byte requests and three replies, with zero capture drops. The [walkthrough](../labs/04-symmetric-irb/eve-ng.md#check-both-sides-of-the-handoff) includes the offline replay.

An earlier trial left a veth on the guest bridge when Containerlab destroyed the border first. The current teardown removes the recorded pair while border1 is running and checks that both ends disappear before destroying the containers. In a separate trial, moving the host end off the bridge blocked teardown and left all seven containers intact. Restoring its membership allowed cleanup. The EVE node was managed through the local EVE API during these trials. The repository commands use no API credentials.

## EVE verification for v0.3.1

On 2026-12-22 UTC, these checks ran on isolated copies of the two VMs from the [external CE trial](#lab-04-external-ce-in-eve-ng). The controls used v0.3.0 (`85843b9`). The patched runs used the same pinned FRR build and EVE-NG 7.4.0-2 Freemium. Only the cases below ran live. This was a targeted recheck of Labs 03 and 04.

### Lab 03 native restore

The topology ZIPs stayed the same. The setup TARs changed because they include `restore.py`. Both profiles used the following files, with fresh imports through the EVE API.

| File | SHA-256 |
| --- | --- |
| `efl-native-base.zip` | `25f42ea533f8a003244563925144dd8a46f41aaf007271976ba8546ff7beb2cd` |
| `efl-native-base-setup.tar` | `84d1082e42a09a2c5962ea4bc4493bd23486835900f46609c2032d7e38a1a809` |
| `efl-native-leaf3.zip` | `6a2a5470854ec5efe74bb192fd19b7a071533b6e1f7163d39c10207540caa4e8` |
| `efl-native-leaf3-setup.tar` | `6f1c7f1456a3aeb1e4362d313f815e2e8a7d7d3d0c3fd8dce4f34c3ee881e50d` |

- On the six-node control, `linux --check` accepted leaf1's import RT `65530:10999` for VNI 10010. On both patched profiles the same check exited 1, naming leaf1, VNI 10010, the expected `65530:10010` and the observed RT. The check made no Linux changes. Restoring the original RT allowed the restart to proceed.
- Both profiles passed `full` after import and `linux` after a complete stop and start. In each phase the 1600-byte DF probes passed in all 8 fabric directions for `base` and all 12 for `leaf3`. The hosts exchanged 5/5 DF pings with 1472-byte payloads. The ten echo frames matched between leaf1's access port and VNI 10010 on its uplinks.
- With leaf3's `vx0` down, up and down again, leaf1 had 1, 2 and 1 remote flood destinations. Both host MACs stayed present. Leaf3 received three encapsulated ARP broadcasts while joined, in both runs.

### Lab 03 hybrid teardown

| Run | Observation |
| --- | --- |
| `h031p2` | With EVE's VPCS, `eve-check` passed 14/14 and `eve-detach` passed 11/11. Baseline verification passed 86/86 before attachment and again after detach. |
| `sd031p2` | Direct `make down` removed the recorded pair and the containers. A second invocation found the lab down. This path skips the MAC withdrawal check. |
| `td031p2` | Moving the host end off `br-efl` blocked two attempts to destroy the lab. The pair and six containers remained. After restoring the master, a test wrapper created an unrelated dummy with the same name immediately after the real destroy. The final probe recorded `failed` and `ambiguous`. A retry preserved the dummy. Once the test removed its own dummy, the same run could finish cleanup. |

### Lab 04 image and policy

The two engines reported FRR `10.7.1_git` for `evpn-fabric-lab/frr:10.7.1-1`. Border1's local image ID started with `9da685a1a8e4` and ce1's with `1152027d87c3`. In a separate EVE lab, a second tag on that same ce1 image failed both `full --check` and `full`. The running configuration and addresses stayed unchanged. The alternate tag tested the guard only. No other FRR release was evaluated.

- **Local CE.** In `lc031p1` the `type5-withdraw` experiment passed 113/113 before withdrawal, 14/14 during withdrawal and 113/113 after repair. In `lc031p2` the extra RETURN rule below caused only `ce.policy` on ce1 to fail. Removing it restored the 113/113 baseline.
- **EVE CE `ce031p1` and `ce031p2`.** The first run started with `full`. The second reused the saved node with `linux`. Both passed `make eve-ce-check` 107/107 and the separate CE verification before and after a CE stop and restart. While ce1 was stopped, both leaves lost the Type 5 route and the tenant route for `203.0.113.0/24`.
- **Packet comparison.** The allowed probe received 3/3 replies and the rejected probe 0/3. Full captures on border1 `eth3` and ce1 `eth1` matched byte for byte across all six untagged Ethernet frames. The automatic border1 capture matched their first 256 bytes.
- **Policy drift.** Adding `ip prefix-list RETURN seq 20 permit 192.168.10.99/32` passed verification on the v0.3.0 control. The patched `verify` reported the extra rule and exited 1 even though the two advertisements and installed return route still matched. The restart precheck also rejected it. Removing the rule restored the expected result. No additional route was observed.
