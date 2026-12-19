# Lab 06 native multihoming measurements

On one Linux 7.0.0-44-generic host, a [local FRR 10.7.1 build](../../images/frr-mh/README.md) delivered all-active unicast, mass withdrawal and single-DF flooding after convergence. All nine timed trials met the three-second limit. **The result is experimental.** [Stock FRR on the same host](README.md#compare-stock-frr) failed four of 87 checks. The [transition captures](#broadcasts-during-a-change) measure a separate risk that a steady-state check cannot see.

## Test population

The run used Containerlab 0.78.0, revision `fb137d5` and router image `evpn-fabric-lab/frr-mh:10.7.1-4`, local ID `ef8b6e1602b7`. All five routers ran this image. The access leaves used `min_links 1 lacp_strict on`. Each router scheduled its BGP process queue on the next event. The Zebra RIB hold was 0 ms on the two access leaves and 10 ms elsewhere. No `mh_sync` process or static peer filter was installed.

| Round | Three faults | Clean redeployment and peer traffic |
| --- | --- | --- |
| 1 | `it2bb575c041` | `it226cc34880` |
| 2 | `it2aebfc361e` | `it9161fabf3c` |
| 3 | `itb14e60461b` | `it458e092d3b` |

Each round used two fresh deployments. One ran a baseline and three experiments, each with its own precheck, change, restoration and postcheck. The other ran two complete verifications with a [selective forwarding test](../../tests/integration/mh_peer.py) between them. The six deployments produced 2,559 passing checks and 372 packet captures. All 45 pairs of saved router configurations matched after restoration. All six deployments ended down with no added host veths.

The [full timing report](results.md) covers the three deployments with faults. The [walkthrough](README.md#replay-a-saved-run) replays the first deployment from a portable archive. Use [the repeat command](README.md#repeat-the-trials) to generate a new set. Results from the [earlier assisted implementation](assisted-measurements.md) are separate.

## Loss and recovery

Host B sent two echo streams to A at 100 ms intervals, offset by 50 ms. In every baseline, requests and replies from `192.168.10.12` used A's `eth1`. Both directions for `192.168.10.24` used `eth2`. The runner requires both paths in each direction when both members are active. It follows each request and reply at A's bond and members, B's interface and all six VTEP uplinks. Either direction can move first.

The [recovery check](../../scripts/fault_probe.py) counts a request as lost if no reply arrives within one second. When loss occurs, the recovery time runs from the start of the change to the first of at least three consecutive replies after the last miss. Each window must end with at least 20 consecutive replies. Both the cut and repair have a three-second limit. A DF-only change must keep both streams uninterrupted.

Each value is the median over three trials with the minimum and maximum in brackets when they differ. A recovery time includes only trials with a gap. The table gives their count when fewer than three had a gap.

| Change | Stream | Lost at injection | Recovery (s) | Lost at repair | Recovery (s) |
| --- | --- | --- | --- | --- | --- |
| `member1-down` | probe | 1 [0–1] | 0.144 [0.142–0.146], n=2 | 0 [0–2] | 2.793, n=1 |
| `member1-down` | control | 0 | no loss | 0 | no loss |
| `member2-down` | probe | 0 | no loss | 0 | no loss |
| `member2-down` | control | 1 [0–1] | 0.217 [0.208–0.226], n=2 | 1 [0–2] | 2.724 [2.703–2.746], n=2 |
| `df-preference` | probe | 0 | no loss | 0 | no loss |
| `df-preference` | control | 0 | no loss | 0 | no loss |

Of 1,866 requests across all windows, four went unanswered on member loss and five on repair. All nine belonged to the stream whose baseline used the affected member. Both streams continued without loss during the DF change. The longest measured recovery was 2.792959 s.

The repair captures show where the five exchanges stopped. In round 2, probe requests 94 and 95 reached A's returning `eth1` but never appeared on `bond0`. In rounds 1 and 3, A received three control requests through the surviving link. The replies appeared on the returning `eth2`. None appeared on any of the four PE uplinks. The [round 1 walkthrough](README.md#lose-one-member) shows how to trace replies 96 and 97. These late misses explain why recovery can take nearly three seconds even while the surviving path carries traffic.

## State and forwarding

Times in seconds run from the start of the change to completion of the first matching poll. The last column starts at repair. A dash means that the diagnostic did not apply. A poll gives an upper bound. The full state check can finish after three seconds because the recovery limit applies to sustained replies.

| Change | Carrier | Per-ES Type 1 | Group | DF | Restored state |
| --- | --- | --- | --- | --- | --- |
| `member1-down` | 0.065 [0.063–0.083] | 0.109 [0.105–0.166] | 0.213 [0.209–0.266] | — | 3.967 [3.966–3.971] |
| `member2-down` | 0.063 [0.060–0.064] | 0.442 [0.106–0.448] | 0.205 [0.202–0.211] | — | 4.048 [3.967–4.077] |
| `df-preference` | — | — | — | 0.124 [0.123–0.125] | 1.078 [1.075–1.092] |

When an access member went down, the failed PE withdrew its Type 1 per-ES and Type 4 routes. The per-EVI and Type 2 routes remained. Leaf3 kept one VTEP in the group. The failed PE had a temporary one-peer VXLAN `self` binding. On repair the bond regained the bridge `master` entry and the temporary binding disappeared. Lowering leaf1's DF preference from 500 to 50 moved flooded delivery to leaf2 without shrinking the group.

- In 36 settled windows A received all 1,440 UDP datagrams and one copy of each of B's 108 broadcasts. None of A's 432 broadcasts returned. Leaf1 served as DF in 30 windows and leaf2 in six.
- In each clean redeployment the PEs saw eight test frames each at VXLAN ingress. A received five on the DF link and two on the other link. Known unicast from the peer passed on both. Only the DF passed the remote unknown unicast, multicast and broadcast.
- Across 18 leaf snapshots, Zebra recorded 136 EVPN MAC updates and 132 bridge-port updates. Both error totals were zero. These counters complement the packet checks.

## Why wait for LACP

An earlier native image let leaf3 reuse a repaired attachment while the host was still negotiating LACP. In six affected stream repairs at `4463325`, 141 probes went unanswered. To isolate carrier handling, five pairs per setting alternated on the same image `f8948ccf4312`. Both settings used the original queue holds. Only the two PE bonds changed. The host kept coupled LACP control.

| PE setting | Affected repairs | Lost per repair | Total lost | First request on returning member (s) | First reply via returning member (s) |
| --- | --- | --- | --- | --- | --- |
| Default | 10 | 23 [22–24] | 233 | 0.232 [0.168–0.273] | 2.664 [2.559–2.714] |
| `min_links 1 lacp_strict on` | 10 | 0.5 [0–2] | 6 | 2.738 [2.617–2.862] | 2.724 [2.533–2.800] |

The last two columns use the request send time and reply arrival time for the first packet observed on the returning member in each direction. The surviving member carried traffic in the meantime. Two of the six remaining losses reached the member but missed the bond. Four replies left A on the member without appearing on a PE uplink. Strict carrier cannot establish the far end's readiness.

A separate host-side trial with `coupled_control off` failed on the second deployment. After two missed requests the qualifying reply arrived at 3.003226 s in `it139eef8dec`. The runner rejected it under the unchanged limit, restored the fabric and stopped before collection.

## Broadcasts during a change

These trials ran separately from the timed pings. Each profile used five fresh deployments in alternating order within each pair. The starting profile, `f1d3ef6`, used strict PE carrier, native Zebra on the three leaves, ordinary reflectors and the original holds. The next-event profile, `d82fcc3`, used the [updated router image and queue settings](../../images/frr-mh/README.md#how-quickly-the-peer-learns-of-a-df-change). All ten deployments passed full verification before and after the broadcasts. These runs compare two complete configurations on one host.

For each change, A sent two streams with IDs 1100 and 1102 and B sent ID 1104. Each stream sent 750 broadcast echo requests at a nominal 20 ms interval. Injection began about two seconds after launch and repair about 4.5 seconds later. Each profile therefore sent 22,500 from A and 11,250 from B. Broadcasts get no echo reply here. The delivery counts use the original frames, joined by sender, identifier, sequence and payload.

| Profile | Change | Both A ports | Twice at A bond | Return on member | Return at A bond | Missed from B | Missed from A |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Default holds | `member1-down` | 26 | 18 | 20 | 20 | 40 | 6 |
| Default holds | `member2-down` | 0 | 0 | 10 | 10 | 0 | 3 |
| Default holds | `df-preference` | 27 | 27 | 0 | 0 | 25 | 0 |
| Next event | `member1-down` | 0 | 0 | 0 | 0 | 13 | 8 |
| Next event | `member2-down` | 0 | 0 | 0 | 0 | 0 | 17 |
| Next event | `df-preference` | 0 | 0 | 0 | 0 | 1 | 0 |

“Both A ports” counts B's frames seen on both physical members. “Twice at A bond” counts duplicates the bond actually accepted. The next two columns track A's own frames seen again on the opposite member and on the bond. A missed frame never reached the destination bond or host interface. The two observations of a duplicate or return overlap, so do not add those columns.

The original profile delivered 45 duplicates to A's bond and reflected 30 of A's broadcasts. We observed neither outcome with the shorter holds. Remote-to-bond misses fell from 65 to 14. **Bond-to-remote misses rose from 9 to 25.** All 25 were visible on A's returning member before the PE carrier-up notification reached the listener. None appeared on a PE uplink. The captures locate the gap but cannot attribute the change to queue timing alone. Of the 14 misses from B, 11 reached both PEs during injection and three reached A's physical member during repair without reaching the bond.

### What delayed the handoff

All times are in milliseconds, as median [minimum–maximum]. Each Type 4 pair matches the same route reflector at the sender and the receiving PE. There are 60 pairs per profile across cuts, repairs and preference changes. The last two columns each use five runs.

| Profile | Type 4 through one reflector | Member 1 repair, flood notifications | DF preference restore, flood notifications |
| --- | --- | --- | --- |
| Default holds | 50.393 [50.270–51.734] | 111.527 [111.300–111.685] | 111.433 [111.003–111.497] |
| Next event | 0.210 [0.149–0.380] | 0.844 [0.738–0.902] | 0.317 [0.241–0.621] |

The reflectors carried Type 4 withdrawals on member loss and announcements on repair. The preference change advertised 50, then 500. The first timing column starts at the sender's uplink, after any local batching. The last two columns measure the difference between userspace receipt of the leaf1 flood-on and leaf2 flood-off Netlink notifications. They cannot establish the exact kernel installation interval. A physical member can also receive copies that LACP keeps off the bond.

A 20 ms stream can miss short intervals. Faster updates leave the two decisions independent, and the measured losses include times when a link or bond was unavailable. These results cannot guarantee uninterrupted forwarding during a handoff. The [offline test](../../tests/unit/test_mh_transitions.py) recomputes the access counts and median repair gaps from the [saved frames and notifications](../../tests/fixtures/README.md#broadcasts-during-a-change).

## Limits and controls

- The experiment covers one Ethernet segment, one VLAN and VNI, two IPv4 attachment PEs and one access bond on each. These carrier-down tests do not measure silent LACP timeouts or route churn.
- In `n7e3c363307` the test removed leaf1's empty bond `clsact` hook while the peer was absent. When the peer returned, Zebra counted two bridge-port errors. All three flood flags on the DF were off. Restoring the hook and changing the DF preference down and back restored forwarding. The final 87 checks passed, but replay still detected both recorded errors. This negative control is outside the timing population.
- In `sig857dd40b`, interrupting member 1 loss with SIGTERM, member 2 loss with SIGINT and the DF change with SIGHUP restored forwarding and configuration in all three cases. All commands returned 130. The 522 pre- and postchecks passed and the report counted no interrupted attempt.
- The alternate inventory passed 853 checks across `it5efb9a683b` and `itb298cda7c1`. The test changed the MTUs to 9000 and 9100, VLAN to 117, VNI to 5027, both port pairs and leaf2's bond MAC and DF preference. It used the same small probes.
- The [live walkthrough](README.md#deploy-the-fabric-and-run-three-faults) passed 679 checks in `548abac878d7`. The optional `linux-assist` profile used the regular image and passed 853 checks in `it26a822b57e` and `it9dbd63bead`. All three controls used the same two source addresses as the native runs. None contributed to the main sample.
- A daemon restart or a rejected Netlink write can leave stale state. There is no automatic retry for these operations. Inspect the filters, flood flags, MAC rows and counters before trusting delivery. See [the patch scope](../../images/frr-mh/README.md).
