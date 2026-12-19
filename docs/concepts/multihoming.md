# How can one host attach to two VTEPs?

In [Lab 06](../../labs/06-evpn-multihoming/README.md), hosta bonds two links. One goes to leaf1 and the other to leaf2. The leaves stay independent VTEPs with their own addresses. EVPN tells leaf3 that hosta's MAC sits behind a shared Ethernet segment, so leaf3 can send to either leaf.

Lab 06 uses a [local build of FRR 10.7.1](../../images/frr-mh/README.md) on its three leaves and two spines. In the default `native` mode, Zebra programs Linux when it learns the segment and when the designated forwarder (DF) or peer set changes. Compare [the stock control](#what-stock-frr-did-on-this-host) before applying these results to another system.

## One bond, one segment identifier

Hosta runs an ordinary 802.3ad bond and knows nothing about EVPN. Leaf1 and leaf2 each place their access port in a one-member bond. Both send the same LACP system MAC, `02:00:00:00:06:aa`. Hosta sees one partner and puts both links in one aggregator. The lab gives the two leaf ports LACP port numbers 1 and 2, as one switch would.

FRR builds the Ethernet Segment Identifier (ESI) from that system MAC and a segment number. The result is a [Type 3 ESI](https://www.rfc-editor.org/rfc/rfc7432.html#section-5), `03:02:00:00:00:06:aa:00:00:0a`.

| Byte 1 | Bytes 2 to 7 | Bytes 8 to 10 |
| --- | --- | --- |
| `03`, a MAC-based ESI | `02:00:00:00:06:aa`, the LACP system MAC | `00:00:0a`, segment number 10 |

Both values come from `multihoming` in [the inventory](../../inventory/fabric.yaml).

## Control plane

Each attachment leaf originates four route types for the segment. The spines reflect them. The Type 4 route matters to the other attachment leaf. Types 1 and 2 matter to every leaf that sends traffic to hosta.

```mermaid
flowchart LR
    L1["leaf1 · preference 500"] -->|"Types 1, 2, 3 and 4"| RR["spine1 and spine2 · reflectors"]
    L2["leaf2 · preference 100"] -->|"Types 1, 2, 3 and 4"| RR
    RR -->|"Type 4 from leaf2"| L1
    RR -->|"Type 4 from leaf1"| L2
    RR -->|"Types 1 and 2 with the ESI"| L3["leaf3"]
    L1 --> DF["Zebra · leaf1 is the DF"]
    L3 --> G["Zebra · one group, two VTEPs"]
```

Run `mhda66c086` recorded these routes from leaf1 on leaf3. Leaf2 sent the same set from `10.255.0.12` with preference 100.

| Route | RD | Distinguishing fields | What the receiver learns |
| --- | --- | --- | --- |
| [Type 4, Ethernet segment](https://www.rfc-editor.org/rfc/rfc7432.html#section-7.4) | `10.255.0.11:3` | `ES-Import-Rt:02:00:00:00:06:aa`, `DF: (alg: 2, pref: 500)` | Leaf1 attaches to the segment and offers DF preference 500. |
| [Type 1 per ES](https://www.rfc-editor.org/rfc/rfc7432.html#section-8.2) | `10.255.0.11:3` | Ethernet tag 4294967295, `ESI-label-Rt:AA` | Leaf1 can reach the segment now. `AA` means all-active. |
| [Type 1 per EVI](https://www.rfc-editor.org/rfc/rfc7432.html#section-8.4) | `10.255.0.11:10010` | Ethernet tag 0, VNI 10010 | Leaf1 serves the segment in VNI 10010. |
| Type 2 | `10.255.0.11:10010` | ESI `03:02:00:00:00:06:aa:00:00:0a` | Hosta's MAC belongs to the segment, not to one VTEP. |

FRR allocates the segment RD. The `:3` suffix can differ on another deployment. The Type 1 per-ES route carries the VNI route target so that leaf3 imports it. The Type 4 route carries an import target derived from the system MAC. Leaf3 keeps that route in its BGP table, but only the two attachment leaves use it, for the DF election.

### Type 4 elects one designated forwarder

Leaf1 and leaf2 learn about each other from the Type 4 routes. Each one runs the same election and reaches the same result. FRR uses the [highest-preference algorithm](https://www.rfc-editor.org/rfc/rfc9785.html), shown as `alg: 2` in the route. Leaf1 offers 500 and leaf2 offers 100, so leaf1 becomes the DF.

This is leaf1's reply to `show evpn es detail json` in the earlier assisted run `mhda66c086`, reduced to the election fields. Leaf2's reply has `nonDF` in place of `df`.

```json
{"esi":"03:02:00:00:00:06:aa:00:00:0a","accessPort":"bond0","dfPreference":500,"flags":["local","remote","df","readyForBgp","bridgePort","operUp","nexthopGroupActive"],"vteps":[{"vtep":"10.254.0.12","dfAlgorithm":"preference","dfPreference":100}]}
```

The DF is the only leaf allowed to deliver flooded traffic from the fabric to the segment. Without that filter, hosta receives every broadcast from hostb twice, as the [stock recording](#what-stock-frr-did-on-this-host) shows.

### Type 1 offers aliasing and mass withdrawal

The two Type 1 routes answer different questions.

- The per-EVI route says which VTEPs serve the segment in one VNI. Leaf3 can send to leaf2 even if only leaf1 advertised hosta's MAC. This is [aliasing](https://www.rfc-editor.org/rfc/rfc7432.html#section-8.4).
- The per-ES route says a leaf's attachment is up. One withdrawal removes that leaf from every MAC on the segment. This is [mass withdrawal](https://www.rfc-editor.org/rfc/rfc7432.html#section-8.2).

Both attachment leaves hold hosta's MAC as a local entry on `bond0`. The Type 2 route carries the ESI, so a leaf can install a MAC it heard only from its peer on its own member of the segment.

## Data plane

Unicast and flooded frames follow different rules. Solid arrows carry unicast and dotted arrows carry broadcasts.

Traffic from hostb reaches hosta through either leaf, but a broadcast reaches it through one.

```mermaid
flowchart LR
    B["hostb"] --> L3["leaf3 · FDB nexthop group"]
    L3 -->|"unicast · one VTEP per flow"| L1["leaf1 · DF"]
    L3 -->|"unicast · one VTEP per flow"| L2["leaf2 · non-DF"]
    L3 -.->|"broadcast · one copy"| L1
    L3 -.->|"broadcast · one copy"| L2
    L1 -->|"unicast and broadcast"| A["hosta · bond0"]
    L2 -->|"unicast only"| A
```

A broadcast from hosta must reach hostb and must not return.

```mermaid
flowchart LR
    A["hosta · bond0"] -.->|"broadcast on one link"| L1["leaf1"]
    L1 -.->|"copy"| L3["leaf3"]
    L3 -.-> B["hostb"]
    L1 -.->|"copy"| L2["leaf2"]
    L2 -.-> X["dropped · the source VTEP is the peer"]
```

**Unicast uses a MAC with several next hops.** Leaf3 resolves hosta's MAC to the segment. Zebra keeps one FDB nexthop group for the segment with one member per attachment VTEP. The kernel hashes each flow to one member. In run `mhda66c086`, 40 UDP flows from hostb split into 17 through leaf1 and 23 through leaf2.

**Flooded traffic from the fabric needs the DF.** Leaf3 has no way to choose. It sends one copy to every VTEP in the VNI. Both attachment leaves receive it. Only the DF forwards it to hosta.

**Flooded traffic from hosta needs split horizon.** Hosta sends a broadcast on one link, to leaf1 in the second diagram. Leaf1 floods it to leaf2 and leaf3. Leaf2 must not hand it back to hosta on the other link. With VXLAN, the receiving leaf recognizes the peer by its source VTEP address. [RFC 8365 §8.3.1](https://www.rfc-editor.org/rfc/rfc8365.html#section-8.3.1) calls this rule local bias.

The [numbered broadcast captures](../../labs/06-evpn-multihoming/README.md#count-every-broadcast) show both rules on the wire.

## One member fails

Shut the leaf1 port and compare leaf3's view before and during the fault. The [earlier assisted run](../../labs/06-evpn-multihoming/assisted-measurements.md) `mhda66c086` recorded these settled states. The [native trial](../../labs/06-evpn-multihoming/README.md#lose-one-member) repeats the same check.

| On leaf3 | Before | While leaf1 `eth3` is down |
| --- | --- | --- |
| Type 1 per ES | leaf1, leaf2 | leaf2 |
| Type 4 | leaf1 at 500, leaf2 at 100 | leaf2 at 100 |
| Type 1 per EVI | leaf1, leaf2 | leaf1, leaf2 |
| Type 2 for hosta | leaf1, leaf2 | leaf1, leaf2 |
| FDB nexthop group | `10.254.0.11`, `10.254.0.12` | `10.254.0.12` |

Leaf1 withdrew two routes. It kept the per-EVI route and the Type 2 route. Leaf3 still removed leaf1 from the group. By default [FRR expects both Type 1 routes](https://docs.frrouting.org/en/stable-10.7/bgp.html#evpn-multihoming) before it uses a VTEP for a segment. No MAC route had to change. With leaf1's Type 4 route gone, leaf2 became the DF.

In that trial hosta saw the carrier drop 0.056 s after the command began. On leaf3, the route check first passed after 0.427 s and the group check after 0.517 s. Each check repeats about every 0.33 s and both passed on their second read, so the changes happened before those times. Hostb received the first reply through leaf2 0.208 s after the command began. The [measurements](../../labs/06-evpn-multihoming/measurements.md) report loss and recovery across repeated trials.

## How Zebra programs the segment

During repair, carrier and LACP can disagree. In the [earlier native
trials](../../labs/06-evpn-multihoming/measurements.md), leaf3 sent traffic
back to the repaired leaf before hosta accepted frames on that member.
The attachment leaves now set `min_links 1 lacp_strict on`. Linux waits
for a usable LACP port before raising the bond's carrier. A carrier event
lets Zebra signal the change to BGP. The peer may still be negotiating,
so the test also follows requests and replies through each host interface.

DF election also takes time. On repair, leaf1 can decide to flood to
hosta while leaf2 is still waiting for leaf1's Type 4 route. A broadcast
arriving on both leaves in that interval can reach hosta twice. The lab
[shortens the queue holds](../../images/frr-mh/README.md#how-quickly-the-peer-learns-of-a-df-change)
on the path through the route reflectors. The elections remain independent.

On leaf3, two forwarding entries describe a single destination MAC. The bridge's `master` entry sends traffic to `vx0`. The VXLAN device's `self` entry names the group's `nhid` and the source VNI. The [Lab 06 build](../../images/frr-mh/README.md#remote-macs-on-leaf3) marks the second entry `extern_learn static`. Linux keeps the binding while Zebra changes the members in response to Type 1 routes.

The attachment leaves apply two different tests.

1. **May this bond deliver flooded traffic?** The DF enables the bond's unicast, broadcast and multicast flood flags. The other leaf disables all three. Both leaves can forward known unicast.
2. **Did the frame come from a peer on this segment?** At VXLAN ingress, a filter marks packets from the active peer in this VNI. At bond egress, known unicast from the tunnel can pass. The remaining marked packets are dropped. This blocks a broadcast from returning even when the receiving leaf is the DF. It also covers unknown unicast and unregistered multicast.

The lab creates empty `clsact` hooks. Zebra installs and removes the filters as peers join or leave. A [packet test](../../tests/integration/mh_peer.py) sends all four traffic classes from the peer and from leaf3 to each attachment leaf. It checks both VXLAN arrivals and the exact frames that reach hosta. This exercises the [VXLAN split-horizon procedure](https://www.rfc-editor.org/rfc/rfc8365.html#section-8.3.1) on one Ethernet segment.

On the failed leaf, Zebra temporarily points the synchronized local MAC at its surviving peer. Repair moves the master back to the bond and removes the temporary self entry. These are separate requests. The verifier reads both entries and checks the group membership at every settled phase. See [repair and error handling](../../images/frr-mh/README.md#member-repair).

## What stock FRR did on this host

FRR computes the group, the DF and the split-horizon peers. The [unmodified baseline](../../labs/06-evpn-multihoming/README.md#compare-stock-frr), run `mh5ece8274`, shows what Linux did with each result.

| FRR result | Linux with the regular FRR image | Effect in the recording |
| --- | --- | --- |
| Hosta's MAC points to the segment group. | The kernel refused the entry. Zebra logged `A nexthop fdb cannot be dynamic`. | Leaf3 flooded each unicast frame to both leaves. Hosta received 80 UDP datagrams for 40 sent. |
| Leaf2 is not the DF. | `bond0` on leaf2 kept flooding. | Hosta received each broadcast from hostb twice. |
| Leaf1 and leaf2 are split-horizon peers. | Nothing filtered the peer's copy. | Each broadcast from hosta came back on its other link. |

Stock Zebra sends an [externally learned, reachable entry](https://github.com/FRRouting/frr/blob/frr-10.7.1/zebra/rt_netlink.c#L4445-L4458). The tested host rejected that state for an entry with a nexthop ID. [Linux commit 7308ef8b4a67](https://github.com/torvalds/linux/commit/7308ef8b4a6779a39f68d053c19b53a5c584a663) removes that restriction upstream. The lab keeps its compatibility change for the tested kernel.

The other two rows share one cause. Zebra sends the non-DF flag and the peer list to its dataplane as a [bridge port update](https://github.com/FRRouting/frr/blob/frr-10.7.1/zebra/zebra_evpn_mh.c#L1834-L1884). The netlink dataplane [returns success without sending anything](https://github.com/FRRouting/frr/blob/frr-10.7.1/zebra/kernel_netlink.c#L1473-L1478) for that update. FRR's [multihoming guide](https://docs.frrouting.org/en/stable-10.7/bgp.html#evpn-multihoming) describes these filters as dataplane features.

### The optional assisted control

`linux-assist` adds one small process per leaf, [`scripts/mh_sync.py`](../../scripts/mh_sync.py), and one static filter on each attachment leaf. The process reads FRR every 0.25 s and copies two results. The filter never changes.

| Missing piece | Assisted replacement | Source of truth |
| --- | --- | --- |
| MAC to group binding on leaf3 | A static `self` entry on `vx0` that names Zebra's group ID | `show evpn es detail json` and `show evpn mac vni 10010 json` |
| Non-DF filter | `flood`, `bcast_flood` and `mcast_flood` on `bond0`, on only while FRR reports the leaf as DF | `show evpn es detail json` |
| Split horizon | A `tc` ingress drop on `vx0` for the peer's VTEP address in VNI 10010 | Rendered once from the inventory |

The adapter never creates a nexthop, never edits a group and never picks a DF. During a member failure it does nothing on leaf3. Zebra removes the failed VTEP from its own group, and the static entry keeps pointing at the same ID. If the adapter cannot read FRR, it turns flooding off.

### Limits of the assisted measurements

- **Scope.** The lab has one segment, one VNI, two attachment leaves and no IRB. The split-horizon filter drops every VNI 10010 packet from the peer leaf, unicast included. That is safe only while this segment is the only thing the two leaves share in the VNI.
- **Timing.** The flood flags follow FRR by up to one poll. In run `mhda66c086` both leaves changed them 0.29 s after the port shutdown began.
- **Startup.** While the same run started, both leaves reported themselves DF and flooded for 3.66 s, until leaf2 stepped down. `make verify` waits for a single DF before it sends traffic.
- **Repair.** A repaired member receives traffic before hosta's LACP port collects again. In four recorded deployments the flows through leaf1 lost 23 or 24 probes and took 2.61 s to 2.78 s to recover, against a 3 s bound. See [the assisted repair measurements](../../labs/06-evpn-multihoming/assisted-measurements.md#loss-and-recovery).
- **Restart.** The adapter remembers the entries it added only in memory. A restarted adapter does not adopt an entry it added earlier, so it never updates or removes that entry. Redeploy the lab. Do not restart the process.

## How this differs from MLAG

MLAG also gives a host one LACP partner across two switches. The two designs solve the same problems in different places. This project runs no MLAG pair, so the MLAG column describes the general design and is not a measurement.

| Question | MLAG pair | EVPN multihoming in Lab 06 |
| --- | --- | --- |
| How do the two switches coordinate? | A vendor protocol on a dedicated peer link | BGP EVPN Types 1 and 4 through the reflectors |
| What do remote VTEPs see? | Usually one shared VTEP address | Two VTEPs and one ESI |
| How does a remote leaf balance traffic? | Underlay ECMP toward the shared address | A MAC entry with a nexthop group |
| Who forwards flooded traffic to the host? | The pair decides over the peer link | The elected DF |
| What stops a broadcast from returning? | A rule against forwarding from the peer link to a shared port | Split horizon on the peer's VTEP address |
| How does a remote leaf learn of a link failure? | It does not. The pair redirects over the peer link. | The Type 1 per-ES withdrawal |
| How many switches can share the host? | Two | Two here. The protocol allows more. |

FRR describes multihoming as [a replacement for MLAG or anycast VTEPs](https://docs.frrouting.org/en/stable-10.7/bgp.html#evpn-multihoming) that needs MAC entries with several next hops in the dataplane. Compare the single-active [MAC move in Lab 07](../../labs/07-failure-convergence/README.md#move-f-from-leaf2-to-border1), where one VTEP owns the MAC at a time and a Type 2 sequence number signals the change.
