# What does each EVPN route tell a leaf?

In [Lab 03](../../labs/03-evpn-l2/README.md), two routes from leaf2 replace the [static flood entry of Lab 02](vxlan.md#why-a-unicast-ping-still-needs-the-flood-entry). A Type 3 route tells leaf1 to flood VNI 10010 traffic to `10.254.0.12`. A Type 2 route tells leaf1 that B's MAC `02:00:00:00:10:12` sits behind that VTEP.

## Five route types, two of them in Lab 03

EVPN carries each route type in the BGP `l2vpn evpn` address family. [RFC 8365 §5.1.3](https://www.rfc-editor.org/rfc/rfc8365.html#section-5.1.3) adapts the routes to VXLAN. The VNI travels in the label field, and the Ethernet tag is 0 when each MAC-VRF has one VNI. FRR prints the VXLAN encapsulation community as `ET:8`.

| Type | Name | What it advertises | In this project |
| --- | --- | --- | --- |
| 1 | [Ethernet auto-discovery](https://www.rfc-editor.org/rfc/rfc7432.html#section-7.1) | A multihomed Ethernet segment, for aliasing and mass withdrawal | [Lab 06](../../labs/06-evpn-multihoming/README.md#follow-types-1-and-4-to-leaf3) |
| 2 | [MAC/IP advertisement](https://www.rfc-editor.org/rfc/rfc7432.html#section-7.2) | A MAC address, optionally with an IP address | Labs 03 and 04 |
| 3 | [Inclusive multicast Ethernet tag (IMET)](https://www.rfc-editor.org/rfc/rfc7432.html#section-7.3) | A VTEP that wants the VNI's flooded traffic | Labs 03 and 04 |
| 4 | [Ethernet segment](https://www.rfc-editor.org/rfc/rfc7432.html#section-7.4) | The leaves attached to one segment, for designated forwarder election | [Lab 06](../../labs/06-evpn-multihoming/README.md#change-the-designated-forwarder) |
| 5 | [IP prefix](https://www.rfc-editor.org/rfc/rfc9136.html#section-3) | An IP prefix in an IP-VRF | [Lab 04, case B](symmetric-irb.md#case-b-exchanges-filtered-prefixes-with-a-ce) |

## Control plane

Leaf2 sends both routes to the two reflectors. Leaf1 imports them into VNI 10010, and Zebra turns each one into kernel state.

```mermaid
flowchart LR
    L2["leaf2 · BGP"] -->|"Type 3 and Type 2"| RR["spine1 and spine2 · reflectors"]
    RR --> L1["leaf1 · VNI 10010"]
    L1 -->|"Type 3"| F["Zebra · flood to 10.254.0.12"]
    L1 -->|"Type 2"| M["Zebra · 02:00:00:00:10:12 at 10.254.0.12"]
```

## Data plane

Leaf1's bridge looks up the destination MAC of each frame from A. A broadcast or an unknown MAC uses the flood list. B's MAC uses its own entry. With one remote leaf, both reach the same VTEP.

```mermaid
flowchart LR
    A["frame from A"] --> BR["leaf1 · br0 VLAN 10"]
    BR -->|"broadcast or unknown MAC"| F["all-zero entry · one copy per remote VTEP"]
    BR -->|"02:00:00:00:10:12"| U["B's entry"]
    F --> V["VNI 10010 to 10.254.0.12"]
    U --> V
```

## Type 3 builds the flood list before any host speaks

The [IMET route](https://www.rfc-editor.org/rfc/rfc7432.html#section-11.1) carries a PMSI tunnel attribute. In Lab 03 it names ingress replication, label 10010 and the VTEP. When the bridge floods broadcast, unknown unicast or multicast (BUM) traffic over VXLAN, leaf1 sends a separate unicast copy to each VTEP on the flood list. FRR calls this head-end replication (HER).

After `make verify LAB=03-evpn-l2`, run these commands from the repository root with the same `RUN_ID`. They read the saved evidence with `jq`, so they also work after teardown. The first prints leaf2's Type 3 route as leaf1 saw it before tenant traffic.

```bash
leaf1=$(dirname "$(ls -d artifacts/03-evpn-l2/"$RUN_ID"/verify/*/leaf1/svi.macip-paths | tail -n 1)")
jq -c '."10.255.0.12:10010"["[3]:[0]:[32]:[10.254.0.12]"].paths[][] | {peer: .peer.peerId, nexthop: .nexthops[0].ip, pmsi}' \
	"$leaf1"/overlay.type3-paths/*.json
```

Run `e3034747` printed one path from each reflector.

```text
{"peer":"10.255.0.1","nexthop":"10.254.0.12","pmsi":{"tunnelType":"Ingress Replication","label":10010,"id":"10.254.0.12"}}
{"peer":"10.255.0.2","nexthop":"10.254.0.12","pmsi":{"tunnelType":"Ingress Replication","label":10010,"id":"10.254.0.12"}}
```

Zebra then listed `10.254.0.12` with flood type `HER` in `show evpn vni 10010`. The kernel held the all-zero entry with `dst 10.254.0.12` on `vx0`. [The FDB comparison](vxlan.md#which-process-wrote-each-forwarding-entry) shows that Zebra wrote it.

The `imet-withdraw` fault sets [`flooding disable`](https://docs.frrouting.org/en/stable-10.7/bgp.html#clicmd-flooding-disable-head-end-replication) for VNI 10010 on leaf2. Leaf1 lost the Type 3 route, the HER entry and the all-zero entry. B's Type 2 route stayed, so the echo stream lost 0 of 82 probes. A's broadcast ARP requests stopped at leaf1's access port ([measurements](../compatibility.md#what-changed-with-evpn-bridging)).

## Type 2 starts with the MAC only

Without an SVI, a VLAN knows only MAC addresses ([FRR EVPN concepts](https://docs.frrouting.org/en/stable-10.7/evpn.html#evpn-concepts)). After A and B exchanged frames, leaf2 learned B on its access port and advertised a MAC-only route. Leaf1 received `[2]:[0]:[48]:[02:00:00:00:10:12]` from both reflectors with RD `10.255.0.12:10010`, RT `65530:10010` and next hop `10.254.0.12`.

The verifier then adds temporary SVIs at `192.168.10.2/24` and `192.168.10.3/24` with forwarding disabled. Each host pings its local SVI. Leaf2 learns B's IP-to-MAC binding and advertises a second Type 2 route with the IP. The MAC-only route stays.

```bash
jq -c '."10.255.0.12:10010" | to_entries[] | select(.key | startswith("[2]")) | [.key, (.value.paths | length), .value.paths[0][0].nexthops[0].ip, .value.paths[0][0].extendedCommunity.string]' \
	"$leaf1"/svi.macip-paths/*.json
```

```text
["[2]:[0]:[48]:[02:00:00:00:10:12]",2,"10.254.0.12","RT:65530:10010 ET:8"]
["[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.10.12]",2,"10.254.0.12","RT:65530:10010 ET:8"]
```

| Leaf state | B's routes on leaf1 | Leaf1's entry for `192.168.10.12` |
| --- | --- | --- |
| No SVI, after A and B exchanged frames | MAC-only | None, because leaf1 has no IP interface in VLAN 10 |
| SVIs up, each host pinged its own SVI | MAC-only and MAC/IP | A neighbor on `vlan10` with `extern_learn`, `NOARP` and protocol `zebra` |

Removing the SVIs withdrew the MAC/IP route and kept the MAC-only route. Every fault scenario starts from that state.

## ARP suppression still floods unknown targets

With `neigh_suppress on` on `vx0`, a leaf's bridge can answer an ARP request from a binding it knows. [FRR notes](https://docs.frrouting.org/en/stable-10.7/evpn.html#linux-interface-configuration) that ARP suppression is a kernel function and needs an SVI. In run `e3034747`, both leaves had suppression on and knew B's binding. A asked for B once more. Leaf1's access port carried that request and one reply from B's MAC. Neither uplink carried an ARP frame.

A separate one-off trial, run `e3035450`, kept suppression on and asked for the unused `192.168.10.254` instead. Neither leaf had a binding for it. All three of A's requests crossed leaf1's access port, its uplink and leaf2's access port, and none received an answer ([details](../compatibility.md#what-changed-with-evpn-bridging)). Both measurements cover ARP only. Neither run measured other BUM traffic with suppression on.

## The next hop is the VTEP

Both routes name `10.254.0.12` as the next hop. Leaf2's BGP sessions use its router ID `10.255.0.12`. The [underlay page](underlay-overlay.md) withdraws only the VTEP address and shows what leaf1 loses.

## The RT decides the import

In this lab, leaf1 keeps every received route in a global table keyed by RD. It imports a route into VNI 10010 only when the route target matches. [The RD and RT page](rd-rt-vrf.md) breaks that import on purpose.

## Mobility and duplicate MACs

When a host moves to another leaf, the new leaf advertises the MAC with a higher sequence number in the [MAC Mobility extended community](https://www.rfc-editor.org/rfc/rfc7432.html#section-15). Other leaves follow the highest sequence. Repeated moves can indicate two hosts using one MAC. [RFC 7432 §15.1](https://www.rfc-editor.org/rfc/rfc7432.html#section-15.1) gives a default duplicate detection threshold of 5 moves within 180 seconds.

In a separate run, `e3030939`, both hosts used `02:00:00:00:ee:03`. The sequence numbers in `show evpn mac vni 10010 json` rose with each move. Both leaves set `isDuplicate` once `detectionCount` reached 5 ([observation](../compatibility.md#duplicate-mac-observation)). Lab 03 did not move a host.

## Type 5 brings an external prefix into the fabric

In [Lab 04, case B](../../labs/04-symmetric-irb/README.md), ce1 advertises two IPv4 prefixes to border1. Border1 admits `203.0.113.0/24` into `tenant-a` and exports that prefix to EVPN. Read the [recorded leaf1 routes](../../tests/fixtures/irb-routes.json) from the repository root with `jq`.

```bash
jq -c '.[] | .["10.255.0.13:50001"]["[5]:[0]:[24]:[203.0.113.0]"].paths[]?[]
  | [.peer.peerId, .nexthops[0].ip, .aspath.string, .vni, .extendedCommunity.string]' \
  tests/fixtures/irb-routes.json
```

```text
["10.255.0.1","10.254.0.13","65201","50001","RT:65530:50001 ET:8 Rmac:02:00:00:00:04:03"]
["10.255.0.2","10.254.0.13","65201","50001","RT:65530:50001 ET:8 Rmac:02:00:00:00:04:03"]
```

Both reflectors name the same next hop, border1's VTEP. The AS path still names ce1's AS. The return path depends on a different route. Border1 imports A's Type 2 MAC/IP binding and advertises `192.168.10.11/32` to ce1 as IPv4 unicast. Withdrawing just the approved /24 leaves that return route and the internal path from A to B in place.

[Lab 07 MAC mobility](convergence.md#what-changes-when-a-mac-moves) shows how the Type 2 sequence changes when a host moves and returns.


## Types 1 and 4 identify a shared attachment

[Lab 06](../../labs/06-evpn-multihoming/README.md) advertises one Ethernet
Segment Identifier from two attachment PEs. Its [measured walkthrough](multihoming.md)
follows Type 4 segment discovery and DF preference, then the Type 1 per-ES
withdrawal when one member goes down. The per-EVI Type 1 and Type 2 MAC
routes remain in the recorded fault state while leaf3 removes the failed
VTEP from the active nexthop group. The default uses the experimental
[FRR build](../../images/frr-mh/README.md). Compare the
[stock FRR recording](../../tests/fixtures/README.md#unassisted-multihoming)
to see the same election with duplicate delivery.
