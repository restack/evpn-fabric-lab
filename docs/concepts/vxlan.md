# How a static VXLAN tunnel carries a frame

[Lab 02](../../labs/02-static-vxlan/README.md) connects two hosts in `192.168.10.0/24` through a routed fabric. Host A sends an ordinary Ethernet frame to host B. The spines need a route to leaf2's tunnel endpoint. They have no route to the tenant subnet.

## Which table answers which question?

Each leaf is a VXLAN tunnel endpoint (VTEP). Leaf1 uses `10.254.0.11` as its outer source address. Leaf2 uses `10.254.0.12`. Both associate VXLAN network identifier (VNI) 10010 with a bridge named `br10`. Each host sends untagged frames.

Leaf2 advertises its VTEP loopback to both spines. Leaf1 learns two paths to that address. A separate command on leaf1 selects the remote VTEP for the tunnel.

```mermaid
flowchart LR
    L2["leaf2 · 10.254.0.12/32"] -->|eBGP| S1["spine1"]
    L2 -->|eBGP| S2["spine2"]
    S1 -->|eBGP| L1["leaf1 · IPv4 route"]
    S2 -->|eBGP| L1
    C["leaf1 · bootstrap script"] -->|"bridge fdb append"| F["vxlan10010 · flood to 10.254.0.12"]
```

| Question on the way to B | Lookup | What the default lab does |
| --- | --- | --- |
| What is B's Ethernet address? | A's neighbor table | A broadcasts an ARP request. B replies with `02:00:00:00:10:12`. |
| Which port should carry this frame? | The bridge forwarding database (FDB) | Leaf1 learns A on `eth3`. It floods broadcasts and unknown unicast to the tunnel port. |
| Which remote VTEP should receive it? | The VXLAN device's FDB | The static all-zero entry maps traffic without a specific destination entry to `10.254.0.12`. |
| Which spine reaches the VTEP? | Leaf1's IPv4 routing table | Linux chooses one of the two next hops that [Lab 01](../../labs/01-l3-clos/README.md) verifies. |
| Which bridge accepts the frame? | Leaf2's UDP port and VNI | The receiving VTEP removes the outer headers. The bridge forwards the frame to B. |

The all-zero MAC is a lookup key. It never replaces the destination MAC inside the frame. The [access capture](../../tests/fixtures/static-access.pcap) and the [uplink capture](../../tests/fixtures/static-uplink.pcap) show the same inner destination.

### Why a unicast ping still needs the flood entry

Broadcast, unknown unicast and multicast traffic are often grouped as BUM. With one remote VTEP, each flooded frame needs just one tunnel copy. After ARP, A knows B's MAC. That knowledge belongs to A.

Two settings keep leaf1's remote state static. [`nolearning`](https://man7.org/linux/man-pages/man8/ip-link.8.html) stops the VXLAN device from learning remote MAC-to-VTEP mappings. [`learning off`](https://man7.org/linux/man-pages/man8/bridge.8.html) stops the bridge from learning source MACs on the tunnel port. Local MAC learning stays enabled on each access port. Even after B replies, leaf1 needs the all-zero entry to send the next unicast frame.

In [Lab 03](../../labs/03-evpn-l2/README.md), [EVPN routes](evpn-route-types.md) supply the remote destinations instead. [The same echo over EVPN](#compare-the-same-echo-over-evpn) shows which process writes each entry.

## Follow one packet through the fabric

```mermaid
flowchart LR
    A["A"] -->|Ethernet| L1["leaf1"]
    L1 -->|"VNI 10010"| S["one spine"]
    S -->|"VNI 10010"| L2["leaf2"]
    L2 -->|Ethernet| B["B"]
```

Linux installs two equal-cost paths to the same destination. The diagram shows the path of one request. A reply can use a different spine. The verifier matches the echo identifier and sequence across all three captures on leaf1.

In the samples below, request 1 with ICMP identifier 9881 enters leaf1 on `eth3` and leaves on `eth1`. Run these commands from the repository root with `tcpdump` installed. The 256-byte snapshots retain the headers. The packet lengths refer to the full frames on the wire.

```bash
tcpdump -nn -e -v -r tests/fixtures/static-access.pcap
tcpdump -nn -e -v -r tests/fixtures/static-uplink.pcap
```

| Layer of the request | Access port | Uplink |
| --- | --- | --- |
| Outer IPv4 | Absent | `10.254.0.11` to `10.254.0.12`, DF set |
| UDP and VXLAN | Absent | Destination port 4789, VNI 10010 |
| Tenant Ethernet | `02:00:00:00:10:11` to `02:00:00:00:10:12` | Same untagged frame |
| Tenant IPv4 | `192.168.10.11` to `192.168.10.12`, DF set | Same 1500-byte packet |

## Compare the same echo over EVPN

Lab 03 keeps the hosts, VNI 10010 and the 1472-byte payload. Decode request 1 on leaf1's uplink in each lab.

```bash
tcpdump -nn -e -v -r tests/fixtures/static-uplink.pcap
tcpdump -nn -e -v -r tests/fixtures/l2-uplink.pcap
```

The [Lab 03 uplink capture](../../tests/fixtures/l2-uplink.pcap) comes from run `e3031627`. Its first two frames hold A's ARP request and B's reply. Frame 3 holds the echo request.

| Request 1 on leaf1's `eth1` | Lab 02 static tunnel | Lab 03 EVPN |
| --- | --- | --- |
| ICMP identifier | 9881 | 62349 |
| Tenant Ethernet | `02:00:00:00:10:11` to `02:00:00:00:10:12` | Same |
| Tenant IPv4 | `192.168.10.11` to `192.168.10.12`, 1500 bytes, DF set | Same |
| UDP and VXLAN | Port 59996 to 4789, VNI 10010 | Same |
| Outer IPv4 | `10.254.0.11` to `10.254.0.12`, 1550 bytes, DF set | Same addresses and length, DF clear |
| Ethernet frame | 1564 bytes | 1564 bytes |

Lab 02 creates `vxlan10010` with `df set`. Lab 03 creates `vx0` without a `df` option, and its outer DF bit is clear. The ICMP identifier, outer IP identification and uplink MAC addresses also differ between these captures. Both requests use the same VNI and VTEP pair. How did leaf1 choose `10.254.0.12` in each lab?

### Which process wrote each forwarding entry?

These rows come from `bridge -j fdb show` on leaf1 after A and B exchanged frames, in Lab 02 run `l2011001` and Lab 03 run `e3031627`. Decide which process wrote each row before you read the list below the table.

| Entry on leaf1 | Lab 02 | Lab 03 |
| --- | --- | --- |
| A's MAC `02:00:00:00:10:11` | `eth3`, not permanent | `eth3`, VLAN 10, not permanent |
| B's MAC `02:00:00:00:10:12` on the bridge | None | `vx0`, VLAN 10, `extern_learn` |
| B's MAC on the VXLAN device | None | `vx0`, `dst 10.254.0.12`, `src_vni 10010`, `self`, `extern_learn` |
| All-zero MAC | `vxlan10010`, `dst 10.254.0.12`, `self`, `permanent` | `vx0`, `dst 10.254.0.12`, `src_vni 10010`, `self`, `permanent` |

The bridge, the bootstrap script and Zebra each play a role.

- The Linux bridge learned A's MAC from the source address of A's frames on `eth3`. Both labs learn MACs on access ports only.
- The Lab 02 bootstrap script wrote the all-zero entry with `bridge fdb append`. Leaf1 never learns B's MAC on that tunnel, so every frame it sends to B uses that entry.
- Zebra wrote B's two Lab 03 entries from B's Type 2 route. The [`extern_learn`](https://man7.org/linux/man-pages/man8/bridge.8.html) flag marks them as learned by a user-space controller.
- Zebra also wrote the Lab 03 all-zero entry from leaf2's Type 3 route, although its flags match a static entry. It appeared before the first host frame and disappeared during the [`imet-withdraw` fault](evpn-route-types.md#type-3-builds-the-flood-list-before-any-host-speaks).

## What changes when a leaf routes the packet?

[Lab 04](../../labs/04-symmetric-irb/README.md) puts B in a different subnet in case A and back in A's subnet in case C. Compare the first echo request in each run. Read the **inner** TTL on the uplink. The outer IP header belongs to the tunnel.

| Capture | B's IP | VNI | Source MAC → destination MAC | TTL |
| --- | --- | --- | --- | ---: |
| [A, leaf1 access](../../tests/fixtures/irb-access.pcap) | `192.168.20.12` | | `02:00:00:00:10:11` → `02:00:00:00:04:01` | 64 |
| [A, leaf1 uplink](../../tests/fixtures/irb-routed.pcap) | `192.168.20.12` | 50001 | `02:00:00:00:04:01` → `02:00:00:00:04:02` | 63 |
| [A, leaf2 access](../../tests/fixtures/irb-egress.pcap) | `192.168.20.12` | | `02:00:00:00:04:02` → `02:00:00:00:10:12` | 62 |
| [C, leaf1 uplink](../../tests/fixtures/irb-stretched.pcap) | `192.168.10.12` | 10010 | `02:00:00:00:10:11` → `02:00:00:00:10:12` | 64 |

The three case A frames all carry ICMP ID 2956, sequence 1. Each leaf routes once and rewrites both MAC addresses. In C, request 3884, sequence 1, crosses the tunnel with the original host MACs. [Follow the route lookup](symmetric-irb.md) to see why A uses a router MAC as the destination inside the tunnel.

## How much MTU does the fabric need?

A 1472-byte ping payload fills a 1500-byte IPv4 packet with an 8-byte ICMP header and a 20-byte IPv4 header. The [VXLAN format](https://www.rfc-editor.org/rfc/rfc7348.html#section-5) adds 50 bytes to that packet in this lab.

| Bytes carried by the underlay IP packet | Bytes |
| --- | ---: |
| Tenant IPv4 packet | 1500 |
| Untagged tenant Ethernet header | 14 |
| VXLAN header | 8 |
| UDP header | 8 |
| Outer IPv4 header | 20 |
| **Required fabric IP MTU** | **1550** |

The uplink capture reports a 1564-byte Ethernet frame. The outer Ethernet header adds another 14 bytes outside the IP MTU. A 1600-byte fabric MTU leaves 50 bytes of headroom. At 1500, the largest inner IPv4 packet that fits is 1450 bytes.

The access port, bridge and VXLAN device must all carry the inner packet. The EVPN [bootstrap](../../templates/linux/router.sh.j2) sets the MTU of `vx0` from the access MTU in the inventory. In Lab 03, check `l2.svd` compares all three devices before sending the first ARP. If the check fails, compare its `expected.mtus` and `observed.mtus` in the run's `results.json`.

In Lab 02 the tunnel sets the outer Don't Fragment (DF) bit independently of the inner DF bit. A full-size request with `ping -M do` tests the normal path. After an ICMP fragmentation-needed message, Linux can reject later sends using its cached path MTU. The [`-M probe` option](https://man7.org/linux/man-pages/man8/ping.8.html) keeps sending DF probes past that local check. This lets the MTU experiment observe where each large request stops.

Read the [two frames from the MTU fault](../../tests/fixtures/static-mtu.pcap) on leaf1's access port.

```bash
tcpdump -nn -r tests/fixtures/static-mtu.pcap
```

Request 27 has identifier 56039. The next frame reports `need to frag (mtu 1450)`. Its source address is B's IP, even though the large request never left leaf1. Expand the ICMP type 3, code 4 message in Wireshark to see the quoted request with the same identifier and sequence. Compare it with the [uplink evidence](../compatibility.md#where-the-static-tunnel-stopped-forwarding) before concluding where the packet stopped.
