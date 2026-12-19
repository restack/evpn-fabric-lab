# Lab 06 Zebra build

Run `make build-images LAB=06-evpn-multihoming` at the repository root. BuildKit
downloads [FRR 10.7.1](https://github.com/FRRouting/frr/tree/frr-10.7.1)
and [iproute2 7.3.0](https://www.kernel.org/pub/linux/utils/net/iproute2/).
It checks both SHA-256 digests against [versions.env](../../versions.env). The build
stage needs Alpine packages from the network. The ordinary FRR and host images
still build offline when their base images are cached.

The final stage replaces `/usr/lib/frr/zebra` and adds `/usr/local/sbin/ip`
to the regular router image. It keeps the original bgpd, FRR libraries,
`bridge` and `tc`. Both Zebra binaries report `10.7.1_git`. Identify a run by
its leaf image ID and keep the source revision with it. The image labels
`org.evpn-fabric-lab.zebra.source-sha256` and
`org.evpn-fabric-lab.iproute2.source-sha256` identify the source archives.
The Alpine package repositories can change between builds.

## Remote MACs on leaf3

[The FDB patch](01-remote-nhg.patch) adds `NUD_NOARP` when Zebra installs or
replaces a remote MAC with a nexthop group. Linux 7.0.0-44 rejected the dynamic
VXLAN entry. The self entry now shows `extern_learn static` and the group's
`nhid`. Zebra still owns the group, its members and the withdrawal. Deletion
and single-VTEP entries follow the original code. [Linux commit 7308ef8b4a67](https://github.com/torvalds/linux/commit/7308ef8b4a6779a39f68d053c19b53a5c584a663)
addresses the rejection upstream.

## DF and split horizon on the attachment leaves

[The bridge-port patch](02-bridge-port.patch) handles Zebra's
`DPLANE_OP_BR_PORT_UPDATE` on Linux. The queue carries the VXLAN device
and VNI alongside the access ifindex, DF state and active peer. Zebra
finishes the preceding Netlink batch and checks the kernel acknowledgement
for each update before completing the bridge-port operation.

The bootstrap provides empty `clsact` qdiscs on the VXLAN device and bond.
Zebra sets unicast, broadcast and multicast flooding on the bond according
to the DF election. It closes flooding before a non-DF update and opens it
after a successful DF update. When a peer joins, Zebra installs three TC
filters in reverse path order so the egress policy is ready before marking.

| Device and priority | Match | Action |
| --- | --- | --- |
| VXLAN ingress 100 | Source VTEP of the other active PE and local VNI | Set skb mark bit 30, preserving the other bits |
| Bond egress 101 | VXLAN input, individual destination MAC and `l2_miss 0` | Pass known unicast |
| Bond egress 102 | VXLAN input with bit 30 set | Drop the remaining peer traffic |

The bridge strips tunnel metadata before bond egress. Marking before the
VLAN lookup preserves the peer identity. Checking the group bit also
excludes broadcasts from the known-unicast exception. With no active peer,
Zebra removes the three handles in order. If the peer mark cannot be
removed, both egress filters stay in place. If removal of the drop rule
fails, Zebra retains the known-unicast exception.

Use only with Lab 06's single ES, one VNI, one access bond per PE, one
IPv4 peer and `redirect-off`. Reserve bit 30, initially clear, and the three
filter priorities. Flood flags affect the whole bond. The tests cover
unregistered multicast and use the receiving bridge's FDB to classify
unknown unicast. Registered multicast, multiple segments and IRB on this
ES are outside the experiment. Updates are sequential. On a failed update
the DF asks Linux to disable all three flood flags. That request can also
fail, leaving the previous state in place. Check the flags and filters
alongside `show zebra dplane` and the Zebra log. A later ES event can
reapply the policy. There is no automatic retry.

## Member repair

The original `ip` in the router image lacks the
[`lacp_strict` bonding option](https://www.kernel.org/doc/html/latest/networking/bonding.html).
The new binary sets `min_links 1 lacp_strict on` on leaf1 and leaf2.
The kernel can then hold carrier down while the member negotiates LACP.
Zebra uses carrier to decide when the attachment can rejoin the segment.
The verifier reads both settings back from Linux. Use a host kernel with
this option. Even when local carrier is up, the partner may still be
negotiating, so check delivery at both ends after each repair.

With `redirect-off`, Zebra temporarily points the failed PE's synchronized
MAC at a group containing just its peer. [The repair patch](03-withdraw-self.patch)
records that group's ID on the local MAC. After queuing the move of the
bridge master back to the bond, Zebra queues a self-only delete on the
VXLAN device for that MAC and source VNI. It checks that the local ES is
up and the group ID still matches. [Linux selects the row by MAC and
source VNI](https://github.com/torvalds/linux/blob/v7.0/drivers/net/vxlan/vxlan_core.c#L1273-L1327).
Only Zebra should write these entries. The verifier requires the one-peer
group during the cut and rejects a leftover self entry on either active PE.

The master move and self deletion are separate kernel requests. If only
one succeeds, the fallback can disappear too early or persist after repair.
The marker tracks queueing and is lost on restart. Zebra counts errors
but does not retry the deletion. Check both FDB rows before relying on
recovery and redeploy the lab if they disagree.

Apply the patches in lexical order to the pinned source. They follow
[FRR's license](https://github.com/FRRouting/frr/blob/frr-10.7.1/COPYING).
