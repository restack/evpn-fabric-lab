# When does forwarding recover?

In [Lab 07](../../labs/07-failure-convergence/README.md), losing one EVPN peer
should leave both paths to the remote tunnel endpoint intact. Losing both
uplinks on leaf2 cuts off its hosts. The difference is whether a packet
can still reach the endpoint that owns the destination.

## Which routes survive?

Each leaf and border1 peers with both spines. IPv4 eBGP supplies paths to
loopbacks. Separate iBGP sessions carry EVPN routes through the two spine
route reflectors. The diagram follows advertisements toward leaf1.

```mermaid
flowchart LR
    CE[ce1] -->|IPv4 approved prefix| B[border1]
    B -->|Type 5| S1[spine1]
    B -->|Type 5| S2[spine2]
    L2[leaf2] -->|Type 2| S1
    L2 -->|Type 2| S2
    S1 -->|EVPN| L1[leaf1]
    S2 -->|EVPN| L1
```

Border1 accepts only `203.0.113.0/24` from ce1. It advertises only
hosta's `192.168.10.11/32` back to ce1. Hostc has the same address in
`tenant-b`. Only `tenant-a` has the routed connection to border1.

## Which packets survive?

Both host pairs send from `192.168.10.11` to `192.168.20.12`. The ingress
port selects the tenant VRF. The routed VXLAN packet carries that tenant's
L3VNI. Check the VNI and receiving host in the captures to distinguish
the two flows.

```mermaid
flowchart LR
    A[hosta] -->|tenant-a| L[leaf1]
    C[hostc] -->|tenant-b| L
    L -->|VXLAN| S1[spine1]
    L -->|VXLAN| S2[spine2]
    S1 --> R[leaf2]
    S2 --> R
    R -->|VNI 50001 decapsulated| B[hostb]
    R -->|VNI 50002 decapsulated| D[hostd]
```

A through F refer to hosta through hostf. The arrows show possible request paths. Check each reply separately.
A request on spine1 can return through spine2. A reflector that supplied
a route need not carry the packet.

| Fault | Expected result while the fault holds |
|---|---|
| Shut one EVPN session on leaf1 | One reflected path remains. Both IPv4 next hops remain. A to B continues. |
| Cut the active leaf1 uplink | Leaf1 loses carrier and one equal-cost next hop. A to B recovers through the other spine. |
| Cut all three fabric links on one spine | The surviving spine supplies both transport and EVPN routes. A to B recovers. |
| Isolate leaf2 on both uplinks | Leaf1 loses the usable routes and remote forwarding entries for leaf2. B stays unreachable. A can still reach ce1. |
| Change the import route target for tenant-a on leaf1 | The global EVPN table retains B's route. The VRF loses it. A to B fails while C to D continues. |
| Withdraw the approved prefix at ce1 | Border1 withdraws the Type 5 route. A loses the external destination but can still reach B. |
| Map VLAN 210 to VNI 10211 on leaf1 | The capture shows the wrong VNI for the stretched segment. E to F fails while A to B continues. |

For the optional Bidirectional Forwarding Detection (BFD) comparison,
`silent-link` and `bfd-link` keep carrier up. Ingress filters drop traffic
at both ends of the selected leaf1 uplink. Check both drop counters.
Compare BGP peer loss, next-hop removal, and probe gaps with BFD disabled
and enabled. A carrier-down test would give the routers another signal.

## Why wait for both MAC entries on VNI repair?

Changing the tunnel mapping back to VNI 10210 can restore one direction
first. In the [recorded repair](../../tests/fixtures/README.md#lab-07-reply-on-the-wrong-path),
request 71 reached F. Leaf2 sent the reply to border1. The next reply
reached E. The timing check passed and the path check failed.

The runner now puts E's access VLAN on leaf1 into `learning` while it
restores the mapping. The bridge can learn E's source MAC, and requests
remain visible on the access capture. Forwarding resumes after leaf1 has
F's remote bridge and tunnel entries and leaf2 has both entries for E.
Inspect `fault.state.relearn.json` for the polls and `fault.restore.json`
for the commands. The control flow keeps running on its own VLAN.

The wait counts toward recovery. If either MAC path stays incomplete,
the check fails and cleanup still attempts to restore forwarding. The
[earlier timing samples](../../labs/07-failure-convergence/measurements.md)
predate this step.

## Why can small packets still pass?

The MTU fault reduces the selected spine's link toward leaf2 from 1600
to 1500 bytes. A 1500-byte inner IPv4 packet needs 1550 bytes after
encapsulation. The small control needs only 198 bytes for 148 inner bytes.

In the pilot, the single VXLAN device (SVD) setting `df set` left the
outer Don't Fragment bit clear. The capture contained fragments.
On both uplinks of each access leaf
VTEP, the [runner](../../scripts/convergence_tc.py) adds a `clsact` qdisc.
An egress `flower` filter matches UDP port 4789 between the two VTEPs.
It sets outer DF with `pedit` and updates the IPv4 checksum with `csum`.
Check the bit on the wire and match the ICMP fragmentation-needed quote
to the oversized request. Large probes should fail until repair.

Both streams use A and B. The runner launches the small control half a
probe interval after the large stream. Each still sends every 100 ms.
Use the timestamps on leaf1's access port to measure the actual offset.
If a sequence in the ping log never reached that port, the path check
fails. A packet with no observed send cannot establish a drop at the spine.

## What changes when a MAC moves?

Hoste and hostf share VLAN 210 in VNI 10210. Hostf switches its active
attachment from leaf2 to border1 and sends a gratuitous ARP. Only one
attachment forwards at a time. This tests MAC mobility without EVPN
multihoming. E to F should recover before hostf moves back.

The pilot skipped the pre-fault and post-fault verification calls. These
snapshots show ownership only. From the repository root, read leaf1's
recorded MAC entries in order.

```sh
jq -r '.macs["02:00:00:00:07:12"] | [.remoteVtep, .remoteSequence] | @tsv' \
  tests/fixtures/convergence/old.json \
  tests/fixtures/convergence/moved.json \
  tests/fixtures/convergence/back.json
```

```text
10.254.0.12	0
10.254.0.13	1
10.254.0.12	2
```

The Type 2 mobility sequence increases on both moves. Leaf1 sees leaf2
again at sequence 2. Compare that owner with the bridge forwarding database
(FDB) and the destination of the VXLAN packet.

After the return, leaf2 can have a local bridge entry for hostf and a stale
VXLAN `self` row pointing at border1. The [cleanup](../../scripts/convergence_access.py)
removes that extra tunnel row only when the rest of the checked state
matches. A return to the original port does not reset the sequence.

## How precise is the recovery time?

The runner records command start and finish on a monotonic clock.
It converts capture timestamps to that clock using the measured wall-clock
offset. A successful route poll bounds when the runner saw the new state.
The route may have changed before the poll began. A reply before the first
successful poll cannot establish which event caused recovery.

Probes run every 100 ms with a one-second reply deadline. After a gap,
recovery ends at the first reply in a streak of three. Start at injection
for failover or at repair for an expected outage. Zero observed loss
leaves gaps between probes untested. The [measurements](../../labs/07-failure-convergence/measurements.md)
show individual attempts and deadlines alongside the summaries.
