# Lab 02 · Carry Ethernet over a routed fabric

Why does a unicast packet to B still need a flood entry after A has learned B's MAC address?

[Prepare the host](../../README.md#prepare-the-host) and start from the repository root. This lab builds the same IPv4 fabric as [Lab 01](../01-l3-clos/README.md). The leaves connect the hosts through a static [Linux VXLAN tunnel](https://docs.kernel.org/7.0/networking/vxlan.html). The routers run eBGP for IPv4 only. No EVPN session distributes the remote MAC addresses.

| Endpoint | Tenant address | Tenant MAC | Leaf and access port | VTEP |
| --- | --- | --- | --- | --- |
| A (`hosta`) | `192.168.10.11/24` | `02:00:00:00:10:11` | leaf1 `eth3` | `10.254.0.11` |
| B (`hostb`) | `192.168.10.12/24` | `02:00:00:00:10:12` | leaf2 `eth3` | `10.254.0.12` |

## Inspect the tunnel before the first ping

Run these blocks in order in the same shell. Each deployment has a fresh run ID.

```bash
LAB=02-static-vxlan
RUN_ID=l2$(date +%s)
export LAB RUN_ID
make preflight
make render
make up
leaf1=clab-efl-l2-$RUN_ID-leaf1
leaf2=clab-efl-l2-$RUN_ID-leaf2
hosta=clab-efl-l2-$RUN_ID-hosta
for leaf in "$leaf1" "$leaf2"; do
    docker exec "$leaf" ip -d link show vxlan10010
    docker exec "$leaf" bridge -d link show dev vxlan10010
    docker exec "$leaf" bridge fdb show dev vxlan10010
done
```

Find the one `dst` row on each leaf. Leaf1 already has `00:00:00:00:00:00 dst 10.254.0.12 self permanent`. Leaf2 points back to `10.254.0.11`. The [bootstrap script](../../templates/linux/router.sh.j2) installs both entries. Each device has VNI 10010, UDP destination port 4789 and `df set`. Look for `nolearning` on the tunnel and `learning off` on its port in bridge `br10`.

## Follow the route and the frame

```bash
make verify
docker exec "$leaf1" vtysh -c 'show bgp ipv4 unicast 10.254.0.12/32'
docker exec "$leaf1" vtysh -c 'show ip route 10.254.0.12/32'
docker exec "$leaf1" ip route show 10.254.0.12/32
docker exec "$leaf1" vtysh -c 'show bgp l2vpn evpn summary json'
docker exec "$hosta" ip neigh show to 192.168.10.12 dev eth1
docker exec "$leaf1" bridge fdb show br br10
docker exec "$leaf1" bridge fdb show dev vxlan10010
```

1. Leaf2 advertises `10.254.0.12/32`. Both spines send it to leaf1 with AS path `65000 65102`. Zebra installs the two equal-cost next hops `10.0.0.0` and `10.0.0.2` in Linux. The EVPN summary is empty.
2. A learns B's MAC through ARP. Leaf1 learns A on the local access port. Look for A's MAC on `eth3` and the all-zero destination on `vxlan10010`. The remote MAC stays absent from leaf1's forwarding database (FDB).
3. The bridge floods the unknown unicast frame to the tunnel. The VXLAN device uses the all-zero entry to choose leaf2. Leaf2 removes the VXLAN header and delivers the original Ethernet frame to B.

`make verify` sends a full-size IPv4 echo request five times with `ping -M do -s 1472` and checks reachability in both directions. Compare the access capture on `eth3` with **both** uplinks on leaf1. Each request takes one path. A reply can take the other. The verifier checks the MTU on every fabric interface. A single flow may never send a full-size packet through the second spine.

In one run on the tested host, all five requests crossed spine2 and the replies crossed spine1. Each count below comes from a separate capture on leaf1.

| Port | Echo requests | Echo replies |
| --- | ---: | ---: |
| `eth3` to A | 5 | 5 |
| `eth1` to spine1 | 0 | 5 |
| `eth2` to spine2 | 5 | 0 |

```bash
run=artifacts/$LAB/$RUN_ID
find "$run/verify" -name '*.pcap' -print
```

Open `leaf1/static.vxlan-capture/decoded.json` under the verification timestamp. Compare the inner MACs, IP addresses, ICMP identifier and sequence. On the uplink, expect outer IPv4 `10.254.0.11` to `10.254.0.12`, UDP destination 4789, VNI 10010 and an outer IP length of 1550 bytes. The [sample captures from a different run](../../docs/concepts/vxlan.md#follow-one-packet-through-the-fabric) show one request before and after encapsulation.

## Break one thing at a time

```bash
for scenario in flood-entry-down vni-mismatch mtu-too-small; do
    make fault SCENARIO="$scenario" || break
done
make collect
make down
```

Each fault command verifies the baseline, starts numbered host probes and a separate small ping between VTEPs, applies the change and restores the lab before verifying it again. A **passing fault test** observes the expected host outage while the VTEP ping continues to work. Follow the failed traffic to its last observation.

| Scenario | Change | What the captures must show |
| --- | --- | --- |
| `flood-entry-down` | Delete leaf1's all-zero mapping and clear A's cached neighbor for B. | A's ARP request reaches leaf1's access port. Neither uplink carries it to B. |
| `vni-mismatch` | Switch leaf2 to VNI 10011. | A's requests reach leaf2 in VNI 10010 and stop there. The four reverse probes from B leave leaf2 in VNI 10011. |
| `mtu-too-small` | Lower both ends of all four fabric links to 1500. Leave the tenant MTU at 1500 and outer DF set. | Small host packets still cross. The large DF request reaches leaf1. Neither uplink carries it intact or in fragments. |

The kernel on the [tested stack](../../docs/compatibility.md) rejects an in-place VNI change. The test keeps the original device down while a temporary device uses VNI 10011. During the MTU test, `ping -M probe` keeps sending large requests despite cached path MTU information. Leaf1 can report an ICMP fragmentation-needed error with a next-hop MTU of 1450. The runner restores the fabric MTUs and clears cached path MTUs inside the disposable lab before testing `-M do` again.

## Read the evidence

Open `$run/results.json`. Check `pre`, `inject` and `post` separately. Each attempt has its own directory under `$run/faults/<scenario>/`. The files remain available after teardown.

| Question | Evidence in one attempt |
| --- | --- |
| Which commands changed the lab, and when did repair start? | `events.json` lists the commands in order. Look for the first restore command and its outcome. |
| Did the routed fabric stay up while the tenant lost traffic? | Compare the numbered host probes in `probe.log` with the VTEP probes in `control.log`. Their JSON files show losses and [recovery times](../../docs/compatibility.md#how-recovery-is-measured). |
| Where did the frame stop? | Compare `wire-<leaf>-eth3.pcap` with `eth1` and `eth2` on the same leaf. Each capture has a decoded JSON file and a tcpdump log. Use leaf2 for the VNI mismatch and leaf1 for the other two tests. |

For example, open the access capture from `mtu-too-small`. Find a 1500-byte request and an ICMP type 3, code 4 error quoting that request's identifier and sequence. On the tested host the error advertised 1450. A silent drop is also possible. In either case, look for the successful small exchanges on the uplinks.

If the VTEP ping fails, check the /32 and its next hops first. If only ARP fails, compare the two `dst` entries, then the VNI and bridge membership. If small packets pass, check MTU and DF on the access and fabric sides. For a failed baseline ping, search the access packets in `decoded.json` for `icmp-frag-needed` and `next_hop_mtu`. A capture limited to UDP port 4789 can miss noninitial IP fragments.

The loop stops at the first failed test so the next fault cannot obscure its evidence. If you interrupt a fault, check `fault.restore` in the attempt's `checks.json` and the `post` result in `results.json`. The first records which repair commands succeeded. The second tests forwarding again. If the shell stops before cleanup, run `make collect` while the lab is up, then `make down`. Start a fresh run if repair failed.

The [Phase 0 experiment](../00-compatibility/README.md) shows how EVPN supplies the flood destination and the remote MAC that this experiment leaves unknown.
