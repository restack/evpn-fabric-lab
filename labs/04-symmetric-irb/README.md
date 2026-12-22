# Lab 04 · Route tenant traffic with symmetric IRB

How does a leaf route to a subnet that has no local access port?

[Prepare the host](../../README.md#prepare-the-host) and start from the repository root. The inspection steps also use `jq` and `tcpdump` on the host. Lab 04 keeps the fabric and EVPN sessions of [Lab 03](../03-evpn-l2/README.md) and adds the tenant VRF `tenant-a` to each VTEP. The VRF owns L3 VNI 50001 and route target (RT) `65530:50001`. [Symmetric IRB](../../docs/concepts/symmetric-irb.md) explains the tables and identifiers that the commands print.

Each case is a separate lab with its own deployment, so a stretched VLAN or an external route cannot hide a failure in the routed path. Run the cases in order and tear each one down before you start the next.

| Case | `LAB` | Hosts | Path from A | Fault scenarios |
| --- | --- | --- | --- | --- |
| A | `04-symmetric-irb` | A on leaf1 VLAN 10, B on leaf2 VLAN 20 | Routed to B in VNI 50001 | `l3vni-unbind`, `l3rt-mismatch` |
| B | `04-irb-external` | A and B as in case A, border1 and ce1 | Routed to `203.0.113.1` behind ce1 in VNI 50001 | `type5-withdraw` |
| C | `04-irb-stretched` | A on leaf1 VLAN 10, B on leaf2 VLAN 10 | Bridged to B in VNI 10010 | None |

B keeps its MAC and leaf2 port `eth3` in every case. Case C moves B into A's VLAN, VNI and subnet.

| Endpoint | MAC | Port | Cases A and B | Case C |
| --- | --- | --- | --- | --- |
| A (`hosta`) | `02:00:00:00:10:11` | leaf1 `eth3` | `192.168.10.11/24`, VLAN 10, VNI 10010, gateway `192.168.10.1` | Same as cases A and B |
| B (`hostb`) | `02:00:00:00:10:12` | leaf2 `eth3` | `192.168.20.12/24`, VLAN 20, VNI 10020, gateway `192.168.20.1` | `192.168.10.12/24`, VLAN 10, VNI 10010, gateway `192.168.10.1` |

Each VTEP has its own router MAC and an L3 route distinguisher (RD) built from its router ID and the L3 VNI. In cases A and B, each leaf also answers for its access gateway with its router MAC. In case C, both leaves answer for `192.168.10.1` with the anycast gateway MAC `02:00:00:00:00:0a`.

| VTEP | Address | Router MAC | L3 RD | Cases |
| --- | --- | --- | --- | --- |
| leaf1 | `10.254.0.11` | `02:00:00:00:04:01` | `10.255.0.11:50001` | A, B and C |
| leaf2 | `10.254.0.12` | `02:00:00:00:04:02` | `10.255.0.12:50001` | A, B and C |
| border1 | `10.254.0.13` | `02:00:00:00:04:03` | `10.255.0.13:50001` | B |

The sample output comes from development runs on 2026-12-18. Runs `i4a1007357d`, `i4b100619dd` and `i4c100800be` supplied the verification samples. Runs `a1797591592` and `b1797591689` supplied the fault samples. Your run ID, timestamps, echo IDs and neighbor states will differ. The uplink that carries a flow, the number of lost probes and the recovery time can also differ.

## Case A · Route between subnets on two leaves

### Deploy and read the tenant configuration

Run every block of a case in the same shell. Exporting `LAB` and `RUN_ID` makes each `make` command select this deployment. The run ID starts with the case letter and adds the Unix time.

```bash
export LAB=04-symmetric-irb RUN_ID=a$(date +%s)
make preflight
make render
make up
run=artifacts/$LAB/$RUN_ID
leaf1=clab-efl-i4a-$RUN_ID-leaf1 leaf2=clab-efl-i4a-$RUN_ID-leaf2
hosta=clab-efl-i4a-$RUN_ID-hosta hostb=clab-efl-i4a-$RUN_ID-hostb
```

Preflight also checks the `vrf` module and `CONFIG_NET_L3_MASTER_DEV`. Read the tenant part of leaf1's configuration.

```bash
sed -n '/^vrf tenant-a/,/^exit-vrf/p; /^router bgp .* vrf tenant-a/,/^exit$/p' "$run/leaf1/frr.conf"
grep -E 'tenant-a|table 1001|4001|vlan10' "$run/leaf1/bootstrap.sh"
```

```text
vrf tenant-a
 vni 50001
exit-vrf
router bgp 65101 vrf tenant-a
 bgp router-id 10.255.0.11
 no bgp default ipv4-unicast
 address-family l2vpn evpn
  rd 10.255.0.11:50001
  route-target import 65530:50001
  route-target export 65530:50001
 exit-address-family
exit
ip link add tenant-a type vrf table 1001
ip link set tenant-a up
ip route add table 1001 unreachable default metric 4278198272
bridge vlan add dev vx0 vid 4001
bridge vlan add dev vx0 vid 4001 tunnel_info id 50001
bridge vlan add dev br0 vid 4001 self
ip link add link br0 name vlan4001 address 02:00:00:00:04:01 type vlan id 4001
ip link set vlan4001 master tenant-a addrgenmode none
ip link set vlan4001 up
ip link add link br0 name vlan10 address 02:00:00:00:04:01 type vlan id 10
ip link set vlan10 master tenant-a addrgenmode none
ip link set vlan10 up
ip addr add 192.168.10.1/24 dev vlan10
```

The configuration has four parts.

- [`vni 50001` under `vrf tenant-a`](https://docs.frrouting.org/en/stable-10.7/evpn.html#frr-configuration) binds the L3 VNI to the VRF. The tenant BGP instance has its own RD and imports and exports `65530:50001`.
- The tenant BGP instance has no `advertise ipv4 unicast` statement. Case A originates no Type 5 route, so leaf1 can reach B only through B's Type 2 route.
- VLAN 4001 maps to VNI 50001 on `vx0`. The L3 SVI `vlan4001` has no address. The access SVI `vlan10` holds the gateway address. Both SVIs use leaf1's router MAC and belong to `tenant-a`.
- Table 1001 ends in an unreachable default. A missing tenant route fails inside the VRF and never falls through to the main table.

Leaf2 has the same layout with VLAN 20, VNI 10020 and `192.168.20.1/24`. Neither leaf carries the other leaf's access VLAN.

### Verify the routed path

```bash
make verify
```

The verifier checks the underlay, the EVPN sessions and the VRF and VNI bindings on each leaf. Before it checks the tenant routes, each host pings its own gateway. Each leaf then learns its host's IP binding and advertises a MAC/IP Type 2 route. When every check passes, A pings B three times. The verifier captures the echoes on leaf1's access port, on both leaf1 uplinks and on leaf2's access port. For the checks saved in run `i4a1007357d`, the CLI prints these lines after `PASS verify baseline`.

```text
  leaf1 reaches 10.254.0.12/32 via 10.0.0.0 on eth1, 10.0.0.2 on eth2
  leaf2 reaches 10.254.0.11/32 via 10.0.0.4 on eth1, 10.0.0.6 on eth2
  leaf1 received MAC/IP Type 2 route [2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12] with RD 10.255.0.12:10020, RTs 65530:10020, 65530:50001, router MAC 02:00:00:00:04:02 and VTEP 10.254.0.12, reflected by 10.255.0.1, 10.255.0.2
  leaf1 matched 18 echo packets for the ping from 192.168.10.11 to 192.168.20.12 (VNI 50001 on the uplinks). Requests carried 02:00:00:00:10:11 -> 02:00:00:00:04:01 TTL 64 at leaf1 eth3; 02:00:00:00:04:01 -> 02:00:00:00:04:02 TTL 63 at leaf1 eth1+eth2; 02:00:00:00:04:02 -> 02:00:00:00:10:12 TTL 62 at leaf2 eth3
```

The 18 packets are three requests and three replies at each of three points. `eth1+eth2` counts both uplinks together, because either one can carry the flow.

Cases B and C also check that each uplink capture can see traffic. The leaf sends one separate underlay ping per interface. Each tap must record its own outbound echo request to the expected VTEP. Replies may take a different uplink. Tenant traffic can still use a single uplink.

### Follow B's route into leaf1's tenant tables

Learned host entries can age out while the hosts stay idle. Run these commands soon after `make verify`, or run `make verify` again first.

```bash
for leaf in "$leaf1" "$leaf2"; do
	docker exec "$leaf" vtysh -c 'show vrf vni json' | jq -c '.vrfs[]'
	docker exec "$leaf" bridge -j vni show | jq -c '[.[].vnis[].vni]'
done
```

```text
{"vrf":"tenant-a","vni":50001,"vxlanIntf":"vx0","sviIntf":"vlan4001","state":"Up","routerMac":"02:00:00:00:04:01"}
[10010,50001]
{"vrf":"tenant-a","vni":50001,"vxlanIntf":"vx0","sviIntf":"vlan4001","state":"Up","routerMac":"02:00:00:00:04:02"}
[10020,50001]
```

Each leaf binds VNI 50001 to `tenant-a` with its own router MAC. Leaf1 has no VNI 10020, and leaf2 has no VNI 10010.

Follow B's address from leaf1's EVPN table to the kernel.

```bash
docker exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route detail type 2 json' |
	jq -r '."10.255.0.12:10020" | to_entries[] | select(.key | startswith("[2]")) | .key as $route
		| .value.paths[][] | "\($route) \(.peer.peerId) \(.vni) \(.extendedCommunity.string)"'
docker exec "$leaf1" vtysh -c 'show bgp vrf tenant-a ipv4 unicast json' |
	jq -r '.routes | to_entries[] | .key as $prefix | .value[] | "\($prefix) from \(.peerId) via \(.nexthops[0].ip)"'
docker exec "$leaf1" ip -j route show vrf tenant-a | jq -c '.[] | {type, dst, gateway, dev} | with_entries(select(.value != null))'
docker exec "$leaf1" ip -j neigh show vrf tenant-a | jq -c '.[] | {dst, dev, lladdr, state}'
docker exec "$leaf1" bridge -j fdb show | jq -c '.[] | select(.mac == "02:00:00:00:04:02") | {ifname, vlan, dst, src_vni, flags} | with_entries(select(.value != null))'
```

```text
[2]:[0]:[48]:[02:00:00:00:10:12] 10.255.0.1 10020 RT:65530:10020 ET:8
[2]:[0]:[48]:[02:00:00:00:10:12] 10.255.0.2 10020 RT:65530:10020 ET:8
[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12] 10.255.0.1 10020/50001 RT:65530:10020 RT:65530:50001 ET:8 Rmac:02:00:00:00:04:02
[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12] 10.255.0.2 10020/50001 RT:65530:10020 RT:65530:50001 ET:8 Rmac:02:00:00:00:04:02
192.168.20.12/32 from 10.255.0.1 via 10.254.0.12
192.168.20.12/32 from 10.255.0.2 via 10.254.0.12
{"type":"unreachable","dst":"default"}
{"dst":"192.168.10.0/24","dev":"vlan10"}
{"dst":"192.168.20.12","gateway":"10.254.0.12","dev":"vlan4001"}
{"dst":"10.254.0.12","dev":"vlan4001","lladdr":"02:00:00:00:04:02","state":["NOARP"]}
{"dst":"192.168.10.11","dev":"vlan10","lladdr":"02:00:00:00:10:11","state":["REACHABLE"]}
{"ifname":"vx0","vlan":4001,"flags":["extern_learn"]}
{"ifname":"vx0","dst":"10.254.0.12","src_vni":50001,"flags":["self","extern_learn"]}
```

Each line of the output answers one question.

- B's MAC-only route carries only the L2 RT and VNI 10020. Leaf1 has no VNI 10020, so the route stays in the global EVPN table.
- B's MAC/IP route adds the L3 RT, the L3 VNI and leaf2's router MAC. The L3 RT imports `192.168.20.12/32` into `tenant-a` from both reflectors.
- The kernel route sends B's address through `vlan4001` to `10.254.0.12`. The neighbor entry resolves that next hop to leaf2's router MAC. The two FDB rows send the router MAC through `vx0` to `10.254.0.12` in VNI 50001.

Each host resolved its own gateway to its own leaf's router MAC.

```bash
for host in "$hosta" "$hostb"; do
	docker exec "$host" ip -j neigh show | jq -c '.[] | select(.dst | endswith(".1")) | {dst, lladdr, state}'
done
```

```text
{"dst":"192.168.10.1","lladdr":"02:00:00:00:04:01","state":["REACHABLE"]}
{"dst":"192.168.20.1","lladdr":"02:00:00:00:04:02","state":["REACHABLE"]}
```

[Case A in the concept page](../../docs/concepts/symmetric-irb.md#case-a-routes-through-the-tenants-l3vni) explains each label, RT and kernel entry. [A MAC-VRF bridges and an IP-VRF routes](../../docs/concepts/rd-rt-vrf.md#a-mac-vrf-bridges-and-an-ip-vrf-routes) explains why each RT selects a different table.

### Compare the echo at each hop

The verifier saved a capture and a decoded JSON file for each tap. Print the first request at each tap.

```bash
v=$(ls -d "$run"/verify/* | tail -n 1)
for tap in leaf1/irb.wire.hosts/eth3 leaf1/irb.wire.hosts/eth1 leaf1/irb.wire.hosts/eth2 leaf2/irb.wire.hosts/eth3; do
	jq -r --arg tap "$tap" '.[] | select(.kind == "icmp-echo-request" and .icmp_seq == 1)
		| [$tap, .vni // "-", .inner_src_mac, .inner_dst_mac, .inner_ttl] | @tsv' "$v/$tap.json"
done
for uplink in eth1 eth2; do
	tcpdump -nn -e -v -t -c 1 -r "$v/leaf1/irb.wire.hosts/$uplink.pcap" 'src host 10.254.0.11'
done
```

```text
leaf1/irb.wire.hosts/eth3	-	02:00:00:00:10:11	02:00:00:00:04:01	64
leaf1/irb.wire.hosts/eth1	50001	02:00:00:00:04:01	02:00:00:00:04:02	63
leaf2/irb.wire.hosts/eth3	-	02:00:00:00:04:02	02:00:00:00:10:12	62
reading from file artifacts/04-symmetric-irb/i4a1007357d/verify/20261218T100739753855Z/leaf1/irb.wire.hosts/eth1.pcap, link-type EN10MB (Ethernet), snapshot length 256
aa:c1:ab:3b:ba:5e > aa:c1:ab:a5:1a:57, ethertype IPv4 (0x0800), length 1564: (tos 0x0, ttl 64, id 29802, offset 0, flags [none], proto UDP (17), length 1550)
    10.254.0.11.54759 > 10.254.0.12.4789: VXLAN, flags [I] (0x08), vni 50001
02:00:00:00:04:01 > 02:00:00:00:04:02, ethertype IPv4 (0x0800), length 1514: (tos 0x0, ttl 63, id 0, offset 0, flags [DF], proto ICMP (1), length 1500)
    192.168.10.11 > 192.168.20.12: ICMP echo request, id 2956, seq 1, length 1480
reading from file artifacts/04-symmetric-irb/i4a1007357d/verify/20261218T100739753855Z/leaf1/irb.wire.hosts/eth2.pcap, link-type EN10MB (Ethernet), snapshot length 256
```

Leaf1 routes A's frame and rewrites both MACs. It sends the frame from its router MAC to leaf2's router MAC in VNI 50001 and lowers the TTL to 63. Leaf2 routes it again onto VLAN 20 and lowers the TTL to 62. In this run, every request crossed `eth1`, and the `eth2` capture was empty. The outer MACs belong to the veth pair and change with each deployment.

### Break the L3 VNI binding, then the L3 RT

```bash
for scenario in l3vni-unbind l3rt-mismatch; do
	make fault SCENARIO="$scenario" || break
done
```

Each fault command verifies the baseline first. It starts numbered probes from A to B and a control ping from `10.254.0.11` to `10.254.0.12`. Both hosts ping their gateways before injection. The control tests the underlay between the VTEPs. It does not continuously test either host's access link.

The runner applies one change on leaf1, restores it and verifies the baseline again. It saves FRR and kernel state on both leaves before, during and after the change.

| Scenario | Change on leaf1 | Probes from A to B | Control |
| --- | --- | --- | --- |
| `l3vni-unbind` | `no vni 50001` under `vrf tenant-a` | Lost until repair | Continues |
| `l3rt-mismatch` | Tenant BGP instance adds import RT `65530:50011`, then removes `65530:50001` | Lost until repair | Continues |

The CLI names the file that holds the state during the fault and the loss of each stream. Run `a1797591592` printed these lines for `l3vni-unbind`.

```text
  leaf1,leaf2 state during the fault is saved in faults/l3vni-unbind/20261218T110027Z-7a83/fault.state.during/observed.json (matched 0.344 s after injection finished on poll 2)
  leaf1,leaf2 matched the restored state 0.393 s after repair began on poll 2
  hosta lost 39/39 probes during the fault (0 duplicates), 29/29 after 1 s of settling
  First ICMP errors since probe start came from 192.168.10.1 at 2.327 s
  hosta lost 2/22 probes after repair (0 duplicates), first sustained reply after 0.286 s
  leaf1 lost 0/39 VTEP control probes during the fault (0 duplicates)
  leaf1 lost 0/22 VTEP control probes after repair (0 duplicates)
```

Compare the saved state of both leaves in each phase.

```bash
for scenario in l3vni-unbind l3rt-mismatch; do
	attempt=$(ls -d "$run/faults/$scenario"/* | tail -n 1)
	echo "$attempt"
	for phase in before during after; do
		jq -r --arg phase "$phase" 'def show: if length == 0 then "-" else join(",") end;
			to_entries[] | .key as $leaf | .value | [
				$phase, $leaf, (.vrf | keys | show), .vni.type, (.vni.import | show),
				(.evpn[][][0] | (.rts | show), (.rmac | show)), (.rib.routes | keys | show)
			] | @tsv' "$attempt/fault.state.$phase/observed.json"
	done
done
```

Each row starts with the phase and the leaf. The next three columns show the VRF bound to VNI 50001, the type of VNI 50001 and its import RT. The last three show the RTs and router MAC on the other host's MAC/IP route and the routes imported into `tenant-a`. Run `a1797591592` printed these rows.

```text
artifacts/04-symmetric-irb/a1797591592/faults/l3vni-unbind/20261218T110027Z-7a83
before	leaf1	tenant-a	L3	65530:50001	65530:10020,65530:50001	02:00:00:00:04:02	192.168.20.12/32
before	leaf2	tenant-a	L3	65530:50001	65530:10010,65530:50001	02:00:00:00:04:01	192.168.10.11/32
during	leaf1	-	L2	65101:50001	65530:10020,65530:50001	02:00:00:00:04:02	-
during	leaf2	tenant-a	L3	65530:50001	65530:10010	-	-
after	leaf1	tenant-a	L3	65530:50001	65530:10020,65530:50001	02:00:00:00:04:02	192.168.20.12/32
after	leaf2	tenant-a	L3	65530:50001	65530:10010,65530:50001	02:00:00:00:04:01	192.168.10.11/32
artifacts/04-symmetric-irb/a1797591592/faults/l3rt-mismatch/20261218T110102Z-43af
before	leaf1	tenant-a	L3	65530:50001	65530:10020,65530:50001	02:00:00:00:04:02	192.168.20.12/32
before	leaf2	tenant-a	L3	65530:50001	65530:10010,65530:50001	02:00:00:00:04:01	192.168.10.11/32
during	leaf1	tenant-a	L3	65530:50011	65530:10020,65530:50001	02:00:00:00:04:02	-
during	leaf2	tenant-a	L3	65530:50001	65530:10010,65530:50001	02:00:00:00:04:01	192.168.10.11/32
after	leaf1	tenant-a	L3	65530:50001	65530:10020,65530:50001	02:00:00:00:04:02	192.168.20.12/32
after	leaf2	tenant-a	L3	65530:50001	65530:10010,65530:50001	02:00:00:00:04:01	192.168.10.11/32
```

The before and after rows match in both attempts. Only the `during` rows change.

| Scenario | What leaf1 loses | What leaf2 loses | Where the probes stop |
| --- | --- | --- | --- |
| `l3vni-unbind` | The VRF binding. FRR now lists VNI 50001 as an L2 VNI with the automatic RT `65101:50001`. B's route stays valid with both RTs, but `192.168.20.12/32` leaves the tenant tables. | A's route now carries only `65530:10010` and VNI 10010, with no router MAC. `192.168.10.11/32` leaves the tenant tables. | At leaf1. Leaf2 has also lost its route back to A. |
| `l3rt-mismatch` | `192.168.20.12/32`. B's route stays valid with both RTs, but neither RT matches the new import RT. | Nothing | At leaf1. Leaf2 still routes to A. |

In both faults, leaf1 still receives B's MAC/IP route from both reflectors, and the VTEP control loses no probe. The route stops at the import into the IP-VRF. Lab 03's `rt-mismatch` stopped the MAC-VRF import the same way. See [the RT decides the import](../../docs/concepts/evpn-route-types.md#the-rt-decides-the-import).

### Clean up case A

```bash
make collect
make down
```

Run both commands even when an earlier step failed. `make collect` saves a snapshot of every node while the lab is up. `make down` removes only this run and keeps `$run`.

## Case B · Exchange filtered prefixes with ce1

To put ce1 in another VM, follow [Run the external CE in EVE-NG](eve-ng.md). That variant keeps seven nodes in Containerlab and checks the return route on EVE. The steps below run all eight nodes locally.

### Deploy and read the CE policy

```bash
export LAB=04-irb-external RUN_ID=b$(date +%s)
make preflight
make render
make up
run=artifacts/$LAB/$RUN_ID
leaf1=clab-efl-i4b-$RUN_ID-leaf1 border1=clab-efl-i4b-$RUN_ID-border1 ce1=clab-efl-i4b-$RUN_ID-ce1
```

Border1 is a third VTEP with L3 VNI 50001 and no access VLAN. It peers with ce1 inside `tenant-a` over `10.1.0.0/31`. Read the CE policy on both routers.

```bash
grep -E '^ip prefix-list (APPROVED|RETURN)|APPROVED-ONLY|match ip|10\.1\.0\.1 (prefix-list|soft)' "$run/border1/frr.conf"
grep -E 'prefix-list|network' "$run/ce1/frr.conf"
```

```text
ip prefix-list APPROVED seq 10 permit 203.0.113.0/24
ip prefix-list RETURN seq 10 permit 192.168.10.11/32
route-map APPROVED-ONLY permit 10
 match ip address prefix-list APPROVED
  neighbor 10.1.0.1 soft-reconfiguration inbound
  neighbor 10.1.0.1 prefix-list APPROVED in
  neighbor 10.1.0.1 prefix-list RETURN out
  advertise ipv4 unicast route-map APPROVED-ONLY
ip prefix-list SEND seq 10 permit 203.0.113.0/24
ip prefix-list SEND seq 20 permit 198.51.100.0/24
ip prefix-list RETURN seq 10 permit 192.168.10.11/32
  network 203.0.113.0/24
  network 198.51.100.0/24
  neighbor 10.1.0.0 prefix-list SEND out
  neighbor 10.1.0.0 prefix-list RETURN in
```

Ce1 originates and sends both `203.0.113.0/24` and `198.51.100.0/24`, so the rejection exercises a real policy. Three filters on border1 decide which routes cross each boundary.

| Boundary | Filter on border1 | Permits |
| --- | --- | --- |
| ce1 to border1 | `neighbor 10.1.0.1 prefix-list APPROVED in` | `203.0.113.0/24` |
| Tenant VRF to EVPN | `advertise ipv4 unicast route-map APPROVED-ONLY` | `203.0.113.0/24` as a Type 5 route |
| border1 to ce1 | `neighbor 10.1.0.1 prefix-list RETURN out` | A's host route `192.168.10.11/32` |

Ce1 accepts only the `RETURN` prefix in. Leaf1 and leaf2 have no `advertise ipv4 unicast` statement, so border1 is the only Type 5 origin.

These steps keep both filters in place. To see how the export filter protects leaf1 when the ingress policy changes, read the [separate integration experiment](../../docs/compatibility.md#what-does-the-second-ce-filter-stop).

### Verify both filters and the return route

```bash
make verify
```

The verifier adds the CE session, prefix filters and return route to the checks from case A. It reads the Type 5 table on every fabric node. After A pings B, A pings `203.0.113.1` and `198.51.100.1` while taps listen on leaf1, border1 and ce1. These lines from run `b1797591689` follow the six ECMP paths.

```text
  leaf1 received MAC/IP Type 2 route [2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12] with RD 10.255.0.12:10020, RTs 65530:10020, 65530:50001, router MAC 02:00:00:00:04:02 and VTEP 10.254.0.12, reflected by 10.255.0.1, 10.255.0.2
  leaf1 received IP prefix Type 5 route [5]:[0]:[24]:[203.0.113.0] with RD 10.255.0.13:50001, RT 65530:50001, router MAC 02:00:00:00:04:03 and VTEP 10.254.0.13, reflected by 10.255.0.1, 10.255.0.2
  border1 accepted 203.0.113.0/24 from the CE, filtered 1 of 2 received prefixes and kept 198.51.100.0/24 out of the VRF table
  border1 imported 192.168.10.11/32 via VTEP 10.254.0.11, reflected by 10.255.0.1, 10.255.0.2, and advertised only that prefix to the CE
  ce1 installed the return route 192.168.10.11/32 via 10.1.0.0 on eth1
  leaf1 matched 18 echo packets for the ping from 192.168.10.11 to 192.168.20.12 (VNI 50001 on the uplinks). Requests carried 02:00:00:00:10:11 -> 02:00:00:00:04:01 TTL 64 at leaf1 eth3; 02:00:00:00:04:01 -> 02:00:00:00:04:02 TTL 63 at leaf1 eth1+eth2; 02:00:00:00:04:02 -> 02:00:00:00:10:12 TTL 62 at leaf2 eth3
  leaf1 matched 24 echo packets for the ping from 192.168.10.11 to 203.0.113.1 at leaf1 eth3, leaf1 eth1+eth2, border1 eth3, ce1 eth1 (VNI 50001 on the uplinks). The ping from 192.168.10.11 to 198.51.100.1 got 0/3 replies and 2 ICMP errors, and no packet to or from that address reached border1 eth3, ce1 eth1, leaf1 eth1, leaf1 eth2
```

With three VTEPs, each one has two remote destinations. For example, the CLI showed `leaf1 reaches 10.254.0.13/32 via 10.0.0.0 on eth1, 10.0.0.2 on eth2`. Look for `underlay.kernel-ecmp.border1` on leaf1 in `$run/results.json` to see both next hops.

### Read the CE routes on border1, leaf1 and ce1

```bash
for view in received-routes routes advertised-routes; do
	echo "$view $(docker exec "$border1" vtysh -c "show bgp vrf tenant-a ipv4 unicast neighbors 10.1.0.1 $view json" |
		jq -c '.receivedRoutes // .routes // .advertisedRoutes | keys')"
done
docker exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route detail type 5 json' |
	jq -r 'to_entries[] | select(.value | type == "object") | .key as $rd | .value | to_entries[]
		| select(.key | startswith("[5]")) | .key as $route | .value.paths[][]
		| "\($rd) \($route) \(.peer.peerId) \(.nexthops[0].ip) AS \(.aspath.string) \(.extendedCommunity.string)"'
docker exec "$leaf1" ip -j route show vrf tenant-a | jq -c '.[] | {type, dst, gateway, dev} | with_entries(select(.value != null))'
docker exec "$ce1" ip -j route show table all | jq -c '.[] | select(.protocol == "bgp") | {dst, gateway, dev}'
```

```text
received-routes ["198.51.100.0/24","203.0.113.0/24"]
routes ["203.0.113.0/24"]
advertised-routes ["192.168.10.11/32"]
10.255.0.13:50001 [5]:[0]:[24]:[203.0.113.0] 10.255.0.1 10.254.0.13 AS 65201 RT:65530:50001 ET:8 Rmac:02:00:00:00:04:03
10.255.0.13:50001 [5]:[0]:[24]:[203.0.113.0] 10.255.0.2 10.254.0.13 AS 65201 RT:65530:50001 ET:8 Rmac:02:00:00:00:04:03
{"type":"unreachable","dst":"default"}
{"dst":"192.168.10.0/24","dev":"vlan10"}
{"dst":"192.168.20.12","gateway":"10.254.0.12","dev":"vlan4001"}
{"dst":"203.0.113.0/24","gateway":"10.254.0.13","dev":"vlan4001"}
{"dst":"192.168.10.11","gateway":"10.1.0.0","dev":"eth1"}
```

Each part of the output shows one boundary.

- Border1 keeps both received routes because of `soft-reconfiguration inbound`, but accepts only `203.0.113.0/24`. It advertises only A's /32 back to ce1.
- Leaf1 holds one Type 5 route, from border1's L3 RD through both reflectors. It carries ce1's AS 65201, the L3 RT, VNI 50001 and border1's router MAC.
- Leaf1 installs `203.0.113.0/24` through `vlan4001` to border1's VTEP. Its table has no route for `198.51.100.0/24`, so the unreachable default answers for it.
- Ce1 installs A's /32 through border1's handoff address `10.1.0.0`.

Neither CE prefix enters [the underlay](../../docs/concepts/underlay-overlay.md), which carries only fabric links and loopbacks. Search the main table of every fabric node for tenant and CE prefixes.

```bash
for node in spine1 spine2 leaf1 leaf2 border1; do
	echo "$node $(docker exec "clab-efl-i4b-$RUN_ID-$node" ip -j route show |
		jq -c '[.[].dst | select(test("^(192\\.168|198\\.51\\.100|203\\.0\\.113|10\\.1\\.0)\\."))]')"
done
```

```text
spine1 []
spine2 []
leaf1 []
leaf2 []
border1 []
```

[Case B in the concept page](../../docs/concepts/symmetric-irb.md#case-b-exchanges-filtered-prefixes-with-a-ce) shows the filters in the control-plane diagram and explains why the export needs its own route map.

### Trace the approved and rejected pings

```bash
v=$(ls -d "$run"/verify/* | tail -n 1)
for tap in leaf1/irb.wire.external/eth3 leaf1/irb.wire.external/eth1 leaf1/irb.wire.external/eth2 border1/irb.wire.external/eth3 ce1/irb.wire.external/eth1; do
	jq -r --arg tap "$tap" '.[] | select(.kind == "icmp-echo-request" and .icmp_seq == 1)
		| [$tap, .inner_dst, .vni // "-", .inner_src_mac, .inner_dst_mac, .inner_ttl] | @tsv' "$v/$tap.json"
done
cat "$v/hosta/irb.wire.external/ping-198.51.100.1.txt"
```

```text
leaf1/irb.wire.external/eth3	203.0.113.1	-	02:00:00:00:10:11	02:00:00:00:04:01	64
leaf1/irb.wire.external/eth3	198.51.100.1	-	02:00:00:00:10:11	02:00:00:00:04:01	64
leaf1/irb.wire.external/eth1	203.0.113.1	50001	02:00:00:00:04:01	02:00:00:00:04:03	63
border1/irb.wire.external/eth3	203.0.113.1	-	02:00:00:00:04:04	02:00:00:00:04:05	62
ce1/irb.wire.external/eth1	203.0.113.1	-	02:00:00:00:04:04	02:00:00:00:04:05	62
PING 198.51.100.1 (198.51.100.1) from 192.168.10.11 : 1472(1500) bytes of data.
From 192.168.10.1 icmp_seq=1 Destination Host Unreachable
From 192.168.10.1 icmp_seq=2 Destination Host Unreachable

--- 198.51.100.1 ping statistics ---
3 packets transmitted, 0 received, +2 errors, 100% packet loss, time 412ms

```

The two flows end in different places.

- The approved request leaves leaf1 in VNI 50001 toward border1's router MAC. Border1 routes it a second time onto the handoff link from `02:00:00:00:04:04` to ce1's `02:00:00:00:04:05`.
- The rejected request reaches leaf1's access port and goes no further. Leaf1 answers from A's gateway with ICMP host unreachable. In this run, two of the three requests got that answer.

### Withdraw the approved prefix

```bash
make fault SCENARIO=type5-withdraw
```

Ce1 removes `network 203.0.113.0/24` and puts it back. The IPv4 eBGP session stays up throughout this local experiment. [Stopping ce1 in EVE-NG](eve-ng.md#stop-and-restart-ce1) drops the entire session. In both cases the permitted Type 5 route disappears from leaf1. Check the neighbor state on border1 to tell the two causes apart.

The probes run from A to `203.0.113.1`. The control runs from A to B, so it uses the same tenant VRF and L3 VNI as the probes. Run `b1797591689` printed these lines for the change.

```text
  leaf1,leaf2,border1,ce1 state during the fault is saved in faults/type5-withdraw/20261218T110232Z-08ad/fault.state.during/observed.json (matched 0.363 s after injection finished on poll 2)
  leaf1,leaf2,border1,ce1 matched the restored state 0.389 s after repair began on poll 2
  hosta lost 38/39 probes during the fault (0 duplicates), 29/29 after 1 s of settling
  First ICMP errors since probe start came from 10.1.0.0 at 2.312 s, 192.168.10.1 at 2.520 s
  hosta lost 3/23 probes after repair (0 duplicates), first sustained reply after 0.389 s
  hosta lost 0/39 internal host control probes during the fault (0 duplicates)
  hosta lost 0/23 internal host control probes after repair (0 duplicates)
```

Compare the saved state of all four routers in each phase.

```bash
attempt=$(ls -d "$run"/faults/type5-withdraw/* | tail -n 1)
echo "$attempt"
for phase in before during after; do
	jq -r --arg phase "$phase" 'def show: if length == 0 then "-" else join(",") end;
		to_entries[] | .key as $node | .value | [
			$phase, $node,
			([.evpn // {} | .[] | keys[] | select(startswith("[5]"))] | show),
			(.rib.routes // .routes | keys | show),
			(.advertised // [] | show)
		] | @tsv' "$attempt/fault.state.$phase/observed.json"
done
```

The columns are the phase, the router, its Type 5 routes, its tenant routes and the prefixes that ce1 advertises. For ce1, the tenant routes column lists the BGP routes in its kernel table. Run `b1797591689` printed these rows.

```text
artifacts/04-irb-external/b1797591689/faults/type5-withdraw/20261218T110232Z-08ad
before	border1	-	192.168.10.11/32,192.168.20.12/32,203.0.113.0/24	-
before	ce1	-	192.168.10.11/32	198.51.100.0/24,203.0.113.0/24
before	leaf1	[5]:[0]:[24]:[203.0.113.0]	192.168.20.12/32,203.0.113.0/24	-
before	leaf2	[5]:[0]:[24]:[203.0.113.0]	192.168.10.11/32,203.0.113.0/24	-
during	border1	-	192.168.10.11/32,192.168.20.12/32	-
during	ce1	-	192.168.10.11/32	198.51.100.0/24
during	leaf1	-	192.168.20.12/32	-
during	leaf2	-	192.168.10.11/32	-
after	border1	-	192.168.10.11/32,192.168.20.12/32,203.0.113.0/24	-
after	ce1	-	192.168.10.11/32	198.51.100.0/24,203.0.113.0/24
after	leaf1	[5]:[0]:[24]:[203.0.113.0]	192.168.20.12/32,203.0.113.0/24	-
after	leaf2	[5]:[0]:[24]:[203.0.113.0]	192.168.10.11/32,203.0.113.0/24	-
```

| Router | During `type5-withdraw` | Keeps |
| --- | --- | --- |
| ce1 | Advertises only `198.51.100.0/24`, which border1 still rejects | The return route `192.168.10.11/32` |
| border1 | `203.0.113.0/24` in `tenant-a` | Both host routes |
| leaf1 and leaf2 | The Type 5 route and `203.0.113.0/24` in `tenant-a` | Each other's host route |

Only the external path breaks. The Type 2 routes, the return route and the routed path between A and B stay in place, and the control stream lost no probe.

### Clean up case B

```bash
make collect
make down
```

Run both commands even when an earlier step failed.

## Case C · Stretch one subnet across both leaves

### Deploy and read the anycast gateway

```bash
export LAB=04-irb-stretched RUN_ID=c$(date +%s)
make preflight
make render
make up
run=artifacts/$LAB/$RUN_ID
leaf1=clab-efl-i4c-$RUN_ID-leaf1 leaf2=clab-efl-i4c-$RUN_ID-leaf2
hosta=clab-efl-i4c-$RUN_ID-hosta hostb=clab-efl-i4c-$RUN_ID-hostb
```

Preflight also checks the `macvlan` module in this case. Read how leaf1 adds the gateway.

```bash
grep -E 'gw10|02:00:00:00:00:0a|arp_ignore|neigh_suppress' "$run/leaf1/bootstrap.sh"
```

```text
ip link add link vlan10 name gw10 address 02:00:00:00:00:0a type macvlan mode private
ip link set gw10 master tenant-a addrgenmode none
ip addr add 192.168.10.1/24 dev gw10
bridge fdb add 02:00:00:00:00:0a dev br0 self local vlan 10
ip link set gw10 up
sysctl -w net.ipv4.conf.vlan10.arp_ignore=1
bridge link set dev vx0 neigh_suppress on
```

Both leaves carry VLAN 10 and VNI 10010 and add the same four settings. `gw10` holds the gateway address with the anycast MAC, and `vlan10` keeps the router MAC with no address. The `local` FDB entry makes the bridge deliver frames for the anycast MAC to the leaf itself. `arp_ignore` stops `vlan10` from answering for the gateway, and `neigh_suppress` turns on ARP suppression on the tunnel port. [Four settings keep the gateway local](../../docs/concepts/symmetric-irb.md#four-settings-keep-the-gateway-local) explains each one and shows what a pilot fabric saw without two of them.

### Verify that each leaf answers for the gateway

```bash
make verify
```

Each host flushes its gateway entry and pings `192.168.10.1` while taps listen on both access ports and all four uplinks. Then A pings B. For the checks saved in run `i4c100800be`, the CLI prints these lines after `PASS verify baseline`.

```text
  leaf1 reaches 10.254.0.12/32 via 10.0.0.0 on eth1, 10.0.0.2 on eth2
  leaf2 reaches 10.254.0.11/32 via 10.0.0.4 on eth1, 10.0.0.6 on eth2
  leaf1,leaf2 answered ARP for the gateway locally for hosta (192.168.10.1 at 02:00:00:00:00:0a on leaf1 eth3) and hostb (192.168.10.1 at 02:00:00:00:00:0a on leaf2 eth3). No gateway packet crossed the live uplinks
  leaf1 matched 18 echo packets for the ping from 192.168.10.11 to 192.168.10.12 (VNI 10010 on the uplinks). Requests carried 02:00:00:00:10:11 -> 02:00:00:00:10:12 TTL 64 at leaf1 eth1+eth2, leaf1 eth3, leaf2 eth3
```

### Check both gateway resolutions

```bash
for host in "$hosta" "$hostb"; do
	docker exec "$host" ip -j neigh show | jq -c '.[] | select(.dst | endswith(".1")) | {dst, lladdr, state}'
done
for leaf in "$leaf1" "$leaf2"; do
	docker exec "$leaf" bridge -j fdb show | jq -c '.[] | select(.mac == "02:00:00:00:00:0a" and .vlan == 10) | {ifname, vlan, master, state}'
done
docker exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route detail type 2 json' |
	jq -r '."10.255.0.12:10010" | to_entries[] | select(.key | startswith("[2]")) | .key as $route
		| .value.paths[][] | "\($route) \(.peer.peerId) \(.vni) \(.extendedCommunity.string)"'
```

```text
{"dst":"192.168.10.1","lladdr":"02:00:00:00:00:0a","state":["REACHABLE"]}
{"dst":"192.168.10.1","lladdr":"02:00:00:00:00:0a","state":["REACHABLE"]}
{"ifname":"br0","vlan":10,"master":"br0","state":"permanent"}
{"ifname":"br0","vlan":10,"master":"br0","state":"permanent"}
[2]:[0]:[48]:[02:00:00:00:10:12] 10.255.0.1 10010 RT:65530:10010 ET:8
[2]:[0]:[48]:[02:00:00:00:10:12] 10.255.0.2 10010 RT:65530:10010 ET:8
```

Both leaves present the same gateway, and leaf1 learns B only as a MAC.

- Both hosts resolve `192.168.10.1` to `02:00:00:00:00:0a`. The `irb.wire.gateways` captures show that each answer came from the host's own access port.
- Each leaf holds the anycast MAC as a permanent entry on `br0` in VLAN 10.
- In this run, leaf1 learned B's MAC-only route with the L2 RT and VNI 10010. Leaf1 bridges to B and needs no host route.

The captures matter even when every ping succeeds. In a [separate host move](../../docs/compatibility.md#does-a-successful-gateway-ping-prove-the-gateway-is-local), A kept its cached gateway MAC and reached its old leaf through the tunnel.

### Compare the bridged echo with case A

```bash
v=$(ls -d "$run"/verify/* | tail -n 1)
for tap in leaf1/irb.wire.hosts/eth3 leaf1/irb.wire.hosts/eth1 leaf1/irb.wire.hosts/eth2 leaf2/irb.wire.hosts/eth3; do
	jq -r --arg tap "$tap" '.[] | select(.kind == "icmp-echo-request" and .icmp_seq == 1)
		| [$tap, .vni // "-", .inner_src_mac, .inner_dst_mac, .inner_ttl] | @tsv' "$v/$tap.json"
done
```

```text
leaf1/irb.wire.hosts/eth3	-	02:00:00:00:10:11	02:00:00:00:10:12	64
leaf1/irb.wire.hosts/eth2	10010	02:00:00:00:10:11	02:00:00:00:10:12	64
leaf2/irb.wire.hosts/eth3	-	02:00:00:00:10:11	02:00:00:00:10:12	64
```

The three development runs show where the VNI and the inner MACs change. Each row is echo request 1 from A on the leaf1 uplink that carried it.

| Case and run | Destination | VNI | Inner source MAC | Inner destination MAC | TTL |
| --- | --- | ---: | --- | --- | ---: |
| A, `i4a1007357d` | B, `192.168.20.12` | 50001 | leaf1 router MAC `02:00:00:00:04:01` | leaf2 router MAC `02:00:00:00:04:02` | 63 |
| B, `i4b100619dd` | ce1, `203.0.113.1` | 50001 | leaf1 router MAC `02:00:00:00:04:01` | border1 router MAC `02:00:00:00:04:03` | 63 |
| C, `i4c100800be` | B, `192.168.10.12` | 10010 | A `02:00:00:00:10:11` | B `02:00:00:00:10:12` | 64 |

A destination in another subnet puts the L3 VNI and two router MACs inside the tunnel, and the TTL drops at each leaf. A destination in the same subnet keeps the L2 VNI and both host MACs, and the TTL stays at 64. Case C matches [the Lab 03 echo over EVPN](../../docs/concepts/vxlan.md#compare-the-same-echo-over-evpn). In run `i4c100800be`, A's ARP request for B also crossed the uplink in VNI 10010, because leaf1 had no IP binding for B to answer from.

Case C has no fault scenarios. `make fault` reports that and changes nothing.

### Clean up case C

```bash
make collect
make down
```

Run both commands even when an earlier step failed.

## Find the evidence

Each run keeps its files under `artifacts/<lab>/<run-id>/`, which is `$run` in the blocks above. `make down` keeps the directory.

| Question | Evidence in one run |
| --- | --- |
| Which checks ran, and which failed? | `results.json`, with the expected and observed state and the evidence path of each check |
| What did a check read? | `verify/<timestamp>/<node>/<check>/`, with the raw FRR and kernel output |
| What crossed each tap? | `verify/<timestamp>/<node>/irb.wire.*/<interface>.pcap` with the decoded `<interface>.json` and the tcpdump log, plus each host's ping output |
| What changed during a fault? | `faults/<scenario>/<attempt>/fault.state.<phase>/observed.json` and `expected.json`, with the raw output of each router beside them |
| Did each router recover its configuration? | `fault.state.before/<node>/show-running-config.txt` and `fault.state.after/<node>/show-running-config.txt` |
| How much did each stream lose, and when did it recover? | `probe.json` and `control.json` in the attempt. See [how recovery is measured](../../docs/compatibility.md#how-recovery-is-measured). |
| What did every node hold at the end? | `collect/<timestamp>/<node>/`, written by `make collect` |

## If a step fails

- If `make up` reports that the run is not ready, it prints a diagnostics path and the `make down` command for the run. Run `make collect` and `make down` before you retry with a new run ID.
- If `make verify` fails, the CLI prints each failed check with its expected state, observed state and evidence path. Later checks may not run, because the verifier captures traffic only after the routes pass.
- If a live command returns no route for a host, the leaf may have aged out the host's entries. Run `make verify` again and repeat the command.
- If you interrupt a fault, check `fault.restore` in the attempt's `checks.json` and the `post` result in `$run/results.json`.

After a failed repair, run `make collect` and `make down`, then start the case again with a fresh run ID.
