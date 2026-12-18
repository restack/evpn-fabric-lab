# What do the RD, the RT and the VRF each decide?

In [Lab 03](../../labs/03-evpn-l2/README.md), each leaf advertises its routes for VNI 10010 with two identifiers. In this lab, the route distinguisher (RD) keeps each leaf's routes apart. The route target (RT) decides whether the receiving leaf imports a route into VNI 10010. Neither one appears in a VXLAN packet.

| Leaf | RD | Import RT | Export RT |
| --- | --- | --- | --- |
| leaf1 | `10.255.0.11:10010` | `65530:10010` | `65530:10010` |
| leaf2 | `10.255.0.12:10010` | `65530:10010` | `65530:10010` |

Leaf1's rendered FRR configuration sets these values under the VNI. This excerpt comes from run `e3034747`.

```text
 address-family l2vpn evpn
  advertise-all-vni
  vni 10010
   rd 10.255.0.11:10010
   route-target import 65530:10010
   route-target export 65530:10010
  exit-vni
```

The leaves use different underlay ASNs, 65101 and 65102. The configuration fixes the [RT](https://docs.frrouting.org/en/stable-10.7/bgp.html#evpn-mac-vrf-l2vni-route-targets) administrator at 65530 on both, so the two leaves export and import the same value. Both the Type 2 and the Type 3 routes from each leaf carry `RT:65530:10010`.

## Control plane

In this lab, leaf1 stores each received EVPN route in its global table under the route's RD. It imports a route into VNI 10010 only when one of the route's RTs is on the VNI's import list.

```mermaid
flowchart LR
    O["leaf2 · RD 10.255.0.12:10010 · RT 65530:10010"] --> G["leaf1 global EVPN table"]
    G -->|"RT on the import list"| V["leaf1 VNI 10010"]
    G -.->|"RT not on the import list"| K["stays global only"]
    V --> Z["Zebra · FDB and flood list"]
```

## Data plane

The kernel forwards with what Zebra installed. A route that stays global gives leaf1 no VXLAN destination.

```mermaid
flowchart LR
    A["frame from A to B"] --> L1["leaf1 · br0 VLAN 10"]
    L1 -->|"route imported"| T["VNI 10010 to 10.254.0.12"]
    L1 -.->|"route not imported"| X["no entry for B and an empty flood list"]
```

## The RD keeps each origin separate

[RFC 7432 §7.9](https://www.rfc-editor.org/rfc/rfc7432.html#section-7.9) requires one RD per MAC-VRF on each leaf. It recommends an IP address of the leaf followed by a number. This lab uses the router ID and the VNI, so leaf1 and leaf2 never share an RD. If both leaves advertised the same MAC, the two routes would differ by RD. BGP would keep both as separate prefixes, and EVPN would compare their [MAC Mobility sequence numbers](https://www.rfc-editor.org/rfc/rfc7432.html#section-15).

The [IPv4 RD format](https://www.rfc-editor.org/rfc/rfc4364.html#section-4.2) has a 16-bit number field. A router-ID-and-VNI RD therefore fits only VNIs up to 65535. VNI 10010 fits.

## The RT decides the import

The `rt-mismatch` fault changes only leaf1's import RT, to `65530:10011`. Leaf2 still exports `65530:10010`. After `make fault LAB=03-evpn-l2 SCENARIO=rt-mismatch`, run this command from the repository root with the same `RUN_ID`. It reads the saved state with `jq`, so it also works after teardown.

```bash
for phase in before during after; do
	state=$(ls -d artifacts/03-evpn-l2/"$RUN_ID"/faults/rt-mismatch/*/fault.state."$phase" | tail -n 1)
	jq -c --arg phase "$phase" '.leaf1 | {phase: $phase, import: .rt.import[0],
		global: (.evpn["10.255.0.12:10010"] | length),
		vni: ([.vni | keys[] | select(test("02:00:00:00:10:12|10.254.0.12"))] | length),
		flood: (.zebra.her | length), fdb: (.fdb["02:00:00:00:10:12"] | length)}' "$state"/observed.json
done
```

Run `e3034747` printed these lines.

```text
{"phase":"before","import":"65530:10010","global":2,"vni":2,"flood":1,"fdb":2}
{"phase":"during","import":"65530:10011","global":2,"vni":0,"flood":0,"fdb":0}
{"phase":"after","import":"65530:10010","global":2,"vni":2,"flood":1,"fdb":2}
```

| Field | What leaf1 counts |
| --- | --- |
| `global` | Leaf2's Type 2 and Type 3 routes under RD `10.255.0.12:10010` |
| `vni` | The same two routes in VNI 10010 |
| `flood` | Remote VTEPs in Zebra's flood list |
| `fdb` | Kernel FDB entries for B's MAC `02:00:00:00:10:12` |

During the fault, both routes stayed valid in the global table. Neither entered the VNI. Zebra removed the flood destination and both entries for B. A lost 38 of 39 probes to B, and the control stream between the VTEP addresses lost none. Traffic returned 0.059 seconds after the repair began ([measurements](../compatibility.md#what-changed-with-evpn-bridging)).

Compare the [VTEP withdrawal](underlay-overlay.md#read-the-withdrawal). There the next hop became unreachable, and leaf1 lost the routes from its global table too. An RT mismatch leaves the routes valid and stops only the import.

## A MAC-VRF bridges and an IP-VRF routes

A MAC-VRF holds a bridging table with MAC addresses and their ARP or ND bindings. An IP-VRF holds a routing table. FRR maps one VNI to each MAC-VRF, so a MAC-VRF and an L2VNI are the same thing here. An L2VNI without an SVI in a VRF belongs to the default VRF ([FRR EVPN concepts](https://docs.frrouting.org/en/stable-10.7/evpn.html#evpn-concepts)).

During Lab 03 verification, `vtysh -c 'show evpn vni 10010 json'` on leaf1 reported `"type":"L2"` and `"tenantVrf":"default"`. In [Lab 04, case A](symmetric-irb.md#case-a-routes-through-the-tenants-l3vni), the same command reports `"tenantVrf":"tenant-a"`. Linux routes tenant traffic in table 1001. FRR associates this IP-VRF with L3VNI 50001 and configures its [route targets](https://docs.frrouting.org/en/stable-10.7/bgp.html#evpn-ip-vrf-route-targets) separately.

B's MAC/IP route has RD `10.255.0.12:10020` and two RTs. Leaf1 has no VNI 10020, so it has no use for the L2 RT `65530:10020`. The L3 RT `65530:50001` lets it import B's `192.168.20.12/32` into `tenant-a`. Run `make fault SCENARIO=l3rt-mismatch` with case A selected. The global route keeps both RTs, but the /32 disappears from leaf1's VRF until its import RT is restored.

## Overlapping address spaces need distinct identifiers

[Lab 05](../../labs/05-multi-tenancy/README.md) repeats [Lab 04 case A](../../labs/04-symmetric-irb/README.md) in two tenants. A and C both send from `192.168.10.11`. B and D both answer at `192.168.20.12` in the routed run and `192.168.10.12` in the stretched run. These examples use the [recordings from runs `t5r778c5a15` and `t5s3422c10c`](../../tests/fixtures/README.md#lab-05-overlapping-tenants).

### Control plane and VRF installation

Leaf2 advertised Type 2 MAC/IP routes in the routed run and MAC-only routes in the stretched run. The RD keeps each originating MAC-VRF distinct in BGP. Both route reflectors (RRs) pass both routes to leaf1 with next hop `10.254.0.12`.

| Run and host | Leaf2 RD | L2 RT | L3 RT |
| --- | --- | --- | --- |
| Routed B | `10.255.0.12:10020` | `65530:10020` | `65530:50001` |
| Routed D | `10.255.0.12:10120` | `65530:10120` | `65530:50002` |
| Stretched B | `10.255.0.12:10010` | `65530:10010` | None |
| Stretched D | `10.255.0.12:10110` | `65530:10110` | None |

```mermaid
flowchart LR
    L["leaf2 · B and D"] --> R1["spine1 RR"]
    L --> R2["spine2 RR"]
    R1 --> G["leaf1 global EVPN table"]
    R2 --> G
    G -->|"RT 65530:50001"| A["tenant-a · B /32"]
    G -->|"RT 65530:50002"| B["tenant-b · D /32"]
```

In the routed baseline, the ingress VLAN selects the IP-VRF. Each VRF imports only its own host route. On leaf1, `ip -j route show vrf tenant-a` showed `192.168.20.12` via `vlan4001` in table 1001. The same lookup in `tenant-b` showed `vlan4002` in table 1002. The global EVPN table alone cannot confirm either installation.

Compare all imported paths in the separate foreign-import experiment. Run both examples from the repository root.

```bash
jq -r 'to_entries[] | select(.value.paths) |
	(.key | split(" ")[3]) as $vrf | .value.paths[] |
	[$vrf, .peer.hostname, .importedFrom, .vni,
	 (.bestpath.overall // false), .multipath] | @tsv' tests/fixtures/tenants/foreign-import.json
```

Read the columns as VRF, RR, RD, L2/L3 VNIs, best path and multipath. Tenant A preferred B, yet it also imported D's `10.255.0.12:10120` through both RRs. Either foreign path violates policy. FRR marked both as multipath. The best-path flag alone cannot tell which path forwarded a packet.

### Which host replied?

```mermaid
flowchart LR
    A["A · leaf1 eth3"] -->|"routed 50001 or stretched 10010"| B["B · leaf2 eth3"]
    C["C · leaf1 eth4"] -->|"routed 50002 or stretched 10110"| D["D · leaf2 eth4"]
```

| Sender MAC | Reply source MAC on leaf2 | Ping pattern | Routed ID | Stretched ID |
| --- | --- | --- | --- | --- |
| A `02:00:00:00:10:11` | B `02:00:00:00:10:12` | `aa` | 30071 | 36049 |
| C `02:00:00:00:11:11` | D `02:00:00:00:11:12` | `cc` | 7692 | 56202 |

Compare each request and reply across the uplink and both receiving ports. Match the ICMP ID, sequence 1 through 3 and full payload (16 timestamp bytes followed by 40 pattern bytes). Check the reply's source MAC on the receiving port.

```bash
for mode in routed stretched; do
	dir=tests/fixtures/tenants/$mode
	for tap in leaf1-eth1 leaf2-eth3 leaf2-eth4; do
		tcpdump -nntevX -r "$dir/$tap.pcap" 'icmp or udp port 4789'
	done
	jq '.stimuli | with_entries(select(.key | endswith("unicast")))' "$dir/evidence.json"
done
```

Both routed requests started at TTL 64. Inside VXLAN they shared router MACs `02:00:00:00:04:01` to `02:00:00:00:04:02` and TTL 63. Leaf2 routed them to B and D at TTL 62. The L3VNI distinguishes the tenants on the wire.

Stretched requests kept the host MACs and TTL 64. Each L2 RT admitted the remote MAC only to its own MAC-VRF. Broadcast IDs 36050 and 56203 went to `ff:ff:ff:ff:ff:ff` in VNIs 10010 and 10110 respectively. In both runs each sender received three unicast replies, and only its intended peer's port saw the matching exchange.
