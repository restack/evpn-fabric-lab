# How does a leaf route to a subnet it does not carry?

In [Lab 04](../../labs/04-symmetric-irb/README.md), host A on leaf1 pings host B on leaf2 in another subnet. Leaf1 has no access port, VLAN or VNI for B's subnet. It routes A's packet in the tenant's VRF and sends it to leaf2 over a VNI that belongs to the whole VRF. Leaf2 routes the packet again onto B's VLAN. Both leaves route, so [RFC 9135 §4](https://www.rfc-editor.org/rfc/rfc9135.html#section-4) calls this symmetric integrated routing and bridging (IRB).

## Lab 04 runs each case as its own lab

A stretched VLAN or an external route could carry traffic that a broken routed path drops. Each case therefore deploys separately.

| Case | `LAB` | Hosts | What the leaves do | VNI on the uplink | Faults | Development run |
| --- | --- | --- | --- | --- | --- | --- |
| A, routed | `04-symmetric-irb` | A `192.168.10.11` on leaf1, B `192.168.20.12` on leaf2 | Route between two subnets | 50001 | `l3vni-unbind`, `l3rt-mismatch` | `i4a1007357d` |
| B, external | `04-irb-external` | A and B as in case A, ce1 behind border1 | Route to one approved CE prefix and back | 50001 | `type5-withdraw` | `i4b100619dd` |
| C, stretched | `04-irb-stretched` | A `192.168.10.11` on leaf1, B `192.168.10.12` on leaf2 | Bridge inside one subnet | 10010 | None | `i4c100800be` |

The examples come from three development runs on 2026-12-18. Each ran `make preflight`, `render`, `up`, `verify`, `collect` and `down` before the lab's release. Case A passed all 59 checks. Case B passed all 110 checks in each of two verifications, and case C passed all 54 in each of two.

After `make verify` with a case's `LAB` key, run that case's commands from the repository root with the same `RUN_ID`. They read the first verification's saved evidence with `jq` and `tcpdump`, so they also work after teardown. The `irb-*.pcap` captures in `tests/fixtures/` come from the same development runs.

## Each leaf has a MAC-VRF per VLAN and an IP-VRF per tenant

A MAC-VRF is a bridging table. It holds MAC addresses and, when the VLAN has an SVI, their ARP bindings. An IP-VRF is a routing table. FRR gives each one its own VNI, RD and RTs ([FRR EVPN concepts](https://docs.frrouting.org/en/stable-10.7/evpn.html#evpn-concepts)). In case A, leaf1 has these parts for tenant A.

| Part | Leaf1 device | VNI and RT | MAC |
| --- | --- | --- | --- |
| MAC-VRF for VLAN 10 | `br0` VLAN 10 and `vx0` | L2VNI 10010, `65530:10010` | Host MACs |
| L2 SVI, A's gateway | `vlan10` in `tenant-a`, `192.168.10.1/24` | None | `02:00:00:00:04:01` |
| IP-VRF | VRF device `tenant-a`, kernel table 1001 | L3VNI 50001, `65530:50001` | None |
| L3 SVI | `vlan4001` in `tenant-a`, no address | VLAN 4001 maps to VNI 50001 | `02:00:00:00:04:01` |

FRR ties an L2VNI to the VRF of its SVI. `vlan10` is in `tenant-a`, so VNI 10010 belongs to the IP-VRF that owns VNI 50001. The L3 SVI has no address. Leaf1 sends routed packets for other leaves out of `vlan4001`, and the bridge maps VLAN 4001 to VNI 50001 on `vx0`. FRR takes the router MAC (RMAC) from the L3 SVI's MAC ([FRR advertise-PIP notes](https://docs.frrouting.org/en/stable-10.7/bgp.html#evpn-advertise-pip)).

```bash
routed=$(ls -d artifacts/04-symmetric-irb/"$RUN_ID"/verify/* | head -n 1)
jq -c '{vni, type, tenantVrf, sviIntf, routerMac, l2Vnis}' "$routed"/leaf1/irb.vni/show-evpn-vni-50001-json.json
jq -c '{vni, type, tenantVrf, sviInterface}' "$routed"/leaf1/irb.vni/show-evpn-vni-10010-json.json
```

Development run `i4a1007357d` printed these lines.

```text
{"vni":50001,"type":"L3","tenantVrf":"tenant-a","sviIntf":"vlan4001","routerMac":"02:00:00:00:04:01","l2Vnis":[10010]}
{"vni":10010,"type":"L2","tenantVrf":"tenant-a","sviInterface":"vlan10"}
```

The L3VNI lists only VNI 10010 as a local L2VNI. Leaf1 has no VNI 10020. Leaf2 mirrors the layout with VLAN 20, VNI 10020 and RMAC `02:00:00:00:04:02`.

## Case A routes through the tenant's L3VNI

Type 5 export is off in case A. Leaf1 can reach B only through B's Type 2 route.

### Control plane

Before the routed echo, the verifier has each host ping its own gateway. Leaf2 learns B's IP-to-MAC binding on `vlan20` and advertises it in one Type 2 route.

```mermaid
flowchart LR
    L2["leaf2 · B's binding on vlan20"] -->|"Type 2 · two RTs · two VNIs · RMAC"| RR["spine1 and spine2 · reflectors"]
    RR --> G["leaf1 global EVPN table"]
    G -.->|"RT 65530:10020 · no VNI 10020"| N["no MAC-VRF import"]
    G -->|"RT 65530:50001"| V["leaf1 IP-VRF tenant-a"]
    V --> Z["Zebra · host route, RMAC neighbor and FDB rows"]
```

### B's route carries two RTs and two VNIs

```bash
jq -c '."10.255.0.12:10020"["[2]:[0]:[48]:[02:00:00:00:10:12]:[32]:[192.168.20.12]"].paths[][] | {peer: .peer.peerId, vni, nexthop: .nexthops[0].ip, communities: .extendedCommunity.string}' \
	"$routed"/leaf1/irb.type2-macip/*.json
```

Leaf1 received the route from both reflectors.

```text
{"peer":"10.255.0.1","vni":"10020/50001","nexthop":"10.254.0.12","communities":"RT:65530:10020 RT:65530:50001 ET:8 Rmac:02:00:00:00:04:02"}
{"peer":"10.255.0.2","vni":"10020/50001","nexthop":"10.254.0.12","communities":"RT:65530:10020 RT:65530:50001 ET:8 Rmac:02:00:00:00:04:02"}
```

| Part of the route | Value | What leaf1 does with it |
| --- | --- | --- |
| Label1 | 10020 | No use. It names B's MAC-VRF, which leaf1 lacks. |
| Label2 | 50001 | Writes it as the VNI of routed packets to B |
| `RT:65530:10020` | MAC-VRF RT | No import, because leaf1 has no VNI 10020 |
| `RT:65530:50001` | IP-VRF RT | Imports `192.168.20.12/32` into `tenant-a` |
| `Rmac` | `02:00:00:00:04:02` | Writes it as the inner destination MAC |
| Next hop | `10.254.0.12` | Writes it as the outer destination address |

[RFC 9135 §5.1](https://www.rfc-editor.org/rfc/rfc9135.html#section-5.1) carries the IP-VRF VNI in a second label field, Label2. FRR prints both labels as `10020/50001`. FRR attaches the [IP-VRF RTs](https://docs.frrouting.org/en/stable-10.7/bgp.html#evpn-ip-vrf-route-targets) to Type 2 routes next to the MAC-VRF RT. Under [RFC 9135 §4.2](https://www.rfc-editor.org/rfc/rfc9135.html#section-4.2), a non-zero Label2 and an IP-VRF RT tell the ingress leaf to use symmetric IRB for that host.

### Zebra installs a route, a neighbor and two FDB rows

```bash
jq -c '.[] | select(.dst == "192.168.20.12") | {dst, gateway, dev, flags, protocol}' "$routed"/leaf1/irb.vrf-kernel/*.json
jq -c '.[] | select(.dst == "10.254.0.12") | {dst, dev, lladdr, state, protocol}' "$routed"/leaf1/irb.rmac-neighbors/*.json
jq -c '.[] | select(.mac == "02:00:00:00:04:02") | {mac, ifname, vlan, dst, src_vni, flags} | with_entries(select(.value != null))' "$routed"/leaf1/irb.rmac-fdb/*.json
```

```text
{"dst":"192.168.20.12","gateway":"10.254.0.12","dev":"vlan4001","flags":["onlink"],"protocol":"bgp"}
{"dst":"10.254.0.12","dev":"vlan4001","lladdr":"02:00:00:00:04:02","state":["NOARP"],"protocol":"zebra"}
{"mac":"02:00:00:00:04:02","ifname":"vx0","vlan":4001,"flags":["extern_learn"]}
{"mac":"02:00:00:00:04:02","ifname":"vx0","dst":"10.254.0.12","src_vni":50001,"flags":["self","extern_learn"]}
```

Each row does one job.

- The route in table 1001 sends B's address to gateway `10.254.0.12` on `vlan4001`. `onlink` lets the kernel use that gateway although no subnet on `vlan4001` contains it.
- The neighbor row resolves `10.254.0.12` to leaf2's RMAC. `NOARP` means that the kernel never sends ARP for it. The MAC came from the route.
- The first FDB row sends frames for the RMAC in VLAN 4001 to `vx0`. The second sends them from `vx0` to `10.254.0.12` in VNI 50001.

Zebra wrote all four rows. The neighbor has protocol `zebra`, and both FDB rows carry `extern_learn`.

### Data plane

```mermaid
flowchart LR
    A["A"] -->|"to 02:00:00:00:04:01 · TTL 64"| L1["leaf1 · route in tenant-a"]
    L1 -->|"VNI 50001 · to 02:00:00:00:04:02 · TTL 63"| L2["leaf2 · route in tenant-a"]
    L2 -->|"VLAN 20 · to 02:00:00:00:10:12 · TTL 62"| B["B"]
```

Three captures hold request 1 of echo 2956 from run `i4a1007357d`. They come from leaf1's access port `eth3`, leaf1's uplink `eth1` and leaf2's access port `eth3`. Run this command with `tcpdump` installed.

```bash
for hop in access routed egress; do
	tcpdump -nn -e -v -t -r tests/fixtures/irb-"$hop".pcap
done
```

```text
02:00:00:00:10:11 > 02:00:00:00:04:01, ethertype IPv4 (0x0800), length 1514: (tos 0x0, ttl 64, id 0, offset 0, flags [DF], proto ICMP (1), length 1500)
    192.168.10.11 > 192.168.20.12: ICMP echo request, id 2956, seq 1, length 1480
aa:c1:ab:3b:ba:5e > aa:c1:ab:a5:1a:57, ethertype IPv4 (0x0800), length 1564: (tos 0x0, ttl 64, id 29802, offset 0, flags [none], proto UDP (17), length 1550)
    10.254.0.11.54759 > 10.254.0.12.4789: VXLAN, flags [I] (0x08), vni 50001
02:00:00:00:04:01 > 02:00:00:00:04:02, ethertype IPv4 (0x0800), length 1514: (tos 0x0, ttl 63, id 0, offset 0, flags [DF], proto ICMP (1), length 1500)
    192.168.10.11 > 192.168.20.12: ICMP echo request, id 2956, seq 1, length 1480
02:00:00:00:04:02 > 02:00:00:00:10:12, ethertype IPv4 (0x0800), length 1514: (tos 0x0, ttl 62, id 0, offset 0, flags [DF], proto ICMP (1), length 1500)
    192.168.10.11 > 192.168.20.12: ICMP echo request, id 2956, seq 1, length 1480
```

| Request 1 of echo 2956 | Leaf1 `eth3` | Leaf1 `eth1` | Leaf2 `eth3` |
| --- | --- | --- | --- |
| Outer IPv4 and VXLAN | None | `10.254.0.11` to `10.254.0.12`, VNI 50001 | None |
| Tenant Ethernet | `02:00:00:00:10:11` to `02:00:00:00:04:01` | `02:00:00:00:04:01` to `02:00:00:00:04:02` | `02:00:00:00:04:02` to `02:00:00:00:10:12` |
| Tenant IPv4 TTL | 64 | 63 | 62 |

### Each leaf rewrites the frame once

In symmetric IRB, the ingress leaf does a MAC lookup and then an IP lookup. The egress leaf does the same lookups in the opposite order ([RFC 9135 §4](https://www.rfc-editor.org/rfc/rfc9135.html#section-4)). The two leaves take these steps for A's request.

1. Leaf1 accepts A's frame at `vlan10`, because the destination is its own MAC.
2. Leaf1 looks up `192.168.20.12` in table 1001 and lowers the TTL to 63.
3. Leaf1 writes a new Ethernet header from its RMAC to leaf2's RMAC and bridges the frame in VLAN 4001. `vx0` sends it in VNI 50001.
4. Leaf2 accepts the frame at `vlan4001`, because the destination is its RMAC.
5. Leaf2 looks up B in its own table 1001, lowers the TTL to 62 and writes B's MAC.

Leaf1 never uses B's MAC, and VNI 10020 never leaves leaf2. The reply takes the same steps from leaf2 to leaf1. B sends TTL 64, the tunnel carries TTL 63 from `02:00:00:00:04:02` to `02:00:00:00:04:01`, and A receives TTL 62. In this run, all three requests and replies crossed leaf1's `eth1`. The `eth2` capture was empty.

In the [Lab 03 echo](vxlan.md#compare-the-same-echo-over-evpn), A and B share a subnet. There the tunnel carries the host MACs in VNI 10010 with TTL 64. [Case C](#case-c-bridges-inside-one-subnet) repeats that comparison inside Lab 04.

## Case B exchanges filtered prefixes with a CE

Case B adds border1 as a third VTEP with L3VNI 50001 and no access VLAN. Border1 peers with ce1 in `tenant-a` over `10.1.0.0/31`. Ce1 advertises `203.0.113.0/24` and `198.51.100.0/24`. Only the first may enter the tenant. Ce1 may receive A's host route and nothing else.

### Control plane

The diagram leaves out the two reflectors between border1 and leaf1.

```mermaid
flowchart LR
    CE["ce1 · 203.0.113.0/24 and 198.51.100.0/24"] -->|"eBGP in tenant-a"| IN["border1 · prefix-list APPROVED in"]
    IN -->|"203.0.113.0/24"| EX["border1 · route-map APPROVED-ONLY"]
    EX -->|"Type 5 · RT 65530:50001 · RMAC 02:00:00:00:04:03"| L1["leaf1 IP-VRF tenant-a"]
    L1 -->|"Type 2 · A's /32 · RT 65530:50001"| BV["border1 IP-VRF tenant-a"]
    BV -->|"prefix-list RETURN out · 192.168.10.11/32"| CE
```

Border1's rendered `frr.conf` sets three filters. Print the policy lines and the tenant BGP instance.

```bash
sed -n -e '/^ip prefix-list APPROVED/,/^exit$/p' -e '/^router bgp 65103 vrf tenant-a/,/^exit$/p' \
	artifacts/04-irb-external/"$RUN_ID"/border1/frr.conf
```

Run `i4b100619dd` printed these lines.

```text
ip prefix-list APPROVED seq 10 permit 203.0.113.0/24
ip prefix-list RETURN seq 10 permit 192.168.10.11/32
route-map APPROVED-ONLY permit 10
 match ip address prefix-list APPROVED
exit
router bgp 65103 vrf tenant-a
 bgp router-id 10.255.0.13
 no bgp default ipv4-unicast
 timers bgp 3 9
 neighbor 10.1.0.1 remote-as 65201
 address-family ipv4 unicast
  neighbor 10.1.0.1 activate
  neighbor 10.1.0.1 soft-reconfiguration inbound
  neighbor 10.1.0.1 prefix-list APPROVED in
  neighbor 10.1.0.1 prefix-list RETURN out
 exit-address-family
 address-family l2vpn evpn
  rd 10.255.0.13:50001
  route-target import 65530:50001
  route-target export 65530:50001
  advertise ipv4 unicast route-map APPROVED-ONLY
 exit-address-family
exit
```

| Boundary | Filter | Result in run `i4b100619dd` |
| --- | --- | --- |
| ce1 to border1 | `prefix-list APPROVED in` | Border1 received both prefixes and accepted `203.0.113.0/24` |
| Tenant VRF to EVPN | `advertise ipv4 unicast route-map APPROVED-ONLY` | Every EVPN table held one Type 5 route, for `203.0.113.0/24` |
| border1 to ce1 | `prefix-list RETURN out` | Border1 sent only `192.168.10.11/32` |

### Border1 accepts one of two CE prefixes

[`soft-reconfiguration inbound`](https://docs.frrouting.org/en/stable-10.7/bgp.html#clicmd-neighbor-PEER-soft-reconfiguration-inbound) keeps every received route, including the routes that the inbound policy rejects. Border1 can therefore show what ce1 sent next to what it accepted.

```bash
external=$(ls -d artifacts/04-irb-external/"$RUN_ID"/verify/* | head -n 1)
jq -c '{ce1_sent: [.advertisedRoutes | keys[]]}' "$external"/ce1/ce.originate/show-bgp-ipv4-unicast-neighbors-10.1.0.0-advertised-routes-json.json
jq -c '{border1_received: [.receivedRoutes | keys[]], filtered: .filteredPrefixCounter}' "$external"/border1/ce.import/show-bgp-vrf-tenant-a-ipv4-unicast-neighbors-10.1.0.1-received-routes-json.json
jq -c '{border1_accepted: [.routes | keys[]]}' "$external"/border1/ce.import/show-bgp-vrf-tenant-a-ipv4-unicast-neighbors-10.1.0.1-routes-json.json
```

```text
{"ce1_sent":["198.51.100.0/24","203.0.113.0/24"]}
{"border1_received":["198.51.100.0/24","203.0.113.0/24"],"filtered":1}
{"border1_accepted":["203.0.113.0/24"]}
```

### The approved prefix becomes one Type 5 route

```bash
jq -c '{type5_prefixes: .numPrefix}' "$external"/leaf1/irb.type5-paths/*.json
jq -c '."10.255.0.13:50001"["[5]:[0]:[24]:[203.0.113.0]"].paths[][] | {peer: .peer.peerId, vni, nexthop: .nexthops[0].ip, aspath: .aspath.string, communities: .extendedCommunity.string}' \
	"$external"/leaf1/irb.type5-paths/*.json
jq -c '.[] | select(.dst == "203.0.113.0/24") | {dst, gateway, dev, flags}' "$external"/leaf1/irb.vrf-kernel/*.json
```

```text
{"type5_prefixes":1}
{"peer":"10.255.0.1","vni":"50001","nexthop":"10.254.0.13","aspath":"65201","communities":"RT:65530:50001 ET:8 Rmac:02:00:00:00:04:03"}
{"peer":"10.255.0.2","vni":"50001","nexthop":"10.254.0.13","aspath":"65201","communities":"RT:65530:50001 ET:8 Rmac:02:00:00:00:04:03"}
{"dst":"203.0.113.0/24","gateway":"10.254.0.13","dev":"vlan4001","flags":["onlink"]}
```

A [Type 5 route](https://www.rfc-editor.org/rfc/rfc9136.html#section-3) carries an IP prefix without a MAC address. This one names the IP-VRF with RT `65530:50001` and VNI 50001. Its RMAC gives leaf1 the inner destination MAC, as in the [interface-less model of RFC 9136](https://www.rfc-editor.org/rfc/rfc9136.html#section-4.4.1). The AS path keeps ce1's ASN 65201. Leaf1 installs the prefix the same way as B's host route in case A, through `vlan4001` to border1's VTEP.

[`advertise ipv4 unicast`](https://docs.frrouting.org/en/stable-10.7/bgp.html#clicmd-advertise-ipv4-ipv6-unicast-gateway-ip) generates Type 5 routes from the BGP prefixes in the VRF. The route map makes the export independent of the import filter. A separate pilot fabric tested the route map on its own. Its border1 temporarily accepted both CE prefixes. With the route map, leaf1 held one Type 5 route. Without it, leaf1 held two and installed `198.51.100.0/24` in `tenant-a`. Restoring the route map withdrew the second route.

### The return route is A's host route

Border1 imports A's Type 2 route through RT `65530:50001`, as leaf1 imported B's route in case A. Border1's VRF then holds both host routes and the CE prefix. The `RETURN` list sends only A's route to ce1.

```bash
jq -c '.routes | to_entries[] | {prefix: .key, peers: [.value[].peerId], nexthop: .value[0].nexthops[0].ip}' "$external"/border1/ce.return/show-bgp-vrf-tenant-a-ipv4-unicast-json.json
jq -c '{border1_sent: [.advertisedRoutes | keys[]]}' "$external"/border1/ce.return/show-bgp-vrf-tenant-a-ipv4-unicast-neighbors-10.1.0.1-advertised-routes-json.json
jq -c '.[] | select(.dst == "192.168.10.11") | {dst, gateway, dev, protocol}' "$external"/ce1/ce.return/ip-j-route-show-table-all.json
```

```text
{"prefix":"192.168.10.11/32","peers":["10.255.0.1","10.255.0.2"],"nexthop":"10.254.0.11"}
{"prefix":"192.168.20.12/32","peers":["10.255.0.1","10.255.0.2"],"nexthop":"10.254.0.12"}
{"prefix":"203.0.113.0/24","peers":["10.1.0.1"],"nexthop":"10.1.0.1"}
{"border1_sent":["192.168.10.11/32"]}
{"dst":"192.168.10.11","gateway":"10.1.0.0","dev":"eth1","protocol":"bgp"}
```

Ce1 installs A's /32 through border1's handoff address. Ce1's main table has no default route, so the reply to A depends on that /32.

### Data plane

```mermaid
flowchart LR
    A["A"] -->|"TTL 64"| L1["leaf1 · route in tenant-a"]
    L1 -->|"VNI 50001 · to 02:00:00:00:04:03 · TTL 63"| BL["border1 · route in tenant-a"]
    BL -->|"02:00:00:00:04:04 to 02:00:00:00:04:05 · TTL 62"| CE["ce1 · 203.0.113.1"]
    L1 -.->|"198.51.100.1 · unreachable default"| X["ICMP host unreachable to A"]
```

Print request 1 to `203.0.113.1` on leaf1's uplink and on border1's handoff port.

```bash
for capture in leaf1/irb.wire.external/eth1.pcap border1/irb.wire.external/eth3.pcap; do
	tcpdump -nn -e -v -t -c 1 -r "$external"/"$capture"
done
```

```text
aa:c1:ab:fc:5b:91 > aa:c1:ab:fa:f2:0f, ethertype IPv4 (0x0800), length 1564: (tos 0x0, ttl 64, id 35032, offset 0, flags [none], proto UDP (17), length 1550)
    10.254.0.11.46248 > 10.254.0.13.4789: VXLAN, flags [I] (0x08), vni 50001
02:00:00:00:04:01 > 02:00:00:00:04:03, ethertype IPv4 (0x0800), length 1514: (tos 0x0, ttl 63, id 0, offset 0, flags [DF], proto ICMP (1), length 1500)
    192.168.10.11 > 203.0.113.1: ICMP echo request, id 28870, seq 1, length 1480
02:00:00:00:04:04 > 02:00:00:00:04:05, ethertype IPv4 (0x0800), length 1514: (tos 0x0, ttl 62, id 0, offset 0, flags [DF], proto ICMP (1), length 1500)
    192.168.10.11 > 203.0.113.1: ICMP echo request, id 28870, seq 1, length 1480
```

Border1 routes a second time, from VNI 50001 onto the handoff link. A's three requests to `203.0.113.1` got three replies. Each reply left ce1 with TTL 64 and reached A with TTL 62.

### The rejected prefix stops at leaf1

```bash
cat "$external"/hosta/irb.wire.external/ping-198.51.100.1.txt
cat "$external"/leaf1/irb.isolation/ip-j-route-get-198.51.100.1-vrf-tenant-a.err
```

```text
PING 198.51.100.1 (198.51.100.1) from 192.168.10.11 : 1472(1500) bytes of data.
From 192.168.10.1 icmp_seq=1 Destination Host Unreachable
From 192.168.10.1 icmp_seq=2 Destination Host Unreachable

--- 198.51.100.1 ping statistics ---
3 packets transmitted, 0 received, +2 errors, 100% packet loss, time 409ms

leaf1: `ip -j route get 198.51.100.1 vrf tenant-a` in clab-efl-i4b-i4b100619dd-leaf1 exited 2: RTNETLINK answers: Host is unreachable
```

Table 1001 has no route for `198.51.100.1`. The lookup ends at the high-metric unreachable default from the [kernel VRF setup](https://docs.kernel.org/networking/vrf.html#setup), so it never falls through to the main table. Leaf1 answered two of A's three requests with ICMP host unreachable from A's gateway. Neither of leaf1's uplinks carried a packet to `198.51.100.1`.

### The underlay never carries tenant prefixes

The tenant table and the main table stay apart. Leaf1 sends the encapsulated packet through its main table, which reaches `10.254.0.13` over both spines. The spines need only that VTEP address.

```bash
jq -c '[.[].dst]' "$external"/spine1/underlay.kernel-routes/ip-j-route-show.json
```

```text
["10.0.0.0/31","10.0.0.4/31","10.0.0.8/31","10.254.0.11","10.254.0.12","10.254.0.13","10.255.0.11","10.255.0.12","10.255.0.13"]
```

Spine1 held only fabric links and loopbacks. The verifier checked the main table of every fabric node, border1 included. No tenant, handoff or CE prefix appeared.

## Case C bridges inside one subnet

Case C moves B to `192.168.10.12` on leaf2 VLAN 10. Both leaves carry VLAN 10, VNI 10010 and the gateway `192.168.10.1`. A reaches B by bridging, as in Lab 03. Type 5 export is off.

### Control plane

```mermaid
flowchart LR
    L2["leaf2 · B on VLAN 10"] -->|"Type 3 and MAC-only Type 2 · RT 65530:10010"| RR["spine1 and spine2 · reflectors"]
    RR --> V["leaf1 MAC-VRF · VNI 10010"]
    V --> Z["Zebra · flood row and B's MAC row"]
```

```bash
stretched=$(ls -d artifacts/04-irb-stretched/"$RUN_ID"/verify/* | head -n 1)
jq -c 'to_entries[] | select(.key | test(":")) | {rd: .key, type2: [.value | keys[] | select(startswith("[2]"))]} | select(.type2 | length > 0)' \
	"$stretched"/leaf1/overlay.type2-paths/*.json
jq -c '.[] | {dst, dev, type} | with_entries(select(.value != null))' "$stretched"/leaf1/irb.isolation/ip-j-route-show-vrf-tenant-a.json
```

```text
{"rd":"10.255.0.11:10010","type2":["[2]:[0]:[48]:[02:00:00:00:10:11]"]}
{"rd":"10.255.0.12:10010","type2":["[2]:[0]:[48]:[02:00:00:00:10:12]"]}
{"dst":"default","type":"unreachable"}
{"dst":"192.168.10.0/24","dev":"gw10"}
```

Both Type 2 routes are MAC-only. Neither leaf advertised a MAC/IP route, so leaf1's table 1001 has no host route for B. It holds the connected subnet on `gw10` and the unreachable default. No route carries the gateway MAC.

### Data plane

```mermaid
flowchart LR
    A["A"] -->|"to 02:00:00:00:10:12 · TTL 64"| L1["leaf1 · bridge VLAN 10"]
    L1 -->|"VNI 10010 · same frame"| L2["leaf2 · bridge VLAN 10"]
    L2 -->|"TTL 64"| B["B"]
    A -.->|"to 02:00:00:00:00:0a"| G1["leaf1 gw10"]
    B -.->|"to 02:00:00:00:00:0a"| G2["leaf2 gw10"]
```

This capture holds request 1 of echo 3884 on leaf1's uplink `eth2` in run `i4c100800be`.

```bash
tcpdump -nn -e -v -t -r tests/fixtures/irb-stretched.pcap
```

```text
aa:c1:ab:81:3f:78 > aa:c1:ab:2b:76:ea, ethertype IPv4 (0x0800), length 1564: (tos 0x0, ttl 64, id 29196, offset 0, flags [none], proto UDP (17), length 1550)
    10.254.0.11.59996 > 10.254.0.12.4789: VXLAN, flags [I] (0x08), vni 10010
02:00:00:00:10:11 > 02:00:00:00:10:12, ethertype IPv4 (0x0800), length 1514: (tos 0x0, ttl 64, id 0, offset 0, flags [DF], proto ICMP (1), length 1500)
    192.168.10.11 > 192.168.10.12: ICMP echo request, id 3884, seq 1, length 1480
```

| Request 1 on a leaf1 uplink | Case A, echo 2956 on `eth1` | Case C, echo 3884 on `eth2` |
| --- | --- | --- |
| VNI | 50001 | 10010 |
| Tenant Ethernet | `02:00:00:00:04:01` to `02:00:00:00:04:02` | `02:00:00:00:10:11` to `02:00:00:00:10:12` |
| Tenant IPv4 | `192.168.10.11` to `192.168.20.12` | `192.168.10.11` to `192.168.10.12` |
| Tenant IPv4 TTL | 63 | 64 |

A destination in another subnet puts the L3VNI and the two RMACs on the wire, and the TTL drops by one. A destination in the same subnet puts the L2VNI and the two host MACs on the wire, and the TTL stays at 64. A's broadcast ARP request for B also crossed the uplink in VNI 10010. Leaf1 had only a MAC-only route for B, so it had no binding to answer from.

## The RMAC and the anycast gateway MAC have opposite jobs

Case C gives each leaf two MACs.

| MAC | Leaf1 devices | Same on both leaves | Sent over VXLAN |
| --- | --- | --- | --- |
| RMAC `02:00:00:00:04:01` | `br0`, `vlan10`, `vlan4001` | No | Yes, as the inner destination of routed packets |
| Anycast gateway `02:00:00:00:00:0a` | `gw10` | Yes | No |

Each leaf needs its own RMAC. [RFC 9135 §8.1](https://www.rfc-editor.org/rfc/rfc9135.html#section-8.1) sends it with the leaf's routes, and other leaves write it as the inner destination MAC. Leaf1's FDB maps each RMAC to one VTEP. In case B, `02:00:00:00:04:02` mapped to `10.254.0.12` and `02:00:00:00:04:03` to `10.254.0.13`.

The anycast gateway MAC is the opposite. Both leaves answer for `192.168.10.1` with the same MAC, and frames to that MAC must end at the local leaf. FRR recommends one gateway MAC across VTEPs for host mobility ([FRR anycast gateways](https://docs.frrouting.org/en/stable-10.7/evpn.html#anycast-gateways-with-single-vxlan-device)).

```bash
for host in hosta hostb; do
	jq -c --arg host "$host" '.[] | select(.dst == "192.168.10.1") | {host: $host, gateway: .dst, lladdr}' "$stretched"/"$host"/irb.gateway/ip-j-neigh-show-nud-all.json
done
```

```text
{"host":"hosta","gateway":"192.168.10.1","lladdr":"02:00:00:00:00:0a"}
{"host":"hostb","gateway":"192.168.10.1","lladdr":"02:00:00:00:00:0a"}
```

Case A does not split the two MACs. Each gateway subnet exists on one leaf, so `vlan10` holds `192.168.10.1` with leaf1's RMAC. In run `i4a1007357d`, A cached `02:00:00:00:04:01` for its gateway.

## Four settings keep the gateway local

```bash
jq -c '.[] | select(.ifname | test("^(vlan10|gw10|vx0)$")) | {ifname, address, link, kind: .linkinfo.info_kind, mode: .linkinfo.info_data.mode, neigh_suppress: .linkinfo.info_slave_data.neigh_suppress} | with_entries(select(.value != null))' \
	"$stretched"/leaf1/irb.links/ip-j-d-link-show.json
jq -c '.[] | select(.ifname == "vlan10" or .ifname == "gw10") | {ifname, addresses: [.addr_info[] | "\(.local)/\(.prefixlen)"]}' "$stretched"/leaf1/irb.links/ip-j-addr-show.json
grep arp_ignore "$stretched"/leaf1/irb.isolation/sysctl-*.txt
jq -c '.[] | select(.mac == "02:00:00:00:00:0a" and .vlan == 10) | {mac, ifname, vlan, state}' "$stretched"/leaf1/irb.anycast-fdb/*.json
```

```text
{"ifname":"vx0","address":"06:e4:d8:87:ab:2a","kind":"vxlan","neigh_suppress":true}
{"ifname":"vlan10","address":"02:00:00:00:04:01","link":"br0","kind":"vlan"}
{"ifname":"gw10","address":"02:00:00:00:00:0a","link":"vlan10","kind":"macvlan","mode":"private"}
{"ifname":"vlan10","addresses":[]}
{"ifname":"gw10","addresses":["192.168.10.1/24"]}
net.ipv4.conf.vlan10.arp_ignore = 1
{"mac":"02:00:00:00:00:0a","ifname":"br0","vlan":10,"state":"permanent"}
```

| Setting on each leaf | What it does | Evidence |
| --- | --- | --- |
| `gw10`, a `macvlan` in `mode private` on `vlan10`, with the anycast MAC and `192.168.10.1/24` | Gives the gateway address its own MAC. `vlan10` keeps the RMAC and has no address. | The [FRR anycast gateway example](https://docs.frrouting.org/en/stable-10.7/evpn.html#anycast-gateways-with-single-vxlan-device) uses the same device type and mode. No run in this project tried another mode. |
| `bridge fdb add 02:00:00:00:00:0a dev br0 self local vlan 10` | A `local` entry makes the bridge terminate frames for that MAC and VLAN instead of forwarding them ([bridge(8)](https://man7.org/linux/man-pages/man8/bridge.8.html)). | FRR calls the entry critical to keep the anycast MAC off the overlay. No run removed it alone. |
| `net.ipv4.conf.vlan10.arp_ignore=1` | `vlan10` answers ARP only for addresses on `vlan10` ([ip-sysctl](https://docs.kernel.org/networking/ip-sysctl.html#proc-sys-net-ipv4-variables)). It has none. | Pilot capture `c-no-ignore` |
| `neigh_suppress on` on `vx0` | Turns on ARP and ND proxy and suppression on the tunnel port ([bridge(8)](https://man7.org/linux/man-pages/man8/bridge.8.html)). The kernel does the suppression, not FRR ([FRR interface notes](https://docs.frrouting.org/en/stable-10.7/evpn.html#linux-interface-configuration)). | Pilot capture `c-no-suppress` |

In run `i4c100800be`, each host flushed its gateway entry and pinged `192.168.10.1`. Print leaf1's ARP frames and count VXLAN frames on both uplinks for that exchange.

```bash
tcpdump -nn -e -t -r "$stretched"/leaf1/irb.wire.gateways/eth3.pcap arp
for uplink in eth1 eth2; do
	tcpdump -nn -r "$stretched"/leaf1/irb.wire.gateways/"$uplink".pcap 'udp port 4789' | wc -l
done
```

```text
02:00:00:00:10:11 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 192.168.10.1 tell 192.168.10.11, length 28
02:00:00:00:00:0a > 02:00:00:00:10:11, ethertype ARP (0x0806), length 42: Reply 192.168.10.1 is-at 02:00:00:00:00:0a, length 28
02:00:00:00:00:0a > 02:00:00:00:10:11, ethertype ARP (0x0806), length 42: Request who-has 192.168.10.11 tell 192.168.10.1, length 28
02:00:00:00:10:11 > 02:00:00:00:00:0a, ethertype ARP (0x0806), length 42: Reply 192.168.10.11 is-at 02:00:00:00:10:11, length 28
0
0
```

A's request got one reply, from `02:00:00:00:00:0a`, on its own access port. The last two lines are leaf1 refreshing its entry for A. Neither uplink carried a VXLAN frame during the exchange. The uplink captures hold only the verifier's pings between the VTEP addresses, which show that each tap was listening. Leaf2's captures show the same for B.

A gateway ping alone cannot show these settings at work. A separate pilot fabric used the same gateway configuration and changed one setting at a time. Its captures are `c-no-suppress` and `c-no-ignore` in `tests/fixtures/irb-wire.json`, which the [fixture notes](../../tests/fixtures/README.md#lab-04-wire-captures) describe.

- With `neigh_suppress` off, each host's ARP request for `192.168.10.1` crossed VXLAN, and both leaves answered it.
- With suppression on and `arp_ignore` set to 0 on leaf2 only, leaf2 answered B from both `02:00:00:00:00:0a` and its RMAC `02:00:00:00:04:02`. Leaf1's table 1001 also gained a host route for `192.168.10.12` through `vlan4001`, and the verifier's isolation check failed on that route.

Every ping in both pilot captures still got 3 of 3 replies. The verifier therefore counts the ARP replies on each access port and checks the uplinks for gateway frames.
