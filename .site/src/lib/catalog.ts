export const CONCEPTS = [
  { id: 'underlay-overlay', short: 'Underlay and overlay' },
  { id: 'vxlan', short: 'VXLAN tunnels' },
  { id: 'evpn-route-types', short: 'EVPN route types' },
  { id: 'rd-rt-vrf', short: 'RD, RT and VRF' },
  { id: 'symmetric-irb', short: 'Symmetric IRB' },
  { id: 'multihoming', short: 'Multihoming' },
  { id: 'convergence', short: 'Convergence' },
  { id: 'kubernetes-integration', short: 'Kubernetes Services' },
  { id: 'ai-fabric', short: 'AI fabrics' },
] as const;

export type ConceptId = (typeof CONCEPTS)[number]['id'];

export const STAGES = [
  { id: 'gate', title: 'Check the stack', blurb: 'Phase 0 shows that a reflected EVPN route programs Linux and forwards a real frame on this host.' },
  { id: 'underlay', title: 'Route the underlay', blurb: 'Loopbacks, eBGP and two equal-cost paths. No overlay yet.' },
  { id: 'bridging', title: 'Bridge across it', blurb: 'Carry Ethernet in VXLAN, first from static entries and then from EVPN routes.' },
  { id: 'routing', title: 'Route tenants', blurb: 'Distributed gateways, external prefixes and two tenants that reuse the same addresses.' },
  { id: 'resilience', title: 'Survive failures', blurb: 'Dual-homed hosts, moved MACs and cut links, with recovery timed by numbered probes.' },
  { id: 'workloads', title: 'Carry workloads', blurb: 'Lab 08 advertises a Kubernetes Service address into a tenant. Lab 09 deploys its own fabric for simulated GPU traffic, with no Kubernetes.' },
] as const;

export type StageId = (typeof STAGES)[number]['id'];

export interface Ref {
  doc?: string;
  anchor?: string;
}

export type Note =
  | { kind: 'check'; text: string; at: Ref }
  | { kind: 'recorded'; text: string; runId: string; at: Ref }
  | { kind: 'recorded'; text: string; runs: string; at: Ref }
  | { kind: 'predict'; text: string; at: Ref };

export interface Selection {
  lab: string;
  label: string;
}

export interface Lab {
  id: string;
  number: string;
  short: string;
  stage: StageId;
  question: string;
  summary: string;
  selections: Selection[];
  concepts: ConceptId[];
  notes: Note[];
  offline?: { text: string; at: Ref };
  needs?: { text: string; at: Ref }[];
  caution?: string;
  status?: 'experimental';
}

export const LABS: Lab[] = [
  {
    id: '00-compatibility',
    number: '00',
    short: 'Compatibility gate',
    stage: 'gate',
    question: 'Can a reflected MAC route program Linux and forward a real frame?',
    summary:
      'A route reflector can advertise a MAC without forwarding a single VXLAN packet. Phase 0 follows host A’s MAC from leaf1 through both reflectors into leaf2’s forwarding database, then cuts an EVPN session and an uplink separately.',
    selections: [{ lab: '00-compatibility', label: 'Phase 0' }],
    concepts: ['evpn-route-types', 'underlay-overlay', 'vxlan'],
    notes: [
      { kind: 'check', text: 'Before any host traffic, leaf2 has leaf1’s Type 3 route from both spines and an all-zero FDB entry that points to 10.254.0.11.', at: { anchor: 'start-with-a-clean-overlay' } },
      { kind: 'check', text: 'Host A’s MAC-only Type 2 route reaches leaf2 under RD 10.255.0.11:10010 with RT 65530:10010 and local preference 175 on both paths.', at: { anchor: 'trace-a-frame' } },
      { kind: 'predict', text: 'If one EVPN session goes down but both uplinks stay up, which state on leaf2 must survive?', at: { anchor: 'separate-a-lost-route-from-a-lost-link' } },
    ],
    offline: { text: 'Decode the four captured Phase 0 packets with tcpdump.', at: { anchor: 'trace-a-frame' } },
  },
  {
    id: '01-l3-clos',
    number: '01',
    short: 'L3 Clos',
    stage: 'underlay',
    question: 'Which equal-cost path survives a cut? What happens if both uplinks fail?',
    summary:
      'Two spines and two leaves run eBGP over four /31 links with no overlay. Find the uplink that carries a loopback ping, cut it at the spine end and watch the next-hop group shrink and refill.',
    selections: [{ lab: '01-l3-clos', label: 'Lab 01' }],
    concepts: ['underlay-overlay', 'convergence'],
    notes: [
      { kind: 'check', text: 'Leaf1 holds two valid BGP paths to 10.254.0.12/32 and installs two next hops, 10.0.0.0 on eth1 and 10.0.0.2 on eth2.', at: { anchor: 'follow-the-route-on-leaf1' } },
      { kind: 'predict', text: 'A single route lookup returns one next hop. Which one will a ping use, and will the reply come back the same way?', at: { anchor: 'follow-the-route-on-leaf1' } },
      { kind: 'recorded', runId: 'l11797719837', text: 'The ping used eth2. All 21 probes during the cut got replies. Twelve of 98 went unanswered while the second path returned.', at: { doc: 'docs/clean-host.md', anchor: 'one-uplink-cut' } },
      { kind: 'check', text: 'After repair, three tagged requests through each uplink get replies: eth1 (3/3), eth2 (3/3).', at: { anchor: 'check-both-paths-after-repair' } },
    ],
  },
  {
    id: '02-static-vxlan',
    number: '02',
    short: 'Static VXLAN',
    stage: 'bridging',
    question: 'What breaks when the flood destination, tunnel ID or MTU changes?',
    summary:
      'The leaves bridge two hosts through a static Linux VXLAN tunnel. No EVPN session distributes MAC addresses. Remove the flood entry, change the VNI and shrink the fabric MTU, one fault at a time.',
    selections: [{ lab: '02-static-vxlan', label: 'Lab 02' }],
    concepts: ['vxlan', 'underlay-overlay'],
    notes: [
      { kind: 'predict', text: 'Why does a unicast packet to B still need a flood entry after A has learned B’s MAC address?', at: { anchor: 'follow-the-route-and-the-frame' } },
      { kind: 'check', text: 'On the uplink, the outer header runs 10.254.0.11 → 10.254.0.12 on UDP 4789 with VNI 10010 and an outer IP length of 1550 bytes.', at: { anchor: 'follow-the-route-and-the-frame' } },
      { kind: 'recorded', runs: 'one run on the tested host', text: 'All five requests crossed spine2 and all five replies crossed spine1.', at: { anchor: 'follow-the-route-and-the-frame' } },
      { kind: 'check', text: 'A passing fault test sees the host outage while the VTEP ping keeps working.', at: { anchor: 'break-one-thing-at-a-time' } },
    ],
    offline: { text: 'Read a captured Lab 02 echo with tcpdump before you deploy anything.', at: { doc: 'README.md', anchor: 'read-a-packet' } },
  },
  {
    id: '03-evpn-l2',
    number: '03',
    short: 'EVPN bridging',
    stage: 'bridging',
    question: 'How do Type 3 and Type 2 routes change what crosses the tunnel?',
    summary:
      'EVPN replaces Lab 02’s static flood entry. Type 3 routes build the flood list before any host speaks. Type 2 routes then teach each leaf the remote MAC and, with temporary SVIs, its IP binding.',
    selections: [{ lab: '03-evpn-l2', label: 'Lab 03' }],
    concepts: ['evpn-route-types', 'rd-rt-vrf', 'vxlan'],
    notes: [
      { kind: 'check', text: 'Before the first ARP, leaf1 has leaf2’s Type 3 route from both spines, a flood row to 10.254.0.12 and no Type 2 routes.', at: { anchor: 'find-leaf2-before-the-first-arp' } },
      { kind: 'check', text: 'With ARP suppression on, A’s request for B gets a local answer on eth3 and neither uplink carries it.', at: { anchor: 'learn-bs-mac-then-its-ip-address' } },
      { kind: 'recorded', runId: 'e3034747', text: 'During imet-withdraw, three broadcast requests reached eth3 and none crossed an uplink, while 77 echo pairs to B’s known MAC crossed the tunnel.', at: { anchor: 'break-one-evpn-dependency-at-a-time' } },
    ],
  },
  {
    id: '04-symmetric-irb',
    number: '04',
    short: 'Symmetric IRB',
    stage: 'routing',
    question: 'When does a frame cross a subnet boundary, and which external prefix reaches the tenant?',
    summary:
      'Each leaf gains the tenant VRF tenant-a with L3 VNI 50001. Case A routes between subnets on two leaves. Case B imports one filtered prefix from a CE through border1. Case C stretches one subnet across both leaves behind an anycast gateway.',
    selections: [
      { lab: '04-symmetric-irb', label: 'Case A · routed' },
      { lab: '04-irb-external', label: 'Case B · external' },
      { lab: '04-irb-stretched', label: 'Case C · stretched' },
    ],
    concepts: ['symmetric-irb', 'rd-rt-vrf', 'evpn-route-types'],
    notes: [
      { kind: 'check', text: 'Each leaf binds VNI 50001 to tenant-a with its own router MAC. Leaf1 has no VNI 10020, and leaf2 has no VNI 10010.', at: { anchor: 'follow-bs-route-into-leaf1s-tenant-tables' } },
      { kind: 'recorded', runId: 'i4a1007357d', text: 'Echo request 1 crossed the uplink in VNI 50001 from router MAC 02:00:00:00:04:01 to 02:00:00:00:04:02. Its inner TTL fell from 64 to 63 at leaf1 and to 62 at leaf2.', at: { anchor: 'compare-the-echo-at-each-hop' } },
      { kind: 'check', text: 'Leaf1 holds one Type 5 route for 203.0.113.0/24 from border1. A ping to the rejected 198.51.100.1 stops at leaf1, which answers with host unreachable.', at: { anchor: 'trace-the-approved-and-rejected-pings' } },
      { kind: 'check', text: 'In case C both hosts resolve 192.168.10.1 to the anycast MAC 02:00:00:00:00:0a, each from its own access port.', at: { anchor: 'check-both-gateway-resolutions' } },
    ],
  },
  {
    id: '05-multi-tenancy',
    number: '05',
    short: 'Tenant isolation',
    stage: 'routing',
    question: 'Two tenants use the same IP addresses. Which host actually replied?',
    summary:
      'Tenants A–B and C–D send from the same 192.168.10.11 to the same destination in separate VRFs. Repeated payload bytes, aa and cc, show which receiver each packet reached.',
    selections: [
      { lab: '05-multi-tenancy', label: 'Case A · routed' },
      { lab: '05-multi-tenancy-stretched', label: 'Case B · bridged' },
    ],
    concepts: ['rd-rt-vrf', 'symmetric-irb'],
    notes: [
      { kind: 'predict', text: 'Both senders hand the packet to gateway 192.168.10.1. Which L3 VNI will leaf1 use for each one?', at: { anchor: 'case-a--route-to-the-same-32-in-two-vrfs' } },
      { kind: 'check', text: 'Find aaaa in VNI 50001 and at B only. Find cccc in VNI 50002 and at D only.', at: { anchor: 'match-the-simultaneous-captures' } },
      { kind: 'check', text: 'When leaf1 loses tenant-a’s import RT, only A’s two paths and kernel route disappear. C must still reach D.', at: { anchor: 'compare-withdrawal-and-recovery' } },
      { kind: 'check', text: 'In the bridged case, a single aa broadcast at D or cc broadcast at B breaks isolation.', at: { anchor: 'case-b--bridge-overlapping-subnets' } },
    ],
  },
  {
    id: '06-evpn-multihoming',
    number: '06',
    short: 'Multihoming',
    stage: 'resilience',
    status: 'experimental',
    question: 'How do two switches share an LACP bond and deliver one broadcast?',
    summary:
      'Host A bonds one link to leaf1 and one to leaf2. Follow the bond from LACP through EVPN Types 1 and 4 to the forwarding table on leaf3. Then cut each member and move the designated forwarder.',
    selections: [{ lab: '06-evpn-multihoming', label: 'Lab 06' }],
    concepts: ['multihoming', 'evpn-route-types', 'convergence'],
    notes: [
      { kind: 'predict', text: 'Host A uses both links to independent switches. How does it receive a broadcast from B only once?', at: { anchor: 'count-every-broadcast' } },
      { kind: 'check', text: 'On leaf3, the vx0 entry for A’s MAC names a next-hop group. Follow its ID through ip nexthop to each attachment VTEP.', at: { anchor: 'trace-as-mac-to-two-next-hops' } },
      { kind: 'recorded', runs: 'three rounds of fresh deployments', text: 'With the local FRR build, all nine timed trials met the three-second limit.', at: { doc: 'labs/06-evpn-multihoming/measurements.md' } },
      { kind: 'recorded', runId: 'mh5ece8274', text: 'With stock FRR, leaf2 kept flooding and host A received each broadcast from B twice.', at: { doc: 'docs/concepts/multihoming.md', anchor: 'what-stock-frr-did-on-this-host' } },
    ],
    offline: { text: 'Extract the native recording and replay its three faults without Docker.', at: { anchor: 'replay-a-saved-run' } },
    needs: [{ text: 'The multihoming router image, built from FRR and iproute2 sources.', at: { doc: 'images/frr-mh/README.md' } }],
    caution:
      'Results depend on the FRR build. The default native mode runs a local FRR 10.7.1 build on all five routers. The earlier assisted mode ran stock Zebra with a helper process and a static peer filter. Stock FRR failed the forwarding checks on the tested host. Compare runs only within one mode.',
  },
  {
    id: '07-failure-convergence',
    number: '07',
    short: 'Convergence',
    stage: 'resilience',
    question: 'After a MAC move or a link failure, when do replies resume and stay up?',
    summary:
      'Host F moves from leaf2 to border1 while E pings it and A pings B as a control. Match the Type 2 route to the FDB, then follow each request and reply through nine fault scenarios.',
    selections: [{ lab: '07-failure-convergence', label: 'Lab 07' }],
    concepts: ['convergence', 'evpn-route-types', 'multihoming'],
    notes: [
      { kind: 'predict', text: 'When host F moves to another VTEP, which packet first takes the new path?', at: { anchor: 'follow-each-request-and-reply' } },
      { kind: 'check', text: 'Compare both reflectors’ MAC Mobility communities with Zebra’s remote sequence and the destination on vx0.', at: { anchor: 'match-the-type-2-route-to-the-fdb' } },
      { kind: 'recorded', runs: 'the final integration batch', text: 'All 37 trials passed: three deployments ran the nine core scenarios and a fourth ran five pairs with and without BFD.', at: { doc: 'labs/07-failure-convergence/measurements.md', anchor: 'results-on-one-linux-host' } },
    ],
    offline: { text: 'Extract the recorded MAC move and follow it with jq.', at: { anchor: 'match-the-type-2-route-to-the-fdb' } },
    needs: [{ text: 'The BFD comparison is optional. Export EFL_BFD=1 before the integration run.', at: { anchor: 'repeat-all-nine-scenarios' } }],
  },
  {
    id: '08-kubernetes-cilium',
    number: '08',
    short: 'Kubernetes',
    stage: 'workloads',
    question: 'Which Cilium worker receives a Service request, and which Pod answers?',
    summary:
      'Cilium on a private kind cluster advertises a Service address over BGP, and the fabric carries it to the border as an EVPN Type 5 route. Follow a request from 203.0.113.2 to 172.30.80.10:8080 to the worker and Pod that answer.',
    selections: [{ lab: '08-kubernetes-cilium', label: 'Lab 08' }],
    concepts: ['kubernetes-integration', 'symmetric-irb', 'rd-rt-vrf'],
    notes: [
      { kind: 'check', text: 'The same HTTP query and TCP sequence numbers appear at the CE handoff, inside VNI 50001 on a border uplink, on the access port and at the worker.', at: { anchor: 'trace-a-request' } },
      { kind: 'check', text: 'The response body names the backend’s node. Both workers’ management captures stay empty for this flow.', at: { anchor: 'trace-a-request' } },
      { kind: 'check', text: 'During service-withdraw the runner scales Deployments and patches the Service. Its UID and VIP must stay the same.', at: { anchor: 'move-the-backend-and-withdraw-the-vip' } },
    ],
    offline: { text: 'The offline tests replay all five fault experiments from a sanitized archive.', at: { anchor: 'replay-the-experiment' } },
    needs: [{ text: 'kind 0.32.0, kubectl 1.36, Helm 3 and the Cilium CLI 0.18.6, plus registry access.', at: { doc: 'docs/clean-host.md', anchor: 'kubernetes-tools' } }],
  },
  {
    id: '09-ai-datacenter-fabric',
    number: '09',
    short: 'AI networks',
    stage: 'workloads',
    question: 'Can a tenant API stay reachable while the simulated compute path fails?',
    summary:
      'Hosts A and B model GPU hosts with separate front-end, back-end and management paths. Cut the back-end link and check that the API in the tenant VRF keeps answering while the compute probes fail.',
    selections: [{ lab: '09-ai-datacenter-fabric', label: 'Lab 09' }],
    concepts: ['ai-fabric', 'rd-rt-vrf', 'symmetric-irb'],
    notes: [
      { kind: 'check', text: 'One continuous capture on each of ten interfaces spans all three phases. Duplicate, missing or late packets fail the check, except for the planned back-end losses.', at: { anchor: 'what-the-checks-establish' } },
      { kind: 'recorded', runId: 'ai6241524928', text: 'The router lost its connected route to B’s /31 and returned a network error for probe 4. Probe 7 was the first of three replies after repair.', at: { anchor: 'inspect-the-outage-offline' } },
      { kind: 'check', text: 'The probes sample delivery every 600 ms. They cannot exclude a shorter outage between sends.', at: { anchor: 'what-the-checks-establish' } },
    ],
    offline: { text: 'Read a finished trial’s checks and captures with jq and tcpdump.', at: { anchor: 'inspect-the-outage-offline' } },
    caution: 'Lab 09 simulates traffic between GPU hosts on Linux software forwarding. It does not measure RDMA or hardware throughput.',
  },
];

export const LAB_IDS = LABS.map((lab) => lab.id);

export function labReadme(lab: Lab): string {
  return `labs/${lab.id}/README.md`;
}

export function refDoc(lab: Lab, ref: Ref): string {
  return ref.doc ?? labReadme(lab);
}

export const REFERENCE = [
  {
    title: 'Set up a host',
    docs: [
      { file: 'docs/clean-host.md', blurb: 'Set up Docker Engine, Containerlab and the Kubernetes tools on an Ubuntu 24.04 guest.' },
      { file: 'docs/eve-ng.md', blurb: 'Add a host, join a third VTEP or advertise a prefix. Choose where to run the nodes and which files to prepare.' },
    ],
  },
  {
    title: 'Evidence',
    docs: [
      { file: 'docs/compatibility.md', blurb: 'The tested stack, how recovery is measured and what each lab’s probes saw.' },
      { file: 'docs/integration-results.md', blurb: 'Ubuntu VM runs, a kernel comparison and how to repeat the checks.' },
      { file: 'tests/fixtures/README.md', blurb: 'The recorded routes, captures and runs that the offline tests replay.' },
    ],
  },
  {
    title: 'Design decisions',
    docs: [
      { file: 'docs/adr/0001-bgp-peering.md', blurb: 'Why the IPv4 and EVPN sessions stay separate.' },
      { file: 'docs/adr/0002-vxlan-device.md', blurb: 'Why VLAN 10 maps to VNI 10010 on a single VXLAN device.' },
    ],
  },
  {
    title: 'Builds and releases',
    docs: [
      { file: 'images/frr-mh/README.md', blurb: 'The experimental FRR build for Lab 06 and what it changes.' },
      { file: 'docs/releases/v0.3.1.md', blurb: 'Catch configuration drift and leftover host ports in the EVE-NG labs.' },
      { file: 'docs/releases/v0.3.0.md', blurb: 'Run the external router in EVE-NG and trace the prefix that reaches the Lab 04 fabric.' },
      { file: 'docs/releases/v0.2.1.md', blurb: 'Screenshots of Cloud1, the Networks panel and both Lab 03 topologies in EVE-NG.' },
      { file: 'docs/releases/v0.2.0.md', blurb: 'Lab 03 on EVE-NG Freemium, with stricter EVPN route and LACP checks.' },
      { file: 'docs/releases/v0.1.1.md', blurb: 'Stricter checks for recovery timing, uplink direction and multihoming evidence.' },
      { file: 'docs/releases/v0.1.0.md', blurb: 'Supported scope, requirements, validation and limitations of v0.1.0.' },
    ],
  },
];
