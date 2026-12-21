# Lab 06 · Attach one host to two VTEPs

How can one host use both links to independent switches and receive a broadcast only once? Follow one 802.3ad bond from LACP through EVPN Types 1 and 4 to the forwarding table on a third leaf. Then cut each member and move the designated forwarder (DF).

**Experimental.** The default `native` mode uses a [local build of FRR 10.7.1](../../images/frr-mh/README.md) on the three leaves and two spines. Zebra programs the MAC binding, flood flags and peer filters from EVPN events. All five routers schedule BGP route processing on the next event. The [stock control](#compare-stock-frr) shows why the distinction matters.

## Replay a saved run

Use Bash, `jq`, `tcpdump` and the project's [Python environment](../../README.md#prepare-the-host). From the repository root, extract the [native recording](../../tests/fixtures/README.md#two-source-native-trials) and replay its three faults. The replay works offline without Docker.

```bash
run=$(mktemp -d)
tar -xJf tests/fixtures/multihoming/zebra-dual.tar.xz -C "$run"
.venv/bin/python -m scripts.mh_report --strict --dataplane native --repetitions 1 "$run"
```

Keep the same shell and skip to [Check the bond and the segment](#check-the-bond-and-the-segment). The examples below use run `it2bb575c041`.

## Deploy the fabric and run three faults

For a live run, [prepare an isolated Linux host](../../README.md#prepare-the-host). Use the default inventory and a dedicated Bash shell. The shell exits on error.

Host A (`hosta`) bonds `eth1` to leaf1 and `eth2` to leaf2. Host B (`hostb`) connects to leaf3. All three access ports use VLAN 10 and VNI 10010. B uses `192.168.10.12` for the probe and a [second address](#choose-the-control-address) for the control. Leaf1 offers DF preference 500 and leaf2 offers 100.

```mermaid
flowchart TB
    S1["spine1"] --- L1["leaf1 · 10.254.0.11"]
    S1 --- L2["leaf2 · 10.254.0.12"]
    S1 --- L3["leaf3 · 10.254.0.14"]
    S2["spine2"] --- L1
    S2 --- L2
    S2 --- L3
    L1 ---|"eth3 to eth1"| A["A · bond0 · 192.168.10.11"]
    L2 ---|"eth3 to eth2"| A
    L3 ---|"eth3 to eth1"| B["B · 192.168.10.12 + control"]
```

The build downloads the [pinned sources](../../versions.env) and Alpine packages. Check [kernel requirements](../../docs/compatibility.md#experimental-multihoming) before deploying.

`make preflight` creates a throwaway bond in a temporary container from the native image and reads it back. On a host whose kernel keeps `lacp_strict`, look for this line:

```text
ok   preflight.bond.lacp_strict: min_links 1, lacp_strict true (expected min_links 1, lacp_strict true)
```

On Ubuntu's GA kernel `6.8.0-155-generic`, the line starts with `FAIL` and shows `lacp_strict absent`. `make preflight` then fails, and `set -e` stops the commands below before `make up`. `make up` repeats the check and refuses before it creates a run directory.

If the native image is missing, preflight prints `warn preflight.image.FRR_MH_IMAGE` and skips the probe. Run `make build-images` with `LAB=06-evpn-multihoming` exported, as below, and run preflight again.

A pass proves only the bond setting. `make verify` checks the deployed bonds, filters and packets. The [compatibility notes](../../docs/compatibility.md#experimental-multihoming) list the limits and explain what to check after a probe timeout.

```bash
set -euo pipefail
export LAB=06-evpn-multihoming
RUN_ID=$(python3 -c 'import secrets; print(secrets.token_hex(6))')
export RUN_ID
run=artifacts/$LAB/$RUN_ID
echo "$run"
make build-images
make preflight
make render
(
	make up
	trap 'status=$?; make collect || status=$?; make down || status=$?; exit "$status"' EXIT
	make verify
	make fault SCENARIO=member1-down
	make fault SCENARIO=member2-down
	make fault SCENARIO=df-preference
)
```

After a successful `make up`, the subshell collects evidence and removes that run even if a check fails. If deployment fails, follow the cleanup instructions for a partial deployment only. Leave an existing run alone if the ID was taken. On failure, inspect the printed directory and its `results.json` before you start a fresh run.

Each fault verifies the baseline, injects one change, repairs it and verifies again. The runner repairs the port or the preference even if you interrupt it. If it cannot confirm the repair, it refuses another injection on that deployment. You can still use `make verify`, `make collect` and `make down`.

| `SCENARIO` | Change | Expected result |
| --- | --- | --- |
| `member1-down` | Set `eth3` down on leaf1, then up. | B reaches A through leaf2 before repair. |
| `member2-down` | Set `eth3` down on leaf2, then up. | B reaches A through leaf1 before repair. |
| `df-preference` | Lower leaf1's preference from 500 to 50, then restore it. | Leaf2 becomes the DF. Unicast continues on both links. |

During verification, look for these lines. The CLI also lists the underlay paths.

```text
Experimental EVPN multihoming (native)
PASS verify baseline: 87/87 checks passed
  hosta has 2 active LACP ports with partner 02:00:00:00:06:aa
  leaf3 forwards 02:00:00:00:10:11 on ESI 03:02:00:00:00:06:aa:00:00:0a via 10.254.0.11, 10.254.0.12
  VNI 10010 delivered 17 UDP packets on eth1, 23 UDP packets on eth2. The bond received 3 broadcasts once each via the DF on eth1 and sent 12 with 0 reflections
```

The UDP split depends on the flow hash. Expect both links to carry some of the 40 datagrams. The counts can differ on your run.

## Check the bond and the segment

Use the first verification snapshot. Read the LACP view on A and on both leaves, then [FRR's view of the Ethernet segment](https://docs.frrouting.org/en/stable-10.7/bgp.html#evpn-multihoming) on all three leaves.

```bash
snapshots=("$run"/verify/*)
v=${snapshots[0]}
jq -c '.[] | select(.id == "mh.lacp") | [.node, .observed.system, .observed.partner,
	(.observed.members | map_values([.actor_port, .partner_port]))]' "$v/checks.json"
jq -c '.[] | select(.id == "mh.control") | .observed | to_entries[]
	| [.key, .value.segment.dfPreference, .value.segment.df, .value.segment.active]' "$v/checks.json"
for pe in leaf1 leaf2; do
    jq -c --arg node "$pe" '.[] | select(.ifname == "bond0") |
        .linkinfo.info_data | [$node, .min_links, .lacp_strict]' "$v/$pe/mh.lacp/ip-j-d-link-show.json"
done
```

Observed in run `it2bb575c041`.

```text
["hosta","02:00:00:00:10:11","02:00:00:00:06:aa",{"eth1":[1,1],"eth2":[2,2]}]
["leaf1","02:00:00:00:06:aa","02:00:00:00:10:11",{"eth3":[1,1]}]
["leaf2","02:00:00:00:06:aa","02:00:00:00:10:11",{"eth3":[2,2]}]
["leaf1",500,true,["10.254.0.12"]]
["leaf2",100,false,["10.254.0.11"]]
["leaf3",0,false,["10.254.0.11","10.254.0.12"]]
["leaf1",1,true]
["leaf2",1,true]
```

The first three rows give each bond's own system MAC, its partner and the LACP port numbers on both ends of each member. A sees one partner, `02:00:00:00:06:aa`, on both links. Rows four through six give each leaf's DF preference, whether it is the DF and the other VTEPs it accepts for the segment. Leaf1 is the DF.

Each check saves the raw replies beside it. Read `$v/hosta/mh.lacp/cat-proc-net-bonding-bond0.txt` for the complete bond status.

The last two rows show `min_links 1` and `lacp_strict on`. During repair the PE waits for a usable LACP member before raising carrier. [Compare the timing](measurements.md) with the earlier bond settings.

## Follow Types 1 and 4 to leaf3

List every Type 1 and Type 4 route in leaf3's EVPN table with its route distinguisher (RD) and extended communities.

```bash
jq -r 'to_entries[] | select(.value | type == "object") | .key as $rd
	| .value | to_entries[] | select(.value | type == "object")
	| select(.value.routeType == 1 or .value.routeType == 4)
	| [$rd, .key, .value.paths[0][0].extendedCommunity.string] | @tsv' \
	"$v/leaf3/mh.control/show-bgp-l2vpn-evpn-route-detail-json.json"
```

Run `it2bb575c041` held six routes, three from each attachment leaf. These are leaf1's.

| RD | Prefix | Communities |
| --- | --- | --- |
| `10.255.0.11:3` | `[1]:[4294967295]:[03:02:00:00:00:06:aa:00:00:0a]:[32]:[0.0.0.0]:[0]` | `RT:65530:10010 ET:8 ESI-label-Rt:AA` |
| `10.255.0.11:3` | `[4]:[03:02:00:00:00:06:aa:00:00:0a]:[32]:[10.254.0.11]` | `ET:8 ES-Import-Rt:02:00:00:00:06:aa DF: (alg: 2, pref: 500)` |
| `10.255.0.11:10010` | `[1]:[0]:[03:02:00:00:00:06:aa:00:00:0a]:[32]:[0.0.0.0]:[0]` | `RT:65530:10010 ET:8` |

The Type 1 route with Ethernet tag 4294967295 is the per-ES route. The one with tag 0 is the per-EVI route. Leaf2's routes use RDs `10.255.0.12:3` and `10.255.0.12:10010` and carry `pref: 100`. See [what each route tells a receiver](../../docs/concepts/multihoming.md#control-plane).

## Trace A's MAC to two next hops

On leaf3, follow A's MAC from the bridge to the tunnel and from the tunnel to the VTEPs.

```bash
f=$v/leaf3/mh.forwarding
jq -c '.[] | select(.mac == "02:00:00:00:10:11") | del(.mac)' "$f/bridge-j-d-fdb-show.json"
jq -c '.[] | select(has("fdb")) | del(.protocol, .flags, .scope, .fdb)' "$f/ip-j-nexthop-show.json"
jq -c '.[] | {nexthopGroup, vteps}' "$f/show-evpn-es-detail-json.json"
```

Observed in run `it2bb575c041`.

```text
{"ifname":"vx0","vlan":10,"flags":["extern_learn"],"master":"br0","state":""}
{"ifname":"vx0","src_vni":10010,"nhid":536870913,"flags":["self","extern_learn"],"state":"static"}
{"id":268435458,"gateway":"10.254.0.12"}
{"id":268435459,"gateway":"10.254.0.11"}
{"id":536870913,"group":[{"id":268435459},{"id":268435458}]}
{"nexthopGroup":536870913,"vteps":[{"vtep":"10.254.0.11","nexthopId":268435459},{"vtep":"10.254.0.12","nexthopId":268435458}]}
```

The bridge's `master` entry sends traffic to `vx0`. The `self` entry on `vx0` names the group by `nhid`. Follow that ID through `ip nexthop` to each VTEP. The IDs can change between runs. The lab's Zebra uses `extern_learn static` on the group binding and changes the group's membership when a leaf withdraws.

## Count every broadcast

After the hosts learn each other, verification sends three numbered broadcasts per ICMP ID with `ping -b`. A uses IDs 1100 through 1103 on `bond0`. B uses ID 1104. Ten captures run together on A's bond and both members, on B's port and on the six leaf uplinks.

Count the copies of each ID at the four host capture points.

```bash
broadcasts() {
	local tap id
	for tap in hostb-eth1 hosta-eth1 hosta-eth2 hosta-bond0; do
		printf '%-12s' "$tap"
		for id in 1100 1101 1102 1103 1104; do
			printf ' %s' "$(tcpdump -nn -r "$1/$tap.pcap" \
				"icmp[icmptype] == icmp-echo and icmp[4:2] == $id" 2>/dev/null | wc -l)"
		done
		echo
	done
}
broadcasts "$v/hosta/mh.wire"
```

Observed in run `it2bb575c041`. The columns are IDs 1100 through 1104.

```text
hostb-eth1   3 3 3 3 3
hosta-eth1   3 3 0 0 3
hosta-eth2   0 0 3 3 0
hosta-bond0  3 3 3 3 3
```

B's three broadcasts, ID 1104, reached A once each, on `eth1` only. That link belongs to leaf1, the DF. A sent IDs 1100 and 1101 on `eth1` and IDs 1102 and 1103 on `eth2`. None appears on the other member, and `bond0` holds three copies per ID, so nothing came back. B received all twelve.

A zero on a member proves little if the copy never reached that leaf. Pair the outer and inner headers on the uplinks to see where each copy went.

```bash
for tap in leaf1-eth1 leaf1-eth2 leaf2-eth1 leaf2-eth2 leaf3-eth1 leaf3-eth2; do
	tcpdump -nn -t -r "$v/hosta/mh.wire/$tap.pcap" 'udp port 4789' 2>/dev/null | paste - - |
		sed -nE "s/^IP ([0-9.]+)\.[0-9]+ > ([0-9.]+)\.4789: .*, id (110[0-4]), .*/$tap \1 > \2 ID \3/p"
done | sort | uniq -c
```

These four of the twenty rows show where the copies arrived.

```text
      3 leaf2-eth1 10.254.0.11 > 10.254.0.12 ID 1100
      3 leaf1-eth1 10.254.0.12 > 10.254.0.11 ID 1102
      3 leaf1-eth2 10.254.0.14 > 10.254.0.11 ID 1104
      3 leaf2-eth2 10.254.0.14 > 10.254.0.12 ID 1104
```

Leaf2 received leaf1's copy of ID 1100 and kept it off `eth3`. Leaf1 did the same with ID 1102. This is split horizon. Leaf3 sent ID 1104 to both leaves, and only the DF delivered it. The underlay may choose different uplinks on another run.

## Test split horizon with known unicast

Read the filters on leaf1. The other leaf's address is the tunnel source for priority 100.

```bash
jq -c '.[] | select(.options) |
    [.pref, .kind, .options.indev, (.options.keys // .options.fw), .options.actions[0].control_action.type]' \
    "$v"/leaf1/mh.forwarding/tc-*.json
for leaf in leaf1 leaf2 leaf3; do
    echo "$leaf"
    grep -E '^(EVPN MAC|Bridge port) (updates|errors):' "$run"/collect/*/"$leaf"/zebra-dplane.txt
done
for node in leaf1 leaf2 leaf3 spine1 spine2; do
    echo "$node"
    awk '/route_node processing|process_queue/ {print $9, $2, "ms"}' "$run"/collect/*/"$node"/work-queues.txt
done
```

The collection shows EVPN MAC updates on all three leaves and bridge-port updates on both attachment leaves. Check that both error counters are zero on every leaf. A successful queue operation alone cannot establish delivery.

The second loop reads the Hold column. The BGP process queue waits 0 ms on all five routers. The Zebra route queue waits 0 ms on leaf1 and leaf2 and 10 ms elsewhere. These [queue settings](../../images/frr-mh/README.md#how-quickly-the-peer-learns-of-a-df-change) shorten the time each leaf waits to learn its peer's state. They cannot make two leaves change roles simultaneously.

Zebra marks the peer's packets at VXLAN ingress. At bond egress, priority 101 admits individual destination MACs with `l2_miss 0`. Priority 102 drops the remaining marked frames. The [filter description](../../images/frr-mh/README.md#df-and-split-horizon-on-the-attachment-leaves) explains why the order matters.

The [integration test](../../tests/integration/mh_peer.py) sends four frames to each attachment leaf from the peer and four more from leaf3. Each set includes a known unicast to A, an unknown unicast, a broadcast and an unregistered multicast. These captures come from the separate, clean redeployment.

```bash
peer=$(mktemp -d)
tar -xJf tests/fixtures/multihoming/zebra-peer.tar.xz -C "$peer"
for tap in leaf1-vx0 leaf2-vx0 hosta-eth1 hosta-eth2; do
    printf '%s ' "$tap"
    tcpdump -tt -nne -r "$peer/mh-peer/$tap.pcap" 2>/dev/null | grep -c '^[0-9]'
done
.venv/bin/python -m pytest -q tests/unit/test_mh_peer.py
```

Both `vx0` captures have eight frames. A receives five on `eth1` from the DF and two on `eth2`. Each member delivers known unicast from both sources. Only the DF delivers the other three frames from leaf3. The test compares complete frame bytes and multiplicities and rejects a capture that lost packets.

## Lose one member

Select the `member1-down` attempt. Read the settled state in each phase as leaf3 saw it.

```bash
attempts=("$run"/faults/member1-down/*)
fault=${attempts[0]}
for phase in before during after; do
	view=$(jq -er '.[-1] | select(.passed) | .view' "$fault/fault.state.$phase.json")
	jq -c --arg phase "$phase" '{$phase}
		+ (.control.leaf3.routes | {ead_per_es, ead_per_evi, esr, mac: .macs["02:00:00:00:10:11"]})
		+ {group: .forwarding.leaf3.gateways}' "$run/$view"
done
```

Run `it2bb575c041` recorded these values. Leaf1 is `10.254.0.11` and leaf2 is `10.254.0.12`.

| Phase | Type 1 per ES | Type 4 | Type 1 per EVI | Type 2 for A | FDB group |
| --- | --- | --- | --- | --- | --- |
| Before | leaf1, leaf2 | 500, 100 | leaf1, leaf2 | leaf1, leaf2 | leaf1, leaf2 |
| During | leaf2 | 100 | leaf1, leaf2 | leaf1, leaf2 | leaf2 |
| After | leaf1, leaf2 | 500, 100 | leaf1, leaf2 | leaf1, leaf2 | leaf1, leaf2 |

Leaf1 withdrew its per-ES and Type 4 routes. Its per-EVI and Type 2 routes stayed. Leaf3 still dropped leaf1 from the group. [One withdrawal covers every MAC on the segment](../../docs/concepts/multihoming.md#one-member-fails).

Now read the first matching polls and each stream's losses. Times in `fault` start at the cut. Times in `repair` start at the restore command. A polling result tells you when the check passed, which can be later than the actual change.

```bash
jq -c '.[] | select(.id | startswith("fault.detect."))
    | [.id, .node, .observed.after_s, .observed.attempts]' "$fault/checks.json"
for flow in probe control; do
    jq -c --arg flow "$flow" '.result | {$flow,
        fault: (.fault[2] | {lost, probes, lost_seqs, recovery_s}),
        repair: (.repair[2] | {lost, probes, lost_seqs, recovery_s})}' "$fault/$flow.json"
    jq -c '[first, last] | map({seq, request, reply})' "$fault/$flow.paths.json"
done
jq -c '.observed' "$fault/fault.wire.json"
```

B sends two continuous pings to A. Each sends once every 100 ms. In the recording, the probe used `192.168.10.12` and ID 1110. The control used `192.168.10.24` and ID 1112. The probe took `eth1` and the control took `eth2` in both directions before the cut.

| Flow | Lost during fault | First sustained reply | Lost after repair | First sustained reply |
| --- | --- | --- | --- | --- |
| Probe, ID 1110 | 1 of 38 | 0.146 s | 0 of 39 | no loss |
| Control, ID 1112 | 0 of 38 | no loss | 0 of 39 | no loss |

With member 1 down, all 40 UDP datagrams used `eth2`, and B's three broadcasts arrived there once each. Leaf2 had become the DF. Repeat the commands with `member2-down` to see the surviving path through leaf1.

Can a reply leave A and still be lost? Find the control replies that appeared on one of A's members but never reached B.

```bash
jq -c '.[] | select(.reply != null and .replies_s == []) | {seq, request, reply, replies_s}' \
    "$run"/faults/member2-down/*/control.paths.json
```

In the recording, requests 96 and 97 arrived through `eth1`. A sent both replies on the returning `eth2`. B saw neither reply. Your run may have different losses or none at all. Compare [all nine attempts](measurements.md#loss-and-recovery).

## Choose the control address

The same pair of addresses can use both links on one host and share a link on another. In Lab 06 the [inventory](../../inventory/fabric.yaml) reserves `multihoming.control_ip` (`192.168.10.24`) and eleven `control_alternates` as /32 addresses on B's `eth1`. Only two pings run during the measured fault.

Before each attempt, the [runner](../../scripts/mh_sources.py) sends three echoes per source using the IDs and payload patterns of the timed streams. Captures on A's members must show all three requests and matching replies on a stable link in each direction. The runner picks the first address in inventory order whose requests take the other link from the probe's requests **and** whose replies take the other link from the probe's replies. One flow can use different links in the two directions.

For example, these paths came from a fresh VM. The preferred address shared the probe's request path, so the runner chose `.25`.

| Source on B | Request entering A | Reply leaving A |
| --- | --- | --- |
| `.12` probe | `eth2` | `eth1` |
| `.24` preferred | `eth2` | `eth2` |
| `.25` selected | `eth1` | `eth2` |

For a live attempt, read `$fault/fault.source-selection.json` and compare `observed.control_ip` with `flows.control.src` in `$fault/contract.json`. The offline report repeats the selection from the packet captures and tcpdump logs in `$fault/sources/`. The earlier recording uses a fixed control address and has no selection step.

The timed baseline must independently cover both members in each direction. If either check fails, the runner stops before the cut. If no candidate splits both paths, add unused addresses from the same subnet to `control_alternates` and redeploy.

## Change the designated forwarder

Select the `df-preference` attempt. Compare the Type 4 preferences on leaf3 with each leaf's election result and flood flag.

```bash
attempts=("$run"/faults/df-preference/*)
fault=${attempts[0]}
for phase in before during after; do
	view=$(jq -er '.[-1] | select(.passed) | .view' "$fault/fault.state.$phase.json")
	jq -c --arg phase "$phase" '{$phase, esr: .control.leaf3.routes.esr,
		df: (.control | map_values(.segment.df)),
		flood: (.forwarding | del(.leaf3) | map_values(.flood))}' "$run/$view"
done
jq -c '.observed | {df_member, udp_by_member, broadcasts_to_bond, reflections}' "$fault/fault.wire.json"
```

Run `it2bb575c041` recorded these values.

| Phase | Leaf1 preference | Leaf2 preference | DF | `bond0` floods on |
| --- | --- | --- | --- | --- |
| Before | 500 | 100 | leaf1 | leaf1 |
| During | 50 | 100 | leaf2 | leaf2 |
| After | 500 | 100 | leaf1 | leaf1 |

During the change, B's three broadcasts arrived on `eth2`. The UDP split was 17 and 23, and neither ping flow lost a probe. The DF controls flooded delivery. Known unicast continues through both leaves.

The election check found leaf2 as DF on poll 1, 0.123 s after the command began. Inspect the individual responses in `$fault/fault.detect.df/`.

## Compare stock FRR

The earlier [stock control](../../tests/fixtures/README.md#unassisted-multihoming) `mh5ece8274` ran without the helper and without the Zebra patches. Its manifest also says `native`. Check the image and the recorded forwarding behavior before comparing runs.

Reuse the `broadcasts` function from [Count every broadcast](#count-every-broadcast).

```bash
stock=$(mktemp -d) && tar -xJf tests/fixtures/multihoming/native.tar.xz -C "$stock"
snapshots=("$stock"/verify/*)
n=${snapshots[0]}
jq -r '.[] | select(.passed | not) | [.id, .node] | @tsv' "$n/checks.json"
jq -c '.[] | select(.mac == "02:00:00:00:10:11") | del(.mac)' "$n/leaf3/mh.forwarding/bridge-j-d-fdb-show.json"
cut -d' ' -f3- tests/fixtures/multihoming/native-zebra.log
broadcasts "$n/hosta/mh.wire"
tail -n 2 "$n/hosta/mh.wire/ping-1105.log" | head -n 1
```

That verification passed 83 of 87 checks.

```text
l2.svd	leaf2
mh.forwarding	leaf2
mh.forwarding	leaf3
mh.wire	hosta,hostb
{"ifname":"vx0","vlan":10,"flags":["extern_learn"],"master":"br0","state":""}
ZEBRA: [SAPXX-HP5B5][EC 4043309108] Extended Error: A nexthop fdb cannot be dynamic
hostb-eth1   3 3 3 3 3
hosta-eth1   3 3 3 3 3
hosta-eth2   3 3 3 3 3
hosta-bond0  6 6 6 6 6
3 packets transmitted, 3 received, +2 duplicates, 0% packet loss, time 411ms
```

FRR's control check passed, and leaf2 reported `nonDF`. The forwarding differs in three ways.

- Leaf3 has no `self` entry for A's MAC. The kernel rejected it, so leaf3 flooded unicast frames to both leaves. B's ping saw duplicate replies.
- `bond0` on leaf2 kept flooding. Each broadcast from B, ID 1104, reached A on both links.
- Nothing filtered the peer's copy. Each broadcast from A returned on its other link, which doubles the count on `bond0`.

The optional `linux-assist` mode uses the regular router image with a [polling helper and a static filter](../../docs/concepts/multihoming.md#the-optional-assisted-control). To try it, set `multihoming.dataplane` to `linux-assist` in a separate copy of [the inventory](../../inventory/fabric.yaml) and follow the deployment steps there. Its peer filter also blocks known unicast from the peer, so it has a different forwarding contract.

## Repeat the trials

On a prepared Linux host, start a fresh Bash shell at the repository root. Keep other deployments idle for the host-wide teardown check. Each of three rounds includes one deployment for all faults and one clean redeployment for the peer frames between two full verifications.

```bash
set -eo pipefail
make build-images LAB=06-evpn-multihoming
log=$(mktemp)
EFL_INTEGRATION=1 .venv/bin/python -m pytest -q -s tests/integration/test_labs.py -k 06-evpn-multihoming | tee "$log"
mapfile -t runs < <(sed -nE 's/.* preflight LAB=06-evpn-multihoming RUN_ID=([a-z0-9]+)$/artifacts\/06-evpn-multihoming\/\1/p' "$log")
.venv/bin/python -m scripts.mh_report --dataplane native --strict "${runs[@]}"
```

The report replays the raw evidence and lists every attempt. The three redeployments have zero fault attempts. They contribute verification results only. Use `--format json` for exact values. Strict mode requires three passing repetitions per scenario. A verification or fault that fails on the selected dataplane prevents a complete report. Interrupted trials and runs on the other dataplane appear as controls.

Run `make collect` after the final post-repair verification while all routers are up. The current build requires at least one such collection. The recorder saves whole seconds, so the report accepts a collection in the same second as the last post check. It cannot resolve the order within that second.

The report checks the deployed image IDs, input hash and kernel. The current build requires the command index, all five queue reports and all three leaves' Zebra counters with zero MAC and bridge-port errors. Earlier native recordings can use preflight alone and show `preflight` as the source. The report keeps different inventories, builds and kernels in separate trials. Use `--dataplane linux-assist` for the [historical assisted runs](assisted-measurements.md).
