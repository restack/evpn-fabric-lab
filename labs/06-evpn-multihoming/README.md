# Lab 06 · Attach one host to two VTEPs

How can a host use links to two different leaves at the same time? Follow one LACP bond through Type 1 and Type 4 routes to the forwarding entries on a third leaf. Then count each broadcast on the wire.

This lab is experimental. FRR 10.7.1 advertises the segment and elects the designated forwarder (DF). On the tested host, Linux does not apply three of FRR's results. The default mode is therefore `linux-assist`. It follows FRR for two of those results and installs one static filter from the inventory for the third. The CLI prints `Experimental EVPN multihoming (linux-assist)` before each verification and fault phase. The [concept guide](../../docs/concepts/multihoming.md#why-the-lab-needs-help-from-linux) explains what is missing and what the adapter may do.

Start a Bash shell at the repository root with `jq` and `tcpdump` installed. To follow the [recorded trials](../../tests/fixtures/README.md#multihoming-trials) offline, extract them with GNU tar and skip to [Check the bond and the segment](#check-the-bond-and-the-segment).

```sh
run=$(mktemp -d) && tar -xJf tests/fixtures/multihoming/trials.tar.xz -C "$run"
```

## Deploy the fabric and run three faults

For a live run, [prepare an isolated Linux host](../../README.md#prepare-the-host). Use the default inventory and a dedicated Bash shell. The shell exits on failure.

Host A (`hosta`) bonds `eth1` to leaf1 and `eth2` to leaf2. Host B (`hostb`) connects to leaf3. All three access ports use VLAN 10 and VNI 10010. Leaf1 offers DF preference 500 and leaf2 offers 100.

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
    L3 ---|"eth3 to eth1"| B["B · 192.168.10.12"]
```

`make preflight` checks for the `bonding`, `sch_ingress`, `cls_flower` and `act_gact` kernel modules in addition to the bridge and VXLAN requirements.

```bash
set -euo pipefail
export LAB=06-evpn-multihoming
RUN_ID=$(python3 -c 'import secrets; print(secrets.token_hex(6))')
export RUN_ID
run=artifacts/$LAB/$RUN_ID
echo "$run"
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

The current CLI prints these lines for the first verification of run `mhda66c086`, after six underlay lines.

```text
Experimental EVPN multihoming (linux-assist)
PASS fault member1-down pre: 87/87 checks passed
  hosta has 2 active LACP ports with partner 02:00:00:00:06:aa
  leaf3 forwards 02:00:00:00:10:11 on ESI 03:02:00:00:00:06:aa:00:00:0a via 10.254.0.11, 10.254.0.12
  VNI 10010 delivered 17 UDP packets on eth1, 23 UDP packets on eth2. The bond received 3 broadcasts once each via the DF on eth1 and sent 12 with 0 reflections
```

The UDP split depends on the flow hash. Expect both links to carry some of the 40 datagrams. The counts can differ on your run.

## Check the bond and the segment

Use the first verification snapshot. Read the LACP view on A and on both leaves, then FRR's view of the segment on all three leaves.

```bash
snapshots=("$run"/verify/*)
v=${snapshots[0]}
jq -c '.[] | select(.id == "mh.lacp") | [.node, .observed.system, .observed.partner,
	(.observed.members | map_values([.actor_port, .partner_port]))]' "$v/checks.json"
jq -c '.[] | select(.id == "mh.control") | .observed | to_entries[]
	| [.key, .value.segment.dfPreference, .value.segment.df, .value.segment.active]' "$v/checks.json"
```

Observed in run `mhda66c086`.

```text
["hosta","02:00:00:00:10:11","02:00:00:00:06:aa",{"eth1":[1,1],"eth2":[2,2]}]
["leaf1","02:00:00:00:06:aa","02:00:00:00:10:11",{"eth3":[1,1]}]
["leaf2","02:00:00:00:06:aa","02:00:00:00:10:11",{"eth3":[2,2]}]
["leaf1",500,true,["10.254.0.12"]]
["leaf2",100,false,["10.254.0.11"]]
["leaf3",0,false,["10.254.0.11","10.254.0.12"]]
```

The first three rows give each bond's own system MAC, its partner and the LACP port numbers on both ends of each member. A sees one partner, `02:00:00:00:06:aa`, on both links. The last three rows give each leaf's DF preference, whether it is the DF and the other VTEPs it accepts for the segment. Leaf1 is the DF.

Each check saves the raw replies beside it. Read `$v/hosta/mh.lacp/cat-proc-net-bonding-bond0.txt` for the complete bond status.

## Follow Types 1 and 4 to leaf3

List every Type 1 and Type 4 route in leaf3's EVPN table with its route distinguisher (RD) and extended communities.

```bash
jq -r 'to_entries[] | select(.value | type == "object") | .key as $rd
	| .value | to_entries[] | select(.value | type == "object")
	| select(.value.routeType == 1 or .value.routeType == 4)
	| [$rd, .key, .value.paths[0][0].extendedCommunity.string] | @tsv' \
	"$v/leaf3/mh.control/show-bgp-l2vpn-evpn-route-detail-json.json"
```

Run `mhda66c086` held six routes, three from each attachment leaf. These are leaf1's.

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

Observed in run `mhda66c086`.

```text
{"ifname":"vx0","vlan":10,"flags":["extern_learn"],"master":"br0","state":""}
{"ifname":"vx0","src_vni":10010,"nhid":536870913,"flags":["self"],"state":"static"}
{"id":268435458,"gateway":"10.254.0.11"}
{"id":268435459,"gateway":"10.254.0.12"}
{"id":536870913,"group":[{"id":268435458},{"id":268435459}]}
{"nexthopGroup":536870913,"vteps":[{"vtep":"10.254.0.11","nexthopId":268435458},{"vtep":"10.254.0.12","nexthopId":268435459}]}
```

The bridge sends the MAC to `vx0`. The `self` entry on `vx0` names group 536870913 in place of one destination address. That group has one member per attachment VTEP, and FRR's segment view lists the same IDs. Zebra owns the group and its members. The adapter added only the static `self` entry. The IDs can differ on your run.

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

Observed in run `mhda66c086`. The columns are IDs 1100 through 1104.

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

The recording has 20 rows of three packets. These four answer the question.

```text
      3 leaf2-eth1 10.254.0.11 > 10.254.0.12 ID 1100
      3 leaf1-eth1 10.254.0.12 > 10.254.0.11 ID 1102
      3 leaf1-eth2 10.254.0.14 > 10.254.0.11 ID 1104
      3 leaf2-eth2 10.254.0.14 > 10.254.0.12 ID 1104
```

Leaf2 received leaf1's copy of ID 1100 and kept it off `eth3`. Leaf1 did the same with ID 1102. This is split horizon. Leaf3 sent ID 1104 to both leaves, and only the DF delivered it. In this recording every packet to or from leaf3 crossed spine2, so `leaf3-eth1` stays empty.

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

Run `mhda66c086` recorded these values. Leaf1 is `10.254.0.11` and leaf2 is `10.254.0.12`.

| Phase | Type 1 per ES | Type 4 | Type 1 per EVI | Type 2 for A | FDB group |
| --- | --- | --- | --- | --- | --- |
| Before | leaf1, leaf2 | 500, 100 | leaf1, leaf2 | leaf1, leaf2 | leaf1, leaf2 |
| During | leaf2 | 100 | leaf1, leaf2 | leaf1, leaf2 | leaf2 |
| After | leaf1, leaf2 | 500, 100 | leaf1, leaf2 | leaf1, leaf2 | leaf1, leaf2 |

Leaf1 withdrew its per-ES and Type 4 routes. Its per-EVI and Type 2 routes stayed. Leaf3 still dropped leaf1 from the group. [One withdrawal covers every MAC on the segment](../../docs/concepts/multihoming.md#one-member-fails).

Now read when each change was first seen and what the two probe flows lost.

```bash
jq -c '.[] | select(.id | startswith("fault.detect."))
	| [.id, .node, .observed.after_s, .observed.attempts]' "$fault/checks.json"
for flow in probe control; do
	jq -c --arg flow "$flow" '.result | {$flow,
		fault: (.fault[2] | {lost, probes, lost_seqs, recovery_s}),
		repair: (.repair[2] | {lost, probes, lost_seqs, recovery_s})}' "$fault/$flow.json"
done
jq -c '.[] | select(.seq == 29 or .seq == 30 or .seq == 31 or .seq == 69 or .seq == 93)
	| {seq, request, reply}' "$fault/probe.paths.json"
jq -c '.observed' "$fault/fault.wire.json"
```

Both flows are pings from B to A, one every 100 ms. They use ICMP IDs 1110 and 1112. Before the fault, leaf3 sent both through leaf1. A answered the probe on `eth1` and the control on `eth2`.

| Flow | Lost during the fault | First sustained reply | Lost after repair | First sustained reply |
| --- | --- | --- | --- | --- |
| Probe, ID 1110 | 1 of 38 | 0.208 s after injection | 24 of 45 | 2.658 s after repair |
| Control, ID 1112 | 2 of 38 | 0.263 s after injection | 23 of 46 | 2.611 s after repair |

Probe request 30 reached leaf1's uplink and went no further. Request 31 arrived on `eth2`. During the fault, all 40 UDP datagrams used `eth2`, and B's three broadcasts arrived there once each. Leaf2 had become the DF.

The repair lost more probes than the failure. Requests 69 through 89 arrived on A's `eth1`, and A did not answer them. Confirm it for request 69.

```bash
for tap in hosta-eth1 hosta-bond0; do
	printf '%s %s\n' "$tap" "$(tcpdump -nn -r "$fault/wire/$tap.pcap" \
		'icmp[icmptype] == icmp-echo and icmp[4:2] == 1110 and icmp[6:2] == 69' 2>/dev/null | wc -l)"
done
jq -r '.[] | [.passed, (.start_s * 1000 | round / 1000), (.error // "")] | @tsv' \
	"$fault/fault.state.after.json" | cut -c1-110
```

The request is on `eth1` and not on `bond0`. The state polls list `eth1` as `BACKUP` on A until 9.505 s, and request 93 received the first reply at 9.830 s on the same clock. Leaf3 had returned the flows to leaf1 before A's bond accepted traffic on that link. The poll times count from the runner's origin. Times in `probe.json` count from the first probe, 0.239 s later.

Four recorded deployments repaired leaf1's member once each: `mhda66c086`, `it417428bcb7`, `itf8d42a46da` and `sig27e52139`, whose fault a signal interrupted. Both flows lost 23 or 24 probes every time. The first sustained reply came 2.61 s to 2.78 s after the repair command. The bound is 3 s, so the smallest margin was 0.22 s. The lab keeps that bound and reports the gap as a limitation of this experimental stack.

Leaf3 sent both request flows through leaf1 in these recordings. No recording has a request flow that returns to a repaired leaf2. The [measurements](./measurements.md) list every attempt with medians and ranges. See [how the lab measures convergence](../../docs/concepts/convergence.md) for the probe deadlines and recovery criteria.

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

Run `mhda66c086` recorded these values.

| Phase | Leaf1 preference | Leaf2 preference | DF | `bond0` floods on |
| --- | --- | --- | --- | --- |
| Before | 500 | 100 | leaf1 | leaf1 |
| During | 50 | 100 | leaf2 | leaf2 |
| After | 500 | 100 | leaf1 | leaf1 |

During the change, B's three broadcasts arrived on `eth2`. The 40 UDP datagrams still split 17 and 23 across both links, and neither ping flow lost a probe. Only flooded traffic follows the DF.

The first election poll, 0.106 s after the command began, found both leaves reporting `nonDF`. The second, at 0.380 s, found leaf2 as DF. Read both in `$fault/fault.detect.df/`.

## Run without the adapter

`multihoming.dataplane` in the inventory selects the mode. Change that one line to `native` in an isolated export, so your working tree and its runs stay untouched.

```bash
repo=$PWD
copy=$(mktemp -d)
git archive HEAD | tar -x -C "$copy"
sed -i 's/^  dataplane: linux-assist$/  dataplane: native/' "$copy/inventory/fabric.yaml"
grep -n 'dataplane:' "$copy/inventory/fabric.yaml"
if (
	cd "$copy" || exit
	export LAB=06-evpn-multihoming PYTHON="$repo/.venv/bin/python"
	RUN_ID=$("$PYTHON" -c 'import secrets; print(secrets.token_hex(6))') || exit
	export RUN_ID
	echo "$copy/artifacts/$LAB/$RUN_ID"
	make preflight && make render && make up || exit
	trap 'status=$?; make collect || status=$?; make down || status=$?; exit "$status"' EXIT
	make verify
); then
	echo "native verification passed"
else
	echo "native verification failed"
fi
```

Expect `native verification failed` on the tested stack, after the subshell collects and removes the run. The `if` keeps your shell open. Do not run a fault there. The runner refuses to inject when the baseline fails.

To study the result offline, extract the [unassisted recording](../../tests/fixtures/README.md#unassisted-multihoming) of run `mh5ece8274` and repeat two earlier steps on it.

```bash
native=$(mktemp -d) && tar -xJf tests/fixtures/multihoming/native.tar.xz -C "$native"
snapshots=("$native"/verify/*)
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

Remove the temporary directories when you finish.

## Repeat the trials

Run the integration test in a fresh Bash shell. It deploys the lab, verifies it, runs all three faults and replays every capture and state poll from the saved files. It then verifies a second clean deployment twice.

```bash
EFL_INTEGRATION=1 .venv/bin/python -m pytest -q -s tests/integration/test_labs.py -k 06-evpn-multihoming
```

To replay the recorded trials without a deployment, run `python3 -m pytest -q tests/unit/test_lab06_evidence.py`. Compare your attempts with the [measured results](./measurements.md).

To compare three complete runs, pass their artifact directories to `.venv/bin/python -m scripts.mh_report RUN1 RUN2 RUN3 --strict`. Add `--format json` for machine-readable output. The report replays the raw evidence, lists each attempt and prints medians and ranges. Strict mode requires three passing attempts per scenario.

Select one dataplane with `--dataplane native` or `--dataplane linux-assist`. With no selection the report uses native when all deployments are native or a native fault trial ran. Otherwise it uses the assisted trials. A failed verification or fault on the selected dataplane prevents a complete report. Interrupted trials and the other dataplane appear as controls.

Use the project's Python environment with `requirements.txt` installed. The raw replay imports the verification modules and their Jinja2 and PyYAML dependencies, so this command does not work with site packages disabled.
