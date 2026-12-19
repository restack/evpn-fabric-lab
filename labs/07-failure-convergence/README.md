# Lab 07 · Trace forwarding through a failure

When host F moves to another VTEP, which packet first takes the new path? Compare the Type 2 route on leaf1 with the kernel forwarding database (FDB) and the captured echo requests.

Start a Bash shell at the repository root with `jq` installed. To follow the [recorded move](../../tests/fixtures/README.md#lab-07-mac-move) offline, extract it with GNU tar and skip to [Match the Type 2 route to the FDB](#match-the-type-2-route-to-the-fdb).

```sh
run=$(mktemp -d) && tar -xJf tests/fixtures/convergence/move.tar.xz -C "$run"
```

## Move F from leaf2 to border1

For a live run, [prepare an isolated Linux host](../../README.md#prepare-the-host). Use the default inventory and a dedicated Bash shell. The shell exits on failure.

The two [routed tenants](../05-multi-tenancy/README.md) both send from `192.168.10.11` to `192.168.20.12`. A reaches B in VNI 50001. C reaches D in VNI 50002. The [filtered border](../04-symmetric-irb/README.md) imports only `203.0.113.0/24` from ce1 into tenant-a. Neither tenant should reach `198.51.100.1`.

Hosts E and F share a separate VLAN 210. The fault switches F's active bridge port without changing its MAC or IP. Watch E ping F while A pings B as a control.

```mermaid
flowchart LR
    E["E · 192.168.30.11"] --> L1["leaf1"]
    L1 -->|"VNI 10210"| S["spine1 or spine2"]
    S -->|"Before and after"| L2["leaf2"]
    S -->|"During the move"| B["border1"]
    L2 -->|"eth1 on F"| F["F · 192.168.30.12"]
    B -->|"eth2 on F"| F
```

Both links on F stay up. Its bridge, `brmove`, admits untagged traffic on one member at a time. The runner removes VLAN 1 from the old member before enabling it on the new one. VLAN 1 is local to F. The switch ports still use VLAN 210.

```bash
set -euo pipefail
export LAB=07-failure-convergence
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
	make fault SCENARIO=mac-move
)
```

Look for `hoste (192.168.30.11 to 192.168.30.12) received 3/3 replies on VNI 10210` during verification. The fault runner checks the baseline before injection and again after repair.

Before starting the measured streams, the runner has A, B, C and D ping their own gateways. This refreshes both tenants' MAC/IP bindings. If any ping fails, `fault.gateway` identifies the host and the runner skips injection. Inspect `events.json` in the attempt directory for each command and its result.

After a successful `make up`, the subshell collects evidence and tears down that run even if a check fails. If deployment fails, follow the cleanup instructions for a partial deployment only. Leave an existing run alone if the ID was taken. On failure, inspect the printed directory and its `results.json` before starting a fresh run.

If the runner cannot confirm cleanup, it refuses another injection on that deployment. You can still use `make verify`, `make collect` and `make down`. Keep the failed run and use a new ID for the next attempt.

## Match the Type 2 route to the FDB

Select the single fault attempt. Read the final poll in each phase. Compare both reflectors' MAC Mobility communities with Zebra's remote sequence and the destination on `vx0`.

```bash
attempts=("$run"/faults/mac-move/*)
fault=${attempts[0]}
for phase in before during after; do
	view=$(jq -er '.[-1] | select(.passed) | .view' "$fault/fault.state.$phase.json")
	jq -c --arg phase "$phase" '{
		$phase, paths: [.type2[][][] | {peer,nexthop,mobility}],
		sequence: .zebra.leaf1.remoteSequence,
		fdb: [.fdb.leaf1[] | select(.dst) | {mac,src_vni,dst}]
	}' "$run/$view"
done
jq -ce 'first(.[] | select(.remote_vtep == "10.254.0.13" and (.replies_s | length) > 0))
  | {seq, vni, request, request_frames, reply, reply_frames}' "$fault/probe.paths.json"
```

Run `8e29574ce4fd` recorded these values for `02:00:00:00:07:12` in VNI 10210.

| Phase | Type 2 community | Zebra sequence | Next hop and FDB destination |
| --- | --- | --- | --- |
| Before | Absent | 0 | leaf2 at `10.254.0.12` |
| During | `MM:1` | 1 | border1 at `10.254.0.13` |
| After | `MM:2` | 2 | leaf2 at `10.254.0.12` |

The move back increments the sequence again. A stale entry would send E's frames to the previous attachment. The last command prints the first request through border1 for which E received a reply.

## Follow each request and reply

Read each flow separately. Match the ICMP sequence to the interfaces in capture order. The frame numbers index the corresponding files under `wire/<interface>.pcap`.

```bash
for flow in probe control; do
	echo "$flow"
	jq -c '.[] | {seq,vni,remote_vtep,req_spine,reply_spine,
		request,request_frames,reply,reply_frames,replies_s}' "$fault/$flow.paths.json"
	jq -c '.result | {fault,repair}' "$fault/$flow.json"
done
```

In the recording, request 24 reached the old port on leaf2 and no reply came back. Request 25 used `10.254.0.13` on UDP/4789. Look at frames 2 and 3 in `wire/border1-eth4.pcap` for that request and its reply. Check `replies_s` for receipt at the sender.

On the move back, request 45 reached the old port on border1. Request 46 received the first reply through leaf2. The control kept using leaf2 for all 65 requests.

The two directions can cross different spines. In the [recorded uplink cut](measurements.md#where-did-reply-24-stop), request 24 crossed spine2 and its reply left leaf2 toward spine1. See [how the lab measures convergence](../../docs/concepts/convergence.md) for the probe deadlines and recovery criteria.

## Change the fault

Repeat the deployment block with a fresh ID. Replace `mac-move` in `SCENARIO` and the attempt path. Run only the two assignments above the Type 2 loop, then go straight to [the packet trace](#follow-each-request-and-reply).

| Scenario | Probe and expected result | Uninterrupted control |
| --- | --- | --- |
| `active-uplink-down` | A reaches B over the surviving uplink before repair. | C → local gateway |
| `spine-down` | A reaches B through the remaining spine, which supplies both IPv4 and EVPN routes. | C → local gateway |
| `overlay-peer-down` | A keeps reaching B. One EVPN path remains alongside two IPv4 next hops. | C → local gateway |
| `vtep-down` | A loses B until leaf2 returns. | A → ce1 |
| `l3rt-mismatch` | A loses B. B's route remains in global EVPN but disappears from tenant-a on leaf1. | C → D |
| `vni-mismatch` | E loses F on the mismatched VNI. Repair [waits for both remote MACs](../../docs/concepts/convergence.md#why-wait-for-both-mac-entries-on-vni-repair). | A → B |
| `mtu-too-small` | Full-size packets from A to B with outer DF set fail. | A → B, small packets |
| `mac-move` | E reaches F through border1 after the move. | A → B |
| `type5-withdraw` | A loses the approved CE prefix. | A → B |
| `silent-link`, `bfd-link` | A reaches B over the surviving link while carrier stays up on the failed link. | C → local gateway |

C's local gateway is on leaf1. That control tests local service on the ingress leaf. Use the A-to-B captures to check which spine carries traffic. For every CE probe, the target is `203.0.113.1`.

Read `contract.json` in the attempt directory for the two flows and their deadlines. Probes run every 100 ms. After a gap the first reply of three in a row must arrive within three seconds for failover or a MAC move, or 15 seconds for the optional pair. A deliberate outage starts its 60-second recovery clock at repair. The runner requires 20 consecutive replies to confirm recovery.

For `mtu-too-small`, the routers need Linux traffic control (`tc`) with `clsact`, `flower`, `pedit`, and `csum`. The optional `silent-link` and `bfd-link` pair needs `clsact`, `matchall`, and `gact` drop support. Both query FRR's `bfdd` on leaf1 and the selected spine. Start with clean interfaces and no BFD peers. Both faults drop traffic in both directions with carrier up. Only `bfd-link` enables BFD neighbors.

## Repeat all nine scenarios

Run the integration test in a fresh Bash shell. It creates three independent deployments with nine faults each. To add a fourth deployment with five pairs of `silent-link` and `bfd-link`, export `EFL_BFD=1` first.

```bash
EFL_INTEGRATION=1 .venv/bin/python -m pytest -q -s tests/integration/test_labs.py -k 07-failure-convergence
```

Copy the distinct `RUN_ID=it...` values from this invocation's printed Make commands. Enter the IDs alone on one line, separated by spaces. Include failed runs and the optional deployment if selected.

```bash
{
	read -r -a ids
	runs=()
	for id in "${ids[@]}"; do
		runs+=("artifacts/07-failure-convergence/$id")
	done
	python3 -m scripts.convergence_report "${runs[@]}" --require-complete
}
```

With `--require-complete`, each run must start with a successful verification. If you run the faults by hand, run `make verify` before the first `make fault`. A failed verification, a run with no attempts or a deployment with no `results.json` appears under **Run issues**. A complete batch needs three passes per core scenario, no exclusions and no run issues.

The report matches each pre- and post-check to the initial check ID and node. If the run records gateway pings, all four hosts must pass them in every trial. It compares sequence ranges with loss counts and checks each recovery time against the phase start and first sustained reply. Rounding both timestamps to milliseconds can change their difference by up to 1 ms.

The report reads saved summaries. It cannot detect coordinated edits to all copies of a value. For an independent check, the integration suite replays the [original captures](../../tests/integration/convergence_paths.py) and [router replies](../../tests/integration/convergence_states.py). Compare the individual attempts, medians and ranges with the [measured results](./measurements.md).

## Repeat the multihoming faults

The single-active move above tests a Type 2 route change. For an
all-active attachment, use [Lab 06](../06-evpn-multihoming/README.md).
It needs a host with an LACP bond to two VTEPs and a remote host on a
third VTEP. The same integration runner uses a separate seven-node fabric
for those trials.

```bash
make build-images LAB=06-evpn-multihoming
EFL_INTEGRATION=1 .venv/bin/python -m pytest -q -s tests/integration/test_labs.py -k '06-evpn-multihoming or 07-failure-convergence'
```

Set `EFL_BFD=1` to compare the BGP hold timer with [BFD on the same BGP peers](https://docs.frrouting.org/en/stable-10.7/bfd.html#bgp-bfd-configuration). Report the Lab 07 run
directories with `scripts.convergence_report` as above. For Lab 06,
[replay the three rounds](../06-evpn-multihoming/README.md#repeat-the-trials)
with `scripts.mh_report`. Each round cuts and restores both members one
at a time, then changes the DF preference. Compare the
[loss and recovery measurements](../06-evpn-multihoming/measurements.md)
alongside the route and FDB changes. Each fabric has its own denominator.
