# Lab 07 measurements

The [walkthrough](README.md) shows how to repeat the experiment. The [timing guide](../../docs/concepts/convergence.md#how-precise-is-the-recovery-time) explains how to interpret the probes and the router polls.

## Results on one Linux host

The final batch passed **all 37 trials** on the [tested stack](../../docs/compatibility.md#tested-stack). Three fresh deployments each ran the nine core scenarios. A fourth ran five pairs with and without BFD. Across both batches, **63 of 65 attempts** met their forwarding and restoration criteria. Two earlier attempts timed out before injection. The [individual results](results.md) include all attempts from both integration batches, their poll times, sequence numbers, deadlines and both streams. Development trials use separate runs.

| Batch | Tested commit | Core passes / attempts | Silent-link passes / attempts |
| --- | --- | ---: | ---: |
| releaseA | `0cdb5ee` | 16/18 | 10/10 |
| releaseB | `1c822d5` | 27/27 | 10/10 |

Each stream sends numbered echoes at a nominal 100 ms interval. A reply has one second to arrive. Recovery ends at the first reply of a three-reply streak after the last loss. The runner requires 20 consecutive replies to confirm stability. A dash means the probes saw no gap to time, or that the flow was meant to stay down until repair.

The table combines passing attempts from both batches. Loss and recovery cells show the median followed by the range in brackets. Loss counts cover the fault window only. The two recovery columns start at the first command of the indicated phase. A smaller n counts only the attempts with a timed gap. For deliberate outages the repair clock runs even when the first new request succeeds.

| Scenario | Passed | Excluded | Lost during fault | Recovery from injection (ms) | Recovery from repair (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `active-uplink-down` | 6 | 0 | 1 [1–1] | 177.4 [159.5–189.1] | — |
| `spine-down` | 5 | 1 | 0 [0–1] | 139.5 [138.6–140.5] (n=2) | 1453.6 [1404.7–1487.3] |
| `overlay-peer-down` | 5 | 0 | 0 [0–0] | — | — |
| `vtep-down` | 5 | 0 | 91 [91–100] | — | 2890.4 [2873.3–2945.4] |
| `l3rt-mismatch` | 5 | 0 | 38 [38–38] | — | 129.2 [122.2–153.6] |
| `vni-mismatch` | 5 | 0 | 39 [39–39] | — | 225.6 [214.1–232.3] |
| `mtu-too-small` | 4 | 1 | 38 [38–39] | — | 155.6 [146.6–158.4] |
| `mac-move` | 4 | 0 | 1 [1–1] | 219.2 [201.6–233.7] | 220.0 [201.6–227.0] |
| `type5-withdraw` | 4 | 0 | 37.5 [37–38] | — | 334.6 [298.5–378.9] |
| `silent-link` | 10 | 0 | 76 [67–84] | 7953.8 [7025.5–8854.7] | — |
| `bfd-link` | 10 | 0 | 10 [9–10] | 1120.5 [1004.1–1141.8] | — |

Watch what happens when a spine comes back. Cutting a spine caused a visible gap in only two of five trials. Reconnecting it caused one in all five. The median time to sustained replies after reconnection was **1.45 seconds**. [Trace the missing replies during one repair](#what-did-the-spine-lose-on-its-way-back).

Across the fault and repair windows of passing attempts, **all 5,444 control probes** received replies within the one-second deadline. The control for an uplink, spine or peer loss tests C's local gateway. It cannot prove remote service for C. The [scenario table](README.md#change-the-fault) identifies the endpoints for each control.

## What changes with BFD?

Median forwarding recovery was **7.95 seconds with BGP alone** and **1.12 seconds with BFD**. The median loss fell from 76 to 10 replies. These results describe this Linux host, its load and these timers.

The runner blocks ingress on both ends of the active leaf1 uplink. Both interfaces remain up. The traffic control counters show drops at both ends. Each batch alternated which case came first in a pair. Both trials in each pair used the same spine. In all ten pairs, BFD reduced loss and shortened the time to the first sustained reply.

| Silent uplink | n | BFD timeout observed (ms) | IPv4 peer loss observed (ms) | One next hop observed (ms) |
| --- | ---: | ---: | ---: | ---: |
| `silent-link` | 10 | — | 7864.0 [7095.7–8982.0] | 7997.5 [7122.1–9009.5] |
| `bfd-link` | 10 | 704.3 [693.2–1018.9] | 739.9 [729.0–1056.3] | 768.3 [757.3–1082.4] |

These are **upper bounds** on the first observed changes. Polls can finish after a packet has already crossed the surviving link. BGP uses a 9-second hold time. At both ends of each established BFD session, FRR reported 300 ms send and receive intervals, multiplier 3 and a 900 ms detection timeout. The timeout starts at the last received BFD control packet, which can precede the first drop command. The runner queries FRR for a local timeout, so peer-signaled down alone cannot satisfy the BFD check.

### Inspect the first pair from the second batch

Run `it472830b368` selected spine1 for both cuts. Without BFD the primary flow missed 76 replies and resumed after 7,959.8 ms. With BFD it missed 9 and resumed after 1,031.0 ms. The [pair recording](../../tests/fixtures/README.md#lab-07-silent-link-pair) includes all 14 taps per cut.

Read the last successful state poll during each cut. Then compare the polling times and the first reply of the recovery streak. Use Bash, GNU tar and jq at the repository root.

```bash
(
  set -euo pipefail
  copy=$(mktemp -d)
  trap 'rm -rf -- "$copy"' EXIT
  tar -xJf tests/fixtures/convergence/silent.tar.xz -C "$copy"
  for scenario in silent-link bfd-link; do
    for trial in "$copy/faults/$scenario"/*; do
      echo "$scenario"
      view=$(jq -er '.[-1] | select(.passed) | .view' "$trial/fault.state.during.json")
      jq -r '.link | to_entries[] | [.key, .value.carrier, .value.ingress,
        (.value.bfd[0].diagnostic // "BFD off")] | @tsv' "$copy/$view"
      jq -r '.[] | select(.id | startswith("fault.detect.")) |
        [.id, .observed.after_s] | @tsv' "$trial/checks.json"
      jq -c '.result.fault[2] | {lost, first_reply: .recovered.seq, recovery_s}' "$trial/probe.json"
    done
  done
)
```

The first recovered sequences were 105 and 46. Both ends of the BFD cut reported `control detection time expired`. Carrier stayed up at both ends of both cuts.

## Which attempts did the report exclude?

- In `itfa04c5627c`, before `spine-down`, leaf1 still had D's MAC-only route. The MAC/IP route was missing, along with two tenant B router MAC entries in the FDB. The runner waited for the expected forwarding state and never disconnected the spine.
- In `itc569357c09`, before `mtu-too-small`, 98 large requests and 97 small ones reached leaf1 from A. Neither uplink carried them. The gateway returned two host-unreachable errors. The baseline timed out and the runner left the spine MTU alone. There was no routing snapshot at that instant, so the cause remains uncertain.

In two controlled tests, deleting D's neighbor entry on leaf2 reproduced the missing forwarding entries. Deleting B's entry removed the destination host route and stopped both packet sizes at leaf1. Starting with the second batch, the runner asks A, B, C and D to ping their gateways before opening the captures. Both controlled tests then passed. A failed gateway check stops the trial. A subsequent traffic baseline timeout also saves [neighbor, route and FDB snapshots](../../docs/compatibility.md#find-the-raw-results).

## Rebuild the report offline

Start at the repository root with Python 3.11 or newer and GNU tar. The [saved results](../../tests/fixtures/README.md#lab-07-measurement-inputs) contain the original `results.json` files. This prints the report, compares it byte for byte with the published copy and checks the second batch separately.

```bash
(
  set -euo pipefail
  runs=$(mktemp -d)
  trap 'rm -rf -- "$runs"' EXIT
  tar -xJf tests/fixtures/convergence/results.tar.xz -C "$runs"
  python3 -BS -m scripts.convergence_report "$runs"/release*/* > "$runs/report.md"
  cmp "$runs/report.md" labs/07-failure-convergence/results.md
  python3 -BS -m scripts.convergence_report "$runs"/releaseB/* --require-complete
)
```

Adding `--require-complete` to the combined report returns 1 because it retains the two earlier exclusions. Use `--json` for the per-attempt values in seconds, including unrounded recovery times.

## Where did reply 24 stop?

In run `itfa04c5627c`, the runner cut the active link between leaf1 and spine1. Requests 23, 24 and 25 all reached B. Only two replies reached A. Read the [recording](../../tests/fixtures/README.md#lab-07-uplink-cut) from the repository root with GNU tar and jq.

```bash
archive=tests/fixtures/convergence/uplink.tar.xz
trial=faults/active-uplink-down/20261218T153758Z-u06zqj6i
tar -xOJf "$archive" "$trial/probe.paths.json" |
  jq -r '.[] | select(.seq >= 23 and .seq <= 25)
    | [.seq, .req_spine, .reply_spine, .delivered, (.replies_s | length)] | @tsv'
```

| Sequence | Request | Reply | Reached B | Replies at A |
| --- | --- | --- | --- | ---: |
| 23 | spine1 | spine1 | true | 1 |
| 24 | spine2 | spine1 | true | 0 |
| 25 | spine2 | spine2 | true | 1 |

Request 24 already used the surviving spine. Leaf2 sent the reply toward spine1. The last observation was frame 47 in `wire/leaf2-eth1.pcap`. No copy reached leaf1. Reply 25 began the recovery streak **169 ms after injection**. The control flow received all 128 replies.

## What did the spine lose on its way back?

In run `itbe7fb82242`, A received all 92 replies during the spine1 outage. Bringing the links back cost 13 replies. The runner started restoring them just before sending request 117.

| Sequence | Last request observation | Last reply observation |
| --- | --- | --- |
| 117 | At B via spine2 | At A via spine2 |
| 118–129 | Leaving leaf1 toward spine1 | None |
| 130 | At B via spine1 | Leaving leaf2 toward spine1 |
| 131 | At B via spine1 | At A via spine1 |

Reply 130 left leaf2 in frame 54. In frame 55, spine1 (`10.0.0.4`) returned ICMP network unreachable to leaf2. The error quotes the entire 198-byte IPv4 datagram carrying that reply to leaf1's VTEP. It explains the loss of reply 130. The earlier 12 missing requests have no such quote in these captures.

Read the [spine recording](../../tests/fixtures/README.md#lab-07-spine-repair) from the repository root with GNU tar and TShark.

```bash
archive=tests/fixtures/convergence/spine.tar.xz
trial=faults/spine-down/20261218T154417Z-49mtga02
tar -xOJf "$archive" "$trial/wire/leaf2-eth1.pcap" |
  tshark -n -r - -Y 'frame.number == 54 || frame.number == 55' -T fields \
    -e frame.number -e ip.src -e ip.dst -e icmp.type -e icmp.code -e icmp.seq
```

Frame 55 has two ICMP headers. Type 3, code 0 is the error. Type 0 belongs to the quoted echo reply, sequence 130. Reply 131 began sustained forwarding 1.472 seconds after the first repair command. Run `itc569357c09` lost the same sequences and recovered in 1.487 seconds. Sequence numbers can change on a new run.

## MTU pilot

The first CLI trial (`f74dd16b75a3`) counted 82 transmissions and 81 replies on the small A-to-B control. Sequence 62 was missing from leaf1's access capture. The path check failed even though the large packets stopped at the reduced MTU and the control's other packets succeeded. All 127 checks passed after repair.

I repeated the injection with an additional capture on A's `eth1`. Both streams sent at 100 ms intervals. Each row below represents a separate deployment with verification before and after the batch. These development trials tested the injection code directly.

| Development run | Change | Passing injections | What the recordings show |
| --- | --- | ---: | --- |
| `f71d0743fc94` | Launch the streams together | 4/8 | Three gaps already at A. One small request reached leaf1's access port and neither uplink. |
| `f75829b0c4c2` | Expire cached MTUs after two seconds on A and leaf1, omit cache flush | 7/8 | One missing small request at A, sequence 24 |
| `f7b673cc8fe6` | Restore the original cache handling and launch the small stream 50 ms later | 10/10 | Median separation between large requests and their nearest small requests ranged from 47.97 to 48.02 ms across the ten trials |

In the seventh trial of `f71d0743fc94`, echo ID 39202, sequence 61, appears in frame 242 on both A's `eth1` and leaf1's `eth3`. The request is absent from leaf1's `eth1` and `eth2` captures.

The runner uses the staggered start. These trials do not establish a kernel cause. The sequence, loss and MTU checks stayed in place.

## Conditional multihoming trials

On the separate seven-node [Lab 06 fabric](../06-evpn-multihoming/README.md),
the [nine native trials](../06-evpn-multihoming/measurements.md) at
`fb137d5` exercised each member loss and repair and a DF preference
change three times. The longest measured recovery was 2.792959 s.
These trials used a local FRR build and shared the probe clock, packet
checks and recovery criterion with Lab 07. The runner traced requests
and replies independently.
The [assisted control](../06-evpn-multihoming/assisted-measurements.md)
retains the earlier single-source trials. The tables above count only
the 37 Lab 07 attempts. [Repeat both fabrics](README.md#repeat-the-multihoming-faults).
