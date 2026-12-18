# Lab 07 measurements

The [walkthrough](README.md) shows how to repeat the experiment. The [timing guide](../../docs/concepts/convergence.md#how-precise-is-the-recovery-time) explains how to interpret the probes and the router polls.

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
