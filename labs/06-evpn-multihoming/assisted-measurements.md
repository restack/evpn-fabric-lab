# Lab 06 assisted measurements

This is the earlier `linux-assist` experiment. It used the stock Zebra with an external helper and a static peer filter. The unassisted control here used stock FRR. See [the native measurements](measurements.md) for the later Zebra build and two-source trials.

Run `git show 13e126c:labs/06-evpn-multihoming/README.md` to read the original commands. The [concept guide](../../docs/concepts/multihoming.md#the-optional-assisted-control) explains the helper.

## Population and method

FRR 10.7.1, Containerlab 0.78.0 and Linux 7.0.0-44-generic ran on one host. Image digests are pinned in [versions.env](../../versions.env). Each row below is a fresh deployment. The final row executes the walkthrough's deployment block unchanged.

| Batch | Run | Source revision | Faults |
| --- | --- | --- | --- |
| release1 | `it8754e75568` | `13e126c` | member1-down, member2-down, df-preference |
| release2 | `it070ba51138` | `13e126c` | member1-down, member2-down, df-preference |
| guide1 | `7f952000ddb9` | `13e126c` | member1-down, member2-down, df-preference |

The nine attempts passed all pre/inject/post checks. Including each deployment's baseline, this population contains 2,037 checks. All 45 before/restored router configuration pairs match byte for byte. The strict reporter replays raw replies, captures and ping logs before counting an attempt.

Ten capture points cover the bond, both members, the remote host and all six VTEP uplinks. Two continuous echo flows send every 100 ms, with a 50 ms launch offset and a one-second reply deadline. The retained contract requires recovery within three seconds after injection or repair. Recovery is the first reply of the qualifying sustained streak, not the time a polling command completes.

**Directional limit.** Both timed request flows use leaf1 in the baseline. Replies use both members. Member2-down therefore measures reply-side failover only. A separate forty-flow UDP window proves that both forward members work in steady state and that all forty flows use the survivor after either failure. It does not measure timed request recovery through leaf2.

## Loss and recovery

Values are median [minimum–maximum] across three attempts. Recovery times are seconds from the recorded injection or repair start. Recovery statistics include only attempts with loss; n is shown when fewer than three contribute. “No loss” is not a measured zero-second recovery.

| Scenario | Flow | Injection lost probes | Injection recovery | Repair lost probes | Repair recovery |
| --- | --- | --- | --- | --- | --- |
| member1-down | probe | 2 [1–2] | 0.262 [0.188–0.298] | 23 [22–24] | 2.713 [2.629–2.730] |
| member1-down | control | 2 [2–2] | 0.244 [0.242–0.311] | 23 [23–23] | 2.675 [2.658–2.685] |
| member2-down | probe | 0 [0–0] | no loss | 0 [0–0] | no loss |
| member2-down | control | 0 [0–0] | no loss | 0 [0–1] | 2.678 [2.678–2.678] (n=1) |
| df-preference | probe | 0 [0–0] | no loss | 0 [0–0] | no loss |
| df-preference | control | 0 [0–0] | no loss | 0 [0–0] | no loss |

Member1 repair is the limiting case. Earlier raw captures showed requests already arriving on the restored member while the LACP bond was not yet delivering them. Zebra can restore the next hop before the host accepts frames. The bound was fixed before these repetitions; it was not enlarged to hide that gap. Three repetitions on one host establish a regression result, not a production availability guarantee.

## State observations

These are first matching poll **completion upper bounds**, in seconds. Carrier, EAD withdrawal, nexthop group and DF observations start at injection; restored state starts at repair. They are not exact event timestamps and their order does not establish causality.

| Scenario | Carrier | Per-ES EAD | Nexthop group | DF | Restored state |
| --- | --- | --- | --- | --- | --- |
| member1-down | 0.056 [0.053–0.056] | 0.423 [0.418–0.426] | 0.517 [0.509–0.520] | — | 3.744 [3.738–3.777] |
| member2-down | 0.057 [0.051–0.057] | 0.428 [0.425–0.451] | 0.520 [0.517–0.544] | — | 3.753 [3.740–3.863] |
| df-preference | — | — | — | 0.387 [0.382–0.387] | 0.907 [0.900–0.911] |

The failed attachment withdraws its Type 1 per-ES route and Type 4 route. The per-EVI and Type 2 routes remain; the remote group shrinks to the surviving attachment. DF preference changes move BUM forwarding without withdrawing either unicast attachment.

Stable numbered-broadcast windows require each remote broadcast to arrive once at the bond and every bond-origin broadcast to have no reflection. They do not bound duplicates during the DF transition. Carrier-down tests also do not measure a silent LACP timeout.

## Controls and retained limitations

- The native control retains the kernel rejection of a dynamic FDB entry for a nexthop group, non-DF flooding, duplicate delivery and reflected broadcasts. Native verification now accepts a Zebra-owned FDB shape; it does not require the helper's static shape.
- SIGTERM, SIGINT and SIGHUP each interrupted an applied fault. All returned 130, restored the change and passed both 87-check verifications. No capture or ping process remained on any of the seven nodes.
- The earlier cold-start ND:Proxy rejection is retained in suite06a. The verifier now permits one proxy origin while requiring a learned origin; two proxy-only origins fail.
- The helper tracks ownership in memory. Redeploy after a helper restart. It does not adopt or delete unknown static entries.
- The split-horizon filter is scoped to one isolated Ethernet segment. No multi-segment or production support is claimed.

## Evidence

The full integration suite at `800833c`, with `EFL_BFD=1`, passed 15 items across Labs 00–07 and the third-VTEP experiment. All 25 deployments ended down. It passed 15,217 checks and 57 fault attempts, plus 29 checks in the join experiment. Lab 07's nine core scenarios each passed three times; silent-link and BFD each passed five times.

That regression archive predates the final review fixes. The fresh Lab 06 runs above use `13e126c`, as does the alternate-inventory run. The latter passed 853 checks with access/fabric MTUs 9000/9100, VLAN 117, VNI 5027, changed attachment ports, leaf2 MAC and DF preference. It is separate from the timing population and does not claim a jumbo-payload throughput measurement.

At `13e126c`, all 4,039 unit tests passed on Python 3.11.13, 3.12.3 and 3.13.9. Ruff passed. The 150 earlier rendered files, including the join experiment, remain byte-identical to `d8dc376`. Host resource lists before and after each live batch match exactly, including the pre-existing 77 containers, 11 networks, 38 veths, 24 namespaces and one SSH configuration file.

The retained package is `artifacts/review-lab06`, with an adjacent compressed archive and checksum. Its `runs.json` identifies this population and all supporting controls. `replay.py` checks raw evidence without Docker. `reports/final-report.json` and `reports/final-report.md` retain every attempt, per-member packet counts, polling bounds and restoration.

The [committed recordings](../../tests/fixtures/README.md#multihoming-trials) include a complete earlier run for the strict report's CI checks. That development recording is separate from the final population above. Use `.venv/bin/python -m scripts.mh_report RUN1 RUN2 RUN3 --strict` from the repository to reproduce the report from retained run directories. The reporter imports the raw verification modules and needs the dependencies in requirements.txt; it does not run with site packages disabled.
