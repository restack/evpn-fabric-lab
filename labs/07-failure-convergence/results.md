# Lab 07 convergence

Poll times are upper bounds from injection. The vtep-down peer poll runs on leaf2.
Other detection polls run on leaf1. State covers the nodes checked for each scenario.
ICMP times start at injection. Recovery shows elapsed / bound from injection or repair,
with the last success → first reply of the recovery streak. All times are in seconds.
A dash means no measurement. Dup counts duplicate replies.
For deliberate outages, recovery starts at repair even if every subsequent probe succeeds.
Without a gap, only the bound appears. Only complete passing attempts contribute to summaries.

## Attempts

| ID | Run | Attempt | Scenario | Spine | Pre / inject / post | Result |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | it1020a63d6e | 20261218T171534.096057Z-1e77 | active-uplink-down | spine1 | pass / pass / pass | pass |
| 2 | it1020a63d6e | 20261218T171719.970749Z-0e3d | spine-down | spine1 | pass / pass / pass | pass |
| 3 | it1020a63d6e | 20261218T171909.014679Z-0d25 | overlay-peer-down | spine1 | pass / pass / pass | pass |
| 4 | it1020a63d6e | 20261218T172049.499793Z-e9f8 | vtep-down | spine1 | pass / pass / pass | pass |
| 5 | it1020a63d6e | 20261218T172241.965656Z-2635 | l3rt-mismatch | spine1 | pass / pass / pass | pass |
| 6 | it1020a63d6e | 20261218T172425.374619Z-4cda | vni-mismatch | spine1 | pass / pass / pass | pass |
| 7 | it1020a63d6e | 20261218T172607.850495Z-0cac | mtu-too-small | spine1 | pass / pass / pass | pass |
| 8 | it1020a63d6e | 20261218T172751.250907Z-e0a3 | mac-move | spine1 | pass / pass / pass | pass |
| 9 | it1020a63d6e | 20261218T172931.922451Z-4937 | type5-withdraw | spine1 | pass / pass / pass | pass |
| 10 | it392f52a6d5 | 20261218T174903.633428Z-3cbd | active-uplink-down | spine1 | pass / pass / pass | pass |
| 11 | it392f52a6d5 | 20261218T175049.583581Z-fb2d | spine-down | spine1 | pass / pass / pass | pass |
| 12 | it392f52a6d5 | 20261218T175238.414344Z-c3fb | overlay-peer-down | spine1 | pass / pass / pass | pass |
| 13 | it392f52a6d5 | 20261218T175418.917376Z-2b5b | vtep-down | spine1 | pass / pass / pass | pass |
| 14 | it392f52a6d5 | 20261218T175611.227554Z-06d2 | l3rt-mismatch | spine1 | pass / pass / pass | pass |
| 15 | it392f52a6d5 | 20261218T175754.610995Z-2f83 | vni-mismatch | spine1 | pass / pass / pass | pass |
| 16 | it392f52a6d5 | 20261218T175937.084345Z-7bba | mtu-too-small | spine1 | pass / pass / pass | pass |
| 17 | it392f52a6d5 | 20261218T180120.404650Z-906f | mac-move | spine1 | pass / pass / pass | pass |
| 18 | it392f52a6d5 | 20261218T180301.036405Z-e994 | type5-withdraw | spine1 | pass / pass / pass | pass |
| 19 | it472830b368 | 20261218T180548.163559Z-da0b | silent-link | spine1 | pass / pass / pass | pass |
| 20 | it472830b368 | 20261218T180738.948188Z-3cda | bfd-link | spine1 | pass / pass / pass | pass |
| 21 | it472830b368 | 20261218T180925.383493Z-2ebe | bfd-link | spine1 | pass / pass / pass | pass |
| 22 | it472830b368 | 20261218T181112.067539Z-cee1 | silent-link | spine1 | pass / pass / pass | pass |
| 23 | it472830b368 | 20261218T181302.397451Z-8978 | silent-link | spine1 | pass / pass / pass | pass |
| 24 | it472830b368 | 20261218T181453.591246Z-3725 | bfd-link | spine1 | pass / pass / pass | pass |
| 25 | it472830b368 | 20261218T181640.506185Z-36f8 | bfd-link | spine1 | pass / pass / pass | pass |
| 26 | it472830b368 | 20261218T181827.438152Z-50e5 | silent-link | spine1 | pass / pass / pass | pass |
| 27 | it472830b368 | 20261218T182017.762474Z-0999 | silent-link | spine1 | pass / pass / pass | pass |
| 28 | it472830b368 | 20261218T182208.955474Z-3c58 | bfd-link | spine1 | pass / pass / pass | pass |
| 29 | it67e78690c1 | 20261218T161134.093999Z-05e1 | silent-link | spine1 | pass / pass / pass | pass |
| 30 | it67e78690c1 | 20261218T161324.808090Z-0208 | bfd-link | spine1 | pass / pass / pass | pass |
| 31 | it67e78690c1 | 20261218T161510.453058Z-fdbb | bfd-link | spine1 | pass / pass / pass | pass |
| 32 | it67e78690c1 | 20261218T161656.210056Z-d14c | silent-link | spine1 | pass / pass / pass | pass |
| 33 | it67e78690c1 | 20261218T161846.586147Z-65f6 | silent-link | spine1 | pass / pass / pass | pass |
| 34 | it67e78690c1 | 20261218T162037.796999Z-8bdf | bfd-link | spine1 | pass / pass / pass | pass |
| 35 | it67e78690c1 | 20261218T162223.875908Z-203c | bfd-link | spine1 | pass / pass / pass | pass |
| 36 | it67e78690c1 | 20261218T162409.891564Z-277d | silent-link | spine1 | pass / pass / pass | pass |
| 37 | it67e78690c1 | 20261218T162600.324381Z-8aee | silent-link | spine1 | pass / pass / pass | pass |
| 38 | it67e78690c1 | 20261218T162751.418633Z-d8aa | bfd-link | spine1 | pass / pass / pass | pass |
| 39 | it7a7a03b952 | 20261218T173219.006272Z-d63e | active-uplink-down | spine1 | pass / pass / pass | pass |
| 40 | it7a7a03b952 | 20261218T173404.879272Z-17bb | spine-down | spine1 | pass / pass / pass | pass |
| 41 | it7a7a03b952 | 20261218T173553.885986Z-d487 | overlay-peer-down | spine1 | pass / pass / pass | pass |
| 42 | it7a7a03b952 | 20261218T173734.327534Z-51c2 | vtep-down | spine1 | pass / pass / pass | pass |
| 43 | it7a7a03b952 | 20261218T173926.599069Z-4d19 | l3rt-mismatch | spine1 | pass / pass / pass | pass |
| 44 | it7a7a03b952 | 20261218T174109.908798Z-d6d3 | vni-mismatch | spine1 | pass / pass / pass | pass |
| 45 | it7a7a03b952 | 20261218T174252.452616Z-5ee7 | mtu-too-small | spine1 | pass / pass / pass | pass |
| 46 | it7a7a03b952 | 20261218T174435.684953Z-15e5 | mac-move | spine1 | pass / pass / pass | pass |
| 47 | it7a7a03b952 | 20261218T174616.487244Z-4b86 | type5-withdraw | spine1 | pass / pass / pass | pass |
| 48 | itbe7fb82242 | 20261218T154146.347265Z-430b | active-uplink-down | spine1 | pass / pass / pass | pass |
| 49 | itbe7fb82242 | 20261218T154331.966747Z-d4de | spine-down | spine1 | pass / pass / pass | pass |
| 50 | itbe7fb82242 | 20261218T154520.264182Z-8a8f | overlay-peer-down | spine1 | pass / pass / pass | pass |
| 51 | itbe7fb82242 | 20261218T154700.047650Z-54da | vtep-down | spine1 | pass / pass / pass | pass |
| 52 | itbe7fb82242 | 20261218T154852.419949Z-949d | l3rt-mismatch | spine1 | pass / pass / pass | pass |
| 53 | itbe7fb82242 | 20261218T155035.043287Z-0448 | vni-mismatch | spine1 | pass / pass / pass | pass |
| 54 | itbe7fb82242 | 20261218T155216.776769Z-a965 | mtu-too-small | spine1 | pass / pass / pass | pass |
| 55 | itbe7fb82242 | 20261218T155359.281907Z-1003 | mac-move | spine1 | pass / pass / pass | pass |
| 56 | itbe7fb82242 | 20261218T155539.376487Z-b333 | type5-withdraw | spine1 | pass / pass / pass | pass |
| 57 | itc569357c09 | 20261218T155826.304490Z-55bf | active-uplink-down | spine1 | pass / pass / pass | pass |
| 58 | itc569357c09 | 20261218T160012.383834Z-4dad | spine-down | spine1 | pass / pass / pass | pass |
| 59 | itc569357c09 | 20261218T160200.462260Z-b939 | overlay-peer-down | spine1 | pass / pass / pass | pass |
| 60 | itc569357c09 | 20261218T160340.116278Z-6370 | vtep-down | spine1 | pass / pass / pass | pass |
| 61 | itc569357c09 | 20261218T160532.591534Z-7389 | l3rt-mismatch | spine1 | pass / pass / pass | pass |
| 62 | itc569357c09 | 20261218T160715.125100Z-127d | vni-mismatch | spine1 | pass / pass / pass | pass |
| 63 | itc569357c09 | 20261218T160856.837330Z-35f0 | mtu-too-small | — | pass / fail / pass | inject fault.error timeout |
| 64 | itfa04c5627c | 20261218T153712.062555Z-4db0 | active-uplink-down | spine1 | pass / pass / pass | pass |
| 65 | itfa04c5627c | 20261218T153857.975146Z-9cc3 | spine-down | spine1 | pass / fail / pass | inject fault.state.before timeout |

## Polls and forwarding

| ID | carrier | bfd | peer | route | state | Flow | Interval | Injection | Repair |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 0.05592 | — | 0.3614 | 0.124 | 7.113 | probe | 0.1 | 1/68 lost, 0 dup, recovered, #23 → #25, 0.1595 / 3 s | 30 sent, 0 dup, zero observed loss, — / 3 s |
| 1 |  |  |  |  |  | control | 0.1 | 68 sent, 0 dup, zero observed loss, — / 3 s | 30 sent, 0 dup, zero observed loss, — / 3 s |
| 2 | 0.1097 | — | 0.1473 | 0.1771 | 9.442 | probe | 0.1 | 1/91 lost, 0 dup, recovered, #24 → #26, 0.1405 / 3 s | 12/34 lost, 0 dup, recovered, #116 → #129, 1.408 / 3 s |
| 2 |  |  |  |  |  | control | 0.1 | 91 sent, 0 dup, zero observed loss, — / 3 s | 34 sent, 0 dup, zero observed loss, — / 3 s |
| 3 | — | — | 0.07363 | 0.1124 | 0.4352 | probe | 0.1 | 20 sent, 0 dup, zero observed loss, — / 3 s | 25 sent, 0 dup, zero observed loss, — / 3 s |
| 3 |  |  |  |  |  | control | 0.1 | 20 sent, 0 dup, zero observed loss, — / 3 s | 25 sent, 0 dup, zero observed loss, — / 3 s |
| 4 | — | — | 0.3575 | 0.3855 | 9.431 | probe | 0.1 | 91/91 lost, 0 dup, outage, #36 → —, ICMP 192.168.10.1 0.141 s | 27/54 lost, 0 dup, recovered, #36 → #155, 2.877 / 60 s |
| 4 |  |  |  |  |  | control | 0.1 | 91 sent, 0 dup, zero observed loss, — / 3 s | 54 sent, 0 dup, zero observed loss, — / 3 s |
| 5 | — | — | — | 0.09865 | 1.432 | probe | 0.1 | 38/39 lost, 0 dup, outage, #34 → —, ICMP 192.168.10.1 0.15 s | 1/21 lost, 0 dup, recovered, #34 → #74, 0.1339 / 60 s |
| 5 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 22 sent, 0 dup, zero observed loss, — / 3 s |
| 6 | — | — | — | — | 0.4452 | probe | 0.1 | 39/39 lost, 0 dup, outage, #23 → — | 2/22 lost, 0 dup, recovered, #23 → #65, 0.2162 / 60 s |
| 6 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 23 sent, 0 dup, zero observed loss, — / 3 s |
| 7 | — | — | — | — | 0.1527 | probe | 0.1 | 38/39 lost, 0 dup, outage, #23 → —, ICMP 192.168.20.12 0.23 s | 1/21 lost, 0 dup, recovered, #23 → #63, 0.1544 / 60 s, ICMP 192.168.20.12 4.078 s |
| 7 |  |  |  |  |  | control | 0.1 | 38 sent, 0 dup, zero observed loss, — / 3 s | 22 sent, 0 dup, zero observed loss, — / 3 s |
| 8 | — | — | — | — | 0.3773 | probe | 0.1 | 1/21 lost, 0 dup, recovered, #23 → #25, 0.2016 / 3 s | 1/21 lost, 0 dup, recovered, #44 → #46, 0.2016 / 3 s |
| 8 |  |  |  |  |  | control | 0.1 | 21 sent, 0 dup, zero observed loss, — / 3 s | 21 sent, 0 dup, zero observed loss, — / 3 s |
| 9 | — | — | — | 0.3001 | 1.589 | probe | 0.1 | 38/39 lost, 0 dup, outage, #34 → —, ICMP 10.1.0.0 0.151 s, ICMP 192.168.10.1 0.359 s | 3/28 lost, 0 dup, recovered, #34 → #76, 0.3789 / 60 s |
| 9 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 29 sent, 0 dup, zero observed loss, — / 3 s |
| 10 | 0.05616 | — | 0.3593 | 0.1208 | 7.133 | probe | 0.1 | 1/68 lost, 0 dup, recovered, #23 → #25, 0.1891 / 3 s | 30 sent, 0 dup, zero observed loss, — / 3 s |
| 10 |  |  |  |  |  | control | 0.1 | 68 sent, 0 dup, zero observed loss, — / 3 s | 30 sent, 0 dup, zero observed loss, — / 3 s |
| 11 | 0.1095 | — | 0.1467 | 0.1736 | 9.443 | probe | 0.1 | 1/91 lost, 0 dup, recovered, #24 → #26, 0.1386 / 3 s | 12/33 lost, 0 dup, recovered, #116 → #129, 1.405 / 3 s |
| 11 |  |  |  |  |  | control | 0.1 | 91 sent, 0 dup, zero observed loss, — / 3 s | 33 sent, 0 dup, zero observed loss, — / 3 s |
| 12 | — | — | 0.07009 | 0.1053 | 0.4323 | probe | 0.1 | 20 sent, 0 dup, zero observed loss, — / 3 s | 25 sent, 0 dup, zero observed loss, — / 3 s |
| 12 |  |  |  |  |  | control | 0.1 | 20 sent, 0 dup, zero observed loss, — / 3 s | 25 sent, 0 dup, zero observed loss, — / 3 s |
| 13 | — | — | 0.3598 | 0.3872 | 9.439 | probe | 0.1 | 91/91 lost, 0 dup, outage, #36 → —, ICMP 192.168.10.1 0.144 s | 27/53 lost, 0 dup, recovered, #36 → #155, 2.873 / 60 s |
| 13 |  |  |  |  |  | control | 0.1 | 91 sent, 0 dup, zero observed loss, — / 3 s | 54 sent, 0 dup, zero observed loss, — / 3 s |
| 14 | — | — | — | 0.09656 | 1.428 | probe | 0.1 | 38/39 lost, 0 dup, outage, #34 → —, ICMP 192.168.10.1 0.143 s | 1/21 lost, 0 dup, recovered, #34 → #74, 0.1292 / 60 s |
| 14 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 22 sent, 0 dup, zero observed loss, — / 3 s |
| 15 | — | — | — | — | 0.4403 | probe | 0.1 | 39/39 lost, 0 dup, outage, #23 → — | 2/22 lost, 0 dup, recovered, #23 → #65, 0.2323 / 60 s |
| 15 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 23 sent, 0 dup, zero observed loss, — / 3 s |
| 16 | — | — | — | — | 0.1451 | probe | 0.1 | 38/39 lost, 0 dup, outage, #22 → —, ICMP 192.168.20.12 0.223 s | 1/21 lost, 0 dup, recovered, #22 → #62, 0.1466 / 60 s, ICMP 192.168.20.12 4.071 s |
| 16 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 21 sent, 0 dup, zero observed loss, — / 3 s |
| 17 | — | — | — | — | 0.3844 | probe | 0.1 | 1/22 lost, 0 dup, recovered, #23 → #25, 0.2149 / 3 s | 1/22 lost, 0 dup, recovered, #45 → #47, 0.2132 / 3 s |
| 17 |  |  |  |  |  | control | 0.1 | 22 sent, 0 dup, zero observed loss, — / 3 s | 22 sent, 0 dup, zero observed loss, — / 3 s |
| 18 | — | — | — | 0.5236 | 1.822 | probe | 0.1 | 37/39 lost, 0 dup, outage, #35 → —, ICMP 10.1.0.0 0.219 s, ICMP 192.168.10.1 0.323 s | 3/29 lost, 0 dup, recovered, #35 → #76, 0.3406 / 60 s |
| 18 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 29 sent, 0 dup, zero observed loss, — / 3 s |
| 19 | — | — | 7.864 | 7.894 | 8.255 | probe | 0.1 | 76/96 lost, 0 dup, recovered, #28 → #105, 7.96 / 15 s | 40 sent, 0 dup, zero observed loss, — / 15 s |
| 19 |  |  |  |  |  | control | 0.1 | 96 sent, 0 dup, zero observed loss, — / 15 s | 40 sent, 0 dup, zero observed loss, — / 15 s |
| 20 | — | 0.7043 | 0.7398 | 0.7675 | 1.703 | probe | 0.1 | 9/29 lost, 0 dup, recovered, #36 → #46, 1.031 / 15 s | 26 sent, 0 dup, zero observed loss, — / 15 s |
| 20 |  |  |  |  |  | control | 0.1 | 29 sent, 0 dup, zero observed loss, — / 15 s | 26 sent, 0 dup, zero observed loss, — / 15 s |
| 21 | — | 0.6974 | 0.7337 | 0.7614 | 1.713 | probe | 0.1 | 10/30 lost, 0 dup, recovered, #36 → #47, 1.12 / 15 s | 26 sent, 0 dup, zero observed loss, — / 15 s |
| 21 |  |  |  |  |  | control | 0.1 | 30 sent, 0 dup, zero observed loss, — / 15 s | 26 sent, 0 dup, zero observed loss, — / 15 s |
| 22 | — | — | 7.395 | 7.423 | 7.813 | probe | 0.1 | 70/90 lost, 0 dup, recovered, #28 → #99, 7.325 / 15 s | 40 sent, 0 dup, zero observed loss, — / 15 s |
| 22 |  |  |  |  |  | control | 0.1 | 90 sent, 0 dup, zero observed loss, — / 15 s | 40 sent, 0 dup, zero observed loss, — / 15 s |
| 23 | — | — | 7.864 | 7.892 | 8.268 | probe | 0.1 | 75/96 lost, 0 dup, recovered, #29 → #105, 7.928 / 15 s | 40 sent, 0 dup, zero observed loss, — / 15 s |
| 23 |  |  |  |  |  | control | 0.1 | 96 sent, 0 dup, zero observed loss, — / 15 s | 41 sent, 0 dup, zero observed loss, — / 15 s |
| 24 | — | 0.7044 | 0.74 | 0.7692 | 1.717 | probe | 0.1 | 10/30 lost, 0 dup, recovered, #36 → #47, 1.097 / 15 s | 27 sent, 0 dup, zero observed loss, — / 15 s |
| 24 |  |  |  |  |  | control | 0.1 | 30 sent, 0 dup, zero observed loss, — / 15 s | 27 sent, 0 dup, zero observed loss, — / 15 s |
| 25 | — | 1.019 | 1.056 | 1.082 | 1.462 | probe | 0.1 | 10/30 lost, 0 dup, recovered, #36 → #47, 1.135 / 15 s | 26 sent, 0 dup, zero observed loss, — / 15 s |
| 25 |  |  |  |  |  | control | 0.1 | 30 sent, 0 dup, zero observed loss, — / 15 s | 27 sent, 0 dup, zero observed loss, — / 15 s |
| 26 | — | — | 7.096 | 7.122 | 7.495 | probe | 0.1 | 67/87 lost, 0 dup, recovered, #28 → #96, 7.025 / 15 s | 40 sent, 0 dup, zero observed loss, — / 15 s |
| 26 |  |  |  |  |  | control | 0.1 | 87 sent, 0 dup, zero observed loss, — / 15 s | 40 sent, 0 dup, zero observed loss, — / 15 s |
| 27 | — | — | 7.575 | 7.602 | 7.987 | probe | 0.1 | 73/93 lost, 0 dup, recovered, #28 → #102, 7.627 / 15 s | 41 sent, 0 dup, zero observed loss, — / 15 s |
| 27 |  |  |  |  |  | control | 0.1 | 93 sent, 0 dup, zero observed loss, — / 15 s | 41 sent, 0 dup, zero observed loss, — / 15 s |
| 28 | — | 0.7033 | 0.7383 | 0.7654 | 1.72 | probe | 0.1 | 10/30 lost, 0 dup, recovered, #36 → #47, 1.122 / 15 s | 26 sent, 0 dup, zero observed loss, — / 15 s |
| 28 |  |  |  |  |  | control | 0.1 | 30 sent, 0 dup, zero observed loss, — / 15 s | 27 sent, 0 dup, zero observed loss, — / 15 s |
| 29 | — | — | 8.726 | 8.755 | 9.128 | probe | 0.1 | 84/104 lost, 0 dup, recovered, #28 → #113, 8.787 / 15 s | 41 sent, 0 dup, zero observed loss, — / 15 s |
| 29 |  |  |  |  |  | control | 0.1 | 104 sent, 0 dup, zero observed loss, — / 15 s | 41 sent, 0 dup, zero observed loss, — / 15 s |
| 30 | — | 0.6932 | 0.729 | 0.7573 | 1.703 | probe | 0.1 | 10/30 lost, 0 dup, recovered, #36 → #47, 1.121 / 15 s | 26 sent, 0 dup, zero observed loss, — / 15 s |
| 30 |  |  |  |  |  | control | 0.1 | 30 sent, 0 dup, zero observed loss, — / 15 s | 26 sent, 0 dup, zero observed loss, — / 15 s |
| 31 | — | 1.004 | 1.039 | 1.067 | 1.447 | probe | 0.1 | 9/29 lost, 0 dup, recovered, #36 → #46, 1.004 / 15 s | 27 sent, 0 dup, zero observed loss, — / 15 s |
| 31 |  |  |  |  |  | control | 0.1 | 29 sent, 0 dup, zero observed loss, — / 15 s | 27 sent, 0 dup, zero observed loss, — / 15 s |
| 32 | — | — | 8.076 | 8.104 | 8.491 | probe | 0.1 | 78/98 lost, 0 dup, recovered, #28 → #107, 8.16 / 15 s | 40 sent, 0 dup, zero observed loss, — / 15 s |
| 32 |  |  |  |  |  | control | 0.1 | 98 sent, 0 dup, zero observed loss, — / 15 s | 41 sent, 0 dup, zero observed loss, — / 15 s |
| 33 | — | — | 8.982 | 9.009 | 9.377 | probe | 0.1 | 84/105 lost, 0 dup, recovered, #29 → #114, 8.855 / 15 s | 40 sent, 0 dup, zero observed loss, — / 15 s |
| 33 |  |  |  |  |  | control | 0.1 | 105 sent, 0 dup, zero observed loss, — / 15 s | 40 sent, 0 dup, zero observed loss, — / 15 s |
| 34 | — | 0.6965 | 0.7327 | 0.7625 | 1.702 | probe | 0.1 | 10/30 lost, 0 dup, recovered, #36 → #47, 1.142 / 15 s | 27 sent, 0 dup, zero observed loss, — / 15 s |
| 34 |  |  |  |  |  | control | 0.1 | 30 sent, 0 dup, zero observed loss, — / 15 s | 28 sent, 0 dup, zero observed loss, — / 15 s |
| 35 | — | 0.7151 | 0.7508 | 0.7771 | 1.73 | probe | 0.1 | 10/30 lost, 0 dup, recovered, #36 → #47, 1.13 / 15 s | 26 sent, 0 dup, zero observed loss, — / 15 s |
| 35 |  |  |  |  |  | control | 0.1 | 30 sent, 0 dup, zero observed loss, — / 15 s | 27 sent, 0 dup, zero observed loss, — / 15 s |
| 36 | — | — | 7.844 | 8.101 | 8.473 | probe | 0.1 | 76/96 lost, 0 dup, recovered, #28 → #105, 7.948 / 15 s | 41 sent, 0 dup, zero observed loss, — / 15 s |
| 36 |  |  |  |  |  | control | 0.1 | 96 sent, 0 dup, zero observed loss, — / 15 s | 41 sent, 0 dup, zero observed loss, — / 15 s |
| 37 | — | — | 8.71 | 8.737 | 9.104 | probe | 0.1 | 83/103 lost, 0 dup, recovered, #28 → #112, 8.693 / 15 s | 40 sent, 0 dup, zero observed loss, — / 15 s |
| 37 |  |  |  |  |  | control | 0.1 | 103 sent, 0 dup, zero observed loss, — / 15 s | 41 sent, 0 dup, zero observed loss, — / 15 s |
| 38 | — | 0.7082 | 0.7444 | 0.7704 | 1.703 | probe | 0.1 | 10/30 lost, 0 dup, recovered, #36 → #47, 1.11 / 15 s | 26 sent, 0 dup, zero observed loss, — / 15 s |
| 38 |  |  |  |  |  | control | 0.1 | 30 sent, 0 dup, zero observed loss, — / 15 s | 27 sent, 0 dup, zero observed loss, — / 15 s |
| 39 | 0.05407 | — | 0.355 | 0.1161 | 7.09 | probe | 0.1 | 1/68 lost, 0 dup, recovered, #23 → #25, 0.1816 / 3 s | 29 sent, 0 dup, zero observed loss, — / 3 s |
| 39 |  |  |  |  |  | control | 0.1 | 68 sent, 0 dup, zero observed loss, — / 3 s | 30 sent, 0 dup, zero observed loss, — / 3 s |
| 40 | 0.1121 | — | 0.1481 | 0.1734 | 9.485 | probe | 0.1 | 92 sent, 0 dup, zero observed loss, — / 3 s | 13/33 lost, 0 dup, recovered, #116 → #130, 1.454 / 3 s |
| 40 |  |  |  |  |  | control | 0.1 | 92 sent, 0 dup, zero observed loss, — / 3 s | 33 sent, 0 dup, zero observed loss, — / 3 s |
| 41 | — | — | 0.07472 | 0.113 | 0.4474 | probe | 0.1 | 20 sent, 0 dup, zero observed loss, — / 3 s | 24 sent, 0 dup, zero observed loss, — / 3 s |
| 41 |  |  |  |  |  | control | 0.1 | 20 sent, 0 dup, zero observed loss, — / 3 s | 24 sent, 0 dup, zero observed loss, — / 3 s |
| 42 | — | — | 0.3579 | 0.3865 | 9.426 | probe | 0.1 | 91/91 lost, 0 dup, outage, #36 → —, ICMP 192.168.10.1 0.149 s | 27/53 lost, 0 dup, recovered, #36 → #155, 2.89 / 60 s |
| 42 |  |  |  |  |  | control | 0.1 | 91 sent, 0 dup, zero observed loss, — / 3 s | 53 sent, 0 dup, zero observed loss, — / 3 s |
| 43 | — | — | — | 0.1023 | 1.422 | probe | 0.1 | 38/39 lost, 0 dup, outage, #34 → —, ICMP 192.168.10.1 0.168 s | 1/21 lost, 0 dup, recovered, #34 → #74, 0.1536 / 60 s |
| 43 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 21 sent, 0 dup, zero observed loss, — / 3 s |
| 44 | — | — | — | — | 0.4486 | probe | 0.1 | 39/39 lost, 0 dup, outage, #23 → — | 2/22 lost, 0 dup, recovered, #23 → #65, 0.2263 / 60 s |
| 44 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 23 sent, 0 dup, zero observed loss, — / 3 s |
| 45 | — | — | — | — | 0.1446 | probe | 0.1 | 38/39 lost, 0 dup, outage, #22 → —, ICMP 192.168.20.12 0.233 s | 1/21 lost, 0 dup, recovered, #22 → #62, 0.1567 / 60 s, ICMP 192.168.20.12 4.08 s |
| 45 |  |  |  |  |  | control | 0.1 | 38 sent, 0 dup, zero observed loss, — / 3 s | 22 sent, 0 dup, zero observed loss, — / 3 s |
| 46 | — | — | — | — | 0.3777 | probe | 0.1 | 1/22 lost, 0 dup, recovered, #23 → #25, 0.2236 / 3 s | 1/22 lost, 0 dup, recovered, #45 → #47, 0.227 / 3 s |
| 46 |  |  |  |  |  | control | 0.1 | 22 sent, 0 dup, zero observed loss, — / 3 s | 23 sent, 0 dup, zero observed loss, — / 3 s |
| 47 | — | — | — | 0.3016 | 1.583 | probe | 0.1 | 38/39 lost, 0 dup, outage, #34 → —, ICMP 10.1.0.0 0.175 s, ICMP 192.168.10.1 0.383 s | 2/29 lost, 0 dup, recovered, #34 → #75, 0.2985 / 60 s |
| 47 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 29 sent, 0 dup, zero observed loss, — / 3 s |
| 48 | 0.05496 | — | 0.3679 | 0.121 | 7.706 | probe | 0.1 | 1/74 lost, 0 dup, recovered, #23 → #25, 0.1806 / 3 s | 29 sent, 0 dup, zero observed loss, — / 3 s |
| 48 |  |  |  |  |  | control | 0.1 | 74 sent, 0 dup, zero observed loss, — / 3 s | 30 sent, 0 dup, zero observed loss, — / 3 s |
| 49 | 0.1098 | — | 0.147 | 0.1739 | 9.572 | probe | 0.1 | 92 sent, 0 dup, zero observed loss, — / 3 s | 13/34 lost, 0 dup, recovered, #117 → #131, 1.472 / 3 s |
| 49 |  |  |  |  |  | control | 0.1 | 92 sent, 0 dup, zero observed loss, — / 3 s | 34 sent, 0 dup, zero observed loss, — / 3 s |
| 50 | — | — | 0.07572 | 0.1108 | 0.447 | probe | 0.1 | 20 sent, 0 dup, zero observed loss, — / 3 s | 24 sent, 0 dup, zero observed loss, — / 3 s |
| 50 |  |  |  |  |  | control | 0.1 | 20 sent, 0 dup, zero observed loss, — / 3 s | 25 sent, 0 dup, zero observed loss, — / 3 s |
| 51 | — | — | 0.357 | 0.3853 | 10.09 | probe | 0.1 | 97/97 lost, 0 dup, outage, #36 → —, ICMP 192.168.10.1 0.143 s | 28/54 lost, 0 dup, recovered, #36 → #162, 2.945 / 60 s |
| 51 |  |  |  |  |  | control | 0.1 | 97 sent, 0 dup, zero observed loss, — / 3 s | 55 sent, 0 dup, zero observed loss, — / 3 s |
| 52 | — | — | — | 0.09997 | 1.442 | probe | 0.1 | 38/39 lost, 0 dup, outage, #34 → —, ICMP 192.168.10.1 0.14 s | 1/22 lost, 0 dup, recovered, #34 → #74, 0.1222 / 60 s |
| 52 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 22 sent, 0 dup, zero observed loss, — / 3 s |
| 53 | — | — | — | — | 0.4512 | probe | 0.1 | 39/39 lost, 0 dup, outage, #23 → — | 2/22 lost, 0 dup, recovered, #23 → #65, 0.2256 / 60 s |
| 53 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 23 sent, 0 dup, zero observed loss, — / 3 s |
| 54 | — | — | — | — | 0.1476 | probe | 0.1 | 39/39 lost, 0 dup, outage, #21 → —, ICMP 192.168.20.12 0.129 s | 1/21 lost, 0 dup, recovered, #21 → #62, 0.1584 / 60 s, ICMP 192.168.20.12 4.08 s |
| 54 |  |  |  |  |  | control | 0.1 | 38 sent, 0 dup, zero observed loss, — / 3 s | 22 sent, 0 dup, zero observed loss, — / 3 s |
| 55 | — | — | — | — | 0.388 | probe | 0.1 | 1/22 lost, 0 dup, recovered, #23 → #25, 0.2337 / 3 s | 1/23 lost, 0 dup, recovered, #45 → #47, 0.2268 / 3 s |
| 55 |  |  |  |  |  | control | 0.1 | 22 sent, 0 dup, zero observed loss, — / 3 s | 23 sent, 0 dup, zero observed loss, — / 3 s |
| 56 | — | — | — | 0.5179 | 1.818 | probe | 0.1 | 37/38 lost, 0 dup, outage, #34 → —, ICMP 10.1.0.0 0.203 s, ICMP 192.168.10.1 0.306 s | 3/29 lost, 0 dup, recovered, #34 → #75, 0.3286 / 60 s |
| 56 |  |  |  |  |  | control | 0.1 | 38 sent, 0 dup, zero observed loss, — / 3 s | 30 sent, 0 dup, zero observed loss, — / 3 s |
| 57 | 0.0539 | — | 0.3515 | 0.1164 | 8.228 | probe | 0.1 | 1/79 lost, 0 dup, recovered, #23 → #25, 0.1741 / 3 s | 29 sent, 0 dup, zero observed loss, — / 3 s |
| 57 |  |  |  |  |  | control | 0.1 | 79 sent, 0 dup, zero observed loss, — / 3 s | 30 sent, 0 dup, zero observed loss, — / 3 s |
| 58 | 0.1287 | — | 0.166 | 0.1936 | 9.55 | probe | 0.1 | 92 sent, 0 dup, zero observed loss, — / 3 s | 13/34 lost, 0 dup, recovered, #117 → #131, 1.487 / 3 s |
| 58 |  |  |  |  |  | control | 0.1 | 92 sent, 0 dup, zero observed loss, — / 3 s | 34 sent, 0 dup, zero observed loss, — / 3 s |
| 59 | — | — | 0.07139 | 0.1074 | 0.4385 | probe | 0.1 | 20 sent, 0 dup, zero observed loss, — / 3 s | 25 sent, 0 dup, zero observed loss, — / 3 s |
| 59 |  |  |  |  |  | control | 0.1 | 20 sent, 0 dup, zero observed loss, — / 3 s | 25 sent, 0 dup, zero observed loss, — / 3 s |
| 60 | — | — | 0.3565 | 0.3832 | 10.41 | probe | 0.1 | 100/100 lost, 0 dup, outage, #36 → —, ICMP 192.168.10.1 0.14 s | 28/54 lost, 0 dup, recovered, #36 → #165, 2.942 / 60 s |
| 60 |  |  |  |  |  | control | 0.1 | 100 sent, 0 dup, zero observed loss, — / 3 s | 54 sent, 0 dup, zero observed loss, — / 3 s |
| 61 | — | — | — | 0.101 | 1.416 | probe | 0.1 | 38/39 lost, 0 dup, outage, #34 → —, ICMP 192.168.10.1 0.142 s | 1/22 lost, 0 dup, recovered, #34 → #74, 0.1261 / 60 s |
| 61 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 22 sent, 0 dup, zero observed loss, — / 3 s |
| 62 | — | — | — | — | 0.4536 | probe | 0.1 | 39/39 lost, 0 dup, outage, #23 → — | 2/22 lost, 0 dup, recovered, #23 → #65, 0.2141 / 60 s |
| 62 |  |  |  |  |  | control | 0.1 | 39 sent, 0 dup, zero observed loss, — / 3 s | 23 sent, 0 dup, zero observed loss, — / 3 s |
| 63 | — | — | — | — | — | probe | — | no observations | no observations |
| 63 |  |  |  |  |  | control | — | no observations | no observations |
| 64 | 0.05227 | — | 0.3518 | 0.1144 | 7.822 | probe | 0.1 | 1/75 lost, 0 dup, recovered, #23 → #25, 0.1691 / 3 s | 30 sent, 0 dup, zero observed loss, — / 3 s |
| 64 |  |  |  |  |  | control | 0.1 | 75 sent, 0 dup, zero observed loss, — / 3 s | 30 sent, 0 dup, zero observed loss, — / 3 s |
| 65 | — | — | — | — | — | probe | — | no observations | no observations |
| 65 |  |  |  |  |  | control | — | no observations | no observations |

## Scenario medians and ranges

Each metric shows median [min–max]. A separate n marks smaller samples.

| Scenario | n | Excluded | Polls | Probe | Control |
| --- | --- | --- | --- | --- | --- |
| active-uplink-down | 6 | 0 | carrier 0.05451 [0.05227–0.05616]<br>peer 0.3571 [0.3515–0.3679]<br>route 0.1186 [0.1144–0.124]<br>state 7.419 [7.09–8.228] | inject duplicates 0 [0–0]<br>inject lost 1 [1–1]<br>inject recovery 0.1774 [0.1595–0.1891]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] |
| spine-down | 5 | 1 | carrier 0.1098 [0.1095–0.1287]<br>peer 0.1473 [0.1467–0.166]<br>route 0.1739 [0.1734–0.1936]<br>state 9.485 [9.442–9.572] | inject duplicates 0 [0–0]<br>inject lost 0 [0–1]<br>inject recovery 0.1395 [0.1386–0.1405] n=2<br>repair duplicates 0 [0–0]<br>repair lost 13 [12–13]<br>repair recovery 1.454 [1.405–1.487] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] |
| overlay-peer-down | 5 | 0 | peer 0.07363 [0.07009–0.07572]<br>route 0.1108 [0.1053–0.113]<br>state 0.4385 [0.4323–0.4474] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] |
| vtep-down | 5 | 0 | peer 0.3575 [0.3565–0.3598]<br>route 0.3855 [0.3832–0.3872]<br>state 9.439 [9.426–10.41] | inject duplicates 0 [0–0]<br>inject icmp.192.168.10.1 0.143 [0.14–0.149]<br>inject lost 91 [91–100]<br>repair duplicates 0 [0–0]<br>repair lost 27 [27–28]<br>repair recovery 2.89 [2.873–2.945] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] |
| l3rt-mismatch | 5 | 0 | route 0.09997 [0.09656–0.1023]<br>state 1.428 [1.416–1.442] | inject duplicates 0 [0–0]<br>inject icmp.192.168.10.1 0.143 [0.14–0.168]<br>inject lost 38 [38–38]<br>repair duplicates 0 [0–0]<br>repair lost 1 [1–1]<br>repair recovery 0.1292 [0.1222–0.1536] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] |
| vni-mismatch | 5 | 0 | state 0.4486 [0.4403–0.4536] | inject duplicates 0 [0–0]<br>inject lost 39 [39–39]<br>repair duplicates 0 [0–0]<br>repair lost 2 [2–2]<br>repair recovery 0.2256 [0.2141–0.2323] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] |
| mtu-too-small | 4 | 1 | state 0.1464 [0.1446–0.1527] | inject duplicates 0 [0–0]<br>inject icmp.192.168.20.12 0.2265 [0.129–0.233]<br>inject lost 38 [38–39]<br>repair duplicates 0 [0–0]<br>repair icmp.192.168.20.12 4.079 [4.071–4.08]<br>repair lost 1 [1–1]<br>repair recovery 0.1556 [0.1466–0.1584] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] |
| mac-move | 4 | 0 | state 0.381 [0.3773–0.388] | inject duplicates 0 [0–0]<br>inject lost 1 [1–1]<br>inject recovery 0.2192 [0.2016–0.2337]<br>repair duplicates 0 [0–0]<br>repair lost 1 [1–1]<br>repair recovery 0.22 [0.2016–0.227] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] |
| type5-withdraw | 4 | 0 | route 0.4098 [0.3001–0.5236]<br>state 1.703 [1.583–1.822] | inject duplicates 0 [0–0]<br>inject icmp.10.1.0.0 0.189 [0.151–0.219]<br>inject icmp.192.168.10.1 0.341 [0.306–0.383]<br>inject lost 37.5 [37–38]<br>repair duplicates 0 [0–0]<br>repair lost 3 [2–3]<br>repair recovery 0.3346 [0.2985–0.3789] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] |
| silent-link | 10 | 0 | peer 7.864 [7.096–8.982]<br>route 7.998 [7.122–9.009]<br>state 8.37 [7.495–9.377] | inject duplicates 0 [0–0]<br>inject lost 76 [67–84]<br>inject recovery 7.954 [7.025–8.855]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] |
| bfd-link | 10 | 0 | bfd 0.7043 [0.6932–1.019]<br>peer 0.7399 [0.729–1.056]<br>route 0.7683 [0.7573–1.082]<br>state 1.703 [1.447–1.73] | inject duplicates 0 [0–0]<br>inject lost 10 [9–10]<br>inject recovery 1.121 [1.004–1.142]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] | inject duplicates 0 [0–0]<br>inject lost 0 [0–0]<br>repair duplicates 0 [0–0]<br>repair lost 0 [0–0] |
