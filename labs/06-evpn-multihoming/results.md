# Lab 06 multihoming faults

Experimental. Only attempts on the `native` dataplane count. An attempt counts when its
pre-verification, injection and post-verification passed and the saved captures, ping logs and
router replies reproduce each recorded pass. Poll times are upper bounds, taken when the first
matching poll completed. They start at injection, and `restored` starts at repair. Recovery shows
elapsed / bound from injection or repair, with the last success → first reply of the recovery
streak. `req` and `reply` count the bond members that carried each echo in the captures.
A dash means no measurement or no member. All times are in seconds. Other dataplanes and
interrupted commands are supporting controls. They never count, and their failures do not block
completeness.

Complete. Every scenario has at least 3 counted passes and no repetition is excluded.

## Runs

| Run | Dataplane | Native leaf image / kernel / source | Attempts | Counted | Issue |
| --- | --- | --- | --- | --- | --- |
| it2bb575c041 | native | ef8b6e1602b7 / 7.0.0-44-generic / collect | 3 | 3 | — |
| it2aebfc361e | native | ef8b6e1602b7 / 7.0.0-44-generic / collect | 3 | 3 | — |
| itb14e60461b | native | ef8b6e1602b7 / 7.0.0-44-generic / collect | 3 | 3 | — |

## Scenarios

Each metric shows median [min–max] over the counted passes. A separate n marks a metric that
fewer passes measured. A window without loss has no recovery time.

| Scenario | Passes | Required | Excluded | Polls | Probe | Control |
| --- | --- | --- | --- | --- | --- | --- |
| member1-down | 3 | 3 | 0 | carrier 0.06486 [0.06284–0.08309]<br>ead 0.1093 [0.105–0.1655]<br>group 0.213 [0.2089–0.2661]<br>state 1.319 [1.306–1.362]<br>restored 3.967 [3.966–3.971] | inject lost 1 [0–1]<br>inject recovery 0.1438 [0.1417–0.1459] n=2<br>repair lost 0 [0–2]<br>repair recovery 2.793 [2.793–2.793] n=1 | inject lost 0 [0–0]<br>repair lost 0 [0–0] |
| member2-down | 3 | 3 | 0 | carrier 0.06254 [0.0605–0.06414]<br>ead 0.4422 [0.1056–0.4479]<br>group 0.2046 [0.2023–0.2106]<br>state 1.57 [1.317–1.596]<br>restored 4.048 [3.967–4.077] | inject lost 0 [0–0]<br>repair lost 0 [0–0] | inject lost 1 [0–1]<br>inject recovery 0.2171 [0.208–0.2262] n=2<br>repair lost 1 [0–2]<br>repair recovery 2.724 [2.703–2.746] n=2 |
| df-preference | 3 | 3 | 0 | df 0.1236 [0.1234–0.1252]<br>state 1.16 [1.151–1.199]<br>restored 1.078 [1.075–1.092] | inject lost 0 [0–0]<br>repair lost 0 [0–0] | inject lost 0 [0–0]<br>repair lost 0 [0–0] |

## Attempts

| ID | Run | Attempt | Scenario | Pre / inject / post | Result |
| --- | --- | --- | --- | --- | --- |
| 1 | it2bb575c041 | 20261219T171127.696481Z-ace1 | member1-down | pass / pass / pass | pass |
| 2 | it2bb575c041 | 20261219T171204.348901Z-ac40 | member2-down | pass / pass / pass | pass |
| 3 | it2bb575c041 | 20261219T171242.230509Z-2b09 | df-preference | pass / pass / pass | pass |
| 4 | it2aebfc361e | 20261219T171427.603969Z-01e8 | member1-down | pass / pass / pass | pass |
| 5 | it2aebfc361e | 20261219T171505.214897Z-eaec | member2-down | pass / pass / pass | pass |
| 6 | it2aebfc361e | 20261219T171542.381367Z-bbac | df-preference | pass / pass / pass | pass |
| 7 | itb14e60461b | 20261219T171728.025063Z-ce09 | member1-down | pass / pass / pass | pass |
| 8 | itb14e60461b | 20261219T171804.987617Z-27d0 | member2-down | pass / pass / pass | pass |
| 9 | itb14e60461b | 20261219T171842.595093Z-89bb | df-preference | pass / pass / pass | pass |

| ID | carrier | ead | group | df | state | restored | Undo / state / config / post |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 0.06486 s on poll 1 | 0.1093 s on poll 1 | 0.213 s on poll 1 | — | 1.319 s on poll 1 | 3.971 s on poll 12 | yes / yes / yes / yes |
| 2 | 0.0605 s on poll 1 | 0.4422 s on poll 2 | 0.2023 s on poll 1 | — | 1.596 s on poll 1 | 4.048 s on poll 12 | yes / yes / yes / yes |
| 3 | — | — | — | 0.1234 s on poll 1 | 1.199 s on poll 1 | 1.078 s on poll 1 | yes / yes / yes / yes |
| 4 | 0.08309 s on poll 1 | 0.1655 s on poll 1 | 0.2661 s on poll 1 | — | 1.362 s on poll 1 | 3.966 s on poll 12 | yes / yes / yes / yes |
| 5 | 0.06254 s on poll 1 | 0.4479 s on poll 2 | 0.2046 s on poll 1 | — | 1.57 s on poll 1 | 4.077 s on poll 12 | yes / yes / yes / yes |
| 6 | — | — | — | 0.1252 s on poll 1 | 1.16 s on poll 1 | 1.075 s on poll 1 | yes / yes / yes / yes |
| 7 | 0.06284 s on poll 1 | 0.105 s on poll 1 | 0.2089 s on poll 1 | — | 1.306 s on poll 1 | 3.967 s on poll 12 | yes / yes / yes / yes |
| 8 | 0.06414 s on poll 1 | 0.1056 s on poll 1 | 0.2106 s on poll 1 | — | 1.317 s on poll 1 | 3.967 s on poll 12 | yes / yes / yes / yes |
| 9 | — | — | — | 0.1236 s on poll 1 | 1.151 s on poll 1 | 1.092 s on poll 1 | yes / yes / yes / yes |

With `control_ip`, stable requests and replies must cover every active member before, during and after the change. Read each time only for the members that `req` and `reply` list. In older runs, when both baseline flows send their requests through one member, the traffic that the remote leaf hashes to the other member has no timed probe. The times then cover reply-side failover only. The UDP windows of `mh.wire` and `fault.wire` prove settled forwarding on each member separately. They carry no time.

| ID | Flow | Baseline reply | Interval | Baseline | Injection | Repair |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | probe | eth1 | 0.1 | 30 sent; req eth1 30; reply eth1 30 | 1/38 lost, 0 dup, recovered, #30 → #32, 0.1459 / 3 s; req eth2 37, — 1; reply eth2 37, — 1 | 39 sent, 0 dup, zero observed loss, — / 3 s; req eth1 13, eth2 26; reply eth1 13, eth2 26 |
| 1 | control | eth2 | 0.1 | 30 sent; req eth2 30; reply eth2 30 | 38 sent, 0 dup, zero observed loss, — / 3 s; req eth2 38; reply eth2 38 | 39 sent, 0 dup, zero observed loss, — / 3 s; req eth2 39; reply eth2 39 |
| 2 | probe | eth1 | 0.1 | 31 sent; req eth1 31; reply eth1 31 | 41 sent, 0 dup, zero observed loss, — / 3 s; req eth1 41; reply eth1 41 | 46 sent, 0 dup, zero observed loss, — / 3 s; req eth1 46; reply eth1 46 |
| 2 | control | eth2 | 0.1 | 30 sent; req eth2 30; reply eth2 30 | 1/41 lost, 0 dup, recovered, #31 → #33, 0.2262 / 3 s; req eth1 39, eth2 1, — 1; reply eth1 39, eth2 1, — 1 | 2/46 lost, 0 dup, recovered, #95 → #98, 2.746 / 3 s; req eth1 26, eth2 20; reply eth1 24, eth2 22 |
| 3 | probe | eth1 | 0.1 | 30 sent; req eth1 30; reply eth1 30 | 37 sent, 0 dup, zero observed loss, — / 3 s; req eth1 37; reply eth1 37 | 20 sent, 0 dup, zero observed loss, — / 3 s; req eth1 20; reply eth1 20 |
| 3 | control | eth2 | 0.1 | 30 sent; req eth2 30; reply eth2 30 | 37 sent, 0 dup, zero observed loss, — / 3 s; req eth2 37; reply eth2 37 | 20 sent, 0 dup, zero observed loss, — / 3 s; req eth2 20; reply eth2 20 |
| 4 | probe | eth1 | 0.1 | 30 sent; req eth1 30; reply eth1 30 | 1/39 lost, 0 dup, recovered, #30 → #32, 0.1417 / 3 s; req eth2 38, — 1; reply eth2 38, — 1 | 2/46 lost, 0 dup, recovered, #93 → #96, 2.793 / 3 s; req eth1 22, eth2 24; reply eth1 20, eth2 24, — 2 |
| 4 | control | eth2 | 0.1 | 30 sent; req eth2 30; reply eth2 30 | 38 sent, 0 dup, zero observed loss, — / 3 s; req eth2 38; reply eth2 38 | 47 sent, 0 dup, zero observed loss, — / 3 s; req eth2 47; reply eth2 47 |
| 5 | probe | eth1 | 0.1 | 30 sent; req eth1 30; reply eth1 30 | 40 sent, 0 dup, zero observed loss, — / 3 s; req eth1 40; reply eth1 40 | 40 sent, 0 dup, zero observed loss, — / 3 s; req eth1 40; reply eth1 40 |
| 5 | control | eth2 | 0.1 | 30 sent; req eth2 30; reply eth2 30 | 1/40 lost, 0 dup, recovered, #30 → #32, 0.208 / 3 s; req eth1 39, — 1; reply eth1 39, — 1 | 40 sent, 0 dup, zero observed loss, — / 3 s; req eth1 25, eth2 15; reply eth1 25, eth2 15 |
| 6 | probe | eth1 | 0.1 | 30 sent; req eth1 30; reply eth1 30 | 37 sent, 0 dup, zero observed loss, — / 3 s; req eth1 37; reply eth1 37 | 20 sent, 0 dup, zero observed loss, — / 3 s; req eth1 20; reply eth1 20 |
| 6 | control | eth2 | 0.1 | 29 sent; req eth2 29; reply eth2 29 | 37 sent, 0 dup, zero observed loss, — / 3 s; req eth2 37; reply eth2 37 | 21 sent, 0 dup, zero observed loss, — / 3 s; req eth2 21; reply eth2 21 |
| 7 | probe | eth1 | 0.1 | 31 sent; req eth1 31; reply eth1 31 | 38 sent, 0 dup, zero observed loss, — / 3 s; req eth1 1, eth2 37; reply eth1 1, eth2 37 | 39 sent, 0 dup, zero observed loss, — / 3 s; req eth1 14, eth2 25; reply eth1 14, eth2 25 |
| 7 | control | eth2 | 0.1 | 31 sent; req eth2 31; reply eth2 31 | 38 sent, 0 dup, zero observed loss, — / 3 s; req eth2 38; reply eth2 38 | 38 sent, 0 dup, zero observed loss, — / 3 s; req eth2 38; reply eth2 38 |
| 8 | probe | eth1 | 0.1 | 30 sent; req eth1 30; reply eth1 30 | 38 sent, 0 dup, zero observed loss, — / 3 s; req eth1 38; reply eth1 38 | 46 sent, 0 dup, zero observed loss, — / 3 s; req eth1 46; reply eth1 46 |
| 8 | control | eth2 | 0.1 | 29 sent; req eth2 29; reply eth2 29 | 39 sent, 0 dup, zero observed loss, — / 3 s; req eth1 38, eth2 1; reply eth1 38, eth2 1 | 1/46 lost, 0 dup, recovered, #92 → #94, 2.703 / 3 s; req eth1 25, eth2 21; reply eth1 24, eth2 22 |
| 9 | probe | eth1 | 0.1 | 31 sent; req eth1 31; reply eth1 31 | 36 sent, 0 dup, zero observed loss, — / 3 s; req eth1 36; reply eth1 36 | 21 sent, 0 dup, zero observed loss, — / 3 s; req eth1 21; reply eth1 21 |
| 9 | control | eth2 | 0.1 | 30 sent; req eth2 30; reply eth2 30 | 37 sent, 0 dup, zero observed loss, — / 3 s; req eth2 37; reply eth2 37 | 21 sent, 0 dup, zero observed loss, — / 3 s; req eth2 21; reply eth2 21 |

## Supporting controls, not counted

None.
