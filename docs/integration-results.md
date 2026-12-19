# Service withdrawal and back-end isolation

In [Lab 08](../labs/08-kubernetes-cilium/README.md), the external client lost access to the Service when the last ready backend disappeared. In [Lab 09](../labs/09-ai-datacenter-fabric/README.md), both tenant APIs and the management path stayed reachable when the back-end link to host B went down. All measurements came from [one Linux host](compatibility.md#tested-stack).

## Repeat the checks

After [preparing the host](../README.md#prepare-the-host), run the following from the repository root. Keep other Docker deployments idle until teardown finishes. Both integration options are needed to reproduce the full batch.

```bash
make test-static
EFL_BFD=1 EFL_KUBERNETES=1 make test-integration
```

To replay the [Service experiments](../tests/fixtures/README.md#kubernetes) and [back-end cut](../tests/fixtures/README.md#lab-09-back-end-outage) offline, install the Python dependencies and run the following command. The repository includes the two recordings marked **fixture** below. The other IDs identify measurements from the test host. A new deployment generates a new ID.

```bash
.venv/bin/python -m pytest -q tests/unit/test_kube_recordings.py tests/unit/test_ai_recordings.py
```

## Lab 08

Each run moved the only ready backend from worker 1 to worker 2 without replacing the Service.

- With `externalTrafficPolicy: Local`, the advertising leaf followed the backend. In the combined run, one of 12 new connections failed during this move. Neither of the other runs lost a sampled request during the Local move.
- With `externalTrafficPolicy: Cluster`, both peers kept advertising throughout the move. Their connection, disconnection and received UPDATE counters stayed constant. All sampled requests during the Cluster move succeeded.

Three different changes withdrew the VIP. Scaling to zero removed the endpoint. Shutting down the FRR session left the backend running. Pausing worker 1 suspended its processes while the kernel and interfaces stayed up. The external client still reached the border in all three cases.

Each cell shows failed requests divided by all requests started during the change, including time spent running the command.

| Run | No backend | Session down | Worker paused |
| --- | ---: | ---: | ---: |
| **Fixture** `ita86f7c3a1b` | 11/11 | 9/9 | 11/11 |
| Combined `it53166c83ce` | 10/10 | 10/10 | 11/11 |
| Alternate `it2842d6c9a8` | 10/10 | 10/10 | 11/11 |

The separate [packet check](concepts/kubernetes-integration.md) tests the settled path. No sampled request failed when the leaf rejected the worker's PodCIDR or when the active uplink went down.

| Run | Backend restored (s) | Session restored (s) | Worker resumed (s) |
| --- | ---: | ---: | ---: |
| **Fixture** `ita86f7c3a1b` | 2.870 | 1.189 | 7.655 |
| Combined `it53166c83ce` | 1.654 | 2.677 | 7.077 |
| Alternate `it2842d6c9a8` | 1.342 | 2.502 | 7.412 |

Times start at the repair command and end at the first response in a streak of three correct responses. All three must finish within 45 seconds. Each request opens a new connection. The client starts requests at least 500 ms apart and waits up to two seconds per request. The measurements include Docker overhead. These samples cannot detect every short outage or show whether an existing connection survives.

The alternate inventory used VIP `10.219.11.99`, port `18080`, ASN `4200000011` and worker interface `fabric8`. It also changed the Pod, Service, interconnect and client networks. The measured request used spine1 before the cut and spine2 during it.

## Lab 09

Each round sent two tenant HTTP requests, one management echo and one back-end echo. In every run only back-end sequences 4 through 6 were lost. Both APIs returned the expected server identity and path nine times each. All nine management echoes returned. The router lost the connected route to host B and recovered it on repair.

| Run | First back-end reply after repair (s) |
| --- | ---: |
| **Fixture** `ai6241524928` | 0.593 |
| Standalone `it0c2e5d65ee` | 0.590 |
| Combined `it6947525591` | 0.588 |
| Alternate retry `sigf411bf5f` | 0.586 |

The timer starts at the repair command and ends at reply 7. Replies 8 and 9 confirm recovery. Rounds start roughly 600 ms apart with a 500 ms reply deadline. The measured interval includes the wait for the next probe.

The alternate run used HTTP port `9088`, VRF tables `3001` and `3002` and different interfaces and subnets. The runner restored the link after an intentional hangup. Only the complete retry appears here.

These paths share one kernel. See [what requires hardware](concepts/ai-fabric.md#what-requires-hardware) before applying the results to a GPU cluster.

## Combined run

At `7a566e0` all 17 integration items passed. The table counts each deployment once, including the separate third-VTEP experiment. It excludes walkthroughs, alternate inventories and interrupted trials.

| Scope | Deployments | Faults | Checks |
| --- | ---: | ---: | ---: |
| Phase 0 through Lab 05 | 19 | 17 | 3,620 |
| Lab 06 | 2 | 3 | 853 |
| Lab 07 | 4 | 37 | 10,776 |
| Lab 08 | 2 | 5 | 1,867 |
| Lab 09 | 2 | 1 | 351 |
| Total | 29 | 63 | 17,467 |

All deployments reached the `down` state. The teardown checks found no added host veths. Lab 06 used [experimental Linux assistance](../labs/06-evpn-multihoming/measurements.md). Lab 07 completed nine scenarios on each of three fabrics and five pairs of carrier-up cuts on a fourth. The median time to sustained replies after a silent cut was 8.131 seconds with the BGP timers and 1.129 seconds with BFD.

The first batch at `a700868` passed 11 of 17 items. Four Lab 02 requests received replies only after repair began. Lab 08 saw one second of rounding in the reported FRR session start. Two [incomplete captures](compatibility.md#why-are-there-two-sets-of-packet-counters) in Labs 06 and 07 still fail replay.

In two more Lab 07 attempts a reply went to the wrong VTEP during VNI repair. The [negative fixture](../tests/fixtures/README.md#lab-07-reply-on-the-wrong-path) preserves one such reply. After the runner began [waiting for both MAC entries](concepts/convergence.md#why-wait-for-both-mac-entries-on-vni-repair), none of the 267 probe sequences in three new attempts crossed the border.
