# Lab 09 · Keep the API reachable during a back-end outage

Can the API on GPU host B answer a request from A while their compute path is down?

[Prepare the host](../../README.md#prepare-the-host). This lab deploys nine Linux containers using the pinned router and host images. It reuses [Lab 05's routed tenants](../05-multi-tenancy/) in its own topology. It runs without Kubernetes, GPUs or any other lab. Use Bash at the repository root with the default [inventory](../../inventory/fabric.yaml). Install `jq` and `tcpdump` to inspect the evidence offline.

## Follow the packet paths

`hosta` and `hostb` model GPU hosts. A also plays the front-end client. C and D test the same API address in a second tenant. Each service listens only on its front-end address and device. The response names the server and echoes the request path.

```mermaid
flowchart LR
    A[hosta] ---|eth1| L1[leaf1]
    C[hostc] ---|eth1| L1
    L1 --- S1[spine1] --- L2[leaf2]
    L1 --- S2[spine2] --- L2
    L2 ---|eth1| B[hostb]
    L2 ---|eth1| D[hostd]
    A ---|eth2| R[backend]
    R ---|eth2 cut here| B
    A ---|eth3 management| B
```

| Flow | Sender and receiver | Where the route lives |
| --- | --- | --- |
| API | A eth1 `192.168.10.11/24` to B eth1 `192.168.20.12:8080` | Main tables via `.1` gateways. Leaf ports eth3 select `tenant-a`, L3 VNI 50001. |
| Isolation control | C eth1 to D eth1, identical IPs and port | Main tables via the same gateway IPs. Leaf ports eth4 select `tenant-b`, L3 VNI 50002. |
| Simulated compute | A eth2 `10.9.0.0/31` to B eth2 `10.9.0.2/31` | Host VRF `backend`, table 2001. A routes the remote /31 via `10.9.0.1`, B via `10.9.0.3`. The Linux router `backend` connects both /31s. |
| Management | A eth3 `10.9.1.0/31` to B eth3 `10.9.1.1/31` | Directly connected in host VRF `management`, table 2002. |

Both [Linux VRFs](https://docs.kernel.org/7.0/networking/vrf.html) on each host have unreachable defaults. A miss cannot fall through to the front-end default route. Management uses a lab veth. Containerlab uses `network-mode: none` and creates no Docker management network.

## Run the experiment

Keep the same shell for the remaining steps. The trap collects evidence and destroys this run after deployment, including on verification failure. If deployment fails, follow the recovery command from `make up` for that run.

```bash
export PYTHON=${PYTHON:-.venv/bin/python}
export LAB=09-ai-datacenter-fabric
RUN_ID="ai$("$PYTHON" -c 'import secrets; print(secrets.token_hex(5))')"
export RUN_ID
run=artifacts/$LAB/$RUN_ID
echo "$run"
(
    make preflight && make render && make up || exit
    trap 'status=$?; make collect || status=$?; make down || status=$?; exit "$status"' EXIT
    make verify || exit
    make fault SCENARIO=backend-link-down
)
```

Expect no echo replies to the three back-end requests during the cut. Both HTTP services and management must answer throughout. The fault sets `backend` eth2 down, then brings it up in cleanup. The runner verifies the baseline again. If restoration is unconfirmed, collect and tear down the run before trying a fresh ID. Keep failed runs for diagnosis.

## Trace the API through EVPN

The control plane distributes the routes below. The spines reflect the routes and preserve the VTEP next hop.

```mermaid
flowchart LR
    L2[leaf2 originates Type 2 MAC/IP] --> R1[spine1 RR] --> L1[leaf1 imports by RT]
    L2 --> R2[spine2 RR] --> L1
    L1 --> A[tenant-a vlan4001]
    L1 --> B[tenant-b vlan4002]
```

`make verify` first checks the underlay and overlay sessions. It makes all four hosts resolve and ping their gateways so that the leaves learn their MAC/IP bindings. If a cold or idle fabric lacks a remote /32, check this step first.

```bash
snap=("$run"/collect/*/leaf1)
jq -c '.paths[] | {peer:.peer.peerId,importedFrom,vni}' \
    "$snap"/frr-bgp-vrf-tenant-*-ipv4-192.168.20.12-32.json
jq -c '.[] | select(.dst=="192.168.20.12") | {dst,gateway,dev}' \
    "$snap"/ip-route-vrf-tenant-*.json
```

Leaf1 imports B's route from RD `10.255.0.12:10020` with L3 RT `65530:50001`. Look for VNI pair `10020/50001` via both reflectors. D uses RD `10.255.0.12:10120` and pair `10120/50002`. Both kernel routes point to `10.254.0.12`, through different SVIs. A successful HTTP status alone cannot distinguish them.

## Inspect the outage offline

The [four recorded cuts](../../docs/integration-results.md#lab-09) show which probe numbers went missing and how the interval between probes affects the reported recovery time.

```bash
trial=("$run"/faults/backend-link-down/*)
jq -c '.[] | select(.id=="ai.wire") | .observed.flows | map_values(del(.timeline))' "$trial/checks.json"
jq -c '.[] | select(.id | startswith("fault.state")) | [.id,.observed]' "$trial/checks.json"
for file in "$trial"/wire/leaf1-*.pcap; do
    tcpdump -nn -t -r "$file" 'udp port 4789'
done | grep -B1 'GET /health/.*/4 '
jq -r '.stdout' "$trial"/{api,control}/ai.wire/4.json
for file in "$trial"/wire/host{a,b}-eth{1,2,3}.pcap; do
    echo "$file"
    tcpdump -nn -t -r "$file" icmp
done
```

[Run `ai6241524928`](../../tests/fixtures/README.md#lab-09-back-end-outage) produced these lines on A eth2. The router lost its connected route to B's /31. It returned a network error for probe 4. Probe 7 was the first of three replies after repair. The excerpt omits probes 5 and 6.

```text
IP 10.9.0.0 > 10.9.0.2: ICMP echo request, id 1004, seq 1, length 64
IP 10.9.0.1 > 10.9.0.0: ICMP net 10.9.0.2 unreachable, length 92
IP 10.9.0.0 > 10.9.0.2: ICMP echo request, id 1007, seq 1, length 64
IP 10.9.0.2 > 10.9.0.0: ICMP echo reply, id 1007, seq 1, length 64
```

On B eth2, IDs 1004 through 1006 must be absent. Neither eth1 nor eth3 may carry those echoes. Management IDs 2001 through 2009 must cross eth3 in both directions. On the uplinks, find `GET /health/api/4` in VNI 50001 and `GET /health/control/4` in 50002. Expect `hostb` and `hostd` respectively. Check both uplinks because ECMP can select either one.

## What the checks establish

- The runner saves its plan in `hosta/ai.wire/plan.json` under each verification or fault directory. Each round runs the four interface-bound probes concurrently. The target interval is 600 ms. The command deadline is 500 ms, with 350 ms for curl and 250 ms for ping replies.
- One continuous capture on each of ten interfaces spans all three phases and stays open through the last probe's deadline. The verifier checks both VTEPs, VNI, inner addresses and TTLs. It checks the ICMP identifiers on every tap. Duplicate, missing, misplaced or late packets fail the check, except for the planned back-end losses.
- Each HTTP request line must fit in one TCP segment. The response can span several contiguous segments. The verifier checks the status, server and path, compares the response bytes across hops and times completion at the last segment on the client. This test expects one response per connection. It can reject retransmissions, reordering or reuse of a client port in one tenant.
- The fault directory holds the command times and link and route snapshots under `actions/`. Each flow's `ai.wire/` directory contains numbered command logs. `checks.json` maps client capture timestamps to the host monotonic clock and rejects clock offset drift above 50 ms. Recovery runs from the start of repair to the first reply of three consecutive successes, with a two-second lab target.
- The probes sample delivery. They cannot exclude a shorter outage between sends. The [AI fabric notes](../../docs/concepts/ai-fabric.md) explain which hardware experiments would answer different questions.

Replay [the recorded outage](../../tests/unit/test_ai_recordings.py) with only the Python dependencies.

```bash
.venv/bin/python -m pytest -q tests/unit/test_ai_recordings.py
```

For the scoped integration test, run the following on an isolated host. It deploys twice, checks teardown and replays the evidence. The shared test checks for new host veths, so concurrent Docker activity can invalidate a run.

```bash
EFL_INTEGRATION=1 "$PYTHON" -m pytest -q -s \
    'tests/integration/test_labs.py::test_deploy_faults_and_clean_redeploy[09-ai-datacenter-fabric]'
```
