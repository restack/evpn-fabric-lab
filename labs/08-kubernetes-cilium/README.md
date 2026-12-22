# Lab 08. Follow a Kubernetes Service into EVPN

A client at `203.0.113.2` asks for `172.30.80.10:8080`. [Which worker receives the request, and which Pod answers?](../../docs/concepts/kubernetes-integration.md)

## Inspect the configuration

Run these commands at the repository root. Rendering uses the Python dependencies from the [host setup](../../README.md#prepare-the-host).

```bash
export LAB=08-kubernetes-cilium
make render
cat build/$LAB/kubernetes/bgp.yaml
cat build/$LAB/leaf1/frr.conf
cat build/$LAB/border1/frr.conf
```

The [inventory](../../inventory/fabric.yaml) places each worker behind its own leaf in `tenant-a`. Two unnumbered bridges, `hosta` and `hostb`, connect the workers to the fabric. Hosts C and D reuse their addresses in `tenant-b`.

| Worker attachment | Worker address | Leaf peer | Leaf VTEP |
| --- | --- | --- | --- |
| leaf1 | 192.168.10.11 | 192.168.10.1 | 10.254.0.11 |
| leaf2 | 192.168.20.12 | 192.168.20.1 | 10.254.0.12 |

Cilium advertises two LoadBalancer addresses over IPv4 unicast. Each leaf accepts only `172.30.80.10/32` and applies the same filter to EVPN Type 5 origination. The local worker has BGP weight 1. Without that weight, a reflected route with local preference 175 can suppress the other leaf's origin.

The border sends only the approved VIP to `ce1`. The CE offers two external prefixes. The border exports only `203.0.113.0/24` into EVPN for the return trip. The second VIP, `172.30.80.11/32`, and the second CE prefix, `198.51.100.0/24`, test the filters.

## Start a private cluster

Prepare the [core images](../../README.md#prepare-the-host) first. This lab also uses [kind](https://kind.sigs.k8s.io/) 0.32.0, kubectl, Helm 3 and the Cilium CLI 0.18.6. Use kubectl 1.36 or [within one minor release](https://kubernetes.io/releases/version-skew-policy/#kubectl) of the 1.36 API server. The [version file](../../versions.env) pins the Kubernetes node, the Cilium 1.20.6 chart and the BusyBox HTTP image. Allow access to the image registries and the Cilium Helm repository.

If `preflight.kubectl.skew` warns, put a supported kubectl first on `PATH` for this shell and repeat `make preflight`. The warning leaves deployment available. A missing client blocks it.

```bash
export LAB=08-kubernetes-cilium
make preflight
make up
make verify
make collect
```

The cluster has one control plane and two workers. The run creates its own Docker network using kind's experimental network override. A privileged helper creates veth pairs between the lab namespaces. The CLI uses a temporary kubeconfig. It leaves your current context alone.

Look under `artifacts/$LAB/<run-id>/collect/<timestamp>/kubernetes/`. Compare `advertised.json` with `../leaf1/worker-received.json` and `../leaf1/worker-accepted.json`. The denied VIP should appear only before the import filter.

## Trace a request

`make verify` checks the Service UID and ready Pod against the assigned worker subnet. It compares Cilium's advertisements with the routes received and accepted by FRR, the EVPN Type 5 paths, each tenant's forwarding table and the CE route. It tests the denied VIP from the client and the approved VIP from the other tenant. The client must still reach the border and hosts C and D must reach each other.

Open `verify/<timestamp>/wire/kube.wire/` in the run directory. Find the same HTTP query and TCP sequence numbers at the CE handoff, inside VNI 50001 on a border uplink, on the access port and at the worker. The response body names the backend's node. Both workers' management captures must stay empty for this flow. The [recorded requests](../../tests/fixtures/README.md#kubernetes) include an example with a remote backend.

## Move the backend and withdraw the VIP

```bash
make fault SCENARIO=service-withdraw
```

The runner scales Deployments and patches the existing Service. The UID and VIP must stay the same. Follow `kube.service`, `kube.advertised`, `kube.type5` and `kube.wire` in `results.json`.

| Stage | Ready backend | VIP origins | External client |
| --- | --- | --- | --- |
| Local baseline | worker 1 | leaf1 | HTTP 200 from worker 1 |
| `local-leaf2` | worker 2 | leaf2 | HTTP 200 from worker 2 |
| `local-zero` | none | none | No /32 on the CE. Connection fails. |
| `local-return` | worker 1 | leaf1 | HTTP 200 from worker 1 |
| `cluster-leaf1` | worker 1 | leaf1 and leaf2 | HTTP 200 from worker 1 |
| `cluster-leaf2` | worker 2 | leaf1 and leaf2 | HTTP 200 from worker 2 |
| `after` | worker 1 | leaf1 | Local policy restored |

During the Cluster move, each FRR peer must stay established with unchanged connection, disconnection and received UPDATE counts. A withdrawal followed by a new advertisement would change the counters. [FRR 10.7.1](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_vty.c#L15082-L15093) calculates the session start by subtracting whole seconds of uptime from the current time in seconds. The two readings can differ by one second. The lab retains both and rejects a larger change.

With [Cilium's Service VIP advertisements](https://docs.cilium.io/en/v1.20/network/bgp-control-plane/bgp-control-plane-configuration/#service-virtual-ips), a request can enter either worker under Cluster policy. Compare the ingress leaf with the node named in the response.

With `jq` installed, set `RUN_ID` to the ID from `make up` and read the policy, VIP and ready node at each stage.

```bash
run=artifacts/$LAB/$RUN_ID
jq -r '.[] | select(.id=="kube.service") |
    [.stage,.observed.policy,.observed.vip,(.observed.backend // "none")] | @tsv' \
    "$run"/faults/service-withdraw/*/checks.json
```

## Isolate each failure

```bash
make fault SCENARIO=pod-cidr
make fault SCENARIO=session-down
make fault SCENARIO=worker-down
make fault SCENARIO=active-uplink-down
make collect
make down
```

| Scenario | What changes | What must still work |
| --- | --- | --- |
| `pod-cidr` | Each worker offers its assigned /24 as well. The leaf rejects the /24. | All sampled VIP requests reach worker 1. |
| `session-down` | FRR shuts down its worker peer in leaf1's tenant VRF. The VIP disappears. | The backend stays ready. The external client reaches the border. |
| `worker-down` | Docker pauses worker 1's processes until FRR loses the peer and the client loses the VIP. | Worker 2 keeps its session. The client still reaches the border. |
| `active-uplink-down` | Cut leaf1's uplink to the spine seen in the preceding request. | A fresh request and reply traverse the remaining spine. Both ECMP paths return after repair. |

Under `faults/<scenario>/<attempt>/`, compare `contract.json`, `commands.json`, `*-http.json` and the phase directories. Each measurement starts with three successful requests. For deliberate outages, sampling continues through withdrawal and repair. A separate ICMP stream probes the border every 100 ms. Each phase's `checks.json` records when each check finished. A successful route observation puts an upper bound on when that route changed.

HTTP requests use new connections at least 500 ms apart. A slow request delays the next one. curl allows one second to connect and two seconds in total. The lab requires three consecutive expected outcomes within 45 seconds of the change. The timer for recovery from an outage starts at repair. The recorded times include Docker and client overhead. They describe this run on this host.

The runner compares the restored Service, replica counts and running router configurations with the originals. If it cannot confirm cleanup, collect the failed run, take it down and start a new run. `make down` removes the run's kind nodes, control network and Containerlab topology. To select one of several runs, append `RUN_ID=<run-id>` to each command.

## Replay the experiment

Compare [three runs](../../docs/integration-results.md#lab-08) to see how many client requests failed during each withdrawal and how long it took to reach the backend again.

The [offline tests](../../tests/unit/test_kube_recordings.py) replay all five fault experiments, including both Cluster placements, from a [sanitized archive](../../tests/fixtures/README.md#kubernetes). They need only the repository's Python dependencies.

```bash
.venv/bin/python -m pytest -q tests/unit/test_kube_recordings.py
```

For two new deployments on an isolated host, run the following from the repository root. Keep other Docker deployments idle during teardown. The test compares the host's veth inventory across each run.

```bash
EFL_INTEGRATION=1 EFL_KUBERNETES=1 .venv/bin/python -m pytest -q -s \
    'tests/integration/test_labs.py::test_deploy_faults_and_clean_redeploy[08-kubernetes-cilium]'
```

The first deployment exercises all five scenarios. The second verifies a fresh cluster twice. Each deployment rejects a duplicate run ID, collects evidence and checks that repeated teardown leaves no lab containers or control network.

## Which cluster serves the request after it reaches the Gateway?

In **EVPN Fabric Lab**, the Service keeps its UID and VIP as the backend moves. Under `Local`, the Type 5 origin follows the only ready backend. Under `Cluster`, both leaves keep advertising while the HTTP reply changes workers.

Compare two observations on `border1` in **separate labs**. The Lab 08 sample comes from run `ita86f7c3a1b` under `Cluster`.

| Exercise | View on border1 |
| --- | --- |
| [EVPN Fabric Lab 08](#replay-the-experiment) | `172.30.80.10/32` in `tenant-a` has four BGP paths, two per originating leaf. Linux installs two distinct VTEP next hops. |
| [Cilium Fabric Lab Gateway](https://cilium.restack.tech/labs/gateway/) | `198.19.1.10/32` in `public` has four installed next hops through four top-of-rack switches in two racks of `c1`. |

The Gateway in `c1` uses a global Service with backends in `c1` and `c2`. The response body tells you which cluster answered. The recorded example says `served by cluster c1`.

You can read both records offline. For a live run, use the [private kind cluster](#start-a-private-cluster) here or the independent three-cluster Cilium lab with both `c1` edge proxies ready.
