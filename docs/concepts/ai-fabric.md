# AI fabrics · Which path failed?

A model server can answer a health check while its workers cannot exchange data. [Lab 09](../../labs/09-ai-datacenter-fabric/) makes that distinction visible on two Linux hosts. Both have a front-end interface, a routed back-end interface and a management interface.

## What each path carries

The front end carries client requests. Tenant identity matters because separate customers can use the same addresses. In the lab, two clients request the same IP and TCP port. Their access ports select different leaf VRFs. The receiving leaf uses the L3 VNI to select the destination VRF. A request path and a server name in the reply let you check the result at the application layer.

The back end carries traffic between workers. The lab substitutes numbered ICMP echoes for that traffic. A static route in each host's back-end VRF points to a Linux router. Disabling its link toward B removes one connected route. The EVPN control plane has no dependency on that link.

Management carries operator traffic such as diagnostics. The lab uses a directly connected management VRF for a second echo stream. If that stream still works, you have evidence that B is alive and reachable through another interface. Real out-of-band management can also have separate switches and power. All containers here share one kernel and one physical host.

Storage placement depends on the workload. Checkpoint writes and training data reads can share a tenant network or use a dedicated storage fabric. The choice changes which failures interrupt the job and which traffic competes for bandwidth. Lab 09 has no storage target.

## Read the outage

After the [walkthrough](../../labs/09-ai-datacenter-fabric/#run-the-experiment), inspect the first request during the outage and its simultaneous controls.

```bash
trial=("$run"/faults/backend-link-down/*)
jq -r '.stdout' "$trial"/{api,control,backend,management}/ai.wire/4.json
tcpdump -nn -t -r "$trial/wire/hostb-eth2.pcap" icmp
```

The two HTTP responses should name B and D respectively. A's back-end echo with ID 1004 should be missing at B. The management echo should succeed. Look for the connected route disappearing in `actions/backend/fault.state.during/ip-j-route-show.json`. The capture and the route snapshot together explain why a healthy API cannot certify the compute path.

The [Cilium Fabric Lab](https://github.com/restack/cilium-fabric-lab) explores Kubernetes networking, BGP and ClusterMesh on the front end. Here you can follow EVPN import, kernel forwarding and individual packets independently of Kubernetes. A future experiment could place a Kubernetes Service in front of the workers and repeat the same cut with separate service and worker probes.

## What requires hardware

Remote direct memory access (RDMA) lets adapters transfer data between registered memory regions. A deployment might use an InfiniBand fabric or [RoCEv2 over UDP/IP](https://docs.nvidia.com/networking-ethernet-software/cumulus-linux-55/Layer-1-and-Switch-Ports/Quality-of-Service/RDMA-over-Converged-Ethernet-RoCE/). On Ethernet, priority flow control (PFC) can pause a traffic class on a link. Explicit congestion notification (ECN) marks packets so endpoints can react to congestion. Queue thresholds and the adapters' congestion control determine how those signals affect traffic.

A GPU [all-reduce](https://docs.nvidia.com/deeplearning/nccl/user-guide/docs/usage/collectives.html) combines contributions from all ranks and distributes the result to each rank. A single slow path can delay the operation. The [GPU and NIC topology](https://docs.nvidia.com/deeplearning/nccl/user-guide/docs/troubleshooting/gpu_troubleshooting.html), including PCIe placement, matters even when IP routes look identical.

A hardware trial could map GPU and NIC affinity, run a fixed-size collective under competing storage load, then cut one path. Record completion times alongside switch queue occupancy, PFC pauses, ECN marks and adapter counters. Lab 09 emulates none of these hardware mechanisms. Its recovery time measures sampled IP delivery on this host. It says nothing about collective throughput, congestion response or whether a training job would finish.
