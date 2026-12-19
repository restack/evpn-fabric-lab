# Lab 08. Follow a Kubernetes Service into EVPN

A client at `203.0.113.2` asks for `172.30.80.10:8080`. Which worker receives the request, and which Pod answers?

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

Prepare the [core images](../../README.md#prepare-the-host) first. This lab also uses [kind](https://kind.sigs.k8s.io/) 0.32.0, kubectl, Helm 3 and the Cilium CLI 0.18.6. The [version file](../../versions.env) pins the Kubernetes node, the Cilium 1.20.6 chart and the BusyBox HTTP image. Allow access to the image registries and the Cilium Helm repository.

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

Run `make down` when you finish. It removes the run's kind nodes, control network and Containerlab topology. To select one of several runs, append `RUN_ID=<run-id>` to each command.
