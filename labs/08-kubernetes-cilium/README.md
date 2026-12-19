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
