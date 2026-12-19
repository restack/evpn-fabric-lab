# Which leaf owns the Service route?

A client can get HTTP 200 from worker 2 even when its request enters the cluster at worker 1. [Lab 08](../../labs/08-kubernetes-cilium/README.md) shows where the two decisions happen.

## Start at the client

```mermaid
flowchart LR
    Client["203.0.113.2"] --- CE[ce1]
    CE --- Border["border1 · tenant-a"]
    Border --- S1[spine1]
    Border --- S2[spine2]
    S1 --- L1[leaf1]
    S2 --- L1
    S1 --- L2[leaf2]
    S2 --- L2
    L1 ---|efl0| W1[worker 1]
    L2 ---|efl0| W2[worker 2]
    W1 ---|pod0| W2
```

1. The client asks for `172.30.80.10:8080`. The CE has a /32 via border1. The border looks up the VIP in `tenant-a`.
2. The imported [EVPN Type 5 route](symmetric-irb.md) gives the border a remote VTEP and router MAC. The border sends a VXLAN packet in VNI 50001. A spine forwards the outer IP packet.
3. The leaf decapsulates it. Its VRF routes the original VIP packet to the local worker over an unnumbered bridge. Cilium selects a ready Service backend. The HTTP body identifies its node.
4. The leaf learned the client network `203.0.113.0/24` from border1 through EVPN. An explicit route on the worker points that network at the leaf's gateway on `efl0`. The reply returns to the CE through the border.

The worker can reach a different Pod subnet over `pod0`. The lab installs a route for the other worker's internal /32 there too. In the [recorded remote request](../../tests/fixtures/kubernetes/remote/), Cilium translated the source to the ingress worker's internal address. The reply to that address traversed `pod0`. Without the /32, the connected Docker subnet would point back to `eth0`. Check the actual interfaces in both directions.

## Work back from the route

| Question | Evidence |
| --- | --- |
| Who allocated the VIP? | [Cilium LB IPAM](https://docs.cilium.io/en/stable/network/lb-ipam/) assigns the address from a pool. Inspect the Service UID, status and the EndpointSlice owned by that UID. |
| Which worker offered it? | Compare [Cilium peer and advertised-route output](https://docs.cilium.io/en/stable/network/bgp-control-plane/bgp-control-plane-operation/) with the local FRR neighbor's received routes. Cilium speaks IPv4 unicast here. |
| Which offers crossed the fabric? | Check the accepted routes and `SERVICE-ONLY` export map on each leaf. The leaf originates Type 5. The spines reflect it. Each origin has its own route distinguisher. |
| Did border1 install and export it? | Compare the tenant VRF, Zebra and Linux nexthops with the border's advertisements to the CE. The CE needs just the approved /32. |
| Could another tenant or Docker have carried it? | The other VRF must lack the route. The same HTTP exchange must appear on the intended access and VXLAN links. Both management captures must be complete and empty for this traffic. |

The denied LoadBalancer address `172.30.80.11` makes a useful control. It has Cluster policy. Both workers offer it even when the approved Service has no ready endpoint. An empty accepted table alongside a nonempty received table demonstrates filtering on an established session. The separate PodCIDR experiment adds each worker's /24 to those rejected offers.

## Move one ready backend

Cilium applies [external traffic policy](https://docs.cilium.io/en/stable/network/bgp-control-plane/bgp-control-plane-configuration/) to the selected LoadBalancer addresses. With `Local`, only a node with a local ready endpoint advertises the VIP. Moving the backend changes the origin. At zero endpoints the CE loses the /32, even though Kubernetes retains the same VIP.

With `Cluster`, both selected workers advertise it throughout the move. On each leaf the local BGP path has weight 1. This keeps the local path ahead of the reflected path with local preference 175. The border can then install two paths. Unchanged UPDATE and session counters on **both** leaf peers rule out a withdrawal and reannouncement between the two observations.

A worker pause and an administrative neighbor shutdown produce similar final tables. Their timing can differ. The configured hold time is nine seconds and the keepalive interval is three seconds. Graceful restart is disabled on the Cilium peers. A paused worker stops generating keepalives. A session shutdown gives FRR an immediate local signal.

## Inspect the captured translation

Run from the repository root. These captures contain one request to a remote backend. Filter on the test stream's TCP port.

```bash
sample=tests/fixtures/kubernetes/remote
for tap in handoff leaf1-worker leaf1-pod leaf2-pod; do
    tcpdump -t -nn -S -r "$sample/$tap.pcap" 'tcp port 8080'
done
```

The client-facing pair uses `203.0.113.2` and the VIP. Both Pod-link captures use `172.25.0.4` and `10.240.2.145`. Compare the TCP sequence numbers for the GET and the response. A fresh cluster may assign different addresses. The verifier reads them from Kubernetes and matches the unique query string and the complete HTTP payload.
