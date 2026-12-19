# EVPN Fabric Lab

What happens to a packet when a leaf loses its active uplink? Start with a six-node Clos fabric on one Linux host. Compare the paths FRRouting (FRR) learns, the next hops Linux installs and the packets that actually cross the links.

| Start here | What to look for |
| --- | --- |
| [Lab 01 · L3 Clos](labs/01-l3-clos/README.md) | Four eBGP sessions give each leaf two equal-cost paths to the other leaf. Find the path a ping uses, cut it and watch the return to two paths. |
| [Lab 02 · Static VXLAN](labs/02-static-vxlan/README.md) | Follow one echo request from an access port into a tunnel. Remove the flood destination, change the VNI and reduce the fabric MTU in separate experiments. |
| [Lab 03 · EVPN bridging](labs/03-evpn-l2/README.md) | Watch a Type 3 route populate the flood list before the first ARP. Follow a Type 2 route from a MAC address to a MAC/IP binding, then measure which frames still cross the tunnel. |
| [Lab 04 · Symmetric IRB](labs/04-symmetric-irb/README.md) | Route between two subnets, follow an approved external prefix through a border leaf, then stretch one subnet and compare the packet headers. |
| [Lab 05 · Tenant isolation](labs/05-multi-tenancy/README.md) | Two tenants use identical IP addresses. Match the payload in both receivers' captures to identify who replied. Withdraw one tenant's route and watch the other keep forwarding. |
| [Lab 06 · Experimental multihoming](labs/06-evpn-multihoming/README.md) | Attach one LACP bond to two VTEPs. Follow Types 1 and 4, change the DF and capture each broadcast. The routers use a [lab build of FRR](images/frr-mh/README.md). |
| [Lab 07 · Failure and convergence](labs/07-failure-convergence/README.md) | Trace a MAC move, cut the active link and compare the first changed route with the first sustained reply. Repeat nine faults and optionally compare BFD with the BGP hold timer. |
| [Lab 08 · Kubernetes and Cilium](labs/08-kubernetes-cilium/README.md) | Move a Service backend, withdraw its VIP and compare the ingress leaf with the worker that answered. Requires kind, kubectl, Helm and the Cilium CLI. |
| [Lab 09 · AI data center networks](labs/09-ai-datacenter-fabric/README.md) | Cut the routed link between two simulated GPU hosts. Trace which probes stop and which API endpoints keep answering. |
| [Phase 0 · EVPN compatibility](labs/00-compatibility/README.md) | Run EVPN and Zebra over the same underlay. Follow a MAC address from the route reflectors to the Linux forwarding database and a VXLAN packet. |

Each lab starts independently. Lab 01 keeps the hosts idle. Labs 02 and 03 send traffic between the same hosts in VNI 10010. [Compare the captures](docs/concepts/vxlan.md) to see what changes when EVPN supplies the remote destinations. In Lab 03, withdraw one loopback to see [why an EVPN session can stay up when the tunnel fails](docs/concepts/underlay-overlay.md).

Lab 04 separates three experiments. The dotted links and two extra nodes belong only to case B. The customer edge router (`ce1`) offers two prefixes. Follow the [Type 5 route](docs/concepts/symmetric-irb.md) to find out which one a tenant can reach.

```mermaid
flowchart TB
    s1["spine1 · AS 65000"] --- l1["leaf1 · AS 65101"]
    s1 --- l2["leaf2 · AS 65102"]
    s2["spine2 · AS 65000"] --- l1
    s2 --- l2
    l1 --- a["hosta"]
    l2 --- b["hostb"]
    s1 -.- br["border1 · AS 65103"]
    s2 -.- br
    br -.- ce["ce1 · AS 65201"]
```

| Case | `LAB` | What crosses the fabric | `SCENARIO` |
| --- | --- | --- | --- |
| A | `04-symmetric-irb` | A to B on different subnets through L3VNI 50001 | `l3vni-unbind`, `l3rt-mismatch` |
| B | `04-irb-external` | A to `203.0.113.1` through border1, with a /32 return route on ce1 | `type5-withdraw` |
| C | `04-irb-stretched` | A to B in L2VNI 10010, with the same local gateway on both leaves | Use `make verify` to compare the two ARP replies |

Lab 05 adds host C to leaf1 and host D to leaf2. It leaves out the border and CE. A and C send from the same IP address. [Compare the two VRFs](docs/concepts/rd-rt-vrf.md#overlapping-address-spaces-need-distinct-identifiers) and follow the `aa` and `cc` ping patterns on both access ports.

| `LAB` | A to B (`aa`) | C to D (`cc`) | Experiment |
| --- | --- | --- | --- |
| `05-multi-tenancy` | L3VNI 50001 | L3VNI 50002 | Run `make fault SCENARIO=tenant-import-withdraw` to remove A's import on leaf1. |
| `05-multi-tenancy-stretched` | L2VNI 10010 | L2VNI 10110 | Run `make verify` to trace numbered broadcasts and compare anycast gateway MACs. |

Lab 07 combines both routed tenants with the filtered border on a fresh 12-node fabric. Hosts E and F use a separate stretched VLAN. [Follow F's move](labs/07-failure-convergence/README.md#move-f-from-leaf2-to-border1) and compare the route, bridge entry and captured path. The [measurement guide](docs/concepts/convergence.md) explains how to read the clocks.

[See the measured results](labs/07-failure-convergence/measurements.md). The final batch passed all 27 core trials and 10 silent-link trials. Across both batches, the median time to sustained replies after a silent link failure was 7.95 seconds with BGP alone and 1.12 seconds with BFD. The [per-attempt report](labs/07-failure-convergence/results.md) retains two earlier preparation timeouts.

## Prepare the host

Use a dedicated x86-64 Linux host or VM with Docker Engine, [Containerlab 0.78.0](https://containerlab.dev/install/), GNU Make, Python 3.11 or newer, `venv` and `pip`. The live labs run privileged containers. Use trusted code and an account with access to the local Docker daemon and permission to deploy with Containerlab. Preflight checks for root or [sudo-less Containerlab](https://containerlab.dev/install/) with the setuid binary and `clab_admins` membership.

The host kernel supplies network namespaces, veth pairs and IPv4 multipath routing. All labs except Lab 01 also use Linux bridges and VXLAN. EVPN needs bridge VLAN filtering and VXLAN VNI filtering. Labs 03, 04, 05, 07, 08 and 09 use 802.1Q VLAN interfaces. Labs 04, 05, 07, 08 and 09 need Linux VRF and L3 master device support. The stretched cases of Labs 04 and 05 require macvlan. Lab 07 uses Linux traffic control for the MTU and optional BFD experiments. See the [compatibility matrix](docs/compatibility.md) for tested versions and limitations.

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
make test-static
make preflight LAB=01-l3-clos
make build-images
```

Only the Python dependencies are needed for the static tests. The image build pulls the digest-pinned bases in [versions.env](versions.env). Run all commands from the repository root.

For Lab 06 or the full integration suite, use the command below. It builds both regular images and a [separate FRR image](images/frr-mh/README.md) for the five Lab 06 routers. The extra build downloads the pinned FRR and iproute2 sources and Alpine packages. Check the [host's bonding and traffic control requirements](docs/compatibility.md#experimental-multihoming) first.

```bash
make build-images LAB=06-evpn-multihoming
```

## Follow one path

```bash
export LAB=01-l3-clos
make render
make up
make verify
make fault SCENARIO=active-uplink-down
make collect
make down
```

`make render` previews the configuration under `build/$LAB/`. Each `make up` generates its own configuration from [the inventory](inventory/fabric.yaml) and prints the run ID. Subsequent commands select the only active run of that lab. When several runs exist, add `RUN_ID=<id>` to each command. Choose a fresh ID of 1 to 12 lowercase letters or digits to start a named run.

Look for two next hops before the cut, one during the outage and two after restoration. The active path can change between runs. In [one measured run](docs/compatibility.md#what-the-probes-saw), the active uplink cut lost one probe. A spine outage lost none until the links came back. See [Lab 01](labs/01-l3-clos/README.md) for the negative control with both uplinks down.

## Inspect a run

Each run keeps its configuration, versions, checks and packet evidence under `artifacts/<lab>/<run-id>/`. Start with `results.json`. If a check fails, run `make collect` while the nodes are up and examine the recorded commands. Run `make down` even after an error. Teardown keeps the evidence and can run again safely.

Containerlab nodes have no Docker management interface or default gateway through Docker. Containerlab may log an offload warning about the absent `eth0`. Check the numbered data interfaces if a probe fails.

Lab 08 adds a private kind network for Kubernetes control traffic. The runner uses a temporary kubeconfig. [Follow the Service packet](docs/concepts/kubernetes-integration.md) to see how the captures distinguish the worker's fabric, Pod and management interfaces.

## Test changes

- `make test-static` checks the inventory, deterministic rendering and parsers offline. The [GitHub Actions workflow](.github/workflows/static.yml) is configured to install the Python dependencies and run this target on pull requests and pushes to `main`.
- `make test-integration` uses the locally built images on a privileged host. It deploys the nine selections from Phase 0 through Lab 05 twice, exercises 17 fault cases and checks teardown and clean redeployment. A separate Lab 03 test adds a third leaf to observe its arrival and departure. The second Lab 04 case B deployment [temporarily admits both CE prefixes](docs/compatibility.md#what-does-the-second-ce-filter-stop) to test the export filter. The second routed Lab 05 deployment [imports a foreign route](tests/integration/tenant_import.py) and checks that verification catches it even when the original path wins. The tests retain their run artifacts.
- [Lab 06](labs/06-evpn-multihoming/README.md#repeat-the-trials) runs three times. Each round cuts and restores each LACP member, changes the designated forwarder and then checks split horizon on a fresh deployment. The default `native` mode uses the lab's patched Zebra. [Stock FRR on this host](labs/06-evpn-multihoming/README.md#compare-stock-frr) duplicated traffic.
- The same integration target runs all nine Lab 07 scenarios on each of three fresh deployments. `EFL_BFD=1 make test-integration` adds a fourth with five pairs of silent link failures. To run just Lab 07 and generate the offline report, [follow the repeat procedure](labs/07-failure-convergence/README.md#repeat-all-nine-scenarios).
- `EFL_KUBERNETES=1 make test-integration` includes [Lab 08's five experiments and clean redeployment](labs/08-kubernetes-cilium/README.md#replay-the-experiment). Its [offline replay](tests/unit/test_kube_recordings.py) runs in the static suite without a cluster.
- [Lab 09](labs/09-ai-datacenter-fabric/README.md#run-the-experiment) runs twice in the default integration suite. The [offline test](tests/unit/test_ai_recordings.py) checks the two HTTP responses, back-end loss and management traffic against ten captures.

Run the integration suite on a quiet host. The teardown test compares host veth interfaces before and after deployment. A concurrent Docker deployment can add interfaces and fail that check. The [combined results](docs/integration-results.md) show how to run both options together and compare Service recovery with back-end isolation.

[The BGP decision](docs/adr/0001-bgp-peering.md) explains the mixed-AS experiment and its FRR version dependency. [The VXLAN decision](docs/adr/0002-vxlan-device.md) explains the Linux device model. Lab 07 moves a single active attachment. [Lab 06](labs/06-evpn-multihoming/README.md) remains experimental. The measurements apply to this software lab. Performance on physical switches and hardware offload remain untested.
