# ![EVPN Fabric Lab](docs/images/route.svg)

**How does an EVPN route become a forwarded packet?** On one Linux machine, trace a route from FRRouting (FRR) to the Linux forwarding table and the wire. [Replay the three experiments](https://evpn.restack.tech/) in your browser or build the fabric with Containerlab.

Start with [one host behind leaf2](docs/integration-results.md#lab-03-eve-ng-hybrid-run). Leaf1 learned one new MAC-only Type 2 route through both spines. Linux installed the MAC on `vx0` with destination `10.254.0.12`. The [capture on leaf2](tests/fixtures/eve/eth1.pcap) shows five echo requests and five replies in VNI 10010. The flood list stayed the same.

[Start learning](#read-a-packet) · [Choose an EVE-NG lab](docs/eve-ng.md) · [Host setup](#prepare-the-host) · [All labs](#choose-a-lab) · [Results](docs/integration-results.md#ubuntu-vm-runs) · [v0.3.1 notes](docs/releases/v0.3.1.md)

## Read a packet

Start with [a capture from Lab 02](tests/fixtures/static-uplink.pcap). Run this from the repository root with `tcpdump`. You can leave Docker stopped.

```bash
tcpdump -nn -t -r \
  tests/fixtures/static-uplink.pcap
```

| Header | What to look for |
| --- | --- |
| Outer IP and UDP | The leaves use tunnel endpoints `10.254.0.11` → `10.254.0.12` and destination port `4789`. |
| VXLAN | VNI `10010` selects the bridged network. |
| Inner IP and ICMP | Host A sends an echo request from `192.168.10.11` to host B at `192.168.10.12`. |

[Compare the same endpoints in Lab 03](docs/concepts/vxlan.md#compare-the-same-echo-over-evpn). The VNI and tunnel endpoints stay the same. What changed in the forwarding table when Ethernet VPN (EVPN) took over?

Then change one input at a time. These recordings work without EVE-NG.

| Experiment | Result on leaf1 |
| --- | --- |
| [Add a host](labs/03-evpn-l2/eve-ng.md#replay-the-vpcs-capture-offline) | The MAC gained a Type 2 route and forwarding database (FDB) entries. Type 3 routes still led to one remote tunnel endpoint (VTEP). |
| [Add a VTEP](labs/03-evpn-l2/eve-native.md#replay-the-vtep-change-offline) | A Type 3 route for leaf3 took the flood list from one destination to two, then back to one on withdrawal. Both hosts kept their Type 2 routes. |
| [Advertise a prefix](labs/04-symmetric-irb/eve-ng.md#replay-the-handoff-offline) | Only `203.0.113.0/24` appeared as a Type 5 route. The filter on border1 kept `198.51.100.0/24` out of the tenant. |

## Prepare the host

Use a dedicated x86-64 Linux machine or VM for live work. The labs run privileged containers and inject faults. The [clean host guide](docs/clean-host.md) covers Docker Engine, Containerlab 0.78.0, permissions and kernel features. Check the [tested versions](docs/compatibility.md#tested-stack) before deploying.

For **offline replay**, start with Python 3.11 or newer, `venv` and `pip`. These tests read saved routing output and packet captures.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install \
  -r requirements.txt
.venv/bin/python -m pytest -q \
  tests/unit/test_recordings.py \
  tests/unit/test_l2_recordings.py \
  tests/unit/test_eve_recordings.py \
  tests/unit/test_eve_leaf3_recordings.py \
  tests/unit/test_eve_ce_recordings.py
```

For **live labs**, build the router and host images with GNU Make. The first build pulls the [pinned base images](versions.env). Lab 06 and the integration suite also need the [multihoming build](#test-changes).

```bash
make build-images
```

## Follow one path

Run this block in Bash. Lab 01 connects two leaves to two spines. The leaves ping each other's loopbacks while both hosts stay idle. The experiment finds the link carrying the ping, cuts it and restores it.

```bash
(
  set -e
  LAB=01-l3-clos
  RUN_ID="l1$(date +%s)"
  export LAB RUN_ID
  make preflight
  make render
  make up
  cleanup() {
    rc=$?
    make collect || rc=$?
    make down || rc=$?
    exit "$rc"
  }
  trap cleanup EXIT
  make verify
  make fault SCENARIO=active-uplink-down
)
```

Look for **two next hops → one → two**. The active link can differ between runs. [Inspect the route on leaf1](labs/01-l3-clos/README.md#follow-the-route-on-leaf1) to see why a single ping uses only one path.

In [one Lab 01 run](docs/clean-host.md#one-uplink-cut), leaf1 lost its [link to spine2](docs/images/fabric.svg). All 21 probes during the outage got replies through spine1. Twelve of 98 probes went unanswered during repair.

## Choose a lab

Each lab starts independently. Use `make help` for the exact `LAB` and `SCENARIO` names, including the three routing cases in Lab 04 and both tenant cases in Lab 05.

| Lab | Question to answer |
| --- | --- |
| [01 · L3 Clos](labs/01-l3-clos/README.md) | Which equal-cost path survives a cut? What happens if both uplinks fail? |
| [02 · Static VXLAN](labs/02-static-vxlan/README.md) | What breaks when the flood destination, tunnel ID or MTU changes? |
| [03 · EVPN bridging](labs/03-evpn-l2/README.md) | How do Type 3 and Type 2 routes change what crosses the tunnel? |
| [04 · Symmetric IRB](labs/04-symmetric-irb/README.md) | When does a frame cross a subnet boundary, and which external prefix reaches the tenant? |
| [05 · Tenant isolation](labs/05-multi-tenancy/README.md) | Two tenants use the same IP addresses. Which host actually replied? |
| [06 · Multihoming](labs/06-evpn-multihoming/README.md) | How do two switches share an LACP bond and deliver one broadcast? |
| [07 · Convergence](labs/07-failure-convergence/README.md) | After a MAC move or a link failure, when do replies resume and stay up? |
| [08 · Kubernetes](labs/08-kubernetes-cilium/README.md) | Which Cilium worker receives a Service request, and which Pod answers? |
| [09 · AI networks](labs/09-ai-datacenter-fabric/README.md) | Can a tenant API stay reachable while the simulated compute path fails? |
| [Phase 0 · Compatibility](labs/00-compatibility/README.md) | Can a reflected MAC route program Linux and forward a real frame? |

For the control plane, [trace EVPN route Types 1–5](docs/concepts/evpn-route-types.md) or [follow a prefix across VRFs](docs/concepts/rd-rt-vrf.md). For the data plane, follow [a routed packet](docs/concepts/symmetric-irb.md), [a Service request](docs/concepts/kubernetes-integration.md) or [a back-end probe](docs/concepts/ai-fabric.md).

## Inspect a run

`make render` previews the [inventory](inventory/fabric.yaml) under `build/$LAB/`. Each `make up` prints its run ID and creates a separate directory under `artifacts/<lab>/<run-id>/`. To select a specific run, pass `LAB` and `RUN_ID` to each command.

- Start with `results.json`. Each check records the expected value, the observation and a path to the evidence.
- Open `verify/` for routing tables and captures. Compare them with the [fault timeline](docs/compatibility.md#find-the-raw-results) under `faults/`.
- During a manual run, use `make collect` while the nodes are up, then `make down`. The Bash block above does both on exit after a successful deployment. Teardown keeps the evidence.

## Test changes

`make test-static` runs the offline suite with your local Python interpreter. [GitHub Actions](.github/workflows/static.yml) runs it on Python 3.11, 3.12 and 3.13. For the live suite, keep other Docker workloads idle. The teardown test compares host veth interfaces before and after each deployment.

```bash
make build-images \
  LAB=06-evpn-multihoming
make test-integration
```

The default suite includes Phase 0, Labs 01–07 and Lab 09. To add the [BFD comparison](labs/07-failure-convergence/measurements.md) and Lab 08, install the [Kubernetes tools](docs/clean-host.md#kubernetes-tools) and run the [full suite](docs/integration-results.md#repeat-the-checks).

```bash
EFL_BFD=1 EFL_KUBERNETES=1 \
  make test-integration
```

`make site` builds the [learning site](.site/README.md) from these guides with Node.js and checks every link, anchor and command block.

**Lab 06 is experimental.** It uses a [patched FRR build](images/frr-mh/README.md). Stock FRR duplicated traffic on the tested host. Read the [recovery measurements](labs/06-evpn-multihoming/measurements.md) before interpreting the results. These labs measure Linux software forwarding. Lab 09 simulates traffic between GPU hosts and does not measure RDMA or hardware throughput.

## License

[MIT](LICENSE) covers original project work. See the [third-party notices](THIRD_PARTY.md) for the Lab 06 patches and software used in the images.
