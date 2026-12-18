# How can an EVPN session stay up when the tunnel fails?

In [Lab 03](../../labs/03-evpn-l2/README.md), leaf2 advertises two IPv4 loopbacks. Withdrawing just one of them leaves both EVPN sessions on leaf1 established. Host A still loses contact with B. Which address did leaf1 need to deliver the frame?

| Address on leaf2 | Where to find it | What uses it |
| --- | --- | --- |
| `10.255.0.12` | BGP router ID and EVPN peer on each spine | BGP messages between leaf2 and the route reflectors |
| `10.254.0.12` | Next hop of leaf2's Type 2 and Type 3 routes | Destination of the outer IP packet sent by leaf1 |

## The underlay carries both addresses

In this Clos fabric every leaf has a /31 link to each spine. [Lab 01](../../labs/01-l3-clos/README.md) runs eBGP over those links. Leaf1 learns two equal-cost paths to each remote loopback. Linux selects a next hop for each flow using equal-cost multipath routing (ECMP). The reply can use a different spine.

## Control plane

The [EVPN peers](../adr/0001-bgp-peering.md) use iBGP over the router loopbacks in AS 65530 on the tested FRR build. Both spines reflect B's MAC route to leaf1 with the same VXLAN tunnel endpoint (VTEP) as its next hop.

```mermaid
flowchart LR
    L2["leaf2 · 10.255.0.12"] --> S1["spine1 · RR"]
    L2 --> S2["spine2 · RR"]
    S1 --> L1["leaf1 · two paths for B"]
    S2 --> L1
```

## Data plane

Leaf1 looks up B's MAC in the forwarding database, encapsulates the frame and looks up `10.254.0.12` in the IP routing table. Each [VXLAN packet](vxlan.md) uses one of these two paths.

```mermaid
flowchart LR
    A["A"] --> L1["leaf1 · 10.254.0.11"]
    L1 -->|"eth1"| S1["10.0.0.0 · spine1"]
    L1 -->|"eth2"| S2["10.0.0.2 · spine2"]
    S1 --> L2["leaf2 · 10.254.0.12"]
    S2 --> L2
    L2 --> B["B"]
```

## Read the withdrawal

After `make fault LAB=03-evpn-l2 SCENARIO=vtep-withdraw`, use the same `RUN_ID` to inspect the saved snapshots. This works after teardown too. The example uses the default inventory.

```bash
python3 - "$RUN_ID" <<'PY'
import json
import sys
from pathlib import Path

root = Path("artifacts/03-evpn-l2") / sys.argv[1] / "faults/vtep-withdraw"
snapshots = sorted(root.glob("*/fault.state.during/observed.json"))
if not snapshots:
    sys.exit(f"No withdrawal snapshot found under {root}")
for path in snapshots:
    state = json.loads(path.read_text())
    print(path)
    print("Leaf1 EVPN peers", state["leaf1"]["sessions"])
    print("Leaf1 kernel routes", state["leaf1"]["routes"])
    for rr in ("spine1", "spine2"):
        for prefix, paths in state[rr]["evpn"]["10.255.0.12:10010"].items():
            print(rr, prefix, paths[0]["nexthop"], paths[0]["accessible"], paths[0]["valid"])
PY
```

In the observed withdrawal, both spines retained leaf2's routes with `accessible` and `valid` set to `false`. Leaf1 lost both remote advertisements and the kernel route to the VTEP. Both paths to `10.255.0.12` remained installed, and the router-ID control ping continued. Compare `rt-mismatch`, where leaf1 retains the remote advertisements in the global EVPN table but stops importing them into the VNI.

See [Lab 07 convergence](convergence.md) for the difference between losing one reflector and losing an active uplink.
