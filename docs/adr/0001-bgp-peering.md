# 1. Keep the IPv4 and EVPN sessions separate

[Phase 0](../../labs/00-compatibility/README.md) asks whether withdrawing one source of EVPN routes leaves both IP paths usable. A separate session for each address family lets us shut down an EVPN neighbor and measure the result directly.

## Decision

Keep one `bgpd` in the default VRF on each router. IPv4 unicast runs over the four /31s using the router's own AS. The spines share AS 65000. The leaves use AS 65101 and 65102. Each leaf originates its router and VTEP loopbacks as /32s.

Phase 0 and Lab 03 add EVPN sessions between the router loopbacks. Each end sets `remote-as 65530` and `local-as 65530 no-prepend replace-as`. Each spine reflects routes between its leaf clients. The leaf sets local preference 175 on export so that preservation is distinguishable from the default of 100. The same policy applies to both paths.

```mermaid
flowchart LR
    a["leaf1 · originator 10.255.0.11"] --> rr1["spine1 · cluster 10.255.0.1"]
    a --> rr2["spine2 · cluster 10.255.0.2"]
    rr1 --> b["leaf2 · next hop 10.254.0.11"]
    rr2 --> b
```

## Evidence and limitation

FRR 10.7.1 reports an internal neighbor in `show bgp neighbors 10.255.0.1` and an external path in EVPN route detail. Check the originator ID, both cluster IDs, local preference, RT and original VTEP next hop. The leaf needs just one remote VTEP in its forwarding database even though it receives two advertisements.

In [Lab 03's VTEP withdrawal](../concepts/underlay-overlay.md), the router loopbacks stay reachable. The reflectors keep their EVPN sessions but lose reachability to leaf2's VTEP. They stop advertising its Type 2 and Type 3 routes to leaf1.

The [FRR 10.7 manual](https://docs.frrouting.org/en/stable-10.7/bgp.html#clicmd-neighbor-PEER-local-as-AS-NUMBER-no-prepend-replace-as-dual-as) limits `local-as` to eBGP peers. Using the override to form an internal session relies on observed behavior in this build. Retest [the compatibility checks](../compatibility.md) on every upgrade.

## Alternatives

A second BGP instance with a different AS would require a different VRF. Sharing the existing eBGP sessions for EVPN would require separate import and export policies and a different withdrawal test. That fallback remains untested. [Lab 01](../../labs/01-l3-clos/README.md) has no dependency on either overlay design.
