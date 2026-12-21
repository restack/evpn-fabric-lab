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

The [FRR 10.7 manual](https://docs.frrouting.org/en/stable-10.7/bgp.html#clicmd-neighbor-PEER-local-as-AS-NUMBER-no-prepend-replace-as-dual-as) limits `local-as` to eBGP peers. Using the override to form an internal session relies on observed behavior in this build. [Recheck every FRR upgrade](#recheck-an-frr-upgrade).

## Recheck an FRR upgrade

This design has been tested only with FRR `10.7.1_git` in the pinned `evpn-fabric-lab/frr:10.7.1-1` image. In the [Phase 0 EVPN observation](../integration-results.md#mixed-as-evpn-recheck) on that image, `show bgp neighbors <peer> json` marked each EVPN session `nbrInternalLink: true` with no `nbrExternalLink` key. Route detail marked every received path `peer.type: "external"`. Both labels are observations, and no check reads them.

The checks read the routing results that the design depends on. Each check records its expected and observed values, or the error that stopped it. See [where each run keeps its files](../compatibility.md#find-the-raw-results).

| Check ID | Expected result |
| --- | --- |
| `overlay.evpn-sessions` | On all four routers, each EVPN peer is `Established` with `remoteAs` 65530 and `localAs` 65530. That covers both ends of the four sessions. |
| `overlay.type2-paths`, `overlay.type3-paths` | The receiving leaf has one path per reflector. Each path keeps the original VTEP next hop, the source leaf as originator, that reflector alone as cluster, local preference 175, the lab's RT and empty `aspath.segments`. |
| `irb.type5-paths` | In Lab 04 external, the border's Type 5 route carries the CE AS in `aspath.segments`. The empty AS path applies only to the Type 2 and Type 3 routes that a leaf originates. |
| `fault.bgp.overlay-down`, `fault.evpn.surviving-path`, `fault.fdb.unchanged` | In Phase 0 `overlay-peer-down`, one of leaf1's EVPN sessions is down. The path through the other reflector keeps the original VTEP, and the FDB does not change. |
| `fault.state.during`, `fault.path.unreachable`, `fault.state.after` | In Lab 03 `vtep-withdraw`, both EVPN sessions on leaf1 stay `Established`. Both spines keep leaf2's routes as invalid and stop reflecting them. After repair, the compared state matches the baseline again. |

Run the baseline pin and the candidate pin on the same disposable host, prepared as in [Prepare the host](../../README.md#prepare-the-host). For each pin, do the following.

1. Use a clean checkout. The candidate can be a separate checkout that changes `FRR_BASE` in [versions.env](../../versions.env) and gives `FRR_IMAGE` a new tag.
2. Record `git rev-parse HEAD`, `FRR_BASE` and `FRR_IMAGE`.
3. Run `make build-images`. Lab 06 has its own FRR build and is outside this check.
4. After a cold boot, load the veth module as described in [Repeat the checks](../integration-results.md#repeat-the-checks).
5. Run the two commands below.

```bash
EFL_INTEGRATION=1 .venv/bin/python -m pytest -q -s tests/integration/test_labs.py -k '00-compatibility or 03-evpn-l2 or 04-irb-stretched or 04-irb-external'
EFL_INTEGRATION=1 .venv/bin/python -m pytest -q -s tests/integration/test_imet_join.py
```

Each deployment keeps its files in `artifacts/<lab>/<run-id>/`. The image IDs it used are in `preflight.json`, under `preflight.image.FRR_IMAGE` and `preflight.image.HOST_IMAGE`. The second command adds a third leaf and checks `overlay.type3-paths` on all three leaves. It records each phase in `join.json`.

If a check fails, compare its observed values with the baseline run. A changed `localAs`, AS path, originator, cluster list, local preference or next hop is a reason to inspect both ends of the session. It does not prove the cause. The integration items tear down their topologies, so read the neighbors in the [Phase 0 walkthrough](../../labs/00-compatibility/README.md#start-with-a-clean-overlay) after `make up`.

```bash
docker exec "$leaf2" vtysh -c 'show bgp neighbors 10.255.0.1 json'
docker exec "clab-efl-p0-$RUN_ID-spine1" vtysh -c 'show bgp neighbors 10.255.0.12 json'
```

## Alternatives

A second BGP instance with a different AS would require a different VRF. Sharing the existing eBGP sessions for EVPN would require separate import and export policies and a different withdrawal test. That fallback remains untested. [Lab 01](../../labs/01-l3-clos/README.md) has no dependency on either overlay design.
