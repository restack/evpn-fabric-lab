# Lab 01 · Keep a VTEP loopback reachable

Which link carries a ping from `10.254.0.11` to `10.254.0.12`? How does that change if the link loses carrier?

Start here after [preparing the host](../../README.md#prepare-the-host). Lab 01 uses the VTEP addresses as ordinary loopbacks. It runs no EVPN sessions or VXLAN devices. The two attached hosts have no IPv4 address on their access links.

## Build the underlay

```bash
export LAB=01-l3-clos RUN_ID=l1$(date +%s)
make preflight
make render
make up
make verify
```

Keep the shell open for the following commands. All four eBGP sessions use /31 links. Both spines use AS 65000. Leaf1 uses AS 65101 and leaf2 uses AS 65102. The leaves export their own router and VTEP loopbacks. The [inventory](../../inventory/fabric.yaml) supplies the full list of accepted /32s.

| From | Destination | Via spine1 on eth1 | Via spine2 on eth2 | AS path |
| --- | --- | --- | --- | --- |
| leaf1 | `10.254.0.12/32` | `10.0.0.0` | `10.0.0.2` | `65000 65102` |
| leaf2 | `10.254.0.11/32` | `10.0.0.4` | `10.0.0.6` | `65000 65101` |

## Follow the route on leaf1

```bash
leaf1=clab-efl-l1-$RUN_ID-leaf1
docker exec "$leaf1" vtysh -c 'show bgp ipv4 unicast summary'
docker exec "$leaf1" vtysh -c 'show bgp ipv4 unicast 10.254.0.12/32'
docker exec "$leaf1" vtysh -c 'show ip route 10.254.0.12/32'
docker exec "$leaf1" ip route show 10.254.0.12/32
docker exec "$leaf1" ip nexthop show
docker exec "$leaf1" sysctl net.ipv4.fib_multipath_hash_policy
docker exec "$leaf1" ip route get 10.254.0.12 from 10.254.0.11
docker exec "$leaf1" ping -c 5 -I 10.254.0.11 10.254.0.12
```

The leaves use [`maximum-paths 2`](https://docs.frrouting.org/en/stable-10.7/bgp.html#clicmd-maximum-paths-1-128). Look for two valid BGP paths and two installed next hops in Zebra. Follow the kernel's `nhid` to its group and individual gateways. [A captured example](../../tests/fixtures/leaf1-ecmp.json) shows group 20 resolving to IDs 15 and 16. The IDs can change.

A single route lookup returns one next hop. Linux selected a path by source and destination address on the [tested host](../../docs/compatibility.md). The two directions hash independently. The fault test captures both uplinks to see the actual choice.

## Test each failure

```bash
make fault SCENARIO=active-uplink-down
make fault SCENARIO=both-uplinks-down
make fault SCENARIO=spine-down
make collect
make down
```

Every fault starts and ends with full verification. The probe is bound to leaf1's VTEP address. The runner changes links at their spine ends so the leaf observes carrier loss.

| Scenario | What to expect before repair |
| --- | --- |
| `active-uplink-down` | Captures identify the uplink carrying the numbered requests. Once it goes down, FRR and Linux retain the other next hop. Requests and replies cross the survivor. |
| `both-uplinks-down` | The route lookup fails and no packet toward the remote VTEP leaves through any leaf1 interface. A spine still reaches the same VTEP. |
| `spine-down` | Both fabric links of the active spine go down. Its routing process remains available for inspection. The other spine carries the traffic. |

Read `artifacts/$LAB/$RUN_ID/results.json` for the pre-check, injection and post-check of each attempt. Under `faults/<scenario>/<attempt>/`, compare the two uplink traces with `events.json`, `probe.log` and `probe.json`. See [how recovery is measured](../../docs/compatibility.md#how-recovery-is-measured).

The CLI reports probe loss twice. The first window starts when the runner cuts the link. The second starts when it brings the link back. In [one observed spine repair](../../docs/compatibility.md#why-check-both-sides-of-a-repair), the leaf resumed using the restored spine before that spine had the remote route. Look at `unanswered_seqs` in `fault.uplink.after-repair.json` and find those requests in the two captures. The stream can change ports during repair.

## Check both paths after repair

The continuous ping follows one hash-selected path at a time. After the repair trace, the runner also sends three VTEP requests through each leaf1 uplink. Compare the following files under `faults/<scenario>/<attempt>/`.

| File | Question |
| --- | --- |
| `fault.ecmp.restored.json` | Did Zebra and Linux reinstall both next hops? |
| `probe.json` | How long did the original flow take to recover? |
| `fault.forwarding.restored.json` | Did all three requests sent through each uplink have matching replies? |
| `fault.forwarding.restored-leaf1-any.txt` | Where did each tagged request leave and where did its reply arrive? |

On the default topology, look for `eth1 (3/3), eth2 (3/3)` in the CLI. Those counts use the **request** interface. A reply can return on either uplink. On the tested host an interface-bound `ping` can miss replies that come back on another device. The check pairs packets by address, ICMP length, identifier and sequence across both links. It leaves the original stream running throughout.

If the session count is low, check `deploy.log` and the two ends of each /31 first. An established peer with missing routes points to the prefix lists or a missing loopback. If Zebra has both next hops but Linux disagrees, compare `ip nexthop show` with the interfaces in the saved route. After `make down`, use the saved evidence or start a fresh run with a new ID.
