# Choose an EVE-NG lab

Start with the change you want to see on leaf1. All three experiments have [saved routes or packet captures](../tests/fixtures/README.md#lab-03-eve-vpcs-attachment) you can inspect without a VM.

| Change | Where to run it |
| --- | --- |
| [Add a host](#add-a-host) | One EVE VPCS connects over an isolated link to leaf2 in the six-node Lab 03 fabric in Containerlab. |
| [Add a VTEP](#add-a-vtep) | Run all six or seven Lab 03 nodes inside EVE. No extra adapter is needed. |
| [Advertise a prefix](#advertise-a-prefix) | One EVE router, ce1, connects over an isolated link to border1 in the seven-node Lab 04 fabric in Containerlab. |

The trials used **EVE-NG 7.4.0-2 Freemium**. The two mixed setups used Containerlab 0.78.0 on a separate Ubuntu VM. Run one experiment at a time. For a dedicated link, connect EVE Cloud1 (`pnet1`) to an [isolated adapter and bridge](../labs/03-evpn-l2/eve-ng.md#prepare-the-containerlab-bridge-for-the-hybrid-lab). Keep management and production traffic off this segment.

## Add a host

**Lab 03 hybrid.** Attach the VPCS to an existing VTEP. Leaf1 learns one new MAC-only Type 2 route. Its VXLAN forwarding entry points at leaf2, which was already the only remote flood destination.

- [Connect the VPCS](../labs/03-evpn-l2/eve-ng.md#connect-the-vpcs-to-cloud1) in EVE and leave it stopped. It needs no topology download.
- [Start and verify the Lab 03 fabric](../labs/03-evpn-l2/eve-ng.md#add-a-mac-behind-leaf2) in Containerlab. Attach the link, start the VPCS and check the MAC from its console. To return to the baseline, stop the VPCS, run `make eve-detach`, then `make verify` for the same run.
- [Read the recorded attachment](integration-results.md#lab-03-eve-ng-hybrid-run) or [replay the VPCS capture](../labs/03-evpn-l2/eve-ng.md#replay-the-vpcs-capture-offline).

## Add a VTEP

**Lab 03 native.** Compare the six-node `base` fabric with the seven-node `leaf3` fabric. In the latter, bring up `vx0` on the hostless leaf3, then take it down. Leaf1’s flood list goes from one destination to two and back to one. The two host MACs stay put.

- [Open the native guide](../labs/03-evpn-l2/eve-native.md) for both topology ZIPs. Run `make eve-export` with the [matching profile](../labs/03-evpn-l2/eve-native.md#package-the-lab) to generate the setup TAR. The ZIP contains the wiring. The TAR contains the configuration, restore helper and host Dockerfile. Supply the [pinned images](../labs/03-evpn-l2/eve-native.md#move-the-images-to-eve) separately.
- [Restore a fresh import](../labs/03-evpn-l2/eve-native.md#apply-the-plan-to-each-node) with `restore.py` in `full` mode. After [restarting the same lab](../labs/03-evpn-l2/eve-native.md#stop-start-and-reimport), use `linux` mode. Always run the matching `--check` first. Check the routes and packets by hand.
- [Follow the join and leave](../labs/03-evpn-l2/eve-native.md#add-leaf3-and-move-vx0), [read the results](integration-results.md#lab-03-native-eve-runs) or [replay the VTEP change](../labs/03-evpn-l2/eve-native.md#replay-the-vtep-change-offline).

## Advertise a prefix

**Lab 04 external CE.** The customer edge router, ce1, sends two IPv4 prefixes to border1. Only `203.0.113.0/24` reaches leaf1 as a Type 5 route. Both reflected paths lead to the same VTEP.

- [Create ce1](../labs/04-symmetric-irb/eve-ng.md#prepare-the-segment-and-the-router) with the pinned FRR image. [Generate the six CE files](../labs/04-symmetric-irb/eve-ng.md#build-the-ce-files-and-start-the-fabric) with `make eve-ce-plan LAB=04-irb-external` and transfer them together. The Lab 03 ZIPs are specific to the native fabric.
- Use [`router.py` in `full` mode](../labs/04-symmetric-irb/eve-ng.md#start-ce1-and-apply-its-configuration) on a fresh node and [`linux` mode after a restart](../labs/04-symmetric-irb/eve-ng.md#stop-and-restart-ce1). Run `--check` before applying either mode. [Check the fabric first](../labs/04-symmetric-irb/eve-ng.md#check-both-sides-of-the-handoff) with `make eve-ce-check` so hosta contacts its gateway and ce1 learns the return route. Then use `router.py` in `verify` mode on EVE.
- [Read the CE trial](integration-results.md#lab-04-external-ce-in-eve-ng) or [compare both ends of the handoff](../labs/04-symmetric-irb/eve-ng.md#replay-the-handoff-offline).
