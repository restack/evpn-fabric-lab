# 2. Map VLAN 10 to VNI 10010 on one VXLAN device

[Phase 0](../../labs/00-compatibility/README.md) tests whether FRR and the host kernel agree on how to reach a remote MAC. A ping alone could succeed through dynamic tunnel learning and hide a missing EVPN import.

## Decision

Use the [FRR single VXLAN device model](https://docs.frrouting.org/en/stable-10.7/evpn.html#single-vxlan-devices-svd) on each leaf. A VLAN-filtering bridge takes untagged frames from the access port into VLAN 10. The tunnel port maps that VLAN to VNI 10010. The device uses `external vnifilter` with an explicit VNI allowlist. Each VTEP uses its own 10.254.0.x loopback for the outer IPv4 source.

Leave access-port MAC learning enabled. Set `nolearning` on the VXLAN device and `learning off` on its bridge port. Zebra installs remote entries. There is no routed interface for VLAN 10. The leaves advertise MAC-only Type 2 routes.

## How to distinguish the states

| Event on leaf1 | Evidence on leaf2 |
| --- | --- |
| VNI 10010 becomes active | A Type 3 route identifies 10.254.0.11. The all-zero flood entry points to that VTEP for head-end replication. |
| Host A sends a frame | A Type 2 route carries `02:00:00:00:10:11`. The Linux FDB has an externally learned entry for that MAC with destination `10.254.0.11`. |
| Host B replies | The outer packet travels to `10.254.0.11` over UDP 4789. The inner frame goes to host A in VNI 10010. |

The [observed run](../compatibility.md) ties those checks to one packet. The EVPN setup requires a kernel and `iproute2` with VNI filtering support.

## Static comparison

[Lab 02](../../labs/02-static-vxlan/README.md) uses one ordinary bridge and a fixed-VNI device for VNI 10010. The bootstrap script installs one permanent all-zero entry pointing to the other VTEP. With both forms of remote learning disabled, the entry also carries unknown unicast frames. Removing it breaks forwarding while the two VTEP addresses remain reachable. This comparison uses no EVPN sessions.
