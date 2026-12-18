# 2. Map VLAN 10 to VNI 10010 on one VXLAN device

[Phase 0](../../labs/00-compatibility/README.md) tests whether FRR and the host kernel agree on how to reach a remote MAC. A ping alone could succeed through dynamic tunnel learning and hide a missing EVPN import.

## Decision

Use the [FRR single VXLAN device model](https://docs.frrouting.org/en/stable-10.7/evpn.html#single-vxlan-devices-svd) on each leaf. A VLAN-filtering bridge takes untagged frames from the access port into VLAN 10. The tunnel port maps that VLAN to VNI 10010. The device uses `external vnifilter` with an explicit VNI allowlist. Each VTEP uses its own 10.254.0.x loopback for the outer IPv4 source.

Leave access-port MAC learning enabled. Set `nolearning` on the VXLAN device and `learning off` on its bridge port. Zebra installs remote entries. Both EVPN labs start without an interface for VLAN 10. The leaves advertise MAC-only Type 2 routes for the hosts.

## How to distinguish the states

| Event on leaf1 | Evidence on leaf2 |
| --- | --- |
| VNI 10010 becomes active | A Type 3 route identifies 10.254.0.11. The all-zero flood entry points to that VTEP for head-end replication. |
| Host A sends a frame | A Type 2 route carries `02:00:00:00:10:11`. The Linux FDB has an externally learned entry for that MAC with destination `10.254.0.11`. |
| Host B replies | The outer packet travels to `10.254.0.11` over UDP 4789. The inner frame goes to host A in VNI 10010. |

The [observed run](../compatibility.md) ties those checks to one packet. The EVPN setup requires a kernel and `iproute2` with VNI filtering support.

## Why Lab 03 adds the SVI temporarily

A switched virtual interface (SVI) on VLAN 10 gives each leaf a local IP endpoint. Pinging it teaches the leaf its host's IP-to-MAC binding. [The learning experiment](../../scripts/verify_svi.py) disables forwarding on that interface before bringing it up. It verifies the binding on the remote leaf and compares fresh ARP exchanges with suppression off and on. The two hosts remain in one subnet.

The interface uses its own bridge's MAC while active. In an interruption test, the SVI changed MAC addresses on the next attempt. Each host still marked the previous address as reachable. Reusing the bridge MAC keeps the neighbor valid across attempts in that deployment. A separate creation marker and interface alias identify the temporary device during cleanup.

Removing the SVIs must withdraw the MAC/IP routes while both reflected MAC-only paths remain. The [fault scenarios](../../scripts/fault_evpn.py) use that L2 state so a cached answer on an SVI cannot hide a change in flooding.

Cleanup runs in reverse order. It checks ownership before deleting each temporary interface. If a check cannot read the device state, cleanup skips that deletion and reports failure. If the check can read the state but cannot save its log, cleanup still undoes the changes it owns and reports the write error in `svi.restore`.

## Static comparison

[Lab 02](../../labs/02-static-vxlan/README.md) uses one ordinary bridge and a fixed-VNI device for VNI 10010. The bootstrap script installs one permanent all-zero entry pointing to the other VTEP. With both forms of remote learning disabled, the entry also carries unknown unicast frames. Removing it breaks forwarding while the two VTEP addresses remain reachable. This comparison uses no EVPN sessions.
