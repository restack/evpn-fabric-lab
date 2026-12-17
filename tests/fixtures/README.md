# Captured parser inputs

[The compatibility matrix](../../docs/compatibility.md) describes the host and images. Both JSON files map commands to parsed stdout. [The replay tests](../unit/test_recordings.py) compare the captured responses with a new render of the corresponding lab.

- `leaf1-ecmp.json` comes from Lab 01 on leaf1. FRR and Linux describe the route to `10.254.0.12/32`. The kernel resolves group 20 through objects 15 and 16. The IDs can change between deployments.
- `leaf2-evpn.json` comes from Phase 0 on leaf2 after both hosts sent traffic. The EVPN tables retain leaf1's RD only. The FDB excerpt retains the two host MACs and the all-zero flood entry. The nested path arrays and field values come from FRR and iproute2.
- `phase0.pcap` contains the first four UDP/4789 packets captured on leaf1's active uplink during a separate Phase 0 MTU check. The capture used a 256-byte snapshot length. It includes ARP and the headers of one ICMP request and its reply.

To reproduce the packet sample on a fresh Phase 0 run, start a capture on each leaf1 uplink before the first host ping. On leaf1, use `tcpdump -i eth1 -s 256 -w - udp port 4789` for the first uplink and `eth2` for the second. Save stdout to separate files. From host A, run `ping -I 192.168.10.11 -M do -s 1472 -c 3 192.168.10.12`. Inspect both files before selecting frames. The forward and return paths may differ.
