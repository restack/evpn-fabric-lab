# Captured parser inputs

[The compatibility matrix](../../docs/compatibility.md) describes the host and images. Both JSON files map commands to parsed stdout. [The replay tests](../unit/test_recordings.py) compare the captured responses with a new render of the corresponding lab.

- `leaf1-ecmp.json` comes from Lab 01 on leaf1. FRR and Linux describe the route to `10.254.0.12/32`. The kernel resolves group 20 through objects 15 and 16. The IDs can change between deployments.
- `leaf2-evpn.json` comes from Phase 0 on leaf2 after both hosts sent traffic. The EVPN tables retain leaf1's RD only. The FDB excerpt retains the two host MACs and the all-zero flood entry. The nested path arrays and field values come from FRR and iproute2.
- `phase0.pcap` contains the first four UDP/4789 packets captured on leaf1's active uplink during a separate Phase 0 MTU check. The capture used a 256-byte snapshot length. It includes ARP and the headers of one ICMP request and its reply.
- `static-access.pcap` and `static-uplink.pcap` show a single Lab 02 echo request entering leaf1 on `eth3` and leaving on `eth1`. Both retain the first 256 bytes. The request has identifier 9881 and sequence 1. The IP lengths are 1500 before encapsulation and 1550 after it. Both IP headers have DF set.
- `static-mtu.pcap` comes from the Lab 02 `mtu-too-small` fault at revision `435763c`. It contains frames 1 and 2 from `wire-leaf1-eth3.pcap` in run `l2011001`, selected with `editcap -F pcap -r`. The first 256 bytes of each frame show request 27 and the ICMP error that quotes it.

To reproduce the packet sample on a fresh Phase 0 run, start a capture on each leaf1 uplink before the first host ping. On leaf1, use `tcpdump -i eth1 -s 256 -w - udp port 4789` for the first uplink and `eth2` for the second. Save stdout to separate files. From host A, run `ping -I 192.168.10.11 -M do -s 1472 -c 3 192.168.10.12`. Inspect both files before selecting frames. The forward and return paths may differ.

For Lab 02, run `make verify LAB=02-static-vxlan` with the lab up. Look under `verify/<timestamp>/leaf1/static.vxlan-capture/` in that run's artifacts. The verifier sends `ping -n -c 5 -i 0.2 -w 3 -M do -s 1472 -I 192.168.10.11 192.168.10.12`. Match the first request across the access port and both uplinks by address, ICMP identifier and sequence. The uplink and identifier can change. These files contain packet 3 from `eth3.pcap` and packet 4 from `eth1.pcap`, selected with `editcap -F pcap -r`.
