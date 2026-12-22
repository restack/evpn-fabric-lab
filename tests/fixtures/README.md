# Captured parser inputs

[The compatibility matrix](../../docs/compatibility.md) describes the host and images. `leaf1-ecmp.json` and `leaf2-evpn.json` map commands to parsed stdout. [The replay tests](../unit/test_recordings.py) compare the captured responses with a new render of the corresponding lab. [The Lab 03 replay tests](../unit/test_l2_recordings.py) do the same for the `l2-*` files.

- `leaf1-ecmp.json` comes from Lab 01 on leaf1. FRR and Linux describe the route to `10.254.0.12/32`. The kernel resolves group 20 through objects 15 and 16. The IDs can change between deployments.
- `leaf2-evpn.json` comes from Phase 0 on leaf2 after both hosts sent traffic. The EVPN tables retain leaf1's RD only. The FDB excerpt retains the two host MACs and the all-zero flood entry. The nested path arrays and field values come from FRR and iproute2.
- `phase0.pcap` contains the first four UDP/4789 packets captured on leaf1's active uplink during a separate Phase 0 MTU check. The capture used a 256-byte snapshot length. It includes ARP and the headers of one ICMP request and its reply.
- `static-access.pcap` and `static-uplink.pcap` show a single Lab 02 echo request entering leaf1 on `eth3` and leaving on `eth1`. Both retain the first 256 bytes. The request has identifier 9881 and sequence 1. The IP lengths are 1500 before encapsulation and 1550 after it. Both IP headers have DF set.
- `static-mtu.pcap` comes from the Lab 02 `mtu-too-small` fault at revision `435763c`. It contains frames 1 and 2 from `wire-leaf1-eth3.pcap` in run `l2011001`, selected with `editcap -F pcap -r`. The first 256 bytes of each frame show request 27 and the ICMP error that quotes it.

To reproduce the packet sample on a fresh Phase 0 run, start a capture on each leaf1 uplink before the first host ping. On leaf1, use `tcpdump -i eth1 -s 256 -w - udp port 4789` for the first uplink and `eth2` for the second. Save stdout to separate files. From host A, run `ping -I 192.168.10.11 -M do -s 1472 -c 3 192.168.10.12`. Inspect both files before selecting frames. The forward and return paths may differ.

For Lab 02, run `make verify LAB=02-static-vxlan` with the lab up. Look under `verify/<timestamp>/leaf1/static.vxlan-capture/` in that run's artifacts. The verifier sends `ping -n -c 5 -i 0.2 -w 3 -M do -s 1472 -I 192.168.10.11 192.168.10.12`. Match the first request across the access port and both uplinks by address, ICMP identifier and sequence. The uplink and identifier can change. These files contain packet 3 from `eth3.pcap` and packet 4 from `eth1.pcap`, selected with `editcap -F pcap -r`.

## Lab 03 first exchange and EVPN routes

The `l2-*` files come from the baseline `verify` of Lab 03 run `e3031627` on 2026-12-18. All 84 checks in verify session `20261218T031631007616Z` passed. The 12 rendered inputs of the run match a render with run ID `e3031627` at `618f2fd` and at `8cc4dcd` byte for byte. The verifier was an uncommitted draft with the capture code of `a56ef85`. Its recorded `arp.first-exchange` expectation equals the one that `verify_arp._expected` builds at `8cc4dcd`.

- `l2-access.pcap` holds frames 1 to 4 of `leaf1/arp.first-exchange/eth3.pcap`. Frame 1 is hosta's ARP request for 192.168.10.12 to `ff:ff:ff:ff:ff:ff`. Frame 2 is hostb's reply from `02:00:00:00:10:12`. Frames 3 and 4 are echo request 62349 sequence 1 and its reply. Both IP lengths are 1500. DF is set on the request and clear on the reply. Before the echo, hosta had no neighbor entry for 192.168.10.12, so the verifier flushed nothing.
- `l2-uplink.pcap` holds frames 1 to 4 of `leaf1/arp.first-exchange/eth1.pcap`. The same four frames cross leaf1's uplink in VXLAN VNI 10010 to UDP port 4789. The ARP request and the echo request go from 10.254.0.11 to 10.254.0.12, and the replies go back. The outer IP length is 78 for ARP and 1550 for ICMP. Every outer header has DF clear.
- `l2-leaf2-evpn.json` maps a check ID to a command and to leaf2's parsed reply during that check. Each reply keeps route distinguisher `10.255.0.11:10010` only, with its route objects unchanged.
	- `overlay.type3-paths` holds leaf1's Type 3 route `[3]:[0]:[32]:[10.254.0.11]` from before tenant traffic. Its PMSI tunnel is ingress replication with label 10010.
	- `overlay.type2-paths` holds the MAC-only Type 2 route `[2]:[0]:[48]:[02:00:00:00:10:11]` that leaf1 sent after the first exchange.
	- `svi.macip-paths` adds the MAC/IP route `[2]:[0]:[48]:[02:00:00:00:10:11]:[32]:[192.168.10.11]` from while the temporary SVIs were up.
	- `svi.macip-withdrawn` comes from after the SVI rollback. It holds the MAC-only route only. Its paths match `overlay.type2-paths` except for `lastUpdateStr`.

Each route has two paths, one from each reflector, 10.255.0.1 and 10.255.0.2. Each path names originator 10.255.0.11, the cluster list of its reflector, extended communities `RT:65530:10010 ET:8` and local preference 175. Each next hop is 10.254.0.11 with `accessible: true`.

The verifier sent `ping -n -c 5 -i 0.2 -w 3 -M do -s 1472 -I 192.168.10.11 192.168.10.12` on hosta. On leaf1, it ran `tcpdump -nn -U --immediate-mode -s 256 -w -` for 6 seconds on each port. The `eth3` filter was `arp or icmp`. The `eth1` and `eth2` filter was `ip and host 10.254.0.11 and host 10.254.0.12`. `eth3` and `eth1` captured 14 frames each, and `eth2` captured none. Frames 5 to 14 hold echo sequences 2 to 5 and a later ARP exchange that hostb started.

Compare `l2-uplink.pcap` with `static-uplink.pcap` from Lab 02. Both echo requests are 1500 bytes with DF set inside and 1550 bytes outside. Lab 02 creates its static device with `df set`, so the outer DF is set. Lab 03 creates `vx0` without a `df` option, and the outer DF is clear.

The [current verifier](../../scripts/verify_arp.py) captures the first exchange for four seconds. This keeps the five echoes inside the window and leaves out [B's later unicast ARP](../../docs/compatibility.md#why-does-lab-03-capture-four-seconds). The sample below uses the original six-second recordings.

To extract the three files, run these commands in the directory that contains `verify/`.

```sh
V=verify/20261218T031631007616Z
editcap -F pcap -r $V/leaf1/arp.first-exchange/eth3.pcap l2-access.pcap 1-4
editcap -F pcap -r $V/leaf1/arp.first-exchange/eth1.pcap l2-uplink.pcap 1-4
T="show-bgp-l2vpn-evpn-route-detail-type"
jq -n --arg t3 "vtysh -c 'show bgp l2vpn evpn route detail type 3 json'" \
	--arg t2 "vtysh -c 'show bgp l2vpn evpn route detail type 2 json'" \
	--slurpfile type3 $V/leaf2/overlay.type3-paths/$T-3-json.json \
	--slurpfile type2 $V/leaf2/overlay.type2-paths/$T-2-json.json \
	--slurpfile macip $V/leaf2/svi.macip-paths/$T-2-json.json \
	--slurpfile withdrawn $V/leaf2/svi.macip-withdrawn/$T-2-json.json \
	'def leaf1: {"10.255.0.11:10010": .[0]["10.255.0.11:10010"]};
	{"overlay.type3-paths": {($t3): ($type3 | leaf1)}, "overlay.type2-paths": {($t2): ($type2 | leaf1)},
	"svi.macip-paths": {($t2): ($macip | leaf1)}, "svi.macip-withdrawn": {($t2): ($withdrawn | leaf1)}}' > l2-leaf2-evpn.json
```

On a new run, the echo identifier and the uplink can change. Read `leaf1/arp.first-exchange/decoded.json` and pick the uplink that carried the exchange.

## Lab 04 wire captures

`irb-wire.json` maps a pilot capture to its taps, named `<node> <iface>`, and each tap to its frames in capture order as hex. Each frame is the shortest prefix of the captured frame that `decode_access` or `decode_wire` with `with_ttl=True` decodes to the same fields as the whole frame. That keeps 42 bytes for ARP and access echoes, 34 for ICMP unreachable messages and 92 for VXLAN frames. The leaf `eth1` and `eth2` taps are uplinks and decode with `decode_wire`. The other taps decode with `decode_access`.

The pilot ran on 2026-12-18 at `8e1badd` on temporary topologies named `efl-e3-irbtrial<N>` that reused the Lab 03 lifecycle. Use only their device evidence. Their manifests differ from the Lab 04 manifests. Each tap ran `scripts.verify_capture.Capture` for 9 seconds with a 256-byte snapshot. The taps started one at a time before any probe. Access and handoff taps used the filter `arp or icmp`. Uplink taps used `ip and (udp port 4789 or (ip[6:2] & 0x3fff != 0))`. Every tap captured and received every frame it wrote and dropped none. Unless a capture says otherwise, each ping was `ping -I <source> -n -M do -s 1472 -i 0.15 -c 3 -w 2 <destination>`.

- `a` comes from `irbtrial3`, routed case A. hosta pinged 192.168.20.12 with echo 4237, and 3 of 3 replies arrived. leaf1 `eth3` holds 8 frames, leaf1 `eth1` 6, leaf1 `eth2` none and leaf2 `eth3` 8. The last two frames on each `eth3` are the leaf refreshing its ARP entry for its local host.
- `b4` comes from `irbtrial6`, external case B with the handoff MACs `02:00:00:00:04:04` on border1 and `02:00:00:00:04:05` on ce1. Its pings used `-W 1` in place of `-w 2`. hosta pinged 192.168.20.12 with echo 11455 (3 of 3), 203.0.113.1 with echo 11456 (3 of 3) and 198.51.100.1 with echo 11457 (0 of 3, with 2 host unreachable errors from 192.168.10.1). leaf1 `eth3` holds 17 frames, leaf1 `eth1` 12, leaf1 `eth2` none, leaf2 `eth3` 8, border1 `eth3` 6 and ce1 `eth1` 6. The pilot also captured border1 `eth1` (6 frames) and `eth2` (none), which no verifier window taps.
- `c5` comes from `irbtrial4`, the second capture of stretched case C on that deployment. hosta and then hostb ran `ip neigh flush to 192.168.10.1 dev eth1` and pinged 192.168.10.1 with echoes 44372 and 18482. Then hosta pinged 192.168.10.12 with echo 44373. Every ping got 3 of 3. Each leaf `eth3` holds 14 frames, each leaf `eth1` 6 and each leaf `eth2` none.
- `c-no-suppress` comes from `irbtrial5`, case C with `neigh_suppress` off on `vx0` and `eth3` of both leaves. It ran the `c5` probes with echoes 35221, 15220 and 35222, and every ping got 3 of 3. Each leaf `eth3` holds 23 frames, each leaf `eth1` none and each leaf `eth2` 14. Each host's ARP request for 192.168.10.1 crosses VXLAN, and both leaves answer it.
- `c-no-ignore` comes from `irbtrial5` after suppression was restored, with `net.ipv4.conf.vlan10.arp_ignore=0` on leaf2 only. It ran the `c5` probes with echoes 35223, 15221 and 35224, and every ping got 3 of 3. leaf1 `eth3` holds 14 frames, leaf2 `eth3` 15, each leaf `eth1` none and each leaf `eth2` 6. leaf2 answers hostb's ARP request from both `02:00:00:00:00:0a` and `02:00:00:00:04:02`.

[The replay tests](../unit/test_verify_irb_wire.py) split a capture into the windows the verifier opens. `c5` and `c-no-suppress` give the host window without the frames that involve 192.168.10.1. `b4` gives the host window and the external window by destination. The tests add one synthetic VTEP echo to each uplink that the verifier pins, because the pilot sent none. `c5`, `c-no-suppress` and `c-no-ignore` give the gateway window without the echoes between the hosts.

To rebuild the file from the pilot's `<capture>/wire/<node>-<iface>.pcap` files, read each with `scripts.verify_capture.frames`, check that `capture_frames_and_status` reports the capture complete and keep, for each frame, the first `n` bytes where `n` is the smallest length whose decode equals the decode of the whole frame.

## Lab 04 VRF state and packet paths

[The VRF tests](../unit/test_verify_vrf.py) replay `irb-leaf1.json` from case A of the pilot, `irbtrial3`. Each key is a command run on leaf1 after both hosts contacted their gateways. The link rows keep device identity, MTU, bridge settings and VRF membership. The address rows keep the two VLAN interfaces. The tests supply the forwarding sysctls and the failed route lookup separately.

The [packet and route tests](../unit/test_irb_recordings.py) use the first verification of these Lab 04 development runs on 2026-12-18. They ran with the renderer and verifier under development on top of `1771934`. A fresh render at `56688ca` reproduces all three input hashes.

| Case | Run | Verification directory | Sample |
| --- | --- | --- | --- |
| A · routed | `i4a1007357d` | `20261218T100739753855Z` | Echo 2956, sequence 1, at three hops |
| B · external | `i4b100619dd` | `20261218T100623102207Z` | Leaf1's complete Type 2 and Type 5 replies |
| C · stretched | `i4c100800be` | `20261218T100804475283Z` | Echo 3884, sequence 1, on the uplink |

Each pcap holds the first 256 bytes of one frame. Compare their headers with `tcpdump -ennvv -r` followed by a filename. The routed request's TTL falls from 64 to 63 in VNI 50001 and to 62 on egress. The stretched request retains TTL 64 and the host MACs in VNI 10010. All source taps reported equal captured and received counts with zero drops.

`irb-routes.json` maps each `vtysh` command to its parsed output. Look for B's two labels `10020/50001` under RD `10.255.0.12:10020` and the approved /24 under `10.255.0.13:50001`. The file retains empty RDs, local routes and path counts. [The CE tests](../unit/test_verify_ce.py) cover what the border accepted and advertised.

Run each group in its own run directory to extract these samples.

```sh
# A, run i4a1007357d
V=verify/20261218T100739753855Z
editcap -F pcap -r $V/leaf1/irb.wire.hosts/eth3.pcap irb-access.pcap 1
editcap -F pcap -r $V/leaf1/irb.wire.hosts/eth1.pcap irb-routed.pcap 1
editcap -F pcap -r $V/leaf2/irb.wire.hosts/eth3.pcap irb-egress.pcap 1
# C, run i4c100800be
editcap -F pcap -r verify/20261218T100804475283Z/leaf1/irb.wire.hosts/eth2.pcap irb-stretched.pcap 2
# B, run i4b100619dd
V=verify/20261218T100623102207Z
T=show-bgp-l2vpn-evpn-route-detail-type
jq -n --arg t2 "vtysh -c 'show bgp l2vpn evpn route detail type 2 json'" \
	--arg t5 "vtysh -c 'show bgp l2vpn evpn route detail type 5 json'" \
	--slurpfile type2 $V/leaf1/irb.type2-macip/$T-2-json.json \
	--slurpfile type5 $V/leaf1/irb.type5-paths/$T-5-json.json \
	'{($t2): $type2[0], ($t5): $type5[0]}' > irb-routes.json
```

On a fresh deployment, check the decoded JSON beside each capture for the first echo request. The identifier, uplink and frame number can change.

## Lab 05 overlapping tenants

[The replay tests](../unit/test_tenant_recordings.py) use the first completed verification of each preview deployment. Both previews used the versions of `verify.py`, `verify_tenants.py`, `verify_tenants_links.py` and `verify_tenants_routes.py` in `adbc124` over the revisions below.

| Directory | Revision | Run | Verification | ICMP IDs for A and C |
| --- | --- | --- | --- | --- |
| `tenants/routed` | `2f7db17` | `t5r778c5a15` | `20261218T130044473930Z` | 30071 and 7692 |
| `tenants/stretched` | `363c68b` | `t5s3422c10c` | `20261218T130141913216Z` | 36049 and 56202, broadcasts 36050 and 56203 |

Each directory holds six original pcaps from one capture window. Follow requests 1–3 through `leaf1-eth1.pcap` to `leaf2-eth3.pcap` (A to B, aa) and `leaf2-eth4.pcap` (C to D, cc). Each payload retains the 16-byte ping timestamp and 40 pattern bytes. Routed requests cross VNIs 50001 and 50002 with inner TTL 63 and arrive with TTL 62. Stretched requests keep TTL 64 on VNIs 10010 and 10110. Broadcasts start at uplink frames 9 and 20.

`evidence.json` retains the recorded capture counters, timing and ping results. The tests render fresh manifests and flip one timestamp bit on D's decoded trace for a negative control. `tenants/foreign-import.json` holds the four leaf1 FRR replies from the routed policy experiment. Tenant A preferred its own route to `192.168.20.12/32` but also imported two paths from `10.255.0.12:10120`. Tenant B passed.

To extract the files from the repository root, set `R` and `S` to the routed and stretched run directories. Use runs with a successful first verification and the routed foreign-import experiment. Echo IDs and uplinks can change.

```sh
for case in routed stretched; do
    run=$R
    if [ "$case" = stretched ]; then run=$S; fi
    v=$(ls -d "$run"/verify/* | head -1)
    out=tests/fixtures/tenants/$case
    mkdir -p "$out"
    for leaf in leaf1 leaf2; do
        for file in "$v/$leaf/tenants.wire.isolation/"*.pcap; do
            cp "$file" "$out/$leaf-${file##*/}"
        done
    done
    jq '.[] | select(.id=="tenants.wire.isolation" and .passed)
        | .observed | {taps, stimuli, stimuli_s, timely}' "$v/checks.json" > "$out/evidence.json"
done
jq '.outputs' "$R/foreign-import/both.json" > tests/fixtures/tenants/foreign-import.json
```

## Lab 07 MAC move

[`convergence/move.tar.xz`](convergence/move.tar.xz) contains the complete injection directory from run `8e29574ce4fd` at `1c822d5`. The [walkthrough](../../labs/07-failure-convergence/README.md) reads the final poll in each phase and follows the echo packets on both attachments of host F. The [replay tests](../unit/test_convergence_recordings.py) check both streams against the pcaps and the state changes against the router replies.

To rebuild it with GNU tar, set `run` to the original run directory.

```bash
LC_ALL=C tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 --mode='u=rwX,go=rX' \
    -cJf tests/fixtures/convergence/move.tar.xz -C "${run:?set run to the original 8e29574ce4fd directory}" \
    faults/mac-move/20261218T165304Z-8wcqyc7n
```

## Lab 07 uplink cut

[`convergence/uplink.tar.xz`](convergence/uplink.tar.xz) preserves the complete injection directory from run `itfa04c5627c` at `0cdb5ee`. Both baseline verifications passed. The [replay test](../unit/test_convergence_recordings.py) checks the captures, clocks, ping logs, raw router replies, fault commands and restoration. [Trace request 24 and its missing reply](../../labs/07-failure-convergence/measurements.md#where-did-reply-24-stop).

To rebuild the archive with GNU tar, set `run` to the original run directory and start at the repository root.

```bash
LC_ALL=C tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 --mode='u=rwX,go=rX' \
    -cJf tests/fixtures/convergence/uplink.tar.xz -C "${run:?set run to the original itfa04c5627c directory}" \
    faults/active-uplink-down/20261218T153758Z-u06zqj6i
```

## Lab 07 spine repair

[`convergence/spine.tar.xz`](convergence/spine.tar.xz) contains the complete spine cut and repair from run `itbe7fb82242` at `0cdb5ee`. Both baseline verifications passed. The [recording test](../unit/test_convergence_recordings.py) replays the measurements and compares the datagram in the ICMP error with the preceding VXLAN packet byte for byte. See [the return path for reply 130](../../labs/07-failure-convergence/measurements.md#what-did-the-spine-lose-on-its-way-back).

To rebuild it with GNU tar, set `run` to the original run directory.

```bash
LC_ALL=C tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 --mode='u=rwX,go=rX' \
    -cJf tests/fixtures/convergence/spine.tar.xz -C "${run:?set run to the original itbe7fb82242 directory}" \
    faults/spine-down/20261218T154417Z-49mtga02
```

## Lab 07 measurement inputs

[`convergence/results.tar.xz`](convergence/results.tar.xz) holds eight unchanged `results.json` files. Four deployments came from `releaseA` at `0cdb5ee` and four from `releaseB` at `1c822d5`. The first batch includes two preparation timeouts. The [report test](../unit/test_convergence_report.py) reproduces the [published tables](../../labs/07-failure-convergence/results.md) byte for byte and checks the second batch separately. The inputs contain the verdicts and their measured values. Replaying a packet path also needs the corresponding captures.

To rebuild the archive, set `runs` to the directory containing the original `releaseA` and `releaseB` batches. Start at the repository root.

```bash
(
    set -euo pipefail
    copy=$(mktemp -d)
    trap 'rm -rf -- "$copy"' EXIT
    for batch in releaseA releaseB; do
        for run in "${runs:?set runs to the original batches}/$batch"/07-failure-convergence/it*; do
            target="$copy/$batch/${run##*/}"
            mkdir -p "$target"
            cp "$run/results.json" "$target/"
        done
    done
    LC_ALL=C XZ_OPT='-6 -T1' tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 --mode='u=rwX,go=rX' \
        -cJf tests/fixtures/convergence/results.tar.xz -C "$copy" releaseA releaseB
)
```

## Lab 07 silent link pair

[`convergence/silent.tar.xz`](convergence/silent.tar.xz) contains the first pair from run `it472830b368` at `1c822d5`. Each attempt includes both ping logs, 14 packet captures, raw state polls and the commands used to apply and reverse the cut. The [recording test](../unit/test_convergence_recordings.py) checks both drop counters and the first sustained reply. With BFD enabled, both routers reported a local detection timeout while carrier stayed up.

To rebuild both attempts from the original run directory, use GNU tar at the repository root.

```bash
LC_ALL=C XZ_OPT='-6 -T1' tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 --mode='u=rwX,go=rX' \
    -cJf tests/fixtures/convergence/silent.tar.xz -C "${run:?set run to the original it472830b368 directory}" \
    faults/bfd-link/20261218T180824Z-la14y0as \
    faults/silent-link/20261218T180634Z-00reh8q3
```

## Lab 07 reply on the wrong path

[`convergence/vni-repair.tar.xz`](convergence/vni-repair.tar.xz) preserves both ping logs, their timing records and all 14 captures from `ite866fd1827` at `a700868`. The [replay test](../unit/test_convergence_recordings.py) checks why the path verdict failed even though forwarding recovered within the time limit.

During repair, request 71 reached F on VNI 10210. Leaf2 sent the reply to `10.254.0.13`, the VTEP on border1. Check frame 101 on `leaf2-eth2` and frame 3 on both `border1-eth2` and `border1-eth4`. E received no reply. Sequence 72 returned through leaf1 and began a streak of 21 replies. All 92 control probes succeeded.

Rebuild the archive from the repository root with GNU tar.

```bash
attempt=artifacts/07-failure-convergence/ite866fd1827/faults/vni-mismatch/20261219T042533Z-pq19dhfg
LC_ALL=C XZ_OPT='-6 -T1' tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 --mode='a-s,u=rwX,go=rX' \
    -cJf tests/fixtures/convergence/vni-repair.tar.xz -C "$attempt" \
    wire probe.json probe.log control.json control.log
```

## Lab 07 convergence pilots

[The replay tests](../unit/test_convergence_recordings.py) render Lab 07 offline and replay both ping streams for nine core faults plus `silent-link` and `bfd-link`. Run them with `.venv/bin/python -B -m pytest -q -p no:cacheprovider tests/unit/test_convergence_recordings.py`.

`convergence/pilots.tar.xz` contains the wire captures and ping records from run `f7912eae57` at `e6cf1b41748ca283e479a0d0058875bfd3a73134`. Each scenario keeps all 14 Ethernet pcaps, both ping logs and both timing JSON files byte for byte. The archive omits host metadata, manifests and unrelated logs. The tests compare each sequence's reply count and arrival time with ping and check the access and tunnel paths. During `mtu-too-small`, the spine returns ICMP type 3 code 4 with MTU 1500 for a 1550-byte outer packet. The test changes one byte of the quote in a temporary copy to check that it no longer matches.

The pilot scripts differed from the integrated runner. Seven streams include a final send after the pilot's stop mark. The tests retain those sends and check packet paths and ping output only. These fixtures cannot establish a passing integrated session, detection times or restoration of router state.

The three loose JSON files come from a separate run `f7dc177700` at `a8301c3053c9da1742dded0b3469291f20806c55`. Leaf1's `show evpn mac vni 10210 json` shows hostf moving from leaf2 to border1 and back with remote sequences 0, 1 and 2. The test compares that ownership order with replies to echo sequences 1, 22 and 52 in the wire pilot. The two runs have independent clocks.

To repeat the extraction from the original local recordings on the capture host, run the following from the repository root. The temporary source directories are outside Git. Offline replay needs only the committed files.

```bash
D=/tmp/evpn-convergence.BSGAhnip
F="$PWD/tests/fixtures/convergence"
(
    cd "$D/smoke-observed" || exit 1
    LC_ALL=C tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 --mode=0644 \
        -cJf "$F/pilots.tar.xz" */wire/*.pcap */{probe,control}.{json,log}
)
for phase in old moved back; do
    cp "$D/observed/$phase/leaf1/show-evpn-mac-vni-10210-json.json" "$F/$phase.json"
done
```


## Lab 06 Ethernet segment

`multihoming/states.tar.xz` contains 148 raw replies from the assisted pilot
`mh26bd9960` at `615b0bd` on FRR 10.7.1 and Linux 7.0.0-44-generic. The four
directories are steady state, leaf1 eth3 down (`down1`), leaf2 eth3 down
(`down2`) and leaf1 DF preference 50 (`prefer2`). Each change started from
a restored fabric. The partner port numbers are real. Aggregator and
nexthop IDs can differ on a fresh deployment.

To collect equivalent files, select `linux-assist` and run the commands below in each leaf at each
settled phase of the [walkthrough](../../labs/06-evpn-multihoming/README.md).
Also run the last two on hosta and omit the bond read on leaf3. Store
stdout as `<phase>/<node>/<command>`, dropping the vtysh wrapper, changing
spaces to hyphens and slashes to underscores.

```sh
vtysh -c 'show bgp l2vpn evpn es detail json'
vtysh -c 'show bgp l2vpn evpn route detail json'
vtysh -c 'show evpn es json'
vtysh -c 'show evpn es detail json'
vtysh -c 'show evpn mac vni 10010 json'
vtysh -c 'show evpn vni 10010 json'
bridge -j -d fdb show
bridge -j -d link show
bridge -j vlan show
ip -j nexthop show
ip -j -d link show
cat /proc/net/bonding/bond0
```

The archive has SHA-256 `3f7c22e794c760260aff307693a668e4d9d03f32dcad6702c35973f305f08cf7`.
The tests read the replies directly from the archive in memory.


### Numbered frames in Lab 06

`multihoming/windows.tar.xz` holds all 104 original pcap and log files
from a second assisted deployment (`mhdd5f1682`, rendered at `8ebfd0e`,
captured with the UDP option from `602183e`). Each phase above has ten
captures, ten tcpdump logs and six ping logs. The archive SHA-256 is
`aff90c73fa6eb6ae3218fa5f18d3d28f729d49c8640b9b0f7dfd61aabcab33d2`.

After host learning, B sent three echoes with ID 1105, then one UDP
datagram from each port 46001 through 46040 to A port 45100. The ASCII
payload was `mh-unicast-` followed by the source port. Both hosts then
sent three broadcasts per ID. A used 1100 through 1103 and B used 1104.
Each access port, the host bond and the six leaf uplinks were captured
together. The test replays each complete window, including the empty
pcap files, and changes packet copies in memory. The UDP port has no
listener. The trace includes some ICMP port-unreachable messages.

```sh
python3 -m pytest -q tests/unit/test_mh_wire.py
tar -xOJf tests/fixtures/multihoming/windows.tar.xz steady/hosta-eth2.pcap |
  tcpdump -nn -r - 'udp dst port 45100'
```


### Multihoming trials

`multihoming/trials.tar.xz` contains 675 original files from the assisted
`mhda66c086` deployment at `ada8456`. It includes the precheck for
`member1-down` and the three fault directories for `member1-down`,
`member2-down` and `df-preference`. Each fault retains both continuous
flows and ten capture points on the lab interfaces. Only the archive
headers are normalized. From that run directory, the extraction used

```bash
tar --mtime=@0 --owner=0 --group=0 --numeric-owner --sort=name \
    -cJf /tmp/trials.tar.xz verify/20261218T214757419834Z faults
```

Run `python3 -m pytest -q tests/unit/test_lab06_evidence.py` from the
repository root to replay the recordings against a fresh render.

`multihoming/report.tar.xz` extends that same original run to all six
pre/post verifications, three injections, and the unchanged `run.json`,
`manifest.json` and `results.json`. Its 1,453 files let
`tests/unit/test_mh_report.py` exercise a complete strict report in CI.
File contents are byte-identical to the run; only archive headers are
normalized. It is development evidence at `ada8456`, not the final release
population. Recreate the same file set from that run directory with

```bash
tar --mtime=@0 --owner=0 --group=0 --numeric-owner --sort=name \
    -cJf /tmp/report.tar.xz manifest.json run.json results.json verify faults
```

The Python tar writer used for the committed archive can produce different
archive headers from GNU tar. Compare extracted files. To replay without
Docker, extract the archive to a directory and pass that directory to
`python3 -m scripts.mh_report --strict --repetitions 1`.


### Native Zebra forwarding

`multihoming/zebra-report.tar.xz` preserves the first single-source deployment `ita4a8eff1c0` on
the [Lab 06 Zebra build](../../images/frr-mh/README.md). The three patches
match `b48ba9d`. The leaf image ID starts with `9bad7c5fbd2a`. The
baseline and three pre/inject/post sequences passed 679 checks. Both timed
requests used leaf1. Use this recording to check the forwarding and replay
logic, including the older single-source timing contract.

The 1,648 files include the manifest, run state, results, preflight, image
metadata and all verification and fault evidence. Archive headers are
normalized. The host prefix of the topology path was removed from the run
and metadata files. The list of unrelated running labs was removed from
preflight. The capture files, commands and observations are unchanged.

```bash
run=$(mktemp -d)
tar -xJf tests/fixtures/multihoming/zebra-report.tar.xz -C "$run"
python3 -m scripts.mh_report --dataplane native --strict --repetitions 1 "$run"
```

### Two-source native trials

The [native walkthrough](../../labs/06-evpn-multihoming/README.md) uses
the first pair of deployments at `fb137d5`. All five routers ran the
local FRR image `ef8b6e1602b7`. Both archives include collection metadata,
the command index, five work queue dumps and the three leaves' Zebra
dataplane counters. They use the same path and preflight redactions as
the earlier single-source archive.

- `multihoming/zebra-dual.tar.xz` contains 1,638 files from `it2bb575c041`.
  The baseline must use both members for requests and replies. Each of
  the three faults has a fresh precheck, ten timed captures, probe logs,
  state polls and a postcheck. The replay checks the deployment identity,
  kernel, router settings and Zebra counters.
- `multihoming/zebra-peer.tar.xz` contains 336 files from the next
  clean deployment, `it226cc34880`. The four captures between two
  verifications show 16 frames at VXLAN ingress and seven deliveries to
  hosta. The [peer test](../unit/test_mh_peer.py) verifies the exact
  bytes, counts and capture statistics.

```bash
run=$(mktemp -d)
tar -xJf tests/fixtures/multihoming/zebra-dual.tar.xz -C "$run"
.venv/bin/python -m scripts.mh_report --dataplane native --strict --repetitions 1 "$run"
.venv/bin/python -m pytest -q tests/unit/test_mh_peer.py tests/unit/test_mh_report.py
```

### Broadcasts during a change

[The transition test](../unit/test_mh_transitions.py) reads
`multihoming/transitions.tar.xz` without privileges. It checks all ten
deployments behind the [broadcast comparison](../../labs/06-evpn-multihoming/measurements.md#broadcasts-during-a-change).

```bash
.venv/bin/python -m pytest -q tests/unit/test_mh_transitions.py
```

The archive groups fresh runs by queue configuration. `original` used
`f1d3ef6` and `events` used `d82fcc3`. Each directory contains the
deployment manifest and three changes in order, `member1-down`,
`member2-down` and `df-preference`. Each change retains four access
captures with their tcpdump logs, three ping logs, two leaf Netlink
notification logs and the timestamps around the change and its reversal.
The 430 files retain their original bytes. The archive omits the separate
uplink captures used to time Type 4 propagation.

For each change, hosta sent IDs 1100 and 1102 on the bond while hostb
sent 1104 on its access port. Each sender used
`ping -n -b -I "$device" -e "$id" -c 750 -W 1 -i 0.020 255.255.255.255`.
The collector started all three processes, waited two seconds, applied
[the fault action](../../scripts/mh_plan.py), waited 4.5 seconds and
applied its inverse. Capture continued until the senders finished.
The ping output reports no echo replies. Delivery is visible in the
destination captures.

Each leaf listened to the link and traffic-control groups of
`NETLINK_ROUTE`. Timestamps mark userspace receipt. A `flood` array
records the unknown-unicast, multicast and broadcast flags on the bond.
The test checks both changes in those flags when the DF moves. It
counts arrivals on each member and on the bond separately.

### Unassisted multihoming

`multihoming/native.tar.xz` preserves the second verification from
`mh5ece8274` at `c12d185`, with `dataplane: native` on stock FRR. Its FRR
control check passed. Linux kept flooding on the non-DF bond and lacked
the remote MAC binding to the FDB nexthop group. The three numbered
broadcasts from B each appeared twice on A's bond. Each of A's twelve
broadcasts appeared there twice as well, demonstrating reflection.

`native-zebra.log` is the original matching error line from leaf3's
`/tmp/frr.log`. It records the kernel's rejection of a dynamic FDB
entry using a nexthop group. The archive was built from the run root with

```bash
tar --mtime=@0 --owner=0 --group=0 --numeric-owner --sort=name \
    -cJf /tmp/native.tar.xz verify/20261218T214106608326Z
python3 -m pytest -q tests/unit/test_mh_native.py
```


`multihoming/proxy-route.json` is leaf1's unchanged EVPN detail from
the second cold deployment `it0a9fa82cb0` at `b193730`. The original
verification rejected the `ND:Proxy` community on leaf2's shared-segment
MAC route. The parser now accepts that attribute only on a Type 2 route
originated by one of the two attachment PEs. The original failed run is
retained with the release evidence.

## Kubernetes

`kubernetes/` records Lab 08 run `try02` on Cilium 1.20.6. The JSON files
show the two LoadBalancer Services, the ready EndpointSlice, BGP state and
the client response. The baseline pcaps follow one request from the CE
handoff to the worker on leaf1. The `remote/` sample uses Cluster policy.
Leaf1 received the request and forwarded it over `pod0` to the Pod on
leaf2. Both samples include only nonempty captures for that exchange.
The live test also checks the tcpdump counters for every empty capture.

Run `python3 -m pytest -q tests/unit/test_verify_kube.py` to replay them.

`kubernetes/experiments.tar.xz` contains `cluster.json`, the source path
and PodCIDR file digest from `run.json` and all five fault directories
from `ita86f7c3a1b`. The client
entered leaf2 and reached the Pod on leaf1 in the first Cluster stage.
Each Node list retains only the worker names, leaf labels, PodCIDRs and
internal addresses. The archive replaces the Docker container ID with
`worker-id` and the original artifacts directory with `/lab`. The replay
checks the recorded command path and hashes the local PodCIDR file.
Packet data, routing output and timings are unchanged. Run
`python3 -m pytest -q tests/unit/test_kube_recordings.py` for the replay
and the tests that corrupt individual evidence files.

## Lab 09 back-end outage

`ai/backend-link-down.tar.xz` contains the 68 files under
`faults/backend-link-down/` from run `ai6241524928`. It includes 36 probe
logs and ten captures. Both HTTP flows crossed leaf1 eth1 in this run.
The empty capture on eth2 has a listening banner and matching zero
counters. Management answered all nine probes. The back-end flow lost
probes 4 through 6 and recovered on probe 7.

Run `python3 -m pytest -q tests/unit/test_ai_recordings.py` to replay the
route snapshots, link transitions, probe results and packet timestamps.
The tests also change individual records to check that an inconsistent
capture or loss summary fails the replay.

## Lab 03 EVE VPCS attachment

The `eve/` files come from Lab 03 run `e71797915111` at `4cbbec5` with EVE-NG 7.4.0-2 Freemium on 2026-12-22. The recorded `manifest.json`, `topology.clab.yml` and both leaf `frr.conf` files match a fresh render with that run ID byte for byte. Each file is an unmodified copy. `eth4.pcap`, `eth1.pcap`, `eth2.pcap` and their `.log` counters come from `eve/attached/20261222T045340572577Z/leaf2/eve.vpcs-capture/`, which passed. `hosta-ping.txt` is the hosta ping output from the same check. `vpcs-tap.pcap` is the EVE host's capture on the VPCS tap `vun0010000001ff` with a 262144-byte snapshot. Its 27 frames are the VPCS duplicate-address and hosta ARP, five VPCS-first echoes with one identifier per sequence, a later hosta ARP refresh and the verifier's ten echoes with identifier 2750. These ten frames are byte-identical on the tap, on leaf2 `eth4` and inside VNI 10010 on leaf2 `eth1`. `eth2` carried none. The VPCS MAC was `00:50:79:66:68:01`. [The replay tests](../unit/test_eve_recordings.py) run `eve_verify`'s capture judge on these files.

The `eve/leaf3/` files come from the manual native trial on the same EVE VM, the `p3-reimport` phase of the 7-node `EVE_PROFILE=leaf3` plan from `4cbbec5`, applied by hand to native EVE `docker` nodes on 2026-12-22. That plan's files equal today's `eve_plan.plan("03-evpn-l2", "leaf3")` output byte for byte. They do not test the packaged restore or a Containerlab run. Each file is an unmodified copy of leaf1's `show bgp l2vpn evpn route detail json` and `bridge -j fdb show` with leaf3's `vx0` down, up and down again, `arping -b -s 192.168.10.11 -c 3 -w 4 -I eth1 192.168.10.12` on hosta while joined, and leaf3's 262144-byte captures of `udp port 4789 and src host 10.254.0.11 and dst host 10.254.0.14` on `eth1` and `eth2`. The outer MACs and leaf1's `eth3` address are the EVE-assigned `50:00:00:…` values. [The leaf3 replay](../unit/test_eve_leaf3_recordings.py) checks the 1, 2, 1 all-zero destinations, both reflected IMET paths with next hop 10.254.0.14, the unchanged two host MACs and the three VNI 10010 ARP broadcasts on `eth2`.

### Lab 04 external CE in EVE-NG

`eve/ce1/border1-eth3.pcap` and `eve/ce1/ce1-eth1.pcap` are the two full-length captures from the first `make eve-ce-check` of run `ce406f6aef` at `06f6aef` on 2026-12-22. The first tap ran in the Containerlab border container, the second in the EVE-NG Docker router. Both used `tcpdump -s 0` with `icmp and (host 203.0.113.1 or host 198.51.100.1)`. The ordinary verifier captures just the first 256 bytes on the border. These separate captures contain six matching Ethernet frames each, with standard ping data and no BGP or management traffic. See [the run record](../../docs/integration-results.md#lab-04-external-ce-in-eve-ng).
