# Lab 03 on EVE-NG · Add a MAC, then add a VTEP

What changes in VNI 10010 when a new MAC appears behind leaf2, and what changes when a new VTEP joins?

This guide repeats two Lab 03 experiments with [EVE-NG](https://www.eve-ng.net/index.php/features-compare/) 7.4.0-2, the Freemium edition on the [official download page](https://www.eve-ng.net/index.php/download/). Section numbers refer to the [EVE-NG Professional Cookbook 7.4](https://www.eve-ng.net/wp-content/uploads/2026/06/EVE-PE-BOOK-7.4-2026.pdf). The features comparison limits Freemium to 7 running nodes per EVE instance, and VPCS nodes are unlimited. Finish the [Lab 03 walkthrough](README.md) first. One run of the first experiment passed with a real EVE-NG 7.4.0-2 Freemium VM. Its [record](../../docs/integration-results.md#lab-03-eve-ng-hybrid-run) lists what that run showed and what it did not. The second experiment has not run on EVE.

| Experiment | Where the fabric runs | What joins VNI 10010 | What must change | What must stay the same |
| --- | --- | --- | --- | --- |
| Add a MAC | Containerlab, outside EVE | One VPCS on EVE Cloud1, through a temporary leaf2 `eth4` | One MAC-only Type 2 route from leaf2, and one VXLAN destination for that MAC on leaf1 | Every Type 3 route and every flood list |
| Add a VTEP | Seven EVE Docker nodes from the `leaf3` plan | `vx0` on leaf3, which has no host | One Type 3 route from `10.254.0.14`, and one more flood destination on leaf1 and leaf2 | On leaf1, the Type 2 routes and FDB rows for hosta's and hostb's MACs. The all-zero flood rows do change. |

Only the first experiment has repository checks. `make eve-check` verifies it. The second experiment has no verifier, and `make verify` and `make fault` never run against EVE nodes. You read its state by hand.

## Connect EVE to the Containerlab machine

The first experiment needs one isolated layer 2 segment between the machine that runs Lab 03 and the EVE-NG VM. The segment carries only lab frames. This guide shows the layout that the repository's guest trials use, with two VMs on one hypervisor. A Containerlab host with a prepared isolated Linux bridge should work the same way, when the bridge's only port is the EVE VM's dedicated tap. The recorded EVE run used the two-VM layout, with a QEMU socket pair as the segment. The host-bridge layout has not been tried with EVE.

```mermaid
flowchart LR
    subgraph lin["Containerlab machine · Lab 03 run"]
        leaf2["leaf2 eth4 · br0 VLAN 10 untagged"] --- port["host port vRUN_ID"]
        port --- br["br-efl · no IP"]
        br --- nic["EVE_NIC · dedicated to this segment"]
    end
    subgraph eve["EVE-NG VM"]
        c1["Cloud1 · pnet1 · no IP"] --- vpcs["VPCS 192.168.10.31/24"]
        c0["Cloud0 · pnet0 · management"]
    end
    nic --- seg["isolated segment"]
    seg --- c1
```

| Part | Requirement |
| --- | --- |
| Segment | Created for this lab. It has no physical uplink, no DHCP server and no router. It must forward frames whose source MAC is not the adapter's own, because the VPCS and the lab hosts send them. |
| Containerlab machine | Prepared as in [Prepare the host](../../README.md#prepare-the-host). Its management connection stays elsewhere. `EVE_NIC` is the one interface on the segment: a second adapter of a Linux VM, or the EVE VM's tap on a host. |
| EVE VM | First adapter on your management network. EVE bridges it to Cloud0/pnet0 for the web UI (section 9.6). Second adapter on the segment. EVE bridges it to Cloud1/pnet1, which needs no IP address (section 9.8). |

Add the segment adapters while each VM is powered off, and write down the MAC that the hypervisor assigns to each. Do not add or reassign adapters by guesswork. On a plain Linux KVM host, a QEMU `-netdev socket` pair on `127.0.0.1` between two VMs gives the same isolation without any host bridge.

On the Containerlab machine, find the interface with the MAC you wrote down.

```bash
ip -br link
```

Set `EVE_NIC` once, in the shell you use for the rest of the experiment. Replace `eth9` with the name you found.

```bash
export EVE_NIC=eth9
```

The next block runs in a subshell and stops at the first failed test or command. A failed `ip` query stops it too, so a query error never reads as an empty result. It changes nothing unless `br-efl` does not exist yet and `EVE_NIC` looks dedicated: no master, no global address, no IPv4 route, and no IPv6 route other than link-local and multicast ones. A management adapter fails these tests, because it carries an address or a default route. If a command fails after the bridge exists, the block deletes the bridge it created, which also releases `EVE_NIC`. It writes `disable_ipv6` through `/proc/sys` paths, so interface names with dots need no `sysctl` escaping.

```bash
(
    set -eu
    fail() { echo "refusing: $*" >&2; exit 1; }
    case "$EVE_NIC" in all|default|br-efl|lo|'') fail "EVE_NIC=$EVE_NIC is not a dedicated adapter";; esac
    ip link show dev "$EVE_NIC" >/dev/null || fail "there is no interface $EVE_NIC"
    if ip link show dev br-efl >/dev/null 2>&1; then fail "br-efl already exists; inspect it instead"; fi
    link=$(ip -o link show dev "$EVE_NIC") || fail "cannot read the link of $EVE_NIC"
    addrs=$(ip -o addr show dev "$EVE_NIC" scope global) || fail "cannot read the addresses of $EVE_NIC"
    routes4=$(ip -4 route show table all dev "$EVE_NIC") || fail "cannot read the IPv4 routes of $EVE_NIC"
    routes6=$(ip -6 route show table all dev "$EVE_NIC") || fail "cannot read the IPv6 routes of $EVE_NIC"
    case "$link" in *" master "*) fail "$EVE_NIC already belongs to a bridge or bond";; esac
    [ -z "$addrs" ] || fail "$EVE_NIC has a global address"
    [ -z "$routes4" ] || fail "$EVE_NIC carries an IPv4 route"
    v6=$(printf '%s\n' "$routes6" | grep -Ev '^(local |anycast |multicast )?(fe80:|ff00::/8)' || true)
    [ -z "$v6" ] || fail "$EVE_NIC carries an IPv6 route: $v6"
    sudo ip link add br-efl type bridge stp_state 0 mcast_querier 0
    trap 'test $? -eq 0 || sudo ip link del br-efl' EXIT
    for dev in br-efl "$EVE_NIC"; do
        [ ! -e "/proc/sys/net/ipv6/conf/$dev/disable_ipv6" ] || echo 1 | sudo tee "/proc/sys/net/ipv6/conf/$dev/disable_ipv6" >/dev/null
    done
    sudo ip link set dev "$EVE_NIC" master br-efl
    sudo ip link set dev "$EVE_NIC" up
    sudo ip link set dev br-efl up
    ip -d link show dev br-efl
    bridge link show master br-efl
)
```

`make eve-attach` checks this layout again. `br-efl` must be an up Linux bridge with no master, with STP and the multicast querier off and with IPv6 disabled. `EVE_NIC` must be its only port. `br-efl` and the new host port hold no address at all. `EVE_NIC` may keep an IPv6 link-local address and its link-local and multicast routes, but never a global address, an IPv4 address or any other route. The block above turns IPv6 off on `EVE_NIC` as well, which the check also accepts. Keep one experiment per bridge. Only one run can attach to `br-efl` at a time, because the attach requires `EVE_NIC` to be the only port.

In EVE, create a lab and add one VPCS node. Add a network of type Cloud1 and connect the node's single Ethernet port to it. The saved lab file names that port `eth0`, on network type `pnet1`. Do not use a Bridge network, a smart bridge VLAN, NAT or Cloud0 for this link, and do not tag the port. EVE records native VLAN 1 for the link internally, and the frames leave EVE untagged. VLAN 10 and VNI 10010 exist only on the lab side, where leaf2 puts `eth4` in VLAN 10 of `br0`. In the recorded run, EVE's second NIC `eth1` was the only port of `pnet1` before the node started and after it stopped. While the node ran, `pnet1` also held the VPCS-facing lab port.

## Add a MAC behind leaf2

Run every block in the same shell on the Containerlab machine, starting from the repository root. Start with the complete Lab 03 baseline. `make verify` must be the last lifecycle command, and it must pass. It also deletes the temporary SVIs, so no leaf holds an IP binding for VLAN 10. Take each later step only after the previous one passed. If `make up` or `make verify` fails here, do not attach. Run `make collect` and `make down` as in the [Lab 03 cleanup](README.md#read-the-evidence-and-clean-up).

```bash
export LAB=03-evpn-l2 RUN_ID=e3$(date +%s)
make preflight && make render && make up && make verify
leaf1=clab-efl-e3-$RUN_ID-leaf1
leaf2=clab-efl-e3-$RUN_ID-leaf2
run=artifacts/$LAB/$RUN_ID
```

### Capture on Cloud1 by hand

The repository checks read only the Containerlab side. Start this capture in an EVE root shell before you attach, so it also records the attach itself. List the ports of `pnet1` first and capture on EVE's own NIC there. That is `eth1` in the default layout.

```bash
bridge link show master pnet1
tcpdump -nn -e -i eth1 -w "/root/efl-cloud1-$(date +%s).pcap" 'arp or icmp or ip6'
```

Stop it with Ctrl-C after `make eve-check` passes, read it with `tcpdump -nn -e -r` and keep the file with your notes. It is separate evidence. Nothing under `$run` holds it, and `make eve-check` never reads it. The VPCS node's own tap, named `vun...` in the recorded run, is a different observation point. It exists only while the node runs, so a capture there starts later and misses earlier frames.

### Attach and check

Attach leaf2 to `br-efl`. If IPv6 is enabled on the new host port, the attach turns it off with exactly `sudo -n sysctl -qw net.ipv6.conf.v$RUN_ID.disable_ipv6=1`. It never prompts for a password. Refresh your sudo credentials in this terminal first. Do not run `make` itself with sudo. Do not add a sudoers rule with a wildcard such as `ALL` or `sysctl *`, because it would allow any sysctl. In the recorded run, the system journal showed exactly one sudo command during the attach, this sysctl for that run's port.

```bash
sudo -v
make eve-attach
```

The command checks `br-efl` and leaf2, then saves the EVE baseline to `$run/eve/baseline.json`. That record holds each leaf's Type 3 paths, its flood list and every MAC in both leaves' FDBs. Next it creates the veth pair with `containerlab tools veth create`. Leaf2 gets `eth4` and the machine gets host port `v$RUN_ID` on `br-efl`. Both ends have MTU 1500. Containerlab brings the pair up before the command can turn IPv6 off, so a few early IPv6 control frames can still reach the segment. In the recorded run, leaf2 `eth4` sent two multicast listener reports and one neighbor solicitation. The command then makes sure IPv6 is off on the host port and disables it on `eth4`. If the host port's sysctl fails, the attach stops before `eth4` joins `br0`. Run `make eve-detach`, fix sudo and run `make eve-attach` again. The command puts `eth4` in `br0` as VLAN 10 PVID untagged. It records both ends' interface indexes, peer indexes and MACs in `$run/eve/state.json`. When `br-efl` or leaf2 fails a check, the refusal lists the reasons and saves `before.json` or `create.json` in a new directory under `$run/eve/`.

Start the VPCS node and open its console.

```text
ip 192.168.10.31/24
show ip
ping 192.168.10.11
```

The address has no gateway. `ping` should print five replies from hosta. Copy the MAC that `show ip` prints, and run the check within a few minutes. Leaf2 learns the VPCS MAC from the ping, and the bridge ages a silent MAC out after 300 seconds by default. If the check reports `eve.local-mac`, ping again from VPCS and rerun the check. EVE's VPCS printed `00:50:79:66:68:01` in the recorded run. The packaged VPCS used in earlier stand-in trials prints `00:50:79:66:68:00`. Always use the MAC your own `show ip` prints.

```bash
export EVE_MAC=00:50:79:66:68:01   # replace with the MAC from show ip
make eve-check
```

`make eve-check` rejects a MAC that belongs to the lab or that the baseline already saw. A pass prints `PASS eve-check` and saves `$run/eve/attached.json`. These checks must pass.

| Check | Node | Expected state |
| --- | --- | --- |
| `eve.baseline-record`, `eve.mac-new` | leaf2 | The baseline passed for this run, with no detach since. The MAC is not in it and is not a host MAC. |
| `eve.imet`, `overlay.flood-list` | leaf1, leaf2 | The remote Type 3 route has one path from each spine, exactly as in the baseline. The HER list and the all-zero `vx0` row still name only the other leaf. |
| `eve.routes`, `eve.learned-macs` | leaf1, leaf2 | The EVPN table gains only `[2]:[0]:[48]:[EVE_MAC]` under RD `10.255.0.12:10010`. Zebra holds no ARP or ND entry in the VNI. Dynamic MACs belong to hosta, hostb or the VPCS. |
| `eve.type2-paths` | leaf1 | The MAC-only route arrives through both spines with next hop `10.254.0.12`. |
| `eve.remote-mac` | leaf1 | Zebra lists the MAC as remote at `10.254.0.12`, not duplicate. The FDB has one `br0` row in VLAN 10 and one `vx0` row with `dst 10.254.0.12`, both `extern_learn`. |
| `eve.local-mac` | leaf2 | Zebra lists the MAC as local on `eth4` in VLAN 10. The FDB has one dynamic row on `eth4`. |
| `eve.vpcs-capture` | leaf2 | Hosta sends five 56-byte echoes with DF set to `192.168.10.31`. Each request and reply appears once on `eth4`, and once in VXLAN VNI 10010 between `10.254.0.11` and `10.254.0.12` on `eth1` or `eth2`. Each outer packet is 134 bytes and unfragmented. |

The route is MAC-only because leaf2 has no SVI and no neighbor entry for `192.168.10.31`. Compare the MAC/IP routes that the temporary SVIs produced in the [Lab 03 walkthrough](README.md#learn-bs-mac-then-its-ip-address).

Leaf1 receives two copies of the route, one per reflector, and uses one VXLAN destination. The reflectors only carry routes. VXLAN packets go from VTEP to VTEP, and the underlay chooses one spine for each flow. The capture listens on both of leaf2's uplinks for that reason.

`attached.json` lists what the command proved under `claims.verified`. Its `claims.not_verified` names the EVE-side ARP capture and the VPCS-initiated ping. The VPCS console output and the Cloud1 capture are your manual evidence for those two. The repository records neither.

Compare the baseline with the attached state, then read the captured frames.

```bash
python3 - "$run" <<'PY'
import json
import sys
from pathlib import Path

eve = Path(sys.argv[1], "eve")
for phase in ("baseline", "attached"):
    record = json.loads((eve / f"{phase}.json").read_text())
    print(phase, "passed" if record["passed"] else "FAILED", record["session"])
    print("  flood destinations", record["summary"]["remote_vteps"])
    print("  Type 3 paths [peer, next hop]", record["summary"]["imet_paths"])
print("not verified", json.loads((eve / "attached.json").read_text())["claims"]["not_verified"])
PY
cap=$(ls -d "$run"/eve/attached/*/leaf2/eve.vpcs-capture | tail -n 1)
for port in eth4 eth1 eth2; do
    echo "== $port"
    docker exec -i "$leaf2" tcpdump -nn -e -r - < "$cap/$port.pcap"
done
```

Both phases should list the same flood destination for each leaf and the same two reflected paths. On `eth4` the echoes are plain Ethernet between `02:00:00:00:10:11` and the VPCS MAC. On the uplinks the same echoes are inside UDP port 4789. An ARP exchange appears only if hosta's neighbor entry for the VPCS had expired. An uplink with no packets is the path the underlay did not choose.

The Cloud1 capture should show the EVE side of the exchange. The recorded run captured at two points. The capture on the VPCS tap started after the node was running and held 27 frames, with 7 ARP frames, 10 echo requests and 10 replies. The VPCS sent three duplicate-address probes for its own address and resolved hosta, and hosta resolved the VPCS. Five echoes came from the VPCS ping and five from `make eve-check`. The capture on EVE's `eth1` started before the attach. It held the same 27 frames plus 5 IPv6 frames. Three came from leaf2 `eth4` while Containerlab created the pair, before binding. Two were router solicitations that the VPCS sent when the node started, before the tap capture began. IPv6 frames therefore reach the segment. None of the five IPv6 frames on EVE's `eth1` used the host port's MAC.

Without EVE, you can still read the recorded run. `tcpdump -nn -e -r tests/fixtures/eve/vpcs-tap.pcap` prints its 27 tap frames. The optional [replay test](../../tests/unit/test_eve_recordings.py) runs the verifier's capture judge on the three recorded leaf2 captures, `eth4`, `eth1` and `eth2`. A separate test in the same file checks that the same ten echo frames appear on the VPCS tap, leaf2 `eth4` and leaf2's uplink. It covers only those recorded files. Your own segment needs its own run.

```bash
.venv/bin/python -m pytest -q tests/unit/test_eve_recordings.py
```

Declare success only when all of these hold.

- `make eve-check` printed `PASS eve-check`, and `attached.json` has `"passed": true`.
- The VPCS console showed five replies from hosta, and the Cloud1 capture shows the ARP exchanges and both echo streams. Keep both with your notes.
- After detaching, `make eve-detach` reports no verification failure and `make verify` passes again.

## Remove the MAC and clean up

Stop the VPCS node in EVE first, so it sends no more frames. Then detach.

```bash
make eve-detach
docker exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route type 2'
fdb=$(docker exec "$leaf1" bridge fdb show dev vx0) && { printf '%s\n' "$fdb" | grep -i -- "$EVE_MAC" || echo "leaf1 has no vx0 entry for $EVE_MAC"; }
make verify
make collect
make down
```

`make eve-detach` deletes only the recorded pair. It then saves `$run/eve/detached.json`. On both leaves, the Type 3 routes and flood lists must match the baseline, and the VPCS MAC must be gone from the FDB, from Zebra and from every EVPN route. Leaf1's Type 2 table can still list hosta and hostb, but only while leaf2 and leaf1 still have their MACs learned. A host MAC that ages out withdraws its route, and that is not a failure. Detaching does not need the VPCS, so it also works after a failed or skipped check.

`make verify` and `make fault` refuse a run while its EVE link is attached. After a detach, `make eve-attach` also requires a new passing `make verify`. `make collect` and `make down` work as in the [Lab 03 cleanup](README.md#read-the-evidence-and-clean-up).

## Recover from a failed step

- **`eve-attach` refused.** Read the reasons and the saved `before.json` or `create.json`. Fix `br-efl` or `EVE_NIC` on the Containerlab machine. Do not delete another run's port to make room.
- **`eve-attach` stopped at the host port's IPv6.** The pair exists but `eth4` is not in `br0`. Run `make eve-detach`, then `sudo -v` and `make eve-attach`.
- **`eve-check` failed.** The run stays attached. `$run/eve/attached.json` lists each failed check by ID and node. Fix the cause, such as a silent VPCS or a mistyped MAC, and run the check again. After a pass, a different MAC needs a detach first.
- **`another EVE command is using br-efl`.** Another EVE command holds the bridge lock. Wait for it to finish.
- **`ambiguous`, or `not the recorded pair`.** `$run/eve/state.json` records the last state and its history. `make eve-detach` deletes a link only when it can prove the pair. The running leaf2 must be the container `eve-attach` recorded. Both ends must still have the recorded interface indexes, peer indexes and MACs, and the host port must still be on `br-efl`. Inspect both ends.

```bash
ip -d link show dev "v$RUN_ID"
docker exec "$leaf2" ip -d link show dev eth4
python3 -m json.tool "$run/eve/state.json"
```

If you cannot prove which run owns an interface, leave it in place. Run `make collect`, then `make down`. Only when both `v$RUN_ID` and leaf2 `eth4` are absent, run `make eve-detach` to record the cleanup. Removing leaf2's container also deletes its end of the veth pair, which takes the host port with it. Never delete `br-efl`, `EVE_NIC` or a port that a different `RUN_ID` recorded.

## Add a VTEP inside EVE

The second experiment runs the fabric itself on EVE Docker nodes. Nothing in this section has run on EVE yet, so treat every expected value as a prediction. The repository's leaf3 evidence so far comes from Containerlab alone, in the [third-VTEP record](../../docs/integration-results.md#lab-03-third-vtep-on-containerlab). Build it in three steps, and stop at the first one that fails.

### Smoke test two FRR nodes

On the Containerlab machine, save the pinned images named in [versions.env](../../versions.env) and record their IDs. Copy the archive to the EVE VM. The new temporary directory keeps it from overwriting an existing file.

```bash
. ./versions.env
docker image inspect --format '{{.Id}}' "$FRR_IMAGE" "$HOST_IMAGE"
images=$(mktemp -d)
docker save -o "$images/efl-images.tar" "$FRR_IMAGE" "$HOST_IMAGE"
echo "$images/efl-images.tar"
```

On the EVE shell, `dc` is EVE's alias for its Docker client (section 14.6.1). Load the archive and compare the IDs. Keep the images' standard tags. This guide does not cover privileged or Docker-in-Docker nodes, because they change the conditions the experiment tests.

```bash
dc image load -i efl-images.tar
dc image inspect --format '{{.Id}}' evpn-fabric-lab/frr:10.7.1-1 evpn-fabric-lab/host:0.15-1
```

Create a lab with two FRR nodes and one link. On each node, record the versions and the kernel. Docker nodes share the EVE VM's kernel, so `uname -r` reports EVE's kernel, not the Containerlab machine's.

```bash
vtysh -c 'show version'
ip -V
bridge -V
uname -r
ip -br link
ps -e
```

On one node, test the VXLAN device that every leaf uses, then remove it. The cleanup is armed only after `ip link add` succeeds, so an existing `vxt` is never deleted.

```bash
(
    ip link add vxt type vxlan local 10.254.0.99 dstport 4789 nolearning external vnifilter || exit 1
    trap 'ip link del vxt' EXIT
    bridge vni add dev vxt vni 10010 && bridge -j vni show dev vxt
)
```

The test passes when `bridge -j vni show` lists VNI 10010 on `vxt`. `Operation not permitted` means the node may not change its own network devices, and the EVE experiment stops there. An error about `vnifilter` or the device type means EVE's kernel or `iproute2` cannot run Lab 03. [ADR 0002](../../docs/adr/0002-vxlan-device.md) explains why the leaves need this device.

Answer three more questions before you go on.

- Which interface names does EVE give the node's ports? The plan names Linux interfaces, so pick EVE ports whose Linux names match. Lab 03 never uses `eth0`.
- Does FRR already run when the node starts? `ps -e` shows `watchfrr` if it does.
- What survives a node stop and start, and a lab export and import? Sections 7.2.2.5 and 7.2.2.6 move a lab as a `.zip` file that you import without unzipping. Section 14.8 moves images separately with `dc image save` and `dc image load`.

Docker nodes run EVE's kernel, so they are a different test population from the Containerlab runs. Record the FRR version, image IDs and kernel with every EVE result. Compare them with pinned runs only after the [FRR upgrade recheck](../../docs/adr/0001-bgp-peering.md#recheck-an-frr-upgrade). If the smoke test fails, Linux QEMU nodes in EVE bring their own kernel, but they also need their own FRR build. Treat that as yet another population, and expect each node to count toward the 7-node limit.

### Wire the base fabric from the plan

```bash
make eve-plan LAB=03-evpn-l2 EVE_PROFILE=base
copy=~/efl-eve-base.md
if [ -e "$copy" ]; then echo "$copy exists; keep it or choose another name" >&2; else cp build/eve/03-evpn-l2/base/wiring.md "$copy"; fi
```

The plan prints the path of `wiring.md`, with 6 nodes and 6 links. Beside it, each node has its `bootstrap.sh` and, except the hosts, its `frr.conf`. Fill the EVE ID and EVE port columns in your copy. `make eve-plan` refuses to overwrite a generated file that you edited, and it writes no Containerlab topology.

| Plan column | What to check in EVE |
| --- | --- |
| Cabling | Each EVE link joins the two Linux interfaces in its row. |
| MTU | Fabric links use 1600 and access links use 1500. Bootstrap scripts set no MTU on `eth1` to `eth3`, so set the fabric MTU before you run them, for example `ip link set dev eth1 mtu 1600`. |
| MAC | Each host bootstrap sets the fixed MAC, `02:00:00:00:10:11` on hosta and `02:00:00:00:10:12` on hostb. |

Do not start the bootstrap scripts blindly. Containerlab mounts each node directory at `/efl` and runs `sh /efl/bootstrap.sh` once in a container that only sleeps. In EVE, copy the node's files to `/efl` in that node and read the script first. It assumes the plan's interface names and runs with `set -e`, so a second run stops at the first address that already exists. Its last line starts FRR. Skip that line if the smoke test showed FRR already running, and load the configuration another way.

Check the fabric before you add anything. On leaf1, leaf2's Type 3 route should have two paths, one per spine, and the flood list should name leaf2 only. A full-size frame should cross the tunnel without fragmentation, because 1500 bytes plus 50 bytes of VXLAN fit in the 1600-byte fabric MTU.

```bash
# leaf1
vtysh -c 'show bgp l2vpn evpn route type 3'
vtysh -c 'show evpn vni 10010'
bridge fdb show dev vx0 | grep 00:00:00:00:00:00
# hosta
ping -c 5 -M do -s 1472 192.168.10.12
```

If the 1472-byte ping fails and a smaller one works, check the MTU of every link and interface on the path first. A link that carries less than 1600 bytes is a likely cause. Confirm it before you change anything. Do not lower the lab's numbers to make the ping pass.

### Add leaf3 and move vx0

```bash
make eve-plan LAB=03-evpn-l2 EVE_PROFILE=leaf3
copy=~/efl-eve-leaf3.md
if [ -e "$copy" ]; then echo "$copy exists; keep it or choose another name" >&2; else cp build/eve/03-evpn-l2/leaf3/wiring.md "$copy"; fi
```

The leaf3 plan has 7 nodes and 8 links, which uses the whole Freemium node limit. Build it as a separate EVE lab from its own files. Its `Changes from base` section shows every file that differs.

- Both spines add `eth3` toward leaf3, an IPv4 session with AS 65104, and leaf3 as an EVPN route reflector client.
- All four existing routers add leaf3's loopbacks `10.255.0.14/32` and `10.254.0.14/32` to `FABRIC-LOOPBACKS`. Without them, leaf1 and leaf2 cannot resolve the next hop `10.254.0.14`.
- Leaf3 has no host and no access port. Its only port in `br0` is `vx0`.

Start with `vx0` down on leaf3, bring it up, then take it down again. Read leaf1 and leaf2 after each step. Neither configuration should change.

| Step on leaf3 | Flood destinations on leaf1 | Flood destinations on leaf2 | leaf3's Type 3 route on leaf1 and leaf2 |
| --- | --- | --- | --- |
| `ip link set dev vx0 down` | `10.254.0.12` | `10.254.0.11` | Absent |
| `ip link set dev vx0 up` | `10.254.0.12`, `10.254.0.14` | `10.254.0.11`, `10.254.0.14` | Two paths, one per spine |
| `ip link set dev vx0 down` | `10.254.0.12` | `10.254.0.11` | Absent |

While `vx0` is up, prove that leaf3 is on the flood list. Capture on leaf3, then send three broadcast ARP requests from hosta.

```bash
# leaf3
tcpdump -nn -e -i any -c 3 'udp port 4789 and src host 10.254.0.11 and dst host 10.254.0.14'
# hosta, while the capture runs
arping -b -s 192.168.10.11 -c 3 -I eth1 192.168.10.12
```

The capture should show three ARP requests for `192.168.10.12` from `02:00:00:00:10:11` inside VNI 10010, each on `eth1` or `eth2`. Leaf1 sends a copy to each flood destination. Hostb should still answer through leaf2.

Compare the experiments. The VPCS adds a MAC behind an existing VTEP. Leaf1 should gain a Type 2 route and a VXLAN destination for that MAC, while the flood list stays the same. Leaf3 adds a VTEP with no MAC behind it. The flood list should grow and shrink. On leaf1, the Type 2 routes and FDB rows for hosta's and hostb's MACs should stay the same, and no Type 2 route should appear for leaf3. The Containerlab control for the second experiment is [the third-VTEP test](../../tests/integration/test_imet_join.py), which `make test-integration` runs.
