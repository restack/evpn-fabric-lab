# Lab 03 on EVE-NG · Add a MAC, then add a VTEP

What changes in VNI 10010 when a new MAC appears behind leaf2, and what changes when a new VTEP joins?

This guide repeats two Lab 03 experiments with [EVE-NG](https://www.eve-ng.net/index.php/features-compare/) 7.4.0-2, the Freemium edition on the [official download page](https://www.eve-ng.net/index.php/download/). Section numbers refer to the [EVE-NG Professional Cookbook 7.4](https://www.eve-ng.net/wp-content/uploads/2026/06/EVE-PE-BOOK-7.4-2026.pdf). The features comparison limits Freemium to 7 running nodes per EVE instance, and VPCS nodes are unlimited. Finish the [Lab 03 walkthrough](README.md) first. One run of the first experiment passed with a real EVE-NG 7.4.0-2 Freemium VM. Its [record](../../docs/integration-results.md#lab-03-eve-ng-hybrid-run) lists what that run showed and what it did not. The second experiment ran as seven Docker nodes inside EVE, as described in [the native walkthrough](eve-native.md) and its [record](../../docs/integration-results.md#lab-03-native-eve-runs).

| Experiment | Where the fabric runs | What joins VNI 10010 | What must change | What must stay the same |
| --- | --- | --- | --- | --- |
| Add a MAC | Containerlab, outside EVE | One VPCS on EVE Cloud1, through a temporary leaf2 `eth4` | One MAC-only Type 2 route from leaf2, and one VXLAN destination for that MAC on leaf1 | Every Type 3 route and every flood list |
| Add a VTEP | Seven EVE Docker nodes from the `leaf3` plan | `vx0` on leaf3, which has no host | One Type 3 route from `10.254.0.14`, and one more flood destination on leaf1 and leaf2 | On leaf1, the Type 2 routes and FDB rows for hosta's and hostb's MACs. The all-zero flood rows do change. |

Only the first experiment has repository checks. `make eve-check` verifies it. The second experiment has no verifier, and `make verify` and `make fault` never run against EVE nodes. You read its state by hand from leaf1.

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

### Start the EVE VM

Start the installed EVE VM with your hypervisor after you configure its adapters. If you already use a trusted, executable `boot.sh` to start the VM, you can run it from a Bash terminal on the host. The repository and lab ZIPs do not include this script. The example uses `$HOME/vms/eve-ng` unless you set `EVE_VM_DIR` to your own directory.

```bash
EVE_VM_DIR=${EVE_VM_DIR:-"$HOME/vms/eve-ng"}
(cd -- "$EVE_VM_DIR" && ./boot.sh)
```

The subshell leaves your terminal in the directory where you started. If `EVE_VM_DIR` does not exist, `cd` fails and no `boot.sh` runs. When EVE has booted, open the management URL you configured for its first adapter. This guide does not assume any address or port for it.

If you are running the native lab, skip the NIC, bridge and sudo steps below and continue with [Move the images to EVE](eve-native.md#move-the-images-to-eve).

### Prepare the Containerlab bridge for the hybrid lab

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

### Connect the VPCS to Cloud1

In EVE, create a lab with one VPCS node and a network of type **Cloud1**. Connect the node's only port, `eth0`, to Cloud1. Leave the VPCS stopped until the fabric is ready. This is the EVE-NG 7.4.0-2 Freemium canvas for the hybrid lab.

![EVE-NG shows Cloud1 connected to eth0 on the stopped VPCS1 node, with Networks highlighted in the sidebar.](images/eve-cloud1.png)

Open **Networks** in the left sidebar. Check the Cloud1 row for **Network Type** `pnet1` and **Attached Nodes** `1`. A network named Cloud1 can still have the wrong type.

![The EVE-NG Networks panel lists Cloud1 as pnet1 with one attached node.](images/eve-networks.png)

Keep this link untagged. Do not use a Bridge network, a smart bridge VLAN, NAT or Cloud0. EVE records native VLAN 1 internally. On the Containerlab side, leaf2 puts `eth4` in VLAN 10 of `br0` for VNI 10010.

In the recorded run, the EVE VM's second NIC, `eth1`, was the only port of `pnet1` before the VPCS started and after it stopped. While the VPCS ran, `pnet1` also held the VPCS-facing lab port.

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

Declare success only when all of these hold.

- `make eve-check` printed `PASS eve-check`, and `attached.json` has `"passed": true`.
- The VPCS console showed five replies from hosta, and the Cloud1 capture shows the ARP exchanges and both echo streams. Keep both with your notes.
- After detaching, `make eve-detach` reports no verification failure and `make verify` passes again.

### Replay the VPCS capture offline

In [run `e71797915111`](../../docs/integration-results.md#lab-03-eve-ng-hybrid-run), five echoes from hosta to the VPCS yielded ten frames. Match them at three points. On leaf2’s uplink they travel inside VXLAN. On its access port and the EVE tap they travel untagged.

```bash
tcpdump -nn -e -r tests/fixtures/eve/vpcs-tap.pcap
.venv/bin/python -m pytest -q tests/unit/test_eve_recordings.py
```

The tap also recorded ARP and a ping initiated by the VPCS, for 27 frames in all. The [replay test](../../tests/unit/test_eve_recordings.py) runs the capture checks on leaf2’s recorded `eth4`, `eth1` and `eth2` files. A separate test matches the ten hosta echo frames across the tap, `eth4` and the selected uplink. These checks need only the [offline environment](../../README.md#prepare-the-host).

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

`make verify` and `make fault` refuse a run while its EVE link is attached. After a detach, `make eve-attach` also requires a new passing `make verify`. Keep the order above to prove the MAC withdrawal before [cleaning up](README.md#read-the-evidence-and-clean-up).

If you need to end the run with the link still attached, stop the VPCS and run `make collect`, then `make down`. When the recorded pair is present, `make down` checks ownership and removes the pair before destroying the lab. It checks the host port again after destroy. This shortcut skips the withdrawal and baseline checks.

## Recover from a failed step

- **`eve-attach` refused.** Read the reasons and the saved `before.json` or `create.json`. Fix `br-efl` or `EVE_NIC` on the Containerlab machine. Do not delete another run's port to make room.
- **`eve-attach` stopped at the host port's IPv6.** The pair exists but `eth4` is not in `br0`. Run `make eve-detach`, then `sudo -v` and `make eve-attach`.
- **`eve-check` failed.** The run stays attached. `$run/eve/attached.json` lists each failed check by ID and node. Fix the cause, such as a silent VPCS or a mistyped MAC, and run the check again. After a pass, a different MAC needs a detach first.
- **`another EVE command is using br-efl`.** Another EVE command holds the bridge lock. Wait for it to finish.
- **`ambiguous`, or `not the recorded pair`.** `$run/eve/state.json` records the last state and its history. Both `make eve-detach` and `make down` require the recorded leaf2 container ID, both interface indexes, reciprocal peer indexes, both MACs and the original `br-efl` membership before deleting a pair. If the proof fails, `make down` stops before destroying the lab. Inspect both ends while leaf2 is running.

```bash
ip -d link show dev "v$RUN_ID"
docker exec "$leaf2" ip -d link show dev eth4
python3 -m json.tool "$run/eve/state.json"
```

If ownership is unclear, leave both ends alone. Collect evidence and check who owns the port. If you can restore the original pair, retry `make eve-detach`. If both ends are already gone, retry `make down LAB=03-evpn-l2 RUN_ID="$RUN_ID"` to finish cleanup.

If `v$RUN_ID` is still present after destroy or the host check fails, the run records `failed` and the attachment records `ambiguous`. Inspect `$run/eve/` and the host before retrying the same `RUN_ID`. A matching name alone never authorizes deletion. Leave `br-efl`, `EVE_NIC` and other runs' ports in place.

## Add a VTEP inside EVE

The second experiment runs the whole fabric as EVE Docker nodes. [Run the fabric on EVE Docker nodes](eve-native.md) has the procedure, with a packaged ZIP and `restore.py`. The [native EVE record](../../docs/integration-results.md#lab-03-native-eve-runs) holds the results of the manual runs. The repository's Containerlab control for the same experiment is the [third-VTEP record](../../docs/integration-results.md#lab-03-third-vtep-on-containerlab).

| Question | Hybrid run: add a MAC | Native run: add a VTEP |
| --- | --- | --- |
| Where the routers run | Containerlab, outside EVE | EVE Docker nodes, kernel `7.1.1-eve-ksm+` |
| What joined VNI 10010 | VPCS MAC `00:50:79:66:68:01` behind leaf2 | leaf3's `vx0`, with no host behind it |
| Type 2 routes on leaf1 | One new MAC-only route under RD `10.255.0.12:10010`, through both spines | Exactly hosta's and hostb's MAC-only routes in every phase. Leaf3 originated none |
| Type 3 routes on leaf1 | Unchanged | leaf3's `[3]:[0]:[32]:[10.254.0.14]` appeared with two paths and left again |
| All-zero `vx0` rows on leaf1 | `10.254.0.12` only | `10.254.0.12`, then `10.254.0.12` and `10.254.0.14`, then `10.254.0.12` |
| Who checked it | `make eve-check`, plus manual EVE captures | Manual commands from leaf1 and leaf3 |

### Smoke test two FRR nodes

The two-node smoke test now has recorded results. FRR 10.7.1 was already running in each node, `uname -r` printed EVE's kernel `7.1.1-eve-ksm+`, and the `vnifilter` VXLAN device test listed VNI 10010. A DF ping of 1600 bytes crossed the link once both ends had MTU 1600. Follow [the smoke test](eve-native.md#smoke-test-two-frr-nodes) on the native page.

### Wire the base fabric from the plan

The plan's Linux interface names hold in EVE, because EVE port N appears as `ethN` in the node. The bootstrap scripts cannot run as written. The host image needs a derived image with an absolute command, `/proc/sys` is read-only, FRR already runs, and every port starts at MTU 1500. [Apply the plan to each node](eve-native.md#apply-the-plan-to-each-node) shows how the packaged `restore.py` applies the plan. In the base lab, leaf2's Type 3 route on leaf1 had two paths, the flood list named only `10.254.0.12`, and a DF ping of 1472 bytes from hosta got 5 of 5 replies.

### Add leaf3 and move vx0

The leaf3 lab ran fresh, after a stop and start of every node, and after export and import. Each time the flood list on leaf1 went from `10.254.0.12` to `10.254.0.12` and `10.254.0.14` and back. Leaf3 captured 3 of 3 broadcast ARP requests from hosta in VNI 10010 while `vx0` was up. The EVE IDs in that lab are 1 spine1, 2 spine2, 3 leaf1, 4 leaf2, 5 leaf3, 6 hosta and 7 hostb. [Add leaf3 and move vx0](eve-native.md#add-leaf3-and-move-vx0) has the commands.

Compare the experiments. The VPCS added a MAC behind an existing VTEP. Leaf1 gained a Type 2 route and a VXLAN destination for that MAC, while the flood list stayed the same. Leaf3 added a VTEP with no MAC behind it. The flood list grew and shrank, while leaf1's Type 2 routes and FDB rows for hosta's and hostb's MACs stayed the same.
