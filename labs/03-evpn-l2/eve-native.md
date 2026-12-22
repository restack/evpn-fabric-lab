# Lab 03 on EVE-NG · Run the fabric on EVE Docker nodes

How does the Lab 03 fabric behave when every router and host is an EVE-NG Docker node?

This page builds the Lab 03 fabric inside one EVE-NG VM and repeats the third-VTEP experiment there. It applies only to the versions that were tested: EVE-NG 7.4.0-2 Freemium with its kernel `7.1.1-eve-ksm+` and Docker 29.5.2, the pinned images `evpn-fabric-lab/frr:10.7.1-1` and `evpn-fabric-lab/host:0.15-1`, and plans rendered at revision `4cbbec5`. The [native EVE record](../../docs/integration-results.md#lab-03-native-eve-runs) lists what those runs showed. Read [Lab 03 on EVE-NG](eve-ng.md) first for the hybrid experiment. Docker nodes run EVE's kernel, so these results form a separate population from the Containerlab runs. Compare them with pinned runs only after the [FRR upgrade recheck](../../docs/adr/0001-bgp-peering.md#recheck-an-frr-upgrade). Section numbers refer to the [EVE-NG Professional Cookbook 7.4](https://www.eve-ng.net/wp-content/uploads/2026/06/EVE-PE-BOOK-7.4-2026.pdf).

The repository has no verifier for EVE nodes. `make verify` and `make fault` run only against Containerlab deployments. Here you read the state by hand from leaf1.

| Profile | Nodes | Links | Purpose |
| --- | ---: | ---: | --- |
| `base` | 6 | 6 | The Lab 03 fabric, with hosta and hostb |
| `leaf3` | 7 | 8 | The same fabric with leaf3 and no third host. It uses the whole Freemium limit of 7 running nodes |

Run only one of the two labs at a time. Stop every node of the other lab first.

## What changes on EVE

| Containerlab | EVE generic Docker node, as observed |
| --- | --- |
| Each node runs `sleep infinity` and the bootstrap starts FRR | The `docker` template ("Docker.io") runs the image's own command. FRR is already running when the node starts, with `watchfrr`, `mgmtd`, `zebra`, `bgpd` and `staticd` |
| The host image starts with `sleep infinity` | EVE refused it with `docker effective argv0 not absolute: sleep`. A two-line derived image with `/bin/sleep` starts |
| The bootstrap writes sysctls | `/proc/sys` is read-only in the node. EVE already sets `ip_forward=1` on routers and `disable_ipv6=1` on the host ports, so you read them back instead |
| Containerlab sets the fabric MTU to 1600 | EVE creates every port at MTU 1500. You set 1600 on each fabric port |
| Files arrive through `/efl` | There is no `/efl`. You copy the plan to the EVE VM and feed each node over `dc` |
| Kernel state lives as long as the deployment | A node stop and start keeps the container and FRR's saved config. It loses addresses, `br0`, `vx0`, the MTU and the host MACs |

The nodes are not privileged. They run with `NetworkMode none` and the capabilities `NET_ADMIN` and `SYS_ADMIN` from the unchanged template. EVE port N appears as `ethN` inside the node, and port 0 (`eth0`) stays unconnected. In the smoke test, each port was a veth whose EVE end had no Linux bridge master. Docker nodes share the EVE VM's kernel, so `uname -r` in a node prints `7.1.1-eve-ksm+`.

Keep EVE's Docker endpoint on `127.0.0.1:4243` and its web interface off any external interface. This page never changes the EVE host, a template or a node's privileges.

## Move the images to EVE

On the repository machine, save the two pinned images. Print a digest of each image's layer list. Image IDs can differ between Docker's containerd image store and EVE's `overlay2` store, so compare layers instead.

```bash
. ./versions.env
for image in "$FRR_IMAGE" "$HOST_IMAGE"; do
    printf '%s ' "$image"; docker image inspect --format '{{json .RootFS.Layers}}' "$image" | sha256sum
done
images=$(mktemp -d)
docker save -o "$images/efl-images.tar" "$FRR_IMAGE" "$HOST_IMAGE"
echo "$images/efl-images.tar"
```

Copy the archive to the EVE VM. In an EVE root shell, define `dc` as a function for EVE's local Docker client (section 14.6.1). EVE also ships `dc` as an alias, and bash cannot define a function under an alias name, so the block removes the alias first. Then load the archive and print the same digests. Both lines must match the repository machine.

```bash
unalias dc 2>/dev/null || true
dc() { docker -H tcp://127.0.0.1:4243 "$@"; }
dc image load -i efl-images.tar
for image in evpn-fabric-lab/frr:10.7.1-1 evpn-fabric-lab/host:0.15-1; do
    printf '%s ' "$image"; dc image inspect --format '{{json .RootFS.Layers}}' "$image" | sha256sum
done
```

Build the host image that EVE can start. It has the same 15 layers as the pinned host image and changes only the command. The trials built it with this exact Dockerfile and command. EVE's Docker has no BuildKit.

```bash
build=$(mktemp -d)
printf '%s\n' 'FROM evpn-fabric-lab/host:0.15-1' 'CMD ["/bin/sleep", "infinity"]' > "$build/Dockerfile"
DOCKER_BUILDKIT=0 docker -H tcp://127.0.0.1:4243 build -t evpn-fabric-lab/host:0.15-1-eve-abscmd "$build"
dc image inspect --format '{{json .RootFS.Layers}}' evpn-fabric-lab/host:0.15-1-eve-abscmd | sha256sum
```

The last digest must equal the one for `evpn-fabric-lab/host:0.15-1`.

## Smoke test two FRR nodes

Before the full fabric, create a lab with two `docker` nodes from `evpn-fabric-lab/frr:10.7.1-1` and one link between their port 1. Start both and open each console, or use `dc exec` from the EVE shell. Record the versions on each node.

```bash
vtysh -c 'show version'
ip -V
bridge -V
uname -r
ip -br link
ps -e -o args
```

The trial printed FRRouting 10.7.1, iproute2 6.15.0 and kernel `7.1.1-eve-ksm+`, with FRR already running. Then test the VXLAN device that every leaf uses. The cleanup runs only if `ip link add` succeeds, so an existing `vxt` is never deleted.

```bash
(
    ip link add vxt type vxlan local 10.254.0.99 dstport 4789 nolearning external vnifilter || exit 1
    trap 'ip link del vxt' EXIT
    bridge vni add dev vxt vni 10010 && bridge -j vni show dev vxt
)
```

The trial printed `[{"ifname":"vxt","vnis":[{"vni":10010}]}]`. Give each `eth1` MTU 1600 and one address of `10.99.0.0/31`, then send a 1600-byte packet with DF set. In the trial, `ping -c 3 -M do -s 1572 10.99.0.1` got 3 of 3 replies.

## Build the lab in EVE

On the repository machine, render the plan and copy the whole profile directory to the EVE VM.

```bash
make eve-plan LAB=03-evpn-l2 EVE_PROFILE=base
ls build/eve/03-evpn-l2/base
```

Use `EVE_PROFILE=leaf3` for the 7-node lab. Each router directory holds `bootstrap.sh` and `frr.conf`. Each host directory holds `bootstrap.sh`. `wiring.md` lists the cabling, with empty EVE ID and EVE port columns. If you want to fill them in, copy the table to a name of your own first. `make eve-plan` refuses to overwrite a generated file that you edited.

```bash
copy=~/efl-eve-base.md
if [ -e "$copy" ]; then echo "$copy exists; keep it or choose another name" >&2; else cp build/eve/03-evpn-l2/base/wiring.md "$copy"; fi
```

Create a new lab and add the nodes in this order, so the EVE IDs match the table. Each node uses the `docker` template, telnet console, 1 CPU and 512 MB RAM. Its number of Ethernet ports includes port 0. The trials created these objects one at a time through EVE's documented REST API. The web interface exposes the same fields.

| EVE ID in `base` | EVE ID in `leaf3` | Node | Image | Ports | Connected ports |
| ---: | ---: | --- | --- | ---: | --- |
| 1 | 1 | spine1 | `evpn-fabric-lab/frr:10.7.1-1` | 3 in `base`, 4 in `leaf3` | 1, 2, and 3 in `leaf3` |
| 2 | 2 | spine2 | `evpn-fabric-lab/frr:10.7.1-1` | 3 in `base`, 4 in `leaf3` | 1, 2, and 3 in `leaf3` |
| 3 | 3 | leaf1 | `evpn-fabric-lab/frr:10.7.1-1` | 4 | 1, 2, 3 |
| 4 | 4 | leaf2 | `evpn-fabric-lab/frr:10.7.1-1` | 4 | 1, 2, 3 |
| | 5 | leaf3 | `evpn-fabric-lab/frr:10.7.1-1` | 3 | 1, 2 |
| 5 | 6 | hosta | `evpn-fabric-lab/host:0.15-1-eve-abscmd` | 2 | 1 |
| 6 | 7 | hostb | `evpn-fabric-lab/host:0.15-1-eve-abscmd` | 2 | 1 |

Add one network of type bridge for each row of the plan's cabling table, and connect exactly its two ports. Port N is `ethN`, so `spine1 eth2` to `leaf2 eth1` joins spine1 port 2 and leaf2 port 1. Leave port 0 unconnected. Do not attach Cloud0, a pnet network or NAT to these nodes.

## Apply the plan to each node

Copy the profile directory to the EVE VM. In the EVE root shell, set the lab and the plan directory. EVE names each container `<lab UUID>-0-<EVE ID>`. Find the UUID in the `id` attribute of the lab's `.unl` file under `/opt/unetlab/labs/`, and paste it between the quotes.

```bash
unalias dc 2>/dev/null || true
dc() { docker -H tcp://127.0.0.1:4243 "$@"; }
lab=''
plan="$HOME/efl-plan/base"
dc ps --format '{{.Names}}' | grep -c -- "^$lab-0-"
```

Start every node of the lab, and check that the count equals the number of nodes. The function below applies one node. It mirrors the sequence the trials used. It stops at the first gate that fails and changes nothing before all gates pass.

- The container's hostname must equal the plan node.
- The node must be clean: no `br0` or `vx0`, no IPv4 address besides loopback, and MTU 1500 on each fabric port.
- A router must run exactly one each of `watchfrr`, `mgmtd`, `zebra`, `bgpd` and `staticd`, and read `ip_forward` as 1. A host must read `disable_ipv6` on `eth1` as 1.
- The Linux part is the plan's `bootstrap.sh` without its `sysctl -w` lines and without everything from `cp /efl/frr.conf` on.
- `full` mode also loads `frr.conf` into the running FRR. It checks the file first, then applies it and saves it with `write memory`. `linux` mode never touches FRR.

```bash
apply_node() (
    set -eu
    id=$1 node=$2 mode=$3
    shift 3
    c=$lab-0-$id dir=$plan/$node
    fail() { echo "refusing $node ($c): $*" >&2; exit 1; }
    case "$mode" in full|linux) ;; *) fail "mode must be full or linux";; esac
    [ -f "$dir/bootstrap.sh" ] || fail "no $dir/bootstrap.sh"
    [ "$(dc exec "$c" hostname)" = "$node" ] || fail "hostname differs"
    if dc exec "$c" ip link show dev br0 >/dev/null 2>&1 || dc exec "$c" ip link show dev vx0 >/dev/null 2>&1; then fail "br0 or vx0 exists"; fi
    addrs=$(dc exec "$c" ip -4 -o addr show) || fail "cannot read addresses"
    [ -z "$(printf '%s\n' "$addrs" | grep -v ' lo ' || true)" ] || fail "addresses present"
    for port in "$@"; do
        [ "$(dc exec "$c" cat "/sys/class/net/$port/mtu")" = 1500 ] || fail "$port MTU is not 1500"
    done
    if [ -f "$dir/frr.conf" ]; then
        daemons=$(dc exec "$c" ps -e -o args | awk '$1 ~ /^\/usr\/lib\/frr\/(watchfrr|mgmtd|zebra|bgpd|staticd)$/ {print $1}' | sort | uniq -c)
        [ "$(printf '%s\n' "$daemons" | awk '$1 == 1' | wc -l)" = 5 ] && [ "$(printf '%s\n' "$daemons" | wc -l)" = 5 ] || fail "FRR daemons: $daemons"
        [ "$(dc exec "$c" cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || fail "ip_forward is not 1"
    else
        [ "$(dc exec "$c" cat /proc/sys/net/ipv6/conf/eth1/disable_ipv6)" = 1 ] || fail "eth1 IPv6 is enabled"
    fi
    sed -e '/^sysctl -w /d' -e '/^cp \/efl\/frr.conf/,$d' "$dir/bootstrap.sh" | dc exec -i "$c" sh -s
    for port in "$@"; do dc exec "$c" ip link set dev "$port" mtu 1600; done
    if [ "$mode" = full ] && [ -f "$dir/frr.conf" ]; then
        dc cp "$dir/frr.conf" "$c:/tmp/efl-frr.conf"
        dc exec "$c" vtysh -C -f /tmp/efl-frr.conf
        dc exec "$c" vtysh -f /tmp/efl-frr.conf
        dc exec "$c" vtysh -c 'write memory'
    fi
    echo "applied $node in $mode mode"
)
```

After a new build or an import, apply every node in `full` mode. The arguments after the mode are the node's fabric ports.

```bash
apply_node 1 spine1 full eth1 eth2
apply_node 2 spine2 full eth1 eth2
apply_node 3 leaf1 full eth1 eth2
apply_node 4 leaf2 full eth1 eth2
apply_node 5 hosta full
apply_node 6 hostb full
```

For `leaf3`, set `plan="$HOME/efl-plan/leaf3"` and use the leaf3 IDs. Spines have three fabric ports there. Leaf3's bootstrap brings `vx0` up, so take it down right after.

```bash
apply_node 1 spine1 full eth1 eth2 eth3
apply_node 2 spine2 full eth1 eth2 eth3
apply_node 3 leaf1 full eth1 eth2
apply_node 4 leaf2 full eth1 eth2
apply_node 5 leaf3 full eth1 eth2
apply_node 6 hosta full
apply_node 7 hostb full
dc exec "$lab-0-5" ip link set dev vx0 down
```

If a gate refuses after another node was applied, do not rerun the applied node. Stop that node in EVE, start it again, and apply it in the mode that matches its FRR state. A node that already holds the lab's FRR config after a stop and start needs `linux` mode.

## Verify from leaf1

Wait a few seconds for the sessions, then read leaf1. In `base`, leaf1 is `$lab-0-3` and hosta is `$lab-0-5`.

```bash
leaf1=$lab-0-3 hosta=$lab-0-5
dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn summary'
dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route type 3'
dc exec "$leaf1" bridge fdb show dev vx0
dc exec "$leaf1" ip -br link
```

| What | Expected on leaf1, as recorded |
| --- | --- |
| EVPN sessions | Two, to `10.255.0.1` and `10.255.0.2`, both established. Each spine also has two underlay and two overlay sessions |
| leaf2's Type 3 route `[3]:[0]:[32]:[10.254.0.12]` | Two paths, one through each spine, next hop `10.254.0.12`, local preference 175, empty AS path |
| All-zero `vx0` row | One, with `dst 10.254.0.12` |
| Port MTU | `eth1` and `eth2` 1600, `eth3` 1500 |

Two reflected paths still give one VXLAN destination. Next, send full-size frames from hosta and capture them on leaf1.

```bash
for port in eth2 eth1; do
    dc exec -d "$leaf1" timeout 14 tcpdump -i "$port" -nn -U -w "/tmp/df-$port.pcap" 'udp port 4789'
done
sleep 2
dc exec "$hosta" ping -c 5 -M do -s 1472 192.168.10.12
sleep 13
for port in eth2 eth1; do echo "== $port"; dc exec "$leaf1" tcpdump -nn -r "/tmp/df-$port.pcap"; done
```

The trials got 5 of 5 replies each time. One uplink carried 10 VXLAN frames in VNI 10010 between `10.254.0.11` and `10.254.0.12`, 1564 bytes each, and the other carried none. On `eth3` the same echoes were 1514-byte frames. Nothing was fragmented. Which uplink carries the flow can change between runs.

After that ping, read the Type 2 routes and the MAC tables.

```bash
dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route type 2'
dc exec "$leaf1" vtysh -c 'show evpn mac vni 10010'
```

Leaf1 held hosta's route `[2]:[0]:[48]:[02:00:00:00:10:11]` as local, and hostb's MAC-only route `[2]:[0]:[48]:[02:00:00:00:10:12]` under RD `10.255.0.12:10010` through both spines. Zebra listed two MACs and no ARP or ND entries. hostb's FDB row pointed at `vx0` with `dst 10.254.0.12`.

## Add leaf3 and move vx0

Stop every node of the base lab, start the `leaf3` lab and apply it as above. In that lab, leaf1 is `$lab-0-3`, leaf2 `$lab-0-4`, leaf3 `$lab-0-5`, hosta `$lab-0-6` and hostb `$lab-0-7`. Ping hostb from hosta once so that both host MACs are learned. Then move `vx0` on leaf3 and read leaf1 after each step.

```bash
leaf1=$lab-0-3 leaf3=$lab-0-5 hosta=$lab-0-6
dc exec "$hosta" ping -c 3 192.168.10.12
dc exec "$leaf1" bridge fdb show dev vx0 | grep 00:00:00:00:00:00
dc exec "$leaf3" ip link set dev vx0 up
sleep 3
dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route type 3'
dc exec "$leaf1" bridge fdb show dev vx0 | grep 00:00:00:00:00:00
```

| leaf3 `vx0` | All-zero `vx0` rows on leaf1 | On leaf2 | leaf3's Type 3 route on leaf1 and leaf2 |
| --- | --- | --- | --- |
| down | `10.254.0.12` | `10.254.0.11` | absent |
| up | `10.254.0.12`, `10.254.0.14` | `10.254.0.11`, `10.254.0.14` | two paths through the spines, next hop `10.254.0.14`, local preference 175, empty AS path |
| down again | `10.254.0.12` | `10.254.0.11` | absent |

Leaf1 and leaf2 updated within the first one-second poll in each trial. In every phase, leaf1's Type 2 routes were exactly hosta's and hostb's MAC-only routes, its FDB and Zebra held exactly those two MACs, and leaf3 originated no Type 2 route. Leaf3 originated only `[3]:[0]:[32]:[10.254.0.14]`, and only while `vx0` was up.

While `vx0` is up, prove that leaf3 is on the flood list.

```bash
for port in eth1 eth2; do
    dc exec -d "$leaf3" timeout 10 tcpdump -i "$port" -nn -U -w "/tmp/bcast-$port.pcap" 'udp port 4789 and src host 10.254.0.11 and dst host 10.254.0.14'
done
sleep 2
dc exec "$hosta" arping -b -s 192.168.10.11 -c 3 -w 4 -I eth1 192.168.10.12
sleep 9
for port in eth1 eth2; do echo "== $port"; dc exec "$leaf3" tcpdump -nn -r "/tmp/bcast-$port.pcap"; done
```

In each trial, `arping` sent 3 broadcasts and got 3 replies from hostb. Leaf3 captured exactly 3 ARP requests in VNI 10010 from `10.254.0.11`, all on one uplink. Take `vx0` down again with `dc exec "$leaf3" ip link set dev vx0 down`. After that, hosta still reached hostb 3 of 3.

## Stop, start and reimport

| Event | What stays | What you run |
| --- | --- | --- |
| Stop and start every node | The same containers and FRR's saved config | `apply_node` in `linux` mode for every node, then `vx0` down on leaf3 |
| Export the lab and import it (sections 7.2.2.5 and 7.2.2.6) | Only the topology. The imported lab gets a new UUID and new containers with no FRR config | Set `lab` to the new UUID, then `apply_node` in `full` mode for every node |

The exported ZIP held only the lab's `.unl` file. It carried no image, no node files, no FRR config and no addresses. Move images separately (section 14.8). EVE's per-node config export does not support these Docker nodes.

Stop all nodes in EVE when you finish. A stop removes the lab's kernel state from every node.
