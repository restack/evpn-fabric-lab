# Lab 03 on EVE-NG · Run the fabric on EVE Docker nodes

How does the Lab 03 fabric behave when every router and host is an EVE-NG Docker node?

This page builds the Lab 03 fabric inside one EVE-NG VM and repeats the third-VTEP experiment there. The normal path imports a packaged topology ZIP and restores each node with the packaged `restore.py`. It applies only to the versions that were tested: EVE-NG 7.4.0-2 Freemium with its kernel `7.1.1-eve-ksm+` and Docker 29.5.2, the pinned images `evpn-fabric-lab/frr:10.7.1-1` and `evpn-fabric-lab/host:0.15-1`, and plans rendered at revision `4cbbec5`. The [native EVE record](../../docs/integration-results.md#lab-03-native-eve-runs) lists what the manual runs showed. The results quoted below come from those manual runs. Read [Lab 03 on EVE-NG](eve-ng.md) first for the hybrid experiment. Docker nodes run EVE's kernel, so these results form a separate population from the Containerlab runs. Compare them with pinned runs only after the [FRR upgrade recheck](../../docs/adr/0001-bgp-peering.md#recheck-an-frr-upgrade). Section numbers refer to the [EVE-NG Professional Cookbook 7.4](https://www.eve-ng.net/wp-content/uploads/2026/06/EVE-PE-BOOK-7.4-2026.pdf).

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
| Files arrive through `/efl` | There is no `/efl`. `restore.py` feeds each node over EVE's local Docker client |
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

Copy the archive to the EVE VM. In an EVE root shell, define `dc` once as EVE's local Docker client (section 14.6.1). EVE also ships `dc` as an alias, and bash cannot define a function under an alias name, so remove the alias first. Every later command on this page uses this `dc`. Then load the archive and print the same digests. Both lines must match the repository machine.

```bash
unalias dc 2>/dev/null || true
dc() { docker -H tcp://127.0.0.1:4243 "$@"; }
dc image load -i efl-images.tar
for image in evpn-fabric-lab/frr:10.7.1-1 evpn-fabric-lab/host:0.15-1; do
    printf '%s ' "$image"; dc image inspect --format '{{json .RootFS.Layers}}' "$image" | sha256sum
done
```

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

## Package the lab

On the repository machine, package one profile. `make eve-export` writes two files and prints the SHA-256 of each.

```bash
make eve-export LAB=03-evpn-l2 EVE_PROFILE=base
```

| File in `build/eve/03-evpn-l2/base/export/` | What it holds |
| --- | --- |
| `efl-native-base.zip` | One stored file, `efl-native-base.unl`. It is the topology that EVE exported in the manual trial, with no lab UUID, images, node files, FRR config, keys or accounts |
| `efl-native-base-setup.tar` | One folder, `efl-native-base/`. It holds a fresh plan (`manifest.json`, `wiring.md`, `.eve-plan.json`, each node's `bootstrap.sh` and the routers' `frr.conf`), `restore.py` and `host/Dockerfile` |

Use `EVE_PROFILE=leaf3` for the 7-node lab. Its files are `efl-native-leaf3.zip` and `efl-native-leaf3-setup.tar`. Copy the ZIP to the machine that runs your browser and the TAR to the EVE VM. Keep the hashes that `make eve-export` printed.

## Import the ZIP

In the EVE web interface, create a new folder and import the ZIP there without unzipping it (section 7.2.2.6). Open the imported lab. EVE assigns the lab's UUID at that first open. In the recorded import, each imported file was byte-identical to its ZIP entry until that first open, and the UUID was the only change after it.

## Unpack the setup

In a new EVE root shell, define `dc` again with the two lines from [Move the images to EVE](#move-the-images-to-eve). Check the TAR against the hash that `make eve-export` printed, then unpack it into a new private directory. Never unpack over an earlier copy.

```bash
sha256sum efl-native-base-setup.tar
work=$(mktemp -d)
tar -xf efl-native-base-setup.tar -C "$work"
cd "$work/efl-native-base"
```

Build the host image that EVE can start, once per EVE VM, from the unpacked `host/Dockerfile`. It has the same 15 layers as the pinned host image and changes only the command. EVE's Docker has no BuildKit.

```bash
DOCKER_BUILDKIT=0 dc build -t evpn-fabric-lab/host:0.15-1-eve-abscmd host
dc image inspect --format '{{json .RootFS.Layers}}' evpn-fabric-lab/host:0.15-1-eve-abscmd | sha256sum
```

The digest must equal the one for `evpn-fabric-lab/host:0.15-1`.

## Apply the plan to each node

Stop every node of any other lab, then start every node of the imported lab. EVE names each Docker node `<lab UUID>-0-<EVE ID>`. The `0` is the admin pod, and this page and `restore.py` work only with pod 0. The UUID names the lab, not a node. With only this lab running, list the UUIDs of the running pod-0 nodes. It must print exactly one.

```bash
dc ps --format '{{.Names}}' | sed -n 's/^\([0-9a-f-]\{36\}\)-0-[0-9]*$/\1/p' | sort -u
```

Paste that UUID between the quotes and check its shape before you use it.

```bash
LAB_UUID=''
printf '%s\n' "$LAB_UUID" | grep -Eqx '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' && echo "LAB_UUID looks valid"
dc ps --format '{{.Names}}' | grep -c -- "^${LAB_UUID:?set LAB_UUID}-0-"
```

The count must equal the number of nodes in the profile. Run `restore.py` from the unpacked folder. `--check` only reads. It checks every node's identity, isolation, ports, sysctls, FRR daemons and the plan files against `.eve-plan.json`, then exits without a change. Run it first, then the same command without `--check`.

```bash
python3 restore.py --lab-id "${LAB_UUID:?set LAB_UUID}" --mode full --check
python3 restore.py --lab-id "${LAB_UUID:?set LAB_UUID}" --mode full
```

| Mode | When | What it changes |
| --- | --- | --- |
| `full` | Right after a fresh import and first start | Checks every router's `frr.conf` with `vtysh -C -f` first. Then it applies each node's Linux part and MTU, loads FRR into the running daemons and saves it with `write memory` |
| `linux` | After you stop and start every node of a lab that `full` restored | The Linux part and MTU only. It requires the plan's BGP lines in the running FRR and never writes FRR |

`restore.py` refuses `full` on a lab whose FRR already has `router bgp`, and refuses `linux` on one that lacks it. It never starts, stops, wipes or creates a container. It checks node state only, not BGP sessions or packets. Check those yourself from leaf1, as the next section shows.

If it exits 1, stop there and keep the lab as it is for inspection. Its message names the nodes it changed and the recovery. A refusal before any change needs only the reported fix and the same command again. If it failed after sending FRR, do not rerun it on that lab. Import a fresh copy of the ZIP into another folder and start again with the new UUID.

In the `leaf3` lab, `restore.py` leaves leaf3's `vx0` up. As a separate step after each successful restore, take it down to reach the experiment's starting state. Node 5 is leaf3 only in this lab. In `base`, node 5 is hosta.

```bash
dc exec "${LAB_UUID:?set LAB_UUID}-0-5" ip link set dev vx0 down
```

## Verify from leaf1

Wait a few seconds for the sessions. Set the node names for your profile. The hosts are 5 and 6 in `base` and 6 and 7 in `leaf3`.

```bash
PROFILE=base
leaf1=${LAB_UUID:?set LAB_UUID}-0-3
case "$PROFILE" in
    base) hosta=$LAB_UUID-0-5 hostb=$LAB_UUID-0-6 ;;
    leaf3) hosta=$LAB_UUID-0-6 hostb=$LAB_UUID-0-7 ;;
    *) echo "PROFILE must be base or leaf3" >&2 ;;
esac
dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn summary'
dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route detail type 3'
dc exec "$leaf1" bridge fdb show dev vx0
dc exec "$leaf1" ip -br link
```

The summary shows the sessions only. The route detail shows each path's reflector, next hop, local preference and AS path. `bridge fdb show dev vx0` shows both the all-zero flood rows and the unicast rows with their VXLAN destination.

| What | Recorded on leaf1 in the manual trials |
| --- | --- |
| EVPN sessions | Two, to `10.255.0.1` and `10.255.0.2`, both established. Each spine also had two underlay and two overlay sessions |
| leaf2's Type 3 route `[3]:[0]:[32]:[10.254.0.12]` | Two paths, one through each spine, next hop `10.254.0.12`, local preference 175, empty AS path |
| All-zero `vx0` row | One, with `dst 10.254.0.12` |
| Port MTU | `eth1` and `eth2` 1600, `eth3` 1500 |

Two reflected paths still give one VXLAN destination. Next, send full-size frames from hosta with DF set and capture them on leaf1.

```bash
for port in eth2 eth1; do
    dc exec -d "$leaf1" timeout 14 tcpdump -i "$port" -nn -U -w "/tmp/df-$port.pcap" 'udp port 4789'
done
sleep 2
dc exec "$hosta" ping -c 5 -M do -s 1472 192.168.10.12
sleep 13
for port in eth2 eth1; do echo "== $port"; dc exec "$leaf1" tcpdump -nn -r "/tmp/df-$port.pcap"; done
```

Each manual trial got 5 of 5 replies. In the base lab, each capture carried the ten echoes on one selected uplink, in VNI 10010 between `10.254.0.11` and `10.254.0.12` as 1564-byte frames. Some captures also held ARP frames. On `eth3` the echoes were 1514-byte frames. The inner echo requests had DF set, the outer VXLAN packets did not, and nothing was fragmented. After the leaf3 import, the requests used `eth1` and the replies `eth2`. Which uplink carries a flow can change between runs.

After that ping, read the Type 2 routes and the MAC tables.

```bash
dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route type 2'
dc exec "$leaf1" vtysh -c 'show evpn mac vni 10010'
```

Leaf1 held hosta's route `[2]:[0]:[48]:[02:00:00:00:10:11]` as local, and hostb's MAC-only route `[2]:[0]:[48]:[02:00:00:00:10:12]` under RD `10.255.0.12:10010` through both spines. Zebra listed two MACs and no ARP or ND entries. hostb's unicast row on `vx0` had `dst 10.254.0.12`.

## Add leaf3 and move vx0

Stop every node of the base lab. Import, start and restore the `leaf3` lab, and take leaf3's `vx0` down as above. Set `PROFILE=leaf3` and the node names again. In this lab, leaf3 is node 5. Ping hostb from hosta once so that both host MACs are learned. Then move `vx0` on leaf3 and read leaf1 after each step.

```bash
leaf3=${LAB_UUID:?set LAB_UUID}-0-5
dc exec "$hosta" ping -c 3 192.168.10.12
dc exec "$leaf1" bridge fdb show dev vx0
dc exec "$leaf3" ip link set dev vx0 up
sleep 3
dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route detail type 3'
dc exec "$leaf1" bridge fdb show dev vx0
```

| leaf3 `vx0` | All-zero `vx0` rows on leaf1 | On leaf2 | leaf3's Type 3 route on leaf1 and leaf2 |
| --- | --- | --- | --- |
| down | `10.254.0.12` | `10.254.0.11` | absent |
| up | `10.254.0.12`, `10.254.0.14` | `10.254.0.11`, `10.254.0.14` | two paths through the spines, next hop `10.254.0.14`, local preference 175, empty AS path |
| down again | `10.254.0.12` | `10.254.0.11` | absent |

Leaf1 and leaf2 updated within the first one-second poll in each manual trial. In every phase, leaf1's Type 2 routes were exactly hosta's and hostb's MAC-only routes, its FDB and Zebra held exactly those two MACs, and leaf3 originated no Type 2 route. Leaf3 originated only `[3]:[0]:[32]:[10.254.0.14]`, and only while `vx0` was up.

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

In each manual trial, `arping` sent 3 broadcasts and got 3 replies from hostb. Leaf3 captured exactly 3 ARP requests in VNI 10010 from `10.254.0.11`, all on one uplink. Take `vx0` down again with `dc exec "$leaf3" ip link set dev vx0 down`. After that, hosta still reached hostb 3 of 3.

## Stop, start and reimport

| Event | What stays | What you run |
| --- | --- | --- |
| Stop and start every node | The same containers and FRR's saved config | `python3 restore.py --lab-id "$LAB_UUID" --mode linux`, then `vx0` down on leaf3 in the `leaf3` lab |
| Import the ZIP again (sections 7.2.2.5 and 7.2.2.6) | Only the topology. The imported lab gets a new UUID and new containers with no FRR config | A fresh setup folder, the new UUID and `--mode full` |

EVE's per-node config export does not support these Docker nodes, so the ZIP never carries node state. Move images separately (section 14.8). Stop all nodes in EVE when you finish. A stop removes the lab's kernel state from every node.

## Build the lab in EVE

You can also build the topology by hand instead of importing the ZIP. Render the plan on the repository machine. `wiring.md` lists the cabling, with empty EVE ID and EVE port columns. If you want to fill them in, copy the table to a name of your own first. `make eve-plan` refuses to overwrite a generated file that you edited.

```bash
make eve-plan LAB=03-evpn-l2 EVE_PROFILE=base
copy=~/efl-eve-base.md
if [ -e "$copy" ]; then echo "$copy exists; keep it or choose another name" >&2; else cp build/eve/03-evpn-l2/base/wiring.md "$copy"; fi
```

Create a new lab and add the nodes in this order, so the EVE IDs match the table. `restore.py` requires these IDs. Each node uses the `docker` template, telnet console, 1 CPU and 512 MB RAM. Its number of Ethernet ports includes port 0. The manual trials created these objects one at a time through EVE's documented REST API. The web interface exposes the same fields.

| EVE ID in `base` | EVE ID in `leaf3` | Node | Image | Ports | Connected ports |
| ---: | ---: | --- | --- | ---: | --- |
| 1 | 1 | spine1 | `evpn-fabric-lab/frr:10.7.1-1` | 3 in `base`, 4 in `leaf3` | 1, 2, and 3 in `leaf3` |
| 2 | 2 | spine2 | `evpn-fabric-lab/frr:10.7.1-1` | 3 in `base`, 4 in `leaf3` | 1, 2, and 3 in `leaf3` |
| 3 | 3 | leaf1 | `evpn-fabric-lab/frr:10.7.1-1` | 4 | 1, 2, 3 |
| 4 | 4 | leaf2 | `evpn-fabric-lab/frr:10.7.1-1` | 4 | 1, 2, 3 |
| | 5 | leaf3 | `evpn-fabric-lab/frr:10.7.1-1` | 3 | 1, 2 |
| 5 | 6 | hosta | `evpn-fabric-lab/host:0.15-1-eve-abscmd` | 2 | 1 |
| 6 | 7 | hostb | `evpn-fabric-lab/host:0.15-1-eve-abscmd` | 2 | 1 |

Add one network of type bridge for each row of the plan's cabling table, and connect exactly its two ports. Port N is `ethN`, so `spine1 eth2` to `leaf2 eth1` joins spine1 port 2 and leaf2 port 1. Leave port 0 unconnected. Do not attach Cloud0, a pnet network or NAT to these nodes. A hand-built lab has its own UUID, which you read the same way, and you restore it with the setup TAR as above.
