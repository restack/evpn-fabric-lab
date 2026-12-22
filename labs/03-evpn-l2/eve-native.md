# Lab 03 on EVE-NG · Run the fabric on EVE Docker nodes

How does the Lab 03 fabric behave when every router and host is an EVE-NG Docker node?

This page builds the Lab 03 fabric inside one EVE-NG VM and repeats the third-VTEP experiment there. Start that VM as in [Start the EVE VM](eve-ng.md#start-the-eve-vm). This lab needs no second adapter on the EVE VM. The normal path imports a packaged topology ZIP and restores each node with the packaged `restore.py`. Read [Lab 03 on EVE-NG](eve-ng.md) first for the hybrid experiment. Section numbers refer to the [EVE-NG Professional Cookbook 7.4](https://www.eve-ng.net/wp-content/uploads/2026/06/EVE-PE-BOOK-7.4-2026.pdf).

The trials used EVE-NG 7.4.0-2 Freemium, kernel `7.1.1-eve-ksm+`, Docker 29.5.2 and admin pod 0. The pinned images were `evpn-fabric-lab/frr:10.7.1-1` and `evpn-fabric-lab/host:0.15-1`, with the host command change below. The [native EVE record](../../docs/integration-results.md#lab-03-native-eve-runs) describes the original runs.

- The manual runs used a scratch helper and EVE's REST API with plans from revision `4cbbec5`. They found the EVE differences below and produced the topology inside the ZIP.
- The first packaged trial at `1d17ef3` used the REST API to import and start the labs. Helpers unpacked the TARs and checked each restore. The host image was already built.
- The [v0.3.1 verification run](../../docs/integration-results.md#eve-verification-for-v031) used the ZIPs and updated setup TARs below. Both profiles passed `full` on fresh imports and `linux` after a stop and start. The restart check caught a wrong import RT on leaf1 before changing Linux state.

The trials exercised the packaged helpers. The web import steps were outside the runs. The TAR hash check, UUID check and node-name guard were tested offline with a stand-in for `dc`.

Docker nodes run EVE's kernel, so these results form a separate population from the Containerlab runs. Compare them with pinned runs only after the [FRR upgrade recheck](../../docs/adr/0001-bgp-peering.md#recheck-an-frr-upgrade).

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

This optional test comes from the manual runs. Create a lab with two `docker` nodes from `evpn-fabric-lab/frr:10.7.1-1` and one link between their port 1. Start both and open each console, or use `dc exec` from the EVE shell. Record the versions on each node.

```bash
vtysh -c 'show version'
ip -V
bridge -V
uname -r
ip -br link
ps -e -o args
```

The manual trial printed FRRouting 10.7.1, iproute2 6.15.0 and kernel `7.1.1-eve-ksm+`, with FRR already running. Then test the VXLAN device that every leaf uses. The cleanup runs only if `ip link add` succeeds, so an existing `vxt` is never deleted.

```bash
(
    ip link add vxt type vxlan local 10.254.0.99 dstport 4789 nolearning external vnifilter || exit 1
    trap 'ip link del vxt' EXIT
    bridge vni add dev vxt vni 10010 && bridge -j vni show dev vxt
)
```

The trial printed `[{"ifname":"vxt","vnis":[{"vni":10010}]}]`. Give each `eth1` MTU 1600 and one address of `10.99.0.0/31`, then send a 1600-byte packet with DF set. In the trial, `ping -c 3 -M do -s 1572 10.99.0.1` got 3 of 3 replies.

## Package the lab

On the repository machine, package each profile. `make eve-export` writes two files per profile and prints the SHA-256 of each.

```bash
make eve-export LAB=03-evpn-l2 EVE_PROFILE=base
make eve-export LAB=03-evpn-l2 EVE_PROFILE=leaf3
```

| File in `build/eve/03-evpn-l2/<profile>/export/` | What it holds |
| --- | --- |
| `efl-native-<profile>.zip` | One stored file, `efl-native-<profile>.unl`. It is the topology that EVE exported in the manual runs, with no lab UUID, images, node files, FRR config, keys or accounts |
| `efl-native-<profile>-setup.tar` | One folder, `efl-native-<profile>/`. It holds a fresh plan (`manifest.json`, `wiring.md`, `.eve-plan.json`, each node's `bootstrap.sh` and the routers' `frr.conf`), `restore.py` and `host/Dockerfile` |

Use the following hashes for this checkout. If you have an earlier export, rebuild and transfer the setup TAR for your profile. The topology ZIPs are unchanged.

| File | SHA-256 |
| --- | --- |
| `efl-native-base.zip` | `25f42ea533f8a003244563925144dd8a46f41aaf007271976ba8546ff7beb2cd` |
| `efl-native-base-setup.tar` | `84d1082e42a09a2c5962ea4bc4493bd23486835900f46609c2032d7e38a1a809` |
| `efl-native-leaf3.zip` | `6a2a5470854ec5efe74bb192fd19b7a071533b6e1f7163d39c10207540caa4e8` |
| `efl-native-leaf3-setup.tar` | `6f1c7f1456a3aeb1e4362d313f815e2e8a7d7d3d0c3fd8dce4f34c3ee881e50d` |

If your export prints a different hash, your files differ from the tested ones. Copy the ZIP to the machine that runs your browser and the TAR to the EVE VM.

## Import the ZIP

In the EVE web interface, create a new folder and import the ZIP there without unzipping it (section 7.2.2.6). Open the imported lab once. EVE assigns the lab's UUID at that first open.

Check the wiring before starting the nodes. In the `base` lab, each leaf connects to both spines and uses `eth3` for its host. Read the names below the icons. In this EVE-NG 7.4.0-2 Freemium screenshot, all six Docker nodes use the same router icon, including hosta and hostb.

![The base lab in EVE-NG shows spine1 and spine2 above leaf1 and leaf2, with hosta below leaf1 and hostb below leaf2.](images/eve-base.png)

The black squares next to the node names show that the nodes are stopped. If you imported the seven-node profile, compare it with the [leaf3 canvas](#add-leaf3-and-move-vx0).

The packaged trial made the same steps through EVE's REST API. It created a new folder, imported both ZIPs with `POST /api/import`, and opened each lab once. Before the first open, each imported file was byte-identical to its ZIP entry. After it, the lab UUID was the only change, and no container existed yet.

## Unpack the setup

In a new EVE root shell, define `dc` again with the two lines from [Move the images to EVE](#move-the-images-to-eve). Set `PROFILE` once for this shell. Every later block on this page reads it. The next block checks the TAR against its tested hash and unpacks it into a new private directory only if the hash matches. It never unpacks over an earlier copy.

```bash
PROFILE=base
case "$PROFILE" in
    base) tar_sha=84d1082e42a09a2c5962ea4bc4493bd23486835900f46609c2032d7e38a1a809 ;;
    leaf3) tar_sha=6f1c7f1456a3aeb1e4362d313f815e2e8a7d7d3d0c3fd8dce4f34c3ee881e50d ;;
    *) tar_sha= ; echo "PROFILE must be base or leaf3" >&2 ;;
esac
setup=efl-native-$PROFILE-setup.tar
[ -n "$tar_sha" ] && printf '%s  %s\n' "$tar_sha" "$setup" | sha256sum -c - &&
    work=$(mktemp -d) && tar -xf "$setup" -C "$work" && cd "$work/efl-native-$PROFILE" && pwd
```

It prints `efl-native-base-setup.tar: OK` and the new folder. A wrong profile, a missing TAR or a different hash stops it before `mktemp`. For the 7-node lab, set `PROFILE=leaf3` in a new shell.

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

Paste that UUID between the quotes. The check confirms its shape and that it names exactly the profile's number of running nodes.

```bash
LAB_UUID=''
case "$PROFILE" in base) want=6 ;; leaf3) want=7 ;; *) want=none ;; esac
printf '%s\n' "$LAB_UUID" | grep -Eqx '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' &&
    [ "$(dc ps --format '{{.Names}}' | grep -c -- "^$LAB_UUID-0-")" = "$want" ] && echo "LAB_UUID names $want running nodes"
```

Run `restore.py` from the unpacked folder. `--check` only reads. It checks every node's identity, isolation, ports, sysctls, FRR daemons and the plan files against `.eve-plan.json`, then exits without a change. The real run starts only if the check passes.

```bash
python3 restore.py --lab-id "${LAB_UUID:?set LAB_UUID}" --mode full --check &&
    python3 restore.py --lab-id "$LAB_UUID" --mode full
```

| Mode | When | What it changes |
| --- | --- | --- |
| `full` | Right after a fresh import and first start | Checks every router's `frr.conf` with `vtysh -C -f` first. Then it applies each node's Linux part and MTU, loads FRR into the running daemons and saves it with `write memory` |
| `linux` | After you stop and start every node of a lab that `full` restored | The Linux part and MTU only. It requires the plan's BGP lines in the running FRR and never writes FRR |

Use `full` on a fresh import. It refuses a router with an existing `router bgp` section and checks the configuration after applying it. Use `linux` after a stop and start. Before the first network change it compares each router's running configuration with its plan, including EVPN neighbors, route reflector clients, `advertise-all-vni` and each VNI's RD and import and export RTs. If a check reports a difference, inspect the named node and section before proceeding.

Both modes require freshly started nodes. The helper never starts, stops, wipes or creates containers. Check BGP sessions, routes and packets separately from leaf1 as shown below.

If it exits 1, stop there and keep the lab as it is for inspection. Its message names the nodes it changed and the recovery. A refusal before any change prints `No node's network or FRR state was changed.` and needs only the reported fix and the same command again. If it failed after sending FRR, do not rerun it on that lab. Import a fresh copy of the ZIP into another folder and start again with the new UUID.

Ctrl-C stops `restore.py` at once with exit 130. A command it already sent to a node may still finish inside that node, and nothing is rolled back. It prints the same recovery as a failure, for the nodes that may have changed.

Set the node names next. Each name is checked against the node's hostname, so a wrong UUID or profile sets `nodes_ok` to nothing. The commands that change a node run only when `nodes_ok` is 1.

```bash
efl_node() {
    c=${LAB_UUID:?set LAB_UUID}-0-$1
    [ "$(dc inspect -f '{{.Config.Hostname}}' "$c" 2>/dev/null)" = "$2" ] && echo "$c" || { echo "node $1 is not $2" >&2; return 1; }
}
nodes_ok=
case "$PROFILE" in
    base) leaf1=$(efl_node 3 leaf1) && hosta=$(efl_node 5 hosta) && hostb=$(efl_node 6 hostb) && nodes_ok=1 ;;
    leaf3) leaf1=$(efl_node 3 leaf1) && leaf3=$(efl_node 5 leaf3) && hosta=$(efl_node 6 hosta) && hostb=$(efl_node 7 hostb) && nodes_ok=1 ;;
    *) echo "PROFILE must be base or leaf3" >&2 ;;
esac
echo "nodes_ok=$nodes_ok"
```

In the `leaf3` lab, `restore.py` leaves leaf3's `vx0` up. As a separate step after each successful restore, take it down to reach the experiment's starting state. The guard skips it in the `base` lab, where node 5 is hosta.

```bash
[ "$PROFILE" = leaf3 ] && [ "$nodes_ok" = 1 ] && dc exec "$leaf3" ip link set dev vx0 down && echo "leaf3 vx0 down"
```

## Verify from leaf1

Wait a few seconds for the sessions, then read leaf1.

```bash
dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn summary'
dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route detail type 3'
dc exec "$leaf1" bridge fdb show dev vx0
dc exec "$leaf1" ip -br link
```

The summary shows the sessions only. The route detail shows each path's reflector, next hop, local preference and AS path. `bridge fdb show dev vx0` shows both the all-zero flood rows and the unicast rows with their VXLAN destination.

| What | Recorded on leaf1 in the manual runs and the packaged trial |
| --- | --- |
| EVPN sessions | Two, to `10.255.0.1` and `10.255.0.2`, both established. Each spine also had two underlay and two overlay neighbors established, or three of each in `leaf3` |
| leaf2's Type 3 route `[3]:[0]:[32]:[10.254.0.12]` | Two paths, one through each spine, next hop `10.254.0.12`, local preference 175, empty AS path |
| All-zero `vx0` row | One, with `dst 10.254.0.12` |
| Port MTU | `eth1` and `eth2` 1600, `eth3` 1500 |

Two reflected paths still give one VXLAN destination. Next, send full-size frames from hosta with DF set and capture them on leaf1. The captures stop by themselves after 14 seconds.

```bash
if [ "$nodes_ok" = 1 ]; then
    for port in eth2 eth1; do
        dc exec -d "$leaf1" timeout 14 tcpdump -i "$port" -nn -U -w "/tmp/df-$port.pcap" 'udp port 4789'
    done
    sleep 2
    dc exec "$hosta" ping -c 5 -M do -s 1472 192.168.10.12
    sleep 13
    for port in eth2 eth1; do echo "== $port"; dc exec "$leaf1" tcpdump -nn -r "/tmp/df-$port.pcap"; done
fi
```

Every run got 5 of 5 replies. The ten echoes crossed the uplinks in VNI 10010 between `10.254.0.11` and `10.254.0.12` as 1564-byte frames, and some captures also held ARP frames. On `eth3` the echoes were 1514-byte frames. The inner echo requests had DF set, the outer VXLAN packets did not, and nothing was fragmented. In the manual base runs and the packaged trial, one uplink carried all ten and the other none. After the manual leaf3 import, the requests used `eth1` and the replies `eth2`. Which uplink carries a flow can change between runs.

After that ping, read the Type 2 routes and the MAC tables.

```bash
dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route type 2'
dc exec "$leaf1" vtysh -c 'show evpn mac vni 10010'
```

Leaf1 held hosta's route `[2]:[0]:[48]:[02:00:00:00:10:11]` as local, and hostb's MAC-only route `[2]:[0]:[48]:[02:00:00:00:10:12]` under RD `10.255.0.12:10010` through both spines. Zebra listed two MACs and no ARP or ND entries. hostb's unicast row on `vx0` had `dst 10.254.0.12`.

## Add leaf3 and move vx0

Stop every node of the base lab. In a new shell with `PROFILE=leaf3`, unpack the leaf3 setup and import the `leaf3` lab. Look for leaf3 on the right. Its `eth1` connects to spine1's `eth3` and its `eth2` connects to spine2's `eth3`. Leave it without a host so that joining the VNI adds only a Type 3 route.

![The seven-node EVE-NG canvas has eight links. Leaf3 connects to both spines and has no host. Only leaf1 and leaf2 have access links.](images/eve-leaf3.png)

Start and restore the `leaf3` lab. Set the node names and take leaf3's `vx0` down as above. Ping hostb from hosta so that both host MACs are learned. Then bring `vx0` up on leaf3 and read leaf1.

```bash
if [ "$PROFILE" = leaf3 ] && [ "$nodes_ok" = 1 ]; then
    dc exec "$hosta" ping -c 3 192.168.10.12
    dc exec "$leaf1" bridge fdb show dev vx0
    dc exec "$leaf3" ip link set dev vx0 up
    sleep 3
    dc exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route detail type 3'
    dc exec "$leaf1" bridge fdb show dev vx0
fi
```

| leaf3 `vx0` | All-zero `vx0` rows on leaf1 | On leaf2 | leaf3's Type 3 route on leaf1 and leaf2 |
| --- | --- | --- | --- |
| down | `10.254.0.12` | `10.254.0.11` | absent |
| up | `10.254.0.12`, `10.254.0.14` | `10.254.0.11`, `10.254.0.14` | two paths through the spines, next hop `10.254.0.14`, local preference 175, empty AS path |
| down again | `10.254.0.12` | `10.254.0.11` | absent |

In every run, leaf1 and leaf2 already showed each row at the first or second poll after the change. The manual runs polled every second and the packaged trial every half second with whole-second timestamps, so this is an observation and not a measured convergence time. In every phase, leaf1's Type 2 routes were exactly hosta's and hostb's MAC-only routes, its FDB and Zebra held exactly those two MACs, and leaf3 originated no Type 2 route. Leaf3 originated only `[3]:[0]:[32]:[10.254.0.14]`, and only while `vx0` was up.

While `vx0` is up, prove that leaf3 is on the flood list. The captures stop by themselves after 10 seconds.

```bash
if [ "$PROFILE" = leaf3 ] && [ "$nodes_ok" = 1 ]; then
    for port in eth1 eth2; do
        dc exec -d "$leaf3" timeout 10 tcpdump -i "$port" -nn -U -w "/tmp/bcast-$port.pcap" 'udp port 4789 and src host 10.254.0.11 and dst host 10.254.0.14'
    done
    sleep 2
    dc exec "$hosta" arping -b -s 192.168.10.11 -c 3 -w 4 -I eth1 192.168.10.12
    sleep 9
    for port in eth1 eth2; do echo "== $port"; dc exec "$leaf3" tcpdump -nn -r "/tmp/bcast-$port.pcap"; done
fi
```

In every run, `arping` sent 3 broadcasts and got 3 replies from hostb. Leaf3 captured exactly 3 ARP requests in VNI 10010 from `10.254.0.11`, all on one uplink. Take `vx0` down again with the guarded command from [Apply the plan to each node](#apply-the-plan-to-each-node). After that, hosta still reached hostb 3 of 3.

### Replay the VTEP change offline

With the [offline environment](../../README.md#prepare-the-host), replay leaf1's recorded state from a manual leaf3 run. The test checks the 1, 2, 1 flood destinations, the two reflected Type 3 paths to `10.254.0.14`, the unchanged two host MACs and the three ARP broadcasts on leaf3. The [fixture notes](../../tests/fixtures/README.md#lab-03-eve-vpcs-attachment) describe the files.

```bash
.venv/bin/python -m pytest -q tests/unit/test_eve_leaf3_recordings.py
```

## Stop, start and reimport

| Event | What stays | What you run |
| --- | --- | --- |
| Stop and start every node | The same containers and FRR's saved config | `--mode linux`, then the guarded `vx0` step in the `leaf3` lab |
| Import the ZIP again (sections 7.2.2.5 and 7.2.2.6) | Only the topology. The imported lab gets a new UUID and new containers with no FRR config | A fresh setup folder, the new UUID and `--mode full` |

After a stop and start, run this from the setup folder of that lab. If that folder is gone, for example because a reboot cleared the temporary directory, unpack the verified TAR again into a fresh directory with the block in [Unpack the setup](#unpack-the-setup).

```bash
python3 restore.py --lab-id "${LAB_UUID:?set LAB_UUID}" --mode linux --check &&
    python3 restore.py --lab-id "$LAB_UUID" --mode linux
```

EVE's per-node config export does not support these Docker nodes, so the ZIP never carries node state. Move images separately (section 14.8). Stop all nodes in EVE when you finish. A stop removes the lab's kernel state from every node.

## Build the lab in EVE

You can also build the topology by hand instead of importing the ZIP. The packaged trial did not test this path. Render the plan on the repository machine. `wiring.md` lists the cabling, with empty EVE ID and EVE port columns. If you want to fill them in, copy the table to a name of your own first. `make eve-plan` refuses to overwrite a generated file that you edited.

```bash
make eve-plan LAB=03-evpn-l2 EVE_PROFILE=base
copy=~/efl-eve-base.md
if [ -e "$copy" ]; then echo "$copy exists. Keep it or choose another name" >&2; else cp build/eve/03-evpn-l2/base/wiring.md "$copy"; fi
```

Create a new lab and add the nodes in this order, so the EVE IDs match the table. `restore.py` requires these IDs. Each node uses the `docker` template, telnet console, 1 CPU and 512 MB RAM. Its number of Ethernet ports includes port 0. The manual runs created these objects one at a time through EVE's documented REST API. The web interface exposes the same fields.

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
