# Lab 04 · Run the external CE in EVE-NG

Which routes cross the boundary between the fabric and another router? In this version of [case B](README.md#case-b--exchange-filtered-prefixes-with-ce1), EVE-NG runs ce1. Containerlab runs the two spines, leaf1, leaf2, border1, hosta and hostb. The CE speaks IPv4 eBGP. Only the fabric routers speak EVPN.

| Inspect | Look for |
| --- | --- |
| ce1 → border1 | Two advertisements, `203.0.113.0/24` and `198.51.100.0/24` |
| border1 → leaf1 and leaf2 | One Type 5 prefix, `203.0.113.0/24`, with next hop `10.254.0.13` |
| border1 → ce1 | A single return route, `192.168.10.11/32`, after hosta contacts its gateway |

```mermaid
flowchart LR
  subgraph clab["Containerlab"]
    a["hosta<br/>192.168.10.11"] --- l["leaf1"]
    l ---|"VXLAN · VNI 50001"| b["border1 · AS 65103<br/>tenant-a · eth3<br/>10.1.0.0/31"]
    b --- v["br-efl · no IP"]
  end
  subgraph eve["EVE-NG"]
    c["Cloud1 · pnet1"] --- r["ce1 · AS 65201<br/>eth1 · 10.1.0.1/31"]
  end
  v ---|"isolated L2"| c
```

The drawing follows hosta's traffic. Both spines and the second access leaf are still running. [The recorded run](../../docs/integration-results.md#lab-04-external-ce-in-eve-ng) used EVE-NG 7.4.0-2 Freemium with one Docker node. Keep one Bash session on the Containerlab machine and a separate root shell in the EVE VM. Stop at any failed step.

## Prepare the segment and the router

1. [Prepare the Containerlab machine and build the images](../../README.md#prepare-the-host). In EVE keep management on Cloud0. Put the second EVE adapter and the Containerlab data adapter on [one isolated segment](../03-evpn-l2/eve-ng.md#connect-eve-to-the-containerlab-machine). Keep that segment off the management LAN, uplinks and DHCP. The virtual switch must pass the MACs behind both adapters.
2. Follow just the [bridge setup](../03-evpn-l2/eve-ng.md#prepare-the-containerlab-bridge-for-the-hybrid-lab) from Lab 03. Keep `EVE_NIC` exported. On an existing setup, check that `br-efl` has only that adapter, no address, IPv6 disabled, STP off and multicast querier off. Stop any other experiment on Cloud1. Leave the VPCS out of this lab.
3. [Transfer the pinned FRR image](../03-evpn-l2/eve-native.md#move-the-images-to-eve) if needed. Only `evpn-fabric-lab/frr:10.7.1-1` is needed in EVE. Use the generic `docker` template with its standard capabilities. Leave the local Docker endpoint inside the VM.
4. In EVE create an empty lab in pod 0. Add a single Docker node named `ce1` with ID 1, two Ethernet ports, one CPU, 512 MB RAM and a Telnet console. Select the FRR image above. Connect port 1 (`eth1`) to **Cloud1** (`pnet1`) without tagging. Leave port 0 disconnected. Verify the Cloud1 mapping in the Networks panel and leave ce1 stopped. The setup script can inspect the container but cannot identify the virtual switch outside it.

## Build the CE files and start the fabric

From the repository root on the Containerlab machine, build the CE plan. Regenerate and transfer all six files together when upgrading. The new `router.py` needs the image tag in `manifest.json`. Use only files you built or trust.

`make eve-ce-plan` records the image selected for border1 from `FRR_IMAGE` in `versions.env` as `nodes.ce1.image`. Both `make eve-ce-plan` and `make eve-ce-up` require the tested tag `evpn-fabric-lab/frr:10.7.1-1`. If you changed it, restore the pin and run `make build-images` before continuing.

```bash
export LAB=04-irb-external RUN_ID="ce$(date +%s)"
make preflight && make eve-ce-plan
```

```bash
plan="build/eve/$LAB/ce1"
transfer=$(mktemp -d) && (
  set -eu
  tar -C "$plan" -cf "$transfer/ce1.tar" .eve-plan.json manifest.json \
    router.py eve_restore.py ce1/bootstrap.sh ce1/frr.conf
  cd "$transfer"
  sha256sum ce1.tar > ce1.tar.sha256
  cat ce1.tar.sha256
  printf 'Copy both files from %s\n' "$transfer"
)
```

Copy `ce1.tar` and `ce1.tar.sha256` to a private directory in the EVE VM. Keep the checksum shown above. No EVE credentials go in the repository.

If your sudo policy needs a password, run `sudo -v` in the same interactive terminal just before the next command. If the new host veth has IPv6 enabled, the only host write through sudo is `sudo -n sysctl -qw net.ipv6.conf.v$RUN_ID.disable_ipv6=1` on that verified port. Avoid wildcard sudo rules. Run Make as the normal lab user.

```bash
make eve-ce-up EVE_NIC="${EVE_NIC:?set the dedicated data adapter first}"
```

This command deploys seven containers and checks border1's running image before creating the cable. It connects `border1 eth3` to `br-efl` through `v$RUN_ID`, sets MTU 1500 and puts the port in `tenant-a`. The regular `make up` still creates a local ce1. Run only one version at a time.

## Start ce1 and apply its configuration

Start ce1 in EVE. In the EVE shell, change to the directory containing the two files. Compare the printed checksum with the one from the Containerlab machine.

```bash
cat ce1.tar.sha256
sha256sum -c ce1.tar.sha256 && setup=$(mktemp -d) &&
  tar -xf ce1.tar -C "$setup" && cd "$setup"
```

Keep the setup directory for a node restart. If it disappears, extract the verified archive again. Find the running container whose name ends in `-0-1` and hostname is `ce1`. Use the UUID before that suffix. Check that it belongs to this lab before proceeding.

```bash
efl_docker() { command docker -H tcp://127.0.0.1:4243 "$@"; }
efl_docker ps --format '{{.Names}} {{.Image}}'
read -r -p 'Lab UUID: ' lab_id
efl_docker exec "${lab_id:?}-0-1" hostname
```

```bash
python3 router.py --lab-id "${lab_id:?}" --mode full --check &&
  python3 router.py --lab-id "$lab_id" --mode full
```

The first command checks the plan, container, ports and daemons without changing them. The second sets the Linux addresses and MAC, loads the CE policy into the running FRR daemons and saves it.

Compare `artifacts/$LAB/$RUN_ID/eve-ce/image.json` on the Containerlab host with the `checked lab` line on EVE. Keep both records with your results. Each shows the tag, local image ID and FRR version. Each Docker engine must resolve the planned tag to the image ID its own container runs. IDs may differ between engines even after an image transfer.

## Check both sides of the handoff

On the **Containerlab machine**, run the fabric checks first. They make hosta contact its gateway. That gives the fabric a MAC/IP route for hosta, so border1 can advertise the host route to ce1. Checking ce1 too early can show an established session with no return route.

```bash
make eve-ce-check
```

Inspect the three BGP views on border1 with `jq`, then follow the accepted prefix to leaf1.

```bash
border1=clab-efl-i4b-${RUN_ID:?}-border1
leaf1=clab-efl-i4b-$RUN_ID-leaf1
for view in received-routes routes advertised-routes; do
  echo "$view"
  docker exec "$border1" vtysh -c "show bgp vrf tenant-a ipv4 unicast neighbors 10.1.0.1 $view json" |
    jq -c '.receivedRoutes // .routes // .advertisedRoutes | keys'
done
docker exec "$leaf1" vtysh -c 'show bgp l2vpn evpn route detail type 5'
docker exec "$leaf1" ip route show vrf tenant-a 203.0.113.0/24
```

The output starts like this.

```text
received-routes
["198.51.100.0/24","203.0.113.0/24"]
routes
["203.0.113.0/24"]
advertised-routes
["192.168.10.11/32"]
```

Leaf1 sees one Type 5 prefix through two route reflectors. Both paths keep next hop `10.254.0.13` and RT `65530:50001`. The packet check matches the approved probe on leaf1's access port, inside VNI 50001 on its uplinks and on border1's untagged port. The rejected probe reaches leaf1 but must stay off the uplinks and border1's CE link.

On the **EVE VM**, return to the setup directory and run the read-only CE check.

```bash
python3 router.py --lab-id "${lab_id:?}" --mode verify
```

Read the `policy ce1` and `routing ce1` results separately. Policy checks cover the ordered `SEND` and `RETURN` rules, their directions, the IPv4 networks and the BGP neighbor. Renumbering rules without changing their order is harmless. An extra permit fails the check even when no additional route has arrived.

Routing checks cover the neighbor MAC, IPv4 session, both advertisements and the return route. Look for `192.168.10.11/32` via `10.1.0.0` on `eth1` in the BGP, Zebra and Linux tables. If the peer is still converging, wait and repeat `--mode verify`. Adding `--check` runs only the preflight checks.

To see the other end of the link, start a capture on ce1's `eth1` in the EVE shell. Then repeat `make eve-ce-check` on the Containerlab machine. The capture stops after 60 seconds.

```bash
efl_docker exec "${lab_id:?}-0-1" timeout -s INT 60 tcpdump -nnei eth1 -s 0 \
  'icmp and (host 203.0.113.1 or host 198.51.100.1)'
```

Look for three requests from `192.168.10.11` to `203.0.113.1` and three replies. The EVE capture is separate from the fabric check. On the Containerlab machine, see `artifacts/$LAB/$RUN_ID/results.json` for the event and `eve-ce/` under that run for command output, checks and captures.

The automatic border1 capture keeps the first 256 bytes of each frame. For a byte comparison, record both ends during the same check with `tcpdump -s 0 -w` on ce1 `eth1` and border1 `eth3`. Compare the Ethernet frames without the capture timestamps. See the [verification results](../../docs/integration-results.md#eve-verification-for-v031).

### Replay the handoff offline

Compare [border1 eth3](../../tests/fixtures/eve/ce1/border1-eth3.pcap) and [ce1 eth1](../../tests/fixtures/eve/ce1/ce1-eth1.pcap) from [run `ce406f6aef`](../../docs/integration-results.md#lab-04-external-ce-in-eve-ng). From the repository root, read the first exchange with `tcpdump`. Neither VM needs to be running.

```bash
for port in border1-eth3 ce1-eth1; do
  tcpdump -nn -t -e -c 2 -r "tests/fixtures/eve/ce1/$port.pcap"
done
```

Look for ICMP ID `64189`, sequence `1`. The request goes from `192.168.10.11` to `203.0.113.1` in an untagged 1,514-byte frame. The reply reverses the addresses. Each tap recorded three such pairs. With the [project Python environment](../../README.md#prepare-the-host) active, compare the six frames byte for byte across taps.

```bash
python -m pytest -q tests/unit/test_eve_ce_recordings.py
```

## Stop and restart ce1

Leave the fabric up. Stop ce1 in EVE. After BGP withdraws the prefix, repeat the two leaf1 commands above. The Type 5 route and the tenant route to `203.0.113.0/24` should both disappear. The CE stop drops the whole eBGP session. The ordinary [type5-withdraw experiment](README.md#withdraw-the-approved-prefix) keeps the peer up and withdraws a single advertisement.

Start the same node again. In the tested EVE version, FRR retained its saved policy but Linux lost the addresses and MAC. In the **EVE VM**, restore just the Linux state.

```bash
python3 router.py --lab-id "${lab_id:?}" --mode linux --check &&
  python3 router.py --lab-id "$lab_id" --mode linux
```

The restart check compares the saved policy with the plan before applying addresses. On a mismatch, inspect the reported section and restore the intended policy first. Once `linux` succeeds, repeat `make eve-ce-check` on the Containerlab machine and `--mode verify` on EVE. Use `full` only on a new, unconfigured node. If the helper reports a partial FRR apply, stop that lab, keep it for inspection and start a fresh one with its own UUID.

## Collect and clean up

Stop ce1 in EVE first. On the **Containerlab machine**, keep the same `LAB` and `RUN_ID`.

```bash
make collect
make down
bridge link show master br-efl
```

The bridge should have only the dedicated adapter. Before removing the pair, `make down` checks the original border container, both endpoint identities and the bridge membership. If the pair cannot be identified, keep the evidence and inspect `eve-ce/state.json`, the host link and `border1 eth3`. A matching interface name alone does not prove ownership. When a recorded port was moved, restore the original wiring and retry cleanup.

If a host permission check fails after the pair was recorded, collect and tear down that run before trying a new `RUN_ID`. Regular `make verify` and `make fault` require the local CE and refuse the EVE deployment.
