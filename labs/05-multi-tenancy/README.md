# Lab 05 · Isolate tenants with overlapping addresses

When two hosts answer to the same IP, how do you know which one replied?

[Prepare the host](../../README.md#prepare-the-host). Run the blocks in order in one Bash shell at the repository root. Install `jq` and `tcpdump` on the host for the offline steps. Use the default inventory.

Both senders use `192.168.10.11/24`. Both receivers use `192.168.20.12/24` in the routed case and `192.168.10.12/24` in the stretched case. The ports stay fixed.

| VRF | Sender on leaf1 | Ping pattern | Required on leaf2 | Forbidden on leaf2 |
| --- | --- | --- | --- | --- |
| `tenant-a` | A (`hosta`) eth3 | `aa` | B (`hostb`) eth3 | D eth4 |
| `tenant-b` | C (`hostc`) eth4 | `cc` | D (`hostd`) eth4 | B eth3 |

The [gateway check](../../scripts/verify_tenants.py) clears each host's gateway entry before opening the four captures. A leaf can probe a waiting host and teach it the gateway MAC again. Each host therefore clears that same entry just before its ping. Look in `tenants.gateway-arp/` for one broadcast question, one local gateway reply and three echo pairs per access port. A unicast refresh alone cannot pass this check.

## Run each case and save the evidence

Each case uses a fresh run ID. Once `make up` succeeds, the helper collects evidence and tears down the deployment even if verification or the fault fails. Stop on failure and inspect `$run/results.json` before continuing. If deployment itself fails, follow the cleanup command that `make up` prints for a partial deployment. Leave an existing run alone if the ID was already taken.

```bash
export PYTHON=${PYTHON:-.venv/bin/python}
run_case() {
    export LAB="$1"
    RUN_ID="t$("$PYTHON" -c 'import secrets; print(secrets.token_hex(5))')" || return
    export RUN_ID
    run=artifacts/$LAB/$RUN_ID
    echo "$run"
    make preflight && make render || return
    (
        make up || exit
        trap 'status=$?; make collect || status=$?; make down || status=$?; exit "$status"' EXIT
        make verify || exit
        if [[ $LAB == 05-multi-tenancy ]]; then
            make fault SCENARIO=tenant-import-withdraw
        fi
    )
}
```

## Case A · Route to the same /32 in two VRFs

A and B use VLANs 10 and 20. C and D use VLANs 110 and 120. Each sender hands the packet to its local gateway at `192.168.10.1`. Predict which L3 VNI leaf1 will use for each packet.

```bash
run_case 05-multi-tenancy
```

### Trace both imports on leaf1

Use the first verification snapshot for the healthy baseline. Follow each Type 2 MAC/IP advertisement through both reflectors into the VRF and the kernel.

```bash
snapshots=("$run"/verify/*)
v=${snapshots[0]}
jq -c '.[] | select(.node=="leaf1") |
    if .id=="tenants.type2" then
        .observed | to_entries[] | .key as $rd | .value | to_entries[] |
        select(.key | endswith("[192.168.20.12]")) |
        [$rd, .key, .value[0].rts, [.value[].peer]]
    elif .id=="tenants.vrf-bgp" then
        .observed | to_entries[] |
        [.key, (.value.paths["192.168.20.12/32"][] | [.peer,.importedFrom,.vni])]
    elif .id=="tenants.vrf-kernel" then .observed
    else empty end' "$v/checks.json"
```

Observed in run `t5r778c5a15` with reflectors `10.255.0.1` and `10.255.0.2` and next hop `10.254.0.12`.

| Receiver MAC | RD | L2 and L3 RTs | Kernel device | Routed VNI |
| --- | --- | --- | --- | --- |
| `02:00:00:00:10:12` | `10.255.0.12:10020` | `65530:10020`, `65530:50001` | vlan4001 | 50001 |
| `02:00:00:00:11:12` | `10.255.0.12:10120` | `65530:10120`, `65530:50002` | vlan4002 | 50002 |

The [RD, RT and VRF guide](../../docs/concepts/rd-rt-vrf.md) explains why each VRF imports only its own route. Compare the L3 RTs above with [FRR's IP-VRF route targets](https://docs.frrouting.org/en/stable-10.7/bgp.html#evpn-ip-vrf-route-targets). Then check every path's `importedFrom`. A foreign path can lose best-path selection and still reveal a policy error.

### Match the simultaneous captures

Read both leaf1 uplinks as one fabric observation point. Either can carry the flow. Compare the inner MACs, ICMP ID, sequence and repeated payload bytes with both access ports on each leaf.

```bash
read_wire() {
    local file
    for file in "$1"/leaf{1,2}/tenants.wire.isolation/*.pcap; do
        echo "$file"
        tcpdump -nn -e -XX -r "$file" 'arp or icmp or udp port 4789'
    done
}
read_wire "$v"
```

Find `aaaa` in VNI 50001 and at B only on leaf2. Find `cccc` in VNI 50002 and at D only. Routing replaces the inner Ethernet addresses on each hop. Trace sequences 1 through 3 and their replies. Each receiver must see its own traffic before you can trust the absence of the other pattern.

### Compare withdrawal and recovery

The fault replaces leaf1's `tenant-a` import RT `65530:50001` with an unused target to prevent automatic import. Compare the two VRFs before, during and after the change. A missing kernel route prints as `null`.

```bash
faults=("$run"/faults/tenant-import-withdraw/*)
f=${faults[0]}
for phase in before during after; do
    echo "$phase"
    jq -c '.leaf1 | ("tenant-a","tenant-b") as $t |
        [$t, (.[$t+".paths"] | length), .[$t+".fib"]["192.168.20.12/32"]]' \
        "$f/fault.state.$phase/observed.json"
done
jq -c '.[] | select(.id | test("^fault[.](probe|control)[.](fault|repair)$")) |
    [.id,.passed,.observed.lost,.observed.probes,.observed.dark.lost]' "$f/checks.json"
```

Observed in run `t5rc864c053`.

```text
hosta lost 38/39 probes during the fault (0 duplicates), 29/29 after 1 s of settling
hostc lost 0/39 other tenant C to D control probes during the fault (0 duplicates)
```

Loss counts vary. Only A's two paths and kernel route should disappear. C must still reach D. After repair, check that A regains both paths and the final verification passes.

For an optional foreign-import exercise, run `make test-integration` on an isolated privileged host. The suite includes a separate run that checks for an unwanted path even when the correct path wins.

## Case B · Bridge overlapping subnets

B joins VLAN 10 and D joins VLAN 110. All four hosts now use gateway `192.168.10.1`. Compare the learned MACs before you trace the frames.

```bash
run_case 05-multi-tenancy-stretched
```

Use the same capture reader as in case A.

```bash
snapshots=("$run"/verify/*)
v=${snapshots[0]}
jq -r '.[] | select(.id=="tenants.gateway") |
    [.node,.observed.gateway,.observed.mac] | @tsv' "$v/checks.json"
read_wire "$v"
```

Observed in run `t5s3422c10c`.

| Hosts | Anycast gateway MAC | L2 VNI | Unicast and broadcast on leaf2 |
| --- | --- | --- | --- |
| A and B | `02:00:00:00:00:0a` | 10010 | `aa` at B only |
| C and D | `02:00:00:00:00:0b` | 10110 | `cc` at D only |

For unicast to `192.168.10.12`, match three requests and three replies per tenant. The inner host MACs now stay the same across the fabric.

For broadcasts to `192.168.10.255`, look for destination `ff:ff:ff:ff:ff:ff` and sequences 1, 2 and 3. Each request must reach the peer in its VLAN. No replies are expected. A single `aa` broadcast at D or `cc` broadcast at B breaks isolation.

You may also see ARP broadcasts if the hosts need to learn a peer's MAC. Check their Ethernet source addresses. A request from A (`02:00:00:00:10:11`) belongs in VNI 10010 and on B's port. A copy in VNI 10110 or on D's port fails the check even if the pings succeed. Cached entries can eliminate these ARP requests on a repeat run.
