# Reproduce the labs on a clean Linux VM

For the [offline exercises](../README.md#read-a-packet), skip Docker, Containerlab and Kubernetes. The following setup is for **live deployments** on a dedicated Ubuntu 24.04 amd64 guest. It grants the lab account administrative control over the guest. Use a trusted checkout and keep unrelated Docker workloads off this machine.

All five guests started from the same [Ubuntu Server cloud image](https://cloud-images.ubuntu.com/releases/24.04/release/) on one KVM host. Each started without Docker, Containerlab or the Python environment. Guests A through D each booted their own kernel. Guest E built the images once and booted copies of that disk with three kernels. The table gives the sizes used for the [suite runs](integration-results.md#ubuntu-vm-runs).

| Guest | Virtual CPUs | RAM | Disk | Suite |
| --- | ---: | ---: | ---: | --- |
| A | 8 | 14 GiB | 60 GiB | Full |
| B | 4 | 8 GiB | 32 GiB | Default, without Kubernetes tools |
| C | 8 | 14 GiB | 60 GiB | Full, independent installation |
| D | 8 | 14 GiB | 60 GiB | Full, [verifier regression](integration-results.md#verifier-regression) |
| E | 8 | 14 GiB | 60 GiB | Phase 0 and Lab 06 items, [kernel comparison](integration-results.md#kernel-comparison) |

## Install the host tools

Run the shell blocks in Bash. The host needs outbound access for packages, Python wheels, image pulls and the [Lab 06 source build](../images/frr-mh/README.md).

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  linux-image-generic-hwe-24.04 ca-certificates curl gpg \
  make git python3-venv python3-pip iproute2 jq tcpdump xz-utils
```

Reboot the guest into the [hardware enablement kernel](https://ubuntu.com/kernel/lifecycle) and check `uname -mr`. The test started on `6.8.0-155-generic` and ran the labs on `7.0.0-44-generic`. Ubuntu updates the HWE package over time. Lab 06 in particular needs [strict LACP carrier reporting and traffic control support](compatibility.md#experimental-multihoming). On the GA kernel `6.8.0-155-generic`, Phase 0 passed and Lab 06 stopped at its LACP check. See [other kernels](compatibility.md#other-kernels).

## Install Docker and Containerlab

These commands configure the [Docker Engine repository for Ubuntu](https://docs.docker.com/engine/install/ubuntu/) on a clean guest. They select the versions used in the test. If a version has left the repository, use `apt-cache madison docker-ce docker-buildx-plugin` to check availability and record any substitution.

```bash
(
  set -eu
  key=$(mktemp)
  trap 'rm -f "$key"' EXIT
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o "$key"
  fingerprint=$(gpg --show-keys --with-colons "$key" | awk -F: '$1=="fpr" {print $10; exit}')
  test "$fingerprint" = 9DC858229FC7DD38854AE2D88D81803C0EBFCD88
  sudo install -D -m 0644 "$key" /etc/apt/keyrings/docker.asc
  echo 'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable' |
    sudo tee /etc/apt/sources.list.d/docker.list
  sudo apt-get update
  engine='5:29.9.2-1~ubuntu.24.04~noble'
  sudo apt-get install -y "docker-ce=$engine" "docker-ce-cli=$engine" \
    containerd.io docker-buildx-plugin=0.38.1-1~ubuntu.24.04~noble
)
```

The [Docker group](https://docs.docker.com/engine/install/linux-postinstall/) gives root-level access. The [Containerlab package](https://containerlab.dev/install/) installs a setuid executable and creates `clab_admins`. Add only the dedicated lab account.

```bash
(
  set -eu
  stage=$(mktemp -d)
  trap 'rm -rf "$stage"' EXIT
  cd "$stage"
  pkg=containerlab_0.78.0_linux_amd64.deb
  curl -fsSL "https://github.com/srl-labs/containerlab/releases/download/v0.78.0/$pkg" -o "$pkg"
  echo "592815d30b75edcd8ab84526e007397d754993efeee0f721664e4a5bc4895443  $pkg" |
    sha256sum -c -
  sudo apt-get install -y "./$pkg"
  sudo usermod -aG docker,clab_admins "$(id -un)"
)
```

Sign out and back in. Confirm group membership and access from the new shell.

```bash
id -nG
docker version --format '{{.Server.Version}}'
docker buildx version
containerlab version --short
```

## Run the first lab

Open a trusted source checkout or unpack a Git archive in the guest. Run the [Python setup and image build](../README.md#prepare-the-host) at its root, then [cut one uplink](../README.md#follow-one-path). Run Make as the lab user throughout. You can stop here for Lab 01.

For the remaining labs, run `make help` to list selections and `make preflight LAB=<name>` for the chosen lab. Use the exact name from the list. The [compatibility guide](compatibility.md#tested-stack) describes the bridge, VXLAN, VLAN and VRF features each lab needs. A preflight pass cannot establish packet delivery.

## Kubernetes tools

Only Lab 08 and the full suite need this block. The [version pins](../versions.env) select Kubernetes 1.36.1 and Cilium 1.20.6. The CLI and chart have separate versions. Use a fresh lab account without a production cluster context.

```bash
(
  set -eu
  stage=$(mktemp -d)
  trap 'rm -rf "$stage"' EXIT
  cd "$stage"
  fetch() {
    curl -fsSL --retry 3 "$1" -o "$2"
    printf '%s  %s\n' "$3" "$2" | sha256sum -c -
  }
  fetch https://github.com/kubernetes-sigs/kind/releases/download/v0.32.0/kind-linux-amd64 \
    kind 50030de23cf40a18505f20426f6a8506bedf13c6e509244bd1fa9463721b0f54
  fetch https://dl.k8s.io/release/v1.36.1/bin/linux/amd64/kubectl \
    kubectl 629d3f410e09bf49b64ae7079f7f0bda1191efed311f7d37fdbab0ad5b0ec2b7
  fetch https://get.helm.sh/helm-v3.19.0-linux-amd64.tar.gz \
    helm.tgz a7f81ce08007091b86d8bd696eb4d86b8d0f2e1b9f6c714be62f82f96a594496
  fetch https://github.com/cilium/cilium-cli/releases/download/v0.18.6/cilium-linux-amd64.tar.gz \
    cilium.tgz 075bcc605308ff40a488d75a9a8555713dc0139d36536e032d3ebc2a1e7a9f4d
  tar -xzf helm.tgz linux-amd64/helm
  tar -xzf cilium.tgz cilium
  sudo install -m 0755 kind kubectl linux-amd64/helm cilium /usr/local/bin/
)
make preflight LAB=08-kubernetes-cilium
```

The [Lab 08 runner](../labs/08-kubernetes-cilium/README.md#start-a-private-cluster) creates a private kind cluster. It needs registry access and the Cilium Helm repository. Leave the host idle for the [full integration run](integration-results.md#repeat-the-checks), including teardown. The tests compare host veths before and after each deployment.

## One uplink cut

The [opening diagram](../README.md) shows run `l11797719837` on guest A. The initial Lab 01 run on `3294421` passed 26 of 30 baseline checks. With no VXLAN module loaded, `ip -j -d link show type vxlan` returned four empty objects on each leaf and three on each spine. Those objects could not establish the absence of a tunnel. The [updated check](../scripts/verify_underlay.py) reads the full link inventory and checks the link kinds and the presence of the expected data ports. The rerun passed all 30 baseline checks with the module still unloaded.

The captured ping used leaf1 `eth2`. The runner took down the opposite end, spine2 `eth1`. FRR and Linux both retained the next hop through spine1. The fault passed 30 checks before the cut, 13 during the experiment and 30 after restoration. Collection and teardown completed.

| Window | Leaf1 next hops to `10.254.0.12/32` | Replies | Lost |
| --- | --- | ---: | ---: |
| Before the cut | `10.0.0.0` and `10.0.0.2` | 40/40 | 0 |
| Link down | `10.0.0.0` | 21/21 | 0 |
| Repair | Both returned | 86/98 | 12 |

The [README experiment](../README.md#follow-one-path) produced the same packet counts on guests A, B and C. In each run the route showed both next hops more than a second before replies resumed consistently. Times below start at the repair command. One send time per repair window was estimated. See [how the probe clock works](compatibility.md#how-recovery-is-measured) before comparing trials.

| Guest | Run ID | First poll with both next hops | First sustained reply |
| --- | --- | ---: | ---: |
| A | `l11797719837` | 0.114 s | 1.333 s |
| B | `l11797720634` | 0.115 s | 1.332 s |
| C | `l11797722944` | 0.108 s | 1.328 s |

In a separate control run (`nooverlay1`), adding a VXLAN device named `surprise` on leaf1 failed only `underlay.no-overlay`. The verifier named the device. All 30 checks passed before adding it and after removing it.

To inspect your run, set `RUN_ID` to the ID printed by `make up` and run this at the repository root.

```bash
jq '.events[] | select(.phase == "inject") | .checks[]
    | select(.id | test("^fault[.](probe|ecmp|uplink)[.]"))
    | {id, observed}' "artifacts/01-l3-clos/$RUN_ID/results.json"
```

## Compare image IDs

The regular image builds on A, B and C produced matching platform manifests and image configurations. The [BuildKit attestation manifests](https://docs.docker.com/build/metadata/attestations/) differed, so Docker reported different image index digests. Keep the local image ID with each run. Compare the platform manifest and the base pins when comparing builds across hosts.

| Image | Platform SHA-256 prefix | Index A | Index B | Index C |
| --- | --- | --- | --- | --- |
| Host | `8943e8e5d4c2` | `c37a9f83ee90` | `bab8aa623fd6` | `0723d002986f` |
| FRR | `79a518e7f11b` | `67c783b0819a` | `69a9fae2e816` | `7d170c4fd8b2` |

The table uses the first `make build-images` on each of these guests. Building Lab 06 also rebuilds both regular tags. Read the image ID from the running container's collection when identifying a later deployment.
