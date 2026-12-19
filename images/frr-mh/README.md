# Lab 06 Zebra build

Run `make build-images LAB=06-evpn-multihoming` at the repository root. BuildKit
downloads the [FRR 10.7.1 source](https://github.com/FRRouting/frr/tree/frr-10.7.1)
and verifies its SHA-256 against [versions.env](../../versions.env). The build
stage needs Alpine packages from the network. The ordinary FRR and host images
still build offline when their base images are cached.

The last stage replaces only `/usr/lib/frr/zebra` in the lab's regular FRR
image. The shared library still reports `10.7.1_git`. Identify a deployment
by its leaf image ID and keep the source revision with the run. The image
label `org.evpn-fabric-lab.zebra.source-sha256` identifies the upstream tarball.
The Alpine package repositories can change between builds.

## Remote MACs on leaf3

[The FDB patch](01-remote-nhg.patch) adds `NUD_NOARP` when Zebra installs or
replaces a remote MAC with a nexthop group. Linux 7.0.0-44 rejected the dynamic
VXLAN entry. The self entry now shows `extern_learn static` and the group's
`nhid`. Zebra still owns the group, its members and the withdrawal. Deletion
and single-VTEP entries follow the original code. [Linux commit 7308ef8b4a67](https://github.com/torvalds/linux/commit/7308ef8b4a6779a39f68d053c19b53a5c584a663)
addresses the rejection upstream.

Apply the patches in lexical order to the pinned source. They follow
[FRR's license](https://github.com/FRRouting/frr/blob/frr-10.7.1/COPYING).
