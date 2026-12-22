# Third-party notices

The [MIT license](LICENSE) covers the original work in EVPN Fabric Lab.
The Lab 06 patches follow the licenses of the files they modify. The
software downloaded by the build and the lab runners retains its own terms.

## EVE-NG screenshots

The [hybrid](labs/03-evpn-l2/eve-ng.md) and [native](labs/03-evpn-l2/eve-native.md)
guides show the project's Lab 03 topologies in EVE-NG 7.4.0-2 Freemium.
The screenshots include EVE-NG's interface and default device icons.

## Lab 06 patches

The [multihoming image](images/frr-mh/README.md) applies the following
changes to [FRRouting 10.7.1](https://github.com/FRRouting/frr/tree/frr-10.7.1).
The project modified these files on 2026-12-19. FRR describes its per-file
licensing in [COPYING](https://github.com/FRRouting/frr/blob/frr-10.7.1/COPYING).

| Patch | Change |
| --- | --- |
| [01](images/frr-mh/01-remote-nhg.patch) | Mark remote VXLAN MAC entries with a next-hop group as static. |
| [02](images/frr-mh/02-bridge-port.patch) | Apply designated forwarder and split-horizon decisions on Linux. |
| [03](images/frr-mh/03-withdraw-self.patch) | Withdraw the temporary VXLAN entry when an attachment recovers. |
| [04](images/frr-mh/04-bgp-events.patch) | Remove the 50 ms hold from the bgpd process queue. |

The changes under `bgpd/` and `zebra/` follow `GPL-2.0-or-later`.
The change to `include/linux/pkt_cls.h` in patch 02 follows that
[header's notice](https://github.com/FRRouting/frr/blob/frr-10.7.1/include/linux/pkt_cls.h),
`GPL-2.0 WITH Linux-syscall-note`. Copies of the [GNU GPL version 2](LICENSES/GPL-2.0.txt)
and the [Linux system call exception](LICENSES/Linux-syscall-note.txt) are included here.

| Upstream files | Copyright holders in the file headers |
| --- | --- |
| `bgpd/bgp_route.c` | 1996–1999 Kunihiro Ishiguro, 2016 Job Snijders |
| `zebra/kernel_netlink.c` | 1999 Kunihiro Ishiguro |
| `zebra/rt_netlink.c` | 1997–1999 Kunihiro Ishiguro |
| `zebra/zebra_dplane.c`, `zebra/zebra_dplane.h` | 2018 Volta Networks, Inc. The C file also credits 2021 The MITRE Corporation. |
| `zebra/zebra_evpn_mac.c`, `zebra/zebra_evpn_mac.h` | 2016, 2017 Cumulus Networks, Inc. The header also credits 2020 Volta Networks. |
| `zebra/zebra_evpn_mh.c` | 2019 Cumulus Networks, Inc. |

## Software fetched separately

This repository ships source, build instructions and [lab recordings](tests/fixtures/README.md).
The [version pins](versions.env) identify the base images, source archives and
Kubernetes components. The following references help locate their terms.

- The [router build](images/frr/Dockerfile) starts with FRR and copies three
  tools or libraries from [netshoot v0.15](https://github.com/nicolaka/netshoot/blob/v0.15/LICENSE).
  They are [iputils ping 20250605](https://github.com/iputils/iputils/blob/20250605/LICENSE),
  [tcpdump 4.99.6](https://github.com/the-tcpdump-group/tcpdump/blob/tcpdump-4.99.6/LICENSE)
  and [libpcap 1.10.6](https://github.com/the-tcpdump-group/libpcap/blob/libpcap-1.10.6/LICENSE).
  The [host image](images/host/Dockerfile) uses netshoot directly.
- The [Lab 06 build](images/frr-mh/Dockerfile) also compiles the `ip` command
  from [iproute2 7.3.0](https://git.kernel.org/pub/scm/network/iproute2/iproute2.git/tree/COPYING?h=v7.3.0).
- Lab 08 runs [kind](https://kind.sigs.k8s.io/), [Kubernetes](https://kubernetes.io/),
  [Cilium](https://cilium.io/) and [BusyBox](https://busybox.net/license.html).
  The Python tools use the packages in [requirements.txt](requirements.txt).

Before redistributing a built image, review the packages in that image,
retain their notices and provide the corresponding source where required.
This source inventory does not cover every package in a container image.
