import json

import pytest
from test_verify_static import FakeRun, ping_output

from scripts import verify_ce
from scripts.verify import Session
from scripts.verify_underlay import PING

B = {
    "lab": "04-irb-external",
    "run_id": "t4",
    "name": "efl-i4b-t4",
    "overlay": "ibgp",
    "vni": 10010,
    "nodes": {
        "spine1": {"role": "spine", "asn": 65000, "router_id": "10.255.0.1", "vtep": None},
        "spine2": {"role": "spine", "asn": 65000, "router_id": "10.255.0.2", "vtep": None},
        "leaf1": {"role": "leaf", "asn": 65101, "router_id": "10.255.0.11", "vtep": "10.254.0.11",
                  "rd": "10.255.0.11:10010", "rmac": "02:00:00:00:04:01", "l3rd": "10.255.0.11:50001"},
        "leaf2": {"role": "leaf", "asn": 65102, "router_id": "10.255.0.12", "vtep": "10.254.0.12",
                  "rd": "10.255.0.12:10020", "rmac": "02:00:00:00:04:02", "l3rd": "10.255.0.12:50001"},
        "border1": {"role": "leaf", "asn": 65103, "router_id": "10.255.0.13", "vtep": "10.254.0.13",
                    "rmac": "02:00:00:00:04:03", "l3rd": "10.255.0.13:50001"},
        "hosta": {"role": "host", "ip": "192.168.10.11", "mac": "02:00:00:00:10:11"},
        "hostb": {"role": "host", "ip": "192.168.20.12", "mac": "02:00:00:00:10:12"},
        "ce1": {"role": "ce", "router_id": "10.255.0.21", "asn": 65201},
    },
    "links": [
        {"a": "spine1", "a_if": "eth1", "a_ip": "10.0.0.0", "b": "leaf1", "b_if": "eth1", "b_ip": "10.0.0.1", "mtu": 1600},
        {"a": "spine2", "a_if": "eth1", "a_ip": "10.0.0.2", "b": "leaf1", "b_if": "eth2", "b_ip": "10.0.0.3", "mtu": 1600},
        {"a": "spine1", "a_if": "eth2", "a_ip": "10.0.0.4", "b": "leaf2", "b_if": "eth1", "b_ip": "10.0.0.5", "mtu": 1600},
        {"a": "spine2", "a_if": "eth2", "a_ip": "10.0.0.6", "b": "leaf2", "b_if": "eth2", "b_ip": "10.0.0.7", "mtu": 1600},
        {"a": "leaf1", "a_if": "eth3", "a_ip": None, "b": "hosta", "b_if": "eth1", "b_ip": None, "mtu": 1500},
        {"a": "leaf2", "a_if": "eth3", "a_ip": None, "b": "hostb", "b_if": "eth1", "b_ip": None, "mtu": 1500},
        {"a": "spine1", "a_if": "eth3", "a_ip": "10.0.0.8", "b": "border1", "b_if": "eth1", "b_ip": "10.0.0.9", "mtu": 1600},
        {"a": "spine2", "a_if": "eth3", "a_ip": "10.0.0.10", "b": "border1", "b_if": "eth2", "b_ip": "10.0.0.11", "mtu": 1600},
        {"a": "border1", "a_if": "eth3", "a_ip": "10.1.0.0", "b": "ce1", "b_if": "eth1", "b_ip": "10.1.0.1", "mtu": 1500},
    ],
    "evpn": {"asn": 65530, "rt": "65530:10010", "local_preference": 175, "vlan": 10, "vni": 10010, "bridge": "br0",
             "vxlan": "vx0"},
    "irb": {
        "case": "external", "vrf": "tenant-a", "table": 1001, "l3vni": 50001, "l3vlan": 4001, "l3svi": "vlan4001",
        "l3rt": "65530:50001",
        "access": {
            "leaf1": {"host": "hosta", "vlan": 10, "vni": 10010, "rt": "65530:10010", "svi": "vlan10",
                      "subnet": "192.168.10.0/24", "gateway": "192.168.10.1", "gateway_mac": "02:00:00:00:04:01",
                      "gw_if": "vlan10"},
            "leaf2": {"host": "hostb", "vlan": 20, "vni": 10020, "rt": "65530:10020", "svi": "vlan20",
                      "subnet": "192.168.20.0/24", "gateway": "192.168.20.1", "gateway_mac": "02:00:00:00:04:02",
                      "gw_if": "vlan20"},
        },
        "external": {"border": "border1", "ce": "ce1", "approved": "203.0.113.0/24", "rejected": "198.51.100.0/24",
                     "approved_ip": "203.0.113.1", "rejected_ip": "198.51.100.1", "return_prefix": "192.168.10.11/32",
                     "border_mac": "02:00:00:00:04:04", "ce_mac": "02:00:00:00:04:05"},
    },
}

PILOT_B = {
    ('border1', 'show running-config'): (
        'Building configuration...\n'
        '\n'
        'Current configuration:\n'
        '!\n'
        'frr version 10.7.1_git\n'
        'frr defaults traditional\n'
        'hostname border1\n'
        'log file /tmp/frr.log informational\n'
        '!\n'
        'ip prefix-list FABRIC-LOOPBACKS seq 10 permit 10.255.0.1/32\n'
        'ip prefix-list FABRIC-LOOPBACKS seq 20 permit 10.255.0.2/32\n'
        'ip prefix-list FABRIC-LOOPBACKS seq 30 permit 10.255.0.11/32\n'
        'ip prefix-list FABRIC-LOOPBACKS seq 40 permit 10.254.0.11/32\n'
        'ip prefix-list FABRIC-LOOPBACKS seq 50 permit 10.255.0.12/32\n'
        'ip prefix-list FABRIC-LOOPBACKS seq 60 permit 10.254.0.12/32\n'
        'ip prefix-list FABRIC-LOOPBACKS seq 70 permit 10.255.0.13/32\n'
        'ip prefix-list FABRIC-LOOPBACKS seq 80 permit 10.254.0.13/32\n'
        'ip prefix-list LOCAL-LOOPBACKS seq 10 permit 10.255.0.13/32\n'
        'ip prefix-list LOCAL-LOOPBACKS seq 20 permit 10.254.0.13/32\n'
        'ip prefix-list APPROVED seq 10 permit 203.0.113.0/24\n'
        'ip prefix-list RETURN seq 10 permit 192.168.10.11/32\n'
        '!\n'
        'route-map EVPN-OUT permit 10\n'
        ' set local-preference 175\n'
        'exit\n'
        '!\n'
        'route-map APPROVED-ONLY permit 10\n'
        ' match ip address prefix-list APPROVED\n'
        'exit\n'
        '!\n'
        'vrf tenant-a\n'
        ' vni 50001\n'
        'exit-vrf\n'
        '!\n'
        'router bgp 65103\n'
        ' bgp router-id 10.255.0.13\n'
        ' no bgp default ipv4-unicast\n'
        ' timers bgp 3 9\n'
        ' neighbor 10.0.0.8 remote-as 65000\n'
        ' neighbor 10.0.0.10 remote-as 65000\n'
        ' neighbor 10.255.0.1 remote-as 65530\n'
        ' neighbor 10.255.0.1 local-as 65530 no-prepend replace-as\n'
        ' neighbor 10.255.0.1 update-source 10.255.0.13\n'
        ' neighbor 10.255.0.2 remote-as 65530\n'
        ' neighbor 10.255.0.2 local-as 65530 no-prepend replace-as\n'
        ' neighbor 10.255.0.2 update-source 10.255.0.13\n'
        ' !\n'
        ' address-family ipv4 unicast\n'
        '  network 10.254.0.13/32\n'
        '  network 10.255.0.13/32\n'
        '  neighbor 10.0.0.8 activate\n'
        '  neighbor 10.0.0.8 prefix-list FABRIC-LOOPBACKS in\n'
        '  neighbor 10.0.0.8 prefix-list LOCAL-LOOPBACKS out\n'
        '  neighbor 10.0.0.10 activate\n'
        '  neighbor 10.0.0.10 prefix-list FABRIC-LOOPBACKS in\n'
        '  neighbor 10.0.0.10 prefix-list LOCAL-LOOPBACKS out\n'
        '  maximum-paths 2\n'
        ' exit-address-family\n'
        ' !\n'
        ' address-family l2vpn evpn\n'
        '  neighbor 10.255.0.1 activate\n'
        '  neighbor 10.255.0.1 route-map EVPN-OUT out\n'
        '  neighbor 10.255.0.2 activate\n'
        '  neighbor 10.255.0.2 route-map EVPN-OUT out\n'
        '  advertise-all-vni\n'
        ' exit-address-family\n'
        'exit\n'
        '!\n'
        'router bgp 65103 vrf tenant-a\n'
        ' bgp router-id 10.255.0.13\n'
        ' no bgp default ipv4-unicast\n'
        ' timers bgp 3 9\n'
        ' neighbor 10.1.0.1 remote-as 65201\n'
        ' !\n'
        ' address-family ipv4 unicast\n'
        '  neighbor 10.1.0.1 activate\n'
        '  neighbor 10.1.0.1 soft-reconfiguration inbound\n'
        '  neighbor 10.1.0.1 prefix-list APPROVED in\n'
        '  neighbor 10.1.0.1 prefix-list RETURN out\n'
        ' exit-address-family\n'
        ' !\n'
        ' address-family l2vpn evpn\n'
        '  advertise ipv4 unicast route-map APPROVED-ONLY\n'
        '  rd 10.255.0.13:50001\n'
        '  route-target import 65530:50001\n'
        '  route-target export 65530:50001\n'
        ' exit-address-family\n'
        'exit\n'
        '!\n'
        'end\n'
    ),
    ('border1', 'show bgp vrf tenant-a ipv4 unicast summary json'): (
        '{"routerId":"10.255.0.13","as":65103,"vrfId":4,"vrfName":"tenant-a","tableVersion":3,"ribCount":4,"ribMemory'
        '":640,"peerCount":1,"peerMemory":23528,"peers":{"10.1.0.1":{"hostname":"ce1","softwareVersion":"n/a","remote'
        'As":65201,"localAs":65103,"version":4,"msgRcvd":21,"msgSent":21,"tableVersion":3,"outq":0,"inq":0,"peerUptim'
        'e":"00:00:52","peerUptimeMsec":52000,"peerUptimeEstablishedEpoch":1797586433,"pfxRcd":1,"pfxSnt":1,"state":"'
        'Established","peerState":"OK","connectionsEstablished":1,"connectionsDropped":0,"idType":"ipv4"}},"failedPee'
        'rs":0,"displayedPeers":1,"totalPeers":1,"dynamicPeers":0,"bestPath":{"multiPathRelax":"false"}}'
    ),
    ('border1', 'show bgp vrf tenant-a ipv4 unicast json'): (
        '{"vrfId":4,"vrfName":"tenant-a","tableVersion":3,"routerId":"10.255.0.13","defaultLocPrf":100,"localAS":6510'
        '3,"routes":{"192.168.10.11/32":[{"valid":true,"bestpath":true,"selectionReason":"Neighbor IP","pathFrom":"ex'
        'ternal","prefix":"192.168.10.11","prefixLen":32,"network":"192.168.10.11/32","version":2,"locPrf":175,"weigh'
        't":0,"peerId":"10.255.0.1","path":"","origin":"IGP","announceNexthopSelf":true,"nexthops":[{"ip":"10.254.0.1'
        '1","hostname":"spine1","afi":"ipv4","used":true}]},{"valid":true,"multipath":true,"pathFrom":"external","pre'
        'fix":"192.168.10.11","prefixLen":32,"network":"192.168.10.11/32","version":2,"locPrf":175,"weight":0,"peerId'
        '":"10.255.0.2","path":"","origin":"IGP","announceNexthopSelf":true,"nexthops":[{"ip":"10.254.0.11","hostname'
        '":"spine2","afi":"ipv4","used":true}]}],"192.168.20.12/32":[{"valid":true,"bestpath":true,"selectionReason":'
        '"Neighbor IP","pathFrom":"external","prefix":"192.168.20.12","prefixLen":32,"network":"192.168.20.12/32","ve'
        'rsion":3,"locPrf":175,"weight":0,"peerId":"10.255.0.1","path":"","origin":"IGP","announceNexthopSelf":true,"'
        'nexthops":[{"ip":"10.254.0.12","hostname":"spine1","afi":"ipv4","used":true}]},{"valid":true,"multipath":tru'
        'e,"pathFrom":"external","prefix":"192.168.20.12","prefixLen":32,"network":"192.168.20.12/32","version":3,"lo'
        'cPrf":175,"weight":0,"peerId":"10.255.0.2","path":"","origin":"IGP","announceNexthopSelf":true,"nexthops":[{'
        '"ip":"10.254.0.12","hostname":"spine2","afi":"ipv4","used":true}]}],"203.0.113.0/24":[{"valid":true,"bestpat'
        'h":true,"selectionReason":"First path received","pathFrom":"external","prefix":"203.0.113.0","prefixLen":24,'
        '"network":"203.0.113.0/24","version":1,"metric":0,"weight":0,"peerId":"10.1.0.1","path":"65201","origin":"IG'
        'P","nexthops":[{"ip":"10.1.0.1","hostname":"ce1","afi":"ipv4","used":true}]}]},"totalRoutes":3,"totalPaths":'
        '5,"numRoutes":3}'
    ),
    ('border1', 'show bgp vrf tenant-a ipv4 unicast neighbors 10.1.0.1 received-routes json'): (
        '{"bgpTableVersion":3,"bgpLocalRouterId":"10.255.0.13","defaultLocPrf":100,"localAS":65103,"receivedRoutes":{'
        '"198.51.100.0/24":{"addrPrefix":"198.51.100.0","prefixLen":24,"network":"198.51.100.0/24","nextHop":"10.1.0.'
        '1","metric":0,"weight":0,"path":"65201","origin":"IGP","valid":true,"best":true},"203.0.113.0/24":{"addrPref'
        'ix":"203.0.113.0","prefixLen":24,"network":"203.0.113.0/24","nextHop":"10.1.0.1","metric":0,"weight":0,"path'
        '":"65201","origin":"IGP","valid":true,"best":true}},"totalPrefixCounter":2,"filteredPrefixCounter":1,"totalP'
        'athsCount":0}'
    ),
    ('border1', 'show bgp vrf tenant-a ipv4 unicast neighbors 10.1.0.1 routes json'): (
        '{"vrfId":4,"vrfName":"tenant-a","tableVersion":3,"routerId":"10.255.0.13","defaultLocPrf":100,"localAS":6510'
        '3,"routes":{"203.0.113.0/24":[{"valid":true,"bestpath":true,"selectionReason":"First path received","pathFro'
        'm":"external","prefix":"203.0.113.0","prefixLen":24,"network":"203.0.113.0/24","version":1,"metric":0,"weigh'
        't":0,"peerId":"10.1.0.1","path":"65201","origin":"IGP","nexthops":[{"ip":"10.1.0.1","hostname":"ce1","afi":"'
        'ipv4","used":true}]}]},"totalRoutes":1,"totalPaths":5,"numRoutes":1}'
    ),
    ('border1', 'show bgp vrf tenant-a ipv4 unicast neighbors 10.1.0.1 advertised-routes json'): (
        '{"bgpTableVersion":3,"bgpLocalRouterId":"10.255.0.13","defaultLocPrf":100,"localAS":65103,"advertisedRoutes"'
        ':{"192.168.10.11/32":{"addrPrefix":"192.168.10.11","prefixLen":32,"network":"192.168.10.11/32","nextHop":"0.'
        '0.0.0","weight":0,"path":"","origin":"IGP","valid":true,"best":true}},"totalPrefixCounter":1,"filteredPrefix'
        'Counter":0,"totalPathsCount":1}'
    ),
    ('ce1', 'show running-config'): (
        'Building configuration...\n'
        '\n'
        'Current configuration:\n'
        '!\n'
        'frr version 10.7.1_git\n'
        'frr defaults traditional\n'
        'hostname ce1\n'
        'log file /tmp/frr.log informational\n'
        '!\n'
        'ip prefix-list SEND seq 10 permit 203.0.113.0/24\n'
        'ip prefix-list SEND seq 20 permit 198.51.100.0/24\n'
        'ip prefix-list RETURN seq 10 permit 192.168.10.11/32\n'
        '!\n'
        'router bgp 65201\n'
        ' bgp router-id 10.255.0.21\n'
        ' timers bgp 3 9\n'
        ' neighbor 10.1.0.0 remote-as 65103\n'
        ' !\n'
        ' address-family ipv4 unicast\n'
        '  network 198.51.100.0/24\n'
        '  network 203.0.113.0/24\n'
        '  neighbor 10.1.0.0 prefix-list RETURN in\n'
        '  neighbor 10.1.0.0 prefix-list SEND out\n'
        ' exit-address-family\n'
        'exit\n'
        '!\n'
        'end\n'
    ),
    ('ce1', 'show bgp ipv4 unicast summary json'): (
        '{"routerId":"10.255.0.21","as":65201,"vrfId":0,"vrfName":"default","tableVersion":3,"ribCount":3,"ribMemory"'
        ':480,"peerCount":1,"peerMemory":23528,"peers":{"10.1.0.0":{"hostname":"border1","softwareVersion":"n/a","rem'
        'oteAs":65103,"localAs":65201,"version":4,"msgRcvd":20,"msgSent":21,"tableVersion":3,"outq":0,"inq":0,"peerUp'
        'time":"00:00:51","peerUptimeMsec":51000,"peerUptimeEstablishedEpoch":1797586433,"pfxRcd":1,"pfxSnt":2,"state'
        '":"Established","peerState":"OK","connectionsEstablished":1,"connectionsDropped":0,"idType":"ipv4"}},"failed'
        'Peers":0,"displayedPeers":1,"totalPeers":1,"dynamicPeers":0,"bestPath":{"multiPathRelax":"false"}}'
    ),
    ('ce1', 'show bgp ipv4 unicast json'): (
        '{"vrfId":0,"vrfName":"default","tableVersion":3,"routerId":"10.255.0.21","defaultLocPrf":100,"localAS":65201'
        ',"routes":{"192.168.10.11/32":[{"valid":true,"bestpath":true,"selectionReason":"First path received","pathFr'
        'om":"external","prefix":"192.168.10.11","prefixLen":32,"network":"192.168.10.11/32","version":3,"weight":0,"'
        'peerId":"10.1.0.0","path":"65103","origin":"IGP","nexthops":[{"ip":"10.1.0.0","hostname":"border1","afi":"ip'
        'v4","used":true}]}],"198.51.100.0/24":[{"valid":true,"bestpath":true,"selectionReason":"First path received"'
        ',"pathFrom":"external","prefix":"198.51.100.0","prefixLen":24,"network":"198.51.100.0/24","version":2,"metri'
        'c":0,"weight":32768,"peerId":"(unspec)","path":"","origin":"IGP","nexthops":[{"ip":"0.0.0.0","hostname":"ce1'
        '","afi":"ipv4","used":true}]}],"203.0.113.0/24":[{"valid":true,"bestpath":true,"selectionReason":"First path'
        ' received","pathFrom":"external","prefix":"203.0.113.0","prefixLen":24,"network":"203.0.113.0/24","version":'
        '1,"metric":0,"weight":32768,"peerId":"(unspec)","path":"","origin":"IGP","nexthops":[{"ip":"0.0.0.0","hostna'
        'me":"ce1","afi":"ipv4","used":true}]}]},"totalRoutes":3,"totalPaths":3,"numRoutes":3}'
    ),
    ('ce1', 'show bgp ipv4 unicast neighbors 10.1.0.0 advertised-routes json'): (
        '{"bgpTableVersion":3,"bgpLocalRouterId":"10.255.0.21","defaultLocPrf":100,"localAS":65201,"advertisedRoutes"'
        ':{"198.51.100.0/24":{"addrPrefix":"198.51.100.0","prefixLen":24,"network":"198.51.100.0/24","nextHop":"0.0.0'
        '.0","metric":0,"weight":0,"path":"","origin":"IGP","valid":true,"best":true},"203.0.113.0/24":{"addrPrefix":'
        '"203.0.113.0","prefixLen":24,"network":"203.0.113.0/24","nextHop":"0.0.0.0","metric":0,"weight":0,"path":"",'
        '"origin":"IGP","valid":true,"best":true}},"totalPrefixCounter":2,"filteredPrefixCounter":0,"totalPathsCount"'
        ':2}'
    ),
    ('ce1', 'show ip route json'): (
        '{"10.1.0.0/31":[{"protocol":"connected","selected":true,"destSelected":true,"distance":0,"metric":0,"install'
        'ed":true,"nexthopGroupId":4,"vrfId":0,"vrfName":"default","uptime":"00:00:55","prefix":"10.1.0.0/31","prefix'
        'Len":31,"table":254,"internalStatus":16,"internalFlags":8,"internalNextHopNum":1,"internalNextHopActiveNum":'
        '1,"internalNextHopFibInstalledNum":1,"installedNexthopGroupId":4,"receivedNexthopGroupId":4,"nexthops":[{"fl'
        'ags":3,"fib":true,"directlyConnected":true,"interfaceIndex":8872,"interfaceName":"eth1","active":true,"weigh'
        't":1}]}],"10.1.0.1/32":[{"protocol":"local","selected":true,"destSelected":true,"distance":0,"metric":0,"ins'
        'talled":true,"nexthopGroupId":4,"vrfId":0,"vrfName":"default","uptime":"00:00:55","prefix":"10.1.0.1/32","pr'
        'efixLen":32,"table":254,"internalStatus":16,"internalFlags":8,"internalNextHopNum":1,"internalNextHopActiveN'
        'um":1,"internalNextHopFibInstalledNum":1,"installedNexthopGroupId":4,"receivedNexthopGroupId":4,"nexthops":['
        '{"flags":3,"fib":true,"directlyConnected":true,"interfaceIndex":8872,"interfaceName":"eth1","active":true,"w'
        'eight":1}]}],"10.255.0.21/32":[{"protocol":"local","distance":0,"metric":0,"installed":true,"nexthopGroupId"'
        ':3,"vrfId":0,"vrfName":"default","uptime":"00:00:55","prefix":"10.255.0.21/32","prefixLen":32,"table":254,"i'
        'nternalStatus":16,"internalFlags":0,"internalNextHopNum":1,"internalNextHopActiveNum":1,"internalNextHopFibI'
        'nstalledNum":1,"receivedNexthopGroupId":3,"nexthops":[{"flags":3,"fib":true,"directlyConnected":true,"interf'
        'aceIndex":1,"interfaceName":"lo","active":true,"weight":1}]},{"protocol":"connected","selected":true,"destSe'
        'lected":true,"distance":0,"metric":0,"installed":true,"nexthopGroupId":3,"vrfId":0,"vrfName":"default","upti'
        'me":"00:00:55","prefix":"10.255.0.21/32","prefixLen":32,"table":254,"internalStatus":16,"internalFlags":8,"i'
        'nternalNextHopNum":1,"internalNextHopActiveNum":1,"internalNextHopFibInstalledNum":1,"installedNexthopGroupI'
        'd":3,"receivedNexthopGroupId":3,"nexthops":[{"flags":3,"fib":true,"directlyConnected":true,"interfaceIndex":'
        '1,"interfaceName":"lo","active":true,"weight":1}]}],"192.168.10.11/32":[{"protocol":"bgp","selected":true,"d'
        'estSelected":true,"distance":20,"metric":0,"installed":true,"nexthopGroupId":8,"vrfId":0,"vrfName":"default"'
        ',"uptime":"00:00:37","prefix":"192.168.10.11/32","prefixLen":32,"table":254,"internalStatus":16,"internalFla'
        'gs":8,"internalNextHopNum":1,"internalNextHopActiveNum":1,"internalNextHopFibInstalledNum":1,"installedNexth'
        'opGroupId":8,"receivedNexthopGroupId":8,"nexthops":[{"flags":3,"fib":true,"ip":"10.1.0.0","afi":"ipv4","inte'
        'rfaceIndex":8872,"interfaceName":"eth1","active":true,"weight":1}]}],"198.51.100.0/24":[{"protocol":"connect'
        'ed","selected":true,"destSelected":true,"distance":0,"metric":0,"installed":true,"nexthopGroupId":3,"vrfId":'
        '0,"vrfName":"default","uptime":"00:00:55","prefix":"198.51.100.0/24","prefixLen":24,"table":254,"internalSta'
        'tus":16,"internalFlags":8,"internalNextHopNum":1,"internalNextHopActiveNum":1,"internalNextHopFibInstalledNu'
        'm":1,"installedNexthopGroupId":3,"receivedNexthopGroupId":3,"nexthops":[{"flags":3,"fib":true,"directlyConne'
        'cted":true,"interfaceIndex":1,"interfaceName":"lo","active":true,"weight":1}]}],"198.51.100.1/32":[{"protoco'
        'l":"local","selected":true,"destSelected":true,"distance":0,"metric":0,"installed":true,"nexthopGroupId":3,"'
        'vrfId":0,"vrfName":"default","uptime":"00:00:55","prefix":"198.51.100.1/32","prefixLen":32,"table":254,"inte'
        'rnalStatus":16,"internalFlags":8,"internalNextHopNum":1,"internalNextHopActiveNum":1,"internalNextHopFibInst'
        'alledNum":1,"installedNexthopGroupId":3,"receivedNexthopGroupId":3,"nexthops":[{"flags":3,"fib":true,"direct'
        'lyConnected":true,"interfaceIndex":1,"interfaceName":"lo","active":true,"weight":1}]}],"203.0.113.0/24":[{"p'
        'rotocol":"connected","selected":true,"destSelected":true,"distance":0,"metric":0,"installed":true,"nexthopGr'
        'oupId":3,"vrfId":0,"vrfName":"default","uptime":"00:00:55","prefix":"203.0.113.0/24","prefixLen":24,"table":'
        '254,"internalStatus":16,"internalFlags":8,"internalNextHopNum":1,"internalNextHopActiveNum":1,"internalNextH'
        'opFibInstalledNum":1,"installedNexthopGroupId":3,"receivedNexthopGroupId":3,"nexthops":[{"flags":3,"fib":tru'
        'e,"directlyConnected":true,"interfaceIndex":1,"interfaceName":"lo","active":true,"weight":1}]}],"203.0.113.1'
        '/32":[{"protocol":"local","selected":true,"destSelected":true,"distance":0,"metric":0,"installed":true,"next'
        'hopGroupId":3,"vrfId":0,"vrfName":"default","uptime":"00:00:55","prefix":"203.0.113.1/32","prefixLen":32,"ta'
        'ble":254,"internalStatus":16,"internalFlags":8,"internalNextHopNum":1,"internalNextHopActiveNum":1,"internal'
        'NextHopFibInstalledNum":1,"installedNexthopGroupId":3,"receivedNexthopGroupId":3,"nexthops":[{"flags":3,"fib'
        '":true,"directlyConnected":true,"interfaceIndex":1,"interfaceName":"lo","active":true,"weight":1}]}]}'
    ),
    ('ce1', 'ip -j addr show'): (
        '[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"qdisc":"noqueue","operstate":"'
        'UNKNOWN","group":"default","txqlen":1000,"link_type":"loopback","address":"00:00:00:00:00:00","broadcast":"0'
        '0:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host","label":"lo'
        '","valid_life_time":4294967295,"preferred_life_time":4294967295},{"family":"inet","local":"10.255.0.21","pre'
        'fixlen":32,"scope":"global","label":"lo","valid_life_time":4294967295,"preferred_life_time":4294967295},{"fa'
        'mily":"inet","local":"203.0.113.1","prefixlen":24,"scope":"global","label":"lo","valid_life_time":4294967295'
        ',"preferred_life_time":4294967295},{"family":"inet","local":"198.51.100.1","prefixlen":24,"scope":"global","'
        'label":"lo","valid_life_time":4294967295,"preferred_life_time":4294967295},{"family":"inet6","local":"::1","'
        'prefixlen":128,"scope":"host","protocol":"kernel_lo","valid_life_time":4294967295,"preferred_life_time":4294'
        '967295}]},{"ifindex":8872,"link_index":8871,"ifname":"eth1","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"'
        '],"mtu":1500,"qdisc":"noqueue","operstate":"UP","group":"default","link_type":"ether","address":"aa:c1:ab:81'
        ':4c:21","broadcast":"ff:ff:ff:ff:ff:ff","link_netnsid":1,"altnames":["clab-o-6cb61df78b6d41b3"],"addr_info":'
        '[{"family":"inet","local":"10.1.0.1","prefixlen":31,"scope":"global","label":"eth1","valid_life_time":429496'
        '7295,"preferred_life_time":4294967295},{"family":"inet6","local":"fe80::a8c1:abff:fe81:4c21","prefixlen":64,'
        '"scope":"link","protocol":"kernel_ll","valid_life_time":4294967295,"preferred_life_time":4294967295}]}]'
    ),
    ('ce1', 'ip -j route show table all'): (
        '[{"dst":"10.1.0.0/31","dev":"eth1","protocol":"kernel","scope":"link","prefsrc":"10.1.0.1","flags":[]},{"dst'
        '":"192.168.10.11","nhid":8,"gateway":"10.1.0.0","dev":"eth1","protocol":"bgp","metric":20,"flags":[]},{"type'
        '":"local","dst":"10.1.0.1","dev":"eth1","table":"local","protocol":"kernel","scope":"host","prefsrc":"10.1.0'
        '.1","flags":[]},{"type":"local","dst":"10.255.0.21","dev":"lo","table":"local","protocol":"kernel","scope":"'
        'host","prefsrc":"10.255.0.21","flags":[]},{"type":"local","dst":"127.0.0.0/8","dev":"lo","table":"local","pr'
        'otocol":"kernel","scope":"host","prefsrc":"127.0.0.1","flags":[]},{"type":"local","dst":"127.0.0.1","dev":"l'
        'o","table":"local","protocol":"kernel","scope":"host","prefsrc":"127.0.0.1","flags":[]},{"type":"broadcast",'
        '"dst":"127.255.255.255","dev":"lo","table":"local","protocol":"kernel","scope":"link","prefsrc":"127.0.0.1",'
        '"flags":[]},{"type":"local","dst":"198.51.100.0/24","dev":"lo","table":"local","protocol":"kernel","scope":"'
        'host","prefsrc":"198.51.100.1","flags":[]},{"type":"local","dst":"198.51.100.1","dev":"lo","table":"local","'
        'protocol":"kernel","scope":"host","prefsrc":"198.51.100.1","flags":[]},{"type":"broadcast","dst":"198.51.100'
        '.255","dev":"lo","table":"local","protocol":"kernel","scope":"link","prefsrc":"198.51.100.1","flags":[]},{"t'
        'ype":"local","dst":"203.0.113.0/24","dev":"lo","table":"local","protocol":"kernel","scope":"host","prefsrc":'
        '"203.0.113.1","flags":[]},{"type":"local","dst":"203.0.113.1","dev":"lo","table":"local","protocol":"kernel"'
        ',"scope":"host","prefsrc":"203.0.113.1","flags":[]},{"type":"broadcast","dst":"203.0.113.255","dev":"lo","ta'
        'ble":"local","protocol":"kernel","scope":"link","prefsrc":"203.0.113.1","flags":[]},{"dst":"fe80::/64","dev"'
        ':"eth1","protocol":"kernel","metric":256,"flags":[],"pref":"medium"},{"type":"local","dst":"::1","dev":"lo",'
        '"table":"local","protocol":"kernel","metric":0,"flags":[],"pref":"medium"},{"type":"local","dst":"fe80::a8c1'
        ':abff:fe81:4c21","dev":"eth1","table":"local","protocol":"kernel","metric":0,"flags":[],"pref":"medium"},{"t'
        'ype":"multicast","dst":"ff00::/8","dev":"eth1","table":"local","protocol":"kernel","metric":256,"flags":[],"'
        'pref":"medium"}]'
    ),
}

WITHDRAWN = {
    ('border1', 'show bgp vrf tenant-a ipv4 unicast summary json'): (
        '{"routerId":"10.255.0.13","as":65103,"vrfId":4,"vrfName":"tenant-a","tableVersion":8,"ribCount":3,"ribMemory'
        '":480,"peerCount":1,"peerMemory":23528,"peers":{"10.1.0.1":{"hostname":"ce1","softwareVersion":"n/a","remote'
        'As":65201,"localAs":65103,"version":4,"msgRcvd":50,"msgSent":51,"tableVersion":7,"outq":0,"inq":0,"peerUptim'
        'e":"00:02:18","peerUptimeMsec":138000,"peerUptimeEstablishedEpoch":1797586433,"pfxRcd":0,"pfxSnt":1,"state":'
        '"Established","peerState":"OK","connectionsEstablished":1,"connectionsDropped":0,"idType":"ipv4"}},"failedPe'
        'ers":0,"displayedPeers":1,"totalPeers":1,"dynamicPeers":0,"bestPath":{"multiPathRelax":"false"}}'
    ),
    ('border1', 'show bgp vrf tenant-a ipv4 unicast json'): (
        '{"vrfId":4,"vrfName":"tenant-a","tableVersion":8,"routerId":"10.255.0.13","defaultLocPrf":100,"localAS":6510'
        '3,"routes":{"192.168.10.11/32":[{"valid":true,"bestpath":true,"selectionReason":"Neighbor IP","pathFrom":"ex'
        'ternal","prefix":"192.168.10.11","prefixLen":32,"network":"192.168.10.11/32","version":6,"locPrf":175,"weigh'
        't":0,"peerId":"10.255.0.1","path":"","origin":"IGP","announceNexthopSelf":true,"nexthops":[{"ip":"10.254.0.1'
        '1","hostname":"spine1","afi":"ipv4","used":true}]},{"valid":true,"multipath":true,"pathFrom":"external","pre'
        'fix":"192.168.10.11","prefixLen":32,"network":"192.168.10.11/32","version":6,"locPrf":175,"weight":0,"peerId'
        '":"10.255.0.2","path":"","origin":"IGP","announceNexthopSelf":true,"nexthops":[{"ip":"10.254.0.11","hostname'
        '":"spine2","afi":"ipv4","used":true}]}],"192.168.20.12/32":[{"valid":true,"bestpath":true,"selectionReason":'
        '"Neighbor IP","pathFrom":"external","prefix":"192.168.20.12","prefixLen":32,"network":"192.168.20.12/32","ve'
        'rsion":7,"locPrf":175,"weight":0,"peerId":"10.255.0.1","path":"","origin":"IGP","announceNexthopSelf":true,"'
        'nexthops":[{"ip":"10.254.0.12","hostname":"spine1","afi":"ipv4","used":true}]},{"valid":true,"multipath":tru'
        'e,"pathFrom":"external","prefix":"192.168.20.12","prefixLen":32,"network":"192.168.20.12/32","version":7,"lo'
        'cPrf":175,"weight":0,"peerId":"10.255.0.2","path":"","origin":"IGP","announceNexthopSelf":true,"nexthops":[{'
        '"ip":"10.254.0.12","hostname":"spine2","afi":"ipv4","used":true}]}]},"totalRoutes":2,"totalPaths":4,"numRout'
        'es":2}'
    ),
    ('border1', 'show bgp vrf tenant-a ipv4 unicast neighbors 10.1.0.1 received-routes json'): (
        '{"bgpTableVersion":8,"bgpLocalRouterId":"10.255.0.13","defaultLocPrf":100,"localAS":65103,"receivedRoutes":{'
        '"198.51.100.0/24":{"addrPrefix":"198.51.100.0","prefixLen":24,"network":"198.51.100.0/24","nextHop":"10.1.0.'
        '1","metric":0,"weight":0,"path":"65201","origin":"IGP","valid":true,"best":true}},"totalPrefixCounter":1,"fi'
        'lteredPrefixCounter":1,"totalPathsCount":0}'
    ),
    ('border1', 'show bgp vrf tenant-a ipv4 unicast neighbors 10.1.0.1 routes json'): (
        '{"vrfId":4,"vrfName":"tenant-a","tableVersion":8,"routerId":"10.255.0.13","defaultLocPrf":100,"localAS":6510'
        '3,"routes":{},"totalRoutes":0,"totalPaths":4,"numRoutes":0}'
    ),
    ('ce1', 'show running-config'): (
        'Building configuration...\n'
        '\n'
        'Current configuration:\n'
        '!\n'
        'frr version 10.7.1_git\n'
        'frr defaults traditional\n'
        'hostname ce1\n'
        'log file /tmp/frr.log informational\n'
        '!\n'
        'ip prefix-list SEND seq 10 permit 203.0.113.0/24\n'
        'ip prefix-list SEND seq 20 permit 198.51.100.0/24\n'
        'ip prefix-list RETURN seq 10 permit 192.168.10.11/32\n'
        '!\n'
        'router bgp 65201\n'
        ' bgp router-id 10.255.0.21\n'
        ' timers bgp 3 9\n'
        ' neighbor 10.1.0.0 remote-as 65103\n'
        ' !\n'
        ' address-family ipv4 unicast\n'
        '  network 198.51.100.0/24\n'
        '  neighbor 10.1.0.0 prefix-list RETURN in\n'
        '  neighbor 10.1.0.0 prefix-list SEND out\n'
        ' exit-address-family\n'
        'exit\n'
        '!\n'
        'end\n'
    ),
    ('ce1', 'show bgp ipv4 unicast summary json'): (
        '{"routerId":"10.255.0.21","as":65201,"vrfId":0,"vrfName":"default","tableVersion":6,"ribCount":2,"ribMemory"'
        ':320,"peerCount":1,"peerMemory":23528,"peers":{"10.1.0.0":{"hostname":"border1","softwareVersion":"n/a","rem'
        'oteAs":65103,"localAs":65201,"version":4,"msgRcvd":51,"msgSent":51,"tableVersion":6,"outq":0,"inq":0,"peerUp'
        'time":"00:02:17","peerUptimeMsec":137000,"peerUptimeEstablishedEpoch":1797586433,"pfxRcd":1,"pfxSnt":1,"stat'
        'e":"Established","peerState":"OK","connectionsEstablished":1,"connectionsDropped":0,"idType":"ipv4"}},"faile'
        'dPeers":0,"displayedPeers":1,"totalPeers":1,"dynamicPeers":0,"bestPath":{"multiPathRelax":"false"}}'
    ),
    ('ce1', 'show bgp ipv4 unicast json'): (
        '{"vrfId":0,"vrfName":"default","tableVersion":6,"routerId":"10.255.0.21","defaultLocPrf":100,"localAS":65201'
        ',"routes":{"192.168.10.11/32":[{"valid":true,"bestpath":true,"selectionReason":"First path received","pathFr'
        'om":"external","prefix":"192.168.10.11","prefixLen":32,"network":"192.168.10.11/32","version":5,"weight":0,"'
        'peerId":"10.1.0.0","path":"65103","origin":"IGP","nexthops":[{"ip":"10.1.0.0","hostname":"border1","afi":"ip'
        'v4","used":true}]}],"198.51.100.0/24":[{"valid":true,"bestpath":true,"selectionReason":"First path received"'
        ',"pathFrom":"external","prefix":"198.51.100.0","prefixLen":24,"network":"198.51.100.0/24","version":2,"metri'
        'c":0,"weight":32768,"peerId":"(unspec)","path":"","origin":"IGP","nexthops":[{"ip":"0.0.0.0","hostname":"ce1'
        '","afi":"ipv4","used":true}]}]},"totalRoutes":2,"totalPaths":2,"numRoutes":2}'
    ),
    ('ce1', 'show bgp ipv4 unicast neighbors 10.1.0.0 advertised-routes json'): (
        '{"bgpTableVersion":6,"bgpLocalRouterId":"10.255.0.21","defaultLocPrf":100,"localAS":65201,"advertisedRoutes"'
        ':{"198.51.100.0/24":{"addrPrefix":"198.51.100.0","prefixLen":24,"network":"198.51.100.0/24","nextHop":"0.0.0'
        '.0","metric":0,"weight":0,"path":"","origin":"IGP","valid":true,"best":true}},"totalPrefixCounter":1,"filter'
        'edPrefixCounter":0,"totalPathsCount":1}'
    ),
}

IDS = [
    ("ce.session", "border1"),
    ("ce.session", "ce1"),
    ("ce.policy", "border1"),
    ("ce.policy", "ce1"),
    ("ce.originate", "ce1"),
    ("ce.local-ping", "ce1"),
    ("ce.import", "border1"),
    ("ce.return", "border1"),
    ("ce.return", "ce1"),
]
CONFIG = "show running-config"
BORDER_SUMMARY = "show bgp vrf tenant-a ipv4 unicast summary json"
BORDER_TABLE = "show bgp vrf tenant-a ipv4 unicast json"
RECEIVED = "show bgp vrf tenant-a ipv4 unicast neighbors 10.1.0.1 received-routes json"
ACCEPTED = "show bgp vrf tenant-a ipv4 unicast neighbors 10.1.0.1 routes json"
TO_CE = "show bgp vrf tenant-a ipv4 unicast neighbors 10.1.0.1 advertised-routes json"
CE_SUMMARY = "show bgp ipv4 unicast summary json"
CE_TABLE = "show bgp ipv4 unicast json"
TO_BORDER = "show bgp ipv4 unicast neighbors 10.1.0.0 advertised-routes json"
CE_RIB = "show ip route json"
CE_ADDR = "ip -j addr show"
CE_KERNEL = "ip -j route show table all"
RETURN = "192.168.10.11/32"
APPROVED, REJECTED = "203.0.113.0/24", "198.51.100.0/24"


def argv(command):
    return tuple(command.split()) if command.startswith("ip ") else ("vtysh", "-c", command)


def responses(recorded=PILOT_B, manifest=B):
    replies = {(node, argv(command)): reply for (node, command), reply in recorded.items()}
    external = manifest["irb"]["external"]
    for ip in (external["approved_ip"], external["rejected_ip"]):
        replies[external["ce"], (*PING, "-I", ip, ip)] = ping_output(ip, ip, 56, 3, 3)
    return replies


def verify(tmp_path, replies, manifest=B):
    return list(verify_ce.checks(Session(FakeRun(tmp_path, replies, manifest), 0)))


def test_interruption_during_policy_keeps_both_session_results(tmp_path, monkeypatch):
    session = Session(FakeRun(tmp_path, responses(), B), 0)

    def interrupt(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(verify_ce, "_border_policy", interrupt)
    completed = []
    with pytest.raises(KeyboardInterrupt):
        completed.extend(verify_ce.checks(session))
    assert [c["node"] for c in completed if c["id"] == "ce.session" and c["passed"]] == ["border1", "ce1"]


def failed(results):
    return sorted((result["id"], result["node"]) for result in results if not result["passed"])


def data(node, command, change):
    def mutate(replies):
        key = (node, argv(command))
        value = json.loads(replies[key])
        change(value)
        replies[key] = json.dumps(value)

    return mutate


def text(node, old, new):
    def mutate(replies):
        key = (node, argv(CONFIG))
        assert old in replies[key]
        replies[key] = replies[key].replace(old, new)

    return mutate


def silent(ip):
    def mutate(replies):
        replies["ce1", (*PING, "-I", ip, ip)] = ping_output(ip, ip, 56, 3, 0)

    return mutate


def test_pilot_b_passes_every_check_once_per_node(tmp_path):
    results = verify(tmp_path, responses())

    assert [(result["id"], result["node"]) for result in results] == IDS
    assert len(set(IDS)) == len(IDS)
    assert failed(results) == []


def test_checks_keep_the_raw_cli_output_as_evidence(tmp_path):
    results = verify(tmp_path, responses())

    policy = next(result for result in results if (result["id"], result["node"]) == ("ce.policy", "border1"))
    [path] = policy["evidence"].split()
    assert (tmp_path / path).read_text() == PILOT_B["border1", CONFIG]
    routes = next(result for result in results if (result["id"], result["node"]) == ("ce.return", "ce1"))
    assert [name.rsplit("/", 1)[1] for name in routes["evidence"].split()] == [
        "show-bgp-ipv4-unicast-json.json", "show-ip-route-json.json", "ip-j-route-show-table-all.json",
    ]


def test_withdrawn_approved_prefix_fails_only_its_origination_and_admission(tmp_path):
    results = verify(tmp_path, responses({**PILOT_B, **WITHDRAWN}))

    assert failed(results) == [("ce.import", "border1"), ("ce.originate", "ce1"), ("ce.policy", "ce1")]
    imported = next(result for result in results if result["id"] == "ce.import")
    assert imported["observed"]["received"] == {REJECTED: {"nextHop": "10.1.0.1", "path": "65201"}}
    assert imported["observed"]["accepted"] == {}


@pytest.mark.parametrize(
    ("mutate", "failures"),
    [
        pytest.param(data("border1", BORDER_SUMMARY, lambda d: d["peers"]["10.1.0.1"].update(state="Active")),
                     [("ce.session", "border1")], id="border-peer-down"),
        pytest.param(data("border1", BORDER_SUMMARY, lambda d: d.update(vrfName="default")),
                     [("ce.session", "border1")], id="peer-outside-tenant-vrf"),
        pytest.param(data("border1", BORDER_SUMMARY, lambda d: d.pop("peers")),
                     [("ce.session", "border1")], id="peers-vanished"),
        pytest.param(data("ce1", CE_SUMMARY, lambda d: d["peers"]["10.1.0.0"].update(remoteAs=65000)),
                     [("ce.session", "ce1")], id="ce-wrong-remote-as"),
        pytest.param(data("ce1", CE_SUMMARY, lambda d: d["peers"]["10.1.0.0"].pop("localAs")),
                     [("ce.session", "ce1")], id="ce-local-as-vanished"),
        pytest.param(text("border1", "permit 203.0.113.0/24\n",
                          "permit 203.0.113.0/24\nip prefix-list APPROVED seq 20 permit 198.51.100.0/24\n"),
                     [("ce.policy", "border1")], id="approved-list-admits-rejected"),
        pytest.param(text("border1", "permit 203.0.113.0/24\n", "permit 203.0.113.0/24 le 32\n"),
                     [("ce.policy", "border1")], id="approved-list-not-exact"),
        pytest.param(text("border1", "advertise ipv4 unicast route-map APPROVED-ONLY", "advertise ipv4 unicast"),
                     [("ce.policy", "border1")], id="export-without-route-map"),
        pytest.param(text("border1", " match ip address prefix-list APPROVED\n", ""),
                     [("ce.policy", "border1")], id="export-map-matches-everything"),
        pytest.param(text("border1", "  neighbor 10.1.0.1 prefix-list APPROVED in\n", ""),
                     [("ce.policy", "border1")], id="inbound-filter-removed"),
        pytest.param(text("border1", "  neighbor 10.1.0.1 activate\n",
                          "  network 192.168.10.11/32\n  neighbor 10.1.0.1 activate\n"),
                     [("ce.policy", "border1")], id="return-originated-by-network"),
        pytest.param(text("border1", " vni 50001\n", " vni 50001\n ip route 192.168.10.11/32 vlan4001\n"),
                     [("ce.policy", "border1")], id="return-injected-by-static-route"),
        pytest.param(text("border1", "  neighbor 10.1.0.1 activate\n",
                          "  neighbor 10.1.0.1 activate\n  neighbor 10.1.0.1 default-originate\n"),
                     [("ce.policy", "border1")], id="default-originated-to-ce"),
        pytest.param(text("ce1", "ip prefix-list SEND seq 20 permit 198.51.100.0/24\n", ""),
                     [("ce.policy", "ce1")], id="ce-sends-only-approved"),
        pytest.param(text("ce1", "  network 198.51.100.0/24\n", "  redistribute connected\n"),
                     [("ce.policy", "ce1")], id="ce-redistributes-instead-of-network"),
        pytest.param(text("ce1", "RETURN seq 10 permit 192.168.10.11/32\n",
                          "RETURN seq 10 permit 192.168.10.11/32\nip prefix-list RETURN seq 20 permit 192.168.10.99/32\n"),
                     [("ce.policy", "ce1")], id="ce-return-admits-more"),
        pytest.param(text("ce1", "SEND seq 10 permit 203.0.113.0/24", "SEND seq 30 permit 203.0.113.0/24"),
                     [("ce.policy", "ce1")], id="ce-send-priority-swapped"),
        pytest.param(text("ce1", "SEND seq 20 permit", "SEND seq 15 permit"), [], id="ce-send-renumbered"),
        pytest.param(data("ce1", CE_ADDR, lambda d: d[0].update(
                         addr_info=[addr for addr in d[0]["addr_info"] if addr["local"] != "198.51.100.1"])),
                     [("ce.originate", "ce1")], id="rejected-address-missing"),
        pytest.param(data("ce1", TO_BORDER, lambda d: (d["advertisedRoutes"].pop(REJECTED),
                                                       d.update(totalPrefixCounter=1))),
                     [("ce.originate", "ce1")], id="rejected-not-advertised"),
        pytest.param(data("ce1", CE_TABLE, lambda d: d["routes"][REJECTED][0].update(peerId="10.1.0.0")),
                     [("ce.originate", "ce1"), ("ce.return", "ce1")], id="rejected-learned-not-originated"),
        pytest.param(silent("198.51.100.1"), [("ce.local-ping", "ce1")], id="rejected-address-silent"),
        pytest.param(data("border1", RECEIVED, lambda d: (d["receivedRoutes"].pop(REJECTED),
                                                          d.update(totalPrefixCounter=1))),
                     [("ce.import", "border1")], id="rejected-never-received"),
        pytest.param(data("border1", RECEIVED, lambda d: d.pop("filteredPrefixCounter")),
                     [("ce.import", "border1")], id="filter-counter-vanished"),
        pytest.param(data("border1", RECEIVED, lambda d: (d.clear(),
                                                          d.update(warning="Inbound soft reconfiguration not enabled"))),
                     [("ce.import", "border1")], id="received-routes-unavailable"),
        pytest.param(data("border1", ACCEPTED, lambda d: d["routes"].update({REJECTED: d["routes"][APPROVED]})),
                     [("ce.import", "border1")], id="rejected-passes-inbound-policy"),
        pytest.param(data("border1", BORDER_TABLE, lambda d: d["routes"].update({REJECTED: d["routes"][APPROVED]})),
                     [("ce.import", "border1")], id="rejected-in-tenant-table"),
        pytest.param(data("border1", BORDER_TABLE, lambda d: d["routes"].update({RETURN: [
                         {"valid": True, "bestpath": True, "peerId": "(unspec)", "path": "",
                          "nexthops": [{"ip": "0.0.0.0"}]}]})),
                     [("ce.return", "border1")], id="return-originated-on-border"),
        pytest.param(data("border1", BORDER_TABLE, lambda d: [path["nexthops"][0].update(ip="10.254.0.12")
                                                              for path in d["routes"][RETURN]]),
                     [("ce.return", "border1")], id="return-from-wrong-vtep"),
        pytest.param(data("border1", TO_CE, lambda d: d.update(
                         totalPrefixCounter=2, advertisedRoutes={**d["advertisedRoutes"], "192.168.20.12/32": {}})),
                     [("ce.return", "border1")], id="hostb-sent-to-ce"),
        pytest.param(data("ce1", CE_TABLE, lambda d: d["routes"].update({"0.0.0.0/0": d["routes"][RETURN]})),
                     [("ce.return", "ce1")], id="ce-learns-default"),
        pytest.param(data("ce1", CE_RIB, lambda d: d.update({"0.0.0.0/0": [
                         {"protocol": "static", "selected": True, "installed": True, "nexthops": [
                             {"ip": "10.1.0.0", "interfaceName": "eth1", "active": True, "fib": True}]}]})),
                     [("ce.return", "ce1")], id="ce-static-default-in-rib"),
        pytest.param(data("ce1", CE_RIB, lambda d: d[RETURN][0].pop("installed")),
                     [("ce.return", "ce1")], id="return-not-installed"),
        pytest.param(data("ce1", CE_KERNEL, lambda d: d.append(
                         {"dst": "default", "gateway": "10.1.0.0", "dev": "eth1", "protocol": "static", "flags": []})),
                     [("ce.return", "ce1")], id="ce-kernel-default"),
        pytest.param(data("ce1", CE_KERNEL, lambda d: d.append(
                         {"dst": "default", "table": "100", "gateway": "10.1.0.0", "dev": "eth1", "flags": []})),
                     [("ce.return", "ce1")], id="ce-default-in-another-table"),
        pytest.param(data("ce1", CE_KERNEL, lambda d: d.append(
                         {"type": "blackhole", "dst": "192.168.10.0/24", "protocol": "static", "flags": []})),
                     [("ce.return", "ce1")], id="ce-extra-tenant-route"),
        pytest.param(data("ce1", CE_KERNEL, lambda d: d[1].update(dev="eth2")),
                     [("ce.return", "ce1")], id="return-on-wrong-interface"),
    ],
)
def test_each_broken_boundary_fails_only_its_own_check(tmp_path, mutate, failures):
    replies = responses()
    mutate(replies)

    assert failed(verify(tmp_path, replies)) == failures


def test_names_addresses_and_policy_come_from_the_manifest(tmp_path):
    swaps = [("tenant-a", "blue"), ("10.1.0.0", "10.9.0.4"), ("10.1.0.1", "10.9.0.5"), ("203.0.113.", "100.64.7."),
             ("65201", "65299")]

    def renumber(value):
        for old, new in swaps:
            value = value.replace(old, new)
        return value

    manifest = json.loads(renumber(json.dumps(B)))
    next(link for link in manifest["links"] if link["b"] == "ce1")["b_if"] = "eth7"
    recorded = {
        (node, renumber(command)): renumber(reply).replace("eth1", "eth7") if node == "ce1" else renumber(reply)
        for (node, command), reply in PILOT_B.items()
    }
    run = FakeRun(tmp_path, responses(recorded, manifest), manifest)

    results = list(verify_ce.checks(Session(run, 0)))

    assert failed(results) == []
    assert ("border1", argv("show bgp vrf blue ipv4 unicast neighbors 10.9.0.5 received-routes json")) in run.calls
    assert next(result for result in results if result["id"] == "ce.local-ping")["expected"] == [
        {"src": "100.64.7.1", "dst": "100.64.7.1", "received": 3},
        {"src": "198.51.100.1", "dst": "198.51.100.1", "received": 3},
    ]


def test_labs_without_a_ce_are_refused(tmp_path):
    manifest = {**B, "irb": {**B["irb"], "external": None}}

    with pytest.raises(ValueError, match="no external CE"):
        verify(tmp_path, {}, manifest)
