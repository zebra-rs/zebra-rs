# IS-IS redistribute dhcp

## Overview

`redistribute dhcp` in `router isis` advertises the routes a DHCP lease
gave, `D` in `show ip route`: those of zebra-rs's own client, a delegated
prefix among them, and those another program's client installed
(`proto dhcp`). The instance of a VRF does the same with its own table.

## Test Topology

```
    a ──── b ──── s1 (DHCP and DHCPv6 server)
           │
           c (b's vrf-a)

    b, default instance:  redistribute dhcp metric 20, static metric 40
    b, vrf-a instance:    redistribute dhcp metric 70
```

## Notes

DHCP routes in b:

| Route | From |
|-------|------|
| 0.0.0.0/0, 10.71.1.0/24 | the lease (classless routes) |
| 2001:db8:100::/56 | the delegated prefix |
| 10.71.2.0/24, ::/0 | `ip route add ... proto dhcp` |
| 10.72.2.0/24, 2001:db8:72:2::/64 | the same, in vrf-a |

The leased routes have distance 210, so a static one takes them over.

The kernel routes 10.71.9.0/24 and 2001:db8:71:9::/64 are there to tell
the two sources apart. A metric seen on a or c is the one configured plus
the link's 10. Requires dnsmasq on the host.

## Config Files

- a.yaml, c.yaml: the neighbours of b's two instances.
- b.yaml: the leases, and `redistribute dhcp` and `redistribute static`.
- b-static.yaml: b.yaml with static routes to 0.0.0.0/0 and 2001:db8:100::/56.
- b-policy.yaml: b.yaml with policies that deny the default routes, and metric 50.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| The routes of both clients are advertised, and a kernel route is not | |
| The instance of a VRF advertises those of its own table | |
| A static route takes a prefix over | |
| The DHCP route takes it back | |
| The policy keeps the default routes in and the metric applies | |
| Without the policy they are advertised again | |
| A released lease withdraws its routes only | |
| Teardown topology | |
