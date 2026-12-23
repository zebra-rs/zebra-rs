# BGP redistribute dhcp in the default instance

## Overview

`router bgp afi-safi <af> redistribute dhcp` originates the routes a
DHCP lease gave, `D` in `show ip route`: those of zebra-rs's own client,
and those another program's client installed (`proto dhcp`). They are one
source, and not part of `redistribute kernel`.

## Test Topology

```
  s1 (DHCP servers) ──── z1 (AS65001) ──────── z2 (AS65002)
   srv0            wan0   192.168.0.1/24        192.168.0.2/24
                          2001:db8:60::1/64     2001:db8:60::2/64
```

## Notes

z1 and z2 are on bridge br0, with one session per family.

DHCP routes in z1:

| Route | From |
|-------|------|
| 0.0.0.0/0, 10.71.1.0/24 | the DHCPv4 lease (classless routes) |
| 2001:db8:100::/56 | the DHCPv6 lease: a delegated prefix, an unreachable route |
| 10.71.2.0/24, 2001:db8:71:2::/64 | `ip route add ... proto dhcp` |

The kernel routes 10.71.9.0/24 and 2001:db8:71:9::/64 are there to tell
the two sources apart. Requires dnsmasq and python3 on the host.

Configuration files:
- z1.yaml: the leases, and `redistribute dhcp` in both families.
- z1-policy.yaml: the same with a policy that denies the default routes,
  and metric 50.
- z1-kernel.yaml: `redistribute kernel` in place of `dhcp`.
- z2.yaml: AS 65002.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology, the leases and the sessions | |
| The routes of both clients go out, and a kernel route does not | |
| A released lease withdraws its routes only | |
| A new lease brings them back | |
| The policy keeps the default route in and the metric applies | |
| redistribute kernel announces none of them | |
| Teardown topology | |
