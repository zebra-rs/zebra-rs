# OSPFv3 redistribute dhcp

## Overview

`router ospfv3 redistribute dhcp` originates an AS-External LSA for each
route a DHCP lease gave, `D` in `show ipv6 route`: those of zebra-rs's own
client, and those another program's client installed (`proto dhcp`).

## Test Topology

```
    a (10.0.0.1) ──── b (ASBR, 10.0.0.2) ──── s1 (DHCP server)
                      redistribute dhcp metric 20
                      redistribute static metric 40
```

## Notes

DHCP routes in b:

| Route | From |
|-------|------|
| 2001:db8:100::/56 | the lease: a delegated prefix, an unreachable route |
| 2001:db8:71:2::/64, ::/0 | `ip -6 route add ... proto dhcp` |

The prefix that changes source is the delegated one. The default route of
an IPv6 lease is the router advertisement's, `A` and not `D`, so the one
here is another program's.

The kernel route 2001:db8:71:9::/64 is there to tell the two sources apart. The
metric on a says which source is announced. Requires python3 on the host.

Configuration files:
- b.yaml: the lease, `redistribute dhcp` and `redistribute static`.
- b-static.yaml: b.yaml with a static route to 2001:db8:100::/56.
- b-policy.yaml: b.yaml with a route-map that denies the default route,
  and metric 50.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| The routes of both clients are announced, and a kernel route is not | |
| A static route takes the prefix over | |
| The DHCP route takes it back | |
| The route-map keeps the default route in and the metric applies | |
| Without the route-map it is announced again | |
| A released lease withdraws its routes only | |
| Teardown topology | |
