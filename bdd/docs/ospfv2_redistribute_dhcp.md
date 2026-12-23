# OSPFv2 redistribute dhcp

## Overview

`router ospf redistribute dhcp` originates an AS-External LSA for each
route a DHCP lease gave, `D` in `show ip route`: those of zebra-rs's own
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
| 0.0.0.0/0, 10.71.1.0/24 | the lease (classless routes) |
| 10.71.2.0/24 | `ip route add ... proto dhcp` |

The leased default has distance 210, so a static one takes it over.

The kernel route 10.71.9.0/24 is there to tell the two sources apart. The
metric on a says which source is announced. Requires dnsmasq on the host.

Configuration files:
- b.yaml: the lease, `redistribute dhcp` and `redistribute static`.
- b-static.yaml: b.yaml with a static route to 0.0.0.0/0.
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
