# ADD-PATH neighbors are told of a change to a router's own routes

## Overview

A router that sends path identifiers to a neighbor (ADD-PATH, RFC 7911)
told it of its own IPv4 routes when the session came up, and never again: a
`network` or a redistributed route that was added later did not reach the
neighbor, and one that was deleted stayed there, until the next `clear bgp
... soft out`. So it was for what a VRF exports as VPNv4 and VPNv6, and for
the IPv4 routes a VRF originates or imports toward its CEs.

## Test Topology

```
  ce1 (AS65101) ── z1 (AS65001) ── z2 (AS65002)
        vrf-blue of z1       bridge br0
```

## Notes

z1 and z2 are on bridge br0, 192.168.0.N/24 and 2001:db8:70::N/64 (the next
hop of z1's VPNv6 routes); ce1 is on a link of its own,
10.1.0.0/30, in vrf-blue of z1. z1 sends path identifiers on both sessions.

Of each kind there is a route the neighbors get as the session comes up,
which is then deleted or changed, and one that is added on the running
session:

| Route | At session up | Added later |
|-------|---------------|-------------|
| `network` of z1 | 10.70.1.0/24 | 10.70.2.0/24 |
| kernel route of z1, redistributed | 10.70.3.0/24 | 10.70.4.0/24 |
| `network` of vrf-blue in z1 | 10.71.1.0/24, 2001:db8:71:1::/64 | 10.71.2.0/24, 2001:db8:71:2::/64 |
| `network` of vrf-blue in z2, imported by z1 | 10.72.1.0/24 | 10.72.2.0/24 |

Configuration files:
- z1.yaml: `add-path send` for IPv4, VPNv4 and VPNv6, and for IPv4 in the VRF.
- z2.yaml: `add-path receive`; vrf-blue exports only.
- ce1.yaml: `add-path receive`.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and learn the routes z1 has at session up | |
| A network added on the running session is announced | |
| A deleted network is withdrawn | |
| A redistributed route added on the running session is announced | |
| A redistributed route that changes is announced again | |
| Of two paths to a prefix the one that goes is withdrawn | |
| A deleted redistributed route is withdrawn | |
| A network added to the VRF is announced as VPNv4 and VPNv6 | |
| The CE is told of a network added to the VRF | |
| The CE is told of a route the VRF imports | |
| A network deleted from the VRF is withdrawn as VPNv4 | |
| A network deleted from the VRF is withdrawn as VPNv6 | |
| The CE is told that a network of the VRF is gone | |
| The CE is told that an imported route is gone | |
| Teardown topology | |
