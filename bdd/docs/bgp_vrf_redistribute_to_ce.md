# The CEs of a VRF are told of a change to the routes it redistributes

## Overview

What `router bgp vrf X afi-safi ... redistribute` brings into a VRF goes to
the other PEs and to the VRF's own CEs. A CE got the routes there were when
its session came up. A route that was added later never reached it, one that
changed kept its old form, and one that was deleted stayed there, until the
next `clear`. The other PEs were told.

When such a route goes and a CE has announced the same prefix, the CE's
route takes over. z1 must install it as well: it was the best path, was
announced, and had no route in the kernel.

## Test Topology

```
  ce1 (AS65101) ── z1 (AS65001) ── ce2 (AS65102)
                    vrf-blue
```

## Notes

The links are 10.1.N.0/24 and 2001:db8:N::/64 for ceN. Both CEs take IPv4 and
IPv6; ce1 takes path identifiers (ADD-PATH), which is served in another way.

Routes of vrf-blue in z1:

| Route | Source |
|-------|--------|
| 10.73.1.0/24, 2001:db8:73:1::/64 | kernel, there at session up |
| 10.73.2.0/24, 2001:db8:73:2::/64 | kernel, added later |
| 10.73.3.0/24 | static, there at session up |
| 10.73.4.0/24, 2001:db8:73:4::/64 | kernel, and announced by ce1 |

Configuration files:
- z1.yaml: `redistribute kernel` and `redistribute static` in vrf-blue.
- ce1.yaml: `add-path receive`, and a policy that refuses its own prefixes.
- ce2.yaml: no ADD-PATH.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and learn the routes there are at session up | |
| A route added on the running session is announced | |
| A route that changes is announced again | |
| A deleted route is withdrawn | |
| The routes of a source that is redistributed no longer are withdrawn | |
| A CE's route takes over from a redistributed one | |
| The CE withdraws its route | |
| A CE's route takes over from a `network` of the VRF | |
| Teardown topology | |
