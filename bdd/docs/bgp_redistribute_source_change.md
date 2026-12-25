# A redistributed prefix that changes source is not withdrawn

## Overview

A prefix can move from one redistributed source to another: a kernel route
goes, and the static or OSPF route behind it takes over. The RIB tells BGP
of both routes. For some moves it told of the one that went first: z1
withdrew the prefix from its neighbors, which had no route for as long
as the advertisement interval. Which moves these were depended on nothing
but the order the RIB keeps its sources in: kernel, static, OSPF.

## Test Topology

```
  z0 ── OSPF ── z1 (AS65001) ──┬── z2 (AS65002)
                               └── z3 (AS65003)
```

## Notes

All are on bridge br0: 192.168.0.N/24 and 2001:db8:60::N/64, with .9 for
z0. z1 has an advertisement interval of 5 seconds, which holds back
announcements but not withdrawals.

z3 has ADD-PATH: each source is a path of its own there. The path that
goes was withdrawn at once, and the one that takes over waited. The
second one goes out first now, for this prefix alone.

The routes of z1, the best one first:

| Prefix | Source | Metric |
|--------|--------|--------|
| 10.61.1.0/24 | kernel | 7 |
| 10.61.1.0/24 | static | 0 |
| 10.61.1.0/24 | OSPF, from z0 | 20 |
| 2001:db8:61:1::/64 | kernel | 7 |
| 2001:db8:61:1::/64 | static | 0 |

Configuration files:
- z0.yaml: `redistribute static` in OSPF.
- z1.yaml: BGP `redistribute` of kernel, static and OSPF.
- z2.yaml: AS 65002.
- z3.yaml: AS 65003, `add-path: receive`.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and announce the kernel routes | |
| From kernel to static | |
| From static to OSPF | |
| From OSPF to kernel | |
| From kernel to OSPF | |
| From kernel to static, IPv6 | |
| A prefix whose last source goes is withdrawn | |
| Teardown topology | |
