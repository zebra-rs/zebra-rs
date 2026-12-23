# A kernel route goes with its interface

## Overview

Linux takes the IPv4 routes out of an interface away when it is set down
or deleted, or loses its last address, and reports none of them (it does
report the IPv6 ones). A route another program had added stayed in the
RIB, and `redistribute kernel` went on announcing it: a container's
address, long after the container and its interface were gone.

The RIB now drops the routes the kernel dropped. Those the kernel keeps
stay: when only the carrier goes, and a multipath route while one of its
legs is alive.

## Test Topology

```
  h1 ──── lxc0  z1 (AS65001) ──────────────── z2 (AS65002)
     ──── up1     vz1ns 192.168.0.1/24          192.168.0.2/24
     ──── up2
```

## Notes

z1 and z2 are on bridge br0. z1's up1 has 10.1.1.1/24 and up2 10.1.2.1/24;
its lxc0 has no address.

Routes added with `ip route add` in z1:

| Route | Through |
|-------|---------|
| 10.244.0.11 | dev lxc0 |
| 10.245.1.0/24 | 10.1.1.2 (up1) |
| 10.245.2.0/24 | 10.1.1.2 (up1) and 10.1.2.2 (up2) |
| 10.245.3.0/24 | 10.1.1.2 (up1) |

Configuration files:
- z1.yaml: `redistribute kernel`, and a static route to 10.245.3.0/24
  through up2, which the kernel route is preferred to.
- z2.yaml: AS 65002.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and announce the kernel routes | |
| The routes stay when only the carrier goes | |
| An interface set down takes its routes along | |
| A route of zebra-rs takes the place of the one that went | |
| A route that is added again is announced again | |
| The last address of an interface takes its routes along | |
| A deleted interface takes its routes along | |
| A deleted interface takes a multipath route whole | |
| Teardown topology | |
