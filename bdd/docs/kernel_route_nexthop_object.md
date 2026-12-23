# A kernel route goes with its next-hop object

## Overview

A program can make a next hop an object of its own (`ip nexthop add`) and
send routes through it (`ip route add ... nhid`). When the object is
deleted Linux takes its routes away, and reports the object but not the
IPv4 routes. They stayed in the RIB, and `redistribute kernel` went on
announcing them.

A group of objects goes on without a member that is gone. The objects on an
interface go when it is set down, and unlike its other next hops they do
not come back with it.

## Test Topology

```
  h1 ──── up1   z1 (AS65001) ──────────────── z2 (AS65002)
     ──── up2     vz1ns 192.168.0.1/24          192.168.0.2/24
```

## Notes

z1 and z2 are on bridge br0. z1's up1 has 10.1.1.1/24 and up2 10.1.2.1/24.

| Object | Next hop |
|--------|----------|
| 501, 511 | 10.1.1.2 (up1) |
| 502, 512 | 10.1.2.2 (up2) |
| 503 | group of 501 and 502 |
| 513 | group of 511 and 512 |

Routes added with `ip route add` in z1:

| Route | Object |
|-------|--------|
| 10.246.1.0/24 | 501 |
| 10.246.2.0/24 | 502 |
| 10.246.3.0/24 | 503 |
| 10.246.4.0/24 | 513 |

Configuration files:
- z1.yaml: `redistribute kernel`.
- z2.yaml: AS 65002.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and announce the kernel routes | |
| A deleted object takes its routes along | |
| A group goes on without the member | |
| A group goes with its last member | |
| An object does not come back with its interface | |
| Teardown topology | |
