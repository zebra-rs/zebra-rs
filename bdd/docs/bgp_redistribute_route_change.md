# A redistributed route that changes is not withdrawn

## Overview

When a route that BGP redistributes gets another metric or next hop, it is
still there. z1 used to withdraw the prefix from its neighbors and then
announce it again, so for as long as the advertisement interval they had no
route. Now it announces the new form alone.

## Test Topology

```
  z1 (AS65001) ──┬── z2 (AS65002)
                 └── z3 (AS65003)
```

## Notes

All are on bridge br0: 192.168.0.N/24 and 2001:db8:60::N/64. z1 has an
advertisement interval of 5 seconds, which holds back announcements but not
withdrawals. z3 has ADD-PATH for IPv6, which is served in another way.

Routes added with `ip route add` in z1:

| Route | Metric |
|-------|--------|
| 10.60.1.0/24 | 70, then 60 |
| 2001:db8:60:1::/64 | 70, then 60 |

Configuration files:
- z1.yaml: `redistribute kernel` for IPv4 and IPv6.
- z2.yaml: AS 65002.
- z3.yaml: AS 65003, `add-path receive`.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and announce the routes | |
| Another metric does not withdraw an IPv4 route | |
| Another metric does not withdraw an IPv6 route | |
| Another next hop does not withdraw a route | |
| A route that goes is withdrawn | |
| Teardown topology | |
