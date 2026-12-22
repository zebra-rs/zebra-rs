# BGP redistribute kernel in the default instance

## Overview

`router bgp afi-safi <af> redistribute kernel` originates the routes
other programs put in the main table (`ip route add`, a CNI,
keepalived), with the `policy` and `metric` of the other sources. Only a
VRF had the source before (issue 2919).

What is not a kernel route stays out: a route under `proto dhcp`, a
static route of zebra-rs itself, and a route under `proto bgp`, whoever
installed it. All of them are in z1's RIB the whole time.

## Test Topology

```
  z1 (AS65001) ──────────────── z2 (AS65002)
   192.168.0.1/24                192.168.0.2/24
   2001:db8:60::1/64             2001:db8:60::2/64
```

## Notes

Both on bridge br0; one session per family.

Routes in z1, `10.60.N.0/24` and `2001:db8:60:N::/64`:

| N | Installed with | Goes out |
|---|----------------|----------|
| 1 | `ip route add`, before zebra-rs starts | yes |
| 2 | `ip route add ... proto static`, while it runs | yes |
| 5 | zebra-rs, `router static` | no |
| 7 | `ip route add ... proto dhcp` | no |
| 8 | `ip route add ... proto bgp`, while it runs | no |
| 9 | `ip route add ... proto bgp`, before zebra-rs starts | no |

Configuration files:
- z1.yaml: `redistribute kernel` in both families, and the static routes.
- z1-policy.yaml: the same with a policy that denies N = 2, and metric 0.
- z1-none.yaml: no `redistribute`.
- z2.yaml: AS 65002.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and establish the sessions | |
| A kernel route found at startup and one added later go out | |
| Routes that are no kernel routes stay out | |
| A kernel route that is deleted is withdrawn | |
| The policy and the metric of the row apply | |
| Without redistribute kernel nothing is left | |
| Teardown topology | |
