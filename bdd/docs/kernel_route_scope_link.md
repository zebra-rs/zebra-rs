# A route out of an interface belongs to the program that added it

## Overview

An IPv4 route with a device and no gateway (`ip route add 10.244.0.12
dev lxc0`, a container network's route to a container) was filed as
connected, whoever added it, for its link scope. `redistribute kernel`
did not take it, and `redistribute connected` did.

Only the prefix route the kernel adds with an address is connected now.
Every other one is `K`, or `D` under `proto dhcp`, as an IPv6 one always
was. It still resolves the next hops on its link.

## Test Topology

```
  h1 (eth0) ──── z1 (AS65001) ──────────────── z2 (AS65002)
            lxc0   vz1ns 192.168.0.1/24          192.168.0.2/24
```

## Notes

z1 and z2 are on bridge br0. z1's lxc0 has no address.

Routes in z1 out of lxc0:

| Route | Installed with |
|-------|----------------|
| 10.244.0.11 | `ip route add`, before zebra-rs starts |
| 10.244.0.12 | `ip route add`, while it runs |
| 10.244.0.13 | `ip route add ... proto dhcp` |
| 10.61.1.0/24, 10.61.2.0/24 | zebra-rs, `router static`, through .12 and .13 |

Configuration files:
- z1.yaml: `redistribute kernel`, and the static routes.
- z1-dhcp.yaml: `redistribute dhcp` in its place.
- z1-connected.yaml: `redistribute connected` in its place.
- z2.yaml: AS 65002.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and establish the session | |
| The routes have the code of the program that added them | |
| redistribute kernel takes the kernel routes and no other | |
| They resolve the next hops on their link | |
| A second route to the subnet of an interface leaves it connected | |
| A route that is deleted is withdrawn, and resolves nothing | |
| redistribute dhcp takes the route under proto dhcp | |
| redistribute connected takes the subnets of the interfaces alone | |
| Teardown topology | |
