# Gateways find a route that comes back by its D-PATH (RFC 10039)

## Overview

As an operator of a fabric with two gateways to the core
I want a gateway not to send the fabric's own routes back into it, and
still to use the way through the other gateway when it loses the fabric,
without a policy that marks the routes.

Each gateway puts the domain a route came from in front of its D-PATH when
it takes the route to the other side. A route that has a domain of the VRF
in it has been here before: it is `looped`, kept and not exported.

## Test Topology

```
   h1 ── leaf1 ═══ gw1 ──┐
         AS 65011  65001 │
           ║             br0 ── gw3 ═══ leaf3 ── h3
           ╚══════ gw2 ──┘      65003   AS 65013
                   65002
                    │
                   h2
    domain 6500:1      domain 6500:2      domain 6500:3
    EVPN VXLAN         VPNv4 SRv6         EVPN VXLAN
    10.1.0.0/24        10.2.0.0/24 (gw2)  10.3.0.0/24
```

## Notes

Every router has an AS of its own and the gateways have VPNv4 sessions with
each other.

## Config Files

- leaf1.yaml, gw1.yaml, gw2.yaml, gw3.yaml, leaf3.yaml

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup two fabrics, a core and three gateways | |
| A route has the domains it crossed | |
| The hosts of the three domains reach each other | |
| A gateway keeps the fabric's route that came through the other | |
| A gateway that loses the fabric goes through the other | |
| Without the setting the gateway sends the route back | |
| The setting takes it back, with one of the two sides it is not used | |
| The fabric is back | |
| Teardown topology | |
