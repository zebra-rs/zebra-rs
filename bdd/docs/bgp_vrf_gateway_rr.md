# A gateway PE behind one route reflector for the fabric and the core

## Overview

As an operator whose EVPN fabric and L3VPN core share a route reflector
I want the routes a gateway takes from one side to the other to be new
routes of the gateway, so that the reflector does not take them for ones
it has reflected before.

A reflected route has an ORIGINATOR_ID and a CLUSTER_LIST (RFC 4456). They
are the path of that route. The gateway's VRF originates another one from
it, under its own RD, and kept both attributes: the reflector found itself
in the CLUSTER_LIST and dropped the route, and neither side had the other's.

## Test Topology

```
           h1 ── leaf         gw          pe ── h2
                  │            │           │
                ──┴────────────┴─────┬─────┴── br0
                                     rr
   10.1.0.0/24    vrf red VXLAN      vrf red SRv6    10.2.0.0/24
   2001:db8:1::   L3VNI 4000         End.DT46        2001:db8:2::
                  RT 65000:4000      RT 65000:1
```

## Notes

All four routers are in AS 65000 and have sessions with rr alone: leaf for
EVPN, pe for VPNv4 / VPNv6, and gw (`gateway-pe`) one for each.

## Config Files

- rr.yaml, leaf.yaml, gw.yaml, pe.yaml

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup a fabric and a core with one route reflector | |
| The gateway has the routes of both sides from the reflector | |
| The gateway's routes do not have the path of the routes they came from | |
| The reflector takes the gateway's routes | |
| Each side has the other's routes, from the gateway | |
| The hosts of the two sides reach each other | |
| Teardown topology | |
