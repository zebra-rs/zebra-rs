# Two Option AB ASBRs that exchange both VPN and Type-5 routes

## Overview

As an operator whose ASBRs carry a VRF as VPN and as EVPN Type-5 routes
I want a route to go away everywhere once its origin withdraws it
So that it does not live on by way of the other kind of route.

Like `bgp_vrf_hybrid_rr` and `bgp_vrf_hybrid_type5`, with both kinds on
every session. An `inter-as-hybrid` VRF makes a VPN route and a Type-5 route
of each route it imports. One ASBR could make a Type-5 route of the other's
VPN route, and the other a VPN route of that. So what an ASBR makes of a
route that came from an iBGP peer goes to eBGP peers alone, in both tables.

## Test Topology

```
                 AS 65000                       AS 65001

                    ┌── asbr1 (RD 65000:101) ──┐
       pe ── rr ────┤                          ├── remote
                    └── asbr2 (RD 65000:102) ──┘
   10.1.0.0/24                                    10.2.0.0/24
   2001:db8:1::/64                                2001:db8:2::/64
   RD 65000:103                                   RD 65001:104
```

## Notes

All are on br0, 192.168.26.0/24 and 2001:db8:26::/64, and have VRF cust
with RT 65000:1, but for rr. rr reflects VPNv4, VPNv6 and EVPN between pe,
asbr1 and asbr2. At the end the two ASBRs have a session with each other instead.

## Config Files

- rr.yaml, asbr1.yaml, asbr2.yaml, pe.yaml, remote.yaml

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup two ASBRs behind one route reflector | |
| The reflector and both ASBRs have the copies of the remote routes | |
| The remote AS has the routes of the PE from both ASBRs | |
| Routes the remote AS withdraws go away in this AS | |
| The ASBRs do not send the routes of the PE back to the reflector | |
| Routes the PE withdraws go away in the remote AS | |
| The two ASBRs have a session with each other | |
| Routes the remote AS withdraws go away from both ASBRs | |
| Teardown topology | |
