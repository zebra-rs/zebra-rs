# Two Option AB ASBRs of one AS behind a route reflector

## Overview

As an operator with two ASBRs to another AS, for redundancy
I want a VPN route to go away everywhere once its origin withdraws it
So that the two ASBRs do not keep it alive between them.

An `inter-as-hybrid` VRF originates the routes it imports again, under its
own RD. Each ASBR gets the other's copy and imports it as well. When the
origin withdraws the route, neither copy may stand on the other. So a copy
of a route that came from an iBGP peer goes to eBGP peers alone.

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

All are on br0, 192.168.24.0/24 and 2001:db8:24::/64, and have VRF cust
with RT 65000:1, but for rr. rr reflects VPNv4 and VPNv6 between pe, asbr1
and asbr2. At the end the two ASBRs have a session with each other instead.

## Config Files

- rr.yaml, asbr1.yaml, asbr2.yaml, pe.yaml, remote.yaml

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup two ASBRs behind one route reflector | |
| The reflector and both ASBRs have the copies of the remote routes | |
| The remote AS has the routes of the PE from both ASBRs | |
| Routes the remote AS withdraws go away in this AS | |
| Routes the PE withdraws go away in the remote AS | |
| The two ASBRs have a session with each other | |
| Routes the remote AS withdraws go away from both ASBRs | |
| Teardown topology | |
