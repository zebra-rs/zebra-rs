# Two Option AB ASBRs of one AS that exchange EVPN Type-5 routes

## Overview

As an operator with two ASBRs to another AS, for redundancy
I want a Type-5 route to go away everywhere once its origin withdraws it
So that the two ASBRs do not keep it alive between them.

The Type-5 twin of `bgp_vrf_hybrid_rr`. An `inter-as-hybrid` VRF originates
the Type-5 routes it imports again, under its own RD. Each ASBR gets the
other's copy and imports it as well. A copy of a route that came from an
iBGP peer goes to eBGP peers alone, so neither copy stands on the other.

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

All are on br0, 192.168.25.0/24, and have VRF cust with RT 65000:1, but for
rr. All sessions are for EVPN alone. At the end the two ASBRs have a session
with each other instead of rr, and then pe one with asbr1.

## Config Files

- rr.yaml, asbr1.yaml, asbr2.yaml, pe.yaml, remote.yaml

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup two ASBRs behind one EVPN route reflector | |
| The reflector and both ASBRs have the copies of the remote routes | |
| The remote AS has the routes of the PE from both ASBRs | |
| Routes the remote AS withdraws go away in this AS | |
| The ASBRs do not send the routes of the PE back to the reflector | |
| Routes the PE withdraws go away in the remote AS | |
| The two ASBRs have a session with each other | |
| Routes the remote AS withdraws go away from both ASBRs | |
| An ASBR reflects the routes of a PE that has the RD of its VRF | |
| Routes that PE withdraws go away from both ASBRs | |
| Teardown topology | |
