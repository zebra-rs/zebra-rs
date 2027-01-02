# An Option AB ASBR that is the route reflector of its PEs

## Overview

As an operator whose ASBR reflects the VPN routes of the PEs
I want the PEs to have each other's routes as the PEs sent them
So that an `inter-as-hybrid` VRF on the ASBR does not get between them.

The VRF imports the routes of the PEs and originates them again, under its
own RD, for the other AS. The PEs do not get that copy. asbr reflects the
route itself to them (RFC 4456), with the RD and the next hop of its PE.
The RD of pe1 is its own. The RD of pe2 is that of the VRF on asbr, where
the copy is the best path under that RD.

## Test Topology

```
              AS 65000                    AS 65001

     pe1 ──┐
           ├── asbr (RD 65000:101) ────── remote
     pe2 ──┘

     pe1: 10.1.0.0/24, 2001:db8:1::/64, RD 65000:103
     pe2: 10.5.0.0/24, 2001:db8:5::/64, RD 65000:101
     remote: 10.2.0.0/24, 2001:db8:2::/64, RD 65001:104
```

## Notes

All are on br0, 192.168.25.0/24 and 2001:db8:25::/64, and have VRF cust
with RT 65000:1.

## Config Files

- asbr.yaml, pe1.yaml, pe2.yaml, remote.yaml

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup an ASBR with two PEs as its clients | |
| Each PE has the route of the other PE, reflected | |
| The other AS has the route from the VRF of the ASBR | |
| The PEs have the routes of the other AS from the VRF of the ASBR | |
| A route its PE withdraws goes away everywhere | |
| A route under the RD of the ASBR goes away everywhere | |
| A route the other AS withdraws goes away everywhere | |
| Teardown topology | |
