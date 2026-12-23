# A BGP route to its own next hop moves with the IGP

## Overview

As a network operator
I want the loopback a peer announces over a session between the
loopbacks to leave by the path the IGP has for it
So that it, and every route through it, does not stay on a detour once
the IGP is back on the short path.

r1 has the loopback of r3 twice: by IS-IS, and by eBGP with that same
loopback as next hop. BGP is preferred (distance 20), so it is also the
route the next hop resolves through. The BGP route is installed with
the attached next hop its own next hop resolved to, and the RIB used to
answer from that route itself afterwards: when IS-IS moved, the answer
stayed the same, BGP was not told, and the route kept the old egress.

The RIB now also tells BGP the egress of the IS-IS route under the BGP
one, and attaches the BGP route to the loopback to that.

## Test Topology

```
              to-r2      to-r1        to-r3      to-r2
       ┌─────────────────────┐ r2 ┌─────────────────────┐
       │   10.0.12.0/30      └────┘      10.0.23.0/30   │
     ┌─┴──┐  metric 10                                ┌─┴──┐
     │ r1 │ AS 65001                         AS 65003 │ r3 ├── lan0
     └─┬──┘  metric 100                               └─┬──┘   10.99.3.1/24
       │   10.0.14.0/30      ┌────┐      10.0.34.0/30   │      2001:db8:99::1/64
       └─────────────────────┘ r4 └─────────────────────┘
              to-r4      to-r1        to-r3      to-r4

     lo: 192.168.3.N/32, 2001:db8:3::N/128        IPv6 links: 2001:db8:<xy>::/64
```

## Notes

- IS-IS (level 2, point-to-point) on every link and loopback, both
  families. `lan0` of r3 is not in it.
- eBGP between the loopbacks of r1 and r3, one session for each family.
  r3 announces its loopbacks and the subnets of `lan0`.
- r2 and r4 run no BGP.

## Config Files


## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and establish eBGP between the loopbacks | |
| The loopback of the peer is a BGP route on the short path | |
| The routes follow the IGP to another path | |
| The routes follow the IGP back | |
| The routes move when the short path goes down | |
| The routes move back when the short path is up again | |
| The BGP route does not hold itself up without the IGP route | |
| The BGP route comes back with the IGP route | |
| Teardown topology | |
