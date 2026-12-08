# A BGP route whose next hop is more than one hop away

## Overview

As a network operator
I want an iBGP route between loopbacks installed with the neighbour
that reaches its next hop
So that it forwards whatever the neighbour is, and however far away
the next hop.

The next hop of a BGP path is the address the peer gave, which for iBGP
between loopbacks is on no link of this router. Installed as it is, with
only the interface it resolves to, the kernel asks for it on that link:
`10.99.3.0/24 via 192.168.3.3 dev to-r2 onlink`. A Linux neighbour that
owns the address answers, so one hop away it worked; past the first hop
nobody answers, and a neighbour that answers only for the addresses of
the link (VPP, most routers) does not either.

The RIB installs the route with the attached next hop the BGP next hop
resolves to, `10.99.3.0/24 via 10.0.12.2 dev to-r2`, and when the IGP
moves to another path the route moves with it.

## Test Topology

```
              to-r2      to-r1        to-r3      to-r2
       ┌─────────────────────┐ r2 ┌─────────────────────┐
       │   10.0.12.0/30      └────┘      10.0.23.0/30   │
     ┌─┴──┐  metric 10                                ┌─┴──┐
     │ r1 │                                           │ r3 ├── lan0
     └─┬──┘  metric 100                               └─┬──┘   10.99.3.1/24
       │   10.0.14.0/30      ┌────┐      10.0.34.0/30   │      2001:db8:99::1/64
       └─────────────────────┘ r4 └─────────────────────┘
              to-r4      to-r1        to-r3      to-r4

     lo: 192.168.3.N/32, 2001:db8:3::N/128        IPv6 links: 2001:db8:<xy>::/64
```

## Notes

- IS-IS (level 2, point-to-point) on every link, both families, and on
  the loopbacks. `lan0` of r3 is not in it.
- iBGP, AS 65000, between the loopbacks of r1 and r3: one session for
  each family. r3 announces the two subnets of `lan0`.
- r2 and r4 run no BGP. Their static routes to the subnets of `lan0`
  stand in for what a transit router knows.

## Config Files


## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and establish iBGP between the loopbacks | |
| The route is installed with the attached next hop | |
| show names the BGP next hop and what it resolved to | |
| Packets reach the destination two hops away | |
| The route follows the IGP to another path | |
| The route follows the IGP back | |
| The route moves when the link of the attached next hop goes down | |
| The route moves back when the link is up again | |
| The route is withdrawn when the next hop leaves the IGP | |
| Teardown topology | |
