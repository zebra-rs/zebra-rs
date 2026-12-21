# A gateway resolves through the route the RIB prefers

## Overview

As an operator
I want a BGP gateway on a link to be reached on that link once the
link is back, while a route that covered its subnet in the outage
is still there
So that the routes on it do not leave by a link the gateway is not on.

## Test Topology

```
   z2 (AS 65000) ──── e1 ──── z1 (AS 65011) ──── e2 ──── z3
   z1 10.1.1.1/30     10.1.1.2/30   10.1.2.2/30   z1 10.1.2.1/30
   lo 10.0.0.101/32
```

## Notes

z2 announces 10.0.0.101/32 to z1 over eBGP on e1, with next hop
10.1.1.1: a gateway the RIB resolves itself, into a kernel nexthop
object on the link it resolves to. z3 runs no daemon: it is a router
on e2, and the address of z1's static route while e1 is down.

The resolver used to take the first usable route at the prefix in the
order the routes came in, not the order the RIB prefers them in.
After a link flap the connected route of the link comes back behind
the route that covered its subnet while the link was down: here a
static route through z3, in an OSPF network the route OSPF learned
through the other spine. The RIB installs the connected route, and
NHT says the gateway is on e1, but the gateway resolved through the
other route, onto e2. Nothing answers for 10.1.1.1 there, and every
route on it was lost for as long as that route was there: for good
with the static route, until OSPF moved its route back (a few
seconds) in an OSPF network.

The static route makes that window last, so that it can be seen.
Each case is in its own scenario with the restore in another, so
that a failing case does not leave the static route to the next.

## Config Files

- z1.yaml: e1, e2, eBGP to 10.1.1.1.
- z2.yaml: lo 10.0.0.101/32, eBGP to 10.1.1.2, `network
  10.0.0.101/32`.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology, z1 reaches z2's loopback on e1 | |
| A route installed after the flap resolves its gateway on e1 | |
| The static route goes | |
| An installed gateway goes back to e1 with its connected route | |
| The static route goes, and fast-external-failover comes back | |
| Teardown topology | |
