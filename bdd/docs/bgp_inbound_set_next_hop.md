# A next hop an inbound policy sets is the one next-hop tracking follows

## Overview

As a network operator whose inbound policy sets the next hop of
received routes
I want best-path selection to read the reachability and IGP cost of
the next hop the policy set
So that such a route is installed, advertised and compared by the
path it really takes.

BGP tracks the next hop of a received IPv4 unicast route with the RIB
and stamps the path with its reachability and IGP cost. Inbound policy
runs after that, in the RIB shard, and `set next-hop` changes the next
hop. The path kept the state of the received next hop, and no RIB
answer about the next hop it now has ever reached it: while the
received one was unresolved, the route stayed unreachable for good;
once it was resolved, the path was compared on its cost. Now the shard
holds such a path pending, and the next hop the policy set is tracked
and decides.

## Test Topology

```
              to-r2      to-r1
       ┌─────────────────────┐ r2 ├── lan0 10.99.7.2/24
     ┌─┴──┐  metric 100      └────┘
     │ r1 │
     └─┬──┘  metric 10       ┌────┐
       └─────────────────────┘ r4 ├── lan0 10.99.7.4/24
              to-r4      to-r1
                    10.0.14.1/30 - 10.0.14.2/30

     lo: 192.168.7.N/32
```

## Notes

- IS-IS on every link and on the loopbacks: r1 reaches r2's loopback at
  cost 110, r4's at 20.
- iBGP, AS 65000, from r1 to the loopbacks of r2 and r4. Both announce
  10.99.7.0/24 with their own loopback as the next hop. r2 has the lower
  BGP Identifier.
- r1 has inbound policy FROM-R2 on r2. A change of it makes r1 ask r2
  for its routes again (Route Refresh), and they are received anew.

## Config Files


10.0.14.2, r4's address on the r1-r4 link), r2.yaml, r4.yaml.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology; r4's path, the nearer, is best | |
| A next hop the policy sets that r1 tracks already | |
| A next hop the policy sets that nothing else uses | |
| The policy no longer sets the next hop | |
| Teardown topology | |
