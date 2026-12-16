# Best-path prefers the next hop the IGP reaches at the lower cost

## Overview

As a network operator with several exits announcing one prefix over iBGP
I want the exit the IGP reaches at the lower cost preferred, before the
BGP Identifier
So that traffic leaves by the nearest exit, and moves when the IGP does.

RFC 4271 §9.1.2.2 (e): among paths that tie up to eBGP-over-iBGP, the
one with the lower interior cost to its next hop wins. The cost is the
metric of the RIB route that resolves the next hop, which next-hop
tracking reports. zebra-rs skipped this step and went straight to the
lowest BGP Identifier.

## Test Topology

```
              to-r2      to-r1
       ┌─────────────────────┐ r2 ├── lan0 10.99.7.2/24
     ┌─┴──┐  metric 100      └────┘
     │ r1 │
     └─┬──┘  metric 10       ┌────┐
       └─────────────────────┘ r4 ├── lan0 10.99.7.4/24
              to-r4      to-r1

     lo: 192.168.7.N/32
```

## Notes

- IS-IS (level 2, point-to-point) on every link and on the loopbacks.
  The metrics above are r1's; the far ends use 10.
- iBGP, AS 65000, from r1 to the loopbacks of r2 and r4. Both announce
  10.99.7.0/24 with their own loopback as the next hop.
- r2 has the lower BGP Identifier (192.168.7.2), so without the IGP step
  r1 picks r2; with it, r4, which IS-IS reaches at the lower cost.

## Config Files


## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and establish iBGP between the loopbacks | |
| The next hop the IGP reaches at the lower cost wins | |
| Equal IGP costs fall through to the BGP Identifier | |
| The best path follows the IGP when only the cost changes | |
| Teardown topology | |
