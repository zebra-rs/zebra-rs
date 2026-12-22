# OSPFv2 redistribute kernel leaves out the routes BGP installed

## Overview

`redistribute kernel` originates an AS-External LSA for a route another
program put in the main table, and none for one under `proto bgp`: it is
another BGP daemon's, or was left by an earlier run of zebra-rs.

b has two of each, one from before zebra-rs starts and one from after.

## Test Topology

```
    a (10.0.0.1) ──── b (ASBR, 10.0.0.2)
                      redistribute kernel
```

## Test Scenarios

| Scenario | Result |
|----------|--------|
| The kernel routes are external routes on the neighbor, those of BGP are not | |
| Teardown topology | |
