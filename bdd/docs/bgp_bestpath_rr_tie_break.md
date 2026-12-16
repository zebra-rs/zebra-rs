# Best-path ties between reflected copies: CLUSTER_LIST length, then peer address

## Overview

As a network operator with redundant route reflectors
I want two reflected copies of one route decided as RFC 4456 §9 and
RFC 4271 §9.1.2.2 (g) say: the copy that crossed fewer reflectors,
then the copy from the neighbor with the lower address
So that the best path does not depend on the order the neighbors were
configured in.

Reflected copies of one route carry the same ORIGINATOR_ID, so they tie
on the BGP Identifier (step f). RFC 4456 §9 then prefers the shorter
CLUSTER_LIST, and step (g) the lower peer address. zebra-rs had neither:
it went from step (f) to the neighbor's internal slot number, which
follows the order neighbors were configured in. Each node below
configures the neighbor that should LOSE first, so the slot order and
the RFC order disagree.

## Test Topology

```
  ┌──────────────────────────────────────────────────────────┐
  │                           br0                            │
  └──────┬───────────────┬───────────────┬───────────────┬───┘
     ┌───┴───┐       ┌───┴───┐       ┌───┴───┐       ┌───┴───┐
     │  z1   │       │  z2   │       │  z3   │       │  z4   │
     │origin.│       │  RR   │       │  RR   │       │receiv.│
     └───────┘       └───────┘       └───────┘       └───────┘
```

## Notes

Router-ids are 10.51.0.N; session addresses are 192.168.51.N.

- z1 sends 10.51.1.0/24 to z2 and z3.
- z2 and z3 are reflectors, each a client of the other; z1 and z4 are
  clients of both.
- z2 hears the route from z1 (no CLUSTER_LIST) and from z3 (CLUSTER_LIST
  10.51.0.3). z3 is configured first, so it has the lower slot.
- z4 hears it from z2 (CLUSTER_LIST 10.51.0.2) and from z3 (CLUSTER_LIST
  10.51.0.3). z3 is configured first, so it has the lower slot.

## Config Files

- z1.yaml: the originator.
- z2-first.yaml / z2.yaml: reflector; z3 alone first, then everyone.
- z3.yaml: reflector.
- z4-first.yaml / z4.yaml: receiver; z3 alone first, then both.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and establish every session | |
| A reflector prefers the copy with the shorter CLUSTER_LIST | |
| The receiver prefers the copy from the reflector with the lower address | |
| Teardown topology | |
