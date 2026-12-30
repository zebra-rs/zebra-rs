# An outbound policy sees the AS_PATH before this router changes it

## Overview

As a network operator who moves a configuration from FRR
I want an outbound policy to run before the router puts its own AS in
the AS_PATH, and before it takes private ASes out of it
So that `match as-path ^$` is "originated here", as it is on FRR, and
no route of a customer passes for one of mine.

FRR runs the outbound route-map first, then `remove-private-AS` and
`as-override`, and puts its own AS in front of the path last. zebra-rs
did all of it before the policy: `^$` matched no route toward an eBGP
neighbor, and an AS that the policy prepended was in front of the
router's own, which a neighbor with `enforce-first-as` refuses. The
paths below are what FRR 10.3.1 sends for the same policies.

Test Topology (on each link an IPv4 session for IPv4 unicast and an
IPv6 session for IPv6 unicast):
```
```

## Config Files

- c.yaml, n.yaml: the customer and the neighbor.
- r.yaml: r without a policy.
- r-own.yaml: `match as-path ^$` toward n.
- r-prepend.yaml: `set as-path-prepend 65099` toward n.
- r-remove-own.yaml: r-own.yaml with `remove-private-as all`.
- r-remove-customer.yaml: `match as-path _64512$`, with
  `remove-private-as all`.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Without a policy n gets both routes, with r's AS first | |
| An empty path is a route that r originates | |
| What the policy prepends goes behind r's AS | |
| With private ASes removed, c's route is still not one of r | |
| The policy matches on the private AS that is then removed | |
| Teardown topology | |
