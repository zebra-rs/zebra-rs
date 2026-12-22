# IS-IS runs redistributed routes through a policy

## Overview

`router isis afi-safi <af> redistribute <source> policy <name>` leaves a
route the policy denies out of the LSP, and `set med` replaces the metric
of one it permits. The name used to be stored and nothing read it, so
every route was advertised.

## Test Topology

```
    a (10.0.12.1) ──── b (10.0.12.2)
                       redistribute static metric 20 policy ISIS-OUT
```

## Notes

b has the static routes 10.71.1.0/24 and 10.71.2.0/24, 2001:db8:71:1::/64 and 2001:db8:71:2::/64.
The metric on a is that of b's LSP and 10 for the link.

Configuration files:
- b.yaml: the policy permits the first route of each family, the IPv4 one
  with metric 55.
- b-both.yaml: its prefix-sets have the second one too.
- b-undefined.yaml: the name of a policy that does not exist.
- b-nopolicy.yaml: `redistribute static` without a policy.
- b-noredist.yaml: no `redistribute`.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| The policy leaves a route out and sets the metric | |
| A change of a prefix-set takes effect | |
| Without the policy every route is advertised | |
| A name no policy has denies every route | |
| A source taken away and configured again is redistributed again | |
| Teardown topology | |
