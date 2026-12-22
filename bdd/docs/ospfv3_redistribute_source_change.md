# OSPFv3 keeps the external LSA of a route that changes source

## Overview

A prefix that two redistributed sources have in turn is announced the
whole time. The RIB tells OSPF of the new source's route before it takes
the old one's back, and there is one AS-External LSA for both: OSPF
flushed it with the old source's route, when that source sorts after the
new one (static after kernel), and announced nothing until the route
changed again.

## Test Topology

```
    a (10.0.0.1) ──── b (ASBR, 10.0.0.2)
                      redistribute static metric 20
                      redistribute kernel metric 30
```

## Notes

b has a static route to 2001:db8:99::/64. The kernel route that `ip route
add` puts beside it wins, by its distance of 0. The metric on a says
which of the two is announced.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| The static route is announced | |
| A kernel route takes the prefix over | |
| The static route takes it back | |
| The route is withdrawn with the last source | |
| Teardown topology | |
