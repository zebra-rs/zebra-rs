# BGP redistribute kernel does not originate what an earlier run left

## Overview

zebra-rs leaves its BGP routes in the kernel when it stops. Without
`--claim-main-bgp` the next run cannot tell them from another daemon's
and reads them as kernel routes. `redistribute kernel` must not take
them: z1 would announce z2's prefix as its own, and go on after z2 has
withdrawn it.

## Test Topology

```
  z2 (AS65002) ──── z1 (AS65001) ──── z3 (AS65003)
  10.61.1.0/24      redistribute      what z1 sends
                    kernel
```

## Notes

192.168.0.1 to .3 on bridge br0.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup, z3 learns the route of z2 through z1 | |
| Restarted without z2, z1 announces its kernel routes and not the one it left | |
| Teardown topology | |
