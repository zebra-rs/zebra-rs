# IS-IS TI-LFA protects a router behind the parallel links of others

## Overview

Two links between a and b are one path from s to b. SPF kept the path
once for each link, and TI-LFA, which leaves out a destination with
several paths as ECMP, planned no repair for b. A router that lists a
LAN in several IS Reach entries, because its SIDs for the members are
more than one entry holds, did the same to the routers behind the LAN.

```
```

s reaches b through a. Without a it goes through c, and c itself reaches
b back through s, so the repair has to name the link from c to b.

## Notes

s reaches b through a. Without a it goes through c, and c itself reaches
b back through s, so the repair has to name the link from c to b.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Build the topology | |
| The router behind the parallel links has a repair | |
| The repair forwards | |
| Two links of the router's own to one neighbour stay ECMP | |
| Teardown topology | |
