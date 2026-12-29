# IS-IS TI-LFA protects traffic that splits beyond its first hop

## Overview

A router sends to a destination over one neighbor, and the traffic
splits over several routers further on. All of it is lost with the
neighbor, so the destination needs a repair. IS-IS took it for ECMP,
which TI-LFA leaves out because the other next hops are there when one
fails, and planned none.

```
```

s reaches d through a alone, over b1 and b2. Without a it goes through
c, and c itself reaches d back through s, so the repair has to name the
link from c to d. d reaches s over b1 and over b2: that is ECMP.

## Notes

s reaches d through a alone, over b1 and b2. Without a it goes through
c, and c itself reaches d back through s, so the repair has to name the
link from c to d. d reaches s over b1 and over b2: that is ECMP.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Build the topology | |
| The destination behind the split has a repair | |
| A destination with several next hops has none | |
| The repair forwards | |
| Teardown topology | |
