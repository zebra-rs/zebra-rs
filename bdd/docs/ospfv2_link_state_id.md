# OSPFv2 prefixes with the same network address each have an LSA

## Overview

The Link State ID of a Type-3 or Type-5 LSA is the network's address, and
the mask is in the body only: 172.20.0.0/16 and 172.20.0.0/24 had one LSA
between them, and the last one written was announced. RFC 2328 Appendix E:
the least specific has the network's address as the ID, the others have
their broadcast address.

## Test Topology

```
    e (10.0.0.3) ──── a (ABR and ASBR, 10.0.0.1) ──── b (10.0.0.2)
         area 1          redistribute kernel    area 0

    e: d1 100.64.0.1/16, d2 100.65.0.1/10
```

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Every prefix is announced | |
| One is withdrawn, the others stay | |
| Teardown topology | |
