# A VRF falls back to the imported route when its CE's route goes

## Overview

As an operator who attaches a server to two leaves for redundancy
I want a leaf that loses the server's route on its own side to forward
over the EVPN route it imported from the other leaf, so that the
server's address stays reachable while one side is down.

## Test Topology

```
   ce1 ──── z1 ═════════════ z2 ──── ce2
   AS 65101  AS 65011  EVPN  AS 65012  AS 65102
   10.1.1.1  vrf red         vrf red   10.1.2.1
             VTEP 192.168.12.1  VTEP 192.168.12.2
             L3VNI 4000, RT 65000:4000 on both
```

## Notes

ce1 and ce2 both advertise the anycast address 10.255.0.1/32 to their
leaf, inside VRF red. Each leaf exports it as an EVPN Type-5 route
and imports the other leaf's. On z1 the route from ce1 wins (AS_PATH
65101 against 65012 65102), and the imported one is the fallback.

The imported route installs through the VXLAN tunnel only with its
resolved transport. The VRF used to keep that transport for the
winner of the last import only, and dropped it when the import
arrived while the CE's route was winning. Once the CE's route went,
BGP picked the imported route but sent only a delete to the RIB: the
address was unreachable until the next import, so the redundancy did
not work when the other leaf's route was the last to arrive.

## Config Files

- z1.yaml, z2.yaml: the leaves, with the EVPN session over their link and VRF red.
- ce1-1.yaml / ce1-2.yaml: ce1 with / without 10.255.0.1/32 advertised.
- ce2-1.yaml / ce2-2.yaml: ce2 without / with 10.255.0.1/32 advertised.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup two leaves, each with a CE in VRF red | |
| The other leaf's route arrives while ce1's route wins | |
| ce1 withdraws, and z1 forwards over the imported route | |
| ce1 advertises again, and z1 forwards to it again | |
| Teardown topology | |
