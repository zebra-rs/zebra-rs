# A per-ES Ethernet A-D route carries the route targets of its EVIs

## Overview

As a network operator
I want the per-ES Ethernet A-D routes of an Ethernet Segment to carry the
route target of every EVI on the segment (RFC 7432 §8.2.1.1)
So that a PE which imports them by route target, as FRR does, uses this PE
for the segment

FRR activates a PE on a segment when a VNI has imported both its per-ES and
its per-EVI Ethernet A-D. zebra-rs sent the per-ES one with the ES-Import
route target alone: FRR left the PE out, had no FDB entry for the MACs
behind the segment, and flooded what was for them.

Under VXLAN the Type-4 and the per-ES A-D name the encapsulation (ET:8), and
the label of the per-EVI A-D is the VNI (RFC 8365 §5.1.3).

## Test Topology

```
        z1 (PE) ──────────── z2 (EVPN neighbor)
   host1 │  │ ce2       192.168.0.0/24
        es1 es2
```

## Notes

- es1, all-active, is host1: a port of br10, the bridge of VNI 10.
- es2, single-active, is ce2: the AC of the VPWS service eline1, EVI 100.
- z2 has no segment and no VNI. `show bgp evpn` there is what z1 sent. The
  redundancy mode in the ESI Label tells the segment of a per-ES A-D.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Build the topology with a bridged and a VPWS segment | |
| Each per-ES A-D has the route target of its segment's EVI | |
| The Type-4 names VXLAN, and the per-EVI A-D has the VNI | |
| A policy tells the Ethernet Segment routes from the MAC/IP ones | |
| The route targets follow the EVIs of the bridge | |
| An EVI that goes takes its route target along | |
| The route target follows the EVI of the VPWS service | |
| The Ethernet Tag of another Type-1 is refused as a VPWS service id | |
| A segment without an EVI still says it is up | |
| A port that goes down withdraws the segment's routes | |
| The port comes back, and the route targets with it | |
| Under MPLS the routes name no encapsulation | |
| Back under VXLAN they name it again | |
| More route targets than one UPDATE has room for go in two routes | |
| The second route goes with its last EVI | |
| Teardown topology | |
