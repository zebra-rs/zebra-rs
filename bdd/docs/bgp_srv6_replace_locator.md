# BGP services over a REPLACE-C-SID locator have no argument length

## Overview

As a network operator
I want the service SIDs of a PE with a `behavior replace` locator to say
that they have no argument, and a SID that wrongly says it has one refused
So that a PE which checks the SID Structure (RFC 9252 §3.2.1) takes the
routes of zebra-rs, and zebra-rs checks it too

The structure of a `behavior replace` /64 locator is block 48, node 16,
function 16 and argument 48 (RFC 9800 §4.2). The argument is for the End
and End.X SIDs, whose behaviors have the REPLACE-CSID flavor. zebra-rs sent
it with every BGP service SID too, though End.DT46, End.DT6, End.DT2U and
End.DX2 take none, and an End.DT2M has one only for an E-Tree leaf.

## Test Topology

```
   ceB ── z2 ════ z1 ── ceA    (v4 10.x + v6 2001:db8:x in vrf-cust)
              IS-IS │
              SRv6  └── p1     tests/scripts/bgp_srv6_sid_peer.py
```

## Notes

- z1 LOC1 fcbb:bbbb:1:1::/64, z2 LOC2 fcbb:bbbb:2:1::/64, both `replace`.
- z1 and z2 are iBGP peers with an L3VPN, IPv6 unicast and EVPN VNI 10,
  all with SRv6 service SIDs. z1 has a VPWS service and a MUP Direct
  segment too.
- p1 is an iBGP peer of z1 which writes the structure of each SID that z1
  sends to a file, as it came on the wire. zebra-rs has no show command
  for the argument length, and is not to be its own judge.
- p1 sends VPNv4 routes, their SIDs under fcbb:bbbb:3::/64, that z1
  imports into vrf-cust: 10.9.1.0/24 with an End.DT46 without an argument,
  10.9.2.0/24 with an argument of 48, and 10.9.3.0/24 with one of 64 on a
  uDT46 (End.DT46 with NEXT-CSID), which has an argument by RFC 9800.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Build the topology with both PEs on REPLACE-C-SID locators | |
| No service SID of z1 has an argument on the wire | |
| The SIDs of IS-IS keep the argument of the locator | |
| The other PE takes the SIDs, and customer traffic is forwarded | |
| The SIDs have no argument when they go whole either | |
| A received End.DT46 with an argument is refused, a uDT46 with one is not | |
| A valid SID replaced by one with an argument withdraws the route | |
| An End.DT2M for an E-Tree leaf has the argument of the leaf | |
| Teardown topology | |
