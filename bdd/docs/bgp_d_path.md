# The D-PATH attribute goes with VPN and EVPN routes alone (RFC 10039)

## Overview

As an operator of a PE whose routes come from gateways that use D-PATH
I want the PE to pass the attribute to other PEs and not to customers,
because a customer router that knows RFC 10039 treats an IPv4 or IPv6
route with a D-PATH as withdrawn.

D-PATH (type 36) lists the domains a route has crossed. It was an unknown
attribute here, and so was sent on with the route to every neighbor, a CE
of the VRF among them.

## Test Topology

```
   h1 (EVPN, scripted) ──┐
   h2 (IPv4, scripted) ──┼── br0 ── z1 ───── ce
   z2 (EVPN client)    ──┘         vrf-blue  AS 65101
      192.168.62.0/24              10.62.0.0/24
```

## Notes

h1 announces 10.20.0.0/24 as a Type-5 route with the D-PATH
"6500:2:IPVPN 6500:1:EVPN", through tests/scripts/bgp_evpn_type5_send.py.
z1 imports it into vrf-blue. h2 announces IPv4 routes, through
tests/scripts/bgp_attr_inject_send.py: 10.63.1.0/24 without a D-PATH, and
when /tmp/bgp_d_path.go appears the same route with one, then
10.63.2.0/24 without.

## Config Files

- z1.yaml, z2.yaml, ce.yaml

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology and establish sessions | |
| The PE and the PE behind it have the route with its D-PATH | |
| The CE has the route without it | |
| An IPv4 route that comes with a D-PATH is withdrawn | |
| Teardown topology | |
