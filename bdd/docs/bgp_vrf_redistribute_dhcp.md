# BGP per-VRF redistribute dhcp to VPNv4 and VPNv6

## Overview

`router bgp vrf X afi-safi <af> redistribute dhcp` exports the DHCP
routes of the VRF's table: those of a lease on an interface in the VRF,
and those another program's client installed there. A leased default
route goes to every PE that imports the VRF's route target.

## Test Topology

```
  s1 (DHCP servers) ──── z1 [vrf-blue] ──── VPN iBGP ──── z2 [vrf-blue]
   srv0            wan0   192.168.0.1/24                   192.168.0.2/24
                          2001:db8:60::1/64                2001:db8:60::2/64
```

## Notes

z1 and z2 are on bridge br0, with a session for VPNv4 and one for VPNv6.
Requires dnsmasq and python3 on the host.

Configuration files:
- z1.yaml: wan0 in vrf-blue (RD 65001:100) with `address dhcp`, `address
  dhcpv6` and `pd`; `redistribute dhcp` in both families of the VRF.
- z2.yaml: vrf-blue (RD 65001:200), which imports the same route target.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Setup topology, the leases and the sessions | |
| The DHCP routes of the VRF reach the other PE, its connected ones do not | |
| A released lease withdraws its routes only | |
| Teardown topology | |
