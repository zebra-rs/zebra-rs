# zebra-rs is the control plane of stock VPP through linux-cp and linux-nl

## Overview

Phase 0 ("Baseline") of docs/design/vpp-zebra-rs-plan.md: fd.io VPP as
the data plane of a router, with nothing of zebra-rs changed and no
plugin of ours in VPP. zebra-rs installs in the kernel as it always
does. Two VPP plugins do the rest: linux-cp gives the control plane a
Linux tap for each VPP interface and hands it what VPP does not forward
itself; linux-nl mirrors link state, addresses, neighbours and routes
from the kernel into VPP, which forwards.

The gate of the phase is that IS-IS, OSPF and BGP sessions come up over
the taps and that pings forward through VPP.

Prerequisite: VPP v26.06 or later (for `lcp osi-proto`) with the
plugins linux_cp, linux_nl, memif, tap, ping, osi and ppp. The harness
runs `/usr/bin/vpp`; for a VPP that is not installed, set
`ZEBRA_VPP_BIN` to its `vpp` binary (`vppctl` is taken from the same
directory) and `ZEBRA_VPP_PLUGIN_PATH` to its plugin directory.
`make all` leaves the features tagged `@vpp` out on a host without VPP.

## Test Topology

```
   h1                     r1                                 r2                     h2
   eth0 ───── tap ───── e1  [VPP]  e0 ───── memif ───── e0  [VPP]  e1 ───── tap ───── eth0
   10.0.1.2/24      10.0.1.1     10.0.12.1/30      10.0.12.2     10.0.2.1      10.0.2.2/24
   2001:db8:1::2    ::1          2001:db8:12::1    ::2           ::1           2001:db8:2::2
                    loop0 192.168.1.1/32                loop0 192.168.1.2/32
                          2001:db8::1/128                     2001:db8::2/128
```

## Notes

- A router is ONE namespace holding one VPP, the linux-cp taps of its
  interfaces (`e0`, `e1`, `loop0`) and one zebra-rs. zebra-rs sees only
  the taps: it assigns the addresses, and linux-nl copies them to the
  VPP interfaces `memif1/0`, `tap1` and `loop0`.
- IS-IS (level 2, point-to-point) and OSPFv2 run over `e0` and carry
  `loop0`. IS-IS also carries the IPv6 subnet of the host.
- iBGP (AS 65000) runs between the `loop0` addresses and carries the
  IPv4 subnet of the host. The next hop of its routes is the far
  `loop0`, which is on no link: zebra-rs installs them with the
  attached next hop that resolves to, `via 10.0.12.x dev e0`. VPP needs
  that: it does not answer ARP for an address that is not on the
  receiving interface, as a Linux neighbour does for its loopback.
  See bdd/vpp-lab/README.md and the `@bgp_recursive_nexthop` feature.
- The first packet to a new destination is lost while VPP resolves the
  neighbour, so the first ping of each destination is a polled one.
- Every scenario but the first and the last opens with `VPP is running`:
  a VPP that is gone ends the scenario there, with VPP's last words,
  instead of at a ping that times out.

## Config Files

- r1.yaml: addresses of loop0, e0 and e1; IS-IS, OSPFv2 and iBGP to 192.168.1.2, originating 10.0.1.0/24.
- r2.yaml: the mirror image; iBGP to 192.168.1.1, originating 10.0.2.0/24.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Two VPP routers come up with a linux-cp tap for each interface | |
| The addresses zebra-rs gave the taps are on the VPP interfaces | |
| IS-IS, OSPF and BGP come up over the tap of the memif link | |
| What zebra-rs installs in the kernel is in VPP's FIB | |
| The hosts reach each other and the far loopback through both VPPs | |
| Transit is forwarded by VPP and not by the kernel of a router | |
| A tap taken down in Linux takes the VPP interface down, and up again | |
| A VLAN device made in Linux on a tap becomes a VPP sub-interface | |
| Teardown topology | |
