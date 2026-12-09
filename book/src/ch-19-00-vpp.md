# VPP Data Plane

zebra-rs can use [fd.io VPP](https://fd.io/) as its forwarding plane. VPP
forwards, and zebra-rs programs it. Like the
[eBPF data plane](ch-16-00-ebpf.md), VPP is programmed through **cradle**,
zebra-rs's gRPC data-plane contract (`cradle.proto`). For VPP the server
side of that contract is a VPP plugin, `cradle_plugin.so`. It runs a gRPC
server inside the VPP process, so there is no daemon between zebra-rs and
VPP. zebra-rs sees VPP as an *external engine*: one it does not start or
stop, reached on a Unix socket.

```text
 one router (one network namespace)
┌────────────────────────────────────────────────────────────────────┐
│                                                                    │
│  zebra-rs ── netlink ──▶ kernel: e0   e1   loop0   (linux-cp taps) │
│     │                            │    │     │                      │
│     │ cradle gRPC                │ linux-nl: links, addresses,     │
│     │ (unix socket)              │           neighbours            │
│     ▼                            ▼    ▼     ▼                      │
│  VPP ── cradle plugin ──▶ FIB    memif1/0  tap1  loop0             │
│                                                                    │
└───────────────────────────────────│────────│───────────────────────┘
                                  memif     tap
```

Three VPP plugins share the work:

- **linux-cp** gives every VPP interface a Linux tap of the same name.
  zebra-rs sees only the taps, and runs its protocols over them. Packets
  addressed to the router itself (BGP, OSPF, IS-IS, BFD control) go up
  through the taps. Transit traffic never leaves VPP.
- **linux-nl** watches netlink in the namespace of the taps. It copies
  link state, addresses and neighbours into VPP. With `no-route-sync` it
  leaves routes alone.
- **cradle** receives zebra-rs's routing state: routes, nexthops, labels,
  SRv6 SIDs, bridge domains and the rest. It installs that state in VPP
  under a FIB source of its own.

zebra-rs still installs its routes in the kernel as well, so the router's
own traffic (its BGP sessions, a ping from the shell) is routed by Linux.

The plugin is not part of fd.io VPP. It lives on the `master` branch of
[github.com/zebra-rs/vpp](https://github.com/zebra-rs/vpp), a VPP tree that
also carries the small changes elsewhere in VPP that the plugin needs: the
`no-route-sync` option of linux-nl, a few functions of the L2, MPLS, SR and
VXLAN code exported for it, and some fixes. The plugin's own
documentation is `src/plugins/cradle/cradle.rst` in that tree. The design
and its history are in `docs/design/vpp-zebra-rs-plan.md` of zebra-rs.

## What VPP forwards

Everything below has been run end to end with zebra-rs as the control plane.
The last column names the BDD feature that tests it (see
[Running zebra-rs with VPP](ch-19-03-vpp-running.md#the-bdd-features)).

| Function | In VPP | BDD feature |
|---|---|---|
| IPv4 and IPv6 routes, ECMP, neighbours | Routes under the FIB source `cradle` | `vpp_cradle` |
| VRFs | An interface is bound to the VRF's table | `vpp_vrf_cradle` |
| L3VPN over SR-MPLS, one label per VRF for both families | Labels in VPP's MPLS FIB, and a node of the plugin | `vpp_l3vpn_mpls` |
| L3VPN over SRv6, End.DT46 | VPP's SR policies and local SIDs, and End.DT46 from the plugin | `vpp_l3vpn_srv6` |
| TI-LFA fast reroute, over SR-MPLS and SRv6 | A backup path that VPP switches to by itself when the interface goes down | `vpp_tilfa_mpls`, `vpp_tilfa_srv6` |
| SRv6 flavors (PSP, USP, USD), uN with a VRF, REPLACE-C-SID | A behaviour of the plugin | `vpp_srv6_endpoint` |
| SRv6 replication segments (End.Replicate, RFC 9524) | A behaviour of the plugin | `vpp_srv6_replicate` |
| SRv6 egress protection (End.M, RFC 9563) | A behaviour of the plugin | `vpp_srv6_mirror` |
| EVPN over VXLAN, with MAC learning fed back to BGP | Bridge domains and VXLAN tunnels | `vpp_evpn_vxlan` |
| EVPN symmetric IRB | A VRF routed through an L3 VNI | `vpp_evpn_vxlan_irb` |
| EVPN over MPLS and over SRv6 | Bridge domains and MPLS tunnels; End.DT2U/DT2M from the plugin | `vpp_evpn_mpls`, `vpp_evpn_srv6` |
| EVPN VPWS (E-Line) over VXLAN, MPLS and SRv6 | Cross-connects | `vpp_vpws_vxlan`, `vpp_vpws_mpls`, `vpp_vpws_srv6` |
| EVPN multihoming (all-active and single-active) | Split horizon, designated forwarder and aliasing in the plugin | `vpp_evpn_mh_vxlan`, `vpp_evpn_mh_mpls`, `vpp_evpn_mh_srv6` |
| EVPN E-Tree | Leaf isolation in the plugin | `vpp_evpn_etree_vxlan`, `vpp_evpn_etree_mpls`, `vpp_evpn_etree_srv6` |
| GTP-U for [MUP](ch-02-35-bgp-mup.md) (`dataplane gtp`) | Encap and decap nodes of the plugin; VPP's gtpu plugin is not used | `vpp_gtp` |
| [BFD](ch-10-00-bfd.md) `echo-mode` and `detect-offload` | Echo sent and caught, and control packets watched, by the plugin; VPP's BFD is not used | `vpp_bfd` |

A restarted zebra-rs takes over what the last one left in VPP. VPP keeps
forwarding meanwhile, and zebra-rs removes what it does not send again (see
[Restarting zebra-rs](ch-19-03-vpp-running.md#restarting-zebra-rs)).

## Limits

- **The plugin is carried outside fd.io.** VPP releases do not have it. You
  build VPP from the `zebra-rs/vpp` tree
  ([Building VPP with the Cradle Plugin](ch-19-01-vpp-building.md)).
- **A restart of VPP under a running zebra-rs is not supported.** linux-cp
  makes the taps anew, and zebra-rs does not put the configured addresses
  back on them. Restart zebra-rs together with VPP.
- **BFD offload needs an environment variable.** zebra-rs's BFD driver
  dials `$ZEBRA_CRADLE_BFD_ENDPOINT`, not `system cradle grpc-endpoint`
  ([Configuration](ch-19-02-vpp-configuration.md#bfd-offload)).
- **A GTP-U PDR address must be an address of a VPP interface.** VPP hands
  UDP only packets that are addressed to it.
- **Not implemented:** End.B6.Encaps, and USP/USD on a SID with an
  adjacency (End.X). The plugin answers `UNIMPLEMENTED`. zebra-rs does not
  send USP or USD there.
- **Little has been measured.** Route loading has: a million IPv4 routes
  sent in batches of 1,000 by a test client took about one second on a
  release build, and other calls were answered meanwhile. Forwarding
  rates, switchover times and BFD timers below 50 ms have not been
  measured.

## In this chapter

- [Building VPP with the Cradle Plugin](ch-19-01-vpp-building.md)
- [Configuring VPP and zebra-rs](ch-19-02-vpp-configuration.md)
- [Running zebra-rs with VPP](ch-19-03-vpp-running.md)
