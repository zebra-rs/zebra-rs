# BGP EVPN Type-5 (IP Prefix Routes)

zebra-rs implements **EVPN Type-5 (IP Prefix) routes** as specified in
RFC 9136. Type-5 carries an IP prefix across an EVPN as an L3VPN-style
service — it is, in effect, an alternative NLRI *encoding* of the same
per-VRF IP routing that [VPNv4 / VPNv6 L3VPN](ch-02-04-bgp-l3vpn.md)
provides. DC fabrics commonly prefer the EVPN encoding because one
address family (`l2vpn evpn`) then carries both the L2 service (Type-2 /
Type-3, over [VXLAN](ch-00-03-vxlan-configuration.md), SRv6 or
[MPLS](ch-02-40-bgp-evpn-mpls.md)) and the L3 service (Type-5).

Because Type-5 reuses the existing L3VPN control- and data-plane, the
two ends of a VPN flow map exactly as they do for VPNv4 / VPNv6:

* the **egress PE** binds a per-VRF forwarding identifier — an **MPLS
  service label** (MPLS underlay), an **SRv6 End.DT46 SID** (SRv6
  underlay), or a **tenant L3VNI** (VXLAN symmetric IRB, RFC 8365) — and
  programs a decap into the VRF table (an `RTA` MPLS-`DecapVrf` ILM, a
  `seg6local` End.DT46 entry, or the L3VNI's vxlan device);
* the **ingress PE** imports a received Type-5 route whose route-targets
  match a local VRF and installs it with a `{transport, service}` MPLS
  label-push next-hop, an SRv6 **H.Encap** next-hop toward the remote
  SID, or a VXLAN encap toward the remote VTEP with the inner Ethernet
  destination rewritten to the egress PE's router-MAC (RFC 9135).

The forwarding identifier rides in the Type-5 NLRI's label field (the
MPLS service label, or the L3VNI under VXLAN) or in the BGP
**Prefix-SID** attribute's SRv6 L3 Service TLV (SRv6, label 0) — the
same attributes the VPNv4 / VPNv6 paths use.

## Configuration

Type-5 advertisement is opt-in per VRF via the **`evpn`** block, named
to match the `evpn` address family. It reuses the VRF's existing `rd`,
route-targets, and `encapsulation`; no separate RD / RT / VNI is
needed. A VRF whose Type-5 routes should have route targets of their own
takes them from `vrf <name> evpn route-target {import|export}`:

```
set router bgp vrf red rd 65000:100
set router bgp vrf red encapsulation mpls
set router bgp vrf red afi-safi ipv4 network 10.0.0.0/24
set router bgp vrf red afi-safi evpn advertise-ipv4 true
set router bgp vrf red afi-safi evpn advertise-ipv6 true
```

* `advertise-ipv4` / `advertise-ipv6` advertise the VRF's IPv4 / IPv6
  unicast routes as EVPN Type-5 routes. Both default to `false`.
* `rd` is required (Type-5 carries a Route Distinguisher).
* `encapsulation {mpls|srv6|vxlan}` selects the data plane — `mpls` uses
  the per-VRF service label and `srv6` the VRF's End.DT46 SID carved
  from the global `segment-routing` locator, exactly as for VPNv4 /
  VPNv6. `vxlan` is the **symmetric-IRB** mode (RFC 8365): set
  `afi-safi evpn l3vni <vni>` to the tenant L3VNI in the NLRI's label field —
  it must match an `l3vni` on a local vxlan device bound to this VRF —
  and the route carries this PE's router-MAC in the Router's-MAC
  extended community (RFC 9135; `afi-safi evpn router-mac` overrides it,
  defaulting to the VRF master device's MAC):

  ```
  set router bgp vrf blue rd 65000:200
  set router bgp vrf blue encapsulation vxlan
  set router bgp vrf blue afi-safi evpn advertise-ipv4 true
  set router bgp vrf blue afi-safi evpn l3vni 4000
  ```

Earlier releases had these settings at `router bgp vrf <name> evpn`. That
path is deprecated and still accepted, in a configuration file of any format
and as a command: what it sets is at `afi-safi evpn`, where
`show running-config` has it and `save` writes it.

A neighbor must negotiate the L2VPN/EVPN address family to exchange
Type-5 routes:

```
set router bgp neighbor 10.0.0.1 remote-as 65001
set router bgp neighbor 10.0.0.1 afi-safi evpn enabled true
```

### Composition with VPNv4 / VPNv6

Enabling the `evpn` block does **not** disable VPNv4 / VPNv6. A VRF with
both an RD (for VPNv4/v6) and `afi-safi evpn advertise-*` set populates
both the VPNv4/v6 and the EVPN Loc-RIB; each peer receives only the encoding it
negotiated — a `vpnv4` peer gets VPNv4, an `evpn` peer gets Type-5. This
makes Type-5 additive and lets a route reflector or PE speak both during
a migration.

### Gateway between a VXLAN fabric and a VPN core

`encapsulation` is one setting for the whole VRF: with `srv6`, the VRF's
Type-5 routes carry its End.DT46 SID, as its VPNv4 / VPNv6 routes do, and
the leaves of a VXLAN fabric cannot use them. `gateway-pe` is for a PE that
joins such a fabric to an SRv6 or MPLS L3VPN core in one VRF (a *gateway
PE*, RFC 10039):

```
set vrf red ipv4 route-target import 65000:1
set vrf red ipv4 route-target export 65000:1
set vrf red evpn route-target import 65000:4000
set vrf red evpn route-target export 65000:4000
set router bgp vrf red rd 65000:4000
set router bgp vrf red encapsulation srv6
set router bgp vrf red gateway-pe true
set router bgp vrf red afi-safi evpn advertise-ipv4 true
set router bgp vrf red afi-safi evpn l3vni 4000
set router bgp vrf red afi-safi evpn router-mac 02:00:00:40:00:01
```

* The VPNv4 / VPNv6 routes use `encapsulation`, which is `srv6` or `mpls`
  here. The Type-5 routes use VXLAN: the L3VNI, this PE's VTEP and its
  router MAC.
* The VRF exports what it imports to the other side: a route from the
  fabric goes to the core with this PE's SID or label, and a route from the
  core goes to the fabric with its VTEP. It does not go back to the side it
  came from. A route of the VRF's own goes to both. Traffic between the two
  is routed in the VRF.
* `vrf red evpn route-target` is for the Type-5 routes, IPv4 and IPv6 alike:
  the route targets of the fabric. Those of `ipv4` and `ipv6` are then for
  the VPNv4 and VPNv6 routes alone, the core's. Without an `evpn` import or
  export set, the Type-5 routes use that of `ipv4` / `ipv6`, as in any VRF.
* The Type-5 routes need `l3vni`, `router-mac` and the local vxlan device of
  that VNI. Without them the VRF advertises no Type-5 route. `router-mac`
  must be the MAC address of the bridge the vxlan device is a port of.

Where a prefix is held from both sides, the best path decides, and the
route goes to the side that path did not come from.

Where several gateways join the same two domains, a route one of them took
from the fabric to the core can come back to the fabric through another.
D-PATH (RFC 10039, path attribute 36), the list of the domains a route has
crossed, prevents it. Give each domain a DOMAIN-ID, the same on all its
gateways:

```
set router bgp vrf red domain-id evpn 6500:1
set router bgp vrf red domain-id vpn 6500:2
set router bgp vrf red domain-id local 6500:101
```

* `evpn` and `vpn` together turn it on. With one of them alone, or two that
  are the same, the VRF does not use D-PATH and a warning is logged. The same
  goes for a VRF without `gateway-pe`, or with `inter-as-hybrid`.
* A route the VRF takes to the other side gets the domain it came from in
  front of its D-PATH: a route of the fabric goes to the core with
  `6500:1:EVPN`.
* A route with a domain of the VRF in its D-PATH has been here before. It is
  *looped*: the VRF does not export it. It is a route of the VRF all the
  same, so a gateway that loses the fabric reaches it over the core, through
  another gateway.
* In the VRF the route that crossed fewer domains is preferred, right after
  LOCAL_PREF ([best path](ch-02-44-bgp-bestpath-med.md)), so the fabric's own
  route is used while there is one.
* `local` is optional: the VRF's own routes and those of its CEs are then
  sent with it, as `6500:101:LOCAL`. Gateways that announce the same routes
  can use one value, and do not export each other's then.
* A change reaches the routes held. No session is reset.

`show bgp vrf red <prefix>` has the D-PATH of a route, the last domain it
crossed first, and says when it is looped:

```
    D-PATH: 6500:1:EVPN, looped
```

A route is passed on with its D-PATH to VPNv4, VPNv6 and EVPN neighbors, and
without it to a CE, for which RFC 10039 makes a route with one a withdrawn
route. An IPv4 or IPv6 route received with a D-PATH is taken as withdrawn for
the same reason.

All gateways of a domain have to use D-PATH. Where one does not know it, mark
what each gateway sends to the fabric with a Site of Origin instead, and do
not send to the core what has it, with the VRF's
[policies](ch-05-00-policy.md#the-routes-a-vrf-imports-and-exports):

```
set ext-community-set SITE members soo:65000:11
set policy TO-FABRIC entry 10 action permit
set policy TO-FABRIC entry 10 set ext-community name SITE
set policy TO-FABRIC entry 10 set ext-community additive
set policy TO-CORE entry 5 action deny
set policy TO-CORE entry 5 match ext-community SITE
set policy TO-CORE entry 10 action permit
set router bgp vrf red afi-safi evpn policy export TO-FABRIC
set router bgp vrf red afi-safi ipv4 policy export TO-CORE
set router bgp vrf red afi-safi ipv6 policy export TO-CORE
```

The gateways of one fabric use the same Site of Origin. The VRF still has
the routes, so a gateway that loses the core reaches it through another
one over the fabric. For the other direction, mark with `TO-FABRIC` on
export to the core and refuse on export to the fabric, under another value. The two
do not conflict, so the policies can go once every gateway uses D-PATH.

A gateway that comes back has its sessions up before it has the routes of
the fabric. Where several gateways share an SRv6 locator, hold it back until
then, so that the others carry the traffic:

```
set router bgp afi-safi ipv6 network fcbb:bbbb:1::/48 wait-for evpn
```

* The prefix is announced while at least one session has delivered its EVPN
  routes, which its End-of-RIB marks. A session that sends none counts after
  30 seconds. The prefix is withdrawn when no such session is left.
* `wait-for` takes `evpn`, `vpnv4` and `vpnv6`, on any `network` of the
  instance. The prefix must not be one those sessions need to come up.
* `show bgp network` lists the networks and says why one is withheld.

## Data plane

| Underlay | NLRI label | BGP next-hop | Ingress install | Egress decap |
|---|---|---|---|---|
| **MPLS** | per-VRF service label | `vtep-source`, else router-id | `{transport, service}` label push | MPLS `DecapVrf` ILM |
| **SRv6** | 0 | PE locator | H.Encap to End.DT46 SID | `seg6local` End.DT46 |
| **VXLAN (IRB)** | tenant L3VNI | local VTEP (IPv4) | VXLAN encap + inner DMAC ← egress router-MAC | L3VNI vxlan device into the VRF |

The MPLS and SRv6 rows are the *same* mechanisms VPNv4 / VPNv6 already
use — Type-5 simply arrives in a different NLRI. Recursive next-hop
resolution (NHT) gates every install: a Type-5 route only programs the
VRF FIB once its PE next-hop resolves over the underlay, and re-installs
if that underlay reroutes. Until then it is not a route of the VRF
either, so neither a CE nor, from a gateway PE, the core hears of it.
`show bgp evpn` has it all the same, and it is passed on to the EVPN
neighbors.

Two address-family notes:

* Under **MPLS**, the afi-safi `vtep-source` names the address the
  Type-5 advertises as next hop (the router-id fallback is IPv4-only),
  and the transport stack resolves through the v4 or v6 FIB by that
  address's family — so a v6 `vtep-source` runs Type-5 over an
  **IPv6-only core**, the same three pieces as the L2 services (see
  [IPv6 PEs](ch-02-40-bgp-evpn-mpls.md#ipv6-pes)).
* The **symmetric-IRB VXLAN path is IPv4-VTEP-only** (the inner prefix
  may be v4 or v6, the outer VTEP is always IPv4) — unlike the L2
  services, which also run over native v6 VTEPs on the eBPF data plane.

> **Note** — this is the **L3** EVPN service. EVPN's **L2** services
> (Type-2 MAC/IP, Type-3 inclusive-multicast) are documented separately and
> run over VXLAN, SRv6, or MPLS. EVPN-over-MPLS *L2* is not forwardable by
> the Linux kernel — it has no action that pops a label and hands the frame
> to a bridge — so it needs the cradle eBPF data plane; see
> [EVPN over MPLS](ch-02-40-bgp-evpn-mpls.md).

## Verification

`show bgp evpn` lists Type-5 routes with the
`[5]:[EthTag]:[IPlen]:[IP]` prefix form alongside any Type-2 / Type-3
routes. On the ingress PE, an imported Type-5 route appears in its VRF
table as a normal IP route whose next-hop is the MPLS label-push (check
`ip -f mpls route` for the per-VRF decap label) or the SRv6 H.Encap
(`ip -6 route` shows `encap seg6 ... segs <remote-SID>`). CE-facing
routes remain plain.

A received Type-5 path that carries an **ESI** or a **Gateway IP**
(RFC 9136 §3.1) shows them on their own lines under the path:

```
                    ESI: 00:11:22:33:44:55:66:77:88:99
                    Gateway IP: 10.20.0.1
```

(`esi` and `gateway_ip` in the JSON view). A route reflector passes both
on unchanged. zebra-rs itself originates interface-less routes only, with
both fields zero, and forwards an imported Type-5 on its BGP next hop
whatever they hold: it does not resolve a prefix through either overlay
index (RFC 9136 §3.2).
