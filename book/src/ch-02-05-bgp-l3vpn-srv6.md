# BGP L3VPN over an SRv6 Underlay

zebra-rs implements BGP/MPLS IP VPNs over an **SRv6** data plane as
specified in RFC 9252. It is the SRv6 variant of the
[per-VRF-label L3VPN](ch-02-04-bgp-l3vpn.md): the control plane is the
same — VPNv4 / VPNv6 routes with a Route Distinguisher, route-target
import/export, recursive next-hop resolution, per-VRF FIB arbitration —
but the per-VRF MPLS service label is replaced by an **SRv6 End.DT46
SID**, and the transport tunnel is native IPv6 with a Segment Routing
Header instead of an MPLS label stack.

The two ends of a VPN flow map as follows:

* the **egress PE** binds one **End.DT46** SID to each VRF, carved from a
  Segment Routing **locator**, and programs a `seg6local` decap that
  pops the outer IPv6 / SRH and looks the inner packet up in the VRF
  table;
* the **ingress PE** learns that SID from the advertising PE's BGP
  Prefix-SID attribute and installs imported routes with an **H.Encap**
  next-hop — outer IPv6 destination = the remote SID, forwarded
  natively over the IPv6 underlay.

One End.DT46 SID serves both address families (`DT46` = the dual-family
decap), so a single per-VRF SID terminates VPNv4 and VPNv6 alike.

The PE-CE side — which routing protocol runs to the customer, and how
its routes are redistributed into and out of the VPN — is covered in
[L3VPN PE-CE Routing Protocols](ch-02-36-bgp-l3vpn-pe-ce.md). Because
zebra-rs has no 6VPE, IPv6 PE-CE rides this SRv6 VPNv6 path while IPv4
PE-CE rides the MPLS VPNv4 path.

## The moving parts

An SRv6 L3VPN PE on zebra-rs touches three configuration trees:

* the global **`segment-routing` locator** supplies the IPv6 prefix that
  per-VRF service SIDs are carved from (the same locators IS-IS
  advertises into the SR domain);
* the **`router bgp segment-routing srv6 locator`** names which locator
  BGP draws its service SIDs from (mirrors `router isis segment-routing
  srv6 locator`; BGP has no SR-MPLS sibling);
* the per-VRF **`encapsulation srv6`** opts a VRF into the SRv6 data
  plane (the default is `mpls`).

```
segment-routing {
  locator LOC1 {
    prefix 2001:db8:1::/48;
  }
}

router bgp {
  global {
    as 65000;
  }
  segment-routing {
    srv6 {
      locator LOC1;
    }
  }
  vrf vrf1 {
    rd 65000:1;
    encapsulation srv6;
    neighbor 10.100.0.2 {
      remote-as 65001;
    }
    afi-safi ipv4 {
      network 192.168.5.0/24;
    }
    afi-safi ipv6 {
      network 2001:db8:5::/64;
    }
  }
}

vrf vrf1 {
  ipv4 {
    route-target {
      import 65000:1;
      export 65000:1;
    }
  }
  ipv6 {
    route-target {
      import 65000:1;
      export 65000:1;
    }
  }
}
```

A VRF can carry **both families at once**: the single per-VRF End.DT46
SID terminates VPNv4 and VPNv6 alike, so a dual-stack VRF advertises its
v4 prefixes into VPNv4 and its v6 prefixes into VPNv6 over the *same*
service SID and the *same* `seg6local End.DT46` decap. Enable whichever
`afi-safi` (and matching session `afi-safi vpnv4` / `vpnv6`) the site
needs; the SRv6 forwarding token is shared.

| Config | Meaning |
|---|---|
| `segment-routing locator <name> prefix <p>` | An IPv6 locator prefix SIDs are carved from |
| `router bgp segment-routing srv6 locator <name>` | The locator BGP carves per-VRF End.DT46 SIDs from |
| `router bgp segment-routing srv6 transposition <true\|false>` | Send the SID's Function in the VPN label (default `true`, see [SID transposition](#sid-transposition)) |
| `router bgp vrf <name> encapsulation srv6` | Use the SRv6 data plane for this VRF (default `mpls`) |
| `router bgp vrf <name> segment-routing srv6 function <1-57343>` | The function of this VRF's End.DT46 SID (default: allocated, see [A fixed SID](#a-fixed-sid)) |
| `router bgp vrf <name> rd <RD>` | Route Distinguisher for this VRF's VPN NLRI. Two VRFs of a router cannot have the same one |
| `vrf <name> {ipv4,ipv6} route-target import/export <RT>` | Which VPN routes land in / leave the VRF |

The RD and route-target machinery are unchanged from the MPLS chapter —
only the data-plane encapsulation differs. A VRF left at the default
`encapsulation mpls` keeps the RFC 4364 per-VRF label and an AF_MPLS
decap; flipping it to `srv6` swaps both the advertised forwarding token
and the kernel programming.

## Per-VRF service SID allocation

Each `encapsulation srv6` VRF that BGP runs gets one **End.DT46** SID,
allocated when its per-VRF task spawns and reclaimed when the VRF is
removed. The SID address is the locator prefix with a per-VRF *function*
appended:

* BGP subscribes to the named locator through the RIB's Segment Routing
  manager. The locator resolves asynchronously (its prefix is published
  once committed), so a VRF configured before the locator lands spawns
  SID-less and is reconciled — given a SID and re-advertised — the
  moment the locator resolves. A locator prefix change re-seeds every
  srv6 VRF's SID.
* Unless it is [configured](#a-fixed-sid), the function is drawn from a
  BGP-specific band (`0x0040`–`0xDFFF`), kept **below** the IS-IS
  adjacency-SID (End.X) range so that BGP and IS-IS can safely draw
  service SIDs from the *same* locator without colliding.
* The resulting SID — e.g. `2001:db8:1:40::` for function `0x40` under
  `2001:db8:1::/48` — is what the egress PE programs as a decap and what
  it advertises to remote PEs.

### A fixed SID

The function a VRF is allocated is the first free one. It depends on the
other VRFs and EVPN services of the PE and the order they came in, so it
can be another one on the next PE, or on this one after a restart. A VRF
can be given its function instead:

```
set router bgp vrf vrf1 segment-routing srv6 function 4011
```

The function is the 16 bits after the locator prefix. 4011 is `0xfab`, so
under `2001:db8:1::/48` the SID is `2001:db8:1:fab::`. The setting names
the function, not the address: when the locator changes, the SID follows
it. It is what FRR calls `sid vpn per-vrf export <index>`, with the same
numbers.

* Two PEs that serve the same VRF can form an **anycast pair**: they are
  given the same locator prefix and the same function for the VRF, and so
  advertise one SID. The core sends a packet for it to whichever of the two
  is nearest, and to the other one when that is gone. Give the two different
  RDs, so that the remote PEs keep both routes. Both must hold the same
  routes in the VRF.
* The range is 1 to 57343 (`0xdfff`). Function 0 is the node SID, and the
  functions from `0xe000` are for the adjacency SIDs of the IGPs.
* A commit that gives two VRFs the same function is refused.
* A configured function is allocated to nothing else. When it is already in
  use, by another VRF or an EVPN service of this PE, that one moves to a free
  function.
* A function that was given up is held for two minutes, in which only the VRF
  or service that had it can have it again. Remote PEs send to the old SID
  until they have the new routes, and those packets must not come out in
  another VRF. A VRF that is configured with a held function stays on the SID
  it has, or starts with an allocated one, and moves when the hold is over.
  Until then `show segment-routing srv6 sid` marks its SID `dynamic`.
* A change takes effect on the running VRF: its routes are advertised again
  with the new SID, and no CE session resets. Traffic for the old SID is
  dropped until the remote PEs have the new routes.

`show segment-routing srv6 sid` marks such a SID `explicit`, and an
allocated one `dynamic`.

Because the SID carries the forwarding semantics, an `encapsulation
srv6` VRF installs no AF_MPLS decap, and the label field of its VPN NLRI
is no MPLS label: it carries the SID's Function (see [SID
transposition](#sid-transposition)), or Implicit NULL (3) when the SID
goes whole.

## Control plane

Every VPNv4 / VPNv6 route an srv6 VRF originates carries two extra
pieces relative to the MPLS case:

* a **BGP Prefix-SID attribute** (RFC 8669) with an **SRv6 L3 Service
  TLV** (RFC 9252) holding the VRF's End.DT46 SID and its endpoint
  behavior, and its SID Structure (the locator block, node, Function
  and argument lengths). By default the SID is
  [transposed](#sid-transposition): the TLV holds the locator and the
  NLRI label holds the Function.
* an **IPv6 next-hop** — the PE's locator address — instead of
  next-hop-self with the session's local address. For VPNv4 NLRI this
  uses the RFC 8950 encoding (a VPN-IPv4 route reachable via an IPv6
  next-hop); VPNv6 carries it natively.

A remote PE resolves the IPv6 next-hop through its IGP to reach the
advertising PE, and reads the End.DT46 SID from the Prefix-SID
attribute to build the encapsulation. The next-hop is preserved
end-to-end (not rewritten next-hop-self) so the locator stays
resolvable. An eBGP session between link-local addresses is the
exception, see [Over unnumbered sessions](#over-unnumbered-sessions).

### Over unnumbered sessions

A PE can send its VPN routes over an
[unnumbered session](ch-02-27-bgp-unnumbered.md), to a router that only
relays them or straight to another PE. Enable `vpnv4` and `vpnv6` in the
neighbor-group the `interface-neighbor` refers to:

```
set router bgp neighbor-group fabric afi-safi ipv6 enabled true
set router bgp neighbor-group fabric afi-safi vpnv4 enabled true
set router bgp neighbor-group fabric afi-safi vpnv6 enabled true
set router bgp interface-neighbor eth1 neighbor-group fabric
set router bgp interface-neighbor eth1 remote-as external
set router bgp afi-safi ipv6 network fcbb:bbbb:1::/48
```

* **The next-hop** of an SRv6 VPN route to an eBGP neighbor is the
  link-local address of the sender, as in FRR. FRR does not look up a
  next-hop of a directly connected eBGP neighbor that is not on the link,
  so it would not install a route with the locator there. An iBGP neighbor
  is sent the locator.
* **The receiver** forwards by the SID. It needs a route to the locator,
  not to the next-hop, so the locator is announced as an IPv6 unicast route
  (the last line above) or by an IGP.
* **A router that relays the routes** needs no VRF and no locator. It puts
  its own end of the session in place of a link-local next-hop it received,
  for every neighbor, also with `next-hop-unchanged`: that address means
  nothing outside of the link it came from. It passes on the SID and the
  label as they are.
* **The PE needs a global IPv6 address** outside of its VRFs, on the
  loopback for example. The kernel takes the source of the SRv6 packets from
  the interface they leave on, or from the loopback. With link-local
  addresses only, it uses one, and the next router drops the packet.

### SID transposition

RFC 9252 §4 lets a PE move part of its service SID into the label field
of the NLRI: the *Transposition Scheme*. The SID Structure says which
bits moved (Transposition Offset and Length); those bits are zero in
the SID the TLV carries, and the label carries them high-order in its
20-bit Label Value. Routes that share a locator then share one
Prefix-SID attribute, so they pack into fewer UPDATE messages. FRR and
the vendor stacks transpose by default.

zebra-rs does too. With a 48-bit locator and a 16-bit Function, the
End.DT46 SID `fcbb:bbbb:1:40::` goes out as `fcbb:bbbb:1::` in the TLV,
Transposition Offset 48 and Length 16, and label 1024 (`0x40 << 4`):

```
router bgp {
  segment-routing {
    srv6 {
      locator LOC1;
      transposition false;   # send the whole SID, label 3 (Implicit NULL)
    }
  }
}
```

* **Sending.** A SID goes whole, with label 3, when `transposition` is
  false, when its locator gives no SID Structure, when its Function is
  wider than the 20-bit Label Value, or when the label would come out
  below 16 (an MPLS reserved value).
* **Receiving.** A transposed SID is put back together from the label
  whatever `transposition` says. The VRF's copy of the route holds the
  whole SID, so the kernel encapsulates toward it, and `show bgp vpnv4`
  / `show bgp vpnv6 <prefix>` show it whole, marked `transposed`. The
  VPN table keeps the attribute as it arrived, so a route reflector
  passes a transposed route on unchanged.
* **Turning it off** re-advertises every srv6 VRF's routes with the
  whole SID. No SID changes and no CE session resets.

A route whose SRv6 SIDs are all invalid (RFC 9252 §7) is not used: it is
logged and handled as a withdrawal, on a route reflector too, so it is not
passed on. That is a SID Structure of more than 128 bits, a transposed part
that is wider than the label field or lies outside the SID's parts, or an
argument on an endpoint behavior that takes none (End.DT46 for example) or that
zebra-rs does not recognize. The rule holds
for VPNv4, VPNv6, EVPN and IPv4 / IPv6 unicast, and not for MUP. IPv4 / IPv6
unicast routes have no label field, so any transposed SID is invalid there. Of
a valid and an invalid SID on one route, the invalid one is not used: it is
logged, and passed on as it came.

A PE that does not understand transposition reads the bare locator as
the SID and drops the traffic into the wrong place. While such PEs (a
zebra-rs older than this feature among them) are in the network, set
`transposition false` on the PEs that send to them.

## Forwarding plane

**Egress decap (this PE terminates its own SID).** For each srv6 VRF,
the End.DT46 SID is programmed as a `seg6local` route that pops the
outer IPv6 / SRH and looks the decapsulated inner IPv4 *or* IPv6 packet
up in the VRF's kernel table:

```
$ ip -6 route show
...
2001:db8:1:40:: encap seg6local action End.DT46 vrftable 10 dev lo proto bgp
```

`End.DT46` is the dual-family decap, and `vrftable 10` is `vrf1`'s
kernel table — the kernel resolves both inner families there. (Contrast
the MPLS PE, whose decap is an `ip -f mpls route` pop-to-`dev vrf1`
entry.)

**Imported remote-PE routes (this PE is the ingress).** A VPN route
imported into the VRF installs into the VRF table with an SRv6 H.Encap
next-hop: the matched packet is wrapped in an outer IPv6 header (and
SRH) whose destination is the remote PE's End.DT46 SID, then forwarded
to the resolved underlay next-hop. CE-learned routes in the same VRF
install as plain next-hop entries:

```
$ ip route show table 10
9.9.9.9  encap seg6 mode encap segs 1 2001:db8:2:40:: via fe80::5 dev enp0s6 proto bgp
192.168.6.0/24  encap seg6 mode encap segs 1 2001:db8:2:40:: via fe80::5 dev enp0s6 proto bgp
1.2.3.4 nhid 7 via 10.100.0.2 dev enp0s8 proto bgp onlink
```

* `9.9.9.9` and `192.168.6.0/24` are **imported** VPN routes:
  `encap seg6 mode encap segs 1 2001:db8:2:40::` H.Encaps to the remote
  PE's End.DT46 SID, forwarded via the resolved IPv6 underlay next-hop
  `fe80::5 dev enp0s6`. The kernel routes the encapped packet by its
  outer destination (the SID's locator, learned from the IGP). That
  lookup starts in the VRF's IPv6 table, which has a `throw` route for
  the SID so that it goes on to the global table
  ([The SIDs a VRF sends to](ch-00-02-interface-configuration.md#the-sids-a-vrf-sends-to)).
* `1.2.3.4` is **CE-learned** inside the VRF — a plain next-hop entry,
  no encap — installed alongside the imported routes by the per-VRF FIB
  arbitration (whichever path wins best-path in the VRF's Loc-RIB is the
  one programmed).

As in the MPLS case, a route is only advertised and installed once its
next-hop resolves, so an unreachable underlay never produces a
black-holing FIB entry; when the underlay reroutes, the H.Encap entry
is re-resolved and re-installed.

## Relationship to the MPLS path

The SRv6 underlay reuses the entire MPLS L3VPN control plane — RD/RT
handling, the per-VRF task model, best-path and FIB arbitration,
next-hop tracking. The differences are localized to the forwarding
token:

| | MPLS (RFC 4364) | SRv6 (RFC 9252) |
|---|---|---|
| Per-VRF token | Dynamic MPLS label | End.DT46 SID from a locator |
| Advertised next-hop | Next-hop-self (IPv4/IPv6) | PE locator (IPv6), or our link-local ([unnumbered](#over-unnumbered-sessions)) |
| Service signalling | NLRI label field | Prefix-SID SRv6 L3 Service TLV (+ the Function in the label, transposed) |
| Egress decap | AF_MPLS pop → VRF device | `seg6local End.DT46 vrftable` |
| Ingress encap | `encap mpls <transport>/<service>` | `encap seg6 segs <SID>` |

Selecting between them is per VRF: `encapsulation mpls` (the default) or
`encapsulation srv6`.
