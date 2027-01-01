# L3VPN PE-CE Routing Protocols

The [MPLS](ch-02-04-bgp-l3vpn.md) and [SRv6](ch-02-05-bgp-l3vpn-srv6.md)
L3VPN chapters describe how a VRF's routes cross the provider core as
VPNv4 / VPNv6. This chapter is about the **other** edge: how customer
routes get *into* a VRF at the ingress PE and *back out* to the customer
at the egress PE — the PE-CE routing protocol and the redistribution
that bridges it to the VPN.

The reference topology is a customer with two sites joined across the
provider core:

```
[C1] --- [CE1] --- [PE1] --- [P] --- [PE2] --- [CE2] --- [C2]
       C-CE       PE-CE     core     PE-CE      C-CE
```

`C1` and `C2` are customer routers that each originate a loopback; the
goal is `C1 ↔ C2` reachability. `CE` is the customer edge, `PE` the
provider edge, `P` a core transport router. The provider core runs an
SR-MPLS or SRv6 IGP (IS-IS / OSPF) and iBGP VPNv4 / VPNv6 between the
PEs, exactly as the previous two chapters describe. What this chapter
adds is the PE-CE span.

## The two directions

A PE-CE deployment always has two redistribution directions, and it is
worth naming them explicitly because the config knobs differ:

* **up** (customer → VPN): the PE learns the customer's routes from the
  PE-CE protocol and originates them into VPNv4 / VPNv6 for the remote
  PE. This is `router bgp vrf <name> afi-safi <af> redistribute <proto>`
  (or a BGP PE-CE session, whose routes import automatically, or a
  static `network`).
* **down** (VPN → customer): the PE takes the VPN routes it imported
  into the VRF and hands them to the customer over the PE-CE protocol.
  For a BGP PE-CE session this is automatic (the imported routes are
  advertised to the CE). For an **IGP** PE-CE protocol the PE must
  redistribute BGP into the IGP: `router {ospf|ospfv3|isis} vrf <name>
  redistribute bgp`.

The `redistribute bgp` knob on the per-VRF IGP is the piece that closes
the loop for an IGP PE-CE: without it, the VPN routes would reach the
VRF but never be told to the customer.

## Supported PE-CE protocols

| PE-CE protocol | up (→ VPN) | down (VPN →) | Notes |
|---|---|---|---|
| **BGP** (eBGP in the VRF) | session import | session advertise | `router bgp vrf <name> neighbor` |
| **Static** | `redistribute static` | n/a (host points default at PE) | per-VRF static routes |
| **Kernel** | `redistribute kernel` | n/a | routes another program put in the VRF's table |
| **DHCP** | `redistribute dhcp` | n/a | the routes of a lease in the VRF, [its default route included](ch-02-53-bgp-redistribution.md#dhcp-routes) |
| **OSPFv2** (IPv4) | `redistribute ospf` | `redistribute bgp` → Type-5 | `router ospf vrf <name>` |
| **OSPFv3** (IPv6) | `redistribute ospf` | `redistribute bgp` → Type-5 | `router ospfv3 vrf <name>` |
| **IS-IS** (v4 + v6) | `redistribute isis` | `redistribute bgp` | `router isis vrf <name>` |

The transport split from the SRv6 chapter applies here too: IPv4 PE-CE
rides **MPLS** VPNv4, IPv6 PE-CE rides **SRv6** VPNv6 (zebra-rs has no
6VPE, so VPNv6 needs an IPv6 / SRv6 transport). A dual-stack site runs
the v4 protocol over the MPLS VPN and the v6 protocol over the SRv6 VPN.

## BGP PE-CE

The simplest case, and the one the previous two chapters already show: a
per-VRF eBGP session to the CE. Customer routes arrive as eBGP NLRI and
import into VPNv4 / VPNv6 automatically; VPN routes imported into the VRF
are advertised back to the CE automatically. No redistribute knob is
needed in either direction.

```
router bgp {
  vrf vrf-cust {
    rd 65000:1;
    neighbor 10.1.0.5 {
      remote-as 65001;
    }
  }
}
```

A v6 PE-CE neighbor activates `afi-safi ipv6` on the per-VRF neighbor;
a v4 neighbor activates `afi-safi ipv4`.

### Next hops of a CE's routes

A route of a CE is used only while its next hop resolves in the table of
the VRF. Until then it is not selected, not exported to the VPN and not
advertised to the other CEs, and another path to the prefix is taken if
there is one.

The next hop need not be on a link: a CE can peer from its loopback, over
`ebgp-multihop`, and the route is installed through the attached next hop
that reaches the loopback
([Routes of a session between loopbacks](ch-02-49-bgp-update-source.md#routes-of-a-session-between-loopbacks)).
The PE needs a route to that loopback that does not come from the CE's own
announcement of it.

### Without the VRF

The BGP instance of a VRF reaches its neighbors through the VRF's
device, and without the VRF it runs no session.
`router bgp vrf vrf-cust` can be in the configuration while
`vrf vrf-cust` is not: before the VRF is created, and after it is
deleted. The instance stays then, with its neighbors at rest:
`show bgp vrf vrf-cust summary` has `Idle (NoVrf)` in their State
column. Such a neighbor is not dialed, and a connection it opens is
dropped. That holds even where a link in the default table reaches the
CE, as the link of a deleted VRF does once it is released with it.

Without the VRF the instance holds nothing for it either. What it
holds in the VRF is the VRF's label with the label's decapsulation into
the VRF's table, or the End.DT46 SID of an `encapsulation srv6` VRF,
and the routes it exports to the other PEs with that label or SID.
Without the VRF no label is bound, no SID is installed, and no route of
the instance is exported, a `network` of its configuration included:
`show bgp vpnv4` and `show bgp vpnv6` have nothing under its route
distinguisher, and no other PE sends what would have no table to go to.
A neighbor with `bfd enabled true` has no BFD session either
(`show bfd peers`): BFD sends from a socket that is in no VRF, and the
session would run over the default table.

When the VRF is created the instance runs in it, and the sessions come
up as at a first start, the BFD sessions with them. It is given a label
or a SID then, and exports its routes.

### When the VRF is deleted

When the VRF is deleted (`delete vrf vrf-cust`) and
`router bgp vrf vrf-cust` stays in the configuration, zebra-rs closes
the instance's sessions first, while the VRF is still whole. A CE sees
its connection closed at once. The sessions are closed as `clear bgp`
closes one, with no NOTIFICATION. What the instance held for the VRF
goes with the VRF: the routes it exported are withdrawn from the other
PEs, the label's decapsulation is deleted and the label is free for
another VRF, the SID is withdrawn, and the BFD sessions with its
neighbors end. From then on the instance is
[without its VRF](#without-the-vrf).

In releases up to v26.12.2 the instance of a VRF that did not exist
ran its sessions over the default table, and installed none of the
routes it learned there. A configuration with
`router bgp vrf vrf-cust` and no `vrf vrf-cust` has no session now
until the VRF is created. Those releases also left a deleted VRF's
sessions as they were. The PE's sockets had no way out through a
device that was gone: the PE went on showing the sessions as
Established, and a CE held its own end until its next keepalive was
answered with a reset, a minute at the default timers. And the
instance of a VRF that did not exist exported the `network` routes of
its configuration, and that of a deleted VRF kept its exports, its
label and its SID: the other PEs went on sending to a VRF that was not
there. A neighbor's BFD session ran over the default table meanwhile,
where a link reached the neighbor.

BDD coverage: `bgp_vrf_absent` — a PE started with the BGP instance of
a VRF that does not exist takes no session for 20 s from a CE that
dials over a link in the default table, nor after a change of the
instance's route distinguisher, and has both sessions when the VRF is
created; a commit that deletes the VRF and changes the route
distinguisher leaves it without them again. `bgp_vrf_delete` — a CE
over IPv4 and over IPv6 sees both sessions closed within 5 s of the
VRF's deletion, is not taken back for 20 s while it dials over the
same link, and has both sessions again when the VRF is back.
`bgp_vrf_gone_cleanup` — a PE with an MPLS-mode and an SRv6-mode VRF
instance, each with a `network`, and a remote PE: without the VRFs
neither PE has a VPNv4 route of the instances, and the PE has no
decapsulation entry and no End.DT46 SID; with the VRFs created it has
all of them; with the VRFs deleted the routes are withdrawn from both
PEs, the decapsulation entry and the SID are gone, from the kernel
too; and with the VRFs back all of it is there again. A CE with BFD,
on a link that reaches the PE in the default table too, has its BFD
session with the PE only while the VRF exists.

## IGP PE-CE — two deployment variants

When the customer runs an IGP, there are two ways to wire it, and
zebra-rs supports both.

### Variant 1 — IGP on both the C-CE and PE-CE segments

The customer's IGP extends all the way to the PE: `C`, `CE`, and the
PE's VRF all speak the same IGP. The PE runs **two** IGP instances — the
global one for the SR core, and a **per-VRF** one facing the CE — and
bridges the per-VRF IGP to BGP in both directions:

```
router isis {
  vrf vrf-cust {
    net 49.0001.0000.0000.0001.00;
    afi-safi ipv4 {
      redistribute bgp;          # down: VPN routes → IS-IS toward CE
    }
    interface ce1 { ipv4 { enabled true; } }
  }
}

router bgp {
  vrf vrf-cust {
    rd 65000:1;
    afi-safi ipv4 {
      redistribute isis;         # up: CE's IS-IS routes → VPNv4
    }
  }
}
```

The customer router `C` originates its loopback into the IGP (with
`redistribute connected` for IS-IS / OSPFv2, or by enabling the loopback
in the area for OSPFv3, which has no instance-level
redistribute-connected). `CE` is a plain transit IGP router. The mutual
redistribution does **not** loop: a router never installs a RIB route
for an external it self-originated, so the PE's `redistribute isis` only
picks up the CE's routes, not the ones it injected with `redistribute
bgp`.

A customer whose routers still run IS-IS narrow metrics is met by the
per-VRF instance alone: `set router isis vrf vrf-cust metric-style
narrow` puts that VRF's instance on narrow metrics while the core
instance and the other VRFs stay on wide. See
[Metric Style](ch-07-14-isis-metric-style.md#per-vrf-instances).

### Variant 2 — IGP on C-CE, BGP on PE-CE

Only the `C-CE` segment runs the IGP; the `CE-PE` link is eBGP. Here the
**CE** is the router that bridges, and the PE is a plain BGP PE-CE edge
(Variant-2 reuses the BGP PE-CE config above unchanged). The CE
redistributes in both directions:

```
router ospf {
  redistribute bgp { metric 20; }   # down: eBGP routes → OSPF toward C
  area 0.0.0.0 { interface c1 { enabled true; network-type point-to-point; } }
}

router bgp {
  global { as 65001; }
  neighbor 10.1.0.6 { remote-as 65000; }   # eBGP to PE
  afi-safi ipv4 {
    redistribute ospf;              # up: C's OSPF routes → eBGP to PE
    redistribute connected;         # see note below
  }
}
```

> **CE `redistribute connected` is required.** The C-CE link subnet is a
> *connected* route on the CE, not an IGP route, so `redistribute ospf`
> alone does not carry it into BGP. If a customer ping is sourced from
> that link address (rather than the loopback), the reply has no return
> path across the VPN. Adding `redistribute connected` on the CE's BGP
> advertises the link and closes the gap. (In Variant 1 the PE's
> `redistribute isis`/`ospf` already picks the link up, because there the
> link is an IGP route on the PE, not a connected one.)

## ASBR semantics (OSPF)

A router that runs `redistribute bgp` into OSPF is an AS Boundary Router:
the injected VPN routes become **Type-5 AS-External** LSAs (OSPFv2) or
AS-External LSAs (OSPFv3), and the router sets the E-bit in its
Router-LSA. OSPFv3 instance-level AS-External origination from
`redistribute bgp` is supported in both the global instance (Variant 2,
on the CE) and the per-VRF instance (Variant 1, on the PE).

## Convergence

An IGP-bridged PE-CE path has a longer convergence tail than a pure-BGP
one, because route information crosses an extra protocol boundary (and,
in Variant 2, the eBGP → iBGP → eBGP advertisement chain compounds the
per-hop BGP advertisement delay). A route is never advertised or
installed until its next-hop resolves, so a slow tail never black-holes;
it only delays first reachability.

## Validation

The full matrix — both variants × {BGP, static, OSPFv2/v3, IS-IS} ×
{IPv4/MPLS, IPv6/SRv6} — is exercised end-to-end (C1 ↔ C2 loopback ping
across the provider core) by the `l3vpn_*` BDD features under
`bdd/tests/features/`:

| Feature | PE-CE | AF / transport |
|---|---|---|
| `l3vpn_bgp_v4` / `_v6` | BGP | MPLS / SRv6 |
| `l3vpn_static_v4` / `_v6` | static | MPLS / SRv6 |
| `l3vpn_ospf_v4` / `_v6` | OSPF, both segments | MPLS / SRv6 |
| `l3vpn_isis_v4` / `_v6` | IS-IS, both segments | MPLS / SRv6 |
| `l3vpn_ospf_bgppe_v4` / `_v6` | OSPF C-CE + BGP PE-CE | MPLS / SRv6 |
| `l3vpn_isis_bgppe_v4` / `_v6` | IS-IS C-CE + BGP PE-CE | MPLS / SRv6 |
