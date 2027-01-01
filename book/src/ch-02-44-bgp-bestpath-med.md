# Best-Path Selection and MED

The MULTI_EXIT_DISC (MED) is how a neighboring AS says which of its
several links into your AS it would rather you use: lower is better.
Because a MED value only means something to the AS that set it, BGP by
default compares MED **only between paths from the same neighboring
AS** (RFC 4271 §9.1.2.2 (c)), and a path that carries **no MED counts
as MED 0** — the most preferred value.

zebra-rs follows those defaults and offers the two knobs FRR and Cisco
IOS have for changing them.

## The order of comparisons

When a prefix has more than one path, zebra-rs compares them in this
order and stops at the first comparison that tells them apart. The
words in the last column are what `show bgp <prefix>` prints in its
`Reason:` line.

| # | Prefer the path | Reason |
|---|-----------------|--------|
| 1 | whose next hop is reachable | `next-hop unreachable` |
| 2 | that is not LLGR-stale | `llgr-stale` |
| 3 | with the higher weight | `weight` |
| 4 | with the higher LOCAL_PREF | `Local preference` |
| 5 | that crossed the fewer domains, in a VRF: the length of its D-PATH (RFC 10039), none counting as 0 | `D-PATH length` |
| 6 | that this router originated | `self originated route` |
| 7 | with the shorter AS_PATH | `AS Path length` |
| 8 | with the lower ORIGIN (IGP, then EGP, then incomplete) | `origin attribute` |
| 9 | with the lower MED (see below for which paths MED is compared between) | `MED attribute` |
| 10 | learned over eBGP rather than iBGP | `eBGP over iBGP` |
| 11 | whose next hop the IGP reaches at the lower cost | `lowest IGP cost to the next hop` |
| 12 | with the lower BGP Identifier: the ORIGINATOR_ID of a reflected path, else the router-id the neighbor sent in its OPEN | `lowest BGP Identifier` |
| 13 | with the shorter CLUSTER_LIST (none counts as 0) | `shorter CLUSTER_LIST` |
| 14 | learned from the neighbor with the lower address | `lowest peer address` |
| 15 | with the lower ADD-PATH path ID, between two paths from one neighbor | `lowest path-id` |

Step 5 is RFC 10039 §6.1. It compares the paths of a VRF, a route of the
VRF's own or of a CE with 0, so that a route that comes straight from its
domain is preferred to a copy that went around through a gateway, whatever
their AS_PATHs. The VPN and EVPN tables do not compare it.

Step 11 is RFC 4271 §9.1.2.2 (e). The cost is the metric of the route
that resolves the next hop in the RIB — the IS-IS or OSPF distance to it,
0 for a next hop on a connected subnet — which next-hop tracking reports,
and `show bgp <prefix>` prints as `IGP metric` on each path that has one.
When the IGP moves, the best path moves with it, without the next hop
becoming unreachable. A path whose next hop is not tracked (a locally
originated route, an RFC 8950 or link-local next hop) has cost 0. So has
every path of a per-VRF instance: a VRF leaves out a path whose next hop
does not resolve, and does not compare the costs.

Steps 12 to 14 are RFC 4271 §9.1.2.2 (f) and (g), with RFC 4456 §9's
CLUSTER_LIST rule between them. Two reflected copies of one route, from
two route reflectors, carry the same ORIGINATOR_ID: step 13 prefers the
copy that crossed fewer route reflectors, and step 14 the one from the
reflector with the lower address. Step 14 compares the address of the
neighbor, not the path's next hop. Two neighbors with one address (the
same link-local address on two links) are ordered by the order they
were configured in.

Multipath (`maximum-paths`) treats paths as equal-cost when steps 1 to
11 tie: members of one ECMP set share one IGP cost, as in FRR and Cisco
IOS. Steps 12 to 15 only pick which of them is the best path.

## Deterministic MED

Comparing MED only within one neighboring AS makes the pairwise
comparison non-transitive. Three paths show it:

| Path | Neighboring AS | MED | BGP Identifier |
|------|----------------|-----|----------------|
| A | 65001 | 10 | 10.0.0.1 |
| B | 65002 | —  | 10.0.0.2 |
| C | 65001 | 5  | 10.0.0.3 |

A beats B (different AS, lower BGP Identifier), C beats A (same AS,
lower MED), and B beats C (different AS, lower BGP Identifier). A
selection that walks the candidates once, keeping the better of each
pair, picks C for the order A, B, C but B for A, C, B — and since a
re-advertised path moves to the end of the list, an unchanged
re-advertisement could move the best path, sending an UPDATE to every
peer and changing the FIB with nothing having changed.

zebra-rs always selects **deterministically**: it finds the best path
within each neighboring AS first (MED applies there), then compares
those winners (MED does not apply between them). The answer — B above —
never depends on the order paths arrived in. This is FRR's
`bgp deterministic-med` (on by default since FRR 7.4) and the
elimination order of RFC 4271 §9.1.2.2; zebra-rs has no knob to turn
it off.

`show bgp <prefix>` reports why the best path won in its `Reason:`
line: the comparison that decided it against the runner-up.

## always-compare-med

```
set router bgp bestpath always-compare-med true
```

Compares MED between **any** two paths, whatever their neighboring AS.
With it, all paths are compared on one scale, so the grouping above no
longer matters. Enable it only when every neighboring AS sets MED
consistently — for example, several links into one provider that
announce through different ASes, or a set of peers you have agreed a
MED scheme with. Otherwise it compares unrelated numbers and picks an
arbitrary exit.

## med missing-as-worst

```
set router bgp bestpath med missing-as-worst true
```

Reads a path that carries no MED as having the **highest** possible MED
(4294967295), so it loses the MED comparison instead of winning it. Use
it when a missing MED means "no preference expressed" rather than "most
preferred".

The knobs are independent. Together, a path without MED loses to any
path with one, even from another neighboring AS.

## Configuration

```yaml
router:
  bgp:
    global:
      as: 65001
      router-id: 10.255.0.1
    bestpath:
      always-compare-med: true
      med:
        missing-as-worst: true
```

Both default to `false`; deleting a leaf restores its default:

```
delete router bgp bestpath always-compare-med true
delete router bgp bestpath med missing-as-worst true
```

A change takes effect at once. zebra-rs re-runs best-path selection
for the routes of the default instance in every address family, and
advertises and installs the prefixes whose best path moved; prefixes
the change does not affect are not re-sent. A per-VRF instance applies
a change at each prefix's next best-path run.

Multipath (`afi-safi <af> maximum-paths`) reads MED under the same rule:
two paths with different MEDs are equal-cost only when MED is not
compared between them.

| Path | Default | Meaning |
|------|---------|---------|
| `/router/bgp/bestpath/always-compare-med` | `false` | Compare MED between paths from different neighboring ASes. |
| `/router/bgp/bestpath/med/missing-as-worst` | `false` | Treat a path without MED as the least preferred. |

## FRR and Cisco equivalents

| zebra-rs | FRR | Cisco IOS / IOS-XE |
|----------|-----|--------------------|
| `bestpath always-compare-med true` | `bgp always-compare-med` | `bgp always-compare-med` |
| `bestpath med missing-as-worst true` | `bgp bestpath med missing-as-worst` | `bgp bestpath med missing-as-worst` |
| always deterministic | `bgp deterministic-med` (default on) | `bgp deterministic-med` (default off) |
