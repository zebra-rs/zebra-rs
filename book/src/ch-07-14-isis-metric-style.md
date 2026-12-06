# Metric Style (Narrow and Wide Metrics)

IS-IS has two ways of saying what a router is connected to and what it
costs to get there.

The original one, of ISO 10589 and RFC 1195, has a **six-bit metric**: a
link or a prefix costs 0 to 63, and a path no more than 1023. A router
lists its neighbours in the IS Reachability TLV (2) and its IPv4 prefixes
in the IP Internal Reachability (128) and IP External Reachability (130)
TLVs. These are the *narrow* metrics, or the old style.

RFC 5305 replaced the three with the Extended IS Reachability TLV (22)
and the Extended IP Reachability TLV (135), whose metrics are 24 and 32
bits wide and which carry sub-TLVs: everything traffic engineering and
Segment Routing say about a link or a prefix is a sub-TLV of one of the
two. These are the *wide* metrics.

zebra-rs uses wide metrics unless told otherwise. `metric-style` is for
a domain that still has routers on narrow metrics in it, and for moving
such a domain to wide ones.

## Configuration

`metric-style` is one leaf under `router isis`, for the whole instance
and both levels:

```
set router isis metric-style narrow
```

```yaml
router:
  isis:
    net: 49.0001.0000.0000.0001.00
    metric-style: narrow
```

| Value | Sends | Computes routes from |
|-------|-------|----------------------|
| `wide` (the default) | TLVs 22 and 135 | TLVs 22 and 135 |
| `narrow` | TLVs 2, 128 and 130 | TLVs 2, 128 and 130 |
| `transition` | both | both, at the lower metric where they differ |

A router reads only what its style says. A router on `wide` and one on
`narrow` hold each other's LSPs and form an adjacency, and neither has a
route through the other: the neighbours and prefixes each lists are in
TLVs the other does not read. `show isis summary` names such routers
(see [below](#a-domain-in-two-styles)).

Deleting the leaf returns the router to `wide`. A change takes effect
at once: the router originates its LSPs again in the TLVs of the new
style — its own, and the pseudonode LSP of every LAN it is the
Designated IS of — reads the LSPs it already holds under the new style,
and runs SPF.

### Per-VRF instances

Each IS-IS instance has its own style. A per-VRF instance takes the
same leaf, and is on `wide` without it whatever the default instance is
on:

```
set router isis vrf vrf-a metric-style narrow
```

```yaml
router:
  isis:
    net: 49.0094.0000.0000.0001.00
    vrf:
    - name: vrf-a
      net: 49.0094.0000.0000.0011.00
      metric-style: narrow
```

This is what a provider edge sets on the VRF of a customer router that
still runs narrow metrics: its core instance and its other VRFs stay on
wide. `show isis vrf <name> summary` has the instance's style and its
warnings:

```
v1> show isis vrf vrf-a summary
LSP MTU: 1492 bytes
Metric style: narrow
v1> show isis summary
LSP MTU: 1492 bytes
Metric style: wide
```

`show isis vrf <name>` has no `detail` forms. What a per-VRF instance
advertises for an interface whose metric is above 63 is read in a
neighbour's `show isis database detail`.

## What goes in the old-style TLVs

- **Neighbours** go in TLV 2, each with the interface's `metric`. A
  pseudonode LSP lists the LAN's members there, at metric 0.
- **The router's own prefixes** — those of its IS-IS interfaces and its
  `network` statements — go in TLV 128.
- **Redistributed prefixes** go in TLV 130, which is the one with room
  for the metric type: with
  [`metric-type external`](ch-07-06-isis-redistribution.md#metric-and-metric-type)
  or `rib-metric-as-external` the entry's I/E bit is set.

A TLV holds 23 neighbours or 21 prefixes; a router with more sends as
many TLVs as it takes.

### A metric above 63

The interface `metric` and the redistribution `metric` accept values an
old-style TLV has no room for. Under `narrow` and `transition` such a
metric is **advertised as 63**, and the configuration is left as it is,
so that going back to `wide` restores it. `show isis interface detail`
shows both:

```
n1> show isis interface detail
...
Interface: n1-n2, State: Up, Active, Circuit Id: 0x02
  Type: p2p, Level: L2, SNPA: ba:f6:15:1f:b8:6b, MTU: 1500
  LSP MTU: 1497
  Level-2 Information:
    Metric: 100 (advertised as 63, metric-style narrow), Active neighbors: 0
```

and the neighbours compute with 63:

```
n1> show isis database detail
...
n1.00-00                  *      123  0x00000002  0x6bc7      1199  0/0/0
  Area address: 49.0090
  Protocol Supported: IPv4 IPv6
  LSP Buffer Size: 1492
  Hostname: n1
  IS Reachability:
   Neighbor ID: 0000.0000.0002.00, Metric: 63
  IP Internal Reachability: 10.0.90.1/32 (Metric: 10)
  IP Internal Reachability: 192.168.90.0/30 (Metric: 63)
  IPv6 Reachability: 2001:db8:90::1/128 (Metric: 10)
  IPv6 Reachability: 2001:db8:90:a::/64 (Metric: 63)
```

Under `transition` the wide TLVs carry 63 too. A router that reads wide
metrics and one that reads narrow ones must find the same cost on a
link, or each computes its routes on a different topology (RFC 3787
section 5.1).

### External metrics

A prefix in TLV 130 with the I/E bit set has an *external* metric, which
does not compare with an internal one. zebra-rs reads it as RFC 3787
section 5 does, as a metric of 64 plus the six bits, and ranks the route
as RFC 5302 section 3.2 does: **a route with an internal metric is
preferred to one with an external metric, whatever the two cost.**
Between two external routes the lower total wins.

`show isis route` marks such a prefix `IP external`. Here `n3`, 73 away,
redistributes 203.0.113.0/24 at metric 20 with `metric-type external`:
the route costs 73 + 64 + 20.

```
n1> show isis route
Area 49.0090:

IS-IS paths to level-2 routers that speak IP
 Vertex                 Type          Metric  Next-Hop  Interface  Parent
 -------------------------------------------------------------------------
 n1
 10.0.90.1/32           IP internal   0                            n1
 192.168.90.0/30        IP internal   0                            n1
 n2                     IS            63      n2        n1-n2      n1
 n2                     pseudo_IS     73      n2        n1-n2      n2
 n3                     IS            73      n2        n1-n2      n2
 10.0.90.2/32           IP internal   73      n2        n1-n2      n2
 192.168.90.0/30        IP internal   73      n2        n1-n2      n2
 192.168.91.0/24        IP internal   73      n2        n1-n2      n2
 10.0.90.3/32           IP internal   83      n2        n1-n2      n3
 192.168.91.0/24        IP internal   83      n2        n1-n2      n3
 203.0.113.0/24         IP external   157     n2        n1-n2      n3
```

An entry of TLV 128 with the I/E bit set is ignored (RFC 5302 section
3.3), and so is an entry whose mask is not a prefix length. The up/down
bit of RFC 5302 is shown by `show isis database detail` and has no
effect on the route.

### MaxPathMetric

A router on `narrow` takes a destination further than **1023** for
unreachable (ISO 10589 MaxPathMetric). With links of at most 63, sixteen
hops at full metric are within it and the seventeenth is not. The limit
is on the path to a router and, for an IPv4 prefix, on that path plus
the prefix's own metric; an IPv6 prefix keeps its 32-bit metric and is
reachable when its router is. `transition` and `wide` have no such
limit.

## What needs wide metrics

The old-style TLVs carry a metric and nothing else. A router on `narrow`
sends no TLV 22 and no TLV 135, so nothing it sends can say:

- a Prefix-SID or an Adjacency-SID (Segment Routing, MPLS or SRv6
  End.X);
- a link's traffic-engineering attributes — delay, loss, affinity, SRLG
  — which a [Flexible Algorithm](ch-07-11-isis-flexalgo.md) prunes and
  costs links by;
- what TI-LFA builds a repair path from;
- the adjacencies [Area Proxy](ch-07-12-isis-area-proxy.md) copies into
  the Proxy LSP;
- the links and prefixes BGP-LS exports, which are read from the wide
  TLVs.

Configuring one of these together with `metric-style narrow` is
accepted, and `show isis summary` says what is configured and not
advertised:

```
n1> show isis summary
LSP MTU: 1492 bytes
Metric style: narrow
  Warning: configured, and not advertised under metric-style narrow: segment-routing mpls, fast-reroute ti-lfa
```

Use `transition` on a router that needs them while narrow routers remain
in the domain: it sends the wide TLVs, sub-TLVs included, next to the
old-style ones. A Flexible Algorithm's topology is built from TLV 22
alone under every style.

**IPv6** is not affected. IPv6 reachability (TLV 236) and the
[multi-topology](ch-07-00-isis.md) TLVs (222, 237) have no old-style
form, and are sent and used under every style. Without multi-topology,
IPv6 routes follow the same shortest-path tree as IPv4, which under
`narrow` is the one computed from TLV 2, and the IPv6 prefix of an
interface whose metric is above 63 is advertised at 63, as the IPv4 one
is. With multi-topology, the IPv6 topology has its own TLVs and its own
metrics, wide ones under every style.

## Moving a domain to wide metrics

`transition` is what lets a domain move from one style to the other
without a moment in which two routers cannot read each other. The order
is that of RFC 3787 section 5.1:

1. Every router is on `narrow`.
2. Set each router to `transition`, one at a time. A router in
   transition sends both styles and reads both, so it reaches the
   routers already moved and those not yet moved.
3. When every router is in transition, set each to `wide`, one at a
   time. A wide router reads the wide TLVs the routers still in
   transition send, and they read its.
4. With every router on `wide`, raise the metrics that 63 was too small
   for.

Going from `narrow` straight to `wide` on one router cuts it off from
every router still on `narrow`.

Where a router lists a neighbour or a prefix in both styles at two
different metrics — another vendor's router may send 63 in the old-style
TLV and the configured value in the wide one — a zebra-rs router in
transition uses the **lower** of the two (RFC 3787 section 5.2). Between
several parallel links to one neighbour, the cheapest link in one style
is taken for the cheapest in the other.

### A domain in two styles

`show isis summary` names the routers whose LSPs this router holds and
whose neighbours and IPv4 prefixes it does not use, because they are
only in the style it does not read:

```
t1> show isis summary
LSP MTU: 1492 bytes
Metric style: narrow
  Warning: L2 routers whose neighbours and IPv4 prefixes are not used (they advertise wide metrics only): t3
```

The cure is `transition` on one of the two routers.

## Other implementations

The three values are those of FRRouting's `metric-style`. Cisco IOS has
`metric-style narrow`, `wide` and `transition`, and its `narrow
transition` and `wide transition`, which send one style and accept both,
have no counterpart here yet. Junos sends both styles unless
`wide-metrics-only` is configured, which is what `transition` does.

## Show commands

- [`show isis summary`](ch-07-13-isis-show.md#show-isis-summary) — the
  metric style and its two warnings.
- [`show isis interface detail`](ch-07-13-isis-show.md#show-isis-interface-detail)
  — the configured metric and, when it differs, the advertised one.
- [`show isis database detail`](ch-07-13-isis-show.md#show-isis-database-detail)
  — the old-style TLVs, decoded.
- [`show isis route`](ch-07-13-isis-show.md#show-isis-route-detail) — the
  SPF tree, whose `Type` column follows the metric style and marks a
  prefix with an external metric.
