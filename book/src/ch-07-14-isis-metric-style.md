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
| `narrow-transition` | TLVs 2, 128 and 130 | both, as `transition` |
| `wide-transition` | TLVs 22 and 135 | both, as `transition` |

`wide` and `narrow` are the two styles. The other three are for
[moving a domain](#moving-a-domain-to-wide-metrics) from one to the
other: `transition` sends both styles, and the two one-way styles send
one and read both.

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
old-style TLV has no room for. A style that sends the old-style TLVs —
`narrow`, `transition` and `narrow-transition` — **advertises such a
metric as 63**, and the configuration is left as it is, so that a style
that sends wide TLVs alone restores it. `show isis interface detail`
shows both:

```
n1> show isis interface detail
...
Interface: n1-n2, State: Up, Active, Circuit Id: 0x02
  Type: p2p, Level: L2, SNPA: 7a:43:48:b6:f7:de, MTU: 1500
  LSP MTU: 1497
  Level-2 Information:
    Metric: 100 (advertised as 63, metric-style narrow), Active neighbors: 1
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
section 5.1). `wide-transition` sends no old-style TLV, and advertises
the metric as configured.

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
reachable when its router is. No other style has the limit: a router
that reads wide metrics too may be reading a path of them.

## What needs wide metrics

The old-style TLVs carry a metric and nothing else. A router on `narrow`
or `narrow-transition` sends no TLV 22 and no TLV 135, so nothing it
sends can say:

- a Prefix-SID or an Adjacency-SID (Segment Routing, MPLS or SRv6
  End.X);
- a link's traffic-engineering attributes — delay, loss, affinity —
  which a [Flexible Algorithm](ch-07-11-isis-flexalgo.md) prunes and
  costs links by, and which a
  [delay or loss measurement](ch-09-00-twamp-stamp.md) fills in (the
  [SRLG](ch-07-02-isis-srlg.md) TLVs are TLVs of their own, and are
  sent under every style);
- what [TI-LFA](ch-12-00-nexthop-protect.md) builds a repair path from;
- the adjacencies [Area Proxy](ch-07-12-isis-area-proxy.md) copies into
  the Proxy LSP;
- the links and prefixes BGP-LS exports, which are read from the wide
  TLVs.

Configuring one of these together with `metric-style narrow` or
`narrow-transition` is accepted, and `show isis summary` says what is
configured and not advertised:

```
n1> show isis summary
LSP MTU: 1492 bytes
Metric style: narrow
  Warning: configured, and not advertised under metric-style narrow: segment-routing mpls, fast-reroute ti-lfa
```

The names in the warning are those of the configuration:

| Name | Configured as |
|---|---|
| `segment-routing mpls`, `segment-routing srv6` | `router isis segment-routing …` |
| `flex-algo` | a `router isis flex-algo` definition |
| `fast-reroute ti-lfa` | `router isis fast-reroute ti-lfa` |
| `area-proxy` | `router isis area-proxy` |
| `interface affinity` | an `affinity` on one interface or more |
| `interface te-metric` | a `te-metric` on one interface or more: a configured delay or loss, or `te-metric measurement enabled` |

The two interface names are for the attributes of a link. With a delay
configured on n1's link to n2, the same warning reads:

```
n1> show isis summary
LSP MTU: 1492 bytes
Metric style: narrow
  Warning: configured, and not advertised under metric-style narrow: segment-routing mpls, fast-reroute ti-lfa, interface te-metric
```

A measurement that is enabled goes on measuring, and under these two
styles its result is advertised nowhere, which is why it is named. One
case is left out: with the IPv6 topology of
[multi-topology](ch-07-00-isis.md), a link IPv6 is enabled on has an
entry in TLV 222 under every style, and its affinity, delay and loss are
in that entry. Such a link is not counted, and the name goes when no
other link is.

Use `transition` on a router that needs them while routers on `narrow`
remain in the domain: it sends the wide TLVs, sub-TLVs included, next to
the old-style ones. A Flexible Algorithm's topology is built from TLV 22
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

Going from `narrow` straight to `wide` on one router cuts it off from
every router still on `narrow`. The three transition styles are what let
a domain move without a moment in which two routers cannot read each
other. There are two ways, of two passes and of three.

### Sending both styles

The order is that of RFC 3787 section 5.1:

1. Every router is on `narrow`.
2. Set each router to `transition`, one at a time. A router in
   transition sends both styles and reads both, so it reaches the
   routers already moved and those not yet moved.
3. When every router is in transition, set each to `wide`, one at a
   time. A wide router reads the wide TLVs the routers still in
   transition send, and they read its.
4. With every router on `wide`, raise the metrics that 63 was too small
   for.

Between the two passes every router says each neighbour and each IPv4
prefix twice, and its LSPs are that much larger (see
[LSP MTU and Fragmentation](ch-07-05-isis-lsp-mtu.md#metric-style-and-lsp-size)).

### Sending one style at a time

`narrow-transition` and `wide-transition` send one style and read both,
so no router ever says anything twice:

1. Every router is on `narrow`.
2. Set each router to `narrow-transition`. Nothing changes on the wire:
   each router sends what it sent, and now reads wide metrics too.
3. When every router reads both, set each to `wide-transition`, one at
   a time. It sends wide metrics, which the others already read, and
   still reads their narrow ones. Its metrics above 63 are advertised
   as configured from this point.
4. When every router sends wide metrics, set each to `wide`.

Part of the way through step 3 the database has routers in each style
and none in both. Here `m3`, the Designated IS of a LAN, has been moved
and `m1` and `m2` have not:

```
m1> show isis database detail
...
m2.00-00                         107  0x00000003  0x909f      1189  0/0/0
  Area address: 49.0096
  Protocol Supported: IPv4
  LSP Buffer Size: 1492
  Hostname: m2
  IS Reachability:
   Neighbor ID: 0000.0000.0003.02, Metric: 10
   Neighbor ID: 0000.0000.0001.00, Metric: 10
  IP Internal Reachability: 10.0.96.2/32 (Metric: 10)
  IP Internal Reachability: 192.168.97.0/24 (Metric: 10)
  IP Internal Reachability: 192.168.96.0/30 (Metric: 10)

m3.00-00                          76  0x00000004  0xf268      1195  0/0/0
  Area address: 49.0096
  Protocol Supported: IPv4
  LSP Buffer Size: 1492
  Hostname: m3
  Extended IS Reachability:
   Neighbor ID: 0000.0000.0003.02, Metric: 10
  Extended IP Reachability: 10.0.96.3/32 (Metric: 10)
  Extended IP Reachability: 192.168.97.0/24 (Metric: 10)

m3.02-00                          51  0x00000002  0x8a3a      1195  0/0/0
  Extended IS Reachability:
   Neighbor ID: 0000.0000.0003.00, Metric: 0
   Neighbor ID: 0000.0000.0002.00, Metric: 0
```

A one-way style is of use only in a domain every router of which reads
both styles. A router on `wide-transition` next to one on plain `narrow`
reads it and is not read by it; `transition` on either is what joins
those two.

### Two metrics for one link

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

Nothing is routed to a router named there, its IPv6 prefixes included.
They are read under every style, but a path to the router needs a link
that [both ends report](ch-07-00-isis.md#links-used-when-both-ends-report-them),
and its end of every link is in the style that is not read.

The cure is `transition` on one of the two routers.

## Other implementations

`wide`, `narrow` and `transition` are the values of FRRouting's
`metric-style`. The five are those of Cisco IOS, whose `metric-style
narrow transition` and `metric-style wide transition` are
`narrow-transition` and `wide-transition` here. Junos sends both styles
unless `wide-metrics-only` is configured, which is what `transition`
does.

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

## Related

- [Route Redistribution](ch-07-06-isis-redistribution.md) — the
  external metric type, and the IP External Reachability TLV (130) a
  redistributed prefix is in under the narrow styles.
- [LSP MTU and Fragmentation](ch-07-05-isis-lsp-mtu.md#metric-style-and-lsp-size)
  — what each style costs in LSP space.
- [Flexible Algorithm](ch-07-11-isis-flexalgo.md),
  [Area Proxy](ch-07-12-isis-area-proxy.md) and
  [Fast Failover (TI-LFA)](ch-12-00-nexthop-protect.md) — each needs a
  style that sends wide metrics.
- [PE-CE routing with a per-VRF IGP](ch-02-36-bgp-l3vpn-pe-ce.md) — the
  per-VRF instance a customer on narrow metrics is attached to.
