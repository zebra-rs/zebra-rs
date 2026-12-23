# Route Redistribution

Redistribution injects routes that IS-IS did not learn itself —
connected interfaces, static routes, BGP, OSPF, or a DHCP lease — into
the IS-IS link-state database as **external reachability**, so the rest
of the area can reach a prefix that lives outside the IS-IS domain. The
originating router advertises each redistributed prefix as an Extended
IP Reachability entry in its own LSP; every other router runs SPF
against it and installs it like any other IS-IS route.

A typical use is an edge router that has a static route to a host (or a
stub network) which itself runs no IS-IS. Redistributing that static
route makes the host's prefix reachable from every router in the area
without extending IS-IS onto the edge link.

## Configuration

Redistribution is configured **per address family**, under the
`afi-safi` list of `router isis`. Each `redistribute` block is a
presence container holding one presence container per source:

```text
router isis {
  afi-safi ipv4 {
    redistribute {
      static {
        level level-1;
      }
    }
  }
}
```

The five sources are:

| Source      | Redistributes                                  |
|---          |---                                             |
| `connected` | Directly-connected interface prefixes          |
| `static`    | Static routes (`router static`)                |
| `bgp`       | BGP-learned routes                             |
| `ospf`      | OSPF-learned routes (with an optional match)   |
| `dhcp`      | [Routes of a DHCP lease](#dhcp-routes-redistribute-dhcp) |

The instance of a VRF (`router isis vrf <name>`) has the same sources, and
takes the routes of the VRF's table.

Enabling a source subscribes IS-IS to the matching route type in the
central RIB; routes the RIB delivers are stored and folded into the
self-originated LSP at the next re-origination. Removing the presence
container unsubscribes and re-originates the LSP without those
prefixes, withdrawing them from the area.

## The `level` default — read this first

Each source takes a `level` that selects which level's LSP carries the
redistributed prefix:

```text
level {level-1 | level-2 | level-1-2}
```

The default is **`level-2`**, matching IOS-XR. This is the most common
operational surprise: in a **Level-1-only** network, leaving `level`
at its default means the prefix is originated into the (non-existent)
Level-2 LSP and **never propagates**. An L1-only deployment must set
`level level-1` explicitly:

```text
router isis {
  is-type level-1;
  afi-safi ipv4 {
    redistribute {
      static { level level-1; }
    }
  }
}
```

`level-1-2` originates the prefix into both levels.

## Metric and metric-type

```text
metric <0..16777215>;
metric-type {internal | external | rib-metric-as-internal | rib-metric-as-external};
```

`metric-type` (default `internal`) selects where the advertised metric
comes from and, for IPv6, whether the external bit is set:

- `internal` / `external` — advertise the static `metric` value if one
  is configured, otherwise fall back to the source route's RIB cost.
- `rib-metric-as-internal` / `rib-metric-as-external` — always lift the
  source route's RIB cost into the IS-IS metric, ignoring any `metric`
  override.

The `external` and `rib-metric-as-external` variants set the **X (up/
down/external) bit** on the IPv6 reachability TLV (RFC 5308 §2) so a
receiver can tell the prefix originated outside IS-IS. The IPv4
Extended IP Reachability TLV (135) has no equivalent I/E bit, so for
IPv4 `metric-type` only chooses the metric source — the prefix is
carried the same way either way.

A router whose [`metric-style`](ch-07-14-isis-metric-style.md) sends the
old-style TLVs (`narrow`, `transition`, `narrow-transition`) lists the
redistributed IPv4 prefixes in the old-style IP External Reachability
TLV (130), which does have the bit: there the `external`
variants set I/E, and a router that reads narrow metrics prefers a route
with an internal metric to one with an external metric whatever the two
cost. The metric of that TLV is six bits, so one above 63 is advertised
as 63.

## Filtering with a policy

`policy <name>` runs each route of the source through a
[policy](ch-05-00-policy.md) before it is advertised. This one lets
`10.71.0.0/16` and what is in it out, with metric 55, and nothing else:

```yaml
prefix-set:
- name: OUT
  prefixes:
  - prefix: 10.71.0.0/16
policy:
- name: ISIS-OUT
  entry:
  - number: 10
    action: permit
    match:
      prefix-set: OUT
    set:
      med:
        set: 55
router:
  isis:
    afi-safi:
    - name: ipv4
      redistribute:
        static:
          policy: ISIS-OUT
```

- A route no entry matches is denied, and so is every route when no policy
  has the name.
- `set med` replaces the metric, whatever `metric` and `metric-type` made
  it. `set tag` is seen by a later `match tag` of the same policy. No other
  `set` clause has an effect.
- `call` runs another policy: a route that one denies is denied.
- An entry with a match clause about a BGP attribute (community, AS path,
  MED, ...) matches no route. The clause for a redistributed route is
  `prefix-set`.
- Each source of each address family has a policy of its own.
- A change of the policy or of a prefix-set it names takes effect at once.

Releases up to v26.12.4 accept `policy` here and ignore it: every route of
the source is advertised.

## DHCP routes (`redistribute dhcp`)

`dhcp` is every route shown as `D` in `show ip route` and `show ipv6
route`: those of [zebra-rs's own client](ch-00-10-dhcp-client.md), and
those another program's client installed (`proto dhcp`). They are the
default route and the classless static routes of a lease, and a delegated
prefix, whole and once. They are withdrawn when the lease ends.

A leased default route is one of them. To keep it in, deny it in a
`policy`:

```yaml
prefix-set:
- name: DEFAULT
  prefixes:
  - prefix: 0.0.0.0/0
    le: 0
policy:
- name: DHCP-OUT
  entry:
  - number: 10
    action: deny
    match:
      prefix-set: DEFAULT
  - number: 20
    action: permit
router:
  isis:
    afi-safi:
    - name: ipv4
      redistribute:
        dhcp:
          policy: DHCP-OUT
```

`le: 0` limits the entry to the default route itself. Without it the entry
matches every longer prefix too, which is every route.

**Two routers with a leased default each.** Only a selected route is
redistributed, and a lease's routes have distance 210, above IS-IS's 115.
When both routers redistribute their default, each prefers the one the
other advertises, and withdraws its own. A router that joins later finds
the other's and keeps to it, so one uplink carries everything. Two that
come up together do this in step: both change over and both change back,
every five seconds or so, and between the changes each sends to the other.
It ends when one happens to be first, which can take a minute.

For both to use their own uplink, and for none of this to happen, set the
lease's `default-route-distance` below 115 on each:

```yaml
interface:
- if-name: wan0
  ipv4:
    address:
    - dhcp
    dhcp-options:
      default-route-distance: 100
```

## Filtering OSPF by route subtype

The `ospf` source accepts a `match` filter that narrows which OSPF
route subtypes are pulled in:

```text
router isis {
  afi-safi ipv4 {
    redistribute {
      ospf {
        level level-1;
        match { type external; }
      }
    }
  }
}
```

`type` may list any of `internal` (intra-area + inter-area),
`external` (Type-5 LSA external 1/2), and `nssa-external` (Type-7 NSSA
external 1/2). An empty match (the default) pulls in every OSPF route.

## Wire encoding

Redistributed prefixes ride the same reachability TLVs as IS-IS's own
interface and `network` prefixes:

| Family       | TLV  | Notes                                       |
|---           |---   |---                                          |
| IPv4         | 135  | Extended IP Reachability (RFC 5305), when the [metric style](ch-07-14-isis-metric-style.md) sends wide metrics (the default) |
| IPv4         | 130  | IP External Reachability (RFC 1195), when the metric style sends narrow metrics; I/E bit per type, metric at most 63 |
| IPv6         | 236  | IPv6 Reachability (RFC 5308); X-bit per type |
| IPv6 (MT 2)  | 237  | MT IPv6 Reachability when multi-topology is on |

A router on `metric-style transition` sends both IPv4 rows. The
router's own interface and `network` prefixes are in TLV 135 and, in the
narrow styles, in the IP Internal Reachability TLV (128).

In TLV 135 external prefixes share the TLV with internal ones, so a
receiver does not, for IPv4, distinguish a redistributed prefix from a
native IS-IS one purely from the wire — both resolve through normal
SPF. Distinguishing the source is what the IPv6 X-bit provides, and in
the narrow styles the separate TLV 130 with its I/E bit.

## Worked example

A border router `r1` holds a static route to an edge host's loopback
`10.1.1.1/32` over a link that is *not* an IS-IS interface, and
redistributes it into a Level-1 area:

```text
router static {
  ipv4 {
    route 10.1.1.1/32 {
      nexthop 10.1.0.2;
    }
  }
}
router isis {
  net 49.0001.0000.0000.0001.00;
  is-type level-1;
  afi-safi ipv4 {
    redistribute {
      static { level level-1; }
    }
  }
}
```

Every other router in area 49.0001 then learns `10.1.1.1/32` as an
external reachability and installs it. Withdrawing the `redistribute
static` block (leaving the static route in place) re-originates r1's
LSP without the prefix, and the area drops the route within one SPF
cycle — r1 still reaches the host locally through its static route.

## Verification

The redistributed prefix appears in the per-level IS-IS routing table
and, once installed, in the central RIB:

```text
zebra# show isis route
...
L1 10.1.1.1/32 [metric 20]
  ...

zebra# show ip route
...
i L1 10.1.1.1/32 [115/20] via ...
```

On the originating router the prefix is reachable through the
underlying static (or connected/BGP/OSPF) route, so it will not appear
in that router's *IS-IS* route table — only on the routers that learned
it from the LSP.

To confirm a prefix was actually placed into (or removed from) the
**originating** router's self-LSP, look at its own LSP body, which
`show isis database detail` prints TLV-by-TLV. The redistributed prefix
shows up as an Extended IP Reachability entry under r1's LSP (the one
flagged `*`) — or as an `IP External Reachability` one when r1 sends
narrow metrics:

```text
zebra# show isis database detail
...
r1.00-00  *  ...
  ...
  Extended IP Reachability: 10.1.1.1/32 (Metric: 0)
```

This is the authoritative check for redistribution and withdrawal: `no
redistribute` must make that line disappear from the originator's own
LSP, not merely from some downstream router's route table.

This behaviour is exercised end-to-end by the `isis_redist` BDD feature
(`bdd/tests/features/isis-redist.feature`), which redistributes a
static route into a five-router Level-1 area, confirms it lands in r1's
self-originated LSP and that every router installs it, fails it over
onto a backup path, and verifies `no redistribute` clears the prefix
from r1's own LSP (and therefore from the whole area).
