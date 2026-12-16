# IS-IS — Intermediate System to Intermediate System

IS-IS (ISO 10589, RFC 1195) is a link-state interior gateway protocol
operating directly over the data link layer (no IP transport). It
flood-distributes Link State PDUs (LSPs) describing each router's
local adjacencies and reachability, and each router independently
runs Dijkstra over the resulting database to compute paths.

zebra-rs implements IS-IS with the dual-level area model (L1 intra-
area, L2 inter-area, L1L2 routers participating in both), wire-format
parity with reference IOS-XR / FRR implementations, the wide metrics of
RFC 5305 and the narrow metrics of ISO 10589 and RFC 1195 with the
transition styles between the two (RFC 3787), multi-topology
extensions for IPv6 (RFC 5120, MT 2), Segment Routing extensions for
MPLS and SRv6, and post-convergence Topology-Independent LFA repair
paths (TI-LFA, RFC 9855).

This section documents operational tuning surfaces. See `router isis`
under `/router/isis` in the YANG schema for the full configuration
tree. Every `show isis` command is listed in
[IS-IS Show Commands](ch-07-13-isis-show.md).

## Identity: NET and TE Router ID

IS-IS does not use an IPv4 router-id for its own identity — the
configured NET (Network Entity Title) supplies the system-id that
names the router in the link-state database:

```
set router isis net 49.0000.0000.0000.0001.00
```

The IPv4-shaped identity IS-IS *does* advertise is the stable
Traffic Engineering Router ID, carried in TLV 134 and in the Router
Capability TLV (both emitted when segment routing is enabled):

```
set router isis te-router-id 1.1.1.1
```

When `te-router-id` is not configured, the RIB-distributed router-id
(the system-wide selection, or the configured `system router-id`)
is advertised instead. Setting or deleting `te-router-id`
re-originates the self LSP immediately, so the change propagates
without waiting for the refresh timer. A per-VRF instance accepts
`set router isis vrf <name> te-router-id`, which is stored and goes
on the wire once per-VRF segment routing is available. See
[Selection of the Router-ID](ch-00-01-router-id.md) for the
system-wide selection and precedence model.

## Metrics: wide by default, narrow on request

Each IS-IS interface has a `metric`, 10 unless configured:

```
set router isis interface eth0 metric 100
```

How a metric is put on the wire is the instance's `metric-style`.
Unless told otherwise zebra-rs sends and reads the **wide** metrics of
RFC 5305 — the Extended IS Reachability TLV (22) and the Extended IP
Reachability TLV (135) — which is what Segment Routing, Flexible
Algorithm, TI-LFA and traffic engineering are carried in. A domain that
still has routers on the original six-bit **narrow** metrics — TLVs 2,
128 and 130 — is joined with one leaf:

```
set router isis metric-style narrow
```

| `metric-style` | Sends | Computes routes from |
|---|---|---|
| `wide` (the default) | wide | wide |
| `narrow` | narrow | narrow |
| `transition` | both | both |
| `narrow-transition` | narrow | both |
| `wide-transition` | wide | both |

The last three are for moving a domain from narrow to wide metrics one
router at a time. A per-VRF instance has a style of its own (`set router
isis vrf <name> metric-style ...`). A narrow metric is at most 63, so a
larger one is advertised as 63 by a style that sends narrow metrics.
[Metric Style](ch-07-14-isis-metric-style.md) has what each style sends
and reads, what stops working without wide metrics, and the order in
which to move a domain.

## Links: used when both ends report them

A router lists a neighbour in its LSP for as long as its own end of the
adjacency is up. That is one end's word. The shortest-path computation
uses a link from one router to another only when the second router's
LSP lists the first as well: the two-way connectivity check. A link
only one end reports is left out, in both directions.

The two ends disagree whenever one has given the adjacency up and the
other has not yet. Each end holds the other for the time the other's
Hellos ask for (`hello interval` × `hello multiplier`, see
[Timer Configuration](ch-07-01-isis-timers.md)), so when a link stops
carrying frames without going down, the end that was asked for the
shorter time gives up first. Here `w1` asks for 300 seconds, `w2` for
the default 30, and the link between them has carried nothing for
fifty seconds:

```
w2> show isis neighbor
System Id           Interface   L  State         Holdtime SNPA
w1                  w2-w1       2  Up            249      9230.3806.994b
w3                  w2-w3       2  Up            27       8263.3390.75db
```

`w2` has `w1` Up for another four minutes, and lists it. `w1` lists
`w2` no more:

```
w3> show isis database detail
...
w1.00-00                          86  0x00000002  0x3d67      1178  0/0/0
  Area address: 49.0093
  Protocol Supported: IPv4
  LSP Buffer Size: 1492
  Hostname: w1
  Extended IS Reachability:
   Neighbor ID: 0000.0000.0003.00, Metric: 100
  Extended IP Reachability: 10.0.93.1/32 (Metric: 10)
  Extended IP Reachability: 192.168.93.0/30 (Metric: 15)
  Extended IP Reachability: 192.168.93.8/30 (Metric: 100)

w2.00-00                          99  0x00000001  0xb376      1139  0/0/0
  Area address: 49.0093
  Protocol Supported: IPv4
  LSP Buffer Size: 1492
  Hostname: w2
  Extended IS Reachability:
   Neighbor ID: 0000.0000.0001.00, Metric: 15
  Extended IS Reachability:
   Neighbor ID: 0000.0000.0003.00, Metric: 10
  Extended IP Reachability: 10.0.93.2/32 (Metric: 10)
  Extended IP Reachability: 192.168.93.0/30 (Metric: 15)
  Extended IP Reachability: 192.168.93.4/30 (Metric: 10)
```

`w3` has a link of its own to `w1`, at metric 100. Through `w2` the path
to `w1` would cost 35, and before the link died it was the route. Now it
ends in a link `w1` does not report, and is not taken:

```
w3> show ip route
...
L2 *> 10.0.93.1/32 [115/110] via 192.168.93.9, w3-w1, 00:00:19
```

When a route is missing, or takes a longer way than the metrics say,
this is the place to look: find the two routers' LSPs in `show isis
database detail` and see whether each lists the other.

The check is made in each topology a router computes:

- **A LAN.** A router lists the LAN's pseudonode, and the pseudonode's
  LSP, which the Designated IS originates, lists the router. Both are
  wanted.
- **Metric styles.** A neighbour listed in a style this router does not
  read is not listed. A router on `wide` and one on `narrow` next to
  each other have no link between them in either one's topology (see
  [A domain in two styles](ch-07-14-isis-metric-style.md#a-domain-in-two-styles)).
- **Multi-topology.** A link is in the IPv6 topology when both ends list
  it there, in TLV 222 (RFC 5120 section 6). The pseudonode of a LAN
  lists its members once, for every topology, so a member is on the LAN
  in the IPv6 topology when it lists the pseudonode there.
- **Flexible Algorithm.** An algorithm makes no check of its own and
  takes the result of this one (RFC 9350 section 13): a link both ends
  report is two-way for every algorithm, also where the algorithm's
  constraints take one direction of it out.

A route over a new adjacency appears once the neighbour's LSP that lists
this router has arrived, which the database exchange that follows the
adjacency coming up brings within seconds.

Releases up to v26.12.2 did not make the check: a path crossed a link
for as long as the router at its near end listed the one at the far end.

This router's own links are its adjacencies as they are. A link its LSP
lists is used while the adjacency the LSP was built from is up, as
ISO 10589's computation starts from the adjacency database. An
adjacency that is lost leaves at once, though the LSP that no longer
lists it is built `lsp-gen-interval` later (see
[Timer Configuration](ch-07-01-isis-timers.md)): the routes through a
neighbour lost on a point-to-point link move to another way when the
computation runs. Releases up to v26.12.3 read the router's own links
from its LSP alone, and the routes behind a lost adjacency were gone
until the LSP was rebuilt: 50 ms to 200 ms with the defaults, up to
five seconds in a burst.

BDD coverage: `isis_two_way_check` — three routers in a triangle; the
cheap link dies silently, and one end holds it ten times as long as the
other. `isis_spf_lost_adjacency` — a router whose LSP is built ten
seconds after a change loses its adjacency on the cheaper of two ways,
and its route takes the other within three seconds.

## Interfaces: where IS-IS runs

IS-IS runs on an interface while an address family is enabled on it:

```
set router isis interface d1-d2 ipv4 enabled true
```

and on no other. The daemon knows every interface of the system; it
sends IS-IS PDUs on the ones named this way, and reads them there.

Deleting the last address family takes IS-IS off the interface, and the
adjacencies on it end with the change. `d1` has two neighbours:

```
d1> show isis neighbor
System Id           Interface   L  State         Holdtime SNPA
d2                  d1-d2       2  Up            29       369f.9ea6.e7e1
d3                  d1-d3       2  Up            29       a21c.9fcc.f116
```

```
delete router isis interface d1-d2 ipv4 enabled
```

```
d1> show isis neighbor
System Id           Interface   L  State         Holdtime SNPA
d3                  d1-d3       2  Up            27       a21c.9fcc.f116
```

The LSP `d1` originates next does not list `d2`, and its routes no
longer cross the interface. From then on `d1` sends nothing there: no
Hello, no LSP, no sequence-number PDU.

IS-IS has no PDU that says an adjacency is over, so the far end is not
told. It holds the adjacency for as long as the last Hello it received
asked for, 30 seconds with the default timers. `d1` had asked for 300
(`hello multiplier 100`, see
[Timer Configuration](ch-07-01-isis-timers.md)):

```
d2> show isis neighbor
System Id           Interface   L  State         Holdtime SNPA
d1                  d2-d1       2  Up            297      bad3.e2c9.5fce
```

Nothing is routed over an adjacency held this way: `d1` does not list
`d2` any more, and a link is
[used only when both ends report it](#links-used-when-both-ends-report-them).

With [BFD](ch-07-03-isis-bfd.md) on the interface the far end knows
within the detection time. The session IS-IS asked for is released with
the adjacency, the far end's session fails, and its adjacency goes with
it. IS-IS is taken off the interface to `d3`, which has BFD:

```
delete router isis interface d1-d3 ipv4 enabled
```

```
d1> show bfd peers
BFD Peers:
    No BFD sessions

d3> show isis neighbor
System Id           Interface   L  State         Holdtime SNPA
```

`d3` keeps its own session and goes on probing, as after any BFD
failure, for the hold time `d1` last advertised; with no Hello from
`d1` in that time it releases the session too (see
[Hold-down while BFD is Down](ch-07-03-isis-bfd.md#hold-down-while-bfd-is-down)).
When the address family is enabled on `d1` again the adjacency comes
back as on a new interface, and on `d3` once the session is up if it
still holds one.

Making an interface [passive](ch-07-07-isis-passive.md) ends its
adjacencies and releases their sessions in the same way; the
interface's prefixes stay advertised. Deleting the whole `interface`
entry takes IS-IS off the interface like deleting its last address
family.

Releases up to v26.12.2 stopped the Hellos and nothing else. The
neighbours stayed Up until their hold timers ran out, in the LSP and in
the routes for as long, and when a timer ran out Hellos started again on
the interface, one every Hello interval. A change of an interface's
hardware address started them on any interface, one in no IS-IS
configuration included.

A point-to-point circuit has no Designated IS, and no election is run
on one. The same releases ran one there when the interface's hardware
address changed: the router found its one neighbour up, elected itself,
and listed a pseudonode in place of the neighbour, which is a link the
neighbour does not report and so one that
[no router uses](#links-used-when-both-ends-report-them).

BDD coverage: `isis_interface_disable` — the address of a live
point-to-point interface is changed; IS-IS is taken off a plain link
and a link with BFD, put back, and the whole entry deleted; what is
sent on an interface it left, and on one it was never on, is read from
a capture.

## Levels: which a circuit runs

A router runs level 1, level 2, or both, which is the default:

```
set router isis is-type level-1-2
```

On a router that runs both, `circuit-type` says which of the two a
circuit runs, both unless configured:

```
set router isis interface i1 circuit-type level-2-only
```

A router that runs one level runs it on every circuit, whatever the
circuit's `circuit-type`.

`r1` and `r2` run both levels on a point-to-point link, `i1`, and on a
LAN, `i2`, and have an adjacency at each level on each:

```
r1> show isis neighbor
System Id           Interface   L  State         Holdtime SNPA
r2                  i1          1  Up            59       8a40.6fdb.6b29
r2                  i1          2  Up            59       8a40.6fdb.6b29
r2                  i2          1  Up            59       82c1.fd37.ba1d
r2                  i2          2  Up            59       82c1.fd37.ba1d
```

Taking a level off a circuit ends the adjacencies of that level there,
with the change. Level 1 is taken off `i1` on `r1`:

```
set router isis interface i1 circuit-type level-2-only
```

```
r1> show isis neighbor
System Id           Interface   L  State         Holdtime SNPA
r2                  i1          2  Up            59       8a40.6fdb.6b29
r2                  i2          1  Up            59       82c1.fd37.ba1d
r2                  i2          2  Up            59       82c1.fd37.ba1d
```

The level-1 LSP `r1` originates next lists neither `r2` over `i1` nor
the prefix of `i1`, and its level-1 routes no longer cross the circuit.
The level-1 route to `r2`'s loopback was over `i1`, the shorter way,
and is over the LAN now:

```
L1 *> 10.255.0.2/32 [115/20] via 10.0.1.2, i1, 00:00:19
```

```
L1 *> 10.255.0.2/32 [115/40] via 10.0.2.2, i2, 00:00:00
```

The new route follows the new LSP, and an LSP that was built a moment
ago is built again after the wait of
[`lsp-gen-interval`](ch-07-01-isis-timers.md): 200 ms by default, and
twice as long for each further LSP of a burst, up to five seconds.

On a point-to-point link the Hello says which levels the circuit runs.
`r1` sends one with the change, and `r2` ends its level-1 adjacency
there when it reads it:

```
r2> show isis neighbor
System Id           Interface   L  State         Holdtime SNPA
r1                  i1          2  Up            59       1e60.c7e1.805c
r1                  i2          1  Up            59       a66b.c82a.6e6b
r1                  i2          2  Up            59       a66b.c82a.6e6b
```

On a LAN each level has a Hello of its own, and the Hello of one says
nothing of the other. When level 1 is taken off `i2` as well, `r1`
stops sending the level-1 Hello there, and `r2` holds the adjacency for
what is left of the hold time, as it does for a router that is gone.
Three seconds after the change:

```
r1> show isis neighbor
System Id           Interface   L  State         Holdtime SNPA
r2                  i1          2  Up            59       8a40.6fdb.6b29
r2                  i2          2  Up            59       82c1.fd37.ba1d

r2> show isis neighbor
System Id           Interface   L  State         Holdtime SNPA
r1                  i1          2  Up            59       1e60.c7e1.805c
r1                  i2          1  Up            56       a66b.c82a.6e6b
r1                  i2          2  Up            59       a66b.c82a.6e6b
```

Nothing is routed over an adjacency held this way: `r1` does not list
the LAN at level 1 any more, and a link is
[used only when both ends report it](#links-used-when-both-ends-report-them).
A circuit that was the Designated IS of the level's LAN purges its
pseudonode LSP as it leaves.

A [BFD](ch-07-03-isis-bfd.md) session is the one of both adjacencies of
a neighbour. It stays with the adjacency of the level the circuit
keeps, and is released when no adjacency is left that uses it.

Putting a level back on a circuit starts its Hello with the change, and
the adjacency forms as on a new circuit.

A change of `is-type` that takes a level off the router is different in
one respect. The router purges its own LSPs of that level, and keeps
its adjacencies of that level until their hold times run out, so that
the purge is flooded over them. It computes no routes at that level
meanwhile. Its neighbours on point-to-point links end their side on the
next Hello all the same.

When `is-type` gives the level back before those hold times have run
out, the adjacencies on a LAN are up still and no election is run. The
router originates its own LSP of the level again, and with it the
pseudonode LSP of every LAN it is the Designated IS of still, which it
purged when it lost the level.

Releases up to v26.12.2 originated the router's own LSP alone in that
case. The level had no path across the LAN until something made the LAN
elect again.

Releases up to v26.12.2 changed what a circuit sent when a level was
taken off it, and nothing else. The adjacency stayed until the hold
time of the neighbour's last Hello had run out, on both routers, with
the neighbour in the LSP and routes over the circuit for as long. Two
routers that both put a level back on a LAN circuit they had started
without it sent no Hello of that level, and each waited for the other.

BDD coverage: `isis_circuit_level_leave` — level 1 is taken off a
point-to-point circuit and off a LAN circuit and put back, by one
router and by both, with a hold time of 60 seconds; a neighbour on a
point-to-point link hears of an `is-type`. `isis_dis_level_return` —
the Designated IS of a LAN leaves level 1 by `is-type` and is back
within the hold time, and level 1 crosses the LAN again.

## Routes: one for a prefix both levels reach

A router that runs both levels computes its routes twice, once from
the LSPs of each level, and `show isis route` lists the two results. A
prefix can be in both: every prefix of a neighbour at both levels is.

One of the two routes is used, and it is not the cheaper one. `r1` and
`r2` have two point-to-point links: `i1` runs level 2 only at metric
10, `i2` both levels at metric 30. Level 1 reaches `r2`'s loopback over
`i2` at 40, level 2 over `i1` at 20:

```
r1> show isis route
...
IS-IS L1 IPv4 routing table:

 Prefix             Metric  Interface  Nexthop          Label(s)
 ---------------------------------------------------------------
 10.0.2.0/24        60      i2         10.0.2.2         -
 10.255.0.2/32      40      i2         10.0.2.2         -
...
IS-IS L2 IPv4 routing table:

 Prefix             Metric  Interface  Nexthop          Label(s)
 ---------------------------------------------------------------
 10.0.1.0/24        20      i1         10.0.1.2         -
 10.0.2.0/24        40      i1         10.0.1.2         -
 10.255.0.2/32      20      i1         10.0.1.2         -
```

The level-1 route is the one in use:

```
r1> show ip route
...
L1 *> 10.255.0.2/32 [115/40] via 10.0.2.2, i2, 00:00:01
```

Cost is the last thing compared. The order, best first:

1. A route of the internal metric type, then one of the external type.
   Only an old-style prefix can be of the external type, see
   [Metric Style](ch-07-14-isis-metric-style.md).
2. A level-1 route, then a level-2 route, then a level-2 route to a
   prefix that came down, then a level-1 route to a prefix that came
   down from level 2.
3. The lower cost. Routes equal in all three are used together.

A prefix came down when a router that runs both levels took it from
level 2 into its level-1 LSP, where it carries the up/down bit.
zebra-rs sets the bit on no prefix: it reads the one other routers set,
for IPv4 in level-1 LSPs and for IPv6 at both levels. The order is the
one of RFC 5302 section 3.2 and RFC 5308 section 5, and it decides
between two routers of one level that advertise a prefix as it does
between the levels.

BDD coverage: `isis_updown_bit` — a script speaks IS-IS to one router
at both levels and sets the bit, which neither zebra-rs nor FRR does.
A prefix both levels reach is used at level 1 at twice the cost; at
level 2 once its level-1 entry carries the bit, with the level-1 route
still computed; and at level 1 again when the bit is cleared. At level
2, of two routers that advertise an IPv6 prefix, the farther one is
used when the nearer one's entry carries the bit, and the nearer one
for IPv4.

A level-2 route that changes under a level-1 route changes nothing in
the routing table. When level 1 loses the prefix the level-2 route is
used, and the level-1 route again when level 1 has one again. `r1`
leaves level 1:

```
set router isis is-type level-2-only
```

```
L2 *> 10.255.0.2/32 [115/20] via 10.0.1.2, i1, 00:00:08
```

A router that leaves a level has no route of that level from then on,
and `show isis route` lists the other level alone.

With Segment Routing over MPLS the label of a Prefix-SID goes the way
the route does. The label is the same at both levels, and each level
forwards it along its own route to the prefix. The one entry the label
table has for it is the entry of the level whose route is in use, so a
labelled packet and a plain one to the prefix leave by the same link.
`r2`'s Prefix-SID is index 2, label 16002:

```
r1> show mpls ilm
   P Dist Local  Outgoing    Prefix             Outgoing     Next Hop
          Label  Label       or ID              Interface
-- - ---- ------ ----------- ------------------ ------------ ---------------
...
*> i 115  16002  Pop         SR Pfx (idx 2  )   i2           10.0.2.2
```

and after `is-type level-2-only`:

```
*> i 115  16002  Pop         SR Pfx (idx 2  )   i1           10.0.1.2
```

The label of an adjacency belongs to one level, and goes when the
router leaves that level.

Releases up to v26.12.2 sent the routing table each level's routes as
the level computed them. The route in use was the one of the level that
had changed last, and a level that lost a prefix took the route away
although the other level still had one: there was no route until that
other level's route changed. A router that left a level kept that
level's routes.

The labels went the same way. Each level sent the label table its own
entries: the entry of a Prefix-SID's label was the one of the level
that had changed last, which could be the other level than the route's,
and a level that lost the prefix took the entry away although the other
level still had one.

BDD coverage: `isis_level_preference` — two routers at both levels
with a level-1 route at twice the cost of the level-2 route: the
level-1 route is in use, stays in use when the level-2 route changes,
gives way to the level-2 route when `is-type` takes level 1 away, and
is back with level 1. IPv4 and IPv6. `isis_level_label` — the same two
routers with Segment Routing over MPLS: the label of the other router's
Prefix-SID leaves by the link of the level-1 route on both routers, by
the level-2 link when `is-type` takes level 1 away, and by the level-1
link again when level 1 is back. Read in `show mpls ilm` and in the
kernel's MPLS table.

## Routes in the routing table: `distribute rib`

`distribute rib false` keeps what IS-IS computes out of the routing
table: the router forms adjacencies, floods and computes as before, and
`show isis route` lists the routes, but nothing is installed. `true` is
the default.

```
set router isis distribute rib false
```

The routing table follows the setting when it changes. Turned off,
every IS-IS route, Prefix-SID label, Flexible Algorithm route and
retained Mirror SID backup is withdrawn; turned on, all of them are
installed as they are computed then. A node's own Prefix-SID labels are
not IS-IS routes and stay.

Releases up to v26.12.2 read the setting only when a route changed.
Turned off, every route that was installed stayed, at the value it had
then; turned on, a route was not installed until it changed again.

BDD coverage: `isis_distribute_rib` — two routers at both levels with
Segment Routing over MPLS: distribution is turned off on one and its
route and label to the other's loopback leave the routing table and the
kernel; a metric changed while it is off leaves them out; turned on,
they are installed at the metric computed now.
