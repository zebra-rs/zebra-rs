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

BDD coverage: `isis_two_way_check` — three routers in a triangle; the
cheap link dies silently, and one end holds it ten times as long as the
other.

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
