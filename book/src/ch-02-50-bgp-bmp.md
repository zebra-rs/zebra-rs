# BGP Monitoring Protocol (BMP)

BMP (RFC 7854) lets a **monitoring station** follow a router's BGP
without logging in to ask. The router opens a TCP session to the station
and reports, as it happens, which neighbors are up, what each side said
in its OPEN, how each session ended, and — when asked to — the routes:
what each neighbor sent (its Adj-RIB-In), what the router's inbound
policy made of that, what the router selected (its Loc-RIB, RFC
9069), and what it sends each neighbor in turn (the neighbor's
Adj-RIB-Out, RFC 8671). At an interval it can also say how large those tables are and how
many UPDATEs of each neighbor it refused. A station such as OpenBMP,
goBMP or pmacct turns that into a history of the network's BGP.

The session is one way. The router sends; whatever the station sends is
read and thrown away. A station cannot change anything on the router.

```
router bgp {
  bmp {
    target collector1 {
      address 192.0.2.10;
      port 5000;
      stats-interval 60;
      afi-safi ipv4 {
        adj-rib-in-pre;
        adj-rib-in-post;
        loc-rib;
        adj-rib-out-post;
      }
      afi-safi ipv6 {
        loc-rib;
      }
    }
  }
}
```

> **What is sent today.** The session itself, the neighbors' sessions,
> of IPv4 and IPv6 unicast, [labeled unicast](#labeled-unicast),
> [VPN](#vpn-ipv4-and-vpn-ipv6), [EVPN](#evpn), [MUP](#mup),
> [Flow Specification](#flow-specification) and
> [BGP Link-State](#bgp-link-state) the
> Adj-RIBs-In — before and after inbound policy — and the Loc-RIB, and
> counters and table sizes at an interval: Initiation, Termination, Peer
> Up, Peer Down, Route Monitoring and Statistics Reports. Of a [VRF](#vrfs) that asks for it
> the same is sent: the sessions of its neighbors, their Adj-RIBs-In,
> the VRF's own Loc-RIB and Statistics Reports. What each neighbor
> is sent — its
> [Adj-RIB-Out](#the-adj-ribs-out), after outbound policy — is reported
> for every family, of the default instance and of a VRF.
> [Route target membership and SR Policy](#route-target-membership-and-sr-policy)
> are not reported.
>
> All of it is sent at every `router bgp sharding rib-sharding` count,
> and with either egress task model. Above 1 shard the shard workers
> hold the IPv4 routes as received, and a station is sent them from
> there: the first pass and the changes alike. With `router bgp
> sharding peer-sharding true`, or the per-update-group egress task,
> what each neighbor is sent of IPv4 unicast is held by an egress task,
> and that task reports it ([With an egress task](#with-an-egress-task)).

## Targets

A `target` is one monitoring station, under a name of your choosing.
Several targets run side by side, each with its own session, and one
that is slow or down does not hold up another.

| Statement | Default | |
| --- | --- | --- |
| `address <ip>` | none | The station, IPv4 or IPv6. |
| `port <1-65535>` | none | The TCP port the station listens on. BMP has no well-known port. |
| `source-address <ip>` | chosen by the kernel | The address the session is opened from. It must be of the family of `address`. |
| `min-retry <1-3600>` | 30 | Seconds before the first new attempt after a failure. |
| `max-retry <1-86400>` | 720 | The longest wait between attempts, in seconds. |
| `stats-interval <0-86400>` | 0 | Seconds between [Statistics Reports](#statistics-reports). 0 sends none. |
| `afi-safi <ipv4\|ipv6\|label-v4\|label-v6\|vpnv4\|vpnv6\|evpn\|mup\|flowspec-ipv4\|flowspec-ipv6\|link-state>` | none | An address family whose routes the station is sent, by the name it has under `router bgp afi-safi`. What of it is said inside. |
| `afi-safi <family> adj-rib-in-pre` | off | Send what each neighbor sent of the family, before inbound policy. |
| `afi-safi <family> adj-rib-in-post` | off | Send what inbound policy left of it. |
| `afi-safi <family> loc-rib` | off | Send the family's Loc-RIB: the path selected for each prefix. |
| `afi-safi <family> adj-rib-out-post` | off | Send what each neighbor is sent of the family, after outbound policy. |

A target is dialed once it has both `address` and `port`; until then it
is `idle`. The router always connects to the station. It does not listen
for one.

A target with no `afi-safi` is told of sessions and of no route.

The session is opened from the default VRF.

## What the station is told

**Initiation**, first on every session: the router's name (sysName) and
what it runs (sysDescr). The name is `router bgp hostname`, else `system
hostname`, else the host's own name; the description is the zebra-rs
version, as `zebra-rs 26.12.2 (0a1b2c3)`. If the name changes while the
session is up, a second Initiation says so.

**Peer Up**, for each neighbor of the default instance whose session is
Established — numbered, on an interface (`interface-neighbor`), or
dynamic. Right after the Initiation the station gets one for every
session that is already up, then one whenever a session comes up. It
carries:

- the neighbor's address, AS number and BGP identifier;
- when the session came up;
- the local address and both TCP ports of the session;
- the OPEN the router sent and the OPEN the neighbor sent, octet for
  octet. From these a station reads the capabilities the two agreed on.
  When two connections to a neighbor collide (RFC 4271 section 6.8), the
  OPENs are those of the connection the session runs on.

**Peer Down**, when a session reported up ends, with why (reason 5 is
for a [VRF](#vrfs) that stops reporting, reason 6 is a Loc-RIB's,
[below](#the-loc-rib)):

| Reason | Meaning | When |
| --- | --- | --- |
| 1 | The router closed the session and sent a NOTIFICATION. The NOTIFICATION follows. | Hold timer expired, a malformed UPDATE, `maximum-prefix` exceeded. |
| 2 | The router closed the session and sent no NOTIFICATION. The FSM event (RFC 4271 section 8.1) follows. | `clear bgp`, `enabled false`, a deleted neighbor, a configuration change that resets the session, BFD or the interface going down, the neighbor's VRF deleted: event 2, ManualStop. |
| 3 | The neighbor closed the session with a NOTIFICATION. The NOTIFICATION follows. | |
| 4 | The neighbor closed the session and sent no NOTIFICATION. | The connection was closed or lost. |

zebra-rs resets a session it clears or shuts down by closing the
connection, with no NOTIFICATION. That is why those are reason 2, and
why a station sees reason 4 for a session a zebra-rs neighbor cleared.

**Termination**, last on a session the router closes on purpose:

| Reason | When |
| --- | --- |
| 0, administratively closed | `address`, `port`, `source-address` or what is monitored changed. The router connects again at once, to the new station. |
| 2, out of resources | The station did not keep up (below). |
| 4, permanently administratively closed | The target was deleted. The router does not connect again. |

## The Adj-RIBs-In

A station is shown two RIBs of each neighbor, each asked for by itself:

- `afi-safi <family> adj-rib-in-pre` — the neighbor's routes **as
  received**: what `show bgp neighbor <address> received-routes` lists.
  A route that inbound policy denies is in it, and a route that policy
  changes is in it as the neighbor sent it.
- `afi-safi <family> adj-rib-in-post` — what **inbound policy left** of
  them: the neighbor's paths that are candidates for selection, with the
  attributes policy gave them. A path is in it whether or not it is the
  one selected, and whether or not its next hop resolves.

Comparing the two shows what policy filtered and what it rewrote. Both
are RIBs of the same neighbor: their routes go under the per-peer header
of the neighbor's Peer Up — its address, AS number and BGP identifier —
and the **L flag** of that header is set on the routes of the second.

**The routes.** Each is a Route Monitoring message carrying a BGP UPDATE
for one path. The router writes the UPDATE from its table; it is not the
octets the neighbor sent:

- AS numbers are always four octets, whatever the session negotiated,
  and the header says so (its A flag is clear).
- A **path identifier** (RFC 7911) is written exactly when the session
  negotiated receiving them for the family, a zero included. That is how
  a station that read the two OPENs of the Peer Up expects to read the
  UPDATEs, and each path of a prefix is a route of its own.
- An IPv4 route that came with an IPv6 next hop (RFC 8950) is written
  with it.

**When a session to the station opens.** After the Peer Ups, the station
gets every route of both RIBs of each neighbor that is Established:
first what each neighbor sent, a neighbor and a family at a time, then
what policy left, a family at a time. Each RIB of each neighbor is closed
by an **End-of-RIB** per family the neighbor's session carries. These
routes have no timestamp. Then comes the Loc-RIB, if it is shown.

**After that** each change is sent when it happens, with the time:

- A route the neighbor announces is sent as received, then — if policy
  accepts it — as policy left it. A route policy denies is sent in the
  first RIB only.
- A withdrawal takes the route out of both.
- A change of policy, applied to the routes the router already holds
  (`clear bgp ... soft in`, or a commit that changes the policy), changes
  only what policy leaves: the station is sent the routes that are
  accepted now, the ones that changed, and a withdraw for the ones that
  are denied now — in the second RIB, and nothing in the first.
- A route the neighbor sends again unchanged — after a route refresh,
  say — is not sent again, in either RIB.

What "as received" does not include: a route the router refuses before
it reaches the Adj-RIB-In — its own AS in the path, a malformed
attribute treated as a withdraw — is in neither RIB, as it is not in
`received-routes`.

**When a neighbor's session ends** the station gets its Peer Down, and
nothing else: the Peer Down takes every route of both RIBs with it (RFC
7854 section 4.9). A neighbor whose session comes up while the station
is connected is announced with a Peer Up and its routes are sent as they
arrive. It gets no End-of-RIB: there was no table to go through.

## The Loc-RIB

`afi-safi <family> loc-rib` sends the station the routes BGP selected:
for each prefix of the family the one best path, as `show bgp ipv4` and
`show bgp ipv6` mark it with `>`. A route the router originates itself
(`network`, redistribution) is among them. This section is about the
default instance's table; a [VRF](#vrfs) that reports to the target
sends its own the same way, as another peer.

**How it is announced.** There is no neighbor behind a Loc-RIB, and BMP
reports routes per neighbor, so the router announces one that does not
exist (RFC 9069). After the Peer Ups of the real sessions the station
gets a Peer Up of **peer type 3** with:

- a zero address and zero ports;
- the router's own AS number and BGP identifier;
- the table's name, `global`;
- an OPEN nobody sent, twice — as the one sent and the one received. It
  tells the station how to read the routes that follow: AS numbers are
  four octets, the families are the ones monitored, and when IPv4 is
  monitored an IPv4 route may have an IPv6 next hop (RFC 8950), as routes
  learned from an `interface-neighbor` do.

**The routes.** Each is a **Route Monitoring** message carrying a BGP
UPDATE for one prefix. The router writes the UPDATE from its table; it
is not the one a neighbor sent, and it always has four-octet AS numbers.
A route the router originates has an empty AS path and the next hop
`0.0.0.0` or `::`.

First comes every route the table holds, family by family, each family
closed by an End-of-RIB (an UPDATE that announces and withdraws nothing).
These have no timestamp: when a path was selected is not recorded. After
that each change is sent when it happens, with the time: a new or a
changed path as an announcement, a prefix with no path left as a
withdraw. Changes are not held back while the first pass is running, so
during it a prefix may be sent twice, and a withdraw may name a prefix
the station was never sent. What the station ends up with is the table.

What follows from "the selected path":

- A second path that loses is not sent, and neither are the other
  members of a multipath set. When the best path goes and another takes
  its place, the station gets the other one as an announcement, not a
  withdraw first.
- A path whose next hop does not resolve is not selected, so the station
  gets a withdraw when a next hop stops resolving and the route again
  when it resolves.
- With `suppress-fib-pending` a route is sent when it is selected, not
  when the kernel has it.
- A prefix that changes several times within one turn of BGP's work is
  sent once, as it is at the end.

**When the router's identity changes.** The Loc-RIB is announced under
the router's AS number and BGP identifier. If either changes, the station
gets a **Peer Down** for the old one — reason 6, with the table's name —
then a Peer Up under the new one and every route again. A router that
has no BGP identifier yet announces no Loc-RIB until it has one.

## The Adj-RIBs-Out

`afi-safi <family> adj-rib-out-post` shows a station what the router
**sends** each neighbor of the family (RFC 8671) — under `ipv4` and
`ipv6`, and under every other family a target can be shown — of
the default instance, and of each [VRF](#vrfs) that reports to the
target: the neighbor's routes of the family with the
attributes outbound policy left them, which is what
`show bgp neighbor <address> advertised-routes` lists. A route outbound
policy denies is not in it; a route policy changes is in it as it goes
out, with the
router's AS in front of the path toward an eBGP neighbor and the next
hop the neighbor is given.

It is one more RIB of the neighbor: its routes go under the per-peer
header of the neighbor's Peer Up, with the **O flag** set, and the L
flag beside it for "after policy". The one Peer Up announces the
neighbor for all of its RIBs, and its Peer Down takes them all.

```
router bgp {
  bmp {
    target collector1 {
      address 192.0.2.10;
      port 5000;
      afi-safi ipv4 {
        adj-rib-out-post;
      }
    }
  }
}
```

**The routes** are written as those of the Adj-RIBs-In are, one path to
a Route Monitoring message, with four-octet AS numbers:

- A **path identifier** is written exactly when the session negotiated
  *sending* them for the family (`add-path send` here, receive there),
  which is the other direction than for the Adj-RIBs-In. Such a
  neighbor is reported every path it is sent, each under its
  identifier. Any other neighbor holds one path for a prefix.
- An IPv4 route sent to a neighbor on an interface
  (`interface-neighbor`) goes out with the router's IPv6 addresses on
  that interface as its next hop (RFC 8950), and is reported with them:
  the link-local address, or the global and the link-local one.

**The other families** are written as their sections below say, each
route as the neighbor is sent it — which is not always as the Loc-RIB
has it:

- A **labeled-unicast** route has the label the router sends: its own
  where it puts itself in the next hop, implicit null for a route it
  originates.
- A **VPN** route has the label that goes with its next hop. Toward a
  neighbor in another AS, or one with `next-hop-self`, a route the
  router learned and bound a label to goes out with the router's
  address and that label; otherwise with the label it was learned
  with. A route a VRF exports has the VRF's label, and the next hop
  the neighbor is told — which the Loc-RIB does not have for VPN-IPv6.
- An **EVPN** route is put together as it is for the other RIBs, by
  way of the next hop the neighbor is told.
- A **MUP** route has the next hop the neighbor is told: the router's
  address on the session, where the Loc-RIB has its controller address
  for a route it originates. The two MUP families are two RIBs, as
  everywhere.
- A **flow specification** has no next hop. A neighbor is sent the
  ones that pass validation and that their communities let out
  (`NO_EXPORT`, `NO_ADVERTISE`), so its Adj-RIB-Out can hold less than
  the Loc-RIB.
- A **BGP Link-State** object has the router's AS in its path toward
  an eBGP neighbor and the next hop the neighbor is told — the
  router's identifier, or what outbound policy set — where the Loc-RIB
  has no next hop for an object the router originates.

**When a session to the station opens**, behind the Adj-RIBs-In: every
route each Established neighbor is sent, a neighbor and a family at a
time, each closed by an End-of-RIB. These routes have no timestamp.

**After that** each change of a neighbor's table is sent, with the time
it was read:

- a route that is new to the neighbor, or goes out with other
  attributes, as an announcement;
- a route taken back as a withdraw;
- a change of outbound policy (`clear bgp ... soft out`, or a commit
  that changes the policy) as what it changes: the routes that go out
  now, the ones that go out differently, a withdraw for the ones that
  no longer do;
- a route sent again as it was — after a route refresh from the
  neighbor, say — not at all.

A route that changes several times within one turn of BGP's work is
sent once, as it is at the end. A neighbor whose session comes up while
the station is connected is announced with its Peer Up, and its routes
are sent as they are put in its table; it gets no End-of-RIB.

What "sent" means here:

- **A route is reported when it is put in the neighbor's table**, which
  is when the router decides to send it. The UPDATE itself leaves with
  the neighbor's next advertisement round, up to `timer adv-interval`
  later. The station is ahead of the neighbor by that much, never
  behind.
- The router's own End-of-RIB to the neighbor is not reported.
- A neighbor on an interface whose IPv6 address the router does not
  know yet is not sent IPv4 routes until it does, and none is reported
  meanwhile. When the address comes, or changes, the neighbor is sent
  all of them again, and so is the station.

What is not reported:

- **Route target membership and SR Policy**, which no RIB of BMP is
  shown of.
- **Before outbound policy** (the O flag without the L flag): the
  router keeps no such table.

### With an egress task

The IPv4 unicast routes a neighbor is sent can be held by an egress task
instead of BGP's main task:

- with `router bgp sharding peer-sharding true`, by a task of the
  neighbor's own;
- with the per-update-group egress task (`ZEBRA_BGP_EGRESS_GROUP_TASK=1`
  in the daemon's environment), by one task for each update group,
  whose one table every member is sent but for the routes it sent
  itself.

That task reports them: each neighbor is reported what it is sent — the
first pass, every change, statistics 15 and 17 — as it is without the
task, and a neighbor that joins an update group is reported the group's
whole table. Where it differs:

- What the task says reaches the station when BGP's main task has room
  for it, which can be a little after the UPDATE left.
- A Statistics Report made before the task has counted its table leaves
  IPv4 unicast and the total out.
- A neighbor that moves to another update group is reported the new
  group's table, but a route only the old group sent it is not
  withdrawn at the station.

## Labeled unicast

`afi-safi label-v4` and `afi-safi label-v6` show a station the labeled
routes (SAFI 4, RFC 8277) of the RIBs named under them, as `afi-safi
ipv4` and `ipv6` show the unicast ones:

```
router bgp {
  bmp {
    target collector1 {
      address 192.0.2.10;
      port 5000;
      afi-safi label-v4 {
        adj-rib-in-pre;
        adj-rib-in-post;
        loc-rib;
      }
    }
  }
}
```

The unicast and the labeled routes of a RIB are **two tables**. A prefix
may be in both, each family is asked for by itself, and each is closed
by its own End-of-RIB. What `show bgp labeled-unicast` lists is what the
labeled families are about.

**How a route is sent.** As a neighbor would send it: the prefix is in
MP_REACH_NLRI of SAFI 4 with its label in front of it, and the next hop
is in the same attribute. A route with a path identifier (ADD-PATH) has
it there too, as the OPENs of the neighbor's Peer Up say.

**Which label.**

- In the **Adj-RIBs-In**, the label the neighbor sent. Policy does not
  change it: the route has the same label before and after.
- In the **Loc-RIB**, the label of the selected path: the one the
  neighbor it was learned from bound to the prefix — the label the
  router puts on a packet it forwards that way. A route the router
  originates itself has **implicit null** (3), which is what it stands
  for.
- The label the router binds itself when it passes a route on with
  itself as next hop is not in either RIB. It belongs to what the router
  sends its neighbors.

A route whose label changes and nothing else is sent again, as an
announcement: to a station it is a changed route.

**A withdrawal** names the prefix and no label: the label field is
`0x800000`, as RFC 8277 section 2.4 has it.

**The next hop** is the one the route came with. An IPv6 labeled route
learned over an IPv4 session has an IPv4-mapped next hop
(`::ffff:192.0.2.1`), an IPv4 one learned from a neighbor with an IPv6
next hop keeps that (RFC 8950), and a route the router originates has
`0.0.0.0` or `::`.

**The Loc-RIB's Peer Up** lists the labeled families among the ones
monitored, in the OPEN nobody sent.

Labeled routes are held by BGP's main task at every `router bgp sharding
rib-sharding` count, and are sent from there. A [VRF](#vrfs) has no
labeled unicast.

## VPN-IPv4 and VPN-IPv6

`afi-safi vpnv4` and `afi-safi vpnv6` show a station the VPN routes
(SAFI 128, RFC 4364 and RFC 4659) of the RIBs named under them: what
`show bgp vpnv4` and `show bgp vpnv6` list.

```
router bgp {
  bmp {
    target collector1 {
      address 192.0.2.10;
      port 5000;
      afi-safi vpnv4 {
        adj-rib-in-pre;
        adj-rib-in-post;
        loc-rib;
      }
      afi-safi vpnv6 {
        loc-rib;
      }
    }
  }
}
```

A VPN route is **a prefix under a route distinguisher**. The same prefix
under two distinguishers is two routes, and neither is the unicast route
of that prefix. The routes of every distinguisher are one family to a
station: it is sent them one distinguisher after another, and the family
is closed by one End-of-RIB.

**How a route is sent.** As a neighbor would send it: the prefix is in
MP_REACH_NLRI of SAFI 128 with its label and its route distinguisher in
front of it (RFC 4364 section 4.3.4), and the next hop is in the same
attribute, behind a distinguisher of zero. The route targets are among
the route's extended communities. A route with a path identifier
(ADD-PATH) has it there too, as the OPENs of the neighbor's Peer Up say.

The distinguisher of a VPN route is in the route. The one in the
per-peer header names the instance the RIB belongs to — zero, for the
default instance — and says nothing of the routes.

**Which routes.**

- In the **Adj-RIBs-In**, what a neighbor sent of the family, and what
  inbound policy left of that.
- In the **Loc-RIB**, the path selected for each prefix of each
  distinguisher, as `show bgp vpnv4` marks it with `>`: a route learned
  from another PE, and a route **a VRF of the router exports**, under
  the VRF's `rd`. An exported route is no neighbor's, so the Loc-RIB is
  the one place a station sees it.

**Which label.**

- In the **Adj-RIBs-In**, the label the neighbor sent. Policy does not
  change it.
- In the **Loc-RIB**, the label of the selected path. For a route
  learned from another PE that is the label the PE bound: the one the
  router puts on a packet it sends there. For a route a VRF exports it
  is the VRF's label: the one a neighbor is sent.
- A route exported by a VRF with `encapsulation srv6` has no label. Its
  label field is 0, as in the UPDATE the router sends its neighbors, and
  the SID is in the route's Prefix-SID attribute.
- The label the router binds itself when it passes a VPN route on with
  itself as next hop (Inter-AS option B) is not in either RIB. It
  belongs to what the router sends its neighbors.

A route whose label or next hop changes and nothing else is sent again,
as an announcement.

**A withdrawal** names the distinguisher and the prefix, and no label:
the label field is `0x800000`, as RFC 8277 section 2.4 has it.

**The next hop** is the one the route came with. A VPN-IPv4 route that
came with an IPv6 next hop keeps it (RFC 8950), and a VPN-IPv6 route
learned with an IPv4 next hop has it IPv4-mapped (`::ffff:192.0.2.1`).
A route a VRF exports has the next hop the router holds for it: the
router's identifier for VPN-IPv4 and `::` for VPN-IPv6 — the address a
neighbor is told is written when the route is sent to it — or the
address of the locator, where the VRF has `encapsulation srv6`.

**The Loc-RIB's Peer Up** lists the VPN families among the ones
monitored, in the OPEN nobody sent, and with `vpnv4` that a VPN-IPv4
route may have an IPv6 next hop.

**VRFs.** A [VRF](#vrfs) has no VPN family: the VPN table is the default
instance's. What a VRF exports is there, under the VRF's distinguisher,
whether or not the VRF itself reports to the target. What a VRF imports
from a VPN route is in [the VRF's own Loc-RIB](#the-loc-rib-of-a-vrf),
as a unicast route. A target shown both — `afi-safi vpnv4 { loc-rib; }`
and `afi-safi ipv4 { loc-rib; }`, with the VRF naming the target — is
sent the two ends of an import: the VPN route with its distinguisher,
label and PE, and the route the VRF made of it.

**Statistics Reports** count a VPN family as any other: a route is a
prefix under a distinguisher.

VPN routes are held by BGP's main task at every `router bgp sharding
rib-sharding` count, and are sent from there.

## EVPN

`afi-safi evpn` shows a station the EVPN routes (AFI 25, SAFI 70, RFC
7432) of the RIBs named under it: what `show bgp evpn` lists.

```
router bgp {
  bmp {
    target collector1 {
      address 192.0.2.10;
      port 5000;
      afi-safi evpn {
        adj-rib-in-pre;
        adj-rib-in-post;
        loc-rib;
      }
    }
  }
}
```

An EVPN route is **a route type and its key under a route
distinguisher**: an Ethernet Auto-Discovery route (type 1), a MAC/IP
route (type 2), an Inclusive Multicast route (type 3), an Ethernet
Segment route (type 4), an IP Prefix route (type 5), and the multicast
ones of RFC 9251 (types 6, 7 and 8). The routes of every type and of
every distinguisher are one family to a station: it is sent them one
distinguisher after another, within a distinguisher in the order of
their types, and the family is closed by one End-of-RIB.

**How a route is sent.** As a neighbor would send it (RFC 7432 section
7): the NLRI of its route type is in MP_REACH_NLRI of AFI 25 and SAFI
70, and the next hop — four octets or sixteen, with no distinguisher in
front — is in the same attribute. The route targets, the encapsulation
and the router's MAC are among the route's extended communities, and
the tunnel of an Inclusive Multicast route is in its PMSI Tunnel
attribute. A route with a path identifier (ADD-PATH) has it in front of
the NLRI, as the OPENs of the neighbor's Peer Up say.

**What the NLRI says beside the key.** A route is told from the others
by its distinguisher and the key of its type — the tag and the MAC and
IP addresses of a MAC/IP route, the tag and the prefix of an IP Prefix
route. Its NLRI says more than that, and a station is sent all of it:

| Route type | Beside the key |
| --- | --- |
| 1, Ethernet Auto-Discovery | the label |
| 2, MAC/IP | the Ethernet Segment, the label, and the second label of a route that has one |
| 5, IP Prefix | the Ethernet Segment, the gateway address and the label |
| 6, 7, 8, multicast | the flags, and the maximum response time of type 8 |

A label is what the neighbor sent in the field: an MPLS label, or the
VNI where the overlay is VXLAN. A route in which one of these changes
and nothing else is sent again, as an announcement.

**Which routes.**

- In the **Adj-RIBs-In**, what a neighbor sent of the family, and what
  inbound policy left of that.
- In the **Loc-RIB**, the path selected for each route, as `show bgp
  evpn` marks it with `>`: a route learned from another PE, and a route
  **the router originates** — the Inclusive Multicast route of a VNI,
  the MAC/IP route of a station behind it, the IP Prefix route of a
  VRF's network — under the distinguisher the router gave it. An
  originated route is no neighbor's, so the Loc-RIB is the one place a
  station sees it.

**A withdrawal** names the route: its distinguisher and the key of its
type, with zero in every field of the table above. The path that had
them is gone.

**The next hop** is the one the route came with, IPv4 or IPv6. A route
the router originates has the next hop the router holds for it — the
local address of the VXLAN, for the routes of a VNI. Where a neighbor is
told another address, that one is written when the route is sent to it.
A route that has no next hop is sent with `0.0.0.0`.

**A route the router does not accept.** An EVPN route that inbound
policy denies is not kept in the neighbor's Adj-RIB-In — `show bgp
neighbor <address> received-routes` does not list it — and neither is
one of the router's own routes that a neighbor sends back. So
`adj-rib-in-pre` does not hold it either: the station is sent the route
as received, and a withdrawal right behind it. This is where EVPN
differs from [the other families](#the-adj-ribs-in), whose denied
routes stay in the first RIB.

**The Loc-RIB's Peer Up** lists EVPN among the families monitored, in
the OPEN nobody sent.

**VRFs.** A [VRF](#vrfs) has no EVPN family: the EVPN table is the
default instance's. The IP Prefix route a VRF originates is there, under
the VRF's `rd`, whether or not the VRF itself reports to the target, and
what a VRF imports from an IP Prefix route is in
[the VRF's own Loc-RIB](#the-loc-rib-of-a-vrf), as a unicast route.

**Statistics Reports** count EVPN as any other family: a route is a
route type and its key under a distinguisher.

EVPN routes are held by BGP's main task at every `router bgp sharding
rib-sharding` count, and are sent from there.

## MUP

`afi-safi mup` shows a station the Mobile User Plane routes (SAFI 85,
draft-ietf-bess-mup-safi) of the RIBs named under it: what `show bgp
mup` lists. The routes themselves are the subject of
[Mobile User Plane (MUP)](ch-02-35-bgp-mup.md).

```
router bgp {
  bmp {
    target collector1 {
      address 192.0.2.10;
      port 5000;
      afi-safi mup {
        adj-rib-in-pre;
        adj-rib-in-post;
        loc-rib;
      }
    }
  }
}
```

**One name, two address families.** `mup` is IPv4 MUP (AFI 1) and IPv6
MUP (AFI 2), as it is under `router bgp afi-safi`: a station is shown
both or neither. To the station they are two families. Each is a RIB of
its own — its own routes, its own End-of-RIB, its own counters — and a
route is in the one its address is of: the prefix of an Interwork
segment or of a session's UE, the address of a Direct segment, the
endpoint of a Type 2 route. `show bgp bmp` lists the name once.

A MUP route is **a route type and its key under a route
distinguisher**: an Interwork Segment Discovery route (ISD), a Direct
Segment Discovery route (DSD), and the Type 1 and Type 2 Session
Transformed routes (ST1, ST2). The routes of every type and of every
distinguisher are sent one distinguisher after another, and within a
distinguisher in the order `show bgp mup` has them.

**How a route is sent.** As a neighbor would send it: the NLRI — the
architecture type, the route type, and the fields of that type — is in
MP_REACH_NLRI of SAFI 85 and of the route's address family, and the
next hop is in the same attribute. The route targets and the MUP
extended community of a Direct segment are among the route's extended
communities, and the SID of a segment that has one is in its Prefix-SID
attribute. A route with a path identifier (ADD-PATH) has it in front of
the NLRI, as the OPENs of the neighbor's Peer Up say.

**The tunnel of a session.** A Type 1 Session Transformed route is told
from the others by its distinguisher and the prefix of its UE. Its NLRI
says more — the TEID, the QFI, the address of the endpoint and, when
there is one, the source address — and a station is sent all of it. A
session that moves to another tunnel is the same route, sent again as
an announcement.

**The NLRI is written from what the router keeps** of a route, which is
all it says and not always every octet as it came: the architecture
type is 3GPP-5G, and a Type 2 route has an endpoint length that takes
in the whole TEID. A route of a type the router does not know is kept
as it came, and is in the IPv4 MUP RIB whichever family it came in.

**Which routes.**

- In the **Adj-RIBs-In**, what a neighbor sent of the family. The
  router has no inbound policy for MUP, so `adj-rib-in-post` holds what
  `adj-rib-in-pre` does.
- In the **Loc-RIB**, the path selected for each route, as `show bgp
  mup` marks it with `>`: a route learned from another PE, and a route
  **the router originates** — the Segment Discovery route of a VRF's
  `segment`, the Session Transformed route the MUP controller makes of
  a PFCP session — under the distinguisher of its VRF. An originated
  route is no neighbor's, so the Loc-RIB is the one place a station
  sees it.

**A withdrawal** names the route: its distinguisher and the key of its
type. A Type 1 route has zero where its tunnel was said.

**The next hop** is the one the route came with, an IPv4 or an IPv6
address whichever the family of the route: an IPv4 MUP route that
comes over SRv6 has an IPv6 one. A route the router originates has the
next hop the router holds for it, and one it holds none for is sent
with the unspecified address of the route's family, `0.0.0.0` or `::`.

**A route the router does not take** — a Type 2 route without a TEID is
one — is in no RIB, and a station is sent nothing of it.

**The Loc-RIB's Peer Up** lists the two families among those monitored,
in the OPEN nobody sent, and says there that an IPv4 MUP route may have
an IPv6 next hop (RFC 8950).

**VRFs.** A [VRF](#vrfs) has no MUP family: the MUP tables are the
default instance's. The route a VRF's `segment` originates is there,
under the VRF's `rd`, whether or not the VRF itself reports to the
target. What `show bgp vrf <name> mup` lists is the VRF's copy of the
routes it imports, which are reported once, where they are.

**Statistics Reports** count each of the two families by itself: a
route is a route type and its key under a distinguisher.

MUP routes are held by BGP's main task at every `router bgp sharding
rib-sharding` count, and are sent from there.

## Flow Specification

`afi-safi flowspec-ipv4` and `afi-safi flowspec-ipv6` show a station
the flow specifications (SAFI 133; RFC 8955, RFC 8956) of the RIBs
named under them: what [`show bgp flowspec`](ch-02-48-bgp-show.md#show-bgp-flowspec-ipv6)
and `show bgp flowspec ipv6` list.

```
router bgp {
  bmp {
    target collector1 {
      address 192.0.2.10;
      port 5000;
      afi-safi flowspec-ipv4 {
        adj-rib-in-pre;
        adj-rib-in-post;
        loc-rib;
      }
      afi-safi flowspec-ipv6 {
        loc-rib;
      }
    }
  }
}
```

The two are families of their own, as they are under a neighbor's
`afi-safi`: each is asked for by itself, and has its own routes, its
own End-of-RIB and its own counters.

A flow specification is **its components**: what a packet has to match
— a destination prefix, a protocol, a port — in the order of the
component types. Nothing else names it; it has no route distinguisher.
The flow specifications of a family are sent in the order `show bgp
flowspec` has them.

**How a flow specification is sent.** As a neighbor would send it: the
components are the NLRI, in MP_REACH_NLRI of SAFI 133 and of the
family's AFI. **It has no next hop** — the next hop of the attribute
has a length of zero, and no NEXT_HOP attribute stands beside it. What
is to be done with the traffic — a rate, a redirect, a mark — is in the
extended communities among the attributes, which are sent as the path
has them.

**Which flow specifications.**

- In the **Adj-RIBs-In**, what a neighbor sent of the family. The
  router has no inbound policy for Flow Specification, so
  `adj-rib-in-post` holds what `adj-rib-in-pre` does.
- In the **Loc-RIB**, the path selected for each flow specification, as
  `show bgp flowspec` lists it. The router originates none.

**A flow specification that is not valid is reported.** Whether one
passes validation (RFC 9117) — `show bgp flowspec` says for each, as
`[valid (as-path local)]` or `[invalid (no unicast route)]` — decides
whether the router acts on it and sends it on. It does not decide
whether the router holds it: one that is not valid is in the neighbor's
Adj-RIB-In and may be the path the Loc-RIB has, and a station is sent
it in both. The validity itself is not in the route, and a station is
not told it.

**Path identifiers.** A neighbor that sends path identifiers (ADD-PATH)
has each of its paths as a route of its own, the identifier in front of
the NLRI as the OPENs of its Peer Up say. The Loc-RIB has none, and **a
flow specification is in the Loc-RIB once**: where the router holds one
under more than one identifier, it selects a path under each, and a
station is sent the flow specification with the path of the lowest
identifier — and counts it once.

**A withdrawal** names the flow specification, by its components.

**The Loc-RIB's Peer Up** lists each of the two families that is
monitored, in the OPEN nobody sent. It says nothing there of an IPv6
next hop for an IPv4 flow specification: there is no next hop.

**VRFs.** A [VRF](#vrfs) has no Flow Specification family: the tables
are the default instance's.

**Statistics Reports** count each of the two families by itself.

Flow specifications are held by BGP's main task at every `router bgp
sharding rib-sharding` count, and are sent from there.

## BGP Link-State

`afi-safi link-state` shows a station the BGP Link-State objects (AFI
16388, SAFI 71; RFC 9552) of the RIBs named under it: what
[`show bgp link-state`](ch-02-48-bgp-show.md#show-bgp-link-state) lists.

```
router bgp {
  bmp {
    target collector1 {
      address 192.0.2.10;
      port 5000;
      afi-safi link-state {
        adj-rib-in-pre;
        adj-rib-in-post;
        loc-rib;
      }
    }
  }
}
```

A Link-State route is **an object of a topology**: a node, a link, an
IPv4 prefix or an IPv6 prefix, described by the protocol that knows it,
an identifier, and the descriptors of its kind — the node, the two ends
of a link and its addresses, the node and the prefix. The whole
description is what names the object; it has no route distinguisher.
The objects are sent nodes first, then links, then the prefixes.

**How an object is sent.** As a neighbor would send it: the description
is the NLRI, in MP_REACH_NLRI of AFI 16388 and SAFI 71, with the next
hop of its path. **What the object is like** — the name of a node, the
metrics, the delay and the SIDs of a link, the metric of a prefix — is
in the BGP-LS Attribute (type 29, RFC 9552 section 5.3) among the
attributes, TLV for TLV as the path has it.

**Which objects.**

- In the **Adj-RIBs-In**, what a neighbor sent. The router has no
  inbound policy for Link-State, so `adj-rib-in-post` holds what
  `adj-rib-in-pre` does.
- In the **Loc-RIB**, the path selected for each object: one learned
  from a neighbor, and one **the router originates** — the nodes, links
  and prefixes of its own IS-IS database, which IS-IS hands to BGP. An
  originated object is no neighbor's, so the Loc-RIB is the one place a
  station sees it.

**An object whose BGP-LS Attribute changes is announced again**, with
the Attribute as it now is: the metric of a link that changes is the
same object, sent again.

**A withdrawal** names the object, by its description.

**The next hop** is the one the route came with, an IPv4 or an IPv6
address. An object the router originates has none, and is sent with
`0.0.0.0`, an ORIGIN of IGP and an empty AS path.

**The Loc-RIB's Peer Up** lists the family among those monitored, in
the OPEN nobody sent.

**VRFs.** A [VRF](#vrfs) has no Link-State family: the table is the
default instance's.

**Statistics Reports** count the objects: each node, link and prefix is
a route.

Link-State objects are held by BGP's main task at every `router bgp
sharding rib-sharding` count, and are sent from there.

## Route target membership and SR Policy

Two of the address families of `router bgp afi-safi` are not names
under a target's `afi-safi`, and a station is sent no route of them:

- **Route target membership** (`rtcv4`, `rtcv6`; RFC 4684). What the
  router keeps of it is, for each neighbor, the set of route targets
  the neighbor asked for — which it uses to decide what to send that
  neighbor. It keeps no route with its attributes.
- **SR Policy** (`sr-policy-v4`, `sr-policy-v6`; RFC 9830). What the
  router keeps of it is the candidate paths it decoded, for the policy
  they belong to — without the attributes, the next hop or the path
  identifier they came with, and not by neighbor.

A station is sent a route as the UPDATE that would announce it, and
neither of the two can be written again from what is kept. A session
that carries them is reported like any other — its Peer Up has the two
OPENs, with the families in them — and its [Statistics
Reports](#statistics-reports) do not count their routes.

## Statistics Reports

`stats-interval <seconds>` sends the station numbers, every interval: a
**Statistics Report** (RFC 7854 section 4.8) for each peer of the
session. That is one for every neighbor that is Established, under the
header of its Peer Up — the neighbors of each [VRF](#vrfs) that reports
to the target among them — and one for each Loc-RIB the station is
shown: the default instance's, and that of each such VRF (RFC 9069
section 5.6). Each carries the time it was made.

A neighbor has a report whichever of its RIBs the station is shown,
and when it is shown none. A Loc-RIB has one only on a session with
`loc-rib` for some family.

**Of a neighbor:**

| Statistic | Kind | |
| --- | --- | --- |
| 3 | counter | UPDATEs refused because the router's identifier was in their CLUSTER_LIST. |
| 4 | counter | UPDATEs refused because the router's AS was in their AS_PATH. |
| 5 | counter | UPDATEs refused because their ORIGINATOR_ID was the router's own. |
| 7 | gauge | Routes in the neighbor's Adj-RIBs-In. |
| 9 | gauge | The same for one address family; once for each family the session carries. |
| 11 | counter | UPDATEs whose routes were treated as withdrawn (RFC 7606). |
| 12 | counter | The prefixes those UPDATEs announced. |
| 15 | gauge | Routes the neighbor is sent, after outbound policy (RFC 8671). Only when its session carries IPv4 and IPv6 unicast and nothing else. |
| 17 | gauge | The same for one address family: IPv4 unicast, IPv6 unicast. |

**Of the Loc-RIB:**

| Statistic | Kind | |
| --- | --- | --- |
| 8 | gauge | Routes in the Loc-RIB of the families with `loc-rib`: the prefixes with a selected path. |
| 10 | gauge | The same for one address family; once for each of those families. |

The **counters** are a session's. They start at zero when the
neighbor's BGP session comes up, and count whether or not a station is
listening, so a station that connects later reads what has happened
since then.

- A refused UPDATE counts once, however many routes it announced. An
  UPDATE that only withdraws has nothing to refuse and is not counted.
- An UPDATE that fails more than one check counts under the first of
  AS_PATH, ORIGINATOR_ID, CLUSTER_LIST. One that is treated as withdrawn
  counts as that, whatever its path holds.
- `allowas-in` is honoured: a path it lets in is no loop.

The **gauges** are read from the tables when the report is made.

- A neighbor's Adj-RIB-In is what `show bgp neighbor <n>
  received-routes` lists: a route inbound policy denies is in it, a
  route refused on arrival is not.
- A route is a prefix. Where the neighbor sends path identifiers
  (ADD-PATH), each path is a route, as it is for the station.
- Counted per family: IPv4 and IPv6 unicast, labeled unicast and VPN,
  EVPN, MUP, Flowspec and BGP-LS. Every one of them the session carries
  is listed, an empty one with zero, and statistic 7 is their sum. Route
  target membership and SR Policy routes are not counted.

- What a neighbor is sent is its
  [Adj-RIB-Out](#the-adj-ribs-out): what `show bgp neighbor <n>
  advertised-routes` lists, counted per family as the Adj-RIBs-In are
  — every family the session carries is listed, an empty one with zero
  — whether or not the station is shown those routes. Statistic 15,
  the total, is their sum. With an egress task IPv4 unicast is
  counted by that task; in a report made before it has counted, that
  family is not listed and the total is not sent: the sum of a part
  would not be one.

The other statistics of RFC 7854 are not sent: prefixes rejected by
inbound policy (0), duplicate advertisements, withdraws and updates (1,
2, 13) and loops in a confederation (6, zebra-rs has no confederations);
nor are those of the Adj-RIB-Out before policy (14, 16).
The router does not keep those counts, and leaves a statistic it does
not keep out of the report, as the RFC allows, rather than send it as
zero.

**When.** The first reports go out one interval after the session
opens, then every interval. Changing `stats-interval` does not touch
the session: the wait starts again from the change, and 0 stops the
reports.

**A round is sent whole or not at all.** The reports of one interval
never take more than half of the room left in the session's queue. A
round that would is skipped and counted — `rounds skipped` in `show bgp
bmp` — and the next one says as much: nothing is lost but one sample. A
station is never reset for its Statistics Reports. The default instance
and each VRF send their own part of a round, each whole or not at all,
and a part that is skipped counts as one.

With `router bgp sharding rib-sharding` above 1 each shard worker is
asked how many
IPv4 routes of each neighbor it holds, and the round goes out when the
last has answered. A round that comes due before that is skipped. A
neighbor whose session came up while the workers were being asked is
left out of that one round.

## VRFs

The stations are configured once, under `router bgp bmp`, and are told
of the default instance. A VRF is reported to a station when the VRF
says so:

```
router bgp {
  bmp {
    target collector1 {
      address 192.0.2.10;
      port 5000;
    }
  }
  vrf red {
    rd 65000:1;
    bmp {
      target collector1;
    }
  }
}
```

`bmp target <name>` under a VRF names a target of `router bgp bmp`. A
VRF can name several, and each target is told of the VRFs that name it
and of no other. A name no target has is accepted and means nothing
until a target of that name is configured; `show bgp bmp` says so.

The station is then told of the VRF what it is told of the default
instance, on the same session:

- a **Peer Up** and a **Peer Down** for the sessions of its neighbors;
- their **Adj-RIBs-In**, when the target is shown them (`afi-safi
  <family> adj-rib-in-pre`, `adj-rib-in-post`);
- their **Adj-RIBs-Out**, when the target is shown them (`afi-safi
  <family> adj-rib-out-post`);
- the VRF's own **Loc-RIB**, when the target is shown that (`afi-safi
  <family> loc-rib`), [as a peer of its own](#the-loc-rib-of-a-vrf);
- a **Statistics Report** about each of them, when the target has a
  `stats-interval`.

What a station is shown is the target's to say, once, for every
instance that reports to it. A VRF says only that it is one of them.

The neighbors of two VRFs may have the same address, so each is named
with its VRF as well (RFC 7854 section 4.2), in the per-peer header of
everything that is sent about it — its Peer Up, its routes, its
reports:

| The VRF | Peer type | Peer distinguisher |
| --- | --- | --- |
| has `rd` | 1, RD instance | The route distinguisher, in the eight octets a VPN route carries it in. |
| has no `rd` | 2, local instance | The number of the VRF's kernel routing table. |

A VRF with neither — no `rd`, and no VRF device in the kernel yet — is
not reported: nothing would tell its neighbors from another VRF's.
`show bgp bmp` says that too.

Give each VRF that reports its own `rd`. Two VRFs with the same one are
one VRF to a station: of two neighbors at the same address in them it is
told only the one whose session came up last, and of their two Loc-RIBs
only the one announced last.

A Peer Up is sent for every session of the VRF that is Established when
the VRF starts to report, and when a station's session opens. No session
of the VRF is restarted for it.

How a session of a VRF is reported down:

| What happened | Peer Down |
| --- | --- |
| The session ended | Reasons 1 to 4, as for a neighbor of the default instance. |
| `bmp target` was deleted under the VRF | Reason 5: the session goes on and the station is no longer told of it. |
| The VRF's BGP was deleted, or started again | Reason 2, event 2, for every session in it. They ended with it. |

Changing a VRF's `rd`, router-id, label mode or encapsulation starts its
BGP again, as it does without BMP. The station reads the end of each
session under the old name and, once the neighbor is back, a Peer Up
under the new one.

**The routes of a VRF's neighbors.** What [The
Adj-RIBs-In](#the-adj-ribs-in) says of a neighbor holds for a neighbor
of a VRF: the two RIBs and the L flag, the UPDATE the router writes,
each change sent when it happens with the time, and a session's end as
one Peer Down. The first of the two is the one place these routes are
seen as received: the router has no `received-routes` command for a
VRF.

Only what a neighbor sent is a neighbor's. A route the VRF imports —
from another VRF or from a VPN route — redistributes or originates is in
the VRF's table, and in neither RIB of any neighbor.

**What a VRF's neighbors are sent.** What [The
Adj-RIBs-Out](#the-adj-ribs-out) says of a neighbor holds for a
neighbor of a VRF too: the O flag, a route reported when it is put in
the neighbor's table with the attributes outbound policy left it, a
withdraw when it is taken out, and nothing for a route sent again as it
was. What the VRF imports, redistributes or originates is in it, as it
is sent. It is the one place on the router these routes are seen: there
is no `advertised-routes` command for a VRF.

**The first pass.** When a session to the station opens, each VRF that
reports sends the RIBs of its own neighbors, as the default instance
sends those of its own: after the Peer Ups, without timestamps, each RIB
of each neighbor closed by an End-of-RIB per family — what they sent,
then what they are sent. The instances do
this side by side, so a station reads the routes of one neighbor between
those of another instance's; the header says whose each is.

A VRF that starts to report while the session is open — `bmp target`
committed under it — is sent the same way, by itself and on that
session: the Peer Ups of its neighbors, their routes from the tables,
the End-of-RIBs. Nothing of the other instances is sent again. What a
neighbor sent, or was sent, while its VRF did not report is in that pass,
once. A VRF
that stops reporting takes its neighbors' routes away with their Peer
Downs.

**Statistics Reports.** Each neighbor of the VRF that is Established
has a report in the VRF's part of a round, with the statistics [of a
neighbor](#statistics-reports), read in the VRF's tables. The VRF's
Loc-RIB has one after them where the session is shown it, with the
statistics of a Loc-RIB: the routes the VRF has selected. A VRF that
starts to report is in the next round that comes due.

### The Loc-RIB of a VRF

A target with `afi-safi <family> loc-rib` is sent the Loc-RIB of every
instance that reports to it: the default instance's, and that of each
VRF that names the target. A VRF's is the table `show bgp vrf <name>
ipv4` and `ipv6` show, the path marked `>` for each prefix: what its
neighbors sent and policy accepted, what it imports — from a VPN route
or from another VRF — and what it redistributes or originates.

A VRF has no [labeled unicast](#labeled-unicast), no
[VPN family](#vpn-ipv4-and-vpn-ipv6), no [EVPN](#evpn), no
[MUP](#mup), no [Flow Specification](#flow-specification) and no
[Link-State](#bgp-link-state). Where the
target is shown the Loc-RIB of one of those — `label-v4`, `label-v6`,
`vpnv4`, `vpnv6`, `evpn`, `mup`, `flowspec-ipv4`, `flowspec-ipv6` or
`link-state` — a VRF's Loc-RIB
is announced with the unicast families alone, and a target that is shown
no unicast Loc-RIB is not sent a VRF's at all.

Each is a peer of its own, of **peer type 3** like the default
instance's (RFC 9069 section 5.1), announced after the Peer Ups of the
VRF's neighbors:

| | The default instance | A VRF |
| --- | --- | --- |
| Peer distinguisher | Zero. | The one of the VRF's neighbors: its `rd`, or the number of its kernel routing table. |
| Table name | `global` | The VRF's name. |
| AS number and BGP identifier | The router's. | The router's AS, and the VRF's `router-id` — the router's when the VRF has none of its own. |
| The OPEN nobody sent | With the router's identifier. | With the VRF's. |

The routes, the first pass, the changes and the End-of-RIB are as [The
Loc-RIB](#the-loc-rib) says, read in the VRF's table. Two things are
the VRF's own:

- **A route that is no neighbor's has the VRF's router-id as its next
  hop.** What the VRF originates, redistributes or imports is in its
  table with that next hop (`::` for IPv6), as `show bgp vrf` has it,
  where the default instance says `0.0.0.0`. Of an imported route, the
  PE it came from, the route distinguisher and the label are in the VPN
  table, which a target is sent [when it is shown
  that](#vpn-ipv4-and-vpn-ipv6).
- **A name of more than 255 octets is not sent.** RFC 9069 has no room
  for it. The Peer Up then has no table name, and the distinguisher
  alone says whose table it is.

How the Loc-RIB of a VRF goes, each time as a **Peer Down** with reason
6 and the table's name:

| What happened | |
| --- | --- |
| `bmp target` was deleted under the VRF | After the Peer Downs of its neighbors (reason 5). |
| The VRF's BGP was deleted | After the Peer Downs of its neighbors (reason 2). |
| The VRF's BGP started again — its `rd`, router-id, label mode or encapsulation changed, or the router's AS or router-id | The Peer Down of the table as it was announced, after those of its neighbors (reason 2), then a Peer Up as it now is and every route again. |

> **A VRF with `rd 0:0` sends no Loc-RIB.** A distinguisher of zero
> says the default instance, and a station would take the two tables
> for one. The VRF's neighbors are reported all the same, as peer type
> 1. A VRF whose router-id is not known — it has none, and neither has
> the router yet — sends none either, until it has one.

## When the session fails

BMP has no way to resume. A new session starts from nothing: the
Initiation, a Peer Up for every session that is up — those of the VRFs
that report among them — and every RIB the station is shown from its
first route — the Adj-RIBs-In, then the
Loc-RIB. The Statistics Reports begin again one interval later.

The first attempt after a failure waits `min-retry`. Each one after that
waits twice as long, up to `max-retry`. A session that lasted a minute
or more was a working one, and the wait starts at `min-retry` again
after it. A station that accepts the connection and drops it is
therefore not dialed in a loop.

A connection attempt gives up after 30 seconds. TCP keepalives are sent
on an idle session, so a station that vanished is noticed while there is
nothing to tell it.

## A station that does not keep up

The router never waits for a station. What a session has not yet been
sent sits in a queue of 65,536 events, each a reference to data BGP
already holds. If the queue fills, the session is closed and counted as
an overrun; a Termination with reason 2 is sent first, if the station
takes it within two seconds. The station is dialed again after the wait,
which an overrun never shortens, and is told everything again. A slow
station costs a bounded amount of memory and no BGP convergence time.

The first pass over the tables — the Adj-RIBs-In and the Loc-RIB —
cannot fill the queue. It takes at most half of it, a thousand routes at
a time between BGP's other work, and waits while the station catches up;
a full table from every neighbor is simply sent at the station's pace.
The default instance and the VRFs that report share that half between
them.
Changes are different: they are queued as they happen, so a station too
slow for the rate at which the tables change is reset and starts over.

## Changing a target

- `min-retry`, `max-retry` and `stats-interval` take effect without
  touching the session.
- `address`, `port` or `source-address` closes the session with a
  Termination and opens one to the new station at once.
- Adding or removing something under `afi-safi` — a family, or one of
  `adj-rib-in-pre`, `adj-rib-in-post` and `loc-rib` — does the same, to
  the same station: a station cannot be told that a table it was
  promised is no longer coming, so it is told everything again on a new
  session.
- `delete router bgp bmp target <name>` closes it for good.

## Show

`show bgp bmp` lists the targets:

```
Peers reported up: 2

BMP target collector1
  State: up for 01:02:05
  Monitoring station: 192.0.2.10 port 5000
  Local endpoint: 192.0.2.1:40000
  Retry: 30 to 720 seconds
  Sessions: 2 opened, 1 failed connects, 0 overruns
  Last close: 1d01h01m ago, the monitoring station closed the connection
  Monitoring: ipv4 adj-rib-in-pre, ipv4 adj-rib-in-post, ipv4 loc-rib, ipv4 adj-rib-out-post, ipv6 loc-rib
  Adj-RIB-In: initial dump complete, 1840922 routes
  Adj-RIB-Out: initial dump complete, 920417 routes
  Loc-RIB: initial dump complete, 920417 routes
  Statistics: every 60 seconds, 0 rounds skipped
  Sent: 2 initiation, 4 peer up, 1 peer down, 2762011 route monitoring, 183 statistics report, 0 termination, 213614973 octets
  Queued: 0, at most 32768 of 65536
```

- **State** is `idle` (no `address` or no `port`), `connecting`,
  `waiting` (with the seconds until the next attempt) or `up`.
- **Peers reported up** is the number of Established sessions of the
  default instance a station is told of.
- **Sessions**, **Sent** and **Last close** count from when the target
  was configured, across its sessions.
- **Monitoring** is what the station is shown besides sessions; a
  target with no `afi-safi` says `sessions only`.
- **Adj-RIB-In** is there while the session is up and shown an
  Adj-RIB-In: whether the first pass over the neighbors' tables is
  `running` or `complete`, and how many routes that pass has sent. It
  speaks of the default instance's neighbors; the first pass of a VRF is
  not in it.
- **Adj-RIB-Out** is the same for what the default instance's
  neighbors are sent, while the session is shown an Adj-RIB-Out; the
  first pass of a VRF is not in it.
- **Loc-RIB** is there while the default instance's Loc-RIB is
  announced on the session: whether its first pass is `running` or
  `complete`, and how many routes that pass has sent. The Loc-RIB of a
  VRF is not in it.
- **Statistics** is there when `stats-interval` is set: the interval,
  and how many rounds of Statistics Reports were due and not sent since
  the target was configured — the default instance's part of a round,
  or a VRF's.
- **Queued** is what the current session has not been sent yet, then the
  most it has held at once and the size at which the session is reset.
  It is 0 on a station that keeps up. The first pass over a large table
  takes it to half and no further.

A VRF with `bmp target` has a line of its own under the first, with
the number of its sessions reported up, the targets they are reported
to, and the peer type and distinguisher its neighbors are named with:

```
Peers reported up: 2
VRF blue: 1 peers reported up to collector1, as peer type 2 with distinguisher 1002
VRF green: not reported, it has no route distinguisher and no kernel device
VRF red: 3 peers reported up to collector1, as peer type 1 with distinguisher 65000:1; no target named collector9
```

`no target named` lists the names under the VRF's `bmp target` that no
target of `router bgp bmp` has.

With `-j` / `--json` the same is an object with `peers_up`, a `vrfs`
array when a VRF reports, and a `targets` array, the times in whole
seconds.

## Tracing

`router bgp tracing bmp` logs each session to a station as it opens and
as it closes, with the reason. An overrun is logged as a warning whether
or not tracing is on. See [Conditional Tracing](ch-02-10-bgp-tracing.md).

## Coming from FRR

| FRR | zebra-rs |
| --- | --- |
| `bmp targets NAME` | `bmp target NAME` |
| `bmp connect HOST port P min-retry A max-retry B` | `address HOST`, `port P`, `min-retry`, `max-retry` |
| `bmp connect … source-interface IFNAME` | `source-address <ip>`: an address, not an interface |
| `bmp monitor ipv4 unicast pre-policy` | `afi-safi ipv4 { adj-rib-in-pre; }` |
| `bmp monitor ipv4 unicast post-policy` | `afi-safi ipv4 { adj-rib-in-post; }` |
| `bmp monitor ipv4 unicast loc-rib` | `afi-safi ipv4 { loc-rib; }` |
| `bmp monitor ipv6 unicast …` | the same under `afi-safi ipv6` |
| `bmp monitor ipv4 vpn …`, `bmp monitor ipv6 vpn …` | the same under `afi-safi vpnv4`, `afi-safi vpnv6` |
| `bmp monitor l2vpn evpn …` | the same under `afi-safi evpn` |
| `bmp stats interval MS` | `stats-interval <seconds>` |
| `bmp targets` under `router bgp AS vrf NAME`, `bmp import-vrf-view NAME` | `bmp target NAME` under `router bgp vrf NAME`, naming a target of the default instance: one session carries the default instance and the VRFs |
| `bmp mirror`, `bmp listener` | not yet |

FRR takes `min-retry`, `max-retry` and the statistics interval in
milliseconds. zebra-rs takes seconds.
