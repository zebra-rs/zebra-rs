# `redistribute kernel` in the default BGP instance, and `redistribute dhcp`

**Status: all seven PRs of §7 are built. Decided on
2026-12-22: DHCP routes are not kernel routes and get a source of their
own (D1), no protocol redistributes `proto bgp` kernel routes (D5),
scope-link routes are typed by protocol number (D6), and IS-IS is in scope
(§5.4). D2, D3 and D4 were proposals, and are built as proposed. §2 is
what there was before the first of them.**

Issue [#2919](https://github.com/zebra-rs/zebra-rs/issues/2919) asks for
`redistribute kernel` under `router bgp afi-safi ipv4|ipv6`, which exists
only per VRF today. It also asks whether DHCP routes belong to it. They do
not: this document gives them their own source, `redistribute dhcp`, in
every protocol that redistributes.

```text
router bgp {
  afi-safi ipv4 {
    redistribute {
      kernel { policy KERNEL-OUT; metric 0; }
      dhcp   { policy DHCP-OUT; }
    }
  }
}
```

This is also the `redistribute dhcp` item of phase P5 in
[`dhcp-client.md`](dhcp-client.md).

---

## 1. Goals and non-goals

**Goals**

- `redistribute kernel` in the default BGP instance, for IPv4 and IPv6,
  with the `policy` and `metric` of the other sources.
- `redistribute dhcp`: every route `show ip route` lists as `D`, whether
  zebra-rs's own DHCP client installed it or another program did.
- `redistribute kernel` never announces a DHCP route, in any protocol.
- zebra-rs never originates a route that BGP installed, its own from an
  earlier run included.

**Non-goals**

- Redistributing the RA host's routes (`RibType::Ra`, shown `A`). They
  stay out of every source, as today.
- Policy and metric leaves for the per-VRF BGP sources. No source has
  them there yet.
- `redistribute table <id>` outside OSPFv2.

---

## 2. What is there today

### 2.1 How a kernel route gets its type

`route_from_msg_with` (`fib/netlink/handle.rs`) types a route the kernel
reports. This was checked by adding routes to a namespace with a zebra-rs
built on 2026-12-21 running (it reports 26.12.3; the decoder and the
redistribute code are the same in 26.12.4):

| Route added with `ip route add` | `show ip route` | Taken by |
|---|---|---|
| `… via G` (`proto boot`), `… via G proto static` | `K` | `redistribute kernel` |
| `… via G proto bgp` | `K` | `redistribute kernel` |
| `… via G proto ra` | `K` | `redistribute kernel` |
| `… via G proto dhcp` | `D` | nothing |
| IPv4 `… dev X`, also with `proto dhcp` (scope link) | `C` | `redistribute connected` |
| IPv6 `… dev X` | `K` | `redistribute kernel` |
| IPv6 `… dev X proto dhcp` | `D` | nothing |

`D` covers two RIB types:

- **`RibType::Dhcp`**: a `proto dhcp` route zebra-rs did not install, such
  as systemd-networkd's, or a delegated-prefix route of insomnia's DHCPv6
  server. Distance 0, learned, never installed.
- **`RibType::DhcpClient`**: a route of zebra-rs's own DHCP client.
  Distance 210 by default, installed as `proto dhcp`. It is the default
  route, a classless route, or the unreachable route that holds a
  delegated prefix.

### 2.2 Who can redistribute what

| Consumer | `kernel` | `dhcp` | `policy` / `route-map` |
|---|---|---|---|
| BGP, default instance | no | no | applied |
| BGP, VRF | yes | no | no leaf |
| OSPFv2, OSPFv3, default instance | yes | no | applied |
| OSPFv2, OSPFv3, VRF | no | no | no leaf |
| IS-IS | no | no | stored, never read until PR 5 (§5.4) |

### 2.3 What FRR does

Read from `zebra/rt_netlink.c`, branch `stable/10.4`:

- `RTPROT_DHCP` has no case of its own, so a DHCP route is a kernel route
  and `redistribute kernel` announces it.
- `RTPROT_BGP` maps to `ZEBRA_ROUTE_BGP`: a `proto bgp` route is not a
  kernel route, whoever installed it.
- The route's scope is not looked at, so a scope-link route another
  program added is a kernel route.

---

## 3. Decisions

### D1. DHCP routes are their own source (decided)

`redistribute kernel` is `RibType::Kernel` and nothing else;
`redistribute dhcp` takes the DHCP routes.

- **They are different things to an operator.** Kernel routes are what a
  CNI, keepalived or a script added. DHCP routes on a WAN are mostly the
  provider's default route. Announcing the first should not announce the
  second by surprise.
- **`show ip route` already tells them apart**, as `K` and `D`. The
  source names then match the codes.
- **It costs no existing user anything.** No source takes `D` routes
  today, so no configuration changes its meaning.
- **It differs from FRR.** Someone who moves from FRR and relies on
  `redistribute kernel` for DHCP routes adds one line. The book says so.

### D2. `dhcp` is both the learned and the client's own routes

One source covers `RibType::Dhcp` and `RibType::DhcpClient`.

- The operator sees one code, `D`. Which program runs the DHCP client is
  a detail that can change (systemd-networkd today, `address dhcp`
  tomorrow) without the routing policy changing.
- Splitting them later stays possible, as a filter leaf under `dhcp`.
  A prefix-set in the policy covers the known cases until then.

### D3. The RIB joins the two types, not each protocol

The redistribute layer (`rib/redist.rs`) treats a `DhcpClient` route as
`Dhcp`. A subscriber asks for `RibType::Dhcp` and is only ever told
`RibType::Dhcp`.

The alternative is for each protocol to subscribe to both types. It was
rejected because of the handover between them:

- `notify_v4_delta` walks a subscriber's rows in `RibType` order. When a
  prefix moves from `DhcpClient` to `Dhcp`, the subscriber gets *Add
  (Dhcp)* and then *Del (DhcpClient)*. A consumer that keeps one object
  per prefix takes the late Del for the end of the route. OSPF does
  exactly that today (§5.3).
- With one type, a handover is a change within one row: nothing is sent
  when the next hop, metric and interface are equal, and Del before Add
  when they are not.
- Each consumer adds one type to its tables instead of two.

### D4. A default route is announced like any other route

`redistribute dhcp` with no policy announces `0.0.0.0/0` when a lease
gives one. The other sources do not filter the default either
(`redistributable_v4` drops loopback and link-local only), and an edge
router that hands its leased default to the rest of the network is a
normal use of the command. The book shows the policy that keeps the
default in.

Only a **selected** route is redistributed. A leased default at distance
210 that loses to a static or learned default is not announced.

### D5. `redistribute kernel` leaves out `proto bgp` routes (decided)

A main-table `proto bgp` route is not zebra-rs's to claim unless
`--claim-main-bgp` is given, so it comes in as `Kernel` at distance 0
(§2.1). Without an exclusion, `redistribute kernel` in the default
instance would do this:

1. zebra-rs stops and leaves its BGP routes in the kernel. The same holds
   for an FRR bgpd that zebra-rs replaces, which is the case in #2919.
2. The next run reads them as kernel routes and originates each of them
   as its own, with weight 32768. They beat the same routes learned from
   the neighbors.
3. The server now announces other servers' prefixes as its own, and keeps
   doing so after their real origin withdraws them.

OSPF's `redistribute kernel` has the same problem today: it announces an
earlier run's BGP routes as AS-External LSAs.

So no protocol redistributes them, with or without `--claim-main-bgp`.
FRR's `redistribute kernel` does not announce them either. For OSPF this
changes what existing configurations announce: one that carries another
bgpd's routes into OSPF this way stops doing so. It needs an upgrade note.

They stay in the RIB, and only `redistribute` leaves them out. Next-hop
tracking over an underlay bgpd needs them, and OSPF's
`default-information originate` still counts such a default route.

The other routes zebra-rs installs need nothing new:

| Protocol number | At startup | Later |
|---|---|---|
| `zebra`, `ospf`, `isis` | a leftover of its own type, never `Kernel` | an echo of an installed route is dropped |
| `dhcp`, `ra` of zebra-rs | the route record names them: `DhcpClient`, `Ra` | an echo of an installed route is dropped |
| `ra` of another program | `Kernel` | `Kernel`, announced (as in FRR) |

### D6. Type by protocol number, not by scope (decided, separate PR)

An IPv4 route with scope link is typed `Connected` whatever its protocol
number, so a CNI's `10.244.0.12 dev lxc0` is announced by
`redistribute connected` and not by `redistribute kernel`. A
`proto dhcp` host route to the gateway goes the same way. IPv6 has no
such rule, so the same route is `K` there.

Only `RTPROT_KERNEL` routes with scope link stay `Connected`. Every other
route keeps the type of its protocol number: `K`, or `D` for `proto dhcp`.

This matters to #2919, whose use case is container networking. It works
without it only because the reporter redistributes `connected` as well.
A configuration with `redistribute connected` alone stops announcing such
routes, so this is a PR of its own with an upgrade note. §5.6 has what
depended on the old type.

---

## 4. Configuration

### 4.1 Default BGP instance

`zebra-bgp-redistribute.yang`, grouping `bgp-afi-safi-redistribute`: two
presence containers beside `static`, each with `bgp-redist-common`
(`policy`, `metric`). The `ext:non-empty` text of `redistribute` names
them too.

| Path | Type |
|---|---|
| `/router/bgp/afi-safi/redistribute/kernel` | presence container |
| `/router/bgp/afi-safi/redistribute/kernel/policy`, `/metric` | leaf |
| `/router/bgp/afi-safi/redistribute/dhcp` | presence container |
| `/router/bgp/afi-safi/redistribute/dhcp/policy`, `/metric` | leaf |

The semantics are those of `static`: all four families (`ipv4`, `ipv6`
and labeled unicast), a policy name that does not resolve denies every
route, weight 32768, and the RIB metric as MED unless `metric` is set.

The RIB metric of a DHCP route depends on who installed it: 0 for
zebra-rs's client, the kernel priority for another program (often 100 or
1024). `metric` makes the MED independent of that.

### 4.2 The other consumers

| Consumer | New | Leaves |
|---|---|---|
| BGP VRF, `afi-safi ipv4\|ipv6 redistribute` | `dhcp` | none, as its siblings |
| `router ospf`, `router ospfv3` | `dhcp` | `metric`, `metric-type`, `route-map` |
| `router isis afi-safi redistribute` | `dhcp` | those of `isis-redist-common` |

A leased default in a VRF goes to every PE that imports the VRF's route
target, and there is no policy leaf to stop it. The book says so.

### 4.3 Example: announce a delegated prefix, keep the default in

```yaml
prefix-set:
- name: DEFAULT-V6
  prefixes:
  - prefix: ::/0
    le: 0
policy:
- name: DHCP-OUT
  entry:
  - number: 10
    action: deny
    match:
      prefix-set: DEFAULT-V6
  - number: 20
    action: permit
router:
  bgp:
    afi-safi:
    - name: ipv6
      redistribute:
        dhcp:
          policy: DHCP-OUT
```

`le: 0` limits the entry to the default route itself: a prefix-set entry
without `le`, `eq` or `ge` matches every longer prefix too, which for
`::/0` is every route.

The delegated prefix is in the RIB as the client's unreachable route, so
the whole prefix is announced once, however many LANs are numbered from it.

---

## 5. Implementation

### 5.1 RIB

`rib/redist.rs`:

- `fn redist_rtype(rtype: RibType) -> RibType`: `DhcpClient` gives
  `Dhcp`, every other type itself.
- Use it where an entry's type is compared or reported: `pick_entry`
  (the initial walk), `entry_for_subscriber_v4|v6` (changes) and
  `entry_for_default_v4|v6` (the default watch).
- `selected_changed_v4|v6` keep comparing the real type. They only
  decide whether to look; the per-row comparison decides what to send.

For D5, `rib/types.rs` gets `RibSubType::KernelBgp`, which the netlink
decoder sets on a `proto bgp` route that is not a leftover. `row_admits`,
which `pick_entry` and `entry_for_subscriber_v4|v6` ask, takes no entry
that has it, so no protocol needs a filter of its own.
`entry_for_default_v4|v6` do not skip it. A VRF table never holds one: the
decoder drops `proto bgp` there.

### 5.2 BGP

- `BgpRedistSource::Dhcp`, in `REDIST_SOURCES`, `wire_rtype`,
  `Bgp::redist_source` and `redist_source_rtype` (VRF).
- **`redist_remote_id` in both `bgp/route.rs` and `bgp/vrf/inst.rs`:
  `Dhcp => 6`.** The fallback is 0, which is the identity of a `network`
  statement: a type left out there would overwrite the `network` row for
  the same prefix without any error. The ids below 16 are reserved for
  this, so 6 was free.
- Handlers for `kernel` and `dhcp`: presence, `policy`, `metric`, each a
  one-line wrapper like those of `static`. For the VRF, `dhcp` in both
  families.

The rest is generic over the source: the shared subscription per AFI,
the policy watch, the replay at commit end, and RIB sharding.

### 5.3 OSPF: fix the handover first (built)

OSPFv2 lost the AS-External LSA of a prefix that moves between two
redistributed sources in one direction. Seen on the build of §2.1 with
`redistribute kernel` and `static`:

1. A static route is announced.
2. A kernel route for the same prefix takes over. The RIB sends *Add
   (Kernel)*, then *Del (Static)*.
3. On the Del, `as_external_redist_sync_all` asks every source in turn.
   Kernel finds its LSA in place; static then flushes the LSA of the
   prefix, which is the same one.
4. The prefix is selected and redistributed, but has no LSA. It came back
   only when the kernel route was removed.

OSPFv3's `as_external_redist_sync_v3` had the same structure and lost its
LSA the same way.

`redistribute dhcp` would hit this in an ordinary case: a leased default
(210) that a static default (1) takes over gives *Add (Static)*, *Del
(Dhcp)*. So the fix came first, the same in both versions:

- `as_external_wanted` decides what the one LSA for a prefix says, over
  everything that can want it: `default-information originate`, then
  `redistribute table`, then the sources. That is the order in which the
  last writer won before.
- A row that takes a prefix up or is done with it calls
  `as_external_settle`, which originates what that function says, or gives
  the LSA to the NSSA translation that has it, or flushes it.
- An NSSA translation that ends leaves an LSA a row wants as well.
- An LSA of `redistribute table` that a neighbor sends back counts as this
  router's own; it was flushed.

After it, `dhcp` is one `ospf_redist_handlers!` (and
`ospfv3_redist_handlers!`) block, the YANG container, and `Dhcp => 6` in
`redist_rtype_ident`, whose fallback is a shared 0 as well.

**Two ASBRs with a leased default each** (seen on a live pair): a lease has
distance 210, OSPF 110, so each router prefers the default the other
announces. The two pointed at each other for 3 seconds, then one withdrew
its own and used the other's uplink. With `default-route-distance` 100 on
both, each kept its own. This is what the distances say, for any source
above 110, and not special to `dhcp`; the book describes it.

### 5.4 IS-IS: apply the policy first (built)

`redistribute <source> policy <name>` in IS-IS stores the name and
nothing reads it, so it filters nothing. With `dhcp` that would mean a
leased default in the LSP although the configuration denies it. The leaf
has to work before the source is added. BGP's rule should hold: a name
that does not resolve denies everything.

This changes existing configurations that name a policy, so it needs an
upgrade note.

As built:

- The binding is BGP's: `PolicyType::Redistribute`, with one watch per
  family and source, and the definition kept in the row. The policy runs
  when the LSP is built (`collect_redist_entries`).
- The evaluation is OSPF's, moved to `policy/redist.rs` for both. It did
  not look at `match tag`, so an entry with one took every prefix. Such an
  entry is passed over now, in OSPF too.
- A commit deletes a container before its leaves, and each leaf brought
  the row of the source back. Configured again, the source was not asked
  for, and its routes were missing until a restart.

### 5.5 IS-IS: `redistribute dhcp` (built)

- A source like the other four, with their leaves, in the default
  instance and in the one of a VRF.
- No handover work was needed. IS-IS keeps the routes by source and
  prefix, and builds the LSP from all of them, so the late Del of the old
  source removes nothing of the new one.
- Two routers that each redistribute a leased default (distance 210) take
  each other's (115) and withdraw their own. In a lab they did so in step
  when they came up together: 14 to 16 changes in 47 s, paced by the LSP
  generation interval, then stable. OSPF took about 3 s. With the second
  one configured 12 s later, or `default-route-distance 100` on both, there
  was no change at all. The book describes it. It is the same for any
  source with a distance above 115.

### 5.6 Scope-link routes (built)

The decoder types such a route `Connected` only under `RTPROT_KERNEL`.
Four things relied on the type of the others:

- **Next hops resolve through them.** A static or BGP route through a
  container's address, or through the gateway a cloud's DHCP client adds a
  host route for, resolved because the host route was `Connected`: next-hop
  groups do not follow a kernel route. The decoder names the interface in
  the entry's `Nexthop::Link`, and `RibEntry::on_link` tells such an entry
  and a connected one from the rest. Resolution and next-hop tracking ask
  it, not the type.
- **FPM.** SONiC gets the connected routes and no kernel route. It keeps
  getting these.
- **The subnet of an interface.** Another program can add it a second time
  (`ip route append`, or with a metric). At equal distance and metric a
  `Kernel` entry precedes a `Connected` one; one with no gateway does not.
  Deleting the second route used to take the connected route with it. That
  no longer happens.
- **Two routes for one prefix on two interfaces.** A deletion is matched by
  the interface, as it was.

IPv6 is unchanged. The kernel reports no scope for it, so an IPv6 `dev X`
route is `K` as before, and as before no next hop resolves through it.

### 5.7 Routes that go with their interface (built)

Found while testing PR 7. Linux reports a route that is deleted, and an IPv6
one it drops with its interface, but not an IPv4 one it drops that way. The
RIB kept those, and every protocol went on announcing them: the host route of
a container long gone, for one.

`rib/link_loss.rs` draws the conclusion from what Linux does report, and takes
the routes out as if each had been reported. What goes when, measured on
Linux 6.8:

| Event | Reported as | Route with its own next hops | Next-hop objects |
|---|---|---|---|
| Set down | the link, without `IFF_UP` | gone, unless a leg is alive | gone |
| Moved into or out of a VRF | the link, down and up | as above | gone |
| Carrier lost | the link, with `IFF_UP` | stays | gone |
| Last IPv4 address deleted | the address | gone, unless a leg is alive | stay |
| Deleted | the link | gone, also with a live leg | gone |

- **All tables.** Main, the VRFs', and those kept for `redistribute table`.
- **In the order of the kernel's messages.** `Message::LinkDown` is queued
  behind them, and by the time it is handled the interface can be up and the
  route added again. It also means loss of carrier as much as set down.
- **No new dump.** Listing the routes again on each event would need no such
  rules, but a router with a full table and hundreds of containers would list
  a million routes for each that stops.
- **Next-hop objects are followed themselves** (`rib/nexthop_object.rs`,
  added after). A route through one goes with it, also when somebody deletes
  it (`ip nexthop del`), and Linux reports the object only. A group loses the
  member and goes on; its routes lose the leg, which is not reported for IPv6
  either. An object that went with its interface does not come back with it,
  and that it went is not reported at all. The RIB keeps the objects of other
  programs, and an earlier run's, to know all that. Ours it does not keep:
  they come and go with BGP's routes, and must not cost a look through the
  tables each.
- **One route is still missed**: one whose preferred source address (`src`)
  is deleted while the interface has another, on a kernel that does not
  report it. 6.8 does, older ones did not.

---

## 6. Tests

**Unit**

- `rib/redist.rs`: a `Dhcp` row gets both types as `Dhcp`; a `Kernel` row
  gets neither; a handover with equal content sends nothing; one with
  another next hop sends an Add alone; the same for the default watch. A
  `KernelBgp` route is sent to no subscriber, but to the default watch.
- `fib/netlink/handle.rs`: `proto bgp` in the main table is `KernelBgp`;
  every other learned route is `Default`.
- `bgp/tests/redist_policy.rs`: the ident round trip covers `Dhcp`;
  `redist_remote_id` is not 0 and is distinct for every source.
- OSPFv2 and OSPFv3: a prefix that moves between two sources keeps its
  LSA, in both directions.
- `rib/tests/scope_link.rs`: the type of a scope-link route under each
  protocol number; what §5.6 lists.
- `docs/schema-paths.txt` and `docs/handler-paths.txt`, which a test
  compares with the code.

**BDD**

| Feature | What it shows |
|---|---|
| `bgp_redistribute_kernel` | `proto boot` and `proto static` routes, IPv4 and IPv6, reach the neighbor and go when deleted; `policy` and `metric` apply; a `proto bgp` route, a `proto dhcp` route and a zebra-rs static do not go out |
| `bgp_redistribute_kernel_restart` | after a kill and restart without `--claim-main-bgp`, the BGP route the first run left in the kernel is not originated |
| `ospfv2_redistribute_kernel`, `ospfv3_redistribute_kernel` | a `proto boot` route has an LSA, a `proto bgp` route has none |
| `ospfv2_redistribute_source_change`, `ospfv3_redistribute_source_change` | a prefix that moves from static to kernel and back is announced with the metric of the source that has it |
| `bgp_redistribute_source_change` | a prefix that moves between kernel, static and OSPF, in either direction, is not withdrawn from a BGP neighbor, with ADD-PATH or without |
| `kernel_route_scope_link` | an IPv4 `dev X` route is `K`, and `D` with `proto dhcp`; each source announces its own; static routes resolve through both; the interface's own prefix stays `C` |
| `bgp_redistribute_dhcp` | a learned `proto dhcp` route and a real lease (dnsmasq, as in `dhcp_client`) both go out; a release withdraws; `redistribute kernel` alone announces neither |
| `bgp_vrf_redistribute_dhcp` | a lease in a VRF is exported to VPNv4 |
| `ospfv2_redistribute_dhcp`, `ospfv3_redistribute_dhcp` | the LSA appears, and stays when a static route takes the prefix over |
| `isis_redistribute_dhcp` | the prefix is in the LSP; a denied default is not |

Each "does not go out" step follows a step that waits for a route of the
same burst to arrive, so that it cannot pass on an empty table.

---

## 7. Phases (one PR each)

| PR | Content | Depends on |
|---|---|---|
| 1 (built) | The RIB redistributes no `proto bgp` kernel route (D5), which changes OSPF. `redistribute kernel` in the default BGP instance. A book chapter on BGP redistribution. Closes the main request of #2919 | – |
| 2 (built) | The `dhcp` source in the RIB (D2, D3), and in BGP: default instance and VRF. Answers the DHCP question of #2919 | 1 |
| 3 (built) | OSPFv2 and OSPFv3 keep the LSA when a prefix changes source (§5.3). A bug fix on its own | – |
| 4 (built) | `redistribute dhcp` in OSPFv2 and OSPFv3 | 2, 3 |
| 5 (built) | IS-IS applies the redistribute `policy` (§5.4) | – |
| 6 (built) | `redistribute dhcp` in IS-IS, default instance and VRF (§5.5) | 2, 5 |
| 7 (built) | Type scope-link routes by protocol number (D6, §5.6) | – |
| 8 (built) | Drop the IPv4 routes Linux drops with an interface (§5.7). A bug fix on its own | – |
| 9 (built) | Drop the routes Linux drops with a next-hop object (§5.7). A bug fix on its own | 8 |

PR 1 is enough for the reporter's lab test, provided they keep
`redistribute connected` for the scope-link routes until PR 7.

Upgrade notes: PR 1 (OSPF, D5), PR 5 (a policy IS-IS ignored starts to
filter) and PR 7 (D6). The others add configuration only, or fix a bug.

### The acceptance list of #2919

| Asked for | Where |
|---|---|
| `kernel` commits for `ipv4` and `ipv6`, and is in `schema-paths.txt` | PR 1 |
| `proto boot` and `proto static` routes are advertised and withdrawn | PR 1 |
| Routes zebra-rs installed are not re-originated | PR 1 (D5) |
| `policy` and `metric` work as for `static` | PR 1 |
| A BDD scenario for the default instance | PR 1 |
| Another daemon's `proto bgp` routes | left out (D5) |
| DHCP routes | their own source (D1), PR 2 |

---

## 8. Questions, closed 2026-12-22

1. ~~Scope-link routes: change the type, or document it?~~ Change it (D6).
2. ~~Should OSPF's `redistribute kernel` leave out `proto bgp` routes
   too?~~ Yes, the same rule for every protocol (D5).
3. ~~Is IS-IS in scope?~~ Yes: the policy first (PR 5), then `dhcp`
   (PR 6). A `kernel` source for IS-IS was not asked for and is not
   planned here.
