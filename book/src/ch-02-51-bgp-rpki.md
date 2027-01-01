# RPKI Origin Validation

The RPKI tells a router which AS may originate a prefix. A network signs
a ROA for its address space; a validator (Routinator, StayRTR,
rpki-client, …) checks the signatures and hands the router the result as
a list of **VRPs**, Validated ROA Payloads: a prefix, the longest length
it may be announced at, and the AS that may announce it. The router
compares every route it receives with that list (RFC 6811) and gives it
one of three states:

| State | |
| --- | --- |
| `valid` | A VRP covers the prefix, names the route's origin AS, and allows the route's length. |
| `invalid` | VRPs cover the prefix, and none of them does that: another AS announces it, or it is announced more specifically than its owner allows. |
| `not-found` | No VRP covers the prefix. Most of the Internet's address space that is not signed. |

zebra-rs learns VRPs from validators over the RPKI-to-Router protocol
(RTR, RFC 8210) and from its own configuration. The state is a mark on
the route and nothing else: **no route is dropped, and none is
preferred, until a policy says so** (RFC 8481). The usual policy drops
`invalid` and leaves the rest alone.

A validator that speaks version 2 of RTR sends **ASPA records** as
well: which ASes a customer AS names as its providers
([below](#aspa-records)). With them zebra-rs verifies the AS_PATH of
the routes of the neighbors it has been told its relationship to, and
marks each with what that came to
([Verifying the AS_PATH](#verifying-the-as_path)). That mark is for a
policy to act on too.

```
rpki {
  cache rtr1 {
    address 192.0.2.10;
    port 3323;
  }
  cache rtr2 {
    address 2001:db8::10;
    port 8282;
  }
  static 203.0.113.0/24 {
    origin-as 65001;
  }
}

policy RPKI-IN {
  entry 10 {
    action deny;
    match {
      rpki invalid;
    }
  }
  entry 20 {
    action permit;
  }
}

router bgp {
  neighbor 198.51.100.1 {
    afi-safi ipv4 {
      policy {
        in RPKI-IN;
      }
    }
  }
}
```

There is nothing to turn on under `router bgp`. As soon as `rpki` has a
cache or a static entry, every route of the families below is given its
state, in the default instance and in every VRF.

## What is validated

- **IPv4 unicast and IPv6 unicast routes received from a neighbor**, eBGP
  and iBGP alike, of the default instance and of every `router bgp vrf`.
  All of them are validated against the one list of VRPs the router has.
- **IPv4 unicast and IPv6 unicast routes the router originates itself**
  — a `network`, a redistributed route — of the default instance and of
  every `router bgp vrf` (RFC 8481 section 4). Such a route has no
  AS_PATH: its origin AS is the router's own. See
  [The routes the router originates](#the-routes-the-router-originates).
- **Labeled-unicast routes** (`afi-safi label-v4`, `label-v6`), received
  from a neighbor or originated (a `network` under the family, a
  redistributed route), in the default instance. The policy that reads
  their state is the `policy in` or `out` of that family, and a change
  of VRPs is followed as for unicast. Their AS_PATH is not verified
  against ASPA records (see [Which routes are
  verified](#which-routes-are-verified)).
- A route of any other address family (VPN, EVPN, flowspec, …) is
  `not-found`.
- A route imported into a VRF from VPNv4 or VPNv6 was neither received
  from a neighbor there nor originated there, and is `not-found` in that
  VRF. Validation happens where the route was learned.

The **origin AS** of a route is the last AS of its AS_PATH. For a route
with an empty AS_PATH, or one that ends in a confederation segment, it
is the router's own AS. A route whose AS_PATH ends in an AS_SET has no
origin AS: it is `invalid` if a VRP covers its prefix and `not-found` if
none does.

A VRP for **AS 0** matches no route (RFC 7607). It is how the holder of
address space says that nobody may announce it: every route in it is
`invalid`, unless another VRP makes it `valid`.

## Acting on the state

`match rpki` is a policy match like any other (see
[Match](ch-05-02-policy-match.md#match-rpki)):

```
policy RPKI-IN {
  entry 10 {
    action deny;
    match {
      rpki invalid;
    }
  }
  entry 20 {
    action permit;
    match {
      rpki valid;
    }
    set {
      local-preference {
        set 200;
      }
    }
  }
  entry 30 {
    action permit;
  }
}
```

The state takes no part in best-path selection by itself. A route that
is `invalid` and that no policy drops is used and advertised like any
other; `show bgp` marks it with `I`.

In an inbound policy the state is the one just computed for the route.
In an outbound policy it is the state the route has in the BGP table:
the one it was given when it was received, or, for a route the router
originates, when it was originated — unless the neighbor is sent the
route with another origin AS (see
[The state as the neighbor gets it](#the-state-as-the-neighbor-gets-it)).
On a neighbor inside a VRF the same policy works the same way.

## When the VRPs change

A cache sends changes as they happen, and a route that was `not-found`
this morning can be `invalid` this afternoon. When VRPs come or go,
zebra-rs runs the routes they cover through inbound policy again, from
what each neighbor sent: a route the policy dropped as `invalid` comes
back when it no longer is, and one that has become `invalid` is taken
out.

Nothing is asked of the neighbors for this. zebra-rs keeps what every
neighbor sent, whatever `soft-reconfiguration inbound` says, so **no
Route Refresh is sent when VRPs change** (RFC 9324). Only the prefixes a
changed VRP covers are looked at again.

## The routes the router originates

A `network` and a redistributed route have no AS_PATH while they are in
the router's own table, so their origin AS is the AS of `router bgp` —
in a VRF, the AS of that VRF's instance. With a VRP for
`192.0.2.0/24` that names AS 65001:

| The router | Its `network 192.0.2.0/24` is |
|---|---|
| in AS 65001 | `valid` |
| in AS 65002 | `invalid` |
| in AS 65001, and the network is `192.0.2.128/25` | `invalid`, unless the VRP's `max-length` is 25 or more |

`show bgp` on the router that announces a prefix therefore says whether
the ROAs let it. An `I` in front of one of the router's own networks
means that neighbors which drop invalid routes will drop this one: a
ROA is missing, names another AS, or has too short a max-length.

No inbound policy sees an originated route. A redistributed route can
be kept from being originated at all by the policy of its
`redistribute` row (`afi-safi ipv4 { redistribute { static { policy
NO-INVALID-OUT; } } }`), which sees the state it would have once
originated; see [Redistributed routes](ch-05-00-policy.md#redistributed-routes).
The policy that can act on the state of every originated route is a
neighbor's **outbound** one:

```
policy NO-INVALID-OUT {
  entry 10 {
    action deny;
    match {
      rpki invalid;
    }
  }
  entry 20 {
    action permit;
  }
}
```

Bound as the outbound policy of a neighbor's address family
(`afi-safi ipv4 { policy { out NO-INVALID-OUT; } }`), it keeps from that
neighbor every route that is `invalid` in the BGP table, the router's
own included. Without such a policy an invalid network is announced
like any other.

When VRPs change, the originated routes they cover get their new state
where they are. If an outbound policy of the address family has a
`match rpki`, each route whose state changed is also run through every
neighbor's outbound policy again: withdrawn from the neighbor whose
policy now turns it away, sent to the one whose policy now lets it out
(a neighbor whose policy lets it out either way may be sent it again,
unchanged). Without such a policy nothing is sent; the routes whose
state did not change are not looked at.

## The state as the neighbor gets it

The origin AS a route is stored with is the last AS of its AS_PATH, or
the router's own for a route it originates. Toward an eBGP neighbor the
path can end in another AS, which RFC 8893 calls the *effective origin
AS*:

| On the neighbor | The route is sent with the origin |
|---|---|
| [`local-as 65100 replace-as`](ch-02-30-bgp-local-as.md) | 65100 for a route the router originates: the substitute alone is put on the path |
| `remove-private-as` | for a path whose origin is private — of private ASes alone, or any with `all` — the last AS left once they are taken out, or the router's AS (with `replace-as` the router's AS stands in for each private one) |
| `as-override` | the router's AS for a route the neighbor's AS originated |

Toward such a neighbor, and where its outbound policy of the address
family has a `match rpki`, that policy reads the state of the route's
prefix and its effective origin AS: the route as the neighbor will get
it, after every change the neighbor's settings make to the AS_PATH.
With a VRP for `192.0.2.0/24` that names AS 65001 alone, a router in
AS 65001 holds its `network 192.0.2.0/24` as `valid`, and a neighbor
with `local-as 65100 replace-as` and `NO-INVALID-OUT` is not sent it:
there it would be originated by AS 65100, which the VRP does not
authorize. A second VRP that names AS 65100 sends it to that neighbor.

`local-as` without `replace-as` keeps the router's AS on the path
behind the substitute, so the origin stays the same. An iBGP neighbor
and a route server's client are sent the path as it is. Every other
neighbor, and one whose outbound policy has no `match rpki`, reads the
stored state; `show bgp` shows the stored state throughout.

When VRPs change, each neighbor that reads the state of the route as it
gets it is sent again the routes inside the prefixes that changed,
through its outbound policy: the state can change for it where the
stored one does not. With an egress task for IPv4 unicast
(`sharding peer-sharding`, or the per-group one) such a neighbor is
sent its whole IPv4 unicast table again.

## The validation state community

RFC 8097 defines an extended community that carries a route's
validation state from one router of an AS to the others: non-transitive
opaque, type `0x43`, sub-type `0x00`, the state in its last octet
(0 valid, 1 not-found, 2 invalid). `show bgp` shows it among a route's
extended communities as `rpki-state:valid`, `rpki-state:not-found` or
`rpki-state:invalid` (`rpki-state:<n>` for a number the RFC does not
define).

Without any setting zebra-rs keeps to the RFC's defaults:

- From an eBGP neighbor the community is dropped as the UPDATE comes
  in, without being looked at; the route's other extended communities
  stay.
- From an iBGP neighbor one instance is kept. A value above 2 is
  discarded, and logged with the neighbor's name; of the others, the
  greatest stays — `invalid` over `not-found` over `valid`.
- It is not sent to an eBGP neighbor: a route that carries it goes out
  to one without it.
- Toward an iBGP neighbor a route goes out with the community it came
  with, if any; this router does not put its own state in it.

Without a setting the community does not change the route's state: the
state is the one this router computes from its own VRPs.

### Sending the state

`send-state-community` on a neighbor puts this router's state of each
IPv4 and IPv6 unicast route it sends that neighbor in the community, as
RFC 8097 has a router do toward its iBGP neighbors:

```
router bgp {
  neighbor 192.0.2.2 {
    remote-as 65000;
    rpki {
      send-state-community;
    }
  }
}
```

- The route goes out with one community, saying the state — in place
  of any it came with, and after the neighbor's outbound policy.
- The state is that of the route as the neighbor gets it: the state of
  its prefix and of the last AS of the AS_PATH it is sent. That is the
  state in `show bgp` unless the session changes the origin AS
  (`local-as … replace-as`, `remove-private-as`, `as-override`; see
  [The state as the neighbor gets it](#the-state-as-the-neighbor-gets-it)).
- A route this router has no state for goes out as it is: while it has
  no VRPs, only a route whose state it took from its own community
  (`accept-state-community`) is sent with one.
- A change of the VRPs sends the neighbor the routes inside the
  prefixes it changed again, with their new state; when the last VRP
  goes, the routes go out again without the community.
- The setting is allowed toward an eBGP neighbor too, for an AS under
  the same administration (RFC 8097 §2). That neighbor drops the
  community unless it accepts it.
- A change of the setting on an established session sends the
  neighbor its routes again, with or without the community; the
  session is not reset.

Neighbors with and without the setting are in update groups of their
own (`show bgp update-group`).

A router that sends the state signals every change of it to its iBGP
neighbors: each change of a VRP is an UPDATE for each prefix it
covers.

### Taking the state from the community

A router with no VRPs of its own — no cache and no static VRP — can
take the state of a neighbor's routes from the community, as RFC 8097
allows "in the absence of validation state set based on local data":

```
router bgp {
  neighbor 192.0.2.1 {
    remote-as 65000;
    rpki {
      accept-state-community;
    }
  }
}
```

With `accept-state-community` on a neighbor:

- A route it sends with the community has the state the community
  says; a route without one is `not-found`. `match rpki` in the
  neighbor's inbound policy, `show bgp`'s state column and its detail
  line see that state. Routes from the other neighbors are `not-found`.
- As soon as the router has VRPs, it validates every route itself and
  the community is not read; when its last VRP goes, the routes of the
  neighbor have the state their community said again.
- From an eBGP neighbor the community is kept rather than dropped, and
  read like an iBGP neighbor's: one instance, the greatest state.
- The state is given as a route comes in. A change of the setting on an
  established session asks the neighbor for its routes again (Route
  Refresh, RFC 2918), in each family it has; a neighbor without Route
  Refresh is not asked, and its routes take the new setting as it sends
  them again. The session is not reset.

The setting is a statement of trust: the neighbor decides the state of
its routes. Set it only toward a router of your own that validates,
such as a route reflector with a cache.

`neighbor-group` and `vrf … neighbor` take `rpki
accept-state-community` and `send-state-community` too; a neighbor
without the statement takes its group's. `show bgp neighbor` says
`RPKI state community: accepted` and `RPKI state community: sent`.

## Caches

A `cache` is one validator, under a name of your choosing. The name is
what `show` and the log call it.

| Statement | Default | |
| --- | --- | --- |
| `address <ip>` | none | The cache, IPv4 or IPv6. Without one the cache is `idle (no address)`. |
| `port <1-65535>` | 323 | The TCP port. 323 is the port RTR was given; validators listen elsewhere by default (Routinator on 3323, StayRTR on 8282). |
| `vrf <name>` | the global table | The VRF the cache is reached through. See [below](#a-cache-in-a-vrf). |
| `source-address <ip>` | chosen by the kernel | The local address of the connection. It must be of the family of `address`. |
| `tcp-ao key-chain <name>` | none | Protect the connection with TCP-AO (RFC 5925), with a key of that key chain. See [below](#tcp-ao). |
| `tcp-ao include-tcp-options <bool>` | `true` | Whether the TCP-AO MAC covers the TCP options. |
| `refresh-interval <1-86400>` | the cache's, else 3600 | Seconds between two polls of the cache. |
| `retry-interval <1-7200>` | the cache's, else 600 | Seconds before a failed query is tried again. |
| `expire-interval <600-172800>` | the cache's, else 7200 | Seconds the cache's VRPs stay in use without a successful query. |

A cache may not be named `static`, and there are at most 31 caches.

### Several caches

The router holds a session to every configured cache, and uses the
**union** of what they say: a VRP is in effect while at least one cache,
or the static configuration, has it. A new VRP counts as soon as the
first cache sends it, and an old one goes when the last cache withdraws
it. There is no order of preference between caches. With two caches, one
can be restarted, or fall behind, without the router losing any VRP the
other still has.

### The three intervals

A cache sends its own Refresh, Retry and Expire intervals with every
answer, and zebra-rs uses them. A value configured here is used in the
cache's place. Until a cache has answered, and with a cache that speaks
version 0 of the protocol only (below), the defaults of RFC 8210 apply:
3600, 600 and 7200 seconds.

The Expire interval must be greater than the other two, as RFC 8210
asks of a cache, and the commit checks it with the default in the place
of an interval that is not configured: `refresh-interval 7200` alone is
refused, since Expire would be 7200 too. A changed interval is in use
from the commit on, and is what each timer runs for the next time it is
started; a timer that is already running is not restarted.

## Static VRPs

```
rpki {
  static 192.0.2.0/24 {
    origin-as 65001 {
      max-length 26;
    }
    origin-as 65002;
  }
  static 2001:db8:100::/40 {
    origin-as 0;
  }
}
```

A `static` entry is a VRP of your own. It counts exactly as one from a
cache does, so it can make a route `valid` that the caches leave
`not-found` or `invalid`, and — with another origin AS, or AS 0 — it can
make routes `invalid`. It is the tool for the day a validator is wrong
about one of your prefixes, and for a lab without a validator.

| Statement | Default | |
| --- | --- | --- |
| `static <prefix>` | | The prefix the VRP covers. Host bits are refused: `192.0.2.1/24` fails the commit. |
| `origin-as <as>` | | An AS that may originate it. Several may be listed. `0` authorizes nobody. |
| `origin-as <as> max-length <n>` | the prefix's length | The longest prefix the AS may announce inside it. It cannot be shorter than the prefix, nor longer than 32 for IPv4 or 128 for IPv6. |

Static VRPs cannot remove a VRP a cache sends. There is no local
exception list (SLURM, RFC 8416): that belongs in the validator.

## ASPA records

An ASPA (Autonomous System Provider Authorization,
draft-ietf-sidrops-aspa-profile) is the other object a network signs in
the RPKI: in it a **customer AS** lists the ASes that are its
**providers**, the ASes it may send its routes up to. With the ASPAs of
the ASes on an AS_PATH a router can tell a route that went up, across
and down, as routes do, from one that was leaked or made up
(draft-ietf-sidrops-aspa-verification).

A cache sends its ASPA records with its VRPs when the session is in
version 2 of RTR (below): one record for a customer AS. There is
nothing to configure for it. A cache spoken to in version 1 or 0 sends
none.

```
rpki {
  aspa {
    customer 64496 {
      provider 64497;
      provider 64498;
    }
    customer 64499 {
      provider 0;
    }
  }
}
```

`rpki aspa customer` is a record of your own, as `rpki static` is a VRP
of your own.

| Statement | |
| --- | --- |
| `customer <as>` | The customer AS. Not AS 0. |
| `provider <as>` | An AS the customer AS names as its provider. Several may be listed, and one at least must be. The customer AS itself cannot be one. |
| `provider 0` | The customer AS says that it has **no** provider. It cannot be listed with another provider. |

What the commit refuses is what an ASPA may not be: a customer AS
without a provider is refused too, since `provider 0` is how to say
that it has none.

**The providers in effect** for a customer AS are those any source
names: the union of what each cache and the configuration say, as for
VRPs. AS 0 from one source gives way to a provider from another, so
`provider 0` is in effect only while no source names a provider for
that AS. A record of the configuration can add a provider to what the
caches say; it cannot take one away.

```
> show rpki aspa
Customer AS  Providers          Source
64496        64497 64498 64500  rtr1,static
64499        none (AS 0)        rtr1
64501        64497              rtr2

> show rpki aspa customer 64496
ASPA record of AS 64496
  Providers in effect: 64497 64498 64500
  From rtr1: 64497 64498
  From static: 64500
```

The listing has the first eight providers of a long record and says how
many there are; `show rpki aspa customer` and the JSON have each. An AS
that is not listed has no record: nothing is known about its providers.

From one cache at most 1,000,000 records and 4,000,000 provider ASes in
them are kept; a cache that sends more is treated as one that sends too
many VRPs (below).

## Verifying the AS_PATH

A route goes up from its origin, from each AS to one of its providers,
may cross between two peers once, and comes down from each AS to one of
its customers. A route that a network learned from one provider or peer
and passed on to another has gone down and up again: a **route leak**.
With the ASPA records a router can tell (draft-ietf-sidrops-aspa-verification):
each hop of the AS_PATH that has to be one from a customer to its
provider is looked up in the customer's record.

zebra-rs gives each route it verifies one of three outcomes:

| Outcome | |
| --- | --- |
| `valid` | Every hop the path needs is from an AS to a provider its record names. |
| `invalid` | The records rule the path out: a hop it needs is from an AS that has a record to an AS the record does not name. Also a path no eBGP neighbor sends: none or an empty one, one with an AS_SET, one whose first AS is not the neighbor's. |
| `unknown` | Nothing rules the path out, and an AS on it has no record. That is most paths while few networks have signed an ASPA. |

As with the origin validation state, the outcome is a mark on the route
and nothing else: **no route is dropped, and none is preferred, until a
policy says so.**

### Which routes are verified

A route is verified when all of this holds:

- it is an IPv4 unicast or an IPv6 unicast route, in the default
  instance or in a VRF;
- it was received on an eBGP session;
- the neighbor has an
  [`otc-local-role`](ch-02-42-bgp-otc-local-role.md);
- a cache is configured, or a record under `rpki aspa`.

Every other route is **unverified**. That is none of the three
outcomes, and no `match aspa` clause holds for it.

The role is what tells zebra-rs who the neighbor is, and with that how
a path from it may look:

| `otc-local-role` | The neighbor is | A path from it |
| --- | --- | --- |
| `provider` | a customer | may only have gone up: every hop from the origin to the neighbor is one to a provider |
| `peer` | a peer | the same |
| `route-server` | a client of this route server | the same |
| `route-server-client` | a route server | the same; its first AS need not be the route server's, which does not put its own on the path |
| `customer` | a provider | may have gone up and then down |
| none | not known | is not verified |

```
router bgp {
  neighbor 192.0.2.1 {
    remote-as 64496;
    otc-local-role provider;   // 64496 is a customer
  }
  neighbor 192.0.2.9 {
    remote-as 64511;
    otc-local-role customer;   // 64511 is a provider
  }
}
```

It is the role configured here that decides, whether the neighbor sent
its own in the OPEN or not. A change of the role starts the session
over, so every route of a neighbor was received under the role it has
now. There is no setting for a neighbor that is a provider for some
prefixes and a customer for others: the role decides for all its
routes.

A path that can be valid from a provider can be invalid from a
customer. `64496 64510 64500`, received from AS 64496, with a record of
AS 64500 that names AS 64510 and a record of AS 64510 that does not
name AS 64496: from a provider it went up to AS 64510 and came down
from there, which is what routes do; from a customer it would have had
to go up from AS 64510 to AS 64496, and AS 64510 says that AS 64496 is
no provider of its.

[`enforce-first-as`](ch-02-15-bgp-enforce-first-as.md) does its work
before the verification: what it turns away never gets there. Without
it a path it would have stopped, one whose first AS is not the
neighbor's, is `invalid`.

With [`local-as`](ch-02-30-bgp-local-as.md) on the neighbor, zebra-rs puts the AS it presents to that
neighbor in front of the path of every route the neighbor sends (unless
`no-prepend` is set). That AS is zebra-rs's own addition: the path is
verified as the neighbor sent it, without it.

### Acting on the outcome

`match aspa` is a policy match like any other (see
[Match](ch-05-02-policy-match.md#match-aspa)):

```
policy ASPA-IN {
  entry 10 {
    action deny;
    match {
      aspa invalid;
    }
  }
  entry 20 {
    action permit;
  }
}
```

The draft recommends that an invalid route not be used, and that an
unknown one be treated as a valid one (§5.7). The policy above is that
recommendation; zebra-rs does not apply it by itself. A route that is
`invalid` and that no policy drops is used and advertised like any
other.

An unverified route passes entry 10 and is let in by entry 20: a
neighbor without a role is not protected by this policy, and
`show bgp <prefix>` says `unverified` for its routes so that the gap
shows.

`match rpki` and `match aspa` can stand in one policy, in one entry or
in two. The two say different things about a route: who may originate
the prefix, and which way the route went.

### When the records change

When a record comes, goes or changes, zebra-rs verifies again every
route with that customer AS on its AS_PATH (§5.8), from what each
neighbor sent, and runs those whose outcome changed through inbound
policy again: a route the policy dropped as `invalid` comes back when
it no longer is, and one that has become `invalid` is taken out. As for
the VRPs, **no Route Refresh is sent**.

When the first cache or record is configured, and when the last one
goes, the outcome of every verified route changes, and they are all
looked at. So they are when more than 10,000 customer ASes change at
once.

### Showing the outcome

While a cache or a record under `rpki aspa` is configured, a route's
detail has the outcome, below the origin validation state:

```
> show bgp ipv4 10.9.0.0/24
…
    RPKI validation state: valid
    ASPA verification state: invalid
```

A route that was not verified has `ASPA verification state:
unverified`. The JSON of the route tables has the key
`aspa_verification_state` on the routes that were verified and not on
the others. There is no column for it in `show bgp`;
`show bgp aspa <valid|invalid|unknown> [ipv4|ipv6]` lists the routes
with one outcome, as `show bgp` would, and
`show bgp vrf <name> aspa …` those of a VRF.

A route an inbound policy dropped is not in these listings, as it is
not in `show bgp`. It is in
`show bgp neighbor <addr> received-routes`.

## The session to a cache

zebra-rs connects to the cache; it never listens for one. On the first
connection it asks for everything (a *Reset Query*). After that it asks
for what changed since the serial number it holds (a *Serial Query*),
when the cache says there is something new (a *Serial Notify*) and
every Refresh interval.

- **An answer counts when it is complete.** The VRPs of an answer are
  put into the table in one step when its End of Data arrives. A
  connection that breaks in the middle of an answer changes nothing.
- **A lost connection does not take the VRPs away.** What a cache sent
  stays in use while the cache is unreachable, and goes when its Expire
  interval has passed since its last complete answer. Routes it alone
  covered are `not-found` from then on.
- **A failed query is tried again after the Retry interval.** That is
  600 seconds unless the cache or the configuration says otherwise. A
  connection that could not even be attempted — no route to the cache
  yet, a source address not yet on an interface — is tried again after
  5 seconds instead, since nothing was asked of the cache.
- **A cache is not dialed from a link-local address.** For a second or
  two after an IPv6 address is configured the kernel checks it for a
  duplicate, and would make a connection from the interface's
  link-local address meanwhile. zebra-rs does not make that connection
  (`no address to send from but the link-local fe80::…`) and tries
  again after 5 seconds. A configured `source-address` is used as it
  is, and so is a cache at a link-local address.
- A connection attempt is given up after 30 seconds, and a query that
  is not answered to its End of Data within 60 seconds fails the
  session.
- **A cache that comes back as another instance is not trusted with its
  old data.** Every cache has a Session ID. When a cache answers under a
  new one it has restarted with another database, and zebra-rs drops
  the VRPs it learned from that cache at once, as RFC 8210 requires,
  and asks for everything again.
- Any other protocol error — a PDU that cannot be read or is out of
  place, a withdrawal of a VRP or of an ASPA record that was never
  announced, an Error Report from the cache — closes the connection,
  and everything is asked for again after the Retry interval. **What
  happens to the cache's data meanwhile depends on the version of the
  session.** In version 2 the data goes at once, VRPs and ASPA records:
  that version requires it of a router after a fatal error. In version
  1 and 0 it stays in use until Expire, as before. Three reports of a
  cache are not fatal in version 2 and leave its data in use: that it
  has no data yet, that it does not speak the version, and that it is
  restarting (*Cache Restart*). A cache that says it is being shut down
  (*Cache Shutdown*) asks the router to drop its data, and the router
  does.
- More than 4,000,000 VRPs from one cache are refused, in one answer or
  as what a series of changes adds up to; the same holds for the ASPA
  records ([above](#aspa-records)). The public VRP set was a little
  over one million when this was written.

**Protocol version.** zebra-rs speaks RTR version 2
(draft-ietf-sidrops-8210bis), version 1 (RFC 8210) and version 0
(RFC 6810). It asks in version 2. A cache that does not speak it says
so, or answers in the version it speaks, and is asked again at once in
that version, on a new connection: with such a cache every
(re)connection is two connections. The step down is not counted as a
failure. `show rpki cache` has the version of the session and why it is
not 2, and the log has a line the first time and whenever the version
is another one than before.

The version is not remembered from one connection to the next. Each
time the cache is dialed after a wait — a lost connection, a failed
query, `clear rpki cache` — it is asked in version 2 again, so a cache
that is upgraded is spoken to in version 2, and sends its ASPA records,
from its next connection on. The serial number of a session is not
carried into another version: there everything is asked for.

With one cache only, and that cache in version 2, a protocol error
leaves the router without VRPs until the cache has answered again: its
routes are `not-found` for the Retry interval. Two caches, or a
configured `retry-interval`, bound that.

A version 0 cache sends no intervals, so the defaults or the configured
ones are used. Router keys (BGPsec) that a cache sends are read and
passed over.

### Changing a cache

| Change | What happens |
| --- | --- |
| `address`, `port` or `vrf` | It is another cache now. The session starts over and asks for everything. The VRPs the old one sent stay in use until the new answer is complete. |
| another key in the key chain, with IDs of its own | The connection [goes over to it](#tcp-ao) and stays open. |
| `source-address`, `tcp-ao`, a key that keeps an ID of the old one | Another way to the same cache. The connection is closed and made again, and asks only for what changed. |
| an interval | In use from the commit on (above). The session is not touched. |
| the cache is deleted | Its VRPs go at once, except those another cache or the static configuration also has. |

### A cache in a VRF

Validators often sit on a management network. `vrf <name>` makes the
connection in that VRF's routing table:

```
rpki {
  cache rtr1 {
    address 10.0.10.10;
    port 3323;
    vrf mgmt;
    source-address 10.0.10.9;
  }
}
```

The VRF is only the way to the cache. The VRPs it sends are the
router's, and every BGP instance validates with them, in whatever VRF it
is.

The cache has a session while the VRF exists. Until it does the cache is
`idle (vrf mgmt not ready)`, and it is dialed the moment the VRF is
there. A session is only ever made inside the VRF: the connection's
socket is bound to the VRF's device. While the VRF has no route to a
cache at an IPv4 address, the attempt fails at once and is made again
every 5 seconds, because zebra-rs ends every VRF's IPv4 table in an
[unreachable default](ch-00-02-interface-configuration.md#what-a-vrfs-table-ends-in).
A VRF's IPv6 table is not closed that way: for a cache at an IPv6
address the kernel then goes on to the global table, and if that has a
route the attempt is sent there, gets no answer the VRF's socket can
take, and is given up after 30 seconds, with the Retry interval to
follow.

When the VRF is deleted its connections are closed, and the cache sees
them closed; what it sent stays in use until Expire, or until the VRF is
back and the session with it.

`vrf default` is not accepted: leave `vrf` out for the global table.

### TCP-AO

```
key-chains {
  key-chain RTR {
    key 1 {
      crypto-algorithm hmac-sha-1;
      send-id 5;
      recv-id 6;
      key-string {
        keystring "…";
      }
    }
  }
}
rpki {
  cache rtr1 {
    address 192.0.2.10;
    tcp-ao {
      key-chain RTR;
    }
  }
}
```

`tcp-ao` is what a BGP neighbor's `tcp-ao` is (see
[TCP Authentication](ch-02-02-tcp-authentication.md)): a key of a key
chain, which the cache must have too. **A cache with `tcp-ao` is never
spoken to without the key.** While its key chain does not exist or has
no key TCP-AO can use, the cache is
`idle (key-chain RTR has no usable key)`, and it is dialed as soon as
there is one. The key in use is the one with the lowest ID of those in
their [lifetime](ch-08-16-ospf-authentication.md#key-lifetimes), as for a
BGP neighbor. When another one takes over, an open connection goes over to
it as a BGP session does ([Key
rollover](ch-02-02-tcp-authentication.md#key-rollover)), if the cache can
do the same and the key has a `send-id` and a `recv-id` of its own.
Otherwise the connection is closed and made again under the new key: at
once when an ID is the same, and after three minutes when the cache has not
changed.

`show rpki cache` names the key chain and the key's two IDs. The key
itself is not shown, logged or traced.

TCP-MD5, SSH and TLS transports are not offered.

## Show

| Command | |
| --- | --- |
| `show rpki` | The database: how many VRPs, how many of them each source has, how many ASPA records, where each cache's session stands, and the last change. |
| `show rpki cache [<name>]` | Each cache, or one, in full. |
| `show rpki table [ipv4\|ipv6]` | Every VRP. |
| `show rpki aspa` | Every ASPA record: the customer AS, its providers in effect, the sources. |
| `show rpki aspa customer <as>` | The record of one customer AS, and what each source says. |
| `show rpki prefix <prefix> [origin-as <as>]` | The VRPs that cover a prefix; with `origin-as`, the state a route from that AS would get and why. |
| `show rpki as-number <as>` | The VRPs that name an AS. |
| `show bgp rpki <valid\|invalid\|not-found> [ipv4\|ipv6]` | The routes in one origin validation state ([below](#in-show-bgp)). |
| `show bgp aspa <valid\|invalid\|unknown> [ipv4\|ipv6]` | The routes whose AS_PATH was verified with one outcome ([above](#showing-the-outcome)). |
| `show bgp rpki <valid\|invalid\|not-found> [ipv4\|ipv6]` | The routes in one state. IPv4 unicast when no family is named. |
| `show bgp vrf <name> rpki <state> [ipv4\|ipv6]` | The same inside a VRF. |

The `show rpki` commands take no `vrf`: there is one database. All of
them render JSON under `-j`.

```
> show rpki
RPKI validation database
  VRPs: 2 (IPv4 1, IPv6 1)
  ASPA records: 3
  Sources:
    rtr1: 2, synced
    rtr2: 0, idle (no address)
    rtr3: 0, retry
    static: 1
  Last change: 00:01:40 ago, 2 added, 0 removed
```

A source's number is how many VRPs it has; a VRP two sources have is
counted once in the total. `ASPA records` is the number of customer ASes
with a record; the JSON has it for each source as well. `Last change` is
the last change of the VRPs. The states of a cache:

| State | |
| --- | --- |
| `idle (…)` | No session, and why: `no address`, `vrf X not ready`, `key-chain K has no usable key`. |
| `connecting` | The connection is being made. |
| `syncing (reset)`, `syncing (serial)` | A query is out — for everything, or for what changed — and its answer is not complete. |
| `synced` | The last query was answered; the next is due at Refresh or at the cache's notice. |
| `retry` | The last attempt failed; the next is due when the Retry interval is over. |

```
> show rpki cache rtr1
RPKI cache rtr1
  Address: 10.0.10.10, port 3323
  VRF: mgmt
  Source address: 10.0.10.9
  TCP-AO: key-chain RTR, send-id 5, recv-id 6
  State: synced, for 00:01:40
  Protocol version: 2
  Session ID: 7, serial: 1
  VRPs: 2 (IPv4 1, IPv6 1)
  ASPA records: 3 (provider ASes 4)
  Intervals in seconds:
              Configured  Received  In use  Remaining
    Refresh            -       300     300   00:03:20
    Retry              -        60      60          -
    Expire             -       900     900   00:13:20
  Last End of Data: 00:01:40 ago
  Connections: 1, Reset Queries: 1, Serial Queries: 0
  Failures: 0, flushes: 0
  Last error: none
```

The `VRF`, `Source address` and `TCP-AO` lines are there when they are
configured. With a cache that does not speak version 2 the version line
says so:

```
  Protocol version: 1 (the cache speaks version 1, not 2: Unsupported Protocol Version (4): Bad protocol version)
```

`ASPA records` counts the cache's own records and the provider ASes in
them. `Remaining` is the time until the Refresh poll, until the next
attempt (Retry), and until the cache's data is dropped (Expire).
`flushes` counts the times the cache's data was dropped: at Expire,
because it came back under another Session ID, and on a fatal error of
a version 2 session. `Last error` keeps the reason of the last failure,
in the cache's own words when it sent an Error Report.

```
> show rpki table
Prefix         Max  Origin AS   Source
192.0.2.0/24    24  65001       rtr1,static
2001:db8::/32   48  65003       rtr1

> show rpki prefix 192.0.2.0/25 origin-as 65001
Route 192.0.2.0/25 from AS 65001: invalid
Prefix        Max  Origin AS   Source  Result
192.0.2.0/24   24  65001       static  longer than max-length
192.0.2.0/24   24  65002       static  origin AS differs
```

`show rpki prefix … origin-as` answers the question an operator has
when a route is marked `I`: each covering VRP with the reason it does
not match (`origin AS differs`, `longer than max-length`,
`AS 0 matches no route`) or `match`.

> With a public cache `show rpki table` is more than a million lines.
> Ask for `show rpki prefix` or `show rpki as-number` instead.

### In `show bgp`

While `rpki` is configured the route tables — `show bgp`,
`show bgp ipv4`, `show bgp ipv6`, `longer-prefix`, a neighbor's
`received-routes`, `show bgp labeled-unicast` — have the state in front
of each route:

```
RPKI validation codes: V valid, I invalid, N Not found

     Network            Next Hop            Metric LocPrf Weight Path
V *>  10.1.0.0/24        192.168.0.1                            0 65001 i
I *>  10.2.0.0/24        192.168.0.1                            0 65001 i
N *>  10.3.0.0/24        192.168.0.1                            0 65001 i
```

A route's detail has the line `RPKI validation state: invalid`, and the
JSON of these commands the key `rpki_validation_state`. Without `rpki`
in the configuration the output is what it was: no column and no key.

A route an inbound policy dropped is not in `show bgp`. Its state is in
`show bgp neighbor <addr> received-routes`, which lists what the
neighbor sent. (There is no `received-routes` inside a VRF yet.)

## Clear

```
clear rpki cache [<name>]
```

Drops the session of one cache, or of all, and starts over: a new
connection, version 2, and a query for everything. What the cache sent
stays in use until the new answer is complete.

## Tracing

```
rpki {
  tracing {
    session;
    packet;
    table;
  }
}
```

| Category | |
| --- | --- |
| `session` | Each cache's session: connections, state changes, queries answered, every error. |
| `packet` | One line per PDU sent and received. A cache's whole database is one PDU per VRP: with a public cache, a million lines for every Reset Query. |
| `table` | What each answer, and each commit of `rpki aspa`, changed in the database. |
| `all` | All three. |

A tracing line is in force when it is entered. Without any of them the
router still logs what must be known without asking: as warnings, a
cache that fails — once, and again only after it has answered a query
in between — and VRPs that are dropped; and the version of a cache's
session when it is not 2, or not what it was.

## Validators tested

zebra-rs was run against these, each in a container, on 2026-12-07
and, for version 2 and the ASPA records, on 2026-12-08:

| | StayRTR 0.6.4 | RTRTR 0.3.3 | Routinator 0.16.2 |
| --- | --- | --- | --- |
| Version of the session | 1: it answers the version 2 query with an Error Report in version 1, and the version 1 query on the second connection | 2 | 2 |
| First synchronisation | yes | yes | yes |
| ASPA records | none: not sent in version 1 | yes | yes |
| Serial Notify, then the change alone | yes | yes | yes |
| A changed ASPA record, a withdrawn one | — | yes; the withdrawal carries the providers, which are passed over | yes |
| A query under the Session ID of before the cache's restart | Error Report, closes | Cache Reset | Cache Reset |
| What the router does then | drops the cache's VRPs, new connection, asks for everything | asks for everything on the same connection | the same |

The public VRP set through StayRTR — 1,044,049 VRPs — was in the table
1.1 seconds after the connection was made, in 170 MB of memory for the
whole daemon.

## Not yet

- An invalid AS_PATH that makes a route ineligible without a policy,
  as the verification draft recommends. `match aspa invalid` with
  `action deny` does it in the open.
- AS_PATH verification of a neighbor without an `otc-local-role`, and a
  setting for a neighbor whose relationship differs by prefix.
- For labeled-unicast routes: the state as the neighbor gets it
  ([RFC 8893](#the-state-as-the-neighbor-gets-it)), the community
  `send-state-community` sends, and `show bgp rpki <state>`, which
  lists unicast routes.
- Validation as a step of best-path selection. A policy that lowers
  `local-preference` for `not-found`, or raises it for `valid`, does
  the same in the open.
- A database, or a set of caches, per VRF.

## Coming from FRR

| FRR | zebra-rs |
| --- | --- |
| `-M rpki` in `bgpd_options`, then `rpki` | `rpki { … }`: always there |
| `rpki cache tcp HOST PORT preference N` | `rpki cache NAME { address HOST; port PORT; }`: a name of its own, and no preference — the caches' VRPs are united |
| `rpki cache tcp HOST PORT source A.B.C.D …` | `source-address A.B.C.D` |
| `rpki cache ssh …` | not offered; `tcp-ao` protects the session |
| `rpki polling_period`, `rpki retry_interval`, `rpki expire_interval` | per cache: `refresh-interval`, `retry-interval`, `expire-interval`; unset, the cache's own values are used |
| `rpki` inside `vrf NAME`, with caches of its own | one database for all VRFs; `rpki cache NAME vrf V` is the way to a cache |
| `match rpki notfound` | `match rpki not-found` |
| `show rpki prefix-table` | `show rpki table` |
| `show rpki cache-server`, `show rpki cache-connection` | `show rpki cache`, `show rpki` |
| `show rpki prefix P [ASN]` | `show rpki prefix P [origin-as ASN]` |
| `show bgp [afi] [safi] rpki notfound` | `show bgp rpki not-found [ipv4\|ipv6]` |

FRR applies a change of VRPs to the routes already received only where
`soft-reconfiguration inbound` is configured. zebra-rs needs no setting
for it.
