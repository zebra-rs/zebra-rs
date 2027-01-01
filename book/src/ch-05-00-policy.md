# Policy

A *policy* in zebra-rs is the equivalent of what Cisco / Juniper /
FRR call a *route-map* or *route-policy*. It is an ordered list of
entries; each entry decides whether a route is accepted, rejected,
or modified before being passed on. A policy is attached to a BGP
peer per address-family — under `neighbor X afi-safi <family>
policy` — in either the `in` direction (applied to routes received
from the peer) or the `out` direction (applied to routes advertised
to the peer).

A policy is built out of three pieces:

- **Control flow** — each entry has a mandatory `action`: `permit`,
  `next`, or `deny`. The action decides what happens after the
  entry's match clauses succeed.
- **Match** — zero or more conditions the route must satisfy for
  the entry to fire. Conditions are AND'd together.
- **Set** — zero or more modifications to apply to the route's
  attributes when the entry fires (and the action is not `deny`).

Most policy clauses reference a *set* — a separately-named
collection of values. The defined set types are:

- `prefix-set` — IP prefixes, optionally with `le`/`ge` length
  bounds. Used by `match prefix-set`.
- `community-set` — standard or extended community values, with
  optional regex. Used by `match community`.
- `ext-community-set` — extended communities only (`rt:`/`soo:`),
  with optional regex. Used by `match ext-community`.
- `large-community-set` — RFC 8092 large communities, with optional
  regex. Used by `match large-community`.
- `as-path-set` — regex against the AS_PATH. Used by
  `match as-path`.

A complete policy that prefers routes from a specific peer subnet
and tags them with a community looks like this:

```console
prefix-set CUSTOMER-A {
    prefix 10.0.0.0/8 {
        le 32;
    };
}

community-set TAG-CUST-A {
    members {
        65001:100;
    }
}

policy IN-CUSTOMER-A {
    entry 10 {
        action permit;
        match {
            prefix-set CUSTOMER-A;
        }
        set {
            local-preference {
                set 200;
            }
            community {
                name TAG-CUST-A;
                additive;
            }
        }
    }
}

router bgp {
    neighbor 192.168.0.1 {
        afi-safi ipv4 {
            policy {
                in IN-CUSTOMER-A;
            }
        }
    }
}
```

## Redistributed routes

A policy also decides which routes BGP redistributes from the RIB, and
with what. It is bound per address family and per source:

```console
router bgp {
    afi-safi ipv4 {
        redistribute {
            static {
                policy REDIST;
                metric 20;
            }
        }
    }
}
```

The families are `ipv4`, `ipv6`, `label-v4` and `label-v6`. The sources
are `connected`, `static`, `kernel`, `dhcp`, `isis` and `ospf` (see
[Route Redistribution](ch-02-53-bgp-redistribution.md)). Each family has
its own binding: one static route can be originated in IPv4 unicast with one
policy and in labeled unicast with another.

The rows of the families of one AFI are independent of each other.
`ipv4` and `label-v4` (or `ipv6` and `label-v6`) can each redistribute a
source with their own `level` (IS-IS) or `match type` (OSPF). Taking
one row away withdraws that family's routes and leaves the other
family's as they are.

The route is run through the policy before BGP originates it:

- The policy is given the route as BGP would originate it. Its MED is
  `metric` if one is set, and otherwise the RIB's cost of the route.
  Its weight is 32768. `match med` reads that MED, `match tag` reads the
  RIB's tag of the route, and `match rpki` reads the state of the route
  from the router's own AS (see [BGP RPKI](ch-02-51-bgp-rpki.md)).
- A route the policy denies is not originated. If it was originated
  already, it is withdrawn.
- A route the policy permits is originated with what the `set` clauses
  made of it: MED, local preference, communities, weight, and so on.
- A name that no `policy` defines denies every route of the row, as a
  neighbor's policy does. The configuration can name a policy before the
  policy is defined. Once it is defined, the routes of the row are run
  through it.

The routes of a row are run through the policy again whenever the
policy changes, a different policy is bound, or `metric` changes. If the
policy has `match rpki`, a change of the VRPs also runs the routes they
cover through it again. When
`policy` is removed, every route of the row is originated as it comes,
at the end of the commit.

`router bgp vrf` has no `policy` or `metric` under `redistribute`.

## The routes a VRF imports and exports

A VRF has a policy for the VPN routes it imports and one for those it
exports, per address family, and the same for its EVPN Type-5 routes:

```console
router bgp {
    vrf red {
        afi-safi {
            ipv4 {
                policy {
                    import FROM-CORE;
                    export TO-CORE;
                }
            }
            evpn {
                policy {
                    import FROM-FABRIC;
                    export TO-FABRIC;
                }
            }
        }
    }
}
```

- `afi-safi ipv4` is for the VPNv4 routes and `afi-safi ipv6` for the
  VPNv6 ones. `afi-safi evpn` is for the Type-5 routes, IPv4 and IPv6
  alike. None stands in for another: without an `evpn` policy the Type-5
  routes are neither filtered nor changed, whatever the other two are.
- **Import**: a route with one of the VRF's import route targets goes
  through the policy before it is a route of the VRF. One that is denied
  stays in the VPN or EVPN table. `match` reads the route as it was
  received, with its route targets and its Site of Origin.
- **Export**: a route the VRF would export goes through the policy first.
  The export route targets are added after it, so `set ext-community`
  does not take them away, and route targets it adds are sent besides.
- The policy does not change what a route is forwarded by. `set next-hop`
  and `set prefix-sid` have no effect, and the encapsulation and router
  MAC of a Type-5 route stay when `set ext-community` replaces its
  communities.
- `match evpn route-type prefix` matches a Type-5 route and no VPNv4 /
  VPNv6 route. `match evpn vni` matches none of them.
- A name that no `policy` defines denies every route, as a neighbor's
  policy does.

When a policy or a set it uses changes, or another one is bound, the
routes already there go through it again. No session is reset.

[Gateway between a VXLAN fabric and a VPN
core](ch-02-06-bgp-evpn-type5.md#gateway-between-a-vxlan-fabric-and-a-vpn-core)
has an example that marks routes with a Site of Origin.

### Local source VRFs

`import-vrf` follows the best eligible unicast path for each prefix in
another local VRF. The source excludes explicit local imports and routes
leaked from sibling VRFs by route target before ranking paths. If one of
those routes wins in the source, subscribers still receive the best
remaining eligible path and its validation state.

If a sibling wins the global VPN route over a remote PE with the same
route distinguisher and prefix, the source also evaluates the best
received VPN path for local subscribers. That path must match the
source's import route targets and pass its import policy. It does not
replace the sibling in the source's forwarding table.
Subscribers can receive the remote path even when the source does
not import the sibling's route target. In that case neither path enters
the source's unicast table through this route distinguisher.

Use `show bgp vrf <name>` or `show bgp vrf <name> ipv6` to see each
candidate's source and ranking. JSON includes a `local_import` object
with the source table, generation, revision and forwarding status.

**Phase 3 limitation** — candidates marked `forwarding pending` cannot
replace usable paths, enter the forwarding table or be advertised to
neighbors. A local import or a route leaked from a sibling by route
target cannot be imported again through another local binding.
The family import policy also applies to ordinary VPN imports.

Each IPv4 or IPv6 family can name several source VRFs. The source may be
configured later. Reciprocal bindings are allowed and a VRF cannot name
itself. An unfiltered binding admits
all eligible source winners. Configure the filters in the same commit.

`match source-vrf` compares the exact local source name with the one
provided to the destination's unicast import policy. A VPN or EVPN
route target cannot supply that name. A policy entry with this match
is skipped for ordinary RT imports, exports and neighbor policies.
A missing bound policy denies all routes.

In this example, `eq 0` limits each default to the exact prefix. The
host exclusions precede the covering public ranges. They exclude host
routes only. The private range keeps its communities and gains
`no-export`, which suppresses eBGP advertisement but allows iBGP.

```text
set prefix-set DEFAULTS prefixes 0.0.0.0/0 eq 0
set prefix-set DEFAULTS prefixes ::/0 eq 0
set prefix-set EXCLUDED prefixes 203.0.113.25/32
set prefix-set EXCLUDED prefixes 2001:db8:2f:ff00::8/128
set prefix-set PUBLIC prefixes 203.0.113.0/27 le 32
set prefix-set PUBLIC prefixes 2001:db8:2f:ff00::/56 le 128
set prefix-set PRIVATE prefixes 10.132.32.0/22 le 32
set community-set LOCAL members no-export
set policy tenant-in entry 10 match source-vrf vrf104009
set policy tenant-in entry 10 match prefix-set EXCLUDED
set policy tenant-in entry 10 action deny
set policy tenant-in entry 20 match source-vrf vrf104009
set policy tenant-in entry 20 match prefix-set DEFAULTS
set policy tenant-in entry 20 action permit
set policy tenant-in entry 30 match source-vrf vrf104009
set policy tenant-in entry 30 match prefix-set PUBLIC
set policy tenant-in entry 30 action permit
set policy tenant-in entry 40 action deny
set policy internet-in entry 10 match source-vrf vrf54
set policy internet-in entry 10 match prefix-set PRIVATE
set policy internet-in entry 10 set community name LOCAL
set policy internet-in entry 10 set community additive
set policy internet-in entry 10 action permit
set policy internet-in entry 20 match source-vrf vrf54
set policy internet-in entry 20 match prefix-set PUBLIC
set policy internet-in entry 20 action permit
set policy internet-in entry 30 action deny
set router bgp vrf vrf54 afi-safi ipv4 import-vrf vrf104009
set router bgp vrf vrf54 afi-safi ipv6 import-vrf vrf104009
set router bgp vrf vrf54 afi-safi ipv4 policy import tenant-in
set router bgp vrf vrf54 afi-safi ipv6 policy import tenant-in
set router bgp vrf vrf104009 afi-safi ipv4 import-vrf vrf54
set router bgp vrf vrf104009 afi-safi ipv6 import-vrf vrf54
set router bgp vrf vrf104009 afi-safi ipv4 policy import internet-in
set router bgp vrf vrf104009 afi-safi ipv6 policy import internet-in
commit
```

The next three sections cover control flow, match, and set in
detail, with worked examples for every clause.
