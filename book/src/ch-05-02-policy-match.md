# Match

`match` clauses select which routes an entry applies to. All
clauses inside a single `match` block are AND'd together — every
clause must succeed for the entry to fire. An empty `match` block
(or no `match` block at all) means the entry matches every route.

This chapter covers all match clauses grouped by shape:

1. **Set references** — `prefix-set`, `community`, `ext-community`,
   `large-community`, `as-path` — name a separately-defined set.
2. **Direct address** — `next-hop` — exact equality against the
   route's NEXT_HOP attribute.
3. **Numeric** — `med`, `as-path-len`, `as-path-len-uniq`,
   `local-preference`, `weight` — compare against a single
   `eq` / `le` / `ge` operator.
4. **Enum** — `origin` — one of `igp` / `egp` / `incomplete`; `rpki` —
   one of `valid` / `invalid` / `not-found`; `aspa` — one of `valid` /
   `invalid` / `unknown`; `evpn` — the route type of an EVPN route, and
   its VNI.

## Set references

### `match prefix-set`

References a `prefix-set`. The route's prefix is checked against
each entry of the set; if any matches (with optional `le` / `ge`
length bounds), the clause succeeds.

```console
prefix-set CUSTOMER-NETS {
    prefix 10.0.0.0/8 {
        le 32;
    }
    prefix 192.168.0.0/16 {
        le 24;
        ge 24;
    }
}

policy IN-CUSTOMER {
    entry 10 {
        action permit;
        match {
            prefix-set CUSTOMER-NETS;
        }
    }
}
```

The set permits anything inside `10.0.0.0/8` of any length up to
/32, plus exactly /24 prefixes inside `192.168.0.0/16`.

### `match community`

References a `community-set`. The set's members are matched
against the route's COMMUNITIES attribute. Members can be:

- standard community values (`100:200`, `no-export`, …)
- standard community regex patterns (`^65001:.*`)
- extended community exact values (`rt:65001:100`, `soo:1.2.3.4:50`)
- extended community regex patterns (`rt:^65001:.*`)

```console
community-set INTERNAL {
    members {
        no-export;
        65001:100;
        ^65001:42[0-9]+$;
    }
}

policy DROP-INTERNAL {
    entry 10 {
        action deny;
        match {
            community INTERNAL;
        }
    }
    entry 20 {
        action permit;
    }
}
```

### `match ext-community`

References an `ext-community-set`. Like `community` but only
accepts extended-community syntax — `rt:` and `soo:` only;
standard-community values are rejected at parse time.

```console
ext-community-set TENANT-A {
    members {
        rt:65001:100;
        rt:1.2.3.4:200;
        soo:^65001:.*;
    }
}

policy IN-TENANT-A {
    entry 10 {
        action permit;
        match {
            ext-community TENANT-A;
        }
    }
}
```

### `match large-community`

References a `large-community-set`. Members are either an exact
`A:B:C` triple of `uint32`s (RFC 8092) or a regex matched against
the textual `A:B:C` form of each LARGE_COMMUNITIES element.

```console
large-community-set ASN-65001 {
    members {
        65001:100:200;
        ^65001:.*:.*$;
    }
}

policy MATCH-LARGE {
    entry 10 {
        action permit;
        match {
            large-community ASN-65001;
        }
    }
}
```

### `match as-path`

References an `as-path-set`. Each member is a regular expression
matched against the route's AS_PATH. The regex syntax is
**compatible with FRR's `bgp as-path access-list`** — patterns port
between zebra-rs and FRR unchanged (see
[AS-path regex syntax](#as-path-regex-syntax) below). The entry
matches if **any** member of the set matches the AS_PATH.

```console
as-path-set FROM-65003 {
    members {
        _65003_;
    }
}

policy DROP-65003-TRANSIT {
    entry 10 {
        action deny;
        match {
            as-path FROM-65003;
        }
    }
    entry 20 {
        action permit;
    }
}
```

`_65003_` matches AS 65003 anywhere in the path without also matching
`650030` or `165003` — see below for why.

An **outbound** policy sees the AS_PATH that this router holds, before
the router changes it for the neighbor. As in FRR, the changes come after
the policy: `remove-private-as`, `as-override`, and last the router's own
AS in front (with the `local-as` substitute). So toward an eBGP neighbor:

- `^$` matches the routes that this router originates, and no other. This
  is the usual filter of a network that must not pass on what it has
  learned:

  ```console
  as-path-set ORIGINATED-HERE {
      members {
          ^$;
      }
  }

  policy TO-UPSTREAM {
      entry 10 {
          action permit;
          match {
              as-path ORIGINATED-HERE;
          }
      }
  }
  ```

- A pattern with this router's own AS, such as `^65001_` on AS 65001,
  does not match the routes it originates.
- A private AS that `remove-private-as` takes out is there to be matched.

`match as-path-len` and `match as-path-len-uniq` count the same path,
without the AS that this router adds.

#### AS-path regex syntax

The AS_PATH is rendered as a space-separated list of ASNs — for
example `65001 65002 65003`. AS_SET segments (created by route
aggregation) render inside braces with **comma-separated** members,
exactly as FRR does: `65001 {65010,65011} 65003`. Confederation
segments render as `(65001 65002)` (sequence) and `[65001,65002]`
(set). Members are matched against this string.

AS numbers are written as plain decimal numbers (asplain, RFC 5396) in
this string, which is FRR's default too. `show bgp` prints an AS number
above 65535 in the dotted form (asdot), so do not copy it from there:

| `show bgp` prints | Write in the pattern | Not |
|-------------------|----------------------|-----|
| `64239.33307` | `_4210000411_` | `_64239\.33307_` |

The plain number is the part before the dot times 65536, plus the part
after it: 64239 × 65536 + 33307 = 4210000411. A pattern in the dotted
form is accepted, but matches no route.

> **In a configuration file**, write an `as-path-set` in YAML, JSON or `set`
> lines. The block format cannot hold `^`, `$`, or a `_` in front of a word,
> among others: a file in it is loaded without them, so the pattern is
> another one or is gone.
> [`--check-config`](ch-00-05-command-line-options.md#--check-config-filename)
> reports it.

The **`_` magic character** is the key to FRR compatibility. It
expands to `(^|[,{}() ]|$)` — the start of the string, the end of the
string, or any one of the separators `, { } ( ) <space>`. This is the
same substitution FRR's `bgp_regcomp` performs, so a `_` matches a
"word boundary" between ASNs regardless of which separator sits there.
Use it instead of a bare space or a Perl-style `\b`:

| Pattern | Meaning | Matches `65002 65001` |
|---------|---------|-----------------------|
| `^65002_` | neighbor (leftmost) AS is 65002 | yes |
| `_65001$` | route originated by 65001 | yes |
| `_65002_` | 65002 appears anywhere (transit) | yes |
| `^65002 65001$` | exact whole-path match | yes |
| `_65099_` | 65099 appears anywhere | no |
| `^65001_` | neighbor AS is 65001 | no |

Anchoring with `^` and `$` gives an **exact match** of the entire
AS_PATH; `_` on one side matches the origin or the neighbor; `_` on
both sides matches a transit AS. Because `_` requires a boundary,
`_65003_` does not match `650030` (no boundary after `65003`) or
`165003` (no boundary before it).

> **Porting from FRR.** FRR expresses the same idea with
> `bgp as-path access-list NAME permit REGEX`. Copy the regex verbatim
> into an `as-path-set` member — `^65002_`, `_65001$`, `_65002_`, and
> exact `^65002 65001$` all behave identically. The exception is an FRR
> router with `as-notation dot` or `dot+`, whose patterns have the dotted
> form: write the plain numbers instead. zebra-rs additionally
> accepts the richer Rust `regex` syntax (e.g. `\b`, `\d`) as a
> superset, but stick to the FRR-portable subset if you need both
> routers to agree.

## Direct address

### `match next-hop`

Takes an IPv4 *or* IPv6 address — not a prefix-set name — and
compares it for **exact equality** against the route's BGP
NEXT_HOP attribute. To match a *range* of addresses, use a
prefix-set with `match prefix-set` against the route prefix, or
write multiple entries.

```console
policy ONLY-FROM-PEER1 {
    entry 10 {
        action permit;
        match {
            next-hop 192.168.0.1;
        }
    }
}
```

Note: `BgpNexthop` is IPv4-only today, so an IPv6 address parses
cleanly but never matches a route. That gap closes when IPv6
unicast nexthop is wired through.

## Numeric match

`med`, `as-path-len`, `as-path-len-uniq`, `local-preference`, and
`weight` all share the same shape: a presence container with a
mandatory `op` choice between `eq NUM`, `le NUM`, and `ge NUM`.
At most one operator per clause; combine with `next` actions or
multiple entries to express ranges.

### `match med`

```console
policy LOW-MED-ONLY {
    entry 10 {
        action permit;
        match {
            med {
                le 100;
            }
        }
    }
}
```

To express "MED between 50 and 200":

```console
policy MED-RANGE {
    entry 10 {
        action permit;
        match {
            med {
                ge 50;
            }
        }
        set {
            ...;
        }
    }
}
```

Combined with another entry that filters out high values, or
with a single `match` block carrying both `match med ge 50` and a
second AND'd clause from a separate `next`-chained entry. (Today
each `match` block has exactly one `med` clause; the spec admits
range-by-chain.)

### `match as-path-len`

The total number of ASes in the AS_PATH, counting prepends.

```console
policy SHORT-PATHS-ONLY {
    entry 10 {
        action permit;
        match {
            as-path-len {
                le 3;
            }
        }
    }
    entry 20 {
        action deny;
    }
}
```

### `match as-path-len-uniq`

The number of *distinct* ASes — same as `as-path-len` but
collapses duplicates. Useful for catching pathological prepend
counts:

```console
policy NO-WEIRD-PREPENDS {
    entry 10 {
        action deny;
        match {
            as-path-len {
                ge 20;
            }
            as-path-len-uniq {
                le 3;
            }
        }
    }
    entry 20 {
        action permit;
    }
}
```

A path of 20+ ASes that are really only 3 distinct ones (e.g.
`65001 65001 65001 ... 65002 65003`) trips this filter.

### `match local-preference`

```console
policy KEEP-HIGH-LP {
    entry 10 {
        action permit;
        match {
            local-preference {
                ge 150;
            }
        }
    }
}
```

### `match weight`

BGP weight is a per-router value (not on the wire) that lives on
the local RIB entry. The matcher reads the route's current
weight as carried through the policy apply path.

```console
policy WEIGHT-1000 {
    entry 10 {
        action permit;
        match {
            weight {
                eq 1000;
            }
        }
    }
}
```

For a route arriving on a peer where no `set weight` has been
applied yet, the carried weight is 0. `match weight eq 0`
matches; `match weight ge 1` does not.

## Enum match

### `match origin`

Matches the route's ORIGIN attribute against one of the three
RFC 4271 values:

```console
policy IGP-ONLY {
    entry 10 {
        action permit;
        match {
            origin igp;
        }
    }
    entry 20 {
        action deny;
    }
}
```

### `match rpki`

Matches the route's RPKI origin validation state (RFC 6811): `valid`,
`invalid` or `not-found`. The state comes from the VRPs the router has
learned from its caches and from `rpki static`; see
[RPKI Origin Validation](ch-02-51-bgp-rpki.md).

```console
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
```

IPv4 and IPv6 unicast routes, and labeled-unicast routes (`label-v4`,
`label-v6`), are validated: those received from a BGP neighbor, and
those the router originates itself (`network`, redistribution), whose
origin is the router's own AS. Every other route
BGP has is `not-found`: a route of another address family, a route a VRF
imports, and what a table-map is given. `match rpki not-found` therefore holds for them and the other two never do. Without `rpki` in
the configuration every route is `not-found`.

A route OSPF redistributes has no validation state at all. In a policy
OSPF applies to it, an entry with `match rpki` is passed over whatever
state it names, as an entry with any other clause only a BGP route can
meet.

In an inbound policy the state is the one computed for the route as it
was received, before the policy changes anything. In an outbound policy
it is the state the route has in the BGP table: the one it was given on
receipt, or, for a route the router originates, when it was originated.
In the policy of `afi-safi <family> redistribute <source>` it is the
state the route has once originated, from the router's own AS.
Toward an eBGP neighbor whose `local-as … replace-as`,
`remove-private-as` or `as-override` sends the route with another origin
AS, it is the state of that origin instead (RFC 8893; see
[The state as the neighbor gets it](ch-02-51-bgp-rpki.md#the-state-as-the-neighbor-gets-it)).

When VRPs change, the received routes they cover are run through the
inbound policy again, the redistributed ones through the policy of
their `redistribute` row, the originated ones through the outbound
policies, and every route they cover through the outbound policy of a
neighbor that is sent another origin, so an entry with `match rpki`
follows the state without a `clear` and without a Route Refresh.

### `match aspa`

Matches what the verification of the route's AS_PATH against the ASPA
records came to (draft-ietf-sidrops-aspa-verification): `valid`,
`invalid` or `unknown`. The records come from the router's caches and
from `rpki aspa`; see
[Verifying the AS_PATH](ch-02-51-bgp-rpki.md#verifying-the-as_path).

```console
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

Only an IPv4 or IPv6 unicast route received from an eBGP neighbor that
has an `otc-local-role` is verified, and only while a cache or a record
under `rpki aspa` is configured. Every other route BGP has is
**unverified**, which is none of the three: an entry with `match aspa`
does not match it, whatever outcome it names. That goes for a route of
another address family, a route of a neighbor without a role or of an
iBGP neighbor, a route the router originates, and what a table-map is
given. So `aspa invalid` with
`action deny` never drops a route that was not verified, and a `permit`
entry with `aspa valid` never lets one in: give such a policy a last
entry for the rest.

In a policy OSPF applies to a route it redistributes, an entry with
`match aspa` is passed over, as one with `match rpki` is.

`match aspa` and `match rpki` in one entry both have to hold. In an
inbound policy the outcome is the one found for the route as it was
received; in an outbound policy it is the one the route was given on
receipt.

When an ASPA record changes, the routes with its customer AS on their
AS_PATH are verified again, and those whose outcome changed are run
through the inbound policy again: an entry with `match aspa` follows
the records without a `clear` and without a Route Refresh.

### `match evpn`

Two clauses read what only an EVPN route has:

- **`route-type`** is the type of the route:

  | Value | EVPN route |
  |---|---|
  | `ead` | Type-1, Ethernet Auto-Discovery |
  | `macip` | Type-2, MAC/IP Advertisement |
  | `multicast` | Type-3, Inclusive Multicast |
  | `es` | Type-4, Ethernet Segment |
  | `prefix` | Type-5, IP Prefix |
  | `smet` | Type-6, Selective Multicast |

- **`vni`** is its VNI, 1 to 16777215. Type-4 and Type-5 routes have none to
  match.

This policy keeps the MAC addresses of one VNI from a neighbor, and sends it
everything else:

```console
policy NO-MACS-100 {
    entry 10 {
        action deny;
        match {
            evpn {
                route-type macip;
                vni 100;
            }
        }
    }
    entry 20 {
        action permit;
    }
}
```

Neither clause holds for a route of another family. The policies of a VRF
have [rules of their own](ch-05-00-policy.md#the-routes-a-vrf-imports-and-exports).

Releases up to v26.12.4 matched Type-1 and Type-4 routes as `macip`, and
nothing as `ead` or `es`. A policy that is to apply to all three has to name
each of them now, in an entry of its own.

## All clauses are AND'd

```console
policy STRICT {
    entry 10 {
        action permit;
        match {
            prefix-set CUSTOMER-NETS;
            as-path FROM-65003;
            med {
                le 100;
            }
            origin igp;
        }
    }
}
```

A route is permitted only if it is in `CUSTOMER-NETS`, has an
AS_PATH containing `65003`, has `MED <= 100`, and has `ORIGIN =
igp`. Any one missing — and the clause fails, the entry skips,
default-deny applies.
