# RPKI for BGP — RTR client, origin validation, VRF, ASPA

**Status: decisions confirmed 2026-12-06; PR 1 to PR 7 of §6 are built.
Of ASPA (§7) the first piece is built (PR 9a): `crates/rtr-packet` reads
and writes RTR version 2 and the ASPA PDU. The daemon asks a cache in
version 1 as before and holds no ASPA data yet.**
The proposals of §2 were accepted as written; §8 records how each open
question was closed. The last one (ASPA timing) was closed on
2026-12-08: ASPA is built on the Internet-Drafts. §7.6 has the questions
ASPA itself opens.

Plan for RPKI-based route security in zebra-rs BGP: an RPKI-to-Router (RTR)
client that receives Validated ROA Payloads (VRPs) from validator caches, a
VRP table, RFC 6811 origin validation of every IPv4/IPv6 unicast route,
policy matching on the result, re-evaluation on VRP change without Route
Refresh (RFC 9324), the configuration / show / clear CLI, and the same in a
VRF. ASPA path verification is a later phase (§7).

Out of scope: BGPsec (RFC 8205); running a validator (zebra-rs is an RTR
client only — Routinator, rpki-client + StayRTR, FORT or RTRTR sit in
front of it); SLURM files (RFC 8416, a validator-side feature — §2.10
gives the local equivalent).

References: RFC 6810 / 8210 (RTR v0 / v1), RFC 6811 + 8481 (origin
validation and its clarifications), RFC 9324 (no Route Refresh), RFC 8893
(export), RFC 8097 (validation-state extended community), RFC 9234 (BGP
Role, already implemented — `bgp-rfc9234-plan.md`),
draft-ietf-sidrops-8210bis-31 (RTR v2),
draft-ietf-sidrops-aspa-verification-33 and
draft-ietf-sidrops-aspa-profile-32: the revisions current on 2026-12-08,
all three in IESG evaluation. Vendor behaviour was looked up on
2026-12-06; the pages are listed at the end.

> §1.1 and §1.2 were checked against the RFC text when PR 1 was written:
> RFC 6810, 6811 and 8210 are in `rfc/bgp/`, and every PDU length, type
> code, error code and timer range below is pinned by a test in
> `crates/rtr-packet`. RFC 8481 and 9324 were added and re-read for PR 3
> (§1.2, §1.3). RFC 8893 and 8097 were added to `rfc/bgp/` and §1.4
> was corrected against their text in PR 8a (2026-12-09) and re-read
> for PR 8b. §7 was
> written from the three drafts as read on 2026-12-08; their text is in
> `rfc/bgp/` under the draft's name and revision.

## 0. What is already in the tree

| Piece | Status |
|---|---|
| RTR client, VRP table, origin validation, ASPA | none |
| `show bgp` header | already prints `RPKI validation codes: V valid, I invalid, N Not found` (`bgp/show.rs` `SHOW_BGP_HEADER`); no column behind it. `write_bgp_route_line` emits four status characters (`{stale}{valid}{best}{internal}`) |
| Adj-RIB-In | **always stored, with the pre-policy attribute**, for every peer: the shard ingest does `adj_in_mut(ident).add(..)` unconditionally (`bgp/shard/dispatch.rs`, "Adj-RIB-In keeps the pre-policy attribute"). `soft-reconfiguration inbound` (`PeerConfig.soft_reconfig_in`) only chooses, on a *policy edit*, between replaying the stored table and sending Route Refresh (`peer.rs::apply_soft_in_peer`). RFC 9324's "keep the full Adj-RIB-In" is therefore already met |
| Per-row replay | `route_soft_in_peer` / `route_soft_in_peer_v4` (`route.rs`), shard half `handle_soft_in_v4` (`shard/dispatch.rs`) — re-runs inbound policy over a peer's stored rows and reports best-path deltas |
| Inbound policy | `apply_policy_net` → `policy_list_apply_net` → `entry_matches(entry, prefix, attr, weight, tag)` (`route.rs`); one dual-stack path for v4/v6, in and out. Match clauses are fields on `PolicyEntry` (`policy/policy_list.rs`); the schema is `list policy / list entry / container match` in `config.yang` |
| Sharding | at N>1 inbound policy runs in the shard against a replicated snapshot (`InPolicy`, pushed by `ShardMsg::PolicyReplace` from `Bgp::shard_replace_in_policy`); `BgpVrf` holds an inline `BgpShard` and never uses the pool |
| Policy actor | `policy::serve`, `Message::{Subscribe,Register,…}`, `PolicyRx` (`policy/inst.rs`); spawned unconditionally in `main.rs` and subscribed to config + show. Both `Bgp` and each `BgpVrf` hold their own `policy_rx` — the shape to copy for an RPKI actor |
| Per-VRF BGP | one `BgpVrf` task per `router bgp vrf X` (`bgp/vrf/`), sockets through `ProtoContext::for_vrf` (`SO_BINDTODEVICE`); shares `route.rs` ingest and the `BgpShowView` renderers with the default instance |
| VRF-bound sockets outside BGP | `ProtoContext::for_vrf_no_rib(vrf_id, vrf_ifname)` exists (`context/proto.rs`) |
| BGP Role | `otc-local-role` per neighbor (`PeerConfig.otc_local_role`) — the relationship ASPA needs is already configured |
| AS_PATH helpers | `As4Path::contains_as_set_or_confed_set`, `strip_confed_segments`, `neighboring_as` (`crates/bgp-packet/src/attrs/aspath.rs`); no origin-AS helper |
| RFC 8097 extended community | not decoded; the codec names `TransOpaque = 0x03` only, and 8097 is non-transitive opaque `0x43` |
| Prefix trie | `prefix-trie = "0.10.2"` is already a dependency of `zebra-rs` |
| TCP-AO | neighbor `tcp-ao { key-chain }`, key chains resolved through the policy actor |
| Shared read-mostly state | precedent: `script::REGISTRY` is a `RwLock<Arc<Scripts>>` |
| BDD helpers | scripted peers and servers live in `bdd/tests/scripts/*.py` |

## 1. Semantics to implement (normative summary)

### 1.1 RTR (RFC 8210, falling back to RFC 6810)

PDUs — 8-octet header: version, type, a 16-bit field (session-id, error
code, or flags + zero for Router Key; zero otherwise), length of the
whole PDU. Fields the RFC marks "zero" and the flag bits above bit 0 are
sent as zero and ignored on receipt.

| Type | Name | Direction | Length |
|---|---|---|---|
| 0 | Serial Notify | cache → router | 12 |
| 1 | Serial Query | router → cache | 12 |
| 2 | Reset Query | router → cache | 8 |
| 3 | Cache Response | cache → router | 8 |
| 4 | IPv4 Prefix | cache → router | 20 |
| 6 | IPv6 Prefix | cache → router | 32 |
| 7 | End of Data | cache → router | 24 (v1, carries Refresh / Retry / Expire), 12 (v0) |
| 8 | Cache Reset | cache → router | 8 |
| 9 | Router Key (v1) | cache → router | variable — BGPsec; parsed and ignored |
| 10 | Error Report | both | variable |
| 11 | ASPA (v2) | cache → router | 12 + 4 for each Provider AS — §7.1 |

* **Session.** Connect, send Reset Query (or Serial Query when we hold a
  session-id and serial), receive Cache Response, a run of prefix PDUs
  (flag bit 0: 1 announce, 0 withdraw), End of Data. The set takes effect
  **only at End of Data**, atomically.
* **Incremental update.** Serial Notify, or the Refresh timer, triggers a
  Serial Query. Cache Reset in reply means "I cannot give you a delta":
  send Reset Query.
* **Session-id mismatch** (RFC 8210 §5.1). A Reset Query's Cache Response
  *sets* the session-id. Any later PDU that carries another one — the
  Cache Response to a Serial Query, a Serial Notify, an End of Data —
  means the cache is a different instance: send Error Report 0 (Corrupt
  Data), close, and **flush everything learned from that cache at once**,
  then reconnect with a Reset Query. The RFC makes the flush a MUST, so
  the old set is *not* kept until the new End of Data. With the union of
  §2.11 only that cache's contribution goes; a route it alone covered is
  NotFound until the resync (fail-open).
* **Timers** (v1, from End of Data; v0 uses the defaults): Refresh 3600 s
  (1–86400), Retry 600 s (1–7200), Expire 7200 s (600–172800); a cache
  must send Expire larger than both others. Expire runs from the last
  successful End of Data; when it fires the cache's data is dropped.
  **A TCP drop alone never flushes data.**
* **Version negotiation** (RFC 8210 §7). Every connection starts with our
  Reset Query or Serial Query at the highest version we implement. A
  cache that answers in a lower version, or sends Error Report 4
  (Unsupported Protocol Version) and closes, makes us retry at the lower
  version. The negotiated version is remembered per cache. **A Serial
  Notify that arrives before the first answer is ignored**, whatever
  version it carries (version 0 caches send them early). Once negotiated,
  a PDU in another version drops the session with Error Report 8.
* **Errors.** Error codes 0–8; all are fatal except 2. Corrupt Data,
  Withdrawal of Unknown Record and Duplicate Announcement: send Error
  Report, close, reconnect with Reset Query. No Data Available: keep what
  we have, retry after Retry. **An Error Report is never answered with an
  Error Report** (§5.11): a broken one just drops the session. Version 2
  adds codes 9–13 and changes which codes are fatal and what fatal
  means: §7.1.
* **Transport.** Plain TCP, port 323 (`rpki-rtr`); in practice caches
  listen elsewhere (Routinator 3323, StayRTR 8282), so the port is always
  configurable. Protected transports: TCP-AO, SSH, TLS (324), TCP-MD5.

### 1.2 Origin validation (RFC 6811, RFC 8481)

A VRP is `(prefix, max-length, origin AS)`. For a route `(P, origin)`:

1. *Covering* VRPs: every VRP whose prefix contains P (equal or shorter).
2. None → **NotFound**.
3. Any covering VRP with `VRP.asn == origin`, `origin` usable and
   `len(P) <= VRP.max-length` → **Valid**.
4. Otherwise → **Invalid**.

Origin AS of a route: the rightmost AS of the final AS_PATH segment when
that segment is an AS_SEQUENCE; **the local AS** when the AS_PATH is empty
or its final segment is a confederation segment; **none** when the final
segment is an AS_SET. "None" matches no VRP, so such a route is Invalid if
covered and NotFound otherwise. AS 0 in a VRP never matches (RFC 7607): it
makes the covered space Invalid unless another VRP matches.

RFC 8481: set the state on **every** route — eBGP, iBGP, locally
originated (section 4, with the router's own AS as the origin of a route
that has no AS_PATH) — and **apply no policy by default** (section 5).
The operator's policy is the only thing that acts on the state. PR 3
sets it on every received IPv4 / IPv6 unicast route; PR 8a on every
IPv4 / IPv6 unicast route the router originates (`network`,
redistribution), with the router's own AS as the origin.

### 1.3 Change without Route Refresh (RFC 9324)

New VRP data must not make the router ask its neighbors for a Route
Refresh. Either keep the full Adj-RIB-In or keep the routes dropped by
validation (section 5: "MUST either keep the full Adj-RIB-In or
implement the specification in Section 4"). zebra-rs keeps the full
Adj-RIB-In already (§0), for every neighbor and whatever
`soft-reconfiguration inbound` says, so there is no knob to add. Section
4 also wants the RPKI check run before any policy that may change path
attributes: the state is computed from the route as received, and
computed again from the Adj-RIB-In row, which is that route.

### 1.4 Later pieces

* RFC 8893 (updates RFC 6811). The *effective origin AS* is the origin
  AS of the UPDATE as it will be (or would be) sent to the neighbor,
  after egress configuration and policy: removal of private ASes,
  confederation handling, migration (RFC 7705: `local-as`), AS_PATH
  manipulation. Egress policy MUST determine the state from it (§3).
  The same policy primitives MUST be available "in ingress,
  redistribution, and egress policies" (§3). SHOULD: a validating
  policy that can be applied after the non-validating outbound ones
  (§4); a way to list the announcements not sent to a neighbor because
  they were invalid, while they are in memory (§4).
* RFC 8097. Non-transitive opaque extended community, type `0x43`,
  sub-type `0x00`, five reserved octets (MUST be 0, ignored on receipt),
  last octet 0 valid / 1 not-found / 2 invalid. When configured, SHOULD
  be attached to UPDATEs to iBGP neighbors; a receiver without a state
  of its own SHOULD derive one from it. SHOULD NOT send more than one;
  of several received, MUST keep the numerically greatest; a value above
  2 MUST be discarded with a log (as RFC 7606's attribute discard). By
  default MUST be dropped from an eBGP neighbor without processing and
  SHOULD NOT be sent to one; it SHOULD be possible to configure either
  (two ASes under one administration).

## 2. Decisions (confirmed 2026-12-06)

1. **Own codec crate, `crates/rtr-packet`.** Every protocol here has an
   in-house codec crate (`bgp-packet`, `bfd-packet`, `stamp-packet`, …);
   RTR is about a dozen PDU types, most of fixed length. NLnet Labs' `rpki` crate has an
   RTR client, but it brings its own session model and dependency tree for
   little code saved. The crate encodes both directions so tests and a BDD
   stub can speak the cache side.
2. **A top-level RPKI actor, `zebra-rs/src/rpki/`, not a BGP sub-module.**
   It owns the `rpki { … }` configuration, the RTR sessions and the VRP
   table, and is spawned unconditionally in `main.rs` next to the policy
   actor (idle when unconfigured). Reason: the data is one per router and
   has several readers — the default BGP task, every `BgpVrf` task and the
   shard pool workers.
3. **One VRP database for the whole daemon**, shared by the default
   instance and all VRFs (§4). No per-VRF databases.
4. **The table is shared by handle; changes are announced by message.**
   `Arc<RpkiDb>` with the VRP tries behind a `RwLock`
   (precedent: `script::REGISTRY`). Readers take the read lock for one
   UPDATE's worth of lookups. Only the RPKI actor writes: a delta is
   applied in place under the write lock; a full replacement is built
   outside the lock and swapped in. **After** the write it sends
   `RpkiRx::Changed` to every subscriber. A route validated just before
   the write is re-validated when its task handles the message; one
   validated just after already has the new answer. No lost update, no
   ordering requirement beyond "message after write".
5. **Validation state is a field on the row**: `BgpRib.rpki: RpkiState`
   (`NotFound` default, `Valid`, `Invalid`; `repr(u8)` with the RFC 8097
   values). Computed where inbound policy is computed — on the main task at
   N=1 and in a VRF, in the shard at N>1 — immediately before policy, stored
   on the Adj-RIB-In row and copied to the Loc-RIB row.
6. **Policy only; never in best-path.** `match rpki {valid|invalid|not-found}`
   is the single consumer. There is no implicit drop and no best-path step.
   IOS / IOS-XE put validity into best-path selection by default and the
   NLNOG guide tells operators to turn that off; XR and SR OS offer it as a
   knob. Not offered here (§8.6).
7. **Always on, every instance.** When the database has at least one source
   (a cache or a static entry), every received IPv4/IPv6 unicast route in
   every BGP instance gets a state. No enable knob, per RFC 8481's "mark
   everything, act on nothing". With an empty database every route is
   NotFound and the lookup is skipped. The V/I/N column is printed only
   when `rpki` is configured (§8.3 for the per-VRF opt-in alternative).
8. **Families: IPv4 unicast and IPv6 unicast (SAFI 1) only.** VPN, EVPN,
   flowspec, labeled-unicast and the rest stay `NotFound` and unvalidated.
9. **Re-evaluation is targeted and replays from Adj-RIB-In** (§5.4). It
   never sends Route Refresh and does not depend on
   `soft-reconfiguration inbound`.
10. **Local static VRPs** (`rpki static …`), the Junos `static record` /
    SR OS `static-entry` equivalent. They are one more source in the union,
    cover the "my validator is wrong about this prefix" case, and make the
    whole validation path testable in BDD before any RTR code exists.
11. **Several caches: the union.** The router holds a session to every
    configured cache; a VRP is in effect while at least one source
    announces it (per-source bitmask on the entry). Additions therefore
    take effect as soon as any cache has them and removals when the last
    one drops them — fail-open in both directions. No `preference` in the
    first cut (§8.4).
12. **Transport: plain TCP first, TCP-AO second** (the key-chain machinery
    exists). SSH and TLS need new dependencies and are deferred.
13. **State spelling: `valid`, `invalid`, `not-found`** everywhere (config,
    show, JSON), matching the existing legend and IOS; FRR's `notfound` is
    not offered as an alias.

## 3. CLI

### 3.1 Configuration

```
rpki {
  cache rtr1 {
    address 192.0.2.10;          // IPv4 or IPv6
    port 3323;                   // default 323
    vrf mgmt;                    // VRF the session is made in; default: default VRF
    source-address 192.0.2.1;    // optional
    refresh-interval 300;        // optional overrides of the values the
    retry-interval 60;           //   cache sends in End of Data
    expire-interval 7200;
    tcp-ao { key-chain RTR; }    // as on a BGP neighbor
  }
  cache rtr2 {
    address 2001:db8::10;
  }
  static 192.0.2.0/24 {
    origin-as 65001 { max-length 24; }   // max-length default: the prefix length
    origin-as 65002;
  }
  static 2001:db8:100::/40 {
    origin-as 0;                 // AS 0: nobody may originate this space
  }
  tracing { session; packet; table; }
}
```

Set form: `set rpki cache rtr1 address 192.0.2.10`,
`set rpki static 192.0.2.0/24 origin-as 65001 max-length 24`.

YAML (what BDD configs use):

```yaml
rpki:
  cache:
    - name: rtr1
      address: 192.0.2.10
      port: 3323
  static:
    - prefix: 192.0.2.0/24
      origin-as:
        - as: 65001
          max-length: 24
```

Schema notes:

* `container rpki` at the root of `config.yang`'s `grouping config`, beside
  `list policy` and the `*-set` lists. Presence-free: an empty container is
  "not configured".
* `list cache { key name; }` — a name, not the address, is the key, so two
  caches on one host (different ports) are expressible and show / trace
  lines have a stable label. `address` is required for the session to
  start; a cache without one sits in `Idle (no address)`.
* `list static { key prefix; list origin-as { key as; leaf max-length; } }`
  — two nested single-key lists give the one-line `set` form above. The
  tree has no composite-key list today, so this avoids needing one.
* A static prefix with host bits (`192.0.2.1/24`) fails the commit, as
  does a `max-length` outside the prefix's range (`check::rpki_static`).
  Other spellings the schema's types take — `2001:DB8::/32`, an AS
  written `065001` — are list entries of their own; they come to one VRP
  in the table, which is there while any of them is configured.
* `must` is parsed but not evaluated: range and consistency checks
  (`max-length` between the prefix length and 32 / 128, timer ranges of
  §1.1, `expire-interval` greater than `refresh-interval` and
  `retry-interval`) go in `config/check.rs` and the config callbacks.
* Changing `address`, `port` or `vrf` makes the cache another cache: its
  session starts over with a Reset Query. Changing `source-address` or
  `tcp-ao` changes the way to the same cache: a new connection, which
  asks with a Serial Query from the serial held (PR 6's notes in §6). A
  changed timer override is the interval in use from the commit on, and
  is what each timer runs for the next time it is started; a timer that
  is running is left alone. Deleting a cache removes its contribution
  immediately.
* A cache may not be named `static` (the name the `Source` column gives
  the configuration), and there are at most 31 caches: a VRP's sources
  are one bit each in a 32-bit word. Both are commit checks
  (`check::rpki_cache`), with the timer ordering above, and with what
  PR 6 added: `source-address` is of the family of `address`, `vrf` is
  not `default`, and `tcp-ao` names a key chain.

No knob is added under `router bgp` or `router bgp vrf X` in the first cut.

### 3.2 Policy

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

The neighbor attachment is the existing per-AFI binding, unchanged; the
same works on a neighbor under `router bgp vrf X`.

* New leaf `match / rpki`, `enumeration { valid; invalid; not-found; }`,
  → `PolicyEntry.match_rpki: Option<RpkiState>`.
* Inbound: compared with the state just computed for the route.
* Outbound (first cut): compared with the state stored on the Loc-RIB row,
  i.e. the state the route had on receipt. RFC 8893's effective-origin
  rule is PR 8.
* Non-BGP consumers: `match rpki` joins the "BGP-only match never
  holds" list of OSPF's redistribution policy (`ospf/inst.rs`, one
  function for v2 and v3). IS-IS evaluates no policy list.
* EVPN and BGP-LS have matchers of their own; there the clause holds
  for `not-found` only, the state every route of those families has.
* Table-map and redistribution-into-BGP policies see `not-found`.

### 3.3 Show and clear

| Command | Output |
|---|---|
| `show rpki` | summary: caches and their state, VRP counts per family and per source, time and size of the last change |
| `show rpki cache [NAME]` | per cache: address, port, VRF, state, protocol version, session-id, serial, Refresh / Retry / Expire (configured, received, remaining), VRPs contributed, last End of Data, connects, resets, last error |
| `show rpki table [ipv4\|ipv6]` | every VRP: prefix, max-length, origin AS, sources |
| `show rpki prefix P [origin-as N]` | VRPs covering P; with `origin-as`, the state a route `(P, N)` would get |
| `show rpki as-number N` | VRPs naming AS N |
| `show bgp rpki {valid\|invalid\|not-found} [ipv4\|ipv6]` | Loc-RIB routes in that state (IPv4 unicast when no family is named) |
| `show bgp vrf X …` | the same BGP commands inside a VRF, `show bgp vrf X rpki {valid\|invalid\|not-found} [ipv4\|ipv6]` among them |
| `clear rpki cache [NAME]` | drop the session and resynchronise with Reset Query; the cache's data stays in use until the new End of Data |

Existing BGP output gains:

* A leading one-character column `V` / `I` / `N` on route lines in the
  table views (Loc-RIB and `received-routes`), printed only when `rpki` is
  configured; otherwise the lines are byte-identical to today.
* `show bgp P` detail: a line `RPKI validation state: valid`.
* JSON: `"rpki_validation_state": "valid" | "invalid" | "not-found"`,
  absent when `rpki` is not configured.

`show rpki …` is answered by the RPKI actor and is not VRF-scoped (one
database). Every command renders JSON under `-j`. Grammar goes in
`exec.yang` (`show rpki`, the `rpki` selector under `show bgp`) and
`configure.yang`'s `clear` container.

The family comes after the state, not before it as first written
(`show bgp ipv4 rpki invalid`): `ipv4` and `ipv6` under `show bgp` are
lists keyed by a prefix, an address or `summary`, and the word after
them is taken for that key. `rpki` is a list of its own under
`show bgp`, keyed by the state, with `ipv4` and `ipv6` as leaves. It is
part of the grouping `bgp-show-afi-rib`, which `show bgp` and
`show bgp vrf <name>` both use.

### 3.4 Tracing

`rpki tracing { all; session; packet; table; }` in a
`zebra-rpki-tracing.yang` module (pattern: `zebra-rib-tracing.yang`):
`session` = connect / FSM / timers, `packet` = one line per PDU, `table` =
what an answer did to the table (VRPs announced and withdrawn, and how
many came into effect or went out of it). A line is in force when it is
entered, not at the commit. A failure of a session is a warning with or
without tracing, once: a cache that is down says so the first time and
not at every Retry interval, until it has answered a query again or the
error is another one.

Not built: a `rpki` category in BGP tracing for per-route state changes
during re-evaluation.

## 4. VRF support

### 4.1 What commercial vendors do

| Vendor | In a VRF? | Shape |
|---|---|---|
| Cisco IOS-XR | yes | `bgp origin-as validation enable` under the VRF's address family; `rpki server` stays under the global `router bgp`; `bind-source` to reach a cache through a VRF. Reported working on 6.5.3 / 6.6.3 (community sources, not Cisco documentation) |
| Juniper Junos | yes | a policy's `from validation-database` queries the validation database of its own routing instance and falls back to the primary instance |
| Nokia SR OS | yes, from 19.7.R1 | `enable-origin-validation` on the VPRN BGP group; `rpki-session` under the base router or the management instance |
| Cisco IOS / IOS-XE | apparently not | one lab report found no way to enable it in a VRF |
| Arista EOS, Huawei VRP | not confirmed | nothing found either way |
| FRR 10.0 (reference) | yes | `rpki` configured inside the `vrf` node, with its own caches |

The pattern on the service-provider platforms: **one set of cache
sessions, validation usable per VRF, and "which VRF do I reach the cache
through" as a separate knob.** The use case is Internet-in-a-VRF: transit
and peering sessions live in a VRF and need exactly the validation the
default table would get.

### 4.2 Design

Three separate things, all covered:

1. **Validation inside a VRF.** `BgpVrf` shares the ingest path, so
   decision 7 applies unchanged: every IPv4/IPv6 unicast route received
   from a CE / peer in a VRF gets a state from the one shared database, and
   a policy bound to a VRF neighbor can `match rpki`. No configuration
   under `router bgp vrf X`. Each `BgpVrf` subscribes to the RPKI actor at
   spawn (as it does to the policy actor); it must not rely on the default
   task relaying, although the default task could (the
   `BgpVrfMsg::Tracing` mirror pattern). There is no unsubscribe at
   despawn: the task's channel closes and the actor forgets it (§5.3).
2. **Reaching a cache through a VRF.** `rpki cache NAME vrf V` builds the
   session socket with `ProtoContext::for_vrf`, bound to the VRF's
   device. The actor learns the VRFs the way protocols do — config intent
   plus `RibRx::VrfAdd` — and the cache waits in `idle (vrf V not ready)`
   until both are present. It is never dialed with a socket that is not
   bound to that device, so a session is only ever made inside the VRF
   (PR 6's notes in §6 have what the kernel does while the VRF's table
   has no route to the cache). The VRPs the cache sends are the
   daemon's, as any cache's.
3. **Routes that cross between tables.** A route imported into a VRF from
   VPNv4/v6, or exported from one, is not a received unicast route there:
   it is not validated and shows `not-found`. Validation happens where the
   route was learned from a neighbor.

What is deliberately not provided: per-VRF caches or per-VRF VRP sets (the
FRR shape). If it is ever needed, the hook is a named database on
`RpkiDb` and a `rpki database NAME` leaf under the VRF.

## 5. Architecture

### 5.1 Modules

```
crates/rtr-packet/            PDU codec, both directions, no I/O
zebra-rs/src/rpki/
  mod.rs      what the rest of the daemon uses
  inst.rs     the actor: config, show, subscriptions, source bookkeeping
  rtr.rs      one RTR session: FSM, timers, pending set
  table.rs    RpkiState, Vrp, VrpTable + validate(), RpkiDb
  aspa.rs     AspaTable: per customer AS, each source's providers and
              the effective set (§7.3)
  verify.rs   AspaState, Validity (the two states of a route), the
              verification of an AS_PATH against the AspaTable (§7.4)
  config.rs   /rpki/... callbacks
  show.rs     show rpki ...
zebra-rs/src/bgp/rpki.rs      RpkiView (the database as one instance reads
                              it), the Adj-RIB-In walks (by prefix for
                              the VRPs, by customer AS for the ASPA
                              records), the shard's side of a
                              re-evaluation
crates/bgp-packet/            OriginAs, As4Path::origin_as
```

### 5.2 Data

```rust
pub enum RpkiState { Valid = 0, NotFound = 1, Invalid = 2 }   // RFC 8097 values
pub enum OriginAs { As(u32), None }                           // None: AS_SET tail

struct VrpEntry { max_len: u8, asn: u32, sources: u32 }       // bit per cache, bit 31 = static
struct VrpTable {
    v4: PrefixMap<Ipv4Net, SmallVec<[VrpEntry; 1]>>,
    v6: PrefixMap<Ipv6Net, SmallVec<[VrpEntry; 1]>>,
}
pub struct RpkiDb { vrp: RwLock<VrpTable>, sources: AtomicU32 /* 0 = skip lookups */ }
```

* `validate(prefix, origin)` walks the covering nodes (at most 33 / 129)
  and applies §1.2. Global VRP count is of the order of 10^6; the table is
  tens of megabytes.
* `As4Path::origin_as(local_as) -> OriginAs` is added to `bgp-packet`
  beside `neighboring_as`, implementing the §1.2 origin rule (including
  confederation tails).
* An entry is *in effect* while `sources != 0`. The actor reports a change
  only when an entry goes between zero and non-zero.

### 5.3 Messages

```rust
// to the actor
enum Message { Subscribe { who: String, tx } }
// from the actor, always sent after the table write
enum RpkiRx {
    Changed { v4: Arc<[Ipv4Net]>, v6: Arc<[Ipv6Net]> },  // prefixes of the VRPs that changed
    ChangedAll,                                           // initial sync, or a very large delta
    AspaChanged { customers: Arc<[u32]> },                // PR 9c: customer ASes whose providers changed
    AspaChangedAll,                                       // PR 9c: as ChangedAll, for the ASPA records
}
```

`who` is `bgp` or `bgp-vrf:<name>`. The lists are deduplicated and a
prefix already covered by another entry of the list is dropped. Above a
threshold (to be measured; start at 10 000 entries) the actor sends
`ChangedAll`. A subscription is answered with `ChangedAll` at once. There
is no `Unsubscribe`: a subscriber whose channel is closed is dropped at
the next change, and one that subscribes again under its name replaces
its entry.

### 5.4 Re-evaluation

A changed VRP for prefix Q can alter the state of exactly the routes whose
prefix lies inside Q. `AdjRibTable` is a `BTreeMap` keyed by `Ipv4Net` /
`Ipv6Net`, which `ipnet` orders by address and then length, so those rows
are one contiguous range starting at Q (pin this with a unit test).

On `Changed`, per BGP task (and per shard at N>1, via a new
`ShardMsg::RpkiRevalidate` fanned out by the main task):

1. For each peer, for each Q: range-scan the peer's v4 / v6 Adj-RIB-In.
2. Recompute the state of each row. Unchanged → next row.
3. Changed → store it on the Adj-RIB-In row, then:
   * if the peer's inbound policy uses `match rpki` (a `uses_rpki` flag
     computed when the `InPolicy` snapshot is built, following `call`
     chains): replay that one row through the same per-row path soft-in
     uses — policy, Loc-RIB, best-path, FIB, advertise;
   * otherwise update the state on the Loc-RIB row in place; no best-path
     run, no advertisement.
4. `ChangedAll` is the same walk over every row.

The walk is chunked and yields between chunks so keepalives and the
liveness lane are not starved; a full table against a full VRP set is a
few million trie lookups.

As built in PR 3, which differs in four places:

* **The row is received again, not replayed as soft-in replays it.**
  Soft-in adds the row as reachable and does not track its next hop
  (it builds its `BgpTop` without the next-hop cache): right for a
  policy edit, where the route was usually in before, and wrong for a
  route that validation kept out and now lets in — it would be
  installed and advertised before its next hop is known to resolve, and
  would not follow the next hop afterwards. So a changed row goes
  through the receive path a second time: next-hop tracking on main,
  then validation, inbound policy, Loc-RIB, best-path, FIB and
  advertisement where an UPDATE gets them. For IPv4 at N>1 that is a
  round trip — the shard that owns the row hands it to main
  (`ShardOut::RpkiReplayV4`), main tracks the next hop and sends it back
  (`ShardMsg::RpkiReplayV4`) — and the shard applies it only if the
  Adj-RIB-In still holds the very attribute it handed out
  (`Arc::ptr_eq`): an UPDATE or a withdraw that arrived in between
  wins. IPv6 is received on main and is replayed there.
* **Outbound policies count too.** A row is also received again when an
  outbound policy of its family, on any neighbor, has a `match rpki`:
  that is what runs the advertisement again. With neither, the state is
  written on the Adj-RIB-In and Loc-RIB rows (and on main's replica of
  the IPv4 Loc-RIB at N>1, `ShardOut::RpkiStateV4`) and nothing else
  happens.
* **`uses_rpki` is computed when it is asked for**, by `PolicyList::
  uses_rpki()` on the policy snapshot, not kept as a flag.
* **The walk is one step, not chunked.** With static VRPs a change is a
  commit and covers a few prefixes; a `ChangedAll` costs what a change
  of every neighbor's inbound policy costs today. Chunking comes with
  the RTR client (PR 5), where a change that covers the full table is
  routine.

The range scan does not need a key to have its host bits clear. The
Adj-RIB-In keeps a row under the prefix as it is given, and `ipnet`
orders by the address as stored, so a row whose key has bits set after
its length (`10.0.0.129/25`) lies in the range of every prefix its
network is inside, and is found. A key in the range whose network is
outside (`10.0.0.129/8` under `10.0.0.0/16`) is looked at too; no VRP
of its prefix changed and its state comes out as it was. When this was
built a neighbor could make such a row: the NLRI parser kept the
trailing bits of a received prefix, which only a length that is not a
multiple of eight has (`19 0a 00 00 81` for `10.0.0.128/25`). Clearing
them is its own change (#2779).

IPv6 rows of a neighbor whose session is down (kept through a graceful
restart) are not received again — the receive path reads the live
session — and have their state written in place: inbound policy sees
the new state when the neighbor sends the route again.

Start-up order is not controlled: BGP sessions may come up before the
first cache synchronises, in which case routes are first accepted as
`not-found` and corrected by the `ChangedAll` that follows the first End
of Data (§8.5).

### 5.5 RTR session FSM

`Idle → Connecting → Syncing(reset) → Synced ⇄ Syncing(serial)`, with
`Retry` wait on any failure. A cache that cannot be dialed yet (no
address, its VRF not in the kernel, no key of its key chain) is `Idle`
with the reason; a connection the kernel refused to attempt waits five
seconds in `Retry`, not the Retry interval (PR 6's notes in §6). PDUs
between Cache Response and End of Data
accumulate in a pending set; End of Data hands the actor one delta
(serial query) or one complete set (reset query), which the actor diffs
against that cache's current contribution before writing. Expire is
tracked per cache by the actor, independent of the TCP state. A
session-id mismatch is the one session failure that also clears the
cache's contribution straight away (§1.1); every other failure leaves it
to Expire. The mismatch is found by the router (a PDU under another
Session ID) or by the cache, which then answers a Serial Query with
Error Report 0; PR 5's notes in §6 have what real caches do.

The codec (`rtr_packet::Packet::decode`) hands the FSM one PDU at a time
with the version it was sent in, and rejects a bad header as soon as its
eight octets are in. What the FSM adds on top: the version and session-id
comparisons, `Timers::clamped()` on a received End of Data, and the
answer to a `ParseError` — `ErrorReport::new(err.error_code(), <the PDU
still at the front of the buffer>, text)` unless `!err.reportable()`,
then close.

Bounds: every fixed-layout PDU is length-checked before parsing; Error
Report text and an oversized PDU are capped; a per-cache VRP ceiling
(compile-time, a few million) turns a runaway cache into a session error
instead of an allocation failure. The codec keeps the parsing rules the
other packet crates follow: parse from a bounded slice, reject trailing
bytes, enforce the fixed length of each type, and never panic on input.

## 6. Phases (one PR each, smallest first)

### PR 1 — codec (`crates/rtr-packet`) — built
* RFC 6810 / 8210 / 6811 text into `rfc/bgp/`.
* PDU types 0–10 for v0 and v1, parse and emit, both directions; Router
  Key decoded structurally and left to the caller; a bad version, type or
  length → typed `ParseError` carrying the header and mapping to the Error
  Report code (4, 5 or 0).
* Two entry points: `Packet::parse` (exactly one PDU) and
  `Packet::decode` (off a growing `BytesMut`; `Ok(None)` while
  incomplete; buffer untouched on error).
* A PDU is capped at 65 535 octets (`MAX_PDU_LEN`): only Router Key and
  Error Report are variable, and the cap is checked from the header.
* Not in the codec, by design: session-id / serial tracking, timer range
  enforcement (`Timers::is_valid` / `clamped` are offered, parsing accepts
  any value), host bits in a prefix (kept as sent; `net()` masks them),
  duplicate announcements and unknown withdrawals.
* Tests: round-trip of every PDU in both versions against byte strings
  written out from the RFC diagrams, v0 vs v1 End of Data, every wrong
  length for every fixed-length type, truncated / over-length / trailing
  input, prefix / max-length combinations, Error Report inner lengths,
  stream decoding in every chunk size, and a deterministic
  no-panic sweep (truncations, single-octet changes, random bodies).
* **Not done: a byte stream recorded from a real cache.** The public
  cache tried from the development host was unreachable (IPv4 timed out,
  no IPv6 route), so the vectors are RFC-derived only. First contact with
  Routinator / StayRTR happens in PR 5; record a fixture there
  (done: `tests/real_caches.rs`).

### PR 2 — RPKI actor, static VRPs, `show rpki` (no effect on routing) — built
* `zebra-rs/src/rpki/` with `inst.rs`, `table.rs`, `config.rs`, `show.rs`;
  the task is spawned from `main.rs` like the policy task and subscribed
  as `"rpki"` for config and show. `Rpki.db` is the `Arc<RpkiDb>` PR 3
  hands to BGP.
* `OriginAs` and `As4Path::origin_as` are in `bgp-packet` already (they
  were listed under PR 3): `validate()` takes the origin, and the tests
  of the chain AS_PATH → origin → state belong beside it.
* `container rpki { list static … }` in `config.yang`. The commit check
  of §3.1 is strict at startup too: the leaves are new, so no file an
  earlier release wrote can hold a value it refuses.
* The lines of a commit edit the configured entries; the database
  follows at `CommitEnd`, in one write, so a reader sees the VRPs of
  before the commit or of after it. The configured entries are kept
  under their words as written (§3.1), and a `Delete` of a max-length
  takes back only the value it names: the manager sends the `Delete` of
  the old value and the `Set` of the new one, and the handler does not
  rely on their order.
* `show rpki`, `show rpki table [ipv4|ipv6]`, `show rpki prefix P
  [origin-as N]`, `show rpki as-number N` in `exec.yang`, text and JSON.
  `P` may be an address (its host route). With `origin-as` every covering
  VRP is listed with its result: `match`, `origin AS differs`,
  `longer than max-length`, `AS 0 matches no route`. Routed by `is_rpki`,
  anchored on the root and ahead of the `any`-node tests in
  `SHOW_PROTOS`, so `show bgp … rpki …` stays BGP's.
* Left to the PR that has a caller for it (a binary crate fails clippy on
  code nothing calls): `Message::Subscribe` / `RpkiRx` and the
  `RpkiDb.sources` gate of §5.2 → PR 3; `show rpki cache`,
  `clear rpki cache`, `rpki tracing` and the names of the cache sources
  in the `Source` column (`cache-<bit>` for now) → PR 5.
* Tests: `validate()` on the RFC 6811 truth table, AS 0, an AS_SET
  origin, an empty path and a confederation tail, max-length edges, v4
  and v6, several covering VRPs; source bookkeeping (a VRP stays while
  any source holds it); the config handler for every line shape and both
  orders of a changed max-length; show output, text and JSON; and, in
  `config/tests/rpki.rs`, the grammar of both trees, the routing, the
  commit check, and real commits and a startup load through the manager
  into the task.

### PR 3 — validation, `match rpki`, show column, re-evaluation (default instance) — built
* `BgpRib.rpki`, on the Adj-RIB-In row and the Loc-RIB row; computed
  before inbound policy, in the shard for IPv4 unicast
  (`handle_update_v4`) and on main for IPv6 unicast
  (`route_ipv6_update`), from `RpkiView` — the `Arc<RpkiDb>` and the
  instance's AS, which the configuration sets after the instance exists
  and the shards read through a shared atomic. `ConfigManager.rpki`
  carries the task's handle to `spawn_bgp`; `Bgp::rpki_attach` hands the
  view to the pool and subscribes. A VRF's instance is not attached
  (PR 4) and finds every route `not-found`.
* The `RpkiDb.sources` gate: `validate()` answers `not-found` without a
  lookup while no source is configured, and the show output of §3.3
  reads the same bit.
* `PolicyEntry.match_rpki`, the `match rpki` leaf, the state as an
  argument through `apply_policy_net` / `policy_list_apply_net` /
  `entry_matches` and every caller; the other matchers as §3.2 says.
* Re-evaluation as §5.4 records it, with its four differences from the
  first design.
* Show: the V/I/N column in `show bgp [ipv4|ipv6]`, `longer-prefix` and
  `received-routes`; the detail line; the JSON key; `show bgp rpki
  <state> [ipv4|ipv6]` (§3.3 on the word order).
* Tests: the scenarios of `bgp/tests/rpki.rs` run at one shard and with
  a pool of two, against the real RPKI task — states in both families,
  the local AS for an empty path, the inbound deny, VRPs going and
  coming with no Route Refresh sent, a state changed in place (same
  row, nothing sent to the RIB or to a neighbor), outbound `match rpki`,
  a `call`ed policy, next-hop tracking of a route let in again, a
  policy bound after the routes were received (inbound through the
  soft-in replay, outbound, and the dump to a neighbor that comes up
  later), an IPv6 row of a neighbor that is down, the AS number the
  configuration sets, and at N>1 a newer UPDATE and a withdraw that
  overtake the round trip. Unit
  tests of the walk, the task's messages, the policy handler and the
  matchers, the show output (and that it is unchanged without `rpki`),
  and the grammar through the manager. BDD `bgp_rpki.feature`: three
  routers, an IPv4 and an IPv6 session each way, static VRPs — states
  V / I / N in both families, `match rpki invalid` deny, a VRP removed
  and added again with the Route Refresh counters read on both ends, a
  VRP that authorizes the origin, a grown max-length, `delete rpki`.
* Not here, and where it goes: VRF instances → PR 4; the chunked walk →
  PR 5; the book and `CHANGELOG.yaml` → PR 7; validation of locally
  originated routes, RFC 8893's effective origin AS for outbound
  `match rpki`, labeled-unicast → PR 8.

### PR 4 — VRF — built
* `Bgp::rpki_attach` keeps the RPKI task's handle. `Bgp::spawn_vrf_task`
  is the one place a VRF's task is started from — the four call sites (a
  commit, the kernel device, a new label, a new SID) differed in `label`,
  `kernel` and `srv6` alone — and hands the handle to `spawn_bgp_vrf`,
  which calls `BgpVrf::rpki_attach` before the VRF has a neighbor: an
  `RpkiView` of the same `Arc<RpkiDb>` with the AS the VRF's task was
  started with (a change of the instance's AS starts the VRFs' tasks
  again), and a subscription under `bgp-vrf:<name>`, the name the VRF
  has with the policy task.
* No unsubscribe: when a VRF's task ends its channel closes and the RPKI
  task forgets it at the next change; a task started again under the
  same name takes the entry over (§5.3).
* Re-evaluation is the default instance's. `route_rpki_changed`
  (`route.rs`) is what `Bgp::process_rpki_msg` did, called by both with
  their own `BgpTop`. In a VRF there is no pool, so the walk and the
  receive run in the VRF's task in one step; no next hop is tracked for
  a VRF neighbor's route; and the receive path exports the VRF's best
  path: a route inbound policy lets in again is exported to the VPN
  tables, one it now drops is withdrawn from them.
* A route imported into the VRF is in no neighbor's Adj-RIB-In, which is
  what the walk reads, and was given no state when it came: `not-found`,
  whatever the VRPs say (§4.2 item 3).
* Show: the `rpki` list moved into the grouping `bgp-show-afi-rib`, so
  `show bgp vrf X rpki <state> [ipv4|ipv6]` parses; the VRF's task
  answers `/show/bgp/rpki[/ipv4|/ipv6]` with PR 3's renderers, which are
  generic over the instance, and the default instance answers
  `% BGP VRF X is not running` while the VRF has no task. The V/I/N
  column, the detail line and the JSON key need nothing: they read
  `shard.rpki`, which a VRF now has.
* Tests: `bgp/vrf/tests/rpki.rs`, a VRF's instance attached to the real
  RPKI task — states in both families with install and VPN export, an
  instance that was given no handle, the VRF's AS for an empty path, the
  inbound deny followed through VRPs going and coming (table, VPN
  export, advertisement, no Route Refresh), a state changed in place
  (nothing sent to the RIB or to the default instance), two VRFs and the
  default instance each told under their own name with one VRF's policy
  dropping what the other keeps, a task started again, outbound
  `match rpki`, an imported route, and the task as it runs: its event
  loop follows a change and answers the three show paths. In
  `bgp/tests/rpki.rs`: a VRF's task started through
  `Bgp::spawn_vrf_task` is attached, and the answer for a VRF that is
  not running. The grammar through the manager. BDD
  `bgp_rpki_vrf.feature`: a CE in each of two VRFs of one PE, an IPv4
  and an IPv6 session each, static VRPs, `match rpki invalid` deny on
  one VRF's sessions only — states in both VRFs, the drop in one and
  not the other read from the VRF's table, its kernel table and the VPN
  tables, a VRP removed and added again with the CE's Route Refresh
  counters, a VRP that authorizes the origin, `delete rpki`.
* Not here: `show bgp vrf X neighbor A received-routes` does not exist,
  so the state of a route a VRF neighbor's policy dropped cannot be read
  in a VRF.

### PR 5 — RTR client over TCP — built
* `rpki/rtr.rs`: one session as a state machine with no socket and no
  clock. In: `start`, `stop`, `restart`, `connected`, `lost`, `garbled`,
  `packet`, `tick`, each with the time. Out: a list of `Connect`,
  `Send`, `Close` (with or without an Error Report), `Install` (a full
  set or a delta) and `Flush`. `rpki/conn.rs`: one task per TCP
  connection that frames PDUs and nothing else; all of them report to
  the RPKI task over one bounded channel (16), so a cache that sends
  faster than the table is written is read slower. `rpki/cache.rs`: the
  `rpki cache` list, and per cache the session, the connection and the
  source bit. The RPKI task is the only writer of the table and the only
  place a timer runs: `Rpki::deadline()` is the earliest of every
  session's and the event loop sleeps until it.
* Version: a session starts in version 1, takes the version of the
  cache's first answer and keeps it across connections; a PDU in another
  version later is Error Report 8. An Error Report 4 in version 0 to a
  version 1 query is the fallback of RFC 8210 §7: version 0, a new
  connection at once and a Reset Query, since the serial held belongs to
  the other version. `clear rpki cache` starts in version 1 again.
* Session ID: a PDU under another one is answered with Error Report 0,
  the cache's data is flushed and the session starts over at once with a
  Reset Query (§5.1). Error Report 0 from the cache in answer to a
  Serial Query is taken for the same thing found from the other side,
  and treated alike. Any other error — an Error Report, a PDU out of
  place, one that cannot be read, a withdrawal of what is not held, an
  announcement of what is — closes the connection, forgets the serial
  and asks for everything after the Retry interval; the data stays. A
  connection that is lost keeps the serial: the next query is a Serial
  Query, except when it was lost while a Serial Query waited for its
  answer.
* Timers: Refresh, Retry and Expire are the cache's (clamped to the
  ranges of RFC 8210 §6), a configured one in its place, the defaults
  3600 / 600 / 7200 before the first version 1 End of Data and in
  version 0. A Refresh that is not below Expire, which a configured
  value next to a received one can come to, is run as half of Expire.
  Expire runs whatever the connection does and is the only thing
  besides a Session ID mismatch, the cache's removal and its own
  withdrawals that takes a cache's VRPs out. A query that is not
  answered to its End of Data within 60 seconds fails the session, as
  does an answer of more than 4,000,000 VRPs (Error Report 1).
* Union: a source bit per cache. A full answer is diffed against what
  the cache has in the table; a delta is applied as sent. Above 10,000
  changes the table is cloned, changed and swapped in, so a reader sees
  the old one or the new one; above 10,000 changed prefixes subscribers
  get `ChangedAll`. The walk that follows runs in one step: the chunked
  walk of §5.4 is not built. A million VRPs from a cold start are in the
  table one second after the connection.
* Configuration acts at the end of the commit. A changed `address` or
  `port` starts the cache over (its data stays until the new End of
  Data); a deleted cache takes its VRPs with it at once.
* `show rpki cache [NAME]` and the per-cache line of `show rpki`; the
  `Source` column names the caches. `clear rpki cache [NAME]`.
* Text from a cache — the text of an Error Report — goes to the log and
  to `show rpki cache` with its control characters replaced
  (`ErrorReport::printable_text`): StayRTR ends it with a NUL, and a
  line feed or an escape sequence would be the cache writing in the log
  or on the operator's terminal.
* Found on the way, in the vty server: a show reply above 4 MiB was one
  gRPC message, which no client takes (`show rpki table` with a real
  cache is 70 MB; a full BGP table would do the same).
  `forward_show_stream` now sends a large output in pieces of up to
  1 MiB, cut at line ends. The table is still rendered whole in the
  task's memory first.
* Tests: `rpki/tests/rtr.rs` (the session against a scripted cache with
  a clock of its own, every rule above), `rpki/tests/cache.rs` (the
  task with a connector that records: the list, the union, Expire, the
  show output, the event loop under a paused clock, and one cache over
  real TCP), `rpki/conn.rs`, the grammar and the commit through the
  manager, `check::rpki_cache`.
  `crates/rtr-packet/tests/real_caches.rs`: octets recorded from the
  three caches below.
* BDD `bgp_rpki_rtr.feature` with the stub cache
  `bdd/tests/scripts/rtr_cache.py`, which serves a VRP file and is
  steered by copying another over it: initial sync and validation,
  a delta after Serial Notify, Cache Reset, a new Session ID found by
  the router and found by the cache, a cache that is down across
  several Retry intervals and back, two caches (the second over IPv6)
  and a VRP that stays until the last one withdraws it, the fallback to
  version 0, `clear rpki cache`, the commit checks, a cache removed.
  Expire is not in it: its shortest interval is ten minutes. It is in
  the unit tests, and was watched once in real time (below).
* Interop, by hand on 2026-12-07, each cache in a container serving a
  few VRPs from a local file, then StayRTR with the public set:

  | | StayRTR 0.6.4 | RTRTR 0.3.3 | Routinator 0.16.2 |
  |---|---|---|---|
  | initial sync, version 1 | yes | yes | yes |
  | Serial Notify, then a delta | yes | yes | yes |
  | Serial Query under a Session ID of before its restart | Error Report 0, closes | Cache Reset | Cache Reset |
  | what the router does | flush, new connection, Reset Query | Reset Query on the same connection, no flush | the same |
  | a version 2 query (not sent by zebra-rs) | Error Report 4 in version 1 | answered in version 2 | answered in version 2 |

  Routinator's Refresh interval is the time to its next validation run,
  so it differs from one End of Data to the next. With StayRTR stopped,
  the data went out 600.0 s after the last End of Data (its Expire
  interval), and came back with a Reset Query when the cache did. The
  public set through StayRTR — 1,044,049 VRPs, three router keys passed
  over — was in the table 1.1 s after the connection, in 170 MB of
  resident memory for the whole daemon; rendering `show rpki table`
  for it as text and as JSON left that at 690 MB.
* Not here: `vrf`, `source-address`, `tcp-ao` (PR 6); the chunked walk;
  BGP's `rpki` tracing category; a show that streams the table instead
  of rendering it whole.

### PR 6 — cache in a VRF, source address, TCP-AO — built
* `rpki cache NAME vrf V`, `source-address A` and
  `tcp-ao { key-chain K; include-tcp-options BOOL; }` — the grouping a
  BGP neighbor's `tcp-ao` is made of (`zba:bgp-tcp-ao-extension`).
* **A cache has a session while a connection to it can be made**
  (`Rpki::dial_of`): it has an address, its `source-address` is of that
  address's family, its VRF is in the kernel, and its key chain has a
  key TCP-AO can use. Until then it is idle, and `show rpki` and
  `show rpki cache` say what it waits for: `idle (no address)`,
  `idle (source-address is not of the family of address)`,
  `idle (vrf mgmt not ready)`, `idle (tcp-ao has no key-chain)`,
  `idle (key-chain RTR has no usable key)`. What the cache sent before
  stays in use meanwhile and goes at Expire, whose clock does not stop.
  **A cache with `tcp-ao` is never dialed without the key**, and a cache
  with `vrf` never with a socket that is not bound to the VRF's device.
* **Which cache, and the way to it.** `address`, `port` and `vrf` say
  which cache it is — the same address in another VRF is another host.
  A change of one starts the session over, as in PR 5: a Reset Query,
  with what the old cache sent in use until the answer is complete.
  `source-address`, the key (another chain, another key in the chain,
  `include-tcp-options`) and the VRF's device are the way to the same
  cache. A change of one closes the connection and opens another, which
  asks with a Serial Query from the serial held. §3.1 first said every
  one of these "resets the session"; there is no reason to throw away
  the serial of a cache that is the same cache.
* **VRFs.** The task subscribes to the RIB as a protocol does
  (`config.subscribe_to_rib("rpki")` in `main.rs`) and keeps what
  `RibRx::VrfAdd` and `VrfDel` say: the name, the table and the device.
  Everything else the RIB tells a subscriber is passed over. A VRF that
  comes back as another device has its connections made again. When a
  VRF is deleted the router closes its connections in it, and the cache
  sees them closed. As PR 6 was merged it did not: the RIB told its
  subscribers with `VrfDel`, after the device was gone, and a socket
  bound to a device that is gone has no way out, so the cache held the
  connection until its own keepalive found out. Mended after PR 6, in
  the RIB and here: before it deletes a VRF the RIB sends
  `RibRx::VrfGoing { name, hold }` to those `VrfDel` goes to, and
  waits, for `VRF_RELEASE_WAIT` (200 ms) at most, until every `hold`
  (`rib::api::VrfHold`) is dropped. A subscriber with nothing in the
  VRF drops it with the message. The RPKI task takes the VRF as gone
  from `VrfGoing` on, hands a clone of the hold to each connection in
  it (`ConnCmd::Hold`) and closes them; a connection lets its hold go
  when its socket is closed (`conn::run` around `conn::serve`). The
  `VrfDel` that follows finds nothing left to do.
  The announcement alone did not do it, as
  `bgp_rpki_rtr_vrf.feature` showed: a commit that deletes a VRF
  usually deletes its interfaces' bindings too, and the RIB took the
  interface out of the VRF at the binding's line and looked at the
  VRF's deletion when the commit ended. By then the VRF had no route
  left for the close to take. The bindings of a commit are now kept
  (`Rib::vrf_binds_staged`) and sent when the commit ends, after its
  `VrfAdd` and `VrfDel`: the VRF is announced, and deleted, with its
  interfaces in it, and the kernel releases them with the device.
  **That moves every VRF binding to the end of its commit**, a bind to
  a VRF that already exists included; a bind to a VRF of the same
  commit was applied there before as well (it waited for the `VrfAdd`).
  BGP uses the same hold since: the instance of a VRF is handed it
  (`BgpVrfMsg::VrfGoing`), closes its sessions and its listeners under
  it (`BgpVrf::vrf_going`), and its peers rest in Idle
  (`Peer::no_vrf`, shown as `Idle (NoVrf)`) until `VrfAdd` spawns the
  instance again. The sockets are closed first and the hold let go with
  them; what a session's end costs besides comes after.
  The rest is the rule for every instance whose VRF is not there
  (decided 2026-12-08: an instance without its VRF runs no session): a
  task given a context that is bound to no VRF device starts with
  `BgpVrf::no_vrf` set, whichever way it was started (a commit, an `rd`
  or route-target change, a label or a SID), where it ran its sessions
  over the default table before. A task started between `VrfGoing` and
  `VrfDel` (an `rd` changed in the commit that deletes the VRF) is
  started without the VRF as well: `Bgp` marks the VRF it knows as
  going (`RibKnownVrf::going`), and `Bgp::spawn_vrf_task` gives such a
  task no device.
  Such an instance holds nothing either (decided 2026-12-08: the BGP
  resources of a VRF go with it). `Bgp::vrf_there` is the test, a VRF
  the RIB announced and whose deletion it did not. Where it fails a
  task is started with no label and no SID (`replace_vrf_tasks`,
  `relabel_vrf`, `resid_vrf`), and what it exports is not taken
  (`process_vrf_global_msg`). At `VrfDel` the task that ran in the VRF
  is replaced through `replace_vrf_tasks`, the path of a commit: its
  exports leave the VPN tables, its label's decapsulation is deleted
  and the label freed, its SID withdrawn, its subscription to the
  VRF's table dropped. `VrfAdd` gives the task that follows a label and
  a SID (`maybe_respawn_vrf_with_kernel_ctx`). The peers of the task
  started at `VrfDel` are new, so the `Last reset`, `due to VRF
  deleted`, of the ones before is not shown once the VRF is gone.
  No BFD session either: `BgpVrf::bfd_reconcile` asks for none while
  `no_vrf` is set, and `vrf_going` gives back the ones the task has.
  BFD's socket is in no VRF, and a session asked for without the VRF's
  interface ran over the default table.
  Left as they are: at daemon exit the VRFs are deleted without the
  announcement (decided 2026-12-08: the exit stays as it is); and an
  interface taken out of a VRF that stays strands the connections that
  went through it, as any lost route does.
* **The socket** (`conn::socket`) is made by
  `ProtoContext::for_vrf(rib, table_id, name)` or `default_table(rib)`
  with the task's own `RibClient`. Not `for_vrf_no_rib`, as §4.2 first
  said: that makes a channel per call and leaks its receiver, and a
  socket is made per attempt. Then the TCP-AO key
  (`bgp::auth::set_tcp_ao_key`, for the cache's address) before the
  connect, so that the SYN carries it, then the bind to the source
  address.
* **Key chains.** The task subscribes to the policy task as `rpki` and
  `Register`s each chain a cache names (`KeyChainScope::RpkiCache`):
  once per chain, however many caches name it, and `Unregister` when
  the last one no longer does. The key is the one a BGP neighbor would
  take (`AoConfig::resolve`): the key of the lowest key ID, if it has
  an algorithm TCP-AO has, a send-id, a recv-id and a key string.
  It is the lowest of the keys in their lifetime, and a key is not
  rolled over inside a connection: a changed key, or the next one
  taking over, makes a new connection. What the policy
  task says of a chain no cache names any more is dropped.
* **A connection that could not be attempted** (`ConnEvent::Undialed`,
  `Session::undialed`). The socket could not be made as configured (the
  VRF's device, the key, the source address), or the kernel refused the
  connect call itself: no route to the cache in the table, no address
  to send from. No SYN was sent, so this is not the failed query
  RFC 8210 §6 has the Retry interval for. It is tried again in 5 s
  (`rtr::UNDIALED_RETRY`), or in the Retry interval when that is
  shorter; it counts as a failure and is the `Last error` shown.
  A connection that was attempted and refused, reset or not answered
  waits the Retry interval, as before. The two are told apart by
  whether the `connect(2)` call itself fails, which `conn::connect`
  makes on the non-blocking socket before it waits for the outcome,
  and not by the error's number: `EHOSTUNREACH` is what a VRF's
  `unreachable default` route gives at once, and also what an ARP
  failure gives three seconds later.
  **This changes the default-VRF case of PR 5 too.** A router that
  starts before its routes or addresses are there (an interface not yet
  in its VRF) had its first sync ten minutes later; it now has it
  within seconds of the route.
* **A connection that would be made from a link-local address**
  (`conn::link_local_alone`, added after PR 6). IPv6 duplicate address
  detection is not covered by the rule above, because the connect call
  does not fail: for the second or two after an address is configured
  the route of its prefix is there, the address is not ready, and the
  kernel takes the interface's link-local address, which is. A router
  dials inside that time whenever a commit configures the interface
  and the cache together, at every start for one. Found in
  `bgp_rpki_rtr_vrf.feature`, whose cache logged
  `open from=fe80::…`: a cache on the link answers, and the session
  stays on that address; one beyond a gateway cannot answer, and the
  attempt costs `CONNECT_TIMEOUT` and the Retry interval.
  `conn::connect` now asks the kernel first which address it would
  send from (`conn::source_toward`: a UDP socket of the same VRF,
  connected to the cache, which sends nothing): a link-local one for a
  cache that is not link-local, with no `source-address`, is an attempt
  that could not be made, and the cache is tried again in 5 s. Reading
  the TCP socket's address after its connect call is not enough: the
  first build did that, and on a link as fast as the feature's the
  handshake was over before the socket was closed, so the cache logged
  a connection opened and closed. That second look is kept for an
  address withdrawn between the two. Turning the detection off
  (`accept_dad=0`) does not close the window: the address is still
  tentative until a queued kernel task has run. The feature makes the
  window nine seconds wide (`dad_transmits=8`) so that the second
  attempt falls inside it on every run.
* **A VRF's table with no route to the cache, and a main table with
  one.** Found here and mended after this PR, in the RIB. Measured on
  kernel 6.8 on 2026-12-07: the lookup of a socket bound to a VRF's
  device goes on from the VRF's table to the main table when the VRF's
  has no route, unless the VRF's table ends in an
  `unreachable default`. Without one the connect call does not fail:
  SYNs leave by the main table's interface, from an address of the VRF
  if it has one and from 0.0.0.0 if not; what the cache answers arrives
  outside the VRF and does not reach the socket, so no session is made
  that way, and the attempt ends after `CONNECT_TIMEOUT` with the Retry
  interval to follow. The same lookup serves a BGP neighbor in a VRF
  and forwarded packets. For IPv4 the RIB now puts
  `unreachable default metric 4278198272` into the table of every VRF
  it has (`FibHandle::vrf_unreachable_default_set`, the route the
  kernel's `vrf.rst` asks for), and takes it out with the VRF. The
  connect call then fails at once (`No route to host`), which is an
  attempt that could not be made: the quick retry above covers a VRF
  route that comes late whatever the global table holds. BDD
  `vrf_unreachable_default.feature`, and the no-route scenario of
  `bgp_rpki_rtr_vrf.feature` with a route to the cache in the global
  table. **For IPv6 nothing has changed**, and a cache at an IPv6
  address in a VRF with no route to it is still attempted through the
  main table. The IPv6 route was built and taken out again: a packet a
  VRF encapsulates for SRv6 is looked up a second time, by its outer
  destination, as a packet of the VRF, and finds the remote SID in the
  main table only because the VRF's table lets the lookup go on. With
  the route in, twelve BDD features of SRv6 L3VPN, EVPN and MUP
  stopped forwarding. The kernel's SRv6 selftests, which have the
  route, put a route to each remote SID into the VRF's table; that, or
  a rule that passes the encapsulated packet on, has to come first.
* Commit checks (`check::rpki_cache`): `source-address` and `address`
  of one family; `vrf default` (no VRF has that name); `tcp-ao`
  without `key-chain` (the schema's `mandatory` says so when another
  leaf of `tcp-ao` is set, the check when the container is bare). A
  startup configuration is only warned about, which is why each has an
  `idle (…)` state. A `vrf` that is not configured is not refused: the
  cache waits for it.
* `show rpki cache`: the lines `VRF:`, `Source address:` and
  `TCP-AO: key-chain K, send-id N, recv-id M` when configured; JSON
  `vrf`, `source_address`, `tcp_ao`. The key is not shown, logged or
  traced.
* Tests: `rpki/tests/cache.rs` (what a cache waits for and what ends
  the wait, which changes ask for everything and which for what changed,
  the `Register`s, the show output; the task with a real policy task
  and a RIB channel beside it), `rpki/conn.rs` on loopback (the source
  address, each way a socket cannot be made, a connect the kernel
  refuses, and TCP-AO against a keyed listener: the key, its IDs, the
  TCP-options flag, and a cache that hears no other key; skipped where
  the kernel has no TCP-AO), `rpki/tests/rtr.rs` (`undialed`), the
  grammar and the commit through the manager, `check::rpki_cache`.
* BDD `bgp_rpki_rtr_vrf.feature`: a cache whose VRF does not exist is
  not spoken to through the global table, where it answers; with the
  VRF and no route the connection is not attempted, and it is there
  within seconds of the address, with no `retry-interval` configured;
  an IPv6 cache through the VRF; the same address without `vrf` is
  looked for in the global table; the source address; a cache under
  TCP-AO waits for the key chain, hears no other key, and is reached at
  once when the key is changed; the key chain deleted and back; the VRF
  deleted and back, with a delta fetched on return. The stub cache
  takes `tcp-ao=PREFIX,SEND,RECV,KEY` and logs where a connection came
  from.
* Not here: a `source-interface`; TCP-MD5, SSH or TLS for a cache
  (RFC 8210 §9 lists them); key rollover inside a connection, which
  BGP's TCP-AO has not either; a log line when a
  cache has waited long.

### PR 7 — documentation
* Book: a new BGP chapter (next free number, `ch-02-50-bgp-rpki.md`
  today) + `SUMMARY.md`; `match rpki` in `ch-05-02-policy-match.md`; the
  legend and new commands in `ch-02-48-bgp-show.md`; rows for RFC 6810,
  6811, 8210, 8481, 9324 in `appendix-b-supported-rfcs.md`;
  `show-commands-json-output.md` catalogue. `CHANGELOG.yaml` at the
  release cut.

**As built.**

* The chapter is `book/src/ch-02-51-bgp-rpki.md` (50 went to BMP),
  listed in `SUMMARY.md` after BMP. It is written for an operator:
  what is validated, `match rpki`, what a change of VRPs does, caches
  and their intervals, static VRPs, the session's rules, a cache in a
  VRF and under TCP-AO, the show, clear and tracing commands, the
  validators it was run against (the interop notes of PR 5), what is
  not there yet, and a table for someone coming from FRR.
* `ch-05-02-policy-match.md` has `match rpki`, with what is
  `not-found` by construction and what OSPF's redistribution policy
  does with the clause. `ch-02-48-bgp-show.md` has the column, the
  detail line, the JSON key and `show bgp rpki`.
  `appendix-b-supported-rfcs.md` has the five RFCs, and
  `show-commands-json-output.md` the new command.
* The FRR column was checked against FRR's documentation on
  2026-12-07, not against a running FRR.
* `CHANGELOG.yaml` is not touched: it is written at the release cut,
  for PR 1 to 7 and the three fixes that followed PR 6 (the VRF's
  `unreachable default`, the link-local source address, the announced
  VRF deletion).

### PR 8 — optional follow-ups, in four PRs

The go-ahead for PR 8 was given on 2026-12-09. Splitting it in four,
smallest first and one at a time, is my decision; it was not asked.

* **PR 8a — validation of the routes the router originates — built.**
  RFC 8481 §4. Below.
* **PR 8b — RFC 8893 — built.** Outbound `match rpki` on the effective
  origin AS, with a targeted soft-out when VRPs change. Below.
* **PR 8d — labeled-unicast — built.** The received and originated
  routes of `label-v4` / `label-v6`. Below.
* **PR 8c — RFC 8097.** Decode and display the community; a
  per-neighbor send knob for iBGP (must join `UpdateGroupSig`); an
  option to take the state from an iBGP peer's community. Low priority:
  NLNOG advises against signalling the state over iBGP because every
  state change becomes an iBGP update. The user moved it before 8d
  ("Go on to PR 8c.", 2026-12-09) and chose the knobs: two leaves per
  neighbor, `rpki { send-state-community; accept-state-community; }`,
  both off by default, allowed on an eBGP neighbor too. Splitting it in
  three is mine: **8c-1** the codec, the show and the RFC's default
  rules, with no knob — built, below; **8c-2** `accept-state-community`
  — built, below; **8c-3** `send-state-community` — built, below.

**PR 8a as built.**

* **Where the state is set.** A route the router originates has no
  AS_PATH in its row, and `RpkiView::state` already takes the instance's
  AS as the origin of an empty one (RFC 6811 §2, RFC 8481 §4). The state
  is set where the row is built, in every place an IPv4 or IPv6 unicast
  row of `BgpRibType::Originated` is made: `Bgp::route_add`,
  `route_add_v6`, `route_redist_inject`, `route_redist_inject_v6`
  (`bgp/route.rs`), the shard's `handle_originate_v4` for the IPv4 ones
  at N>1 (`bgp/shard/dispatch.rs`), and in a VRF
  `self_originated_rib` / `redist_originated_rib` (`bgp/vrf/inst.rs`),
  against the VRF's AS. The ASPA outcome stays `Unverified`: there is
  no path to verify.
* **What is not validated.** A route a VRF imports from VPNv4 / VPNv6
  has the type `Originated` too, with `vrf_imported`; it is another
  router's route and stays `not-found`, as before
  (`rpki::originated_here`). The labeled-unicast originations
  (`route_add_label_v4` …) are PR 8d.
* **When the VRPs change.** `rpki::originated_restated(view, table,
  within)` walks the originated rows of a Loc-RIB — the whole table,
  or the rows inside the changed prefixes — and returns each whose
  state is no longer what the VRPs say, with the new state on a copy;
  the table is left as it is. The only reader of the state of such a
  row is outbound policy (no inbound policy sees it), so what is done
  with a changed row depends on whether an outbound policy of the
  family reads `match rpki` (`rpki_out_policy_in_use`, as for received
  rows):
  * none does: the state is set in place (`set_state`, and
    `RpkiStateV4` so that main's replica follows at N>1;
    `set_rpki_v6` for IPv6). Same attribute, same `local_id`, nothing
    to the RIB or to a VRF's export, nothing advertised.
  * one does: the row is put into the Loc-RIB again with its new state
    (`LocalRibTable::update` replaces the row of the same `(ident,
    remote_id)` and keeps its `local_id`) and advertised to, or
    withdrawn from, each neighbor by its policy. For IPv4 the shard
    answers with the same best-path delta an origination gives
    (`BgpShard::originated_delta_v4`, split out of
    `handle_originate_v4`), which goes with the other deltas through
    `process_shard_result` at N>1 and through `route_rpki_apply_v4` at
    N=1 and in a VRF; for IPv6 `route_rpki_originated_v6` updates the
    table and calls `route_advertise_to_peers_v6`. Nothing the FIB or
    a VRF's export reads has changed, and neither is sent anything
    new by the IPv6 path; the IPv4 delta takes the path an
    origination takes.
* **Tests.** `bgp/tests/rpki_originated.rs` (on the lab of
  `bgp/tests/rpki.rs`, at one shard and with a pool): the three states
  for a `network` and a redistributed route in both families, against
  the configured AS; nothing without `rpki`; a change of VRPs followed
  in place (same attribute `Arc`, same `local_id`, nothing to the RIB,
  nothing queued in the update groups — with a route originated after
  it as the anchor that the queue is read);
  an outbound `match rpki invalid` deny on one family withdraws the
  route of that family and leaves the other advertised, and the route
  comes back under its `local_id`; a route invalid when originated is
  not sent to such a neighbor, nor to one whose session comes up
  later; a `network` and a redistributed route to one prefix both
  follow; only the rows inside a changed prefix are looked at, and
  `ChangedAll` looks at all; a received route to the same prefix keeps
  its own state; a `network` taken out does not come back; `show bgp
  rpki` and the column list an originated route. In `bgp/rpki.rs` a
  unit test of the walk (an imported row and a received row with an
  empty AS_PATH are passed over, `within` restricts, nothing is
  written, a row already right is not returned). In the VRF lab: a
  VRF's own `network` and redistributed routes are validated against
  the VRF's AS and followed in place (nothing exported again), and a
  CE neighbor's outbound policy follows their state.
* **Mutants.** 25, one per new line or branch: the state at each place
  a row is built (seven), the walk (seven: the kind of row, the change
  test, the state written, `within` and `None`), the choice between in
  place and again in the shard and for IPv6 (the family asked, always,
  never, not advertised, not set), main's replica not told, the N=1
  delta dropped. All 25 are caught; "always put in again" for IPv6
  survived the first run, until the in-place test read the update
  groups' queue.
* **BDD.** `bgp_rpki_originated.feature`: z1 originates seven networks
  and one redistributed static route and validates them against its
  own static VRPs; z2 and z3 have no `rpki`. The states in `show bgp`,
  the detail, the JSON and `show bgp rpki`; without a policy every
  route goes out; with `match rpki invalid` deny as the outbound
  policy to z2 the invalid ones are kept from z2 and still sent to z3;
  a VRP removed sends the route to z2, a VRP for another AS withdraws
  it, a VRP for z1's own AS (and a longer max-length) makes it valid;
  the Route Refresh counters of z2 and z3 stay at 0; `delete rpki`
  makes every route `not-found` and sends it. Ten scenarios, all pass,
  with the six other RPKI features (86 scenarios). On the build of main
  before this PR the five that read the state of an originated route
  fail; the topology, its teardown, the advertising without a policy,
  the Route Refresh counters and `delete rpki` pass.
* **Found and not changed.**
  * (Corrected in PR 8b.) PR 8a said a `policy` under `redistribute`
    is run by the RIB and sees `not-found`. It is not run at all:
    `router bgp afi-safi … redistribute <source> policy <name>` is
    stored in `BgpRedistribute.policy` (`bgp/config.rs`) and nothing
    reads it — `send_redist` sends the RIB the source and its subtypes
    alone, and BGP injects what comes back without a policy. A VRF's
    `redistribute` has no `policy`. With or without `rpki`; reported
    as its own defect. RFC 8893 §3's redistribution primitive waits on
    it.
  * A change of the router's AS (`router bgp` AS) does not re-evaluate
    the originated rows, as it does not re-evaluate the received ones.
  * A route redistributed into a VRF is not sent to a VRF neighbor
    whose session is already up: `redist_inject_v4` / `_v6` export it
    but do not call `advertise_network_to_ce_*` as a `network` does,
    and the withdraw does not either. With or without `rpki`; seen
    while writing the VRF test, not traced further. With PR 8a, where
    an outbound policy reads `match rpki` and a VRP change puts such a
    route in again, it takes the path of a best-path delta and is then
    sent to the neighbors whose policy lets it out.
  * In a VRF the IPv4 route put in again goes through the reduction a
    received route's delta goes through (`reduce_bestpath_v4_nht_fib`):
    it is exported to the VPN table again with the same content, and
    the RIB is sent the FIB step again (for an originated row, the
    removal of a BGP route to the prefix, which `route_add` sends too).
    A probe saw two exports and two RIB messages for two such routes. A
    received route whose state changes under such a policy has been
    treated the same way since PR 3. Only where an outbound policy of
    the family has `match rpki`.

**PR 8b as built.**

* **Which neighbors.** RFC 8893 §3: egress policy determines the state
  from the origin AS of the UPDATE as it is sent. zebra-rs builds the
  outgoing attribute — `ebgp_egress_aspath` (remove-private-as, then
  as-override, then the prepend of the local AS or of the `local-as`
  substitute) — before outbound policy is run on it, so the policy is
  given the path as sent. The last AS of that path differs from the
  stored origin only toward an eBGP neighbor that is not a route
  server's client, and only with `remove-private-as`, `as-override`
  or `local-as … replace-as` (`EgressAs::may_change_origin`): a plain
  prepend, and `local-as` without `replace-as`, add ASes in front and
  keep the last one. Confederations are not offered; an AS_PATH change
  by outbound policy itself (`set as-path prepend`) adds in front too.
* **The state.** `rpki::egress_validity(view, egress_as, policy, prefix,
  attr, stored)`: for such a neighbor whose outbound policy of the
  family has a `match rpki` (`PolicyList::uses_rpki`), and while the
  instance has `rpki`, the origin state of the prefix and the egress
  attribute; the stored validity otherwise, ASPA outcome included
  (ASPA is verified on receipt only). Computed per neighbor and per
  route on the way out — not stored. The choice of those neighbors
  alone is mine: every other neighbor would get the same state from
  the computation, at a VRP lookup per route sent. Called in
  `route_apply_policy_out` (IPv4 unicast: every caller, main, the
  egress tasks and a shard's dump, through `SyncCtx`) and
  `route_apply_policy_out_v6` (IPv6 unicast only). `show bgp` shows the
  stored state.
* **The view at egress.** The `RpkiView` (database + the instance's AS)
  is put on every `Peer` (`Peer::rpki`) by the instance's `PeerMap`:
  `PeerMap::rpki_attach` stamps the peers in the map and keeps the view
  for the ones inserted later. `Bgp::rpki_attach` and
  `BgpVrf::rpki_attach` call it. `Peer::sync_ctx` copies it to
  `SyncCtx::rpki`, so the off-main egress tasks have it.
* **The update groups.** `UpdateGroupSig` already holds `local_as`, the
  `local-as` substitute, `as_override_target`, `remove_private_as`,
  `route_server_client` and the outbound policy name, so the neighbors
  that share a memoised outcome share the effective origin. No new
  knob, no `SIGNATURE_VERSION` bump.
* **When the VRPs change.** The walks of PR 3 and 8a follow the stored
  state, which can stay as it was while the effective one changes.
  `route_rpki_egress_soft_out`, called at the end of
  `route_rpki_changed`, sends again — to each Established neighbor with
  `may_change_origin` and an outbound `match rpki` in the family — the
  selected routes (every reachable candidate for AddPath) inside the
  changed prefixes, through its outbound policy, and withdraws those it
  held that the policy no longer lets out: `route_soft_out_peer_table`
  / `_v6` were given `within: Option<&[P]>` (`soft_out_rows`: the
  Loc-RIB's `children` of each prefix; `sent_rows`: the Adj-RIB-Out's
  range of `Covering::span`, filtered to the prefixes inside). With an
  IPv4 egress task (`group_egress`, `peer_egress`) the whole IPv4 table
  is sent to the task again (`soft_out_v4_to_group` / `_to_pet`): the
  task has no restricted form. A route whose effective state did not
  change is sent again unchanged (the soft-out does not compare); the
  number is the routes inside the changed prefixes, to the few
  neighbors that read the effective state.
* **Tests.** `bgp/tests/rpki_egress.rs` (the lab, N=1 and with a pool,
  both families): `local-as … replace-as` makes the substitute the
  origin of an originated route, a VRP for it sends the route, taking it
  away withdraws it, and a session that comes up later is sent what its
  state lets out; `remove-private-as` judges the path without its
  private ASes; `as-override` with the neighbor's AS replaced; no
  `match rpki` (or one in the other family only) turns nothing away;
  `local-as` without `replace-as` keeps the router's AS the origin; a
  VRP change is sent again only to the neighbor that reads the
  effective state, for the changed prefixes alone (its socket tapped:
  two UPDATEs, none to the others). In `bgp/route.rs` unit tests of
  `may_change_origin` and of the restricted rows (a /16 that sorts
  inside a /24's span is not taken). In `bgp/rpki.rs`: every peer of a
  map has the view, before and after the attach. In the VRF lab: a CE
  neighbor with `replace-as`. A labeled IPv6 route keeps its
  (not-found) state toward a `replace-as` neighbor; a neighbor whose
  session is down is sent nothing on a VRP change; `egress_validity`
  returns the stored validity at each of its three gates and keeps the
  ASPA outcome.
* **Mutants.** 34: each term of `may_change_origin` (seven), the three
  gates of `egress_validity` and its state, each call site, the view on
  the peer, in the map, in the instance and the VRF, the soft-out (not
  run, which neighbors, which family, whole table instead of the
  prefixes, the empty change, a neighbor whose session is down) and the
  restricted rows. All 34 are caught. Six survived the first run: the
  three gates of `egress_validity` (for the neighbors they pass over
  the lookup gives the stored state, so only a direct test with a
  stored state the VRPs do not say tells them apart), the state as
  sent on every IPv6 family (a labeled route shows it), the soft-out to
  a neighbor whose session is down, and the containment filter of
  `sent_rows` (the test's /16 did not sort inside the /24's span; a key
  with bits after its length does).
* **BDD.** `bgp_rpki_effective_origin.feature`: z1 presents `local-as
  65100 replace-as` to z2 and validates its own four networks against
  static VRPs, one of z1's AS and one of 65100 per family, with
  `match rpki invalid` deny out to z2 and z3. Each neighbor is sent the
  routes valid as it gets them (z2 the 65100 ones with AS_PATH
  "65100", z3 the 65001 ones); a VRP for 65100 added to z1's network
  sends it to z2 while `show bgp` keeps `V`; taking it away withdraws
  it; no Route Refresh. Seven scenarios, all pass, with the seven other
  RPKI features (93 scenarios). On the build of main before this PR
  the three that read the state as sent fail; the topology, the stored
  state, the Route Refresh counters and the teardown pass.
* **Not done.** RFC 8893 §4's SHOULDs: a validating policy run after
  the other outbound ones, and a list of the announcements not sent
  because invalid. Labeled unicast (8d).

**PR 8c-1 as built.**

* **Codec** (`crates/bgp-packet`, `attrs/ext_com.rs`):
  `ExtCommunityType::NonTransOpaque = 0x43`,
  `ORIGIN_VALIDATION_STATE_SUBTYPE = 0x00`,
  `ExtCommunityValue::{is_origin_validation_state,
  as_origin_validation_state, origin_validation_state}`. The reserved
  octets are ignored on receipt and zero when built. Shown as
  `rpki-state:valid|not-found|invalid`, `rpki-state:<n>` above 2.
* **On receipt** (`origin_validation_state_ingress`, called once per
  UPDATE in `route_from_peer` next to the `local-as` prepend, so every
  family, the default instance and every VRF): from an eBGP neighbor
  every instance is removed without being read (§2 MUST); from an iBGP
  neighbor the values above 2 are discarded and logged (warn, with the
  neighbor and the values) and the greatest of the rest is kept, as one
  instance with zero reserved octets. Discarding the out-of-range
  values before taking the greatest is my reading of the two rules
  together: read literally, {0, 5} keeps 5 and then discards it,
  leaving nothing; this keeps the 0. The state the community carries
  is not read: that is 8c-2.
* **Toward an eBGP neighbor** the community is removed in
  `strip_ibgp_only_attrs`, which every egress builder calls for an eBGP
  neighbor: unicast and VPN (`route_update_ipv4` / `_ipv6`), labeled,
  EVPN, MUP and flowspec; and in the Link-State builder
  (`bgpls_out_attr`), which clears LOCAL_PREF on its own.
* **Tests.** In `crates/bgp-packet`: the layout, the display, the
  reserved octets ignored, other types and sub-types not taken.
  `bgp/tests/rpki_state_community.rs` (the lab, N=1 and with a pool,
  both families): dropped from an eBGP neighbor with the other extended
  communities kept; from an iBGP one the greatest defined state kept;
  an attribute left with nothing removed; a route from an iBGP neighbor
  sent to an eBGP one without it; the rule's return value and the
  reserved octets; an invalid kept over valid and not-found; the
  Link-State builder's eBGP test also checks the community is gone.
  **Mutants:** 19 (the call and its neighbor type, the eBGP and iBGP
  branches, which value is kept, the returned values, the removal, the
  two egress strips, the codec's type, sub-type, octet and names), all
  caught; "2 counts as out of range" survived the first run, until the
  test kept an invalid.
* **BDD.** None in 8c-1: nothing in the tree sends the community before
  8c-3, whose BDD feature covers the receive rules too.

**PR 8c-2 as built.**

* **Configuration** (`yang/zebra-bgp-rpki-state-community.yang`, a
  grouping with `container rpki { leaf accept-state-community; }`):
  augments the global neighbor (set and delete), `uses` in the
  neighbor-group and in the VRF neighbor; `config.yang` imports it.
  `send-state-community` joins the grouping in 8c-3. One field,
  `InheritableKnobs::rpki_accept_state_community`, serves the
  neighbor's statement, the group's and the resolved value; the
  per-neighbor callback, the group sweep, `apply_inherited` (binding)
  and `apply_resolved_session_knobs` (VRF) all go through
  `config::apply_rpki_accept_state_community`, which writes
  `PeerConfig::rpki_accept_state_community`.
* **A change never resets the session** (my decision). On an
  established neighbor with the Route Refresh capability, a change of
  the resolved value sends a Route Refresh for each family in its
  received MP capabilities; a neighbor without it is not asked (logged
  at info) and its routes follow the setting as it sends them again.
  The state is given only on receipt, so without the refresh the rows
  already held would keep the old one.
* **The state.** `Validity` gained `signalled: Option<RpkiState>`: what
  the neighbor's community said, set per UPDATE on the main task by
  `rpki::signalled(peer, attr)` (the setting on, `signalled_state`: the
  greatest defined value), carried to the shard in `ShardUpdateV4` /
  `ShardRouteBatchV4`, and kept on the Adj-RIB-In and Loc-RIB rows.
  `rpki::received_origin(view, prefix, attr, signalled)` is the state:
  the VRP lookup while the view is active, else `signalled`, else
  not-found. Used at the IPv4 shard ingest, the IPv6 ingest and
  `revalidate`, so the routes take the community's state back when the
  last VRP goes; the ASPA replay keeps the row's `signalled`. "In the
  absence of validation state set based on local data" is read as "no
  VRPs at all" (my reading), not per prefix: a router with any VRP
  ignores the community, so a not-found from local data is not
  overridden by a neighbor.
* **Receipt.** With the setting, the community is kept from an eBGP
  neighbor (the §2 MUST drop is the default; the RFC lets
  configuration override it) and reduced to one instance like an iBGP
  neighbor's.
* **Show.** `BgpShowView::rpki_shown`: the state column and the detail
  line are shown while the view is active or any neighbor of the
  instance accepts. `show bgp neighbor` prints `RPKI state community:
  accepted`; the neighbor-group detail `RPKI accept-state-community:
  enabled`.
* **Tests.** Lab (N=1 and a pool, both families): the community's state
  on an accepting neighbor's routes and not-found without one, another
  neighbor's ignored; an inbound `match rpki invalid` deny; the
  router's VRPs win and the community's state returns when they go; an
  eBGP neighbor's community kept and read; a route sent again after the
  setting changes follows it; the state kept through an ASPA replay. A
  VRF without VRPs and one with them. Config: group / explicit
  precedence, binding, the Route Refresh count per family, none without
  a change, the capability or a session; a VRF neighbor and its group.
  The show line; the YANG paths. **Mutants:** 29, all caught; the ASPA
  replay and an explicit delete under a group survived the first run
  until a test covered each.
* **BDD.** None, as in 8c-1: nothing sends the community before 8c-3.

**PR 8c-3 as built.**

* **Configuration.** `leaf send-state-community` joins the grouping of
  8c-2 (neighbor, neighbor-group, VRF neighbor);
  `InheritableKnobs::rpki_send_state_community`,
  `config::apply_rpki_send_state_community` (stores
  `PeerConfig::rpki_send_state_community`, never a bounce).
* **Grouping.** `UpdateGroupSig::rpki_send_state_community`, stamped for
  the IPv4 and IPv6 unicast groups only; `SIGNATURE_VERSION` 10 → 11. A
  change on an established session is picked up by the commit-end sweep
  (`finish_commit_regroup`): the neighbor moves group and is sent its
  routes again; the VRF reconfigure path regroups likewise. `SyncCtx`
  carries the flag for the IPv4 egress, which can run in a shard worker
  or an egress task.
* **Where.** In `route_apply_policy_out` (IPv4 unicast; VPNv4 goes
  through `route_apply_policy_out_at`) and `route_apply_policy_out_v6`
  (IPv6 unicast only), after the outbound policy, so every advertise,
  dump, soft-out and egress-task path is covered, and the Adj-RIB-Out
  (and BMP post-policy) holds the community as sent.
  `rpki::attach_state_community` removes any instance and adds one.
* **Which state** (`rpki::sent_state`, my decision). With VRPs: looked
  up at egress from the prefix and the AS_PATH as built for the
  neighbor — the state as the neighbor gets it (RFC 8893, the same
  lookup as `egress_validity`; equal to the stored state unless the
  session changes the origin). Not read from the row: with a pool, the
  re-send after a change of VRPs runs on main before the shards have
  restated their IPv4 rows, and the first build, which read the row,
  sent the old state at N=2 (the lab caught it). Without VRPs: the
  state taken from the route's community (8c-2), else nothing is
  attached — "the computed validation state" (§2) does not exist.
* **A change of VRPs** re-sends to every sender the routes inside the
  changed prefixes: `route_rpki_egress_soft_out` selects a neighbor
  with the setting as well as one whose `match rpki` reads the state as
  sent. When the last VRP goes (`ChangedAll`), the whole table, without
  the community.
* **Tests.** Lab (N=1 and a pool, both families): each state to an iBGP
  and an eBGP sender, none to a neighbor without the setting; the
  received community replaced by one instance with this router's state
  (and kept toward a reflector client without the setting); without
  VRPs only a state taken from the community is sent; a change of VRPs
  re-sent to the sender alone, for the changed prefixes, with the new
  state, and the community gone with the last VRP; originated routes;
  a VPNv6 route sent without it. VRF sender. Config: commit-end regroup
  and re-sync, the signature per family, group / explicit / binding, a
  VRF neighbor; the show line; the YANG paths. **Mutants:** 20, all caught; "without VRPs, the taken state ignored" survived the first run (toward an iBGP neighbor the received community goes out as it came) until an eBGP sender, which strips it, was added to the test.
* **BDD** `bgp_rpki_state_community.feature` (four routers): z1 with
  VRPs sends to z2 (iBGP, accepts, no VRPs: the three states in both
  families, and a change of VRPs), to z3 (eBGP, no setting: dropped on
  receipt, then kept once z3 accepts) and not to z4 (eBGP, accepts:
  nothing until z1 sends); z1 stops sending to z2 and z2's routes are
  not-found. 8/8 on this build. The control on the 8b stage fails at
  its config (7 steps). Two BDD mutants, each staged and run: z3 keeping
  an eBGP neighbor's community fails the z3 negative step; z1 sending
  to every neighbor fails the z4 negative and the "stops sending" step.

**PR 8d as built.**

* **Received routes.** `route_labelv4_update` / `route_labelv6_update`
  give the route its state before inbound policy
  (`route::labeled_validity`: `rpki::received_origin`, with the
  community's state when the neighbor has `rpki
  accept-state-community`), pass it to the family's inbound policy, and
  write it on the Adj-RIB-In and the Loc-RIB rows. The family is main's
  at every shard count, so there is no shard half.
* **Not verified against ASPA records.** aspa-verification §5: "The
  procedures MUST NOT be applied to other address families by default"
  than IPv4 and IPv6 unicast. The outcome stays `Unverified`.
* **Originated routes.** `Bgp::route_add_label_v4` / `_v6` and
  `route_redist_inject_labelv4` / `_v6` set the state where the row is
  built, against the router's AS (RFC 8481 §4), as 8a does for unicast.
* **Outbound policy.** `LabeledAfi::apply_policy_out` takes the row's
  state; the best-path and the AddPath branches of
  `route_advertise_labeled` pass it (the session-up dumps already did).
* **A change of VRPs.** `route_rpki_changed` calls
  `route_rpki_restate_labeled::<LabeledV4>` / `<LabeledV6>` with the
  changed prefixes of the family, at every shard count and in a VRF
  (whose labeled tables are empty). It is the IPv6 unicast walk over the
  labeled tables, generic through three new `LabeledAfi` hooks
  (`adj_in`, `loc_rib`, `receive_again`): `rpki::revalidate` on each
  neighbor's Adj-RIB-In rows; a row whose state changed is received
  again through `route_labelv*_update` where a policy of the family can
  tell (the neighbor's inbound one, or any outbound one) and the session
  is up, and has its state set in place (`rpki::set_state`, now
  `pub(super)`) otherwise; `rpki::originated_restated` on the Loc-RIB,
  put in again and advertised where an outbound policy of the family
  reads the state, set in place otherwise.
* **Show.** `show bgp labeled-unicast` has the code column, the moved
  title and `rpki_validation_state` in JSON under `rpki_shown`.
* **Not done** (my decision, stated in the PR): RFC 8893's effective
  origin and `send-state-community` stay with IPv4 and IPv6 unicast;
  `show bgp rpki <state>` lists unicast routes only. A labeled family has
  no update group, so either would be a change of the labeled advertise
  path of its own.
* **Tests.** `bgp/tests/rpki_labeled.rs` on the lab of
  `bgp/tests/rpki.rs` (N=1 and a pool, both families): the three states
  on receipt, on the Adj-RIB-In and the Loc-RIB rows, advertised without
  a policy and not verified against ASPA records; a change of VRPs runs
  the labeled inbound policy again (in, out, in), not the unicast one,
  with no Route Refresh; set in place where no policy of the family
  reads it (the Adj-RIB-Out row not sent again); the labeled outbound
  policy follows a change, and the session-up dump reads the state; an
  AddPath neighbor; originated routes (`network` and redistributed) on
  creation and after a change, again and in place; a row of a neighbor
  that is down only restated; the community's state with `rpki
  accept-state-community`; `show bgp labeled-unicast`, text and JSON.
  **Mutants:** 32, all caught.
* **BDD** `bgp_rpki_labeled.feature`: z1 originates three prefixes of
  each labeled family; z2 validates them against static VRPs, with
  DROP-INVALID in from z1 and out to z3, and originates one of each
  family itself; the VRPs turn every state over, and both policies
  follow, with no Route Refresh. 6/6 on this build. The control on the 8c-3 build fails 3 scenarios (no code in the labeled table, the invalid originated route sent to z3, the VRP change not followed). A BDD mutant whose labeled inbound policy is not given the state fails the z2 "kept out" step and the "taken out after the change" step.

### PR 9 — ASPA (§7), in four PRs

* **PR 9a — codec: RTR version 2 and the ASPA PDU — built.** §7.1.
* **PR 9b — the client in version 2, the ASPA table, `show rpki aspa`
  — built.** No effect on routing. §7.2, §7.3.
* **PR 9c — verification, `match aspa`, the show line, re-evaluation
  — built.** §7.4.
* **PR 9d — documentation.** `CHANGELOG.yaml` at the release cut. PR
  9c wrote the book's part with the code (the RPKI chapter, `match
  aspa`, the supported-RFC appendix), as PR 9b did for the records, so
  that the book never says of a build what that build does not do.

**PR 9a as built.**

* `crates/rtr-packet`: `Version::V2` (`LATEST`), `PduType::Aspa` (11,
  version 2 only), `Pdu::Aspa(Aspa { announce, customer, providers })`,
  `MAX_ASPA_PROVIDERS` (16,380: what fits the 65,535-octet PDU),
  `AspaError` and `ParseError::BadAspa`, error codes 9–13,
  `ErrorCode::in_version` and `ErrorCode::is_fatal(version)`. End of
  Data and every other PDU of version 1 keep their form in version 2.
* The four rules of an announcement's provider list are enforced by the
  parser and reported as Error Code 9. A length that is not `12 + 4n` is
  Corrupt Data.
* **A withdrawal that carries a provider list is read**, and its list is
  kept as sent and not looked at. The draft has "there MUST be no
  provider list, and the PDU Length MUST be 12" and names no error for
  one that has it. RTRTR 0.3.3 sends the withdrawn record's providers
  (recorded 2026-12-08, `tests/real_caches.rs`); Routinator 0.16.2 sends
  the twelve octets. Refused, the session with RTRTR would end at every
  ASPA record that leaves it.
* A Customer AS among its own providers is passed on: the profile
  forbids it in the signed object, 8210bis has no such rule for the PDU.
* The order of the payload PDUs (§7.1) is not the codec's to check.
* The daemon (`rpki/rtr.rs`) opens and holds a session in
  `OPEN_VERSION`, which stays version 1 until PR 9b. What it does with a
  version 2 PDU, now that the codec reads one:
  * before the cache's first answer: Error Report 4 (Unsupported
    Protocol Version) and the Retry interval, as when the PDU could not
    be read. The version is not adopted, as a lower one is;
  * a version 2 Error Report there (a cache that speaks nothing lower):
    no answer, the Retry interval, the same query again;
  * inside a version 1 or 0 session: Error Report 8 (Unexpected Protocol
    Version), the code RFC 8210 §7 names. It was Error Report 4 while
    the codec could not read the PDU. The session ends either way;
  * a version 2 PDU that is malformed: Error Report 4, as before. Code 9
    is not a code of version 1.
* Octets recorded from RTRTR 0.3.3 and Routinator 0.16.2 answering
  version 2 queries with two ASPA records are in
  `crates/rtr-packet/tests/real_caches.rs`. Both send the ASPA PDU in
  the form of 8210bis-31. StayRTR 0.6.4 speaks no version 2: it answers
  a version 2 query with a version 1 Error Report 4 and closes.
* Found and not changed: in a version 0 session the daemon answers a
  PDU of another version with Error Report 8, a code RFC 6810 does not
  have. 8210bis §12 has a party "send errors only with error codes that
  were defined by the specification that corresponds to the version of
  the relevant session". For PR 9b (§7.2).

**PR 9b as built.** The client, the table and the show commands are
one commit; the records of the configuration (question 9) are one of
their own.

* **The session is opened in version 2** (`OPEN_VERSION`), and **each
  attempt after a wait starts there again**. §7.2 had the version
  remembered per cache, as it was for 1 → 0. Remembered, a lower
  version is never left when the cache is upgraded, short of `clear
  rpki cache`; and 8210bis §7 has a session opened "with the highest
  version of this protocol the router implements". The price: a cache
  below version 2 (StayRTR 0.6.4) is two connections at every
  reconnect, not at the first contact only.
* **The step down has a path of its own** (`Session::lower`): the
  connection is closed and made again at once (§6 allows the first
  query of a lower version without the Retry interval), it is not a
  failure of the session and leaves `Last error` alone. Why the session
  is below version 2 is kept (`Stats::lowered`), shown in `show rpki
  cache` beside the version (`protocol_version_reason` in the JSON) and
  logged once a cache has synchronised below version 2 or in another
  version than before (§7: "SHOULD log … version changes"). Each step
  is to a lower version, so there are two at most before a wait; a
  cache that refuses version 0 too is tried again after the Retry
  interval, from the top.
* A first answer in a version **above** the query's is refused: Error
  Report 4 unless it is itself an Error Report, no version taken from
  it, the Retry interval.
* **Fatal means flush in a version 2 session** (question 14, built as
  proposed). `Session::fatal` is where every fatal end goes: an
  unexpected or unreadable PDU, a duplicate announcement, a withdrawal
  of what the cache does not have, a PDU of another version, a bound
  exceeded, and an Error Report with a code that is fatal in the
  session's version or is not one of its codes. It flushes when the
  cache **has answered in version 2 on this connection** and there is
  data; otherwise the data stays until Expire, as in version 1 and 0.
  So an unreadable first answer on a new connection does not take what
  an earlier session brought.
* Not fatal, data kept, everything asked for at the next attempt: No
  Data Available, Unsupported Protocol Version past the first answer,
  Cache Restart (the cache's Retry interval). Cache Shutdown flushes and
  forgets the cache's intervals, so the Retry interval is the default
  one or the configured one.
* **One constructor for every Error Report** (`Session::error`). A code
  the session's version does not have becomes Unsupported Protocol
  Version when it is Unexpected Protocol Version (a PDU of another
  version inside a version 0 session; RFC 6810's text for code 4 is
  "The Protocol Version is not known by the receiver of the PDU"), and
  Corrupt Data otherwise. Once the version is settled, an unreadable
  PDU of another version is reported for its version (code 8), whatever
  else the codec found in it.
* **ASPA PDUs in an answer.** Full answer: the record of each customer
  AS, a later announcement in the place of an earlier one. Delta: for
  each customer AS the record the cache has from now on, or none. A
  withdrawal of a record the cache has not given is Error Report 6, in
  a delta and in a full answer. The order of §11.2 is not checked.
* **Bounds** (`MAX_ASPAS` 1,000,000, `MAX_PROVIDER_ASES` 4,000,000):
  on the ASPA PDUs and the provider ASes of one answer as they come,
  and at the End of Data of a delta on what the cache would then hold
  in all. That second check holds the VRPs of a cache to `MAX_VRPS`
  over a series of deltas too, which the bound on one answer did not.
* **The table** (`rpki/aspa.rs`, `RpkiDb::aspa`): per customer AS what
  each source gave and the effective set of §7.3. `AspaTable::set`
  says whether the effective set changed, and `apply_aspas` collects
  those customer ASes for the trace line. **Nothing is sent to a
  subscriber**: nothing reads the table for a route before PR 9c.
  `RpkiDb::active` (whether origin validation has anything to say) is
  about VRPs only.
* The session asks the database through `Holdings` (does it hold this
  VRP, how many providers has its record for this customer AS, how
  much it holds in all), one lock for each question.
* **Show.** `show rpki aspa`, `show rpki aspa customer N`; `ASPA
  records: N` in `show rpki` (the JSON has the count for each source
  too), `ASPA records: N (provider ASes M)` in `show rpki cache`. The
  listing cuts a record at eight providers and says how many there are.
* **Records of the configuration** (question 9, built as proposed):
  `rpki aspa customer N provider M`, a list in a list as `rpki static
  P origin-as N` is. The configuration is the source `static`. A commit
  refuses what aspa-profile §3 does not let an ASPA be
  (`check::rpki_aspa`, the rule in `rpki::check_aspa_record`): customer
  AS 0, no provider, the customer AS among its providers, provider 0
  beside another. A startup config is warned about and the task leaves
  such a record out. Two spellings of an AS number are two entries of
  the list and one record.
* **BDD.** `tests/scripts/rtr_cache.py` speaks version 2 by default,
  serves `aspa <customer> <providers…>` lines, and answers every query
  with a told Error Report (`error N`). `bgp_rpki_aspa.feature` (12
  scenarios): the records of a version 2 cache, a delta with a
  replacement and a withdrawal, the union with the configuration and AS
  0 giving way, the commit checks, a version 1 cache asked in version 1
  on a second connection with `Failures: 0`, a fatal error that leaves
  the data of the version 1 session and drops that of the version 2
  one, removal of a cache and of the configured records. Against the
  build of before PR 9b ten of the twelve scenarios fail (setup and
  teardown pass). `bgp_rpki_rtr.feature` and
  `bgp_rpki_rtr_vrf.feature` now read `v2` where they read `v1`.
* **Run against the caches of §7.5 on 2026-12-08.** RTRTR 0.3.3 and
  Routinator 0.16.2: version 2 at the first query, two ASPA records
  each, then a delta with a changed record, a withdrawn one (RTRTR with
  its providers, Routinator with twelve octets) and a new one, and the
  union with a configured record. StayRTR 0.6.4: version 1 on the
  second connection, no failure counted; after its restart the version
  2 query again, then version 1.
* **Not built, by decision.** No Error Report 10 (§9): the 60 seconds a
  query is given are a limit on a cache that does not answer, not the
  draft's transport that makes no progress for three Retry intervals.
  No check of the order of the payload PDUs (§7.2).
* **Found and not changed.** A cache that closes the connection on a
  version 2 query, without a word, is never asked in a lower version:
  the step down needs an answer. None of the three caches does that.
  `Last change` in `show rpki` is the last change of the VRPs; a change
  of the ASPA records is in the trace only.

**PR 9c as built.** Questions 10 to 13 of §7.6 were not answered; each
is built as proposed there, and marked so.

* **The verification** (`rpki/verify.rs`). `verify(table, neighbor,
  path)` is §5.5 and §5.6 over the path with consecutive duplicates
  removed: one function finds the bounds of a ramp (§5.4) from either
  end, and the two procedures differ in whether there is a down-ramp
  and in the first-AS step. `AspaNeighbor` is what the procedures need
  of a neighbor: its AS, the procedure its role calls for, and the AS
  this router puts in front of its paths, if any (below). Invalid
  without a look at the table: no AS_PATH or an empty one, a first AS
  that is not the neighbor's (not for a route server), a segment that
  is not an AS_SEQUENCE — an AS_SET as the draft has it, and the two
  confederation segments, which an eBGP neighbor does not send. AS 0 on
  a path is nobody's provider: in a record it says "no provider". There
  are no confederation sessions in zebra-rs to leave out (§6.2).
* **Two states, one value.** A row has `rpki: Validity { origin, aspa
  }`, and every policy function takes that value. `AspaState` is
  `Valid`, `Unknown`, `Invalid` and `Unverified` (question 10, as
  proposed): the default, and what a route has that was not received
  from a verified neighbor — VPN, EVPN, BGP-LS, originated,
  redistributed, imported — or was received while nothing feeds the
  table.
* **Who is verified.** An eBGP neighbor with a configured
  `otc-local-role`. It is the configured role, as the OTC rules read
  it, whether the neighbor sent its own or not; a change of it bounces
  the session, so every stored row was received under the role the
  neighbor has now. No knob for a "Complex" neighbor (question 12, as
  proposed).
* **`local-as`.** The ingress prepend puts the substitute AS in front of
  the AS_PATH before the route is stored, and `enforce-first-as` is
  judged before it for that reason. The verification is given the
  stored path, on receipt and at every re-evaluation, so it takes a
  leading substitute AS off first. Found while the book was written,
  before the PR was opened: without it every route of such a neighbor
  was invalid by the first-AS step. `no-prepend` can change without a
  bounce, so the rows of one neighbor can be of both kinds; a path that
  does not start with the substitute is read as it is.
* **In use by configuration.** `RpkiDb::aspa_active()`: a cache is
  configured, or `rpki aspa` has a record. A static VRP alone does not
  bring the verification in. While it is not in use every route is
  unverified, no ASPA line is shown, and `match aspa` matches nothing.
  Had it been "the table has a record", the routes of a router whose
  one cache is still connecting would be unverified and let in by a
  policy that drops invalid ones, and all be looked at again a second
  later; as built they are unknown for that second, which is what the
  records say.
* **Where the outcome is found.** On main, once for an UPDATE: the
  outcome is the path's and the neighbor's, the same for every prefix,
  and main is where the neighbor is known. The shard is handed it
  (`ShardUpdateV4.aspa`, `ShardRouteBatchV4.aspa`) and stores it beside
  the origin state it finds itself for each prefix. IPv6 unicast is
  main's at every shard count.
* **Messages.** `RpkiRx::AspaChanged { customers }` after a change of
  the providers in effect of those customer ASes, `AspaChangedAll`
  above 10,000 of them, at a subscription, and when `aspa_active()`
  flips at a commit. Always after the table write.
* **Re-evaluation (§5.8).** `ShardMsg::AspaReverifyV4 { neighbors,
  customers, replay_all }`: main names the verified neighbors, each
  with its `AspaNeighbor`, since a shard does not know them. A shard
  walks their Adj-RIB-In rows, passes over a path with none of the
  customer ASes on it, verifies the others again, and answers for the
  rows whose outcome changed with the messages of PR 3: a row to
  receive again (`RpkiReplayV4`) when the neighbor's inbound policy, or
  an outbound policy of the family, has a `match aspa`
  (`PolicyList::uses_aspa`, which follows `call`), and the state set in
  place otherwise (`RpkiStateV4`). IPv6 unicast is walked on main
  (`route_restate_v6`, shared with the VRP walk). A VRF's instance does
  the same without a pool.
* **A race, found by reading the replay path and closed.** With a pool,
  a row handed to main for a replay carries the states it had when the
  shard looked. One End of Data changes both tables, so main gets
  `Changed` and `AspaChanged` back to back and broadcasts two walks;
  the replay the first one asks for reaches main after the shard has
  run the second, with the older ASPA outcome on it. Where no policy
  has a `match aspa` the second walk sets the new outcome in place, and
  the replay then wrote the old one over it, to stay. Main now verifies
  the AS_PATH afresh when it builds a replay, as it does for an UPDATE:
  whatever changes later is followed by a walk that is sent to the
  shard after that replay. The origin state never had the problem: the
  shard finds it when it stores the row.
* **No index from AS to paths** (the measurement §7.4 asks for). A
  model of the walk — the daemon's `verify`, its AS_PATH type behind an
  `Arc` for each row, rows in a `BTreeMap`, paths of four to seven ASes
  out of 80,000, release build, one core of the development host —
  over 1,000,000 rows: 0.10 to 0.15 s when every row is verified (5,000
  and 80,000 records), 0.02 s when one customer AS changed (the pass
  reads each path and verifies about fifty rows), 0.05 s for a thousand
  customer ASes. An index would save the read of the paths, 20 ns a
  row, and cost a map entry for each (AS, path) pair, kept in step at
  every UPDATE. Not worth it at these numbers. A path that many rows
  share is verified once for each of them: the rows of the Adj-RIB-In
  hold the attributes as they came, each its own copy, and the interned
  ones are the Loc-RIB's.
* **Policy.** `match aspa {valid|invalid|unknown}`, a leaf beside `match
  rpki`; both in one entry both have to hold. An entry with `match
  aspa` does not match an unverified route, and so no EVPN or BGP-LS
  route; OSPF passes such an entry over in a redistribution policy, as
  it does one with `match rpki`. Invalid is policy's alone (question
  11, as proposed).
* **Show.** `ASPA verification state: …` in `show bgp <prefix>` while
  the verification is in use, `unverified` included, so that a neighbor
  without a role shows; the JSON key `aspa_verification_state` on
  verified routes only. `show bgp aspa {valid|unknown|invalid}
  [ipv4|ipv6]`, in the default instance and under `show bgp vrf`. No
  column (question 13, as proposed).
* **Tests.** The procedures by themselves in `rpki/verify.rs`: one test
  goes through every path of up to five ASes out of four, from each
  kind of neighbor, against a sample of the tables in which each of the
  four has no record, a record of AS 0 or a record of some of the other
  three, and holds the outcome against §5.5 and §5.6 written out a
  second time with the draft's own indices. In a BGP instance with the
  real RPKI task, at one shard and with a pool of two
  (`bgp/tests/aspa.rs`, on the lab of `bgp/tests/rpki.rs`), and in a VRF
  (`bgp/vrf/tests/aspa.rs`). The grammar in `config/tests/rpki.rs`.
  Mutants: 61 of `verify.rs`, each caught by a test; 57 of the BGP side,
  one for each place the outcome is found, handed on, walked for or read
  by a policy or a show. Four of the 57 were caught by nothing at first
  — a VPNv4 and a VPNv6 route given the states of a unicast one, the
  outbound policies of the other address family asked whether a row is
  to be received again, `show bgp aspa … ipv6` listing every route — and
  have a test each now. The race above is caught by the scenario with a
  pool and by no other.
* **BDD.** `bgp_rpki_aspa_verify.feature`, 14 scenarios: a customer's
  routes with a path that is valid and one that is unknown, a neighbor
  without a role, an invalid path with no policy and with `match aspa
  invalid` as a deny, a provider put into a record and taken out of it
  by the configuration and by a cache's delta (with a VRP in the same
  delta), the same path under the other role, and `rpki` deleted. The
  Route Refresh counters of both ends stand still through every change
  of the records. On the build of main before this PR the first and the
  last scenario pass (the topology and its teardown) and the twelve
  between them fail.
* **Found and not changed.**
  * A commit that defines a policy and binds it to a neighbor's inbound
    side sends that neighbor two Route Refreshes; binding a policy that
    exists sends one. Seen in the BDD run, which now defines the policy
    one commit before it binds it; not traced further. That an inbound
    policy change sends a Route Refresh at all, with the Adj-RIB-In
    always stored, is the finding of PR 3.
  * `no-prepend` under `local-as` takes effect without a bounce, so a
    neighbor's stored routes can be of both kinds: with the substitute
    AS in front and without. The verification reads either; what else
    reads the stored path was not looked at.
  * A VRF's Adj-RIB-In cannot be shown (the finding of PR 4), so the
    outcome of a route a VRF neighbor's policy dropped cannot be read.

## 7. ASPA

ASPA (Autonomous System Provider Authorization) lets an AS sign the list
of its providers. A router that has those lists can tell a route leak
from the AS_PATH alone: a path that goes up from the origin through
providers, across at most one lateral hop, and down through customers
is plausible; one that goes down and up again is not.

Built on the Internet-Drafts (question 8, closed 2026-12-08):

| Draft | Revision read | Gives |
|---|---|---|
| draft-ietf-sidrops-8210bis | -31, 2026-12-05 | RTR version 2, the ASPA PDU |
| draft-ietf-sidrops-aspa-verification | -33, 2026-12-06 | the verification procedures |
| draft-ietf-sidrops-aspa-profile | -32, 2026-12-03 | the signed object; the union and AS 0 rules the other two cite |

All three were in IESG evaluation on that day. Each PR of §7 looks up
the revision current then, reads what changed since the one in
`rfc/bgp/`, and replaces the text there in the same PR. The form of
the ASPA PDU is a draft's: what the caches of §7.5 send is the check
that the one built here is the deployed one.

### 7.1 RTR version 2 (8210bis-31): what differs from version 1

* **ASPA PDU, type 11.** Header: version 2, type 11, Flags in the third
  octet (bit 0: 1 announce, 0 withdraw), a zero octet, Length. Then the
  Customer AS and zero or more Provider ASes, 32 bits each.
  * A cache has **one record for a Customer AS**: it forms the union of
    the ASPA objects it validated. An announcement carries the whole
    record and **replaces** the one the router has from that cache.
  * An announcement MUST list at least one Provider AS, in increasing
    order, none twice, and AS 0 only by itself; otherwise the router
    MUST answer Error Report 9. AS 0 by itself is the statement that the
    customer has no provider.
  * A withdrawal has the Customer AS only (Length 12). The router
    removes the whole record of that cache for that customer.
  * Length is at most 65,535 (a rule of version 2 for every PDU): 16,380
    providers.
* **Error codes.** 9 ASPA Provider List Error, 10 Transport Failure, 11
  Ordering Error, 12 Cache Restart, 13 Cache Shutdown. A party sends
  only the codes of the session's version; an Error Report with a code
  that is not one of them is an invalid report: the session is dropped
  with no answer.

  | Code | Version 0 / 1 | Version 2 |
  |---|---|---|
  | 2 No Data Available | not fatal | not fatal |
  | 4 Unsupported Protocol Version | fatal | **not fatal**: no session, "data previously learned need not be flushed" |
  | 12 Cache Restart | — | not fatal: keep the data until Expire, retry at the Retry interval |
  | 13 Cache Shutdown | — | fatal: flush, retry at the default Retry interval |
  | every other | fatal | fatal |

* **Fatal means flush.** RFC 8210 §12: a fatal error "MUST cause the
  session to be dropped". 8210bis §12 adds: "and the router MUST flush
  all data learned from that cache". The daemon today keeps a cache's
  data until Expire after a fatal error (a flush only on a Session ID
  mismatch). In a version 2 session it has to flush.
* **Code 6 and 7.** Withdrawal of Unknown Record now also covers a
  Customer AS the router has no record of. Duplicate Announcement does
  not apply to ASPA: a second announcement is the replacement. Both are
  SHOULD-send; "because the PDU in each scenario is idempotent, an
  implementor may opt simply to ignore the relevant PDU".
* **Version negotiation (§7).** As in RFC 8210, with two cases spelled
  out: a cache whose highest version C is below the query's answers
  Error Report 4 in version C, and the router SHOULD ask again in C
  "unless it has already failed at that version"; a cache that speaks
  nothing as low as the query answers Error Report 4 in its own version
  and closes, "as negotiation is hopeless". A downgrade may query at
  once (§6).
* **Order of the payload PDUs (§11.2), a MUST for a version 2 cache.**
  Lower PDU type first. Prefix PDUs: announcements first (higher
  address, max length, prefix length and AS first), then withdrawals
  (lower first). ASPA PDUs: announcements before withdrawals, then by
  Customer AS ascending. A router MAY check it and answer Error Report
  11 (§11.4, which doubts that ending the session is worth it). What
  the order protects is a router that applies PDUs as they come;
  "clients are RECOMMENDED to apply PDUs only on receipt of an End of
  Data PDU" (§11.3), which is what `Session` does in every version.
* **Stall (§9).** A transport that makes no progress for three times the
  Retry interval SHOULD be closed, with Error Report 10.
* **Several caches (§10).** What they send is combined, and validation
  MUST NOT tell their data apart. For ASPA: the union of the provider
  lists of a Customer AS over the caches, with AS 0 left out when
  another provider is in it.
* End of Data, Router Key and the intervals are those of version 1.

### 7.2 The client in version 2 (PR 9b)

As planned. What was built differs in the first point: the version is
not remembered (§6, PR 9b as built).

* `OPEN_VERSION` becomes version 2. The fall-back 2 → 1 → 0 is the one
  that exists for 1 → 0. A cache that is version 1 only (StayRTR 0.6.4)
  costs one extra connection at the first contact; the version is
  remembered per cache.
* `Session` collects ASPA PDUs beside the prefixes of an answer and
  hands both over at End of Data. A full answer (Reset Query) replaces
  the cache's ASPA records as it replaces its VRPs. In a delta, an
  announcement replaces the customer's record and a withdrawal removes
  it; a withdrawal for a customer the cache gave no record of is Error
  Report 6, as for a prefix today.
* A fatal error in a version 2 session flushes (§7.1). Cache Restart:
  log, keep, retry at the Retry interval. Cache Shutdown: log, flush,
  retry at the default Retry interval. Unsupported Protocol Version
  after the first answer: no flush.
* Every Error Report the session sends goes through one place that
  knows the session's version (`ErrorCode::in_version`): no code 9–13
  below version 2, and no code 8 in version 0 (sent today).
* The order of §11.2 is not checked. Both caches of §7.5 send an ASPA
  withdrawal between two announcements (Customer AS order alone), which
  §11.2.3 forbids: a router that checked would refuse their deltas.
* A bound on what one cache may make the router hold, beside the one on
  VRPs: ASPA records and Provider ASes in all. One PDU can carry 16,380
  providers.

### 7.3 The ASPA table (PR 9b)

* Per source (a cache, or the static configuration), `customer AS →
  provider list` as that source gave it. Per customer, the **effective
  set**: the union over the sources, without AS 0 when it holds another
  AS. A customer with no record from any source has no entry ("No
  Attestation"), which is not the same as an entry that is AS 0 alone
  (every `authorized(customer, x)` is "Not Provider+").
* A source that goes (Expire, a flush, `delete rpki cache`) takes its
  records with it; the effective sets are computed again.
* The table reports the Customer ASes whose effective set changed, after
  the write, as the VRP table reports prefixes (§5.3). A set that is
  rebuilt to the same content is not a change. (PR 9b computes them and
  tells no subscriber: the message is PR 9c's.)
* `show rpki aspa [customer N]`: the effective set and which source
  gave what. A line in `show rpki` and `show rpki cache` with the
  counts.

### 7.4 Verification (PR 9c; aspa-verification-33 §5, §6)

* **Where.** Routes of IPv4 unicast and IPv6 unicast ("MUST NOT be
  applied to other address families by default"), received on an eBGP
  session; not iBGP, not an eBGP session inside a confederation. In a
  VRF's instance as in the default one.
* **The path.** The AS_PATH with consecutive duplicates removed:
  AS(1) the origin … AS(N) the neighbor. `authorized(x, y)` for a hop is
  "No Attestation" (no entry for x), "Provider+" (y in x's set) or "Not
  Provider+". `max_up_ramp` is the first index I at which
  `authorized(AS(I), AS(I+1))` is "Not Provider+", `min_up_ramp` the
  first at which it is that or "No Attestation"; N when there is none.
  `max_down_ramp` and `min_down_ramp` are the same from the neighbor's
  end, over `authorized(AS(J), AS(J-1))`.
* **Two procedures, by who sent the route.** The relationship is the
  neighbor's `otc-local-role` (RFC 9234, which the draft recommends for
  this):

  | Local role toward the neighbor | Route came from | Procedure |
  |---|---|---|
  | `provider` | a customer | upstream |
  | `peer` | a lateral peer | upstream |
  | `route-server` | an RS client | upstream |
  | `route-server-client` | a route server | upstream, without the first-AS step |
  | `customer` | a provider | downstream |
  | none | — | not verified |

  Upstream: empty path → Invalid; first AS not the neighbor's → Invalid
  (not when the local role is `route-server-client`); an AS_SET →
  Invalid; `max_up_ramp < N` → Invalid; `min_up_ramp < N` → Unknown;
  else Valid. Downstream: the same three first steps, with no
  route-server exception; `max_up_ramp + max_down_ramp < N` → Invalid;
  `min_up_ramp + min_down_ramp < N` → Unknown; else Valid.
* **Checks that come first (§5.1).** `as-sets-withdraw` (RFC 9774, on
  by default) and `enforce-first-as` run before verification when they
  are configured. Without them the path they would have stopped is
  Invalid by the steps above.
* **What is done with the outcome.** The draft: Invalid "SHOULD be
  considered ineligible for route selection … and MUST be kept in the
  Adj-RIB-In"; Unknown is treated as Valid. Here, as for origin
  validation (decision 6): the state is marked and policy decides,
  `match aspa invalid` → deny in the inbound policy. Adj-RIB-In is
  always stored.
* **Re-evaluation (§5.8).** When the effective set of a Customer AS is
  added, removed or changed, every route "whose AS_PATH contains that
  CAS" MUST be verified again, whatever its state was. One End of Data
  gives one set of changed customers and one pass over the Adj-RIB-In
  of the eBGP neighbors with a role: a path is looked at once however
  many routes share it (attributes are interned), and a row is replayed
  through the soft-in path of §5.4 only when its state changed. The
  first sync is a pass over everything. Whether an index from AS to
  paths is worth its memory is measured in PR 9c, not assumed. (As
  built, §6 "PR 9c as built": measured, no index; and the rows of the
  Adj-RIB-In do not share their attributes, so a path is verified for
  each row that has it.)
* **CLI.** `match aspa {valid|invalid|unknown}` in `ch-05-02`'s terms; a
  detail line and a JSON key in `show bgp <prefix>`; `show bgp aspa
  {valid|invalid|unknown}` beside `show bgp rpki`.

### 7.5 Caches that serve version 2 (run 2026-12-08)

| Cache | Version 2 | ASPA PDU | Withdrawal | Source of the ASPA data in the run |
|---|---|---|---|---|
| Routinator 0.16.2 | yes | the form of -31 | Length 12 | SLURM `aspaAssertions` (`customerAsn`, `providerAsns`) |
| RTRTR 0.3.3 | yes | the form of -31 | **with the record's provider list** | JSON `aspas` (`customer`, `providers`) |
| StayRTR 0.6.4 | no: Error Report 4 in version 1, and closes | — | — | — |

* Both order ASPA PDUs by Customer AS, a withdrawal between two
  announcements (§7.2).
* Asked in version 3, both answer Error Report 4 in version 2 with the
  query in it and leave the connection open. Asked in version 1, both
  answer in version 1 without the ASPA records.
* Of the BGP implementations the verification draft lists (§9:
  OpenBGPD 7.8 and higher, a side branch of BIRD, FRRouting and others)
  none was run here. OpenBGPD is the reference for PR 9c.

### 7.6 Questions ASPA opens

Each has a proposal. None blocks PR 9a.

9. **Static ASPA records.** `rpki aspa customer N provider M …`, as
   static VRPs (§2.10): the local equivalent of a SLURM assertion, and
   what the unit tests and the BDD of PR 9c stand on. *Proposal: yes, in
   PR 9b.* **Built in PR 9b as proposed, in a commit of its own; the
   question was not answered.**
10. **A route that is not verified** (no role on the neighbor, iBGP,
    another address family). A fourth state, shown as such and matched
    by no `match aspa` clause, or `unknown`? *Proposal: a fourth state.
    `unknown` says the ASPA data did not settle it; a neighbor without a
    role is a gap in the configuration, and the two should not look
    alike.* **Built in PR 9c as proposed (`unverified`); the question
    was not answered.**
11. **Invalid: policy only, or ineligible without a policy?** The draft
    recommends ineligible. *Proposal: policy only, as question 6 was
    closed for origin validation; the book gives the two-line policy.*
    **Built in PR 9c as proposed; the question was not answered.** The
    book's "Not yet" list says that this is short of the draft's SHOULD.
12. **A neighbor whose relationship differs by prefix** (§6.4,
    "Complex"). The draft lets an operator apply the downstream
    procedure to such a session. *Proposal: no knob in the first cut;
    the role decides.* **Built in PR 9c as proposed; the question was
    not answered.**
13. **A column in `show bgp`.** The origin-validation column already
    shifts every route line. *Proposal: no second column; the detail
    line, the JSON key and `show bgp aspa`.* **Built in PR 9c as
    proposed; the question was not answered.**
14. **A fatal error in a version 2 session flushes at once** (§7.1),
    where a version 1 session keeps the data until Expire. It follows
    the draft and makes a cache's behaviour depend on the version it
    negotiated. *Proposal: follow the draft, and say so in the book.*
    **Built in PR 9b as proposed; the question was not answered.** With
    one cache, in version 2, a fatal error leaves the router without
    VRPs for the Retry interval.

## 8. Questions closed on 2026-12-06, and the one closed on 2026-12-08

Questions 1–7 each had a proposal and were closed in favour of it. The
alternative is kept on each line because it is the first thing to revisit
if the choice turns out wrong. Question 8 had no proposal; it was closed
on 2026-12-08. Questions 9–14 are ASPA's own and are in §7.6.

1. **Codec:** own `crates/rtr-packet`. Not NLnet Labs' `rpki` crate.
2. **Config root:** top-level `rpki { … }`. Not under `router bgp`
   (IOS-XR, Arista).
3. **VRF opt-in:** always validate in every instance. No per-VRF /
   per-address-family enable as on IOS-XR and SR OS. Always-on only
   marks; the visible cost is an `I` on customer routes in an L3VPN VRF
   whose origin AS is private.
4. **Several caches:** the union. No FRR-style preference groups with
   fail-over.
5. **Start-up:** accept routes before the first cache sync and correct
   them afterwards (fail-open). No hold of inbound unicast until a cache
   has synchronised.
6. **Best-path knob:** none; policy-only. No "invalid is unusable" /
   "prefer valid" at instance level (SR OS, IOS-XR).
7. **Cache by hostname:** addresses only in the first cut.
8. **ASPA timing:** start on the Internet-Drafts (2026-12-08). Not: wait
   for the RFCs. The cost is following the drafts until they are
   published: §7 names the revisions built against, and each ASPA PR
   re-reads the current ones.

## 9. Gotchas to carry into implementation

* Adj-RIB-In is always stored; do **not** gate re-evaluation on
  `soft-reconfiguration inbound`, and do not call the Route Refresh
  fallback in `apply_soft_in_peer` from the RPKI path.
* Replay a re-evaluated row through the existing soft-in per-row path, not
  a second implementation of ingest — the replay must re-derive everything
  ingest derives.
* N>1: the v4 Loc-RIB and Adj-RIB-In live in the pool. The pool workers
  need the `RpkiDb` handle, re-evaluation must be dispatched to them, and
  any show that reads Adj-RIB-In must gather from them. The main-side
  mirror rows carry the state because it is a `BgpRib` field.
* A state change with unchanged attributes must still reach the Loc-RIB
  row (show reads it) without triggering an advertisement, unless an
  outbound policy or a future RFC 8097 send knob depends on it.
* Any per-neighbor *outbound* knob added later (RFC 8097 send, RFC 8893)
  must join `UpdateGroupSig` and bump `SIGNATURE_VERSION`.
* A new YANG module only loads if `config.yang` imports it; pin every new
  grammar path with a `config/manager.rs` parse test.
* A per-VRF task never sees instance-scoped config; `BgpVrf` gets RPKI
  data only through its own subscription to the actor.
* A VRF's task is started from four places. Anything every VRF's task
  must be given goes through `Bgp::spawn_vrf_task`, not through one of
  them.
* The V/I/N column shifts route lines by one character when `rpki` is
  configured; BDD steps that match a line prefix such as `*>` keep working
  only because they are substring matches — check before relying on it.
* BDD: a `should not contain` on a dropped Invalid route is vacuous until
  a positive assertion shows the route was there; end every feature with
  Teardown.
* `cargo fmt` before every commit; full suite is
  `cargo test --workspace --exclude bdd`.

## Sources (vendor behaviour, read 2026-12-06)

* NLNOG BGP Filter Guide, "Rejecting RPKI Invalid BGP Routes" — https://bgpfilterguide.nlnog.net/guides/reject_invalids/
* "RPKI on IOS-XR (VRF)", CCIE SP lab notes — https://ccie-sp.gitbook.io/ccie-spv5.1-labs/labs/bgp-rpki/rpki-on-ios-xr-vrf
* NLnet Labs RPKI list, "RPKI on IOS-XR and VRF's", 2020-03 — https://lists.nlnetlabs.nl/pipermail/rpki/2020-March/000152.html
* Juniper, "BGP Origin Validation" — https://www.juniper.net/documentation/us/en/software/junos/bgp/topics/topic-map/bgp_origin_validation.html
* Nokia 7750 SR Unicast Routing Protocols Guide, BGP prefix origin validation — https://infocenter.nokia.com/public/7750SR222R1A/topic/com.nokia.Unicast_Guide/bgp_prefix_orig-d497e11185.html
* FRRouting release notes (per-VRF RPKI) — https://www.github.com/FRRouting/frr/releases
