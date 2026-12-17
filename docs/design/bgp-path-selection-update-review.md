# BGP path selection and update generation — adversarial review

Scope: best-path selection, update generation and every path that re-runs
them, across update-groups, AddPath on/off, and every address family
(IPv4/IPv6 unicast, VPNv4/VPNv6, labeled-unicast v4/v6, EVPN, plus
MUP/Flowspec/SR-Policy/RTC where they share the machinery). Reviewed
against `main` at `2f1e9a09` (2026-09-07). Line numbers are as of that
commit.

Status (2026-09-29): twenty-three items are fixed on `main` — #1 (PR
#2372, merge `3beacbcc`), the listen-range peer-type item found while
fixing it (PR #2373, `ba327126`), #2 (PR #2375, `308b196a`), #3 (PR
#2376, `b8fef738`), #4 (PR #2377, `1cc31738`, which also closed the
signature-knob half of #21 and added the IPv6 outbound soft-out), #5
(PR #2378, `b2007701`), #6 (PR #2379, `0464828a`, with two review
follow-ups), #7 (PR #2380, `d7476601`), #8 and with it #13 (PR #2383,
`d72a06af`, eight review rounds folded in), #9 (PR #2405, `31f7458a`),
#15 (PR #2413, `097ce15d`), #11 (PR #2415, `3401cb1b`), #12 (PR #2417,
`4ba79217`), the item found while fixing #12 (PR #2418, `6b53ad6a`), #14
(PR #2420, `49fb77b1`), #20 (PR #2422, `d8f6a0cf`), #10 with the MED
knobs (PR #2423, `7852fc15`), #16 (PR #2425, `6d4446b1`), #17 with #18
(PR #2426, `9d4e2589`), #23 (PR #2429, `74d4500d`) and #24 (PR #2432,
`969279a0`, three review rounds folded in), with a follow-up to #23
(AddPath withdraws held by `suppress-fib-pending`, PR #2433, `b5c4c210`),
#19 (PR #2436, `17b906bc`, one review round folded in) and #21's
`bgp router-id` item (PR #2438, `ae20d01f`, one review round folded in)
#22 (PR #2440, `02633546`, one review round folded in) and #25 (PR #2441,
`abdd26d7`, one review round folded in), and #27 part A (PR #2515,
`1f9fb965`; two follow-ups open) and #29 (PR #2517, `78cf9df0`, one
review round folded in; a second, a flush in flight, PR #2518,
`140126e6`). Each fixed entry ends with its fix note; everything else is
open. In progress: #30, branch `bgp-fib-pending-sharded-dump`.

Method: one lead read the selection ladder and every egress builder, then
five independent read-only reviewers each took one dimension (update-group
sharing, the selection ladder and inbound attrs, AddPath, per-family egress
consistency, state transitions). Every finding the lead could reach from a
unit test was pinned with a probe test; those are marked **probe** below
and the probe module is kept out of the tree (see "Probes"). Everything
already recorded in `bgp-code-review-findings.md` was excluded unless it
turned out worse than recorded.

Severity: P1 = silent route loss, blackhole, wrong forwarding, or livelock
in a realistic configuration. P2 = wrong behavior or non-conformance with
operational impact. P3 = edge, latent, or churn. Confidence: CONFIRMED =
every branch traced or a probe fails on `main`; PLAUSIBLE = mechanism read
but not exercised.

## Summary

Nine P1, sixteen P2 and seven P3 findings, plus a list of one-line items
below the cap. Four root causes account for most of them:

1. **Per-peer egress inputs outside the update-group signature.** The
   memoized canonical-member transform is replayed to group-mates whose
   own knob or policy differs (#3, #4, #13, #21; #3 is fixed in #2376,
   #4 and the signature-knob half of #21 in #2377; #13 is open). The
   invariant stated
   near `route.rs:4975` is not enforced by anything structural, and the
   only regroup points are the Established edge and the egress-script
   rebind.
2. **Inbound attributes from eBGP taken at face value.** LOCAL_PREF,
   ORIGINATOR_ID and CLUSTER_LIST are never discarded on eBGP ingest, so an
   external neighbor decides our best path and gets relayed AS-wide (#1,
   #11). #1 is fixed at the parser (#2372); #11 is open at the same site.
3. **Reflection, AddPath and stale handling modeled on "best only" or
   "VPNv4 only".** No per-path "learned from a client" state (#2, fixed
   in #2375); EVPN AddPath and several sync/soft paths still iterate
   `selected` (#7, #16, #18, #20); the plain fan-out takes
   `selected.last()` although the winner is first (#14); the stale sweep
   walks VPNv4 only (#9).
4. **v4/v6 twins that drifted.** The v6 withdraw lacks the v4 guard (#5,
   fixed in #2378),
   the v6 AddPath loop lacks the v4 out-policy call (#16), VPNv6 lacks the
   VPNv4 transit label (#8), and the `(Ip6, Unicast)` knobs govern VPNv6
   rows (#13).

Related: a parallel session left an independent review of the same
commit in `docs/reviews/bgp-path-update-2026-09-07/` (nine findings,
seven probes as an unapplied patch). Its findings 1, 2, 3, 4, 5, 6 and 8
are this document's #16, #15, #17, #7, #14, #3 and #32; its finding 9 is
the SR-Policy reflector item already in `bgp-code-review-findings.md`; its
finding 7 (gate-on group engine does not retract a route from a member
that becomes the new source) is not covered here and is listed below the
cap. The two reviews agree on every overlapping item.

## Ranked findings

### 1. P1 CONFIRMED (probe), FIXED in #2372 — LOCAL_PREF received from an eBGP peer decides our best path and is relayed AS-wide

- `crates/bgp-packet/src/attrs/attr.rs:501` stores LOCAL_PREF for every
  session; `route.rs:4171` `inbound_attr_checks` (and the seven inlined
  copies for v6/LU/EVPN/MUP/FS/SR/LS) never discard it; `route.rs:2369`
  `is_better` reads `effective_local_pref` regardless of `rib.typ`; every
  iBGP builder only defaults when absent (`12891`, `13100`, `6147`,
  `9972`, `11119`, `13450`, `13536`). The only `local_pref = None` in the
  tree is the eBGP egress strip (`12751`).
- Scenario: an eBGP customer or peer sends a prefix with LOCAL_PREF
  4294967295. It beats every internal path at step 4, is installed, and is
  re-advertised to all iBGP peers carrying that LOCAL_PREF, so the whole AS
  prefers the customer exit. RFC 4271 §5.1.5 says the attribute MUST be
  ignored on eBGP; RFC 7606 §7.5 says discard.
- Probe `probe_b1_ebgp_local_pref_steers_selection`: an eBGP row with
  AS_PATH `65002 65009` and LOCAL_PREF 500 beats an eBGP row with
  AS_PATH `65001`; winner reason `LocalPref`.
- Fix direction: discard LOCAL_PREF (and see #11) in `inbound_attr_checks`
  when the peer is eBGP, returning a stripped attr the way `otc_stamped`
  does, so all eight ingest copies inherit it.
- BDD gates: `bgp_ebgp_local_pref_ignore` (IPv4, traditional NLRI) and
  `bgp_ebgp_local_pref_ignore_v6` (IPv6 transport, MP_REACH_NLRI AFI 2),
  both driven by the scripted eBGP speaker
  `tests/scripts/bgp_ebgp_local_pref_send.py`. Each fails on `main` at
  exactly the three LOCAL_PREF assertions (row carries 500, FIB follows
  the eBGP path, iBGP peer receives 500) and passes its four control
  scenarios, so the fix must cover `route_ipv4_update` and
  `route_ipv6_update` ingest alike.
- FIXED — PR #2372, merged to `main` as `3beacbcc` (2026-09-08) — at
  the parser, the way FRR does it: `ParseOption` gained
  `peer_type: BgpPeerType` (`Ibgp` by default, so callers that do not
  say keep every attribute),
  `peer_start_reader` stamps it from the peer's configured type next to
  the AS4 stamp (`opt.peer_type = peer.peer_type.into()`), and
  `parse_bgp_update_attribute` skips a LOCAL_PREF from an external session
  (`is_ebgp`) before the value parse, so a malformed one is discarded too
  instead of resetting the session (RFC 7606 §7.5). A parse with no
  option keeps the attribute (default session type `Ibgp`); every
  production parse passes the session's option. Every family and the
  Adj-RIB-In see the UPDATE as if the attribute had never been sent;
  inbound policy still runs after parsing, so `set local-pref` on an eBGP
  session keeps working.
  Both BDD gates pass 7/7 with the fix. Not covered: ORIGINATOR_ID /
  CLUSTER_LIST from eBGP (#11, same parser site), and a malformed
  LOCAL_PREF from an *internal* peer still resets the session where
  RFC 7606 §7.5 asks for treat-as-withdraw (`attr_malformation_is_withdraw`
  does not list `LocalPref`).

### 2. P1 CONFIRMED (probe), FIXED in #2375 — a route learned from a reflector client is never reflected to non-client iBGP peers

- `BgpRib` (`route.rs:1811`) has no "learned from a client" bit. Every
  builder gates iBGP-to-iBGP on the destination alone:
  `route.rs:12777` (v4/VPNv4), `12983` (v6/VPNv6), `13412`/`13503`
  (LU), `5957` (EVPN), `9937` (MUP), `11106` (Flowspec),
  `sr_policy.rs:906`. Nothing in `vrf/` compensates.
- RFC 4456 §6: from a client, reflect to all non-clients and all other
  clients. Scenario: the standard hierarchical design (RR1 and RR2 peer as
  non-clients, each with clients). Client routes reach RR1 and never cross
  to RR2, so RR2's clients never learn them. Every RR BDD config
  (`bgp_basic_rr`, `bgp_rr_ebgp_strip`, `bgp_ebgp_strip_v6`,
  `bgp_evpn_rr_withdraw`, `bgp_lu_rr_transit_label`,
  `bgp_vpnv4_rr_transit_label`, `bgp_evpn_srv6_rr`) makes every iBGP
  neighbor a client; `bgp_vrf_neighbor_rr_client` covers non-client
  sources only.
- Probe `probe_f15_client_route_reflected_to_non_client`: client to other
  client delivered, client to non-client `adj_out` empty.
- Fix direction: carry `from_client: bool` on `BgpRib` (stamped in
  `inbound_attr_checks`) and reflect when `ctx.reflector_client ||
  rib.from_client`. This is a source-path input, not a destination knob,
  so it is signature-neutral.
- FIXED — PR #2375, merged to `main` as `308b196a` (2026-09-08):
  `BgpRib::from_client`,
  stamped where each family's ingest decides `typ` (the shared
  `inbound_attr_checks` and the seven inlined copies; carried in the four
  shard messages that carry `typ`), and all eight reflection gates now
  read "destination is a client OR the path came from one"
  (`sr_policy::reflect_attr` gained `source_is_client`). BDD gates
  `bgp_rr_client_to_nonclient` and `_v6` (five routers: reflector, two
  clients, two non-clients) pin the whole RFC 4456 §6 matrix; on `main`
  only the client-to-non-client scenario failed, 6/7 each. Unit:
  `client_route_is_reflected_to_non_client_peers_in_every_family`
  (v4, v6, LU v4/v6, EVPN, MUP, Flowspec) and
  `ingest_stamps_from_client_on_routes_learned_from_a_client`.
  Review follow-ups folded in: the SR-Policy WITHDRAW reflector
  (`sr_policy::reflect_withdraw_to`) takes the source role too, so a
  withdrawal reaches exactly the peers the announcement reached; both
  soft-in replay paths (main and the sharded `SoftInV4`) re-stamp
  `from_client` from the peer's current role instead of copying the
  learn-time bit; and a `route-reflector-client` change on a live session
  now bounces it (`apply_route_reflector_client` returns the bounce like
  the other role knobs; FRR resets on this knob too), which relearns the
  source-side bit, resyncs what the peer is sent, and re-forms its
  update-group — this reverses the earlier "storage-only, never bounce"
  choice recorded in `config.rs`, and closes the rr-client item of #21.
  Second follow-up: the SR-Policy WITHDRAW must follow the ANNOUNCE-time
  role, not the peer's current one — a demotion writes the new role
  before the reset's cleanup withdraws the path, which would have
  suppressed the withdrawal toward the non-clients that received the
  announcement. `CandidatePath::from_client` is stamped at ingest,
  `SrPolicyDb::withdraw` returns it for the removed candidate, and
  `srpolicy_reflect_withdraw` takes it as an argument. The BgpRib-based
  families are unaffected: their withdrawals follow the per-peer
  Adj-RIB-Out, not a role. Third follow-up: that withdraw must remove
  EVERY candidate the peer holds for the NLRI (the key carries the
  originator, so a re-announcement under a changed ORIGINATOR_ID stores a
  second entry); a single removal stranded the other, and the returned
  role is now the OR over the removed candidates.

### 3. P1 CONFIRMED (probe), FIXED in #2376 — `afi-safi ipv4|ipv6 next-hop-self` / `next-hop-unchanged` are missing from `UpdateGroupSig`

- Commit `0fcce89d` added `unicast_next_hop_self` /
  `unicast_next_hop_unchanged` to `SyncCtx` (`peer.rs:1752-1757`) and made
  `route_update_ipv4` (`route.rs:12813-12825`) and `route_update_ipv6`
  (`13026-13030`, reading `peer.next_hop_self(Ip6, Unicast)`) honor them,
  but `signature_of` (`update_group.rs:396`) still stamps only the VPNv4
  pair. `route_advertise_batch` (`route.rs:5893`) memoizes the first
  member's outcome per group and `V4Batch::advertise` records it in every
  member's Adj-RIB-Out.
- Scenario: two iBGP peers with `update-source lo` (same `local_addr`, so
  one group), one with `next-hop-self`. Whichever has the lower ident is
  canonical. If it is the plain one, the `next-hop-self` peer keeps a
  next-hop it may not resolve; if it is the `next-hop-self` one, the plain
  peer's next-hop is rewritten to this router, which pulls traffic through
  a reflector that may not be in the forwarding path. Same for an IXP
  segment where several eBGP peers share one interface address and only
  some are `next-hop-unchanged`. The BDD `bgp_vrf_neighbor_next_hop`
  passes because each CE sits on its own subnet, so `local_addr` differs
  and the peers never share a group.
- Probes `probe_f1_*` (v4, both orders) and `probe_f1c_*` (v6): both
  members record the same next-hop; in the swapped order the plain member
  gets `10.0.0.9` (self).
- Fix direction: add `unicast_next_hop_self` / `unicast_next_hop_unchanged`
  to the signature for `(Ip, Unicast)` and `(Ip6, Unicast)` (family-gated
  like `vpnv4_*`), bump `SIGNATURE_VERSION`, extend
  `egress_knobs_shard_only_their_family`.
- BDD gates: `bgp_update_group_next_hop_knobs` (IPv4) and
  `bgp_update_group_next_hop_knobs_v6` (IPv6). One bridge, z1 under
  test with two iBGP neighbors (one `next-hop-self`) and two eBGP
  neighbors (one `next-hop-unchanged`), so each pair shares z1's local
  address and lands in one group; the knob placement is mirrored between
  the two families so the canonical member is the knob-bearing peer in
  IPv4 and the plain peer in IPv6. Routes are injected only after every
  session is Established, because the session-up dump builds per peer
  and would mask the memo. On `main` (308b196a) each feature fails 3 of
  8 scenarios: the second member of each pair carries the first member's
  next-hop, and `show bgp update-group` reports 2 shared groups per
  family (IPv4: "2 groups, 4 members"; IPv6: "4 groups, 8 members",
  the extra two being the default-negotiated ipv4-unicast pairs, which
  an ipv6 knob must not shard).
- FIXED — PR #2376, merged to `main` as `b8fef738` (2026-09-08):
  `UpdateGroupSig`
  gained `unicast_next_hop_self` and `unicast_next_hop_unchanged`,
  stamped only for the `(Ip, Unicast)` and `(Ip6, Unicast)` groups from
  that family's own knob, so the ipv4 knob cannot shard the ipv6 group
  or the reverse; `next-hop-self` is stamped for iBGP only, because eBGP
  always rewrites unless unchanged, so the knob is a no-op there and
  must not split eBGP groups. `SIGNATURE_VERSION` 8 → 9. Unit:
  `unicast_next_hop_knobs_shard_only_their_family` (each knob shards its
  own family's unicast group and no other; the eBGP no-op rule) and the
  two new fields in `signature_fields_each_distinguish`; route-level
  `update_group_next_hop_knob_tests` attach four Established peers on
  one local address (an iBGP pair, an eBGP pair, one knob per pair) to
  real update-groups, ingest a forwarded route and read every member's
  Adj-RIB-Out next-hop, IPv4 and IPv6 with the pair order mirrored, so
  both leak directions are pinned; both fail with the stamps disabled.
  The design doc's signature table (`bgp-update-groups.md` §3.1) now
  lists the pair. Not in scope: toggling either knob on an Established
  peer still does not regroup (#21's class, #4's helper) — the toggle
  does not re-advertise today either, so nothing regresses.

### 4. P1 CONFIRMED (probe), FIXED in #2377 — binding an out-policy or prefix-set on a live peer never regroups, so the memo applies one peer's policy to its group-mates

- `config.rs:733-749` (`config_afi_safi_policy_out`) → `683-708`
  (`apply_peer_afi_policy_ref`), `757+` (prefix-set out),
  `neighbor_group.rs:1719-1740` (group sweep) rewrite the slot name and
  register with the policy actor; the resolve path (`inst.rs:6246-6351`)
  calls `rebuild_out_policy` and a per-peer soft-out. `signature_of` is
  recomputed only at `peer.rs:2231` (Established edge) and
  `config.rs:190-207` (egress-script rebind); `config.rs:393`,
  `inst.rs:2736`, `vrf/inst.rs:3417`, `interface_neighbor.rs:339` only
  detach. `policy_out_name` is a signature field, so the peer now sits in
  a group whose `sig` no longer matches it.
- Scenario: group {A, B, C}, no policies; operator binds `policy out
  DENY` on A. A's own soft-out withdraws correctly. From the next best-path
  change on, A is canonical: its `Withdraw` outcome is memoized and B and
  C get explicit withdraws for every route that changes. With a `set
  med`/`set community` policy they get A's rewritten attributes. If A has
  the higher ident the reverse happens and A bypasses its own policy.
  Aggravator: A's soft-out calls `cache_remove_ipv4(group, prefix, 0)`
  (`route.rs:6995`) for every denied prefix, deleting B's and C's pending
  advertises inside the MRAI window. Same shape at gate-on
  (`soft_out_v4_to_group`, `route.rs:5406-5451`) and for VPNv4/VPNv6/v6
  via `route_apply_policy_out_at`/`_v6`.
- Probe `probe_a2_out_policy_bound_live_leaks_through_group_memo`: after
  binding a deny list on A, `signature_of(A) != signature_of(B)` but both
  keep the same group id, and B's `adj_out` stays empty for a route it has
  no policy against.
- Fix direction: any config handler that mutates a signature-bearing field
  on an Established peer must detach/attach (a `resign_update_groups(peer)`
  helper called from the policy/prefix-set binding, the neighbor-group
  sweep, and every knob in #21). The already-recorded `config.rs:961`
  finding is the same class; this one is the most common runtime
  operation.
- BDD gates: `bgp_update_group_live_policy_out` (IPv4) and
  `bgp_update_group_live_policy_out_v6` (IPv6). One bridge, z1 under
  test with two iBGP neighbors in one group and an eBGP originator;
  with every session Established, z1 binds a deny-one-prefix `policy
  out` toward one iBGP neighbor, the originator then announces that
  prefix, and the binding is removed again. IPv4 binds on the canonical
  (lower-index) member, IPv6 on the other one, so both leak directions
  are pinned. On `main` (b8fef738) each fails 2 of 5 scenarios: the
  group count does not change on the bind (IPv4 "2 groups, 3 members"
  instead of 3; IPv6 "4 groups, 6 members" instead of 5, the extra two
  being the default-negotiated ipv4-unicast pairs an ipv6 policy must
  not touch), and either the plain group-mate never receives the prefix
  (IPv4) or the bound neighbor receives what its own policy denies
  (IPv6). The unbind controls pass: the count is unchanged and, in
  IPv4, the re-sync delivers the previously denied prefix (the IPv6
  feature asserts it too since the fix added the v6 outbound soft-out).
- FIXED — PR #2377, merged to `main` as `1cc31738` (2026-09-08):
  `update_group::regroup_if_stale` compares, per tracked family, a fresh
  `signature_of` with the signature of the group the Established peer
  sits in and moves the peer, family by family, on a mismatch (a VPNv4
  edit never touches the IPv6 group). A family whose group has a flush
  job in flight is not moved yet — the job holds the peer's sender, so a
  withdraw sent at move time would precede its announce on the wire —
  but the peer does not keep taking part in the group either: it is
  frozen (`Peer::regroup_frozen`), skipped by every fan-out so it is
  neither the canonical member nor a recipient of the shared cache under
  its changed settings, and left out of any job built meanwhile; its
  deferred withdraws still go out at the group's `flush_done_*`, which
  then moves it and hands it back for a full outbound re-sync. That
  re-sync now covers the IPv6 family too (`route_soft_out_peer_table_v6`
  is new — the v6 family had no outbound re-sync before), which is also
  what re-sends anything a mover had queued in its old group. The two
  outbound
  binding handlers (`policy out`, `prefix-set out`) and the per-VRF
  `rebind_policy_refs` call it synchronously, right after the slot name
  changes and before the policy actor answers, so the resolve path's
  soft-out rebuilds the peer's table on its new group and its
  `cache_remove` no longer hits the former group-mates (the aggravator).
  `CommitEnd` runs `regroup_stale_peers` over every Established peer and
  then re-syncs each mover (`apply_soft_out_peer`), which also closes
  the signature-knob half of #21 and makes those knobs take effect live,
  as FRR does; the neighbor-group inheritance sweep runs the same sweep,
  and the egress-script rebind (`reassign_all_update_groups`) is now the
  same stale-signature sweep instead of an unconditional detach/attach
  of every peer. Unit: `regroup_if_stale_moves_only_the_peer_whose_
  signature_changed`, `regroup_carries_the_movers_deferred_withdraws_
  out_of_the_old_group`, `binding_an_outbound_policy_on_an_established_
  peer_regroups_it_at_once` (drives the real handlers, both directions)
  and `commit_end_sweep_regroups_and_resyncs_a_peer_whose_knob_changed`.
  Not in scope: the `bgp router-id` item of #21, which is not a
  signature field. A soft-out requested while a peer is frozen (policy
  reply, commit end) is deferred to the post-move re-sync.

### 5. P1 CONFIRMED (probe), FIXED in #2378 — `V6Batch::withdraw` clobbers the group's pending advertise when the source member is withdrawn

- `route.rs:5787-5806` (v6) has no `per_peer_suppress` guard, unlike
  `V4Batch::withdraw` (`5585-5598`). `route_advertise_batch` yields
  `Withdraw` for the source member (`5888`) and for non-LLGR members
  (`5889`); if that member's `adj_out.v6` holds the prefix (it received it
  under the previous best), the v6 withdraw calls
  `cache_remove_ipv6(group, prefix, 0)` (`update_group.rs:1250`), which
  pops the NLRI a lower-ident sibling just queued via `send_ipv6`.
- Scenario: RR with clients M (lower ident) and S in one v6 group; P is
  best via an external peer T and both hold it. S advertises a better P.
  M's Adj-RIB-Out records P via S, the group cache entry is deleted before
  the flush, the wire still says P via T. Dedup suppresses a resend until
  P's best changes again; once T's path is gone M forwards into a hole.
  LLGR-mixed groups hit the same branch.
- Probe `probe_a1_v6_source_member_withdraw_clobbers_sibling_pending_advertise`
  fails (pending entry gone, M's `adj_out` says next-hop S); the v4
  control `probe_a1_control_v4_*` passes.
- Fix direction: mirror the v4 `per_peer_suppress` computation in
  `V6Batch::withdraw`.
- BDD gates: `bgp_update_group_source_withdraw` (IPv4, the control) and
  `bgp_update_group_source_withdraw_v6`. One bridge, a reflector with
  two clients in one update-group and an eBGP originator; the eBGP path
  is reflected to both clients, then the higher-index client originates
  the prefix itself (an empty AS_PATH beats the eBGP path) so the
  reflector's best flips to it, then the eBGP path is withdrawn. Both
  pass on `main` (1cc31738) and with the fix: the clobber is real at the
  code level but masked end-to-end — a kept topology with a packet
  capture showed a later flush re-advertising the flipped path to the
  group-mate within the poll window — so they are behavioural guards,
  not fail-on-`main` gates. The deterministic gate is the unit test
  below.
- FIXED — PR #2378, merged to `main` as `b2007701` (2026-09-08):
  `V6Batch::withdraw` now computes `per_peer_suppress` from the
  `new_best` it used to ignore (the withdrawn member is the new best's
  source, or is LLGR-blocked) and skips `cache_remove_ipv6` in those
  cases while still sending the member its own withdraw; a
  `new_best == None` withdraw still clears the entry — an exact mirror of
  the v4 twin. Unit:
  `v6_source_member_withdraw_keeps_the_group_mates_pending_advertise`
  (three eBGP peers in one real group, the best flips to a member by
  router-id, the group-mate's queued entry must survive), which fails
  without the guard. Found while fixing and left out (shared with v4,
  pre-existing): both batch `advertise` implementations record the
  Adj-RIB-Out row with `AdjRibTable::add` rather than `record_out`, so a
  best-path flip to a different local id can append a phantom row; see
  the below-the-cap list.

### 6. P1 CONFIRMED (probe for the re-send; loop confirmed end-to-end), FIXED in #2379 — labeled-unicast AddPath fan-out has no Adj-RIB-Out dedup, so two mutual AddPath LU peers re-send each other forever

- `route.rs:13905-13925` (AddPath loop of `route_advertise_labeled`)
  calls `A::adj_out_record(peer, prefix, cand, true)` and discards the
  previous row, then `peer.send_update` unconditionally for every
  candidate on every event; the plain branch (`13876-13882`) was fixed
  with `same_advertised` after the 20 kHz loop of 2026-09-04. LU is
  immediate per-peer send with no MRAI cache, and
  `route_labelv4/6_update` (`7886`, `8008`) re-advertises on every
  ingest, including an identical implicit replace.
- Scenario: R1 and R2 with `afi-safi label-v4 add-path send-receive`
  toward each other, each with an upstream (or both originating P). R1
  sends its candidate, R2 ingests and re-sends its own candidate back
  (split-horizon only skips the path R1 sourced), R1 ingests and re-sends,
  bounded only by RTT.
- Probe `probe_c1_lu_addpath_resends_unchanged_candidate`: the same
  `selected` fanned twice to one AddPath LU peer produces two UPDATEs.
- Fix direction: in the AddPath branch, skip `send_update` when
  `adj_out_record` returns a previous row for the same `local_id` and
  `same_advertised(prev, cand)`.
- BDD gates: `bgp_lu_addpath_resend` (IPv4) and `bgp_lu_addpath_resend_v6`
  (IPv6). Two eBGP routers on one bridge with AddPath labeled-unicast in
  both directions, each originating the same prefix; after the exchange
  a new step samples what one router RECEIVES from the other over ten
  seconds (`show bgp summary -j`, `msg_rcvd`) and requires fewer than
  fifteen messages. On `main` (b2007701) both fail: 591,443 messages
  received in ten seconds for IPv4 and 578,893 for IPv6, a re-send loop
  at roughly 59,000 UPDATEs per second, so the "loop by mechanism" half
  of this finding is confirmed end-to-end. The step counts on the receiving
  side because the daemon never counts sent UPDATEs (below the cap); a
  first version that read the sender's `msg_sent` passed on `main` with
  "0 messages" and was a false pass.
- FIXED (branch `bgp-lu-addpath-dedup`): the AddPath loop of
  `route_advertise_labeled` now records the candidate first — under
  AddPath `adj_out_record` hands back the row previously advertised under
  that path-id — and skips the send when `same_advertised` says the
  candidate is unchanged, exactly as the best-path-only branch has done
  since the 2026-09-04 loop fix; the trailing per-id withdraw loop is
  untouched. Unit: `lu_addpath_peer_is_not_resent_an_unchanged_candidate`
  (a source peer and an AddPath labeled-unicast peer; the same route
  ingested twice yields one UPDATE, a changed one a second), which fails
  with the guard forced off. On the fix both BDD gates settle to zero
  messages received in ten seconds in each direction.
- Review follow-up (P2, same branch): the first fix recorded and
  compared the RECEIVED candidate, so a changed outbound-policy result
  (a probe bound an out-policy setting MED 77) or a changed advertised
  label on an unchanged candidate was suppressed, and labeled-unicast
  has no soft-out to repair it; the best-path-only branch had carried
  the same blindness since 2026-09-04, and the two session-up dumps
  (`route_sync_labelv4/v6`) recorded the received row while sending the
  policy result. Both branches and both dumps now record the advertised
  form (`advertised_form`: the candidate with the interned post-policy
  attr, which carries the egress next-hop, and the advertised label), so
  `same_advertised` compares sends with sends. Unit: the AddPath gate
  above gained the policy case (MED 77 bound after the first send: one
  UPDATE, the Adj-RIB-Out row holds MED 77, the next identical ingest is
  deduplicated) and `lu_plain_peer_is_sent_a_changed_outbound_policy_result`
  covers the best-path-only branch.
- Review follow-up 2 (P1, same branch; a regression of the follow-up
  above): the labeled builders return the MP_REACH next-hop beside the
  attr and clear `attr.nexthop`, so the advertised form built from the
  returned attr alone no longer saw a next-hop change (the original
  candidate comparison had, since the candidate's attr still carried the
  received next-hop). A probe re-learned a route with only its next-hop
  changed (10.0.0.3 to 10.0.0.7) toward an iBGP AddPath peer, the
  builder selected the new next-hop, and zero UPDATEs went out, so the
  peer kept forwarding to the obsolete next-hop. `advertised_form` now
  takes the next-hop and writes it back into the stored attr before
  interning, at all four sites (both event branches and both dumps).
  Unit: `lu_ibgp_peers_are_sent_a_next_hop_only_change` (an iBGP AddPath
  and an iBGP plain peer; a next-hop-only re-learn is sent to both, the
  rows hold the new next-hop, the identical route after it is
  deduplicated), which fails with the write-back removed.

### 7. P1 CONFIRMED (probe), FIXED in #2380 — EVPN AddPath members receive the best path only, and the superseded path-id is never withdrawn on a flip

- `route.rs:6704-6728` iterates `selected` for AddPath members;
  `LocalRibEvpnTable::select_best_path` (`2660-2706`) returns exactly
  one; `route_sync_evpn` (`15419`) dumps `table.selected`. On a flip
  A(id 1) → B(id 2), `route_evpn_withdraw` (`9575-9586`) re-advertises the
  survivor, `route_update_evpn` stamps `local_id` 2, nothing withdraws
  id 1, and `adj_out.add_evpn` (`6688`, keyed by `local_id`) now holds
  both rows. EVPN AddPath send is negotiable (`cap.rs:105-115`,
  `peer.rs:3385`, `zebra-bgp-afi-knobs.yang:66`).
- Scenario: RR with `afi-safi evpn add-path send` toward leaf C; MAC/IP M
  from VTEP A (best) and VTEP B. A's session dies. C receives reach(M,
  id 2, nh B) only and keeps id 1 toward the dead VTEP until M is
  withdrawn everywhere. Same class as the v6/LU AddPath bug fixed on
  2026-06-14, one family later.
- Fix direction: give the EVPN AddPath loop the v6/LU shape (read the full
  `cands` from `local_rib.evpn[rd].cands`, diff against `adj_out` ids,
  withdraw the ids that dropped out).
- Gates (branch `bgp-evpn-addpath-withdraw`). Unit, module
  `evpn_addpath_fanout_tests` (a route-reflector fixture with three iBGP
  clients, the third negotiating AddPath; the leaf's UPDATEs are parsed
  back with AddPath receive to collect the path-ids of every MP_REACH and
  MP_UNREACH): `addpath_member_receives_every_candidate_and_a_superseded_id_is_withdrawn`
  (VTEP A's MAC/IP then VTEP B's under one RD: the leaf must hold path-ids
  1 and 2; withdrawing A's path must send MP_UNREACH for path-id 1 and
  leave only 2 in the Adj-RIB-Out) and
  `session_up_dump_sends_every_candidate_to_an_addpath_member` (a leaf
  that comes up after both VTEPs advertised must be dumped both
  path-ids). On `main` (b2007701) both fail: the leaf holds `{1}`, never
  `{1, 2}`, and nothing is withdrawn. BDD, `bgp_evpn_addpath_flip` (IPv4
  Type-5) and `bgp_evpn_addpath_flip_v6` (IPv6 Type-5): two VTEPs
  originate the same Type-5 under the SAME route distinguisher toward a
  reflector that negotiates AddPath send toward a leaf; VTEP B is brought
  up after VTEP A's path is on the leaf, then VTEP A's daemon is stopped.
  On `main` both twins fail at the flip: sixty seconds after VTEP A died
  the leaf's `show bgp evpn` still selects the path via 192.168.0.1 (the
  dead VTEP wins on ORIGINATOR_ID), its received-routes still list both
  path-ids and the reflector's Adj-RIB-Out toward it still holds VTEP
  A's row. The "VTEP B's path reaches the leaf as a second candidate"
  scenario passes on `main` by accident (see the below-the-cap item on
  EVPN `nexthop_reachable`: a transient best flip at the reflector sends
  the non-best path once), so it is a behavioural guard; the unit gate is
  the deterministic one for that half. The per-neighbor
  `advertised-routes evpn` / `received-routes evpn` views are the
  observation points because `show bgp evpn` lists only the selected path
  per key.
- FIXED (branch `bgp-evpn-addpath-withdraw`): the AddPath loop of
  `route_advertise_evpn_to_peers` now has the v6-unicast shape — it reads
  the key's full candidate list from `local_rib.evpn[rd].cands`, runs
  every candidate through `evpn_advertise_one` (whose split-horizon,
  iBGP, LLGR, community and out-policy gates decide what is "newly"
  advertised), and withdraws through `evpn_withdraw_one` every path-id
  the Adj-RIB-Out held that is no longer advertised; the candidate list
  is cloned only when an AddPath audience exists. `route_sync_evpn` dumps
  every candidate to an AddPath member (the selected best to a plain
  one). The empty-selection withdraw fan-out and the EVPN soft-out were
  already path-id-aware and are untouched. On the fix both unit gates
  pass, and both BDD twins pass: after VTEP A dies the leaf drops
  path-id 1, selects VTEP B's path, and the reflector's Adj-RIB-Out
  toward it holds VTEP B's row only.

### 8. P1 CONFIRMED (probe), FIXED in #2383 — VPNv6 next-hop-self / eBGP re-advertisement sends the received label behind a self next-hop; no VPNv6 transit label exists

- `route.rs:5737` (`V6Batch::advertise`, `b.label.unwrap_or_default()`),
  `5831` (AddPath), `15275` (`route_sync_vpnv6`) put the received label
  on the wire while `route_update_ipv6` (`13031-13050`) rewrites the
  next-hop to self for eBGP and `next-hop-self`. The VPNv4 twin uses
  `vpnv4_service_label` (`12631`, `rib.local_label`) minted by
  `label_vpn_v4` under `vpn_v4_transit`; `inst.rs:4826-4846`
  (`transit_needed` / `reconcile_transit_labels`) arms VPNv4, LU4, LU6
  only. `Label::default()` is label 0.
- The book (`ch-02-21-bgp-interas-option-b.md:4`, `:158`) documents
  "MP-eBGP VPNv4/VPNv6" Option B and says the label block is requested
  for `vpnv6` too. Scenario: asbr2 learns 2001:db8:1::/64 from asbr1 with
  pe1's label, re-advertises to pe2 with nh = self and pe1's label; pe2
  pushes a label asbr2 holds no ILM for (drop), or one that collides with
  a local dynamic-block label (delivered into the wrong VRF).
- Fix direction: either add the VPNv6 transit flag + minting + swap ILM
  (`label_vpn_v6`, `vpn_v6_transit`), or reject `vpnv6` on eBGP /
  `next-hop-self` sessions and fix the book.
- Gates (branch `bgp-vpnv6-transit-label`; every gate compiles on
  `main` and fails there). Unit, `config.rs` `transit_label_tests`:
  `reconcile_mints_and_releases_vpnv6_transit_labels_on_flip` (the VPNv6
  twin of the VPNv4 flip test: a reflected VPNv6 row is unlabelled; after
  `afi-safi vpnv6 next-hop-self` the row already held must be labelled
  from the block and its swap ILM reconciled, a row received under
  transit must be labelled at receive, and removing the knob must release
  both and tear the ILMs down) and `vpnv6_transit_is_armed_per_family`
  (the VPNv6 and VPNv4 arms are independent). On `main` the first
  labelled-row assertion fails with `Some(None)`. Unit, `route.rs`
  `vpnv6_transit_label_tests` (an iBGP reflector client over an IPv6
  session, one VPNv6 row received from PE1 with PE1's label 24 and a
  transit local label set on the row, the session-up dump parsed back):
  `vpnv6_next_hop_self_peer_is_sent_our_transit_label` expects our
  address and our label 1000 and on `main` gets PE1's address and label
  24 (the `vpnv6` knob is dead: #13's other face);
  `vpnv6_rows_follow_the_vpnv6_knob_not_the_ipv6_unicast_knob` expects
  the v6-unicast knob to leave the VPNv6 row alone and on `main` sees it
  rewritten to self, with PE1's label 24 behind it (this finding's
  black-hole, reached through #13); the reflector and
  `next-hop-unchanged` cases pass on both. BDD, `bgp_vpnv6_rr_transit_label`
  (the VPNv6 twin of `bgp_vpnv4_rr_transit_label`: VPNv6 sessions over
  IPv4 with a global IPv6 on each bridge link as the VPNv6 next-hop; the
  reflector relays with no ILM, then `afi-safi vpnv6 next-hop-self`
  toward pe2 must re-advertise pe1's prefix behind the reflector's own
  address with an ILM behind the label, and removing the knob must
  release it). On `main` it fails at the flip: sixty seconds after the
  knob is set pe2 still holds pe1's next-hop (and pe1's label 16 — the
  same value the reflector's own block starts at, so a relayed label is
  indistinguishable from a minted one). Note for the fix: the VPNv6 knob
  half of #13 must be closed at the same time, since the service label
  and the next-hop rewrite have to follow one predicate.
- FIXED (branch `bgp-vpnv6-transit-label`), the "add the machinery"
  option, mirroring VPNv4 site for site: `BgpShard::vpn_v6_transit`
  armed by `reconcile_transit_labels` from the generic `transit_needed`;
  `ShardLabelPool::label_vpn_v6` / `free_vpn_v6` keyed by `(RD, Ipv6Net)`
  and minted at VPNv6 ingest under the flag (the v6 shard handler now
  takes the central allocator like the v4 one); a VPNv6 reconcile arm
  that labels or releases the rows already held and re-advertises the
  changed prefixes per prefix (there is no VPNv6 soft-out); the swap ILM
  reconciled at the VPNv6 best-path, at both NHT re-evaluation sites and
  on withdraw (label released with its ILM when the prefix is gone);
  `vpnv6_service_label` at the batch, AddPath and session-up dump sites.
  `route_update_ipv6` reads a VPNv6 row's own `(Ip6, MplsVpn)` knobs (a
  v6-unicast row keeps the unicast knobs and the route-server rule), so
  the label and the next-hop follow one predicate; `vpnv6_next_hop_self`
  / `vpnv6_next_hop_unchanged` join `UpdateGroupSig` (version 10) for
  the `(Ip6, MplsVpn)` group. That closes #13 as well. Shard tests
  `update_v6_vpn_mints_transit_local_label` /
  `update_v6_vpn_reflector_mints_no_local_label` added; every gate above
  passes on the fix. The book's Option B chapter needs no change: the
  transit ASBR's swap is label-to-label and family-agnostic (an existing
  feature records that zebra-rs PEs have no 6VPE data plane, which is a
  PE limitation, not an ASBR one).
- Review follow-up (P1, same branch): the live VPNv6 ingest
  (`route_ipv6_update`) still handed the shard no central label
  allocator, so a transit configured before the first route arrived —
  the shard's own pool empty, nothing carved yet — minted nothing at
  receive, and `vpnv6_service_label` fell back to the received label
  behind our next-hop: the original black hole, reachable whenever
  transit is on from the start. The gate missed it because it turns
  `next-hop-self` on after the routes are in the table, where the
  reconcile mints. Fixed by passing `central_label_alloc` as the v4
  ingest does, and by withholding a received MPLS VPNv6 row whose
  next-hop we rewrite while it has no transit label (`route_update_ipv6`
  returns `None`, so the fan-out withdraws it from a peer that holds it;
  `label_block_arrived` reconciles and re-advertises once a label
  exists) — SRv6 rows and originated rows are unaffected. Gates:
  `vpnv6_row_received_under_transit_is_labelled_on_the_live_path`,
  `vpnv6_next_hop_self_peer_gets_nothing_until_a_transit_label_exists`,
  `late_label_block_labels_existing_vpnv6_transit_rows`, and BDD
  `bgp_vpnv6_transit_label_at_receive` (the reflector is a transit
  toward pe2 from its initial config; pe2 must get pe1's prefix behind
  the reflector with an ILM behind the label). Adjacent, not changed
  here: `vpnv4_service_label` and the LU builders keep the
  received-label / implicit-null fallback when a rewritten next-hop has
  no local label (below the cap).
- Review follow-up 2 (three P1s, same branch). (a) The withdraw arm
  freed the transit label whenever the selection came back empty, which
  also happens when every surviving candidate's next-hop is unreachable;
  the survivors still referenced the label and the next prefix was
  handed the same one. Now the label is freed only when no candidate
  remains; with unreachable survivors only the ILM is dropped (the NHT
  re-evaluation re-installs it). The VPNv4 arm had the identical
  hazard and got the same shape. (b) `vpnv6_service_label` re-derived
  the rewrite from the knobs, but the builder keeps the remote next-hop
  when the knobs ask for self and no usable local IPv6 exists (an IPv4
  transport with no global IPv6 on the link), so our label went out
  behind the remote next-hop; the label is now read off the attributes
  actually sent, and the withhold moved to where the rewrite is
  certain. (c) The reconcile refreshed plain members only, so AddPath
  members kept advertisements carrying labels the reconcile had just
  freed; every candidate is now re-advertised to AddPath members per
  path-id as well. Gates:
  `vpnv6_withdraw_keeps_the_label_while_unreachable_survivors_remain`,
  `vpnv6_peer_without_a_self_address_is_passed_the_remote_label_and_next_hop`
  and `reconcile_refreshes_addpath_members_too`, each failing before its
  fix.
- Review follow-up 3 (two P2s, same branch). (a) A `vpnv6
  next-hop-self` / `next-hop-unchanged` change on one peer while another
  peer keeps transit enabled flips no transit flag, so the reconcile
  re-advertises nothing; VPNv6 had no soft-out, and — unlike the unicast,
  VPNv4 and EVPN knobs — no update-group signature to move the peer
  through (VPNv6 is not a tracked family; the two signature fields
  added for it are inert until it is). Now `route_soft_out_peer` walks
  VPNv6 per RD (`route_soft_out_peer_table_v6vpn`, AddPath-aware,
  `(prefix, path-id)` reconcile against `adj_out.v6vpn`, label from the
  attributes sent), and the two knob handlers queue the peer for the
  commit-end re-sync when the resolved value changes. (b) An empty
  selection — the winner's next-hop lost — passed `None` to the swap-ILM
  reconcile, which returned without deleting the entry; a
  `reconcile_vpn_swap_ilm` wrapper now tears the ILM down whenever no
  winner is left, at the VPNv4 and VPNv6 ingest sites and in both NHT
  handlers' VPN arms. Gates:
  `next_hop_self_change_on_a_second_peer_refreshes_its_vpnv6_rows` and
  `nht_loss_removes_the_vpnv6_swap_ilm`, both failing before the fix.
- Review follow-up 4 (two P2s, same branch). (a) The live AddPath VPNv6
  advertise (`V6Batch::advertise_addpath`) never recorded the row in
  `adj_out.v6vpn`, so the new soft-out had nothing to reconcile against:
  after a live AddPath advertisement, binding a deny-all outbound policy
  and running the soft-out produced no withdrawal. Every AddPath
  advertisement is now recorded under its path-id (and dropped by the
  AddPath withdraw). (b) A neighbor-group `vpnv6 next-hop-self` change
  reached its members through the inheritance sweep without queuing
  them, so with another peer keeping transit enabled a group change
  produced no refresh; the group handler and the inheritance sweep now
  queue the members whose effective value changed for the commit-end
  re-sync, as the direct handler does. Gates:
  `addpath_soft_out_withdraws_a_live_advertisement_the_policy_now_denies`
  and `group_next_hop_self_change_refreshes_the_members_vpnv6_rows`,
  each failing with its fix removed.
- Review follow-up 5 (P2, same branch): an inbound-policy denial that
  replaces the LAST candidate removes the row in the shard before the
  delta handler runs, so the ingest-side cleanup (which read the
  transit label off the survivors) found nothing and left the label
  allocated and the swap ILM installed. One helper
  (`vpn_transit_after_change`) now serves both ingest sites and both
  withdraw arms: with no candidate left it releases the label and tears
  the ILM down, otherwise it reconciles the ILM for the winner. VPNv4
  had the same leak on its ingest site. Gate:
  `last_candidate_denied_inbound_releases_the_transit_label` (the live
  ingest accepts a row, a deny-all inbound policy is bound, the same
  route arrives again; the next prefix must be handed label 1000 back),
  which failed with 1001 before the fix.
- Review follow-up 6 (P1, same branch): with the label now released on
  a denial, the delta handler still never withdrew the removed path
  from AddPath members — the plain fan-out serves plain members only —
  so a member kept forwarding on a label that was reusable for another
  prefix. The VPNv6 delta handler now has the v4 handler's shape: a new
  row is advertised to AddPath members under its path-id, and with no
  new row every removed row is withdrawn from them by its path-id
  (`route_withdraw_vpnv6_addpath`). Gate: the reviewer's probe, kept as
  `inbound_denial_withdraws_the_path_from_addpath_members_before_its_label_is_reused`.
- Review follow-up 7 (P2, same branch): the third path that changes a
  peer's effective `vpnv6 next-hop-self` — joining or leaving a
  neighbor group (`config_peer_neighbor_group`, which re-applies the
  inherited knobs) — queued no re-sync either, so with another peer
  keeping transit enabled the changed peer kept its old next-hop/label
  pair. It now compares the effective value across the inheritance and
  queues an Established peer whose value flipped, as the direct and
  group-level handlers do. Gate:
  `joining_or_leaving_a_neighbor_group_refreshes_the_peers_vpnv6_rows`
  (peer B keeps its explicit remote-as so it stays up across the
  membership change; refreshed both on joining and on leaving), which
  failed before the fix.
- Review follow-up 8 (P1, same branch): the VPNv6 soft-out's AddPath
  walk took every candidate without checking `nexthop_reachable`, so
  after an NHT loss emptied the selection (and tore the swap ILM down)
  a soft-out re-advertised the candidate with our transit label behind
  next-hop-self, directing traffic to a missing forwarding entry. The
  walk now skips unreachable candidates, so the `(prefix, path-id)`
  reconcile withdraws them. Gate:
  `addpath_soft_out_withdraws_an_unreachable_candidate`. The
  event-driven side of the same story — an NHT flip never reaching
  AddPath members at all — is #23 and stays open; until it is fixed, a
  soft-out is what brings an AddPath member's VPNv6 rows back in step.

### 9. P1 CONFIRMED, FIXED in #2405 — LLGR / PIC stale rows for VPNv6 and EVPN never expire, and any family's EoR flushes the VPNv4 stale set

- `route.rs:12581-12620` `stale_route_withdraw` walks only
  `adj_in.v4vpn` and is the crate's sole stale sweeper; `12574-12579`
  `eor_stale_expire` removes the per-AFI timer for the given family and
  then calls that AFI-blind sweep; `peer.rs:2085-2087`, `2107-2109`
  (`StaleExpire(_afi_safi)`) do the same. `route_clean` retains VPNv6
  rows stale (`11975-12100`) and EVPN rows stale (`12130-12220`) and arms
  `(Ip6, MplsVpn)` / `(L2vpn, Evpn)` timers. Every EoR variant
  (`11590-11695`) reaches `eor_stale_expire`. `evpn_advertise_one`
  (`6670-6681`) returns `false` on the LLGR gate and
  `route_advertise_evpn_to_peers` ignores it, so no withdraw reaches
  non-LLGR EVPN peers at the stale flip either.
- Scenario A: a PE with LLGR or `pic-retention` for vpnv6/evpn loses its
  session permanently while the IGP still resolves its loopback. Its VPNv6
  rows and EVPN Type-2/Type-5 rows stay in the Loc-RIB, VRF FIB and kernel
  FDB and stay advertised with LLGR_STALE for the daemon's life; EVPN has
  no NHT gate, so MAC-to-dead-VTEP forwarding never recovers.
  Scenario B: graceful restart of a VPNv4 PE. Its first EoR (typically
  ipv4-unicast, sent before VPNv4 is fully re-advertised) sweeps every
  not-yet-refreshed VPNv4 stale row, the transient L3VPN blackhole GR
  exists to prevent.
- Probe sketch: twin of `vpnv4_eor_flushes_stale_routes_and_cancels_timer`
  (`route.rs:26015`) with `add_v6vpn` and `MpUnreachAttr::Vpnv6Eor`,
  assert the v6vpn stale count is 0; second variant with a VPNv4 stale row
  and `Ipv4Eor`, assert the count is still 1.
- Fix direction: make the sweep per-family (`stale_route_withdraw(peer,
  afi_safi)`) covering v4vpn, v6vpn, evpn (and any other family
  `route_clean` retains), and pass the EoR's family through.
- Gates (branch `bgp-stale-sweep-per-family`; every gate compiles on
  `main` and fails there). Unit, `stale_sweep_per_family_tests`: the
  probe sketch above as `vpnv6_eor_flushes_stale_routes_and_cancels_timer`
  and `evpn_eor_flushes_stale_routes_and_cancels_timer` (a stale VPNv6 /
  EVPN row survives its own family's EoR on `main`),
  `ipv4_unicast_eor_leaves_the_vpnv4_stale_set_alone` (scenario B: on
  `main` the ipv4-unicast EoR empties the VPNv4 stale set and the VPNv4
  timer is the only survivor of a family it never touched) and
  `stale_timer_expiry_sweeps_only_its_family` (the VPNv6 backstop timer
  expiring sweeps VPNv4 and leaves VPNv6 on `main`). The EVPN half of
  the flip, in `evpn_addpath_fanout_tests`:
  `evpn_stale_flip_withdraws_from_a_non_llgr_plain_member` (a plain
  member without LLGR holds a row; the row turning stale must withdraw
  it; on `main` nothing is sent and the Adj-RIB-Out keeps it). BDD,
  `bgp_vpnv6_llgr_stale_expiry` and `bgp_evpn_llgr_stale_expiry`: two
  routers with `long-lived-graceful-restart` (10-second stale time) for
  vpnv6 / evpn, z1 originates one route, z1's daemon is stopped; z2
  retains the row stale (asserted three seconds after the stop) and must
  sweep it once the stale time elapses. On `main` both twins fail: sixty
  seconds after the stop the row is still there.
- FIXED on `bgp-stale-sweep-per-family`: the EoR and timer-expiry
  callers pass their AFI/SAFI into the sweep. VPNv4, VPNv6 and EVPN
  stale paths use their normal withdrawal handlers, including import,
  forwarding and downstream cleanup. Other families are untouched.
  The plain EVPN fan-out withdraws a previously advertised row when
  the advertisement gate rejects it, clearing its pending cache too.
  VPNv4/v6 support LLGR or PIC retention; EVPN currently retains only
  under LLGR.
- Validation: all five unit gates pass with the fix. Both BDD twins
  pass all four scenarios (VPNv6: 26 steps; EVPN: 24 steps), including
  retention three seconds after the stop and subsequent expiry. The
  non-BDD workspace tests, strict workspace Clippy, formatting and
  diff checks pass.

### 10. P2 CONFIRMED (probe), FIXED in #2423 — MED comparison is order-dependent, and an unchanged re-advertisement rotates the winner

- `route.rs:2182-2190` scans candidates linearly with pairwise
  `is_better`; MED is compared only within one neighboring AS
  (`2405-2412`), which is non-transitive. `LocalRibTable::update`
  (`2108-2148`) `extract_if`s the replaced row and pushes the new one at
  the tail, and the shard ingest (`shard/dispatch.rs:473`) has no
  unchanged-attr short-circuit, so every re-advertisement reorders the
  candidates.
- Probe `probe_f3_med_winner_depends_on_candidate_order`: with
  A{AS 65001, MED 10}, B{AS 65002}, C{AS 65001, MED 5}, order [A,B,C]
  picks C and [A,C,B] picks B; feeding the three unchanged routes again in
  turn cycles the winner 2, 1, 3, 2, 1, 3. Each flip is a new UPDATE to
  every peer and a FIB change with nothing having changed.
- Fix direction: deterministic MED (group candidates by neighboring AS,
  pick the per-AS MED winner, then compare winners), or at least keep the
  candidate order stable on replace.
- The same linear scan over the same `is_better` picks the winner in the
  EVPN, MUP, Flowspec and BGP-LS tables too.
- Gates (branch `bgp-med-order-independent`; each compiles on `main` and
  fails there, except the control). Unit, route.rs `med_order_tests`, on
  the probe's A / B / C: `med_winner_is_independent_of_candidate_order`
  (all six arrival orders must select B; on `main` they select C, B, C,
  A, B, A), `unchanged_readvertisement_does_not_rotate_the_winner` (on
  `main` re-feeding A, B, C unchanged cycles the winner A, B, C),
  `evpn_med_winner_is_independent_of_candidate_order` (the EVPN table),
  `winner_reason_is_the_deciding_comparison` (`show bgp`'s "Reason:"
  must be why the winner beat the runner-up at the deciding stage — the
  linear pass recorded its last comparison's reason even when the winner
  took no part in it); control
  `single_neighbor_as_is_order_independent_already`. BDD
  `bgp_med_order_independent` and `_v6`: three scripted speakers send
  one prefix as A (AS 65081, MED 10), B (AS 65082) and C (AS 65081, MED
  5), each tagged by community, arriving in the order A, B, C; z2 shows
  z1's choice. On `main` both twins fail both gates: z2 holds C's path,
  and after h1 re-announces A unchanged it holds A's.
- FIXED (branch `bgp-med-order-independent`): deterministic MED in one
  helper, `LocalRibTable::best_candidate`, shared by all five tables
  (unicast / labeled-unicast / VPN, EVPN, MUP, Flowspec, BGP-LS). It
  picks the best within each neighboring AS with the existing ladder — a
  total order there, MED included — and then compares those group
  winners, between which MED never applies, so that is a total order
  too: the winner no longer depends on candidate order, and a replaced
  row moving to the tail changes nothing. This is FRR's
  `bgp deterministic-med` (on by default) and RFC 4271 §9.1.2.2's
  elimination order; there is no knob to turn it off. `best_reason` is
  now the reason the winner beat the runner-up at the deciding stage
  (group winners when there are several, else the one group). Multipath
  is untouched (it already sorts its members). On the fix the four gates
  and the control pass; collapsing every candidate into one group (the
  old linear pass) fails all four gates. Both BDD twins pass, and 20
  selection-sensitive features stay green: `bgp_route_map_match`,
  `bgp_multipath`, `bgp_unnumbered_multipath`, the basic RR / iBGP /
  eBGP features, `bgp_addpath_ipv4` / `_ipv6`, `bgp_evpn_single_active`,
  `bgp_evpn_es`, `bgp_vrf_dual_home`, `bgp_mup_e2e`, `bgp_ls_te_metric`,
  `bgp_table_map`, `bgp_v6_route_map`, `bgp_ebgp_local_pref_ignore`,
  `bgp_fast_external_failover`, `bgp_evpn_srv6_type5`, `l3vpn_bgp_v4`
  and `bgp_multipath_advertise_winner`.
- Added with the fix, on the same branch: the two MED knobs FRR and Cisco
  IOS have — `router bgp bestpath always-compare-med` (MED compared
  between any two paths; all candidates then form one group) and
  `router bgp bestpath med missing-as-worst` (a missing MED reads as
  `u32::MAX`, not 0), in zebra-bgp-bestpath.yang. Selection reads them
  through one `MedPolicy` snapshot per run, applied to the ladder's MED
  step, the deterministic-MED grouping and multipath eligibility alike;
  the values are process-wide so the RIB-shard workers and the per-VRF
  instances see them. A change re-runs best-path selection for every
  learned route of the default instance
  (`Bgp::bestpath_recompute_all`: each tracked next-hop's dependents go
  through the NHT re-eval path under the next-hop's current
  reachability, batched per shard at N>1; VPN / EVPN rows under the
  next-hop their new winner uses); a per-VRF instance applies a change
  at each prefix's next best-path run. Unit `med_knob_tests` drive the
  comparator through explicit policies (the process-wide copy is never
  touched by tests). BDD `bgp_med_knobs` and `_v6` set and delete both
  knobs at runtime and watch the downstream neighbor switch paths each
  way; with the recompute disabled every knob-change scenario fails.
  Book chapter `ch-02-44-bgp-bestpath-med.md`. On the final binary (fix
  plus knobs) both knob twins, both #10 twins and 16 of the
  selection-sensitive features above pass again.
- Review round 1 on the knobs (P2): the recompute visited only
  next-hop-tracked prefixes, so a knob change left FlowSpec and EVPN
  Type-2 winners — and their advertisements — as they were until another
  route event. The reviewer's retained probes
  (`bgp/tests/med_config_review.rs`, `#[ignore]`: they flip the process-wide
  policy through the config handlers, so they run alone with
  `-- --ignored --test-threads=1`) failed on the branch. Fixed:
  `bestpath_recompute_untracked` walks EVPN (every route type, so the NHT
  replay now leaves EVPN to it), MUP, Flowspec (IPv4 and IPv6) and
  BGP-LS directly and propagates each changed winner through the
  family's own post-selection code (EVPN export + advertise; MUP
  re-track + VRF dispatch + advertise; Flowspec propagate; BGP-LS
  re-select only). Both passes now propagate only prefixes whose winner
  the new rule moves (`LocalRibTable::winner_would_change` / the
  family-agnostic `winner_changes`, conservative: multipath tables always
  replay, the next-hop gate is ignored), so a knob toggle no longer
  re-sends the whole table; at N>1 v4-unicast deps still go to the
  shards unfiltered, since the main copy's reachability may lag the
  pool. Both probes pass; removing the direct walk fails both. The
  reviewer's third probe (`review_probe_med_recomputes_ecmp_when_winner_stays_the_same`:
  a knob change must shrink and regrow an ECMP set whose winner does not
  move) passes through the multipath rule of the filter. Unit
  `winner_would_change_reports_only_real_moves` pins the filter. BDD
  green on the fixed binary: both knob twins, both #10 twins,
  `bgp_peer_down_cleanup` (FlowSpec), `bgp_evpn_es`,
  `bgp_evpn_single_active`, `bgp_evpn_srv6_type5`, `bgp_vrf_evpn_type5`,
  `bgp_mup_e2e`, `bgp_multipath`, `l3vpn_bgp_v4`, `bgp_basic_ebgp`.

### 11. P2 CONFIRMED (probe), worse than recorded, FIXED in #2415 — ORIGINATOR_ID / CLUSTER_LIST from an eBGP peer decide ties and are relayed into the AS

- `route.rs:2555` `bgp_identifier` prefers `originator_id` with no `typ`
  gate; `4185-4193` only drops when the value is our own router-id; the
  egress stamping (`12897-12915`) is gated on `rib.typ == IBGP`, so an
  eBGP-learned route carries the injected attributes to every iBGP peer.
  RFC 7606 §7.9 (ORIGINATOR_ID) / §7.10 (CLUSTER_LIST) say discard on
  eBGP ("attribute discard"), well-formed or not.
- Scenarios: ORIGINATOR_ID 0.0.0.0 wins every (f) tie (probe
  `probe_b4_ebgp_originator_id_wins_tie`); ORIGINATOR_ID = the router-id
  of our internal router R, or CLUSTER_LIST containing it, makes R drop
  the prefix at its own inbound check, a targeted suppression from
  outside. PLAUSIBLE adjunct, now CONFIRMED by a unit gate: an OPEN with
  BGP Identifier 0.0.0.0 is accepted (`peer.rs:2478-2483`, `2549`;
  RFC 6286 §2.2 says NOTIFY Bad BGP Identifier) and then wins all (f)
  ties.
- Worse than recorded: the eBGP border drops the route too when the
  foreign attribute names its own router-id (the same inbound check, run
  on the border itself), and a malformed ORIGINATOR_ID / CLUSTER_LIST
  from any peer is a parse error that closes the session. The close is
  silent — no NOTIFICATION, `Last reset ... due to TCP connection
  failed` — because the reader NOTIFYs only for an unrecognized
  well-known attribute. RFC 7606 §7.9 / §7.10 make the eBGP case an
  attribute discard and the iBGP case (ORIGINATOR_ID length ≠ 4,
  CLUSTER_LIST length not a non-zero multiple of 4) treat-as-withdraw.
  The parser also accepted two malformed shapes as well-formed: a
  5-octet ORIGINATOR_ID (trailing octet ignored) and an empty
  CLUSTER_LIST.
- Fix direction: same site as #1 — `parse_bgp_update_attribute` now
  keys on `ParseOption::peer_type` (#2372), so the eBGP skip only needs
  two more attribute types; add both to `attr_malformation_is_withdraw`
  for the internal side and make the two parsers reject the shapes
  above; in `fsm_bgp_open`, refuse a zero identifier before collision
  resolution.
- Gates (branch `bgp-ebgp-rr-attr-discard`; every gate compiles on
  `main` and fails there, except the two controls). Unit, `update.rs`:
  `rr_attrs_from_ebgp_peer_are_discarded` (on `main` both attributes
  survive), `malformed_rr_attrs_from_ebgp_peer_are_discarded_not_fatal`
  (3-octet ORIGINATOR_ID, 5-octet CLUSTER_LIST: parse error on `main`),
  `malformed_rr_attrs_from_ibgp_peer_are_treat_as_withdraw` (3- and
  5-octet ORIGINATOR_ID, 5-octet and empty CLUSTER_LIST: a parse error or
  a silent accept on `main`), control `rr_attrs_from_ibgp_peer_are_kept`.
  Unit, `peer.rs` `bad_bgp_identifier_tests`:
  `open_with_zero_bgp_identifier_is_refused` (on `main` the session goes
  to OpenConfirm), `zero_bgp_identifier_on_collision_conn_closes_only_that_conn`
  (on `main` the zero ID is fed into §6.8 resolution and the parked conn
  is closed with Cease/7), control
  `open_with_nonzero_bgp_identifier_proceeds`. BDD,
  `bgp_ebgp_rr_attr_discard` and `bgp_ebgp_rr_attr_discard_v6`, driven by
  a new generic scripted speaker (`tests/scripts/bgp_attr_inject_send.py`,
  raw attribute TLVs per prefix): h1 (eBGP) → z1 (DUT) → z2 (iBGP, not a
  reflector). On `main` both twins fail three scenarios while the control
  prefix reaches both routers: the routes whose ORIGINATOR_ID /
  CLUSTER_LIST name z1 never enter z1's table; the ones naming z2 are
  relayed with the attributes (`show bgp <prefix>` on z1 prints
  `Originator: 192.168.44.3` / `Cluster list: 192.0.2.99 192.168.44.3`)
  and z2 drops them; the malformed pair on the trigger closes h1's
  session and takes every route h1 announced with it.
- Adjacent, not changed here: RFC 6286 §2.2 also makes an OPEN from an
  internal peer carrying our own BGP Identifier a Bad BGP Identifier;
  `fsm_bgp_open` returns `Idle` for a hold time of 1 or 2 without the
  Unacceptable Hold Time NOTIFICATION; and every UPDATE parse error other
  than an unrecognized well-known attribute still closes the session
  without a NOTIFICATION.
- FIXED (branch `bgp-ebgp-rr-attr-discard`): the eBGP pre-parse skip in
  `parse_bgp_update_attribute` now covers `OriginatorId` and
  `ClusterList` beside `LocalPref`, so from an external neighbor both are
  dropped before their value is parsed — well-formed or not — and the
  rest of the UPDATE stands. Both types join
  `attr_malformation_is_withdraw` for the internal side; `OriginatorId`
  has its own parser that requires exactly four octets (the `NomBE`
  derive accepted trailing ones) and `ClusterList` rejects an empty
  list. `fsm_bgp_open` refuses a zero identifier right after decoding it,
  before collision resolution: NOTIFICATION OPEN Message Error / Bad BGP
  Identifier, a primary conn to `Idle`, a parked collision conn closed
  alone. (No BDD topology runs without a router-id — every BGP config
  sets one — so none relied on zebra-rs's own 0.0.0.0 OPEN, which it
  already warns about when sending.) The same pass corrects RFC section
  citations in the parser and the #1 features: LOCAL_PREF is RFC 7606
  §7.5 (not §7.6), AS_PATH §7.2, AGGREGATOR §7.7, and the AS4_PATH /
  AS4_AGGREGATOR attribute discard is RFC 6793 §6. On the fix all seven
  unit gates pass, each parser change mutation-checked (dropping the
  eBGP skip, the withdraw listing, the exact ORIGINATOR_ID length or the
  empty CLUSTER_LIST check each fails a gate). Both BDD twins pass 6/6:
  z1 accepts the routes naming its own router-id, z2 receives the ones
  naming its router-id, z1's rows carry neither attribute, and the
  malformed pair is accepted with the session up. `bgp_ebgp_local_pref_ignore`
  (+`_v6`), `rr`, `bgp_rr_client_to_nonclient` (+`_v6`), `ibgp`, `ebgp`,
  `bgp_evpn_srv6_rr`, `bgp_vpnv4_rr_transit_label`,
  `bgp_unknown_attr_transitive` and `bgp_ls_te_metric` stay green.

### 12. P2 CONFIRMED (probe), worse than recorded, FIXED in #2417 — `enforce-first-as` with `local-as` (without `no-prepend`) drops every route from the neighbor

- `route.rs:11328-11336` (`route_from_peer`) prepends the substitute AS
  before the per-family dispatch; `4182` then runs
  `aspath_enforce_first_as_violation` (`131`) against `peer.remote_as`
  and sees `[substitute, remote_as, ...]`. `aspath_own_as_loop` budgets
  the prepend; the first-AS check does not. FRR checks first-AS before the
  prepend.
- Probe `probe_b2_enforce_first_as_with_local_as_prepend`: path after
  ingress prepend `64999 65001 65009`, violation reported. Adj-RIB-In
  fills, Loc-RIB stays empty, nothing logs.
- Fix direction: run the first-AS check on the pre-prepend path (or accept
  `substitute` as the first AS when `change_local_as()` is active).
- Worse than recorded: the check ran in ten places — the shared
  `inbound_attr_checks` (IPv4 / VPNv4) and eight per-family ingest
  functions (IPv6 / VPNv6, labeled v4 and v6, EVPN, MUP, Flowspec,
  SR-Policy, BGP-LS) — all after the prepend, so every family broke.
  And a failing route was dropped, not treat-as-withdraw as RFC 7606 §7.2
  asks ("SHOULD also handle routes that violate this check using
  'treat-as-withdraw'"; FRR returns `BGP_ATTR_PARSE_WITHDRAW`): the
  failing UPDATE replaces the neighbor's earlier path for the prefix, and
  that path stayed installed. Per-VRF neighbors are not exposed: they
  have no `local-as` knob, and neighbor-groups do not carry one.
- Gates (branch `bgp-enforce-first-as-local-as`; each compiles on `main`
  and fails there, except the two controls). Unit, route.rs
  `enforce_first_as_local_as_tests`, all through `route_from_peer`:
  `local_as_ingress_prepend_does_not_trip_enforce_first_as_v4` / `_v6`
  (on `main` the Loc-RIB stays empty; fixed, the row keeps the prepend
  `64999 65001 65009`), `first_as_violation_withdraws_the_previous_path_v4`
  / `_v6` (on `main` the superseded path stays), controls
  `enforce_first_as_still_refuses_a_foreign_first_as_under_local_as` and
  `no_prepend_local_as_accepts_a_correct_first_as`. BDD
  `bgp_enforce_first_as_local_as` and `_v6`: z1 (DUT) runs
  enforce-first-as toward z2 (with `local-as 64999`) and toward h3, a
  scripted speaker (`bgp_attr_inject_send.py`, now able to send a chosen
  AS_PATH per prefix). On `main` both twins fail two scenarios: z2's
  route never enters z1's table, and when h3 re-announces its prefix
  with a foreign first AS (plus a control prefix in the same write) z1
  keeps the path it replaced. The first version of that scenario had a
  zebra-rs z3 bind a foreign-AS prepend policy live; it passed on `main`
  because the live policy change withdraws the prefix before
  re-announcing it — hence the scripted speaker.
- FIXED (branch `bgp-enforce-first-as-local-as`): `route_from_peer` runs
  the check once per UPDATE on the AS_PATH as received, before the
  `local-as` ingress prepend, and a violation joins the existing
  `treat_as_withdraw` flag, so every family's reachable NLRI in the
  UPDATE are withdrawn from the neighbor (logged at warn, naming the
  neighbor's AS). The ten downstream checks are gone: they would see the
  prepended path, and so would `route_clean`'s stale replays of
  Adj-RIB-In rows, which are stored post-prepend. Only RTC and MUP have
  no withdraw arm in `withdraw_mp_reach`, so a failing UPDATE for them is
  dropped as before. On the fix the six unit gates pass; moving the check
  back after the prepend fails the two `local_as_*` gates, and not
  routing the violation to treat-as-withdraw fails the two withdraw
  gates and the refusal control. Both BDD twins pass 5/5;
  `bgp_enforce_first_as`, `bgp_vrf_neighbor_enforce_first_as`,
  `bgp_local_as`, `bgp_ls_te_metric`, `bgp_ebgp_rr_attr_discard` (+`_v6`,
  the speaker's default AS_PATH unchanged), the VPNv6 / EVPN LLGR
  stale-expiry features (`route_clean` replays), `ebgp` and `ibgp` stay
  green.

### 13. P2 CONFIRMED, FIXED in #2383 (with #8) — `afi-safi ipv6 next-hop-self|next-hop-unchanged` silently govern VPNv6 rows

- `route.rs:13026` and `13030` evaluate the `(Ip6, Unicast)` knobs for
  every row, including `Some(VpnNexthop::V6)` rows (the VPNv6 shape is only
  chosen at `13045`). VPNv4 reads `(Ip, MplsVpn)`. The recorded finding
  says the vpnv6 knob is ignored; the actual behavior is that the wrong
  family's knob applies.
- Scenario: RR with `afi-safi ipv6 next-hop-self` (routine for
  eBGP-learned v6 unicast) that also carries `vpnv6` to the same iBGP
  neighbor: every reflected VPNv6 row is rewritten to nh = self with the
  originating PE's label (#8), blackholing all VPNv6 through that neighbor.
  `next-hop-unchanged` on an eBGP peer likewise keeps foreign next-hops on
  VPNv6. Neither knob is in the VPNv6 signature, so it is also a memo leak
  between group-mates.
- Fix direction: gate the two reads on `rib.nexthop.is_none()` and read
  `(Ip6, MplsVpn)` for VPN rows; add both to the VPNv6 signature.
- FIXED (branch `bgp-vpnv6-transit-label`, with #8): exactly that —
  `route_update_ipv6` picks the knob family from `rib.nexthop` (VPNv6
  rows read `(Ip6, MplsVpn)`, unicast rows `(Ip6, Unicast)` plus the
  route-server rule), and `vpnv6_next_hop_self` /
  `vpnv6_next_hop_unchanged` are stamped into the `(Ip6, MplsVpn)`
  signature (version 10). Gates: `vpnv6_rows_follow_the_vpnv6_knob_not_the_ipv6_unicast_knob`
  and `vpnv6_next_hop_self_peer_is_sent_our_transit_label` in
  `vpnv6_transit_label_tests`, plus the `signature_fields_each_distinguish`
  rows.

### 14. P2 CONFIRMED (probe), FIXED in #2420 — with `maximum-paths > 1` the plain fan-out advertises a multipath member, not the winner

- `select_best_path` pushes the winner first (`route.rs:2211`) and the
  ECMP members after it (`2266`); every plain fan-out takes
  `selected.last()` as "best": `route_advertise_batch` (`5870`), the
  parallel memo (`4434`), `fan_advertise_to_groups` (`5247`),
  `fan_advertise_to_pets` (`5214`), LU (`13794`), EVPN (`6711`), MUP
  (`10072`), Flowspec (`11067`). FIB and VRF export use `.first()`
  (`1002`, `4604`, `7584`). `multipath_resync` (`inst.rs:6563-6612`)
  re-selects without advertising, so a runtime `maximum-paths` change can
  leave a dropped leg on the wire.
- Probe `probe_c7_plain_fanout_advertises_multipath_member_not_winner`:
  `selected = [(1, best), (2, multipath)]`, the peer's Adj-RIB-Out row is
  ident 2 with `best_path = false`. A member-set change without a winner
  change therefore re-advertises a different path, and `show bgp` and the
  wire disagree. `bgp_multipath.feature` asserts the FIB only.
- Fix direction: use `selected.first()` (the `.last()` predates the
  multipath extension, when `selected` was a change history).
- Only the unicast, labeled-unicast and VPN tables build a multi-path
  selection (winner first); EVPN, MUP, Flowspec and BGP-LS select one
  path, so `.last()` there only read the same entry a second way. The
  `multipath_resync` half needs no change of its own: the winner does not
  depend on `maximum-paths`, so once the fan-out sends the winner a
  runtime change has nothing to re-advertise to plain neighbors.
- Gates (branch `bgp-fanout-advertises-winner`; each compiles on `main`
  and fails there, except the control). Unit, route.rs
  `fanout_winner_tests`, through `route_from_peer` with `maximum-paths 2`
  and two tying eBGP paths tagged by community:
  `plain_fanout_advertises_the_winner_not_a_multipath_member_v4` / `_v6`
  (the observer's update-group queued the member's attribute on `main`),
  `precomputed_fanout_advertises_the_winner_not_a_multipath_member_v4`
  (an out-policy bound on the observer routes the ingest through
  `precompute_ipv4_advertise_outcomes`, which picked its own "best"),
  `plain_fanout_advertises_the_winner_not_a_multipath_member_v4lu` (the
  labeled-unicast fan-out), control `single_path_fanout_advertises_the_winner`.
  The unicast gates read the group's queued attribute, not the
  observer's Adj-RIB-Out: the batch advertise records rows with
  `AdjRibTable::add`, so a best-path flip can leave the superseded row
  beside the new one (the below-the-cap item "Found while fixing #5"),
  which makes the Adj-RIB-Out unable to say what was sent. BDD
  `bgp_multipath_advertise_winner` and `_v6`: h1 and h2 (scripted, same
  AS, different next-hops) announce one prefix tagged 65071:2 and
  65071:3; z1 installs both under `maximum-paths 2` with h1 best (lower
  BGP Identifier). On `main` both twins fail: z2 holds 65071:3.
- FIXED (branch `bgp-fanout-advertises-winner`): every reader of a
  selection result takes the first entry — `route_advertise_batch`, the
  parallel precompute, `fan_advertise_to_groups` / `fan_advertise_to_pets`
  (the env-gated gate-on engines), `route_advertise_labeled`, and, for
  consistency, the single-path EVPN / MUP / Flowspec fan-outs, the EVPN
  export and the two EVPN Type-5 NHT re-imports in `inst.rs`. On the fix
  the five unit gates pass; reverting the batch fan-out fails the v4 /
  v6 gates, reverting the precompute fails its gate, reverting the
  labeled-unicast fan-out fails the v4lu gate. Both BDD twins pass;
  `bgp_multipath`, `bgp_unnumbered_multipath`, `bgp_lu_rr_transit_label`,
  `bgp_lu_addpath_resend`, `bgp_update_group_source_withdraw` (+`_v6`),
  `bgp_update_group_live_policy_out`, `bgp_evpn_srv6_type5`,
  `bgp_vrf_evpn_type5`, `l3vpn_bgp_v4` / `_v6`, `bgp_mup_e2e` and the
  basic eBGP / route-reflector features stay green.

### 15. P2 CONFIRMED (probe), worse than recorded, FIXED in #2413 — advertise-cache forward/reverse desync leaves a phantom route that is never withdrawn

- `update_group.rs:694-712` (`send_ipv4`) / `1228-1244` (`send_ipv6`)
  still insert the NLRI into the new attr bucket without evicting the old
  one; `721-731` (`cache_remove_ipv4`) purges only the reverse-mapped
  bucket. New consequence: after A1 → A2 → withdraw inside one MRAI, the
  flush re-announces P under A1 while `adj_out` no longer holds P, and
  every later Loc-RIB withdraw is skipped by the `adj_out.contains_key`
  gate (`route.rs:5599`, `5806`); the deferred-withdraw replay has the
  same gate. The phantom lives until P is re-advertised.
- Probe `probe_a4_pending_cache_keeps_nlri_in_superseded_bucket`: after
  the withdraw the reverse map is empty but one bucket still holds the
  NLRI.
- Fix direction: in `send_*`, evict the NLRI from the bucket the reverse
  map points at when the attr differs.
- Gates (branch `bgp-advert-cache-desync`; every gate compiles on `main`
  and fails there). Unit, `update_group.rs`:
  `advert_cache_desync_ipv4_attr_change_moves_the_nlri_out_of_its_old_bucket`
  and `advert_cache_desync_ipv4_withdraw_after_an_attr_change_leaves_nothing_to_flush`
  with IPv6 twins (on `main` the NLRI sits in both buckets, and after the
  withdraw the flush job still carries it). The same class exists in the
  per-peer VPNv4 / VPNv6 caches (`Peer::send_vpnv4` / `send_vpnv6`), with
  a second defect there: the bucket is a `HashSet` keyed on the
  label-free VPN identity, so re-sending under the same attribute with a
  new label keeps the old label queued. Unit, `advert_cache_desync_vpn_tests`:
  the attr-change, withdraw-after-change and same-attr-new-label cases for
  VPNv4 and VPNv6. EVPN (`send_evpn`) already evicts on identity. BDD,
  `bgp_update_group_cache_desync` and `bgp_update_group_cache_desync_v6`,
  driven by a new scripted speaker (`tests/scripts/bgp_attr_churn_send.py`):
  once a warm-up prefix has reached z2, the speaker sends in one write an
  announce of P (ORIGIN IGP), a re-announce (ORIGIN INCOMPLETE), a
  withdraw of P and a control prefix Q, all inside the DUT's five-second
  advertisement interval. On `main` both twins fail: when Q reaches z2
  (the same flush), P arrives with it under ORIGIN IGP and stays. Without
  the warm-up the feature passed vacuously: a next-hop the DUT has never
  tracked starts out unreachable, so the first burst resolved to an empty
  selection and never reached the cache (a tcpdump of a second burst in
  the kept topology showed the withdraw of P and, five seconds later, one
  UPDATE carrying Q and P).
- FIXED (branch `bgp-advert-cache-desync`), the `send_evpn` rule applied
  to the other four caches: `send_ipv4` / `send_ipv6` evict the NLRI from
  the bucket the reverse map names when the attribute changed (dropping
  that bucket if it empties) before queuing it under the new one, so an
  NLRI lives in exactly one bucket and `cache_remove_*` purges its only
  copy. `Peer::send_vpnv4` / `send_vpnv6` evict the queued copy on its
  label-free identity unconditionally — from the old bucket on an
  attribute change and from the same bucket otherwise — so a re-send
  that changed only the label replaces the queued label. On the fix all
  ten unit gates pass and both BDD twins leave z2 with the control prefix
  only.

### 16. P2 CONFIRMED, FIXED in #2425 — the IPv6-unicast AddPath event path bypasses outbound policy

- `route.rs:13253-13290`: `route_update_ipv6` → intern → `send_ipv6`,
  with no `route_apply_policy_out_v6`. Plain members go through
  `compute_advertise_outcome_v6` (`5666`), the session-up dump applies
  it (`15108`), and `V6Batch::advertise_addpath` (`5804`, which does
  apply it) is reachable only for VPNv6 (`13352`). AddPath-send peers are
  not in `established_plain_idents`, so this loop is their only event
  path.
- Scenario: `afi-safi ipv6 add-path send` plus a `policy out` denying a
  prefix: filtered at session-up, leaked on the first churn; `set
  community`/`set med` absent on every event-driven AddPath UPDATE.
- Fix direction: call `route_apply_policy_out_v6` in the loop, as the LU
  generic (`13878`) does.
- Gates (branch `bgp-v6-addpath-policy-out`; each compiles on `main` and
  fails there, except the control). Unit, route.rs
  `v6_addpath_policy_out_tests`, through `route_from_peer`:
  `addpath_v6_event_path_applies_a_deny_out_policy` (an AddPath-send
  neighbor with a deny-all IPv6 out-policy: on `main` the prefix is
  recorded as sent and queued), `addpath_v6_event_path_applies_out_policy_rewrites`
  (a permit entry setting MED 50: on `main` the queued attribute has no
  MED), `addpath_v6_path_the_policy_starts_denying_is_withdrawn` (sent,
  then replaced by a path the policy denies: on `main` the replacement is
  sent too); control `plain_v6_neighbor_with_a_deny_out_policy_is_filtered`.
  BDD `bgp_addpath_policy_out_v6`: z1 sends IPv6 unicast to z2 with
  AddPath through an out-policy that denies one prefix and sets MED 50
  on the rest; z1 and z2 establish before the scripted h1 announces
  both prefixes, so they travel the route-change path. On `main` it
  fails: z2 holds the denied prefix and neither carries MED 50 (checked
  by hand on the kept topology). Its IPv4 twin `bgp_addpath_policy_out`
  is the control and passes on `main`.
- FIXED (branch `bgp-v6-addpath-policy-out`): the AddPath loop in
  `route_advertise_to_peers_v6` runs each candidate through
  `route_apply_policy_out_v6` after `route_update_ipv6`, as the VPNv6 and
  labeled-unicast AddPath paths do. A denied candidate stays out of the
  loop's `newly` set, so the existing Adj-RIB-Out diff withdraws a
  path-id sent before — the v6-unicast half of #17's withdraw class
  needs nothing more. The Adj-RIB-Out records the post-policy attribute,
  as the VPNv6 AddPath path does. On the fix the three gates and the
  control pass. Both BDD twins pass, and `bgp_addpath_ipv6` / `_ipv4`,
  `bgp_addpath_group`, `bgp_shard_addpath_v6` / `_v4`,
  `bgp_vrf_neighbor_add_path`, `bgp_update_group_live_policy_out_v6`,
  `bgp_v6_route_map` and `bgp_v6_table_map` stay green.

### 17. P2 CONFIRMED, FIXED in #2426 — v4-unicast / VPNv4 / VPNv6 AddPath: a replaced candidate that becomes egress-filtered (or LLGR-stale) is never withdrawn

- `route.rs:4716-4726` (`apply_ipv4_advertise_job`): `Some(added)` →
  advertise only; `replaced` is withdrawn only when `added.is_none()`.
  `V4Batch::advertise_addpath` (`5606-5636`) and `V6Batch::advertise_addpath`
  (`5804-5822`) `return` on a `None` from the builder (NO_EXPORT /
  NO_ADVERTISE, `as_sets_withdraw`, OTC ER2, `vrf_transit_only`), on an
  out-policy deny, and on an RTC mismatch; `route_advertise_batch_addpath`
  (`4877-4890`) `continue`s on LLGR with no withdraw and no `adj_out`
  touch. The stale re-insert on peer-down arrives as `added: Some` with
  the same `local_id` (`LocalRibTable::update` reuses it), so nothing else
  distinguishes it. The gate-on group engine does it right
  (`group_egress.rs:287-289`); v6-unicast and LU diff loops do it right.
- Scenarios: AddPath peer B holds (P, id 1) from A; A re-advertises P with
  NO_EXPORT (or B's out-policy now denies it), B keeps id 1 with the old
  attributes forever. RR with non-LLGR AddPath VPNv4 clients and an
  LLGR-negotiated PE session that goes down: plain clients get the
  withdraw immediately, AddPath clients keep the pre-stale path-id and
  forward to the dead PE until the stale sweep (hours), and for VPNv6
  never (#9).
- Fix direction: when the AddPath advertise is filtered or LLGR-blocked
  and `adj_out` holds (prefix, id), send the exact-id withdraw.
- The IPv6-unicast AddPath loop has withdrawn such a path-id since #2425
  (its Adj-RIB-Out diff); IPv4 unicast, VPNv4 and VPNv6 remain.
- Gates (branch `bgp-addpath-exact-id-withdraw`, together with #18; each
  compiles on `main` and fails there, except the control). Unit, route.rs
  `addpath_exact_id_tests`: `v4_addpath_candidate_that_turns_no_advertise_is_withdrawn`,
  `v4_addpath_candidate_the_out_policy_starts_denying_is_withdrawn`,
  `v4_addpath_candidate_that_turns_stale_is_withdrawn_from_a_non_llgr_peer`,
  `vpnv6_addpath_candidate_that_turns_no_advertise_is_withdrawn` (on
  `main` the peer's Adj-RIB-Out keeps the path-id and nothing is
  withdrawn); control `v4_addpath_ordinary_replacement_keeps_the_path_id`.
  BDD `bgp_addpath_refused_withdraw`: h1 re-announces a prefix with
  NO_ADVERTISE (plus a control prefix); on `main` the plain neighbor z3
  loses it and the AddPath neighbor z2 keeps it. Its IPv6 twin
  (`_v6`) is the control and passes on `main`.
- FIXED (branch `bgp-addpath-exact-id-withdraw`):
  `BatchAfi::advertise_addpath` now reports whether the candidate went
  out — `false` on a builder `None`, an out-policy deny or an RTC
  mismatch. When it did not, or the LLGR gate blocked it, and the peer's
  Adj-RIB-Out holds the candidate's path-id (`BatchAfi::addpath_held`),
  `route_advertise_batch_addpath` withdraws that path-id
  (`BatchAfi::withdraw_addpath`: drop the queued advertisement, send the
  withdraw under the id, remove the Adj-RIB-Out row). A refused candidate
  the peer never held sends nothing. The IPv4 / VPNv4 removal path
  (`route_withdraw_from_addpath`) now uses the same
  `V4Batch::withdraw_addpath`; its behavior is unchanged. On the fix the
  four gates and the control pass; with the new withdraw disabled the
  four gates fail again. Both BDD twins pass. Review of the fix added
  `vpnv4_refused_candidate_cancels_only_its_own_pending_id`: two VPNv4
  candidates queued for the AddPath peer, the first re-sent with
  NO_ADVERTISE before the flush; the flush carries the withdraw of that
  id and the other id's advertisement only (fails on `main`, passes on
  the fix).

### 18. P2 CONFIRMED, FIXED in #2426 — v4/VPNv4 soft-out toward an AddPath peer emits path-id-0 withdraws and never reconciles non-best ids

- `route_soft_out_peer_table` (`route.rs:6858-6870`) reads `.1`
  (best-only); its withdraw loop (`6980-7008`) uses id 0:
  `withdraw_ipv4_deferrable(.., prefix, 0)`, `cache_remove_ipv4(.., 0)`,
  `adj_out.remove(rd, prefix, 0)` (wildcard). `Ipv4Nlri::nlri_emit`
  (`crates/bgp-packet/src/attrs/nlri_ipv4.rs:24-28`) and the VPNv4
  emitter write the path-id only when `id != 0`, so on a session where the
  peer negotiated AddPath receive the withdraw NLRI has no path-id and the
  peer parses the prefix length as the first path-id octet. EVPN soft-out
  (`7015-7100`) diffs at (prefix, id) correctly.
- Scenario: `clear bgp <B> soft out` or an out-policy edit on an AddPath
  peer that newly denies P: a malformed withdraw (UPDATE error or bogus
  withdraw at the peer); the prefix's other path-ids at B are never
  re-evaluated; the wildcard `adj_out.remove` erases every local row, so
  later exact-id withdraws find nothing to prune.
- Fix direction: give the v4/VPNv4 soft-out the EVPN (prefix, id) diff
  and never send id 0 to an AddPath-negotiated peer.
- The IPv6 soft-out added by the #4 fix does this already (full
  candidate table, `(prefix, path-id)` reconcile, withdraw under the row's
  id, pinned by `v6_soft_out_reconciles_addpath_rows_by_path_id`); the
  v4/VPNv4 one is still as described above.
- Gates (with #17's). Unit, `addpath_exact_id_tests`:
  `v4_soft_out_withdraws_addpath_rows_by_path_id` (deny-all then
  soft-out: on `main` the withdraw carries no path-id, so an AddPath
  parser reads an empty withdraw), `v4_soft_out_reconciles_non_best_addpath_ids`
  (the policy starts denying the non-best path only: on `main` its
  path-id is never examined), `v4_soft_out_keeps_the_permitted_non_best_addpath_id`
  (the policy starts denying the best path only: on `main` the withdraw
  carries no path-id and the wildcard removal erases the non-best row
  too; a re-sync that reads only the best path would withdraw the
  non-best path as well), `vpnv4_soft_out_withdraws_addpath_rows_by_path_id`
  (on `main` the VPNv4 UPDATE does not parse as AddPath). BDD
  `bgp_addpath_soft_out`: two paths for one prefix held by the AddPath
  neighbor z2; an out-policy that denies the longer path, then one that
  denies everything, each followed by a soft-out. On `main` z2 keeps both
  paths after the first, and the second's path-id-0 withdraw makes z2
  drop the session (z1 goes Idle) — which also empties z2's table, so the
  feature asserts the session stays up. Its IPv6 twin (`_v6`) is the
  control and passes on `main`.
- FIXED (branch `bgp-addpath-exact-id-withdraw`): `route_soft_out_peer_table`
  follows the IPv6 re-sync. Toward an AddPath neighbor it walks every
  candidate in the Loc-RIB table, snapshots the Adj-RIB-Out as
  `(prefix, path-id)` rows, and withdraws each row the new pass did not
  send under its own path-id: the group cache, the Adj-RIB-Out removal
  and the withdraw all use that id. A plain neighbor still re-syncs from
  the best path, keyed by prefix with path-id 0, as before. On the fix
  the four gates pass. Each gate fails again with its piece of the fix
  undone: withdrawing under path-id 0 fails the three withdraw gates,
  and walking only the best path fails
  `v4_soft_out_keeps_the_permitted_non_best_addpath_id`.
  Review follow-up: the full-candidate walk first re-announced candidates
  whose next-hop is unreachable. On `main` the re-sync read the selected
  path, which is already empty in that case, so this was new. The walk
  now skips them, as the VPNv6 re-sync does, and the reconcile withdraws
  their path-ids. Gate `v4_soft_out_withdraws_an_unreachable_addpath_candidate`
  (the only path's next-hop goes unreachable, then a soft-out: its id
  must be withdrawn and nothing announced) fails on `main` (id-0
  withdraw) and without the filter, and passes on the fix. Both BDD twins
  pass, and with #17's fix `bgp_addpath_ipv4` / `_ipv6`,
  `bgp_addpath_group`, `bgp_addpath_policy_out` (and `_v6`),
  `bgp_shard_addpath_v4` / `_v6` / `_vpnv4` / `_vpnv6` / `_lu4` / `_lu6`,
  `bgp_vrf_neighbor_add_path`, `bgp_vpnv6_llgr_stale_expiry`,
  `bgp_evpn_llgr_stale_expiry`, `bgp_update_group_live_policy_out` (and
  `_v6`), `bgp_route_map_match`, `bgp_vpnv4_rr_transit_label`,
  `bgp_evpn_addpath_flip` and `bgp_lu_addpath_resend` stay green.

### 19. P2 CONFIRMED, FIXED in #2436 — RTC membership learned mid-session never triggers an advertisement

- `route.rs:8122` / `8133` (`route_ipv{4,6}_rtc_update`) only insert
  into `peer.rtcv4/6`; `route_rtcv4_sync` (`8143`) runs only on an
  `Rtcv4Eor` while `peer.eor` still holds the key from session-up
  (`15590`) and then clears it; `Rtcv6Eor` (`11599`) is a no-op. Every
  event path "skips without withdrawing" on an RTC mismatch (`5537`,
  `5630`, `5721`, `5827`, `6926`). The withdraw side is already recorded.
- Scenario: PE adds a VRF importing a new RT after the session is up; the
  RR stores the RTC NLRI and never sends the existing VPN routes carrying
  that RT until reset or per-prefix churn. EVPN and MUP apply no RTC at all
  (`6670`, `10031`).
- Fix direction: on an exact RTC add, run a targeted re-sync of the VPN
  tables filtered to the new RT (or the full `route_sync_vpnv4/6`).
- Gates (branch `bgp-rtc-mid-session`; each compiles on `main` and fails
  there, except the control). Scope widened with the user to the whole RTC
  mid-session story — both sides, both directions. Unit,
  `bgp/tests/rtc_mid_session_review.rs` (a child of `inst.rs`; membership
  arrives as RTC MP_REACH / MP_UNREACH through `route_from_peer`, a
  PE-side change as `RibRx::VrfRouteTargets` / `VrfDel` through
  `Bgp::process_rib_msg`): receiving side —
  `vpnv4_rtc_membership_added_mid_session_sends_the_routes_it_selects` and
  its `vpnv6_` twin, `vpnv4_rtc_membership_withdrawn_withdraws_the_routes_it_selected`
  and its `vpnv6_` twin, `vpnv4_last_rtc_membership_withdrawn_withdraws_every_route`,
  `rtc_default_membership_sends_every_route_until_it_is_withdrawn` (on
  `main` the default was ignored, so a peer mixing it with an exact RT got
  that RT's routes only), `vpnv6_session_up_dump_waits_for_the_rtc_eor`;
  sending side — `vrf_import_rt_change_announces_and_withdraws_rtcv4_membership`
  and its `rtcv6` twin, `rtc_membership_moves_between_the_default_and_exact_rts`,
  `vrf_deleted_withdraws_the_rtc_membership_only_it_needed`; control
  `rtc_membership_before_the_rtc_eor_waits_for_the_session_up_dump`. BDD
  `bgp_rtc_mid_session` (z1 exports a route per RT, z2 imports one over
  iBGP VPNv4 + RTC, then adds and removes an import RT): on `main` z2 never
  gets the added RT's route. Its IPv6 twin (over an IPv6 session; VPNv6
  needs an IPv6 next-hop) fails on `main` at setup — the VPNv6 dump sends
  z2 the route its membership does not select — and at the removal.
- Found while gating (not yet recorded elsewhere): a zebra-rs PE advertises
  its RTC membership only at session-up (`send_rtcv4_membership` /
  `send_rtcv6_membership` from `route_sync`); a VRF import-RT change
  mid-session sends no membership update, so in an all-zebra-rs network the
  RR never learns the PE's new RT — and a removed RT is never withdrawn,
  which meets the recorded receive-side gap (RTC MP_UNREACH is ignored,
  `bgp-code-review-findings.md`).
- FIXED (#2436, the whole RTC mid-session story):
  - Representation: a peer's membership is its exact RTs, its broad
    memberships (the default or a partial prefix, `rtcv4_broad` /
    `rtcv6_broad`, keyed so a withdraw removes the right one) and whether it
    sent any this session (`rtcv4_seen` / `rtcv6_seen`). `rtc_blocks_v4` /
    `_v6` filters a route out only when the peer holds no broad membership
    and has declared a constraint none of the route's RTs meets; all eight
    filter sites use it. A peer that never sent a membership is still sent
    everything; one whose membership was withdrawn to nothing is sent
    nothing; a default mixed with an exact RT now sends everything (the
    "known gap" the old comment recorded).
  - Receiving: an RTC MP_REACH or MP_UNREACH that changes the membership
    runs `route_rtc_reconcile_vpnv4` / `_v6` once per UPDATE: withdraw each
    held route the membership no longer selects, then the session-up dump
    for the rows the peer does not hold (`vpnv4_dump` / `vpnv6_dump` with
    `missing_only`). Nothing is sent while the session-up dump still waits
    for the peer's RTC End-of-RIB. The VPNv6 dump now waits for it as the
    VPNv4 one does (`route_rtcv6_sync`), and each End-of-RIB clears only
    its own family's wait.
  - Sending: a VRF import-RT change or a VRF deleted from the kernel that
    changes our membership (the union of import RTs per family) is sent to
    every Established RTC neighbor (`send_rtc_membership_change`): what is
    added is announced first, then what is dropped withdrawn, so a neighbor
    never holds an empty membership in between; moving to or from the
    default announces or withdraws the zero-length default NLRI.
    `bgp-packet` now emits an RTC MP_UNREACH carrying NLRI (it emitted
    nothing for one).
  - Verified: the 12 unit gates pass, and each of ten mutations (no
    reconcile on a v4 / v6 add, no v4 / v6 withdraw, no `seen` flag, no
    broad set, no VPNv6 deferral, no `missing_only`, no PE side, withdraw
    before announce) fails its own gates. BDD `bgp_rtc_mid_session` and
    `_v6` pass; with the receiving side's v4 withdraw disabled the v4 twin
    fails at the removal step (its negative assertion is live).
    `bgp_vrf_rt_change` (`_v6`), `bgp_shard_addpath_vpnv4` / `v6`,
    `bgp_shard_sync_vpnv4` / `v6`, `bgp_vpnv4` / `v6_rr_transit_label`,
    `bgp_interas_option_ab` / `b` / `c`, `l3vpn_bgp_v4` / `v6`,
    `bgp_vrf_vpnv4` / `v6_export`, `bgp_adv_interval_zero_v6`,
    `bgp_vpnv6_transit_label_at_receive`, `bgp_addpath_soft_out`,
    `bgp_vpnv6_llgr_stale_expiry` and `bgp_peer_down_cleanup` stay green.
- Review round (both FIXED on the branch; the reviewer's three probes are
  now named gates in `bgp/tests/rtc_mid_session_review.rs`):
  - P2: the exact membership was keyed by the RT alone, but two NLRIs may
    name one RT from different origin ASes; withdrawing either dropped the
    RT and withdrew the VPN routes the other still selected. The exact
    NLRIs are now kept as `(RT, origin AS)` in `rtcv4_origins` /
    `rtcv6_origins`, and the RT leaves `rtcv4` / `rtcv6` with the last of
    them. Gates `vpnv4_rtc_withdraw_keeps_an_rt_another_origin_as_names`
    and its `vpnv6_` twin.
  - P2: the plain VPNv6 live advertise (`V6Batch::advertise`) recorded its
    Adj-RIB-Out row with the attributes before the outbound policy, so
    after a policy rewrote RT A to RT B, withdrawing membership B while
    holding A left the route standing — the reconcile read RT A off the
    row. The row now carries the attributes sent, as every other VPN
    writer's does. Gate `vpnv6_rtc_withdraw_reads_the_rt_the_policy_sent`,
    with a passing VPNv4 control.
  - Each fix reverted alone fails exactly its gates; workspace clippy and
    the full unit suite stay green.

### 20. P2 CONFIRMED, FIXED in #2422 — LU session-up sync dumps the most recently updated candidate, not the winner

- `route.rs:15484-15490` and `15535-15541` (`route_sync_labelv4/v6`,
  plain branch): `ribs.last()` over `shard.v4lu.0` / `v6lu.0`, i.e. the
  candidate vec, whose tail is the last replaced row (`2136`);
  `select_best_path` only flags. `route_sync_ipv4` reads `.1` correctly.
- Scenario: ASBR holds loopback L from PE1 (better, older) and PE2
  (worse, or unreachable, refreshed last). A new plain LU peer receives
  PE2's path and label until the next event for L, when `same_advertised`
  differs and corrects it.
- Fix direction: read `shard.v4lu.1` / `v6lu.1` in the plain branch.
- The unicast and VPN dumps (`route_sync_ipv4` / `_ipv6` / `_vpnv4` /
  `_vpnv6`) read the selected map `.1` in their plain branch; only the
  two labeled-unicast dumps read the candidate list.
- Gates (branch `bgp-lu-sync-winner`; each compiles on `main` and fails
  there, except the control). Unit, route.rs `lu_sync_winner_tests`: two
  eBGP paths through `route_from_peer`, the winner (lower BGP
  Identifier) first and the worse one last, then `route_sync_labelv4` /
  `_labelv6` toward a fresh plain iBGP neighbor —
  `session_up_dump_sends_the_winner_not_the_newest_candidate_v4` / `_v6`
  (on `main` the dump carries the newest candidate); control
  `session_up_dump_when_the_winner_is_the_newest_candidate`. BDD
  `bgp_lu_session_up_winner` and `_v6`: z2 and z3 originate one labeled
  loopback, z2's path is z1's best and z3's arrives second; z4, a plain
  iBGP labeled-unicast neighbor, starts afterwards. On `main` both twins
  fail: z4 holds z3's path (next-hop 192.168.52.3 / 2001:db8:53::3) and
  keeps it, since nothing changes for the prefix afterwards.
- FIXED (branch `bgp-lu-sync-winner`): the plain branch of
  `route_sync_labelv4` / `route_sync_labelv6` dumps the selected path
  (`shard.v4lu.1` / `v6lu.1`), as the unicast and VPN dumps do; a prefix
  with no selected path is not dumped. The AddPath branch still dumps
  every candidate. On the fix the three unit gates pass (each gate
  exercises one of the two functions, and each failed on `main`). Both
  BDD twins pass, and `bgp_interas_option_c`, `bgp_lu_addpath_resend`
  (+`_v6`), `bgp_lu_dynamic_transit_review`, `bgp_lu_route_map`,
  `bgp_lu_rr_transit_label`, `bgp_shard_addpath_lu4` / `lu6`,
  `bgp_shard_lu`, `bgp_shard_sync_labelv6` and `bgp_shard_sync_lu` stay
  green.

### 21. P2 CONFIRMED, FIXED (the knobs in #2377, the router-id in #2438) — more signature-bearing knobs change on a live Established peer without detach/attach

- Beyond the recorded as-override / remove-private-as (rr-client is
  closed: #2375 bounces the session on that knob):
  `config_remote_as` (`config.rs:561-590`, rewrites `remote_as` and flips
  `peer_type`; `peer.start()` is a no-op on an active peer), vpnv4
  `next-hop-self` / `next-hop-unchanged` (`config.rs:3644-3663` →
  `afi_knob.rs:131-140`), ipv6 `encapsulation-type` (`config.rs:3627-3632`),
  `local-as ... no-prepend|replace-as` (`config.rs:1355-1410`, "no session
  bounce" by design), `attach-unknown-attribute` (`config.rs:1266-1278`),
  `advertisement-interval` (`timer.rs:441-452`; also never honoured by the
  VPNv4/VPNv6/EVPN per-peer timers, `timer.rs:212-227`). `bgp router-id`
  change (`inst.rs:2147-2262`) leaves reflected ORIGINATOR_ID /
  CLUSTER_LIST and the gate-on `SyncCtx.router_id` stale. By contrast
  `otc-local-role`, `route-server-client`, `local-as` number,
  `update-source` and `ttl-security` bounce the session.
- Consequence: the peer stays in a group whose `sig` no longer describes
  it, so a runtime toggle re-opens the recorded findings #7/#8 (SRv6 SID
  leaked to a plain CE, Option-B next-hop blackhole), and an iBGP/eBGP
  flip shares prepend/strip/next-hop rules with the wrong group.
- Fix direction: same helper as #4.
- FIXED for the signature knobs by #4's `CommitEnd` sweep (#2377): each
  such change re-forms the peer's groups and re-syncs it within the
  commit.
  The `bgp router-id` item (ORIGINATOR_ID / CLUSTER_LIST and the gate-on
  `SyncCtx.router_id`) is not a signature field and stayed open (FIXED
  below).
- The `bgp router-id` item, re-read: ORIGINATOR_ID is stamped from the
  source peer's identifier, so ours reaches the wire only as the cluster-id
  in CLUSTER_LIST. The wider hole is that a neighbor knows our identifier
  only from our OPEN, and `set_router_id` left every session up ("the next
  OPEN picks up the new one") while our inbound loop check moved to the new
  one: a route of ours an RR reflects back carries the old identifier as
  ORIGINATOR_ID and passes; a route we reflected earlier carries the old
  cluster-id, which the check no longer recognises; the gate-on engines
  keep the old identifier in each member's `SyncCtx` (the PET's from its
  spawn, a group engine member's from `AddMember`). FRR, IOS and Junos
  reset every session on a router-id change.
- Found while gating: the per-VRF tasks capture the effective router-id at
  spawn and are respawned when it changes — at `CommitEnd` only
  (`compute_vrf_respawn`). A RIB-derived router-id (`system router-id`, or
  the automatic pick) arrives outside any commit, so a VRF on the global
  router-id keeps the old one until the next commit, whatever it changes,
  respawns it and bounces its CE sessions.
- Gates (branch `bgp-live-signature-knobs`; each compiles on `main` and
  fails there, except the controls). Unit, `bgp/tests/router_id_change_review.rs`
  (a child of `inst.rs`; router-id changes arrive as the config callback
  applies them and as `RibRx::RouterIdUpdate`, a reset is a session that
  left the state it was in, VRF tasks are real spawns at `CommitEnd`): `a_configured_router_id_change_bounces_every_session_that_sent_an_open`
  (OpenSent / OpenConfirm / Established, not Idle / Connect / Active),
  `a_rib_router_id_change_bounces_the_sessions` (and deleting the configured
  one, falling back), `a_rib_router_id_change_respawns_the_vrfs_on_the_global_router_id`
  (a VRF with its own router-id keeps running),
  `a_commit_after_a_rib_router_id_change_respawns_nothing`; controls
  `a_change_that_leaves_the_effective_router_id_bounces_nothing`,
  `a_configured_router_id_change_respawns_the_vrf_at_commit_end`. BDD
  `bgp_router_id_change` and its `_v6` twin (over an IPv6 session): z1
  moves from `system router-id` to a changed one, to a configured
  `router bgp global router-id`, and back; on `main` z1 reports each new
  `local router ID` while z2 keeps `remote router ID 192.168.31.1`.
- FIXED (#2438):
  - `set_router_id` resets every global session that has sent an OPEN
    carrying the old identifier (OpenSent, OpenConfirm, Established),
    running `Event::Stop` through `process_msg` itself rather than the
    bounded event queue; Idle / Connect / Active sessions send the new one
    in their first OPEN. The neighbor learns the new identifier, the routes
    are re-advertised with the new cluster-id, and the gate-on engines
    re-capture `SyncCtx` when the session is back (the PET is spawned at
    Established, a group engine member re-added on attach). An
    Established session's reset reads "Router ID changed"
    (`PeerDownReason::RouterIdChange`) in `show bgp neighbor`. Without a
    configured router-id, a change of the RIB's automatic pick resets the
    sessions too, as in FRR.
  - A router-id change outside a commit respawns at once each VRF task
    whose effective router-id (its own, else the global one) changed
    (`respawn_vrfs_on_router_id`, through the commit diff's despawn / spawn
    path, now `replace_vrf_tasks`); inside a commit (`commit_open`,
    `CommitStart` to `CommitEnd`) `CommitEnd` still does it once, with the
    whole transaction applied.
- Review round (FIXED in #2438; the reviewer's probe is now the gate
  `a_router_id_change_resets_the_session_with_the_event_queue_full`):
  - P2: the resets were queued with `try_send(Event::Stop)` and a failure
    ignored, so with the bounded event queue full a session stayed up on
    the old identifier with nothing to retry it. They are now run through
    `process_msg` directly, the path a queued `Event::Stop` takes (the
    dynamic-neighbor cleanup included). A revert to the queued form fails
    the three reset gates.
  - Not fixed here: the other resets queued the same way — the
    per-neighbor config bounces (`config.rs`, `neighbor_group.rs`), BFD
    and interface down, `clear bgp`, the VRF task's own — share the
    full-queue loss.

### 22. P2 CONFIRMED (env-gated), FIXED in #2440 — gate-on group engine skips peer slot 0 on every NHT-, FIB-release- and import-driven withdraw

- Sources that pass a literal `0` as the split-horizon source:
  `shard/dispatch.rs:581-597` (`reeval_nexthop_v4`, `ident: 0`) →
  `route.rs:4777` → `4695` `fan_advertise_to_groups` → `5278`
  `Withdraw { source_ident: 0 }`; N=1 `inst.rs:5813-5821`;
  `fib_pending_release_v4` (`route.rs:5202`); VRF import / import-withdraw
  toward CE peers (`vrf/inst.rs:2439-2446`, `2547-2554`).
  `group_egress.rs:345-354` `fan` skips `ident == source_ident`.
  `ORIGINATED_PEER` is `usize::MAX` (`route.rs:27`); `peer_map.rs:67-71`
  hands ident 0 to the first configured neighbor. Only under
  `ZEBRA_BGP_EGRESS_GROUP_TASK=1`; the default `route_advertise_batch`
  ignores `_source_peer`.
- Scenario: next-hop N becomes unreachable; the prefix is withdrawn
  locally and from every member except slot 0, which keeps forwarding to
  us. An L3VPN PE with one CE in the VRF (ident 0) drops every remote-PE
  withdraw at the CE.
- Fix direction: use `ORIGINATED_PEER` as the no-source sentinel at the
  call sites.
- Re-read: the member a withdraw must skip is the one whose path the
  withdrawn Adj-RIB-Out row was (it never received it), and the engine
  holds that row — so the engine can derive the exclusion itself instead of
  trusting every caller (the sentinel fix would leave each future call site
  to get it right).
- Found while gating (the same engine, the advertise side): when a member's
  own path becomes the best, `advertise` fans it to the others and skips the
  member (split horizon), but the member still holds the previous best we
  sent it — nothing withdraws it; the gate-off path (`V4Batch`, one outcome
  per peer) sends that member a withdraw. The same when the new best builds
  the UPDATE already sent (the dedup sends nothing at all), and when the
  build filters the new best: that withdraw skipped the new path's source,
  which held the previous best.
- Gates (branch `bgp-group-engine-slot0`; each compiles on `main` and fails
  there, except the control). Unit, `bgp/tests/group_egress_review.rs` (a child
  of `group_egress.rs`, driving the engine through its deltas with members
  that carry their own `PeerMap` index): `a_withdraw_reaches_the_member_in_slot_0`
  and its AddPath twin `an_addpath_withdraw_reaches_the_member_in_slot_0`,
  `a_withdraw_skips_only_the_member_whose_path_it_was`; the advertise side
  `the_member_whose_path_becomes_best_is_withdrawn_the_route_it_held`,
  `a_new_best_that_builds_the_same_update_still_withdraws_its_source_member`,
  `a_filtered_best_path_withdraws_the_previous_route_from_its_source_member`;
  control `the_member_whose_path_stops_being_best_is_sent_the_new_best`. BDD
  `bgp_group_egress_nht_withdraw` (z1 runs the engine; its first configured
  neighbor z3 and its third z4 share a group; a scripted speaker's route
  loses its next-hop): on `main` z4 is withdrawn the route and z3 keeps it.
  IPv4 only — the engine's family. One more advertise-side gate came with
  the fix: `a_sole_member_whose_path_becomes_best_is_withdrawn_the_route_it_held`
  (with no other member, the early return left the previous best at the
  source member).
- FIXED (#2440, the engine in `group_egress.rs`):
  - A withdraw leaves out the member whose paths the removed Adj-RIB-Out
    rows all were — read off the rows — and reaches every other member.
    `GroupEgressDeltaV4::Withdraw` no longer carries a source, and
    `fan_advertise_to_groups` / `fan_addpath_to_groups` no longer take one,
    so no caller can name the wrong member again.
  - An advertise whose new best is a member's own path withdraws the
    previous best from that member when it was another source's path —
    also when the new best builds the UPDATE already sent, when the build
    filters it (that withdraw now derives its exclusion from the removed
    row), and when no other member is left to send it to.
  - Verified: the 8 unit gates and the 10 existing engine tests pass; each
    of five mutations (skip slot 0, skip nobody, no source-member withdraw,
    that withdraw only when sending, no withdraw on the early return) fails
    its own gates; workspace clippy and the full unit suite stay green. BDD
    `bgp_group_egress_nht_withdraw` passes, and `bgp_egress_group_task`,
    `bgp_egress_group_sharded`, `bgp_addpath_group`, `bgp_addpath_nht` and
    `bgp_update_group_source_withdraw` stay green.
- Review round (FIXED in #2440; the reviewer's probe is now the gate
  `a_best_moving_between_members_with_the_same_update_reaches_the_previous_source`,
  with a third member that already holds the UPDATE):
  - P2: when the best moved from member 1's path to member 2's and built
    the same UPDATE, the dedup sent nothing — but member 1, kept from the
    UPDATE while the path was its own, lacked it until further churn. The
    dedup now sends the unchanged UPDATE to the previous path's source
    member when that is no longer the source. Control
    `an_unchanged_re_advertise_of_a_members_own_path_sends_it_nothing`
    kills the mutant that sends it to an unchanged source (its own path).
    Each of three mutations fails its gates; clippy, the full unit suite
    and the four group-engine BDD features stay green.

### 23. P2 CONFIRMED, FIXED in #2429 — NHT flips never reach AddPath peers, and next-hop-unreachable candidates are advertised to them

- N=1: `inst.rs:5813-5821` / `5858-5866` / `5906-5912` call only the
  best-path fans (`route_advertise_to_peers` / `_vpnv6`), never
  `route_advertise_to_addpath` / `route_withdraw_from_addpath`. N>1:
  `shard/dispatch.rs:581-600` (`reeval_nexthop_v4`) yields `added: None,
  replaced: []`, so `apply_ipv4_advertise_job` (`4717-4725`) emits no
  AddPath delta. No AddPath builder or sync branch consults
  `nexthop_reachable` (`route.rs:4917`, `13252-13272`, `13905-13916`,
  `14926`, `15071`, `15134`, `15221`, `15484`); `select_best_path`
  (`2204`) withdraws from plain peers only. RFC 4271 §9.1.2.1 makes an
  unresolvable route ineligible.
- Scenario: eBGP AddPath peer P with next-hop-self holds paths A (NH x)
  and B (NH y) rewritten to self; x and y both become unreachable. The
  prefix is withdrawn from the FIB and from plain peers; P still holds A
  and B via us and forwards into a drop. With one next-hop lost, P may
  prefer the path we no longer forward on.
- Fix direction: have the NHT re-evaluation report the flipped rows as
  AddPath deltas (add/withdraw per `local_id`), and gate the AddPath
  builders on `nexthop_reachable`.
- Status: the AddPath soft-outs for VPNv6 (review follow-up on #8) and
  IPv4 / VPNv4 (#18) skip unreachable candidates; the IPv6-unicast
  soft-out, every family's AddPath session-up dump and the event path do
  not yet.
- Per family on `main`: the NHT re-evaluation (`Bgp::nht_reeval_dep`)
  runs only the plain fan-out for IPv4 unicast, VPNv4 and VPNv6, so an
  AddPath neighbor is never told of a flip. For IPv6 unicast and
  labeled unicast it re-runs the AddPath diff loop, but that loop walks
  every candidate, so an unreachable path is sent again rather than
  withdrawn. At N>1 the shard's re-evaluation (`reeval_nexthop_v4`)
  reports `added: None, replaced: []`, so the reduce sends AddPath
  neighbors nothing. The IPv4 / VPNv4 / VPNv6 event path
  (`route_advertise_batch_addpath`) sends a candidate whose next-hop has
  not resolved yet, so a first-contact path reaches an AddPath neighbor
  before a plain one.
- Gates (branch `bgp-addpath-nht`; each compiles on `main` and fails
  there, except the control). Unit, `bgp/tests/addpath_nht_review.rs` (a
  child of `inst.rs`; every flip goes through `Bgp::nht_handle_update`,
  the entry a RIB next-hop reply takes):
  `v4_next_hop_loss_withdraws_the_addpath_path_id_and_recovery_restores_it`
  (end to end through `route_from_peer`: on `main` the AddPath neighbor
  keeps A's path-id after the loss),
  `v4_addpath_neighbor_is_not_sent_a_path_whose_next_hop_is_unresolved`
  (on `main` it is sent at once, while the plain neighbor waits),
  `next_hop_loss_withdraws_the_addpath_path_id_in_every_family` (IPv6,
  VPNv4, VPNv6, labeled IPv4: each keeps A's path-id on `main`),
  `addpath_session_up_dumps_skip_a_path_whose_next_hop_is_unreachable`
  (IPv4, IPv6, VPNv4, VPNv6, labeled IPv4: each dump sends it on
  `main`), `v6_soft_out_withdraws_an_unreachable_addpath_path`; control
  `v4_plain_neighbor_follows_the_next_hop_flip`. BDD `bgp_addpath_nht`,
  `bgp_addpath_nht_v6` and `bgp_shard_addpath_nht` (4 shards): h1
  announces a prefix with a third-party next-hop that z1 resolves through
  a static route; deleting the route makes it unreachable. On `main` the
  plain neighbor z3 loses the prefix and the AddPath neighbor z2 keeps
  it, in all three.
- FIXED (branch `bgp-addpath-nht`): an AddPath neighbor is sent a path
  only while its next-hop resolves, and follows the flips.
  `route_advertise_batch_addpath` (IPv4 unicast, VPNv4, VPNv6) treats a
  candidate whose next-hop does not resolve like one the egress refuses,
  so #17's withdraw removes its path-id if the neighbor holds it. On a
  flip, `Bgp::nht_reeval_dep` re-runs that advertise for the candidates
  that track the flipped next-hop (`route_addpath_nexthop_flip`,
  `route_addpath_nexthop_flip_vpnv6`), only when a flag actually changed,
  so the MED-knob recompute, which re-runs the same path, re-sends
  nothing. At N>1 the shard's `reeval_nexthop_v4` reports those
  candidates in a new `ShardOut::BestPathV4::nexthop_flipped`; the reduce
  runs the same advertise for each and refreshes its read replica in
  place (`mirror_v4_refresh`), which the session-up dump reads. The
  IPv6-unicast and labeled-unicast AddPath loops, every family's AddPath
  session-up dump and the IPv6 soft-out leave unreachable candidates out.
  A first-contact path now reaches an AddPath neighbor when its next-hop
  resolves, as it reaches a plain one. Left out: the environment-gated
  group-task and per-peer egress engines (their soft-outs and AddPath
  fans still take every candidate), and EVPN, whose best path does not
  depend on next-hop reachability. Unit: the gates and the control pass
  (the family loops also cover labeled IPv6, and check the path-id comes
  back when the next-hop resolves again); shard tests
  `nexthop_reeval_reports_the_flipped_candidates` and
  `mirror_v4_refresh_replaces_the_row_in_place`. Each part of the fix
  undone on its own fails its own gate: the reachability gate or the
  flip re-run (the IPv4 end-to-end gates and VPNv4), the IPv6 or labeled
  loop filter (IPv6, labeled IPv4), each dump's filter (that family), the
  IPv6 soft-out filter, the shard report. All three BDD features pass,
  and `bgp_addpath_ipv4` / `_ipv6`, `bgp_addpath_group`,
  `bgp_addpath_policy_out` / `_refused_withdraw` / `_soft_out` (each with
  its `_v6`), `bgp_shard_addpath_v4` / `_v6` / `_vpnv4` / `_vpnv6` /
  `_lu4` / `_lu6`, `bgp_vrf_neighbor_add_path`, `bgp_lu_addpath_resend`
  (and `_v6`), `bgp_evpn_addpath_flip`, `bgp_vpnv6_llgr_stale_expiry`,
  `bgp_evpn_llgr_stale_expiry`, `bgp_srv6_nht`, `static_srv6_nht`, the
  VPNv4 / VPNv6 / labeled-unicast RR transit-label features,
  `bgp_interas_option_b` / `_c`, `bgp_update_group_live_policy_out` (and
  `_v6`) and `bgp_med_knobs` stay green.
- Review follow-up: the IPv4 flip re-run advertised a recovered path
  while the plain fan-out's `suppress-fib-pending` hold was live. While a
  hold is live it now sends only the withdrawals; the recovered path goes
  out with the release, which now sends the AddPath neighbors every
  candidate instead of the selection (before, a held non-best path never
  reached them). At N>1 the reduce's hold branch still sends the flipped
  withdrawals. Gates `v4_resolved_path_waits_for_the_fib_ack_toward_addpath_neighbors_too`,
  `v4_non_best_recovery_waits_for_the_fib_ack_and_its_loss_does_not` and
  `v4_sharded_flip_under_suppress_fib_pending_withdraws_now_and_releases_later`
  (hold, then the ack's release), and
  `v4_sharded_non_best_flip_reaches_addpath_neighbors_and_the_late_dump`
  (N>1 through main's reduce and read replica); each fails on `main`.
- Second review follow-up: on IPv6 the held fan-out returned before the
  AddPath diff, so a non-best path whose next-hop went away kept its
  path-id at the AddPath neighbor until the ack or the timeout. The held
  fan-out now first withdraws every path-id an AddPath peer holds whose
  candidate is gone or unreachable (`route_withdraw_ineligible_addpath_v6`);
  the release re-runs the full diff as before. Gate
  `v6_next_hop_loss_withdraws_without_waiting_for_the_fib_ack` (fails on
  `main` and without the withdraw), and
  `shared_next_hop_flip_withdraws_and_restores_every_path_id_in_every_family`
  (several paths behind one next-hop, a loss that empties the selection,
  a late neighbor joining meanwhile; fails on `main`).
  Found while fixing and left out (pre-existing): under
  `suppress-fib-pending` the IPv4 advertise job is held whole, so when one
  path of several is withdrawn by its source, the AddPath withdraw of that
  path is skipped, and the release, which walks the current candidates,
  never sends it.
- Follow-up (FIXED in #2433): the held-job gap above
  is narrower than first recorded. A wire withdraw at N=1 takes
  `route_ipv4_withdraw`, which sends the AddPath withdraw outside the held
  fan-out; the gap is a removal that travels as an advertise job — every
  withdraw at N>1 (through the pool reduce) and, at N=1, an update the
  inbound policy now denies. It contradicts the knob's own contract
  ("Withdrawals are NEVER suppressed", zebra-bgp-suppress-fib-pending.yang).
  Gates in `bgp/tests/addpath_nht_review.rs`:
  `v4_sharded_withdraw_under_suppress_fib_pending_reaches_addpath_neighbors_now`
  and `v4_inbound_deny_under_suppress_fib_pending_reaches_addpath_neighbors_now`
  (each confirms the hold is armed, then fails on `main`: the AddPath
  neighbor keeps the removed path-id, and the release never withdraws it);
  control `v4_wire_withdraw_under_suppress_fib_pending_reaches_addpath_neighbors_now`.
  No BDD gate: the knob needs a forwarding plane that acknowledges
  installs (the FPM tee to fpmsyncd), so under BDD every hold would only
  ride out the 30 s timeout. Also gated:
  `v4_unresolved_replacement_under_suppress_fib_pending_is_withdrawn_now`
  (B re-announced with a next-hop that has not resolved: the replacement
  keeps B's path-id and is not eligible; on `main` the neighbor keeps it
  until the release).
  FIXED (branch `bgp-addpath-nht-followups`): the held branch of
  `apply_ipv4_advertise_job` still runs the AddPath withdraws — each
  `replaced` path when nothing was added, an added path whose next-hop
  does not resolve, and (as before) a candidate whose next-hop just went
  unreachable. Advertisements still wait for the release. On the fix the
  three gates and the control pass; dropping the removed-path withdraw
  fails the N>1 and inbound-deny gates, dropping the unresolved-added one
  fails its gate. Left as assessed: the env-gated group-task engine (no
  reachability check; the NHT re-run and the FIB release reach its
  AddPath peers through the update-group path, not the task, whose own
  Adj-RIB-Out never sees them) goes with #22 / #32; EVPN needs nothing
  here, since its selection ignores next-hop reachability for every route
  type, so plain and AddPath neighbors already agree.

### 24. P2 CONFIRMED, FIXED in #2432 — a `route-target import` change is silently ineffective; export re-tag skips sibling re-import and RTC-skipped peers

- `inst.rs:4662-4683` (`RibRx::VrfRouteTargets`) assigns the import RT
  sets and re-tags only when an export set changed; import RTs are read
  solely at ingest (`vrf/inst.rs:464-513` `dispatch_import_v4`); nothing
  walks `shard.v4vpn/v6vpn`, no route-refresh is sent to PE peers
  (`peer_send_route_refresh`'s only caller is `peer.rs:3889`), and
  `runtime_structure_eq` (`vrf_config.rs:423-437`) excludes RTs so the
  VRF is not respawned. `retag_vrf_exports_v4/v6` (`inst.rs:4003-4200`)
  never calls `dispatch_import_*` / `dispatch_withdraw_import_*`, and the
  RTC "skip without withdrawing" (`route.rs:5539-5542`, `5721-5724`)
  leaves the old-RT advertisement in `adj_out` and on the wire.
- Scenario: operator adds `route-target import 65000:200` to VRF blue;
  existing VPNv4 routes carrying it are not imported (no CE advertise)
  until the remote PE re-sends. Removing an RT leaves already-imported rows
  in the VRF and at CE peers. Changing VRF red's export RT does not
  withdraw red's routes from VRFs that imported under the old RT.
- Fix direction: on an import-RT change, re-run the import filter over the
  VPN tables for that VRF (add and withdraw); on an export-RT change,
  re-dispatch the re-tagged rows through the import path and withdraw the
  RTC-filtered peers' stale rows.
- Gates (branch `bgp-rt-import`; each compiles on `main` and fails
  there, except the control). Unit, `bgp/tests/vrf_rt_change_review.rs` (a
  child of `inst.rs`; RT changes go through `Bgp::process_rib_msg`, and
  each VRF task is a registered inbox the test reads):
  `vpnv4_import_rt_change_imports_and_withdraws_held_routes` and its
  `vpnv6_` twin (on `main` the VRF is told nothing either way),
  `vpnv4_export_rt_change_moves_the_route_between_sibling_vrfs` and its
  `vpnv6_` twin (on `main` the VRF that loses the RT keeps the route and
  the one that gains it is not sent it),
  `vpnv4_rtc_member_is_withdrawn_a_route_that_leaves_its_rts` and its
  `vpnv6_` twin (on `main` the RTC member keeps the old advertisement);
  control `import_rt_change_does_not_import_a_vrfs_own_route`. BDD
  `bgp_vrf_rt_change` (one PE, four VRFs leaking locally by RT): the setup
  control passes on `main`, then adding an import RT to blue does not
  import red's route, and changing gold's export RT does not reach green.
  Its IPv6 twin fails on `main` already at setup: blue never imports
  gold's route, which suggests the export reached the VPNv6 table before
  blue's RTs landed — the same gap at startup.
- Also gated: the export re-tag re-advertised to plain VPN peers only
  (`route_advertise_to_peers` / `_vpnv6`), so an AddPath VPN peer kept the
  old RTs — `vpnv4_export_rt_change_re_tags_the_route_toward_addpath_neighbors`
  and its `vpnv6_` twin fail on `main`.
- FIXED (branch `bgp-rt-import`): an import-RT change on a VRF re-runs the
  import over the selected VPNv4 / VPNv6 routes for that VRF alone
  (`reimport_vrf_v4` / `_v6`): a route the new RTs match and the old did
  not is imported, with its label and its next-hop's transport as the
  ingest import sends them (none for a local VRF's own route, as the local
  leak sends it); a route the old matched and the new do not is withdrawn;
  the VRF's own routes are skipped. An export-RT re-tag re-runs the local
  leak for each re-tagged row (`releak_retagged_v4` / `_v6`): the sibling
  VRFs the old RTs selected and the new do not withdraw it, the ones the
  new RTs select import it; the re-tagged row also goes to the AddPath
  peers. An RTC member the route's RTs no longer reach is withdrawn the
  route if it holds it (`V4Batch::advertise` / `V6Batch::advertise` call
  their `withdraw`); AddPath peers already were, since #17. On the fix the
  eight gates and the control pass; each part undone on its own fails its
  own gate (import re-run v4 / v6, the own-route skip, the re-leak v4 / v6,
  the AddPath re-tag v4 / v6, the RTC withdraw v4 / v6). Both BDD
  features pass; the IPv6 twin's setup, which failed on `main`, passes on
  the fix too (3/3), consistent with the startup race above. The VRF /
  L3VPN / inter-AS / VPN features (`bgp_adv_interval_zero_vrf`,
  `bgp_evpn_srv6_type5`, `bgp_interas_option_a` / `_ab` / `_b` / `_c`,
  `bgp_mup_vrf_import`, `bgp_shard_addpath_vpnv4` / `_vpnv6`,
  `bgp_shard_sync_vpnv4` / `_vpnv6`, `bgp_vpnv4_rr_transit_label`,
  `bgp_vpnv6_rr_transit_label`, `bgp_vpnv6_transit_label_at_receive`,
  `bgp_vrf_dual_home`, `bgp_vrf_evpn_type5`, `bgp_vrf_neighbor_add_path`,
  `bgp_vrf_redistribute`, `bgp_vrf_self_network`, `bgp_vrf_show`,
  `bgp_vrf_vpnv4_export` / `_vpnv6_export`, `l3vpn_bgp_v4` / `_v6`,
  `l3vpn_dual_ce`, `l3vpn_static_v4` / `_v6`, `l3vpn_ospf_v4`) stay green.
- Review follow-up: received EVPN Type-5 routes import through the same
  IPv4 / IPv6 import RTs, but their selected paths live in
  `local_rib.evpn`, which the re-import did not walk — an added RT missed a
  held Type-5 route and a removed one left it imported. `reimport_vrf_v4` /
  `_v6` now also replay the selected received Type-5 routes of that family,
  skipping our own (typ `Originated`), which the ingest path leaves to the
  local leak too. Gates `type5_v4_import_rt_added_imports_the_held_route`,
  `type5_v4_import_rt_removed_withdraws_the_held_route` and their `type5_v6_`
  twins (each fails on `main` and without the Type-5 pass); control
  `import_rt_change_leaves_our_own_type5_to_the_local_leak` (fails without
  the `Originated` skip).
- Second review follow-up: a VPN route and a received Type-5 route can
  share `(RD, prefix)` — the key the VRF holds one imported path under,
  whichever table it came from — with different RTs. Switching the import
  RT from the Type-5 route's to the VPN route's replayed the VPN import and
  then the Type-5 withdraw for the same key, which erased the import. The
  re-import now collects both tables' paths per key: it imports each path
  the new RTs newly match and withdraws the key only when nothing matches
  any more. Gates `v4_rt_switch_from_type5_to_vpn_leaves_the_vpn_route_imported`
  and its `v6_` twin (the VRF's messages applied in order must leave it
  holding the VPN route; they fail on `main`, where the VRF keeps the
  Type-5 route, and with a withdraw whenever the old RTs matched).
- Third review follow-up: when both paths matched before and the Type-5
  route was imported last, removing only its RT left the VRF holding it —
  the VPN route's match did not change, so nothing was sent. Per key, when
  no path newly matches but one stopped matching, the re-import now sends
  a path that still matches (the one that stopped may be the one held).
  Gates `v4_rt_removal_switches_to_the_vpn_route_that_still_matches` and its
  `v6_` twin (fail on `main` and without that fallback).

### 25. P2 CONFIRMED (knob-gated), FIXED in #2441 — with `peer-sharding` at N=1 the session-up dump is never recorded in the PET's Adj-RIB-Out, so every dump-learned prefix is unwithdrawable

- `peer.rs:2193-2198` spawns the PET and then runs `route_sync`;
  `route_sync_ipv4` (`route.rs:15024-15040`) sends `RecordAdjOut` to the
  group task at gate-on and records main's `peer.adj_out`, but never the
  PET; the `ZEBRA_BGP_SYNC_CHUNK` cursor (`14902-14974`) records neither
  engine. `peer_egress.rs:245-255` `Engine::withdraw` sends only if its
  own `adj_out` held the prefix, and at PET-on every v4 withdraw goes via
  `fan_advertise_to_pets` (`route.rs:5173-5176`, `5210-5232`). The N>1
  twin records (`inst.rs:6778-6790`). `zebra-bgp-sharding.yang:75` makes
  `peer-sharding` a YANG knob with `rib-sharding` unset (N=1).
- Scenario: `router bgp sharding peer-sharding true`; peer B establishes
  after P is in the Loc-RIB and gets it from the dump; the upstream
  withdraws P; the PET finds no row and sends nothing; B forwards P to us
  forever. Only prefixes whose attributes changed after B came up are ever
  withdrawable.
- Fix direction: send the PET a `RecordAdjOut` per dumped prefix (or have
  the PET perform the dump).
- Re-read on `main`: still so. `route_sync_ipv4` records the group engine
  (at gate-on) and the peer's own Adj-RIB-Out, never the PET; the chunked
  dump (`route_sync_v4_chunk`) records neither engine — at gate-on group
  that is the same hole for the group engine. With the PET the missing rows
  also hide the dumped routes from `advertised-routes` / PfxSnt and from the
  PET's soft-out re-evaluation (a dumped route an out-policy change now
  denies is never withdrawn either).
- Gates (branch `bgp-pet-sync-adj-out`; each compiles on `main` and fails
  there, except the control). Unit, `bgp/tests/pet_sync_review.rs` (a child of
  `inst.rs`; the peer's PET is a real spawn, read back through
  `DumpAdjOut`): `the_session_up_dump_records_its_routes_in_the_peer_egress_task`,
  `a_route_from_the_session_up_dump_is_withdrawn_through_the_peer_egress_task`,
  `the_chunked_session_up_dump_records_its_routes_in_the_peer_egress_task`,
  `the_chunked_session_up_dump_records_its_routes_in_the_group_engine`;
  control `without_an_egress_engine_the_dump_is_recorded_on_the_peer`. BDD
  `bgp_peer_egress_sync_withdraw` (z2 runs `peer-sharding true` at N=1; z3
  comes up before z1's routes, z4 after): on `main` z2's
  `advertised-routes` for z4 lists neither route and z4 keeps them after z1
  withdraws them, while z3 loses them. IPv4 only — the PET's family.
- FIXED (#2441): both N=1 dumps
  (`route_sync_ipv4` and the chunked `route_sync_v4_chunk`) record each row
  they send in the egress engine that sends the peer's later withdraws
  (`record_sync_row_in_engine`): its update group's engine when that runs,
  else its PET — the precedence of the advertise path and of the N>1
  `DumpV4`, keyed on the engine's presence (it exists only while its gate
  is on). The peer's own Adj-RIB-Out is recorded as before. Verified: the
  5 unit tests pass and each of four mutations (no record in either dump,
  PET only, group engine only) fails its own gates; workspace clippy and
  the full unit suite stay green. BDD `bgp_peer_egress_sync_withdraw`
  passes, and `bgp_peer_egress_v4`, `bgp_peer_task_config_knob`,
  `bgp_network_origin_shard_pet`, `bgp_egress_group_task`,
  `bgp_egress_group_sharded`, `bgp_group_egress_nht_withdraw`,
  `bgp_shard_v4_sync` and `bgp_update_group_source_withdraw` stay green.
- Review round (FIXED in #2441; the reviewer's probe is now the gate
  `the_session_up_dump_is_recorded_in_the_group_engine_the_peer_joins`,
  which drives the real Established transition in a child test process with
  the group engine's gate on, and also checks the group's withdraw reaches
  the peer):
  - P2: the FSM runs the session-up dump (`route_sync`) before the peer
    joins its update group (`update_group::attach`), so the one-shot dump
    found no group engine to record into — the first member of a new group
    kept every route it learned from the dump. (The group recording the
    dump had before this branch had the same blind spot.) Right after the
    join, `record_session_up_dump_in_group_engine` records the rows the
    dump put in the peer's own Adj-RIB-Out in the group's engine; the
    chunked and N>1 dumps run after the join and have recorded nothing yet
    at that point. Without the call the gate fails; clippy, the full unit
    suite and eight PET / group / session BDD features stay green.

### 26. P3 CONFIRMED — VRF-imported rows tie-break on our router-id and RD registration order

- `vrf/inst.rs:2357-2385` builds imports with `router_id: self.router_id`,
  `ident: ORIGINATED_PEER`, `remote_id: import_id(rd)` (`2252`, RD
  registration order), and `stale: false` (`2385-2400`, v6 twin). Two
  dual-homed imports with equal attributes and no RR-stamped ORIGINATOR_ID
  (direct PE-PE iBGP) tie through (f)/(g) and are decided by which RD was
  seen first; a direct CE path is compared against our own identifier; a
  stale PE's import is not depreferenced against a fresh sibling-RD import
  and CE peers receive LLGR_STALE-tagged routes.

### 27. P3 CONFIRMED, FIXED in #2515 (bar two follow-ups) — Flowspec and SR-Policy egress skip the shared gates

- `route_update_flowspec` (`route.rs:11094-11150`) has no
  `community_suppresses_advertisement`, no LLGR gate in
  `route_advertise_flowspec_to_peers` (`11167`), no out-policy.
  `srpolicy_reflect` (`10516`) / `reflect_attr` (`sr_policy.rs:891`) honor
  NO_ADVERTISE only (NO_EXPORT leaks to eBGP), never call
  `ebgp_egress_aspath` (no local-AS prepend toward eBGP, RFC 4271 §5.1.2),
  and `route_sync_srpolicy` (`10862`) replays only local policies.
- Re-read on `main` (2026-10-13): Flowspec does prepend our AS toward
  eBGP now (`ebgp_egress_aspath` in `route_update_flowspec`); the rest
  stands. An out-policy bound on `flowspec-ipv4|ipv6` is stored and never
  applied (accepted but inert); inbound policy is not applied to either
  family either.
- Found while gating:
  - Flowspec: a peer the new best no longer reaches is `continue`d past in
    `route_advertise_flowspec_to_peers`, never withdrawn, so it keeps the
    previous flow spec; `route_sync` has no Flowspec step, so a peer that
    comes up after a flow spec was learned never gets it; and the
    per-neighbor `flowspec validation` knob cannot be set at all —
    `zebra-bgp-flowspec.yang` is not imported into `config.yang`, so
    `neighbor X flowspec validation false` is an unknown key.
  - SR Policy: our own policies (`srpolicy_origin_reach`,
    `route_sync_srpolicy`) go out with no AS_PATH at all — a missing
    well-known attribute, which RFC 7606 makes a treat-as-withdraw, and
    which a zebra-rs neighbor running `enforce-first-as` rejects — and with
    no LOCAL_PREF toward iBGP; an eBGP-learned policy is reflected to iBGP
    without LOCAL_PREF. Reflection is stateless (a policy not consumed here
    is not stored), so replaying reflected policies to a late peer needs a
    received-policy store first.
- Gates (branch `bgp-fs-srp-egress-gates`; each compiles on `main` and
  fails there). Unit, `bgp/tests/fs_srp_egress_review.rs` (a child of
  `inst.rs`; flow specs and policies arrive through `route_from_peer`, and
  what each neighbor is sent is parsed off its packet channel), each with
  an IPv4 and an IPv6 twin: Flowspec
  `flowspec_v4_with_no_advertise_is_sent_to_no_peer`,
  `flowspec_v4_with_no_export_stays_inside_the_as`,
  `flowspec_v4_stale_goes_only_to_llgr_peers`,
  `flowspec_v4_a_peer_the_new_best_does_not_reach_is_withdrawn`,
  `flowspec_v4_a_late_peer_is_sent_the_flowspecs_held`,
  `flowspec_v4_out_policy_applies`; SR Policy
  `sr_policy_v4_with_no_export_is_not_reflected_to_ebgp`,
  `sr_policy_v4_reflected_to_ebgp_carries_our_as`,
  `sr_policy_v4_from_ebgp_reflected_to_ibgp_carries_local_pref`,
  `sr_policy_v4_local_carries_an_as_path_and_local_pref` (origination and
  the session-up dump), `sr_policy_v4_a_late_peer_is_sent_the_policies_reflected_before`.
  Config, `bgp_neighbor_flowspec_validation_parses` (`config/manager.rs`).
  BDD `bgp_flowspec_egress` and `_v6` (a scripted iBGP reflector client,
  `tests/scripts/bgp_flowspec_send.py`, announces three rules — plain,
  NO_EXPORT, NO_ADVERTISE — through z1 to eBGP z2, iBGP z3 and a late eBGP
  z4, then re-announces the plain one with NO_ADVERTISE): on `main` z2 holds
  the NO_EXPORT and NO_ADVERTISE rules, z4 never gets the plain one, and z2
  keeps it after the re-announce. BDD `bgp_sr_policy_egress` and `_v6`
  (z1 originates one policy per consuming neighbor: z4 over direct eBGP, z3
  reflected by z2 onto eBGP — both running `enforce-first-as` — and z5,
  an iBGP neighbor of z2 that comes up later): on `main` z4 and z3 reject
  their policies and z5 never gets its own (the z5 half moved out with the
  replay follow-up, below).
- FIXED (#2515):
  - Flowspec: `route_update_flowspec` holds a path back on NO_ADVERTISE /
    NO_EXPORT (`community_suppresses_advertisement`) and on an LLGR-stale
    path toward a peer without LLGR (`llgr_blocks_advertisement`); a peer
    the build refuses is withdrawn the copy it holds
    (`advertise_flowspec_to_peer` → `withdraw_flowspec_from_peer`); the
    session-up dump gains a Flowspec step (`route_sync_flowspec`) that
    sends the flow specs the other peers were sent — the selected ones the
    last re-advertise decision found valid, kept in
    `LocalRibFlowspecTable::advertised` by `route_flowspec_propagate`,
    since validity reads the source's `flowspec validation` setting, which
    the dump cannot reach. `config.yang` imports `zebra-bgp-flowspec`, so
    the validation knob loads (`docs/schema-paths.txt` and the
    hand-maintained `docs/orphan-report.txt` updated; the audit
    follow-up in `bgp-config-audit-followups.md` marked done).
  - SR Policy: a reflected policy is held back from eBGP on NO_EXPORT /
    NO_EXPORT_SUBCONFED, carries our AS toward eBGP and LOCAL_PREF toward
    iBGP; our own policies (announce and session-up dump) get the per-peer
    egress attributes BGP-LS already had, through the shared
    `originated_egress_attr` (was `bgpls_egress_attr`). Its empty AS_PATH
    is now `As4Path::new()`: `As4Path::from(vec![])` is one AS_SEQUENCE with
    no ASNs, which the encoder keeps as a zero Path Segment Length — a
    malformed AS_PATH (RFC 7606 §7.2). BGP-LS did not leak it (its
    out-policy step drops the empty segment); SR Policy, calling the helper
    directly, would have.
  - Not in this fix (the user's scope A), gated and `#[ignore]`d:
    `flowspec_v4|v6_out_policy_applies` — Flowspec out-policy needs an
    attribute-only matcher (EVPN's model) and a call on what a prefix-set
    clause means for a flow spec; `sr_policy_v4|v6_a_late_peer_is_sent_the_policies_reflected_before`
    — reflection is stateless, so a replay needs a store of received
    reflectable policies (with withdraw tracking). The BDD shows the latter
    as a race: a reflected policy reaches only the neighbors up when it
    arrives, so `bgp_sr_policy_egress` brings z2–z3 up before z1
    originates.
  - Verified: 18 unit gates and a control
    (`flowspec_a_late_peer_is_not_sent_an_invalid_flowspec`) pass, 4
    ignored; the config gate passes; each of twelve mutations (no
    community gate, no LLGR gate, skip instead of withdraw, no dump, dump
    every selected rule, no YANG import, no SR-Policy community gate, no
    prepend, no iBGP LOCAL_PREF, raw attributes on announce, raw on the
    dump, the empty-segment AS_PATH) fails its own gates; workspace clippy
    and the full unit suite stay green. BDD `bgp_flowspec_egress` /
    `_v6` and `bgp_sr_policy_egress` / `_v6` pass (the latter twice; with
    the SR-Policy fix removed they fail at z4 and z3), and
    `bgp_sr_policy_bsid_forwarding`, `bgp_sr_policy_bsid_steering`,
    `bgp_ls_te_metric`, `bgp_rr_client_to_nonclient` / `_v6` and
    `bgp_ebgp_rr_attr_discard` / `_v6` stay green.

### 28. P3 CONFIRMED — family-specific next-hop divergences that commit silently

- LU4/LU6 ignore `next-hop-unchanged` and route-server-client
  (`13440-13447`, `13527-13533`); EVPN/MUP/FS ignore `next-hop-self` for
  iBGP; the YANG admits all knobs for every `afi-safi` name.
- v4-unicast/VPNv4 on a v6-only session: `local_addr_v4 = None` →
  `ctx.router_id` on the wire (`12838`) even when the router-id is not
  routable; the v6 builder refuses to emit `::` instead.
- VPNv6 over v4 transport uses the interface global v6 (`13036-13040`),
  not the RFC 4659 IPv4-mapped form LU-v6 uses (`13525`); with no global
  v6 the upstream next-hop is left untouched (`13062`).

### 29. P3 CONFIRMED, FIXED in #2517 and #2518 — ENHE member without an observed link-local is skipped at flush after Adj-RIB-Out recorded the send; gate-on engines ignore ENHE

- `update_group.rs:876-897` `continue`s per member when `enhe_v6` is
  `None` (asserted as intended by `flush_job_enhe_per_member_next_hops`),
  after `route.rs:5555` recorded `adj_out`; `inst.rs:4427-4435` only
  records the later `AddrAdd`, no re-advertise; the sync dump
  (`route.rs:15045-15053`) falls back to legacy encoding with
  NEXT_HOP = router-id. `group_egress.rs:309-313` and `peer_egress.rs`
  never compose an ENHE next-hop (env-gated).
- Re-read on `main` (2026-10-13): still so. The flush comment ("we'll
  re-cache on the next event arrival") promises a catch-up that does not
  exist — `RibRx::AddrAdd` only records the address. Every direct send
  (`route_sync_ipv4`, `route_sync_v4_chunk`, the soft-out send, the N>1
  `DumpV4` through `DumpParamsV4::enhe_v6`) takes a missing next-hop as
  "not extended next-hop" and falls back to the legacy NLRI with our
  router-id as the IPv4 NEXT_HOP. The window is any time BGP holds no
  link-local for the interface while the session is up: an address flap,
  or an `AddrAdd` that reaches BGP after the session came up.
- Gates (branch `bgp-enhe-link-local-flush`; each compiles on `main` and
  fails there, except the controls). Unit,
  `bgp/tests/enhe_link_local_review.rs` (a child of `inst.rs`; an unnumbered
  eBGP neighbor on interface 7 with RFC 8950 negotiated, in its update
  group; the flush job built and run in place; the address arrives as
  `RibRx::AddrAdd`):
  `a_member_skipped_for_want_of_a_link_local_is_sent_the_route_once_one_appears`,
  `the_session_up_dump_waits_for_the_link_local`,
  `the_chunked_session_up_dump_waits_for_the_link_local` (on `main` both
  dumps send the route with NEXT_HOP 10.0.0.9, our router-id); controls
  `with_the_link_local_known_the_route_goes_out_once` (and a repeated
  address event re-sends nothing) and
  `a_numbered_neighbor_ignores_link_local_events`. BDD
  `bgp_unnumbered_link_local_gap` (z1–z2 unnumbered over RA, z1's
  link-local pinned to fe80::1; z1 deletes it, announces a route, adds it
  back): on `main` z2 never gets the route, while a route announced after
  the re-add arrives and neither side shows a reset — so the failure is not
  a re-sync's doing. IPv4 only — the extended next-hop's family.
- Gates for the gate-on engines (with the fix, the user's scope A+B), in
  the same file, each in a child test process with one engine's switch on
  and the session brought up through the real Established transition:
  `the_peer_egress_task_sends_the_link_local_next_hop` /
  `the_group_engine_sends_the_link_local_next_hop` (on `main` both send the
  route with NEXT_HOP 10.0.0.9) and
  `the_peer_egress_task_catches_up_once_the_link_local_appears` /
  `the_group_engine_catches_up_once_the_link_local_appears` (on `main`
  both send the legacy form before any link-local exists).
- Reviewer follow-up on the fix (P2, the N>1 dump): the shards build
  `DumpV4` with the next-hop main resolved when it broadcast the dump, and
  main records the dump's rows only as the shards' acks arrive. An
  `AddrAdd` between the two re-sent an Adj-RIB-Out still without those
  rows; the acks then only recorded them, and a later address event finds
  the next-hop unchanged — the routes never went out. Gates, same file (a
  two-shard pool with the route in one shard's slice; the address reported
  between the broadcast and main taking the acks):
  `a_sharded_dump_in_flight_when_the_link_local_appears_is_sent` and, with
  an engine on, `the_peer_egress_task_sends_a_sharded_dump_in_flight` /
  `the_group_engine_sends_a_sharded_dump_in_flight` (before this, none sent
  the route; on `main` the shard sends the legacy form); control
  `a_sharded_dump_with_the_link_local_known_sends_once`.
- FIXED (branch `bgp-enhe-link-local-flush`):
  - `EnheNextHop` (`Off` / `Ready(next-hop)` / `Missing`) names the three
    cases the code had folded into an `Option`; `enhe_next_hop(peer,
    addrs)` computes it. Every direct send — the session-up dump, its
    chunked form, the soft-out send — and the N>1 `DumpV4`
    (`DumpParamsV4::enhe`) holds a route back while it is `Missing`
    instead of sending the legacy form with our router-id; the rows are
    still recorded (the shard still reports them).
  - The peer keeps the value (`Peer::enhe_next_hop`), refreshed at
    session-up and on every address event for its interface
    (`Bgp::enhe_next_hop_event`, on `RibRx::AddrAdd` / `AddrDel`). When it
    changes, the peer catches up (`Bgp::enhe_catch_up_v4`) through
    whichever egress owns it: main re-sends the peer's Adj-RIB-Out with a
    ready next-hop; the per-peer egress task (`Refresh`) or the group
    engine (`AddMember`) takes the new value, and main then asks it to
    re-send its own (`Resend`, a no-op while the next-hop is missing). Main
    alone decides when a re-send is due.
  - The dump barrier keeps the next-hop the N>1 dump was built with; when
    the last shard's ack is in and the peer's next-hop has changed since,
    the peer catches up once more, before End-of-RIB — every dump row is
    recorded by then, wherever the Adj-RIB-Out lives.
  - `SyncCtx::enhe` carries the value to the gate-on engines: the per-peer
    egress task encodes with it, and the group engine encodes per member
    (`send_route_to`: the shared legacy bytes, the member's own next-hop,
    or nothing while it has none). Both built the legacy form only.
  - The session-up End-of-RIB still goes out on time when routes are held
    back; the catch-up follows it.
  - Verified: the 10 gates and 3 controls pass, and a shard test pins the
    N>1 hold-back; each of sixteen mutations (no catch-up, `Missing`
    sending the legacy form, no refresh at session-up, the task's / the
    group engine's legacy encode, the task's / the group engine's missing
    re-send, a re-send on every event, main's missing re-send, the shard
    sending the legacy form, the new next-hop withheld from the task / the
    group engine, no catch-up at the dump's completion, a catch-up at every
    completion, the barrier forgetting the dump's next-hop) fails its own
    gates; workspace clippy and the full unit suite stay green. The full
    BDD suite at the default concurrency (32) passes, 381 of 381
    (`bgp_unnumbered_link_local_gap` included; on the gates alone it was
    380 of 381, that feature failing at its gap step); a throwaway copy
    with a `clear` showed `Last reset` on both sides, so the feature's
    no-reset checks are live.
- Second reviewer follow-up on the fix (P2, a flush in flight): the update
  group's flush runs on the blocking pool (`flush_ipv4`), and the job
  resolves each member's extended next-hop when it is built
  (`build_flush_job_ipv4`). An address event while the job is out made
  main re-send the Adj-RIB-Out with the new next-hop at once
  (`enhe_catch_up_v4`, `inst.rs:4443`), uncoordinated with
  `flush_inflight_ipv4`; the job, still writing, then announced its routes
  with the old one, and `flush_done_ipv4` replays only withdraws. The
  neighbor keeps the routes via a link-local that no longer exists. Main
  path only: the gate-on engines and the per-peer egress task send from
  one task in order. Gates (branch `bgp-enhe-flush-inflight`; each
  compiles on `main`), same file (the job built and the in-flight latch set
  as `flush_ipv4` does, the link-local replaced — `fe80::1` deleted,
  `fe80::3` added — then the job run and `FlushDoneIpv4` handed to main):
  `a_flush_in_flight_when_the_link_local_moves_does_not_have_the_last_word`
  (the job's `fe80::1`, then the catch-up's `fe80::3`; fails on `main`,
  where the wire order is `fe80::3`, then `fe80::1` — the reviewer's own
  probe); controls
  `a_flush_in_flight_with_the_link_local_unchanged_sends_once` and
  `losing_the_link_local_sends_nothing` (the address deleted, no new one:
  nothing re-sent, not the legacy form with our router-id — main's catch-up
  had that guard untested). No BDD twin: the window is the job's run on
  the blocking pool, microseconds wide, which a scenario cannot time;
  `bgp_unnumbered_link_local_gap` keeps covering the catch-up end to end.
- FIXED (branch `bgp-enhe-flush-inflight`), the reviewer's first remedy:
  - While the peer's IPv4 update group has a flush job out
    (`flush_inflight_ipv4`), main's catch-up parks the peer in the group
    (`UpdateGroup::enhe_resend_pending`) instead of sending.
    `flush_done_ipv4` sends it once every byte of the job is enqueued,
    after the parked withdraws and before any re-run, with the peer's
    next-hop as it is then (nothing while it has none; a peer that left
    meanwhile has an empty Adj-RIB-Out). The same shape as the parked
    withdraws (`withdraw_ipv4_deferrable`) and the members frozen for a
    move.
  - Main's re-send is one function, `update_group::resend_ipv4_enhe`,
    called by `Bgp::enhe_catch_up_v4` and by `flush_done_ipv4`.
  - Verified: the 16 gates and controls of `enhe_link_local_review_tests`
    pass; each of six mutations (no deferral; a deferral that also sends
    at once; no re-send at completion; a re-send to every member at
    completion; the re-send sending the legacy form without a next-hop;
    no re-send at all) fails its own gates; workspace clippy (and the
    `lua` feature's) and the full unit suite stay green. The full BDD suite
    at the default concurrency (32) passes, 381 of 381.
- Adjacent, open (PLAUSIBLE, read only): the soft-out re-send
  (`route_soft_out_peer_table`, `send_ipv4_direct`) is the same race in
  general form, not tied to the extended next-hop. An out-policy edit that
  leaves the group signature alone re-sends a member's routes directly
  while a flush job carrying the old policy's attribute may still be out;
  the job's bytes then land last, and the Adj-RIB-Out records the new
  attribute. Its withdraws are already parked (`withdraw_ipv4_deferrable`);
  its announces are not. Wants its own gate before a fix.

### 30. P3 CONFIRMED — `suppress-fib-pending` is bypassed by the N>1 session-up dump

- `shard/dispatch.rs:170-260` (`handle_dump_v4`) has no fib-pending gate
  and `DumpParamsV4` (`shard/msg.rs:230`) carries none; `route.rs:15605-15620`
  skips the gated N=1 dump when `v4_via_pool`. A new peer learns prefixes
  the dataplane has not confirmed; the later release re-sends them.
- Re-read on `main` (2026-10-14): still so. Every dump on main —
  `route_sync_ipv4`, its chunked form, `route_sync_ipv6` — skips a prefix
  `fib_pending_blocks_sync` reports held and leaves it to the release,
  which fans it to every Established neighbor. The holds live on main
  (`LocalRib::fib_pending`); `broadcast_dump_v4` sends the shards none of
  them, and `handle_dump_v4` walks its whole slice. With no forwarding
  plane that acknowledges installs (only the FPM client does), every hold
  runs to the 30-second deadline, so the window is real on a plain Linux
  dataplane too. IPv4 only: the pool serves plain IPv4 unicast, and the
  IPv6 session-up dump runs on main.
- Gates (branch `bgp-fib-pending-sharded-dump`; each compiles on `main`).
  Unit, `bgp/tests/fib_pending_dump_review.rs` (a child of `inst.rs`; a real
  two-shard pool with a held and a free prefix in one shard's slice and in
  main's replica; the session-up dump as the transition to Established
  starts it, `route_sync` and then `broadcast_dump_v4`, run to completion:
  main takes the pool's acks and runs its own cursor out, so a gate holds
  whichever path the dump takes; the release as the RIB reply handler runs
  it, then the group flush):
  `a_sharded_dump_holds_back_a_prefix_awaiting_the_fib` and
  `a_sharded_addpath_dump_holds_back_a_prefix_awaiting_the_fib` (on `main`
  the dump sends both prefixes); control
  `a_sharded_dump_sends_a_prefix_whose_hold_expired` (a hold past its
  deadline is not skipped, as on main's dumps). BDD
  `bgp_fib_pending_sharded_dump` (z1 with `rib-sharding 2` and
  `suppress-fib-pending`, z2 originating 10.30.10.0/24, z3 coming up while
  z1 holds it): on `main` z3 has the route 3 s after Established, while
  z1's summary still shows it held; the deadline's release, checked
  through `1 released by timeout`, then reaches z3.
- Reviewer round 1 (before any commit): the first cut handed the shards
  main's holds at broadcast time and had them skip those prefixes. That
  misses a best path a pool shard has just picked: main has no hold for it
  until it reduces that delta, so the dump sent the prefix and the reduce
  armed the hold behind it. Gates (each compiles on `main`):
  `a_sharded_dump_holds_back_a_best_path_main_has_not_reduced` and
  `a_sharded_addpath_dump_holds_back_a_best_path_main_has_not_reduced`.
  These send the UPDATE into the owning pool shard and start the
  session-up dump before main takes the shard's delta; main then takes the
  delta, then the dump's acks. An anchor checks that the reduce armed the
  hold. On `main` the dump sends both prefixes; the anchor holds.
- Reviewer round 2 (before any commit): the second cut had the shards
  report every row without sending under `suppress-fib-pending`, and main
  filter and send each shard's rows as it took the ack. That is exact on
  holds, since main has reduced the shard's earlier deltas by then. But
  main sent each slice in one go, without the shards' parking on the
  neighbor's egress backlog. A slow neighbor could then have the whole
  table queued toward it, and the encoding stalled main's loop. Control
  (passes on `main`, where the shards park):
  `a_sharded_dump_under_suppress_fib_pending_parks_on_a_backed_up_neighbor`.
  It holds the neighbor's egress depth over the high-water mark, runs
  main's cursor and takes whatever the pool has finished (the shard with
  an empty slice acks at once), checks that nothing goes out, then drains
  the queue and checks that the dump resumes.
- FIXED (branch `bgp-fib-pending-sharded-dump`), the third cut:
  - Under `suppress-fib-pending` at N>1, `route_sync` gives a new peer
    main's resumable IPv4 dump cursor over the read replica
    (`Ipv4SyncCursor`, driven by `drive_sync_v4`) instead of leaving the
    dump to the pool. `broadcast_dump_v4` stands down for a peer that has
    the cursor. With the knob off, the pool dumps as before.
  - The cursor was already the N=1 chunked dump (`ZEBRA_BGP_SYNC_CHUNK`),
    and it covers both reviewer rounds. Each chunk reads the replica and
    the holds live, and the reduce changes the two together. So a best
    path still on its way from a shard is in neither: the cursor sends the
    replica's earlier, confirmed state or nothing, and the reduce's hold
    then covers the new path until the release. Each tick parks on the
    neighbor's egress backlog against the same high-water mark the shards
    use. It also carries the extended next-hop, LLGR, AddPath, the
    egress-engine records and End-of-RIB, as at N=1.
  - What the pool would have done in parallel (the walk, the out-policy
    and the encoding) runs on main, chunked, for a neighbor that comes up
    while the knob is on. That is the price of exact holds: only main
    knows them.
  - Verified: the 4 gates fail on `main`; with the fix they and the 2
    controls pass. Each of five mutations fails its own gates: no cursor
    at N>1; the pool still dumping for a peer with the cursor; the cursor
    ignoring the backlog; the cursor not skipping held prefixes; the
    cursor skipping expired holds too. Workspace clippy (and the `lua`
    feature's) and the full unit suite (4001) stay green. The full BDD
    suite at the default concurrency (32) passes, 382 of 382
    (`bgp_fib_pending_sharded_dump` included: z3 lacks the route while z1
    holds it and gets it from the deadline's release).

### 31. P3 PLAUSIBLE — `multipath_eligible_agrees_with_is_better` (`route.rs:25609`) does not pin the lockstep property

- Two equal-cost fixtures only; a step added to `is_better` that both tie
  on, or one deleted from `multipath_eligible`, still passes. Needs pairs
  differing in exactly one ladder field each.

### 32. P3/P4 CONFIRMED (env-gated / cosmetic) — gate-on PET starves AddPath v4 peers and has no LLGR gate; VPNv6 AddPath never records `adj_out.v6vpn`

- `route.rs:4711-4714` returns before the AddPath fan under
  `ZEBRA_BGP_PEER_TASK`; `fan_advertise_to_pets` (`5191-5210`) iterates
  plain idents only; PET `Engine::advertise` (`peer_egress.rs:207-235`)
  never reads `rib.stale` (the recorded group-engine LLGR item's "every
  sibling has the gate" is wrong for the PET). VPNv6 AddPath
  (`5820-5835`, `13359-13372`) sends without recording; only
  `route_sync_vpnv6` (`15275`) records, so `advertised-routes` / PfxSnt
  drift (the recorded "plausible" item, confirmed display-only).
- The VPNv6 AddPath half is FIXED: `V6Batch::advertise_addpath` records
  each path under its path-id (review follow-up on #8); the PET half
  stands.

### Found while fixing #1 (FIXED — PR #2373, merged to `main` as `ba327126` on 2026-09-08: `try_dynamic_accept` now derives `peer_type` from the group's remote-as the way `interface_neighbor.rs` does; regression test `accepted_dynamic_peer_takes_its_type_from_the_group_remote_as` and `bgp_dynamic_neighbors` asserts `route_type eBGP` / `as_path 65001`)

- **P1 CONFIRMED (probe) — a dynamic listen-range peer is typed iBGP
  regardless of the group's `remote-as`.** `try_dynamic_accept`
  (`peer.rs:3770-3850`) builds the peer with `Peer::new`, which hard-codes
  `peer_type: PeerType::IBGP` (`peer.rs:1361`), and neither it nor
  `apply_inherited` re-derives the type from `remote_as` versus `bgp.asn`;
  the only derivation for dynamic peers is the group sweep in
  `config_neighbor_group_remote_as`, which runs on a later config change,
  never on accept. Probe: group `A remote-as 65002` under local AS 65001,
  range `10.1.0.0/24` bound to `A`, `try_dynamic_accept` with a loopback
  stream → `remote_as == 65002` but `peer_type == IBGP`. Consequences for
  every dynamic eBGP peer: the parser keeps its LOCAL_PREF (the #1 fix
  keys on the reader's `peer_type`), egress skips the AS_PATH prepend and
  the eBGP next-hop rewrite, its routes rank as iBGP (distance 200, the
  iBGP-to-iBGP rule blocks relaying them to iBGP peers, LOCAL_PREF is
  defaulted onto them) and the iBGP-only attributes are not stripped
  toward it. The dynamic-neighbor BDDs (`bgp_dynamic_neighbors`,
  `bgp_dynamic_nbr_policy`, `bgp_dynamic_nbr_md5`) all use an eBGP group
  but assert route presence only. Fix: derive `peer_type` in
  `try_dynamic_accept` exactly as `interface_neighbor.rs:188` does; the
  probe becomes the regression test.

### Found while fixing #12 (FIXED in #2418) — a route dropped by an inbound loop check leaves the neighbor's previous path installed

- `inbound_attr_checks` returns `None` — and the ingest simply returns —
  when the AS_PATH contains our AS (`aspath_own_as_loop`), when
  ORIGINATOR_ID is our router-id or CLUSTER_LIST contains it, and when
  the RFC 9234 OTC leak rule rejects the route. The UPDATE still replaces
  the neighbor's earlier path for the prefix (RFC 4271 §3.1: a route is
  withdrawn by "advertising a replacement route with the same NLRI"), and
  a replacement that is unusable (RFC 4271 §9.1.2 excludes a path with
  our own AS) must not leave the old one standing; FRR's `bgp_update`
  removes the existing path on its `filtered` exit. zebra-rs keeps it.
- Probe (kept out of tree): announce `10.12.9.0/24` with `65001 65009`,
  then with `65001 65100 65009` from the same neighbor (our AS 65100):
  the Loc-RIB still holds `65001 65009`.
- Fix direction: treat a failed inbound check like a policy deny — remove
  the neighbor's existing path for each prefix of the UPDATE (the
  enforce-first-as case now does exactly that via `treat_as_withdraw`).
- The same early return sat in every family: the three loop checks were
  repeated in the eight per-family ingest functions (IPv6 / VPNv6,
  labeled v4 and v6, EVPN, MUP, Flowspec, SR-Policy, BGP-LS), and the
  IPv6-unicast OTC deny had its own copy.
- Gates (branch `bgp-inbound-drop-implicit-withdraw`; each compiles on
  `main` and fails there, except the two controls). Unit, route.rs
  `inbound_drop_withdraw_tests`, all through `route_from_peer`:
  `own_as_loop_withdraws_the_previous_path_v4` / `_v6`,
  `originator_id_loop_withdraws_the_previous_path_v4`,
  `cluster_list_loop_withdraws_the_previous_path_v6`,
  `otc_leak_withdraws_the_previous_path_v4` / `_v6` (we are the Provider;
  the replacement carries OTC); controls
  `a_clean_replacement_replaces_the_previous_path` and
  `looped_update_still_records_rtc_membership`. BDD
  `bgp_inbound_loop_withdraw` and `_v6`: h1 (scripted, eBGP) → z1 (DUT)
  → z2. h1 re-announces its prefix with z1's AS in the AS_PATH, plus a
  control prefix in the same write. On `main` both twins fail: z1 keeps
  the replaced path, and (checked by hand on the kept topology) z2 keeps
  it too, since z1 never withdraws it downstream.
- FIXED (branch `bgp-inbound-drop-implicit-withdraw`): `route_from_peer`
  runs the three loop checks once per UPDATE (`inbound_loop_reject`,
  after the `local-as` prepend the own-AS budget counts), and a hit
  withdraws the UPDATE's reachable NLRI from the neighbor in every family
  — the traditional IPv4 NLRI and the MP_REACH through
  `withdraw_mp_reach` — except RTC, which never had loop checks and is
  processed as before (MUP has no withdraw arm, so a looped MUP UPDATE is
  dropped as before). The per-family copies are gone. An RFC 9234 leak
  (`OtcIngress::Deny`) now withdraws the prefix in both places it is
  checked: `inbound_attr_checks`' callers (IPv4 unicast, batch and
  single) and `route_ipv6_update`. On the fix the six gates pass;
  dropping the loop-check withdraw fails the four loop gates (and would
  accept looped routes), dropping the OTC withdraw fails the two OTC
  gates, and removing the RTC exemption fails its control.
- Same shape, left as is: `route_ipv6_update` still drops a SID-less
  IPv6 route from an `encapsulation-type srv6` peer without withdrawing
  that neighbor's earlier path.

### Below the cap (one line each, all read-confirmed)

- `apply_soft_in_peer` (`peer.rs:3842-3890`): with
  `soft-reconfiguration inbound` set, an inbound policy edit on
  v6/VPNv6/LU/EVPN replays nothing and also skips the ROUTE-REFRESH
  fallback, so it is silently ineffective until reset; without
  soft-reconfig the refresh makes it work.
- `DumpBarrierV4` (`inst.rs:640-700`) is never cancelled on peer-down;
  after a fast bounce the old dump's acks record phantom rows into the
  reused slot and emit a premature ipv4-unicast EoR on the new session
  (`inst.rs:6794-6797`).
- `flush_done_ipv4` (`update_group.rs:1095-1140`) drops deferred
  withdraws for members that left the group mid-flight;
  `reassign_all_update_groups` (`config.rs:190-209`) moves Established
  peers whose `adj_out` row `V4Batch::withdraw` already removed, so the
  withdraw is lost. (The regroup half is closed by #4's helper, which
  never moves a peer out of a group with a flush in flight or withdraws
  deferred; the session-bounce drop is by design, the re-sync starts
  from scratch.)
- `allowas-in` / `enforce-first-as` edits (`config.rs:913`, `1080`) run no
  soft-in; policy-out edits replay v4/v6/VPNv4/EVPN (v6 added by the #4
  fix; LU and VPNv6 still not) and are not family-scoped
  (`route.rs:6801-6826`); accepted-but-inert: neighbor
  `enabled`, `vpnv6 next-hop-self|unchanged`, `evpn next-hop-self`,
  `labeled-unicast next-hop-unchanged`.
- `peer.counter[BgpType::Update].sent` is never incremented (`peer.rs`
  bumps the sent counter only for OPEN, NOTIFICATION, KEEPALIVE and
  ROUTE-REFRESH; the received side counts every type), so the neighbor
  detail's "Updates: sent" column and the summary's `MsgSent` never see
  an UPDATE — a re-send loop of tens of thousands of UPDATEs per second
  reads as zero on the sender. Found while gating #6.
- `show bgp -j` (`show.rs:986`, `render_unicast_table`) stamps
  `best: true` on every row, so the JSON table cannot say which of a
  prefix's candidates was selected; the per-prefix `bgp_route_json`
  reports the real flag. Found while writing the LOCAL_PREF BDD: a
  best-path assertion on the JSON passed against the wrong candidate.
- `mirror_v4_delta` (`route.rs:4806-4822`) never refreshes
  `nexthop_reachable` on main's `v4.0` replica for NHT re-evaluations, so
  `show bgp ipv4` shows stale reachability at N>1 (cosmetic).
- (From the parallel review, gate-on only, PLAUSIBLE here) group engine
  split-horizon: when member A becomes the source of a prefix's new best,
  `group_egress.rs:275-320` fans the new bytes to everyone but A and never
  withdraws the previous advertisement from A, so A keeps the old path.
- Empty per-RD Loc-RIB tables also leak on the remove/NHT paths
  (`shard/mod.rs:307,384`, `inst.rs:5759,5767`, `route.rs:3465,3494`),
  extending the recorded `entry(rd).or_default()` item.
- `vpnv4_service_label` (`route.rs`) and the labeled-unicast builders
  fall back to the received label (LU: implicit-null) when the next-hop
  is rewritten to self but the row has no local label yet (no dynamic
  block bound): the peer then pushes a label the transit holds no ILM
  for. The VPNv6 twin now withholds the row instead (fix of #8, review
  follow-up); the v4 and LU paths still send the unsafe fallback until
  `label_block_arrived` reconciles.
- EVPN candidates' `nexthop_reachable` is stamped once at ingest from the
  NHT cache (`nht_track_received`, Type-5 only) and never refreshed: the
  NHT re-evaluation's EVPN arm (`inst.rs`, `NhtDep::Evpn`) only
  re-selects, unlike every unicast/VPN arm which calls
  `set_nexthop_reachable` first. Reachability is the first comparison in
  `is_better`, so a candidate that arrives before its next-hop resolves
  (a brand-new next-hop answers `reachable = false`) loses to one that
  arrives after its own next-hop resolved, regardless of LOCAL_PREF, and
  wins again only when it happens to be re-ingested. Found while gating
  #7: on `main` the reflector's Adj-RIB-Out toward the AddPath leaf held
  both VTEPs' rows although the fan-out sends the selected path only,
  which needs the best to have flipped to the later VTEP at least once;
  this staleness, with each VTEP re-advertising its Type-5 after
  importing the other's, is the mechanism that fits (not instrumented).
  Fix direction: refresh the EVPN table in the NHT arm as the other
  families do, or drop reachability from EVPN selection entirely (the
  review already records that EVPN egress is not NHT-gated).
- (Found while fixing #5) `V4Batch::advertise` and `V6Batch::advertise`
  record the group-mate's Adj-RIB-Out row with `AdjRibTable::add`, which
  keys Out rows by local id, so a best-path flip to a path with a
  different local id appends a second row instead of replacing the first;
  `record_out` exists for exactly this and the sync and soft-out paths use
  it. Shared by both families, not reproduced on the wire.

### Gaps (not bugs, consequences only)

- RFC 4271 §9.1.2.2 step (e), IGP metric to the next-hop, is absent (NHT
  knows reachability only): with two PEs reflecting equal-attribute paths
  the exit is the lowest ORIGINATOR_ID, not the nearest, and multipath can
  bundle a far PE with a near one. RFC 4456 §9 cluster-length step is
  commented out (`route.rs:2375-2389`), churn only.
- `neighboring_as()` (`crates/bgp-packet/src/attrs/aspath.rs:851`) skips a
  leading AS_SET, so MED is compared between `{a,b} c` and `{d} c`; FRR
  treats a leading set as non-comparable. AS_SET is deprecated.

## Verified sound (so it is not re-checked)

- AS_PATH `length` is recomputed after every inbound rewrite (parse, AS4
  merge, local-as ingress prepend, policy prepend, `replace_as_mut`);
  AS_SET counts 1, confederation segments 0; allowas-in occurrence and
  origin modes.
- Shard and main select through the same `is_better`; implicit replace
  rides `selected` with attr-pointer dedup; AddPath change rides `added`.
- `update()` local_id reuse: replaced rows keep their id, new ids are
  allocated after extraction; on v4-unicast the exact-id withdraw is
  immediate or replayed before the re-run flush, so a reused id's withdraw
  precedes its announce.
- Every `remove()` caller runs `select_best_path`, which reclaims empty
  prefix entries; missing MED = 0; `weight` is never wire-derived.
- Batch precompute and apply pick the same canonical member (first
  non-source, non-LLGR in ident order): no stale seeded memo.
- `local_addr` comes from the socket before `attach`; `router_id`,
  `srv6_ipv6_export`, `as_sets_withdraw`, `interface_addrs` are
  instance-global; `remote_as` reaches the transform only through knobs
  that are in the signature; `route_server_client` is in the signature
  and folded into `unicast_next_hop_unchanged`.
- Flush reads `as4` / `extended_message` from the group signature; per-NLRI
  split-horizon, per-member LLGR, per-member ENHE next-hop shape.
- VPNv6 rows always carry `BgpNexthop::Vpnv6`, so the v6 SRv6 Prefix-SID
  strip and strict-encap gate never touch VPNv6.
- Negotiation: AddPath send gated on `addpath_send_implemented` in the
  OPEN and in `cap_addpath_recv`; `membership_enroll` recomputes per
  session; the PET is dropped on leaving Established and re-spawned with
  the new session's AddPath flag.
- v6-unicast and LU event loops read the full candidate table and diff
  `adj_out` ids (the 2026-06-14 fix holds); sync and event tables agree for
  v4, v6, VPNv4, VPNv6.
- N>1 DumpV4 versus a concurrent withdraw: one FIFO result channel
  (`shard/pool.rs:49-65`), shard-ordered DumpV4 → Withdraw, and
  `process_shard_result` peels `DumpDoneV4` before reducing
  (`inst.rs:6740-6800`); the earlier note about an adj_out-miss window
  does not hold on `main`.
- Peer-down at N=1 and N>1: `route_clean` / `handle_peer_down` withdraw
  every family including AddPath, clear all per-family `adj_out`, VPN/EVPN
  caches and timers, `rtcv4/6` / `eor`, drop the PET, clear `sync_v4`,
  detach after clean; slot reuse purges membership.
- ORIGINATOR_ID set-once + CLUSTER_LIST prepend and the eBGP strip are
  byte-identical across v4, v6, LU, EVPN, MUP, FS, SR; split-horizon and
  the iBGP-iBGP gate identical in all builders; NO_ADVERTISE/NO_EXPORT
  gate before out-policy in v4, v6, VPN, LU, EVPN, MUP; LLGR §4.3 gate on
  every AddPath advertise and sync path.
- `route_clean` covers v4/v6/VPNv4/VPNv6/EVPN/MUP/LU4/LU6/Flowspec/BGP-LS
  Adj-RIB-In and -Out, the VPN/EVPN caches and `rtcv4/rtcv6`.
- Codec: EVPN MP_REACH next-hop on a v6 session is 16 bytes; LU-v4 over
  v6 emits a 16-byte next-hop; LU-v6 over v4 uses the 6PE mapped form;
  VPNv4 SRv6 rows keep the locator next-hop in both builders.
- `maximum-paths` changes re-select and re-install the FIB for every
  v4/v6 prefix; RD change / VRF delete / `no afi-safi vpnv4` /
  `label-mode` change purge old exports and withdraw from PE peers and
  sibling VRFs; `local-as`, `otc-local-role`, `route-server-client`,
  `ttl-security`, `ebgp-multihop` and (since #2375)
  `route-reflector-client` changes bounce the session.
- No crafted-UPDATE panic in the selection or ingest code.

## Test and BDD gaps this review exposes

- Closed by #2375 (`bgp_rr_client_to_nonclient`, `_v6`: reflector, two
  clients, two non-clients, the full RFC 4456 §6 matrix plus withdraw):
  no RR BDD had a non-client iBGP neighbor receiving a client's route.
- Next-hop half closed by #2376 (`bgp_update_group_next_hop_knobs`,
  `_v6`), out-policy half by #2377 (`bgp_update_group_live_policy_out`,
  `_v6`: a policy bound on one member of a shared group while every
  session is up, in both leak directions).
- LOCAL_PREF half closed by #2372 (`bgp_ebgp_local_pref_ignore`, `_v6`,
  and the `update.rs` codec tests incl. the malformed case); no test
  feeds ORIGINATOR_ID / CLUSTER_LIST from an eBGP peer (#11).
- Closed by #2373: the dynamic-neighbor BDDs asserted route presence
  only; `bgp_dynamic_neighbors` now checks the session type and the
  AS_PATH prepend.
- No selection test uses three candidates with mixed neighbor ASes and
  MED, or re-feeds an unchanged route.
- No test asserts which path a plain peer is advertised under
  `maximum-paths`.
- EVPN half closed by #2380
  (`bgp_evpn_addpath_flip`, `_v6`: two VTEPs under one RD, a reflector
  with AddPath send toward a leaf, VTEP A's daemon stopped; unit module
  `evpn_addpath_fanout_tests`); LU half closed on branch
  `bgp-lu-addpath-dedup` (`bgp_lu_addpath_resend`, `_v6`: two mutual
  AddPath labeled-unicast peers, messages received sampled over ten
  seconds). Was: no EVPN AddPath test with two candidates and a flip; no
  LU AddPath test with two mutual AddPath peers.
- No LLGR/PIC test for VPNv6 or EVPN stale expiry, and no GR test where
  the ipv4-unicast EoR arrives before the VPNv4 refresh.
- `signature_fields_each_distinguish` cannot catch a field that does not
  exist; a complementary test should assert that every peer field
  `sync_ctx()` / `route_update_ipv6` reads is either in the signature or
  instance-global.

## Probes

The failing probe tests that pin findings 1, 2, 3, 4, 5, 6, 10, 11, 12,
14 and 15 live in one `#[cfg(test)] mod adversarial_probe_tests` that was
appended to `zebra-rs/src/bgp/route.rs` during the review and removed
afterwards; the module is saved as `adversarial_probe_tests.rs` in the
review session's scratchpad and is written against the helpers already in
`route.rs` (`Peer::new`, `PeerMap`, `membership_enroll`,
`update_group::attach`, `route_advertise_to_peers*`, `LocalRibTable`).
Each probe asserts the RFC-conformant outcome and fails on `main`; they
are the starting point for the regression tests of the corresponding
fixes. Twelve of the thirteen probes failed on `2f1e9a09`; the v4
control for finding 5 passes, which is what isolates the v6 drift. The
#1 and #2 probes are superseded by in-tree regression tests
(`local_pref_from_ebgp_peer_is_discarded` and siblings in
`crates/bgp-packet/src/update.rs`; `rfc4456_reflect_stamp_tests` in
`route.rs`) and pass on `main` since #2372 / #2375; the listen-range
probe became `accepted_dynamic_peer_takes_its_type_from_the_group_remote_as`.
The #3 probes (`probe_f1_*`, `probe_f1c_*`) are superseded by
`update_group_next_hop_knob_tests` in `route.rs` and
`unicast_next_hop_knobs_shard_only_their_family` in `update_group.rs`,
which pass on `main` since #2376. The #4 probe
(`probe_a2_out_policy_bound_live_leaks_through_group_memo`) is superseded
by `binding_an_outbound_policy_on_an_established_peer_regroups_it_at_once`
in `config.rs` and the `regroup_*` tests in `update_group.rs`, which pass
on `main` since #2377. The #5 probe
(`probe_a1_v6_source_member_withdraw_clobbers_sibling_pending_advertise`)
is superseded by
`v6_source_member_withdraw_keeps_the_group_mates_pending_advertise` in
`route.rs`, which passes on `main` since #2378.
