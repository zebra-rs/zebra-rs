# BGP BMP — follow-ups not fixed

Status as of 2026-12-09. Every phase of `bgp-bmp-plan.md` is merged (the
last, 6b and 6c, in #2845); SR Policy and route target membership are left
out of BMP by decision. This file lists what was found along the way and
**not fixed**: limits of the BMP sender itself, and defects of the BGP
speaker that BMP made visible. Each entry says how it was found — *seen*
(in a run) or *read* (in the code, not reproduced) — and where to start.

Features deferred by design (Route Mirroring, a passive listener, the
pre-policy Adj-RIB-Out, filters, TLS, …) are in §9 of the plan, not here.

## 1. BMP sender

### 1.1 Adj-RIB-Out under the egress tasks (phase 6c)

- **A regroup leaves routes at the station.** A neighbor that moves to
  another update group is told the new group's whole table (`AddMember`
  walks it), but a route the old group sent it and the new group does not
  hold is not withdrawn at the station. What the regroup itself sends the
  neighbor was not checked either. *Read.* Start: `group_egress.rs`
  `RemoveMember` / `AddMember`, `bmp/egress.rs` `SentLog::forget`.
- **The per-peer egress task is fanned only plain neighbors.** A neighbor
  with ADD-PATH send gets no PET fan, so under `sharding peer-sharding` its
  task holds — and BMP reports — whatever it is given. Pre-existing; BMP
  only mirrors it. *Read.*
- **Reports can trail the UPDATE.** The task sends on the instance's
  bounded queue with a reserved permit, polled after its deltas: under
  steady churn with a full queue the station is told late (what it is told
  is read from the table when sent, so it is current). By design; no
  bound measured.
- **First statistics round after the tap** may leave IPv4 and statistic 15
  out (the task has not counted yet). By design.

### 1.2 Adj-RIB-Out of the other families (phase 6b)

- **VPN label follows today's knobs.** The label is worked out when the
  route is reported (`adj_rib_out::SentAs`), from the neighbor's knobs as
  they are then: a knob changed without the route being sent again
  reports a label the neighbor does not hold, until it is sent. *Read.*
- **EVPN MAC/IP VNI under an RT-rewriting policy.** The VNI falls back to
  the route target in the row's post-policy attributes, so an outbound
  policy that rewrites route targets could make the reported VNI differ
  from the one sent. *Read.*

### 1.3 Adj-RIB-Out, phase 6a

- **A row is written when the route is queued**, up to the MRAI before
  its UPDATE leaves; at shards > 1 the IPv4 dump of a new session writes
  its rows after the bytes.
- A route put in and taken out within one turn is reported as a bare
  withdraw.
- AS numbers are written with four octets whatever the session
  negotiated (as in the other views).
- The End-of-RIB the router sends the neighbor is not passed on.
- `note_all` of a very large table (Peer Up, RFC 8950 next-hop change) can
  overrun the 65,536-entry queue → reset and dump.
- A dump taken while an `interface-neighbor` has no RFC 8950 next hop
  reports nothing of IPv4, though the neighbor may still hold what it was
  sent before.
- A VRF's task has no RFC 8950 catch-up of its own (`enhe_catch_up_v4` is
  the BGP task's). *Read; not run.*
- Main's `peer.adj_out.v4` is a stale shadow under the egress models, and
  `show_bgp_advertised` (`show.rs`) reads it directly. *Read.*
- A row is recorded even when the peer is in no update group or its RFC
  8950 next hop is `Missing`. *Read.*
- Both egress engines' `record_adj_out` (`peer_egress.rs`,
  `group_egress.rs`) still `add` rather than replace — the one-path defect
  fixed for the BGP task may exist there too; labeled-unicast sync uses
  `add` on an empty table. *Read; not checked live.*
- Stale header comments in `peer_egress.rs`, `group_egress.rs`,
  `update_group.rs`.

### 1.4 Other views

- **Post-policy Adj-RIB-In (4a):** withdrawals of a session that ended are
  left behind when the neighbor is back before the workers answered (the
  mirror carries no epoch).
- **VRFs with the same `rd`** are one VRF to a station: of two neighbors
  at one address in them only the session that came up last is followed.
  Nothing rejects a duplicate `rd` in the config. Documented in the book.
- **No End-of-RIB for a neighbor that comes up after the BMP session
  opened.** Open question: forwarding the neighbor's own End-of-RIB would
  be the way.
- **Not covered by a test:** Peer Down of a deleted `interface-neighbor`;
  a station that stops reading, in BDD (unit-tested only).

## 2. BGP defects BMP made visible

These are behaviour changes of the speaker; each needs a go-ahead.

- **No NOTIFICATION on `clear bgp`, `enabled false` or a config reset**
  (`Event::Stop` → `fsm_stop`, `peer.rs`): BMP reports reason 2, and a
  zebra-rs neighbor's clear as reason 4. Only hold-timer expiry, an UPDATE
  error and `maximum-prefix` send one. *Seen.*
- **`route_soft_in_peer` replays IPv4 unicast and VPNv4 only**, not IPv6
  unicast. *Read.*
- **A replaced `router-id` is delete-then-set inside the commit**, so the
  RIB-derived id is live for a moment; BMP waits for the commit, other
  users of the router-id see it. *Read.*
- **ADD-PATH sender does not send a changed `network`.** *Seen*
  (2026-12-07); repro in the auto-memory note of that name.
- **An EVPN route the router turns down leaves the Adj-RIB-In.** Inbound
  policy denies it (an unbound-but-named policy counts:
  `route_apply_policy_in_evpn` returns `None`), or its next hop is one of
  the router's own VTEPs (`evpn_nexthop_is_self`): `route_evpn_update` →
  `route_evpn_withdraw` → `adj_in.remove_evpn`, unlike every prefix
  family. `received-routes` does not list it, soft-in cannot bring it back
  after a policy change, and BMP pre-policy says announce then withdraw
  (pinned by a unit test, documented in the YANG and the book). *Seen.*
- **SRv6 VPN label (RFC 9252 §5.1).** When the SID is not transposed the
  label field should be Implicit NULL; the sender writes 0
  (`vpnv4_service_label` → `rib.label.unwrap_or_default()`). BMP mirrors
  the sender. *Read.*
- **6PE route never selected.** An IPv6 labeled route learned over an IPv4
  session (next hop `::ffff:a.b.c.d`) is registered with next-hop tracking
  as an IPv6 next hop and never resolves, while `show bgp
  labeled-unicast` prints it `*>` (`*` hard-coded, `>` is `best_path`, set
  before the NHT gate in `select_best_path`). *Seen.*
- **Labeled withdraw label.** The sender withdraws a labeled route with
  `Label::default()` = 0x000001; RFC 8277 §2.4 says 0x800000 (receivers
  ignore it). *Read.*
- **Flow Specification under ADD-PATH.** The Loc-RIB key includes the
  received path id, so one flow specification under two ids is two best
  routes, each propagated; `withdraw_flowspec_from_peer` looks the
  Adj-RIB-Out up under the Loc-RIB key while `advertise_flowspec_to_peer`
  stored it under `out_nlri` — with a received id ≠ 0 the withdrawal is
  probably never sent. Under ADD-PATH send the row is keyed with
  `id = local_id` while the withdraw path looks it up as passed. *Read.*
- **`BgpLsNlri::parse` ignores a negotiated ADD-PATH**, which can be
  configured for any family. *Read.*
- **A zero-length AS path segment is accepted**; RFC 7606 §7.2 says
  treat-as-withdraw. *Read.* (The sender side — an originated BGP-LS
  object with an empty segment — was fixed in #2836.)
- **MUP:** `route_sync_mup` sends to an ADD-PATH-send MUP peer without a
  path id; a neighbor's MUP `add-path` is stored under IPv4 MUP only; a
  VRF's MUP mirror may keep a stale candidate. *Read.* Deleting the third
  PFCP session of a UE withdraws the UE's ST1 although two earlier
  sessions of that UE remain on the controller. *Seen.*
- **SR Policy:** early returns leave an earlier candidate. *Read.*
- **IS-IS seen in a BMP feature:** a router whose only IS-IS interface is
  `lo` has an empty database after 60 s. *Seen; not investigated.*

## 3. Documentation — fixed 2026-12-09

- The doc comments of `show_bgp_flowspec` (`show.rs`) and
  `route_flowspec_update` (`route.rs`), and the module doc of
  `bgp/flowspec.rs`, said there is no flow specification Loc-RIB and
  nothing is validated or re-advertised; they now say what is done and
  what is not (install, re-validation, rule c). The End-of-RIB comment
  in `route.rs` gave a stale reason for the missing graceful-restart
  sweep; it now names the missing `eor_stale_expire` arm.
- RFC 9552 citations corrected against the RFC text: the next hop
  (`route.rs`, `show.rs`) is §5.5, not §5.1; the BGP-LS Attribute
  (`bgpls_attr.rs`, `bgp_attr.rs`, `show.rs`) is §5.3, its Node / Link /
  Prefix TLVs §5.3.1–5.3.3 (`bgpls_attr.rs`, `isis/bgp_ls.rs`), the IGP
  Metric TLV §5.3.2.4; the MP_REACH format (`mp_reach.rs`) is §5.2. The
  quote of §5.1 in `bgpls_attr.rs` is now the RFC's own words.
- Appendix B has rows for RFC 8955, 8956 and 9117.

## 4. Not run

- A mutation pass for 5c-4b, the Adj-RIB-Out one-path fix, 6a, 6d, 6b and
  6c (stopped earlier for low memory; run only on request).
- Interop with a real collector (goBMP, OpenBMP) — for any phase.
- Live: an ADD-PATH neighbor under either egress task; a regroup; an
  `interface-neighbor` under the tasks; either task in a VRF; a VPN route
  passed between ASes; an outbound policy on the 6b families.
- The new 6c BDD features against the 6b build (a control).
