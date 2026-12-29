//! [`BgpShard::handle`] — the shard's message dispatcher (RIB sharding
//! plan B.3, sync-dispatch form).
//!
//! The route pipeline applies ingest to the shard-scope Loc-RIB by
//! building a [`ShardMsg`], calling [`BgpShard::handle`] synchronously,
//! and acting on the returned [`ShardOut`] delta — instead of poking
//! the tables inline. `handle` is the *shard half* of the pipeline:
//! Adj-RIB-In store, attribute intern, Loc-RIB update + best-path, and
//! the per-route label. The peer checks, inbound policy, NHT
//! registration, advertise fan-out, and FIB install stay in main and
//! run off the delta (see [`super::msg`]).
//!
//! This keeps the table ops behind the same protocol a future shard
//! *task* would speak, so C.1 (real N>1 parallelism) is a mechanical
//! cutover — `shard.handle(msg)` becomes `shard_handle.request(msg)
//! .await` — without re-deriving the pipeline split.

use std::sync::Arc;

use bgp_packet::{Ipv4Nlri, Ipv6Nlri, RouteDistinguisher};
use ipnet::Ipv4Net;

use super::super::route::{BgpRib, same_candidate};
use super::msg::{
    LuNlri, ShardMsg, ShardOut, ShardRouteBatchV4, ShardUpdateLu, ShardUpdateV4, ShardUpdateV6,
};
use super::{BgpShard, ShardNht};

/// Re-poll interval while a `DumpV4` parks on the Tier-1b egress gauge
/// (mirrors the main-loop cursor's `SYNC_PARK_MS`). The shard blocks the
/// thread here; the writer drains the queue meanwhile.
const DUMP_PARK_MS: u64 = 20;

impl BgpShard {
    /// Apply one message to the shard's owned state, returning the
    /// deltas main must act on. Labels a message mints come from the
    /// shard's own [`ShardLabelPool`](super::ShardLabelPool). `Show` /
    /// `Shutdown` carry no table op and return nothing here.
    pub fn handle(&mut self, msg: ShardMsg) -> Vec<ShardOut> {
        match msg {
            ShardMsg::UpdateV4(u) => self.handle_update_v4(u),
            ShardMsg::RouteBatchV4(b) => self.handle_route_batch_v4(b),
            ShardMsg::WithdrawV4 {
                ident,
                rd,
                nlri,
                rib_in,
            } => {
                // Drop the Adj-RIB-In row first, exactly as the
                // synchronous `route_ipv4_withdraw` does on `bgp.shard`,
                // then re-run best-path off the Loc-RIB removal. Remove the
                // Loc-RIB row here (rather than letting `best_path_delta_v4`
                // do it) so the Lua withdraw hook can read the removed
                // row's stored attrs — the N>1 counterpart of the
                // synchronous path's hook; the rows are then handed to
                // `best_path_delta_v4` as the already-removed set.
                if rib_in {
                    self.adj_in_remove_v4(ident, rd, nlri.prefix, nlri.id);
                }
                let removed = self.remove(rd, nlri.prefix, nlri.id, ident);
                // Nothing of this peer's was in the Loc-RIB: the selection
                // is unchanged, so report no delta (main would otherwise
                // reinstall the FIB and re-advertise) — the N>1 twin of the
                // guard in `route_ipv4_withdraw`.
                if removed.is_empty() {
                    return Vec::new();
                }
                #[cfg(feature = "lua")]
                if rd.is_none()
                    && let Some(gone) = removed.first()
                {
                    let peer = crate::script::PeerView {
                        remote_as: 0,
                        local_as: 0,
                        remote_id: gone.router_id,
                        local_id: std::net::Ipv4Addr::UNSPECIFIED,
                        remote_address: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                        state: String::new(),
                        is_ibgp: matches!(gone.typ, super::super::route::BgpRibType::IBGP),
                    };
                    crate::script::loc_rib_withdraw_v4(
                        ipnet::IpNet::V4(nlri.prefix),
                        &gone.attr,
                        &peer,
                    );
                }
                vec![self.best_path_delta_v4(ident, rd, nlri, removed)]
            }
            ShardMsg::OriginateV4 {
                prefix,
                remote_id,
                attr,
                weight,
                withdraw,
            } => self.handle_originate_v4(prefix, remote_id, attr, weight, withdraw),
            ShardMsg::UpdateV6(u) => self.handle_update_v6(u),
            ShardMsg::WithdrawV6 { ident, rd, nlri } => {
                vec![self.best_path_delta_v6(ident, rd, nlri, Vec::new())]
            }
            ShardMsg::UpdateLu(u) => self.handle_update_lu(u),
            ShardMsg::WithdrawLu { ident, nlri } => {
                vec![self.best_path_delta_lu(ident, nlri, Vec::new())]
            }
            ShardMsg::PeerDown { ident } => self.handle_peer_down(ident),
            ShardMsg::SoftInV4 { ident, from_client } => self.handle_soft_in_v4(ident, from_client),
            ShardMsg::PolicyReplace { ident, policy } => {
                self.set_in_policy(ident, policy);
                Vec::new()
            }
            ShardMsg::MultipathResyncV4 { cfg } => self.handle_multipath_resync_v4(cfg),
            ShardMsg::ReselectUntrackedV4 => self.handle_reselect_untracked_v4(),
            ShardMsg::NexthopReachableBatchV4 { nlris, nh, state } => {
                let mut outs = Vec::with_capacity(nlris.len());
                for nlri in nlris {
                    outs.push(self.reeval_nexthop_v4(nlri, nh, state));
                }
                outs
            }
            ShardMsg::DumpV4 {
                req_id,
                ctx,
                params,
            } => self.handle_dump_v4(req_id, ctx, params),
            ShardMsg::DumpAdjInV4 { ident, reply } => {
                // A2 ⑤ — reply with this shard's slice of peer `ident`'s
                // IPv4-unicast Adj-RIB-In (the prefixes that hash here);
                // main merges the N replies for `show … received-routes`.
                let slice = self
                    .adj_in(ident)
                    .map(|a| {
                        a.v4.0
                            .iter()
                            .map(|(prefix, ribs)| (*prefix, ribs.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                let _ = reply.send(slice);
                Vec::new()
            }
            ShardMsg::BmpReceivedV4 { run } => {
                self.bmp_received
                    .set_enabled(crate::bgp::bmp::BmpFamily::Ipv4, run.is_some());
                if let Some(run) = run {
                    self.bmp_run = run;
                }
                Vec::new()
            }
            ShardMsg::BmpPeer { ident, epoch } => {
                self.bmp_epochs.insert(ident, epoch);
                Vec::new()
            }
            ShardMsg::BmpAdjInV4 {
                target,
                session,
                ident,
                after,
                max,
            } => {
                let (rows, done) = self.adj_in(ident).map_or((Vec::new(), true), |a| {
                    let (rows, done) =
                        crate::bgp::bmp::adj_rib_in::received_after(&a.v4, after, max);
                    let rows = rows
                        .into_iter()
                        .map(|(prefix, paths)| (prefix, paths.to_vec()))
                        .collect();
                    (rows, done)
                });
                vec![ShardOut::BmpAdjInV4 {
                    target,
                    session,
                    ident,
                    rows,
                    done,
                }]
            }
            ShardMsg::BmpStatsV4 { round, add_path } => {
                let counts = self
                    .bmp_epochs
                    .iter()
                    .map(|(ident, epoch)| {
                        let routes = self.adj_in(*ident).map_or(0, |a| {
                            crate::bgp::bmp::stats::rows(&a.v4.0, add_path.contains(ident))
                        });
                        (*ident, *epoch, routes)
                    })
                    .collect();
                vec![ShardOut::BmpStatsV4 { round, counts }]
            }
            ShardMsg::CountAdjInV4All { reply } => {
                // Count-only twin of `DumpAdjInV4`: reply with this shard's
                // per-peer IPv4-unicast Adj-RIB-In prefix counts (the prefixes
                // that hash here); main sums across shards for `show … summary`
                // PfxRcd. `v4.0` is the per-prefix candidate map, so its `len`
                // is the prefix count — matching `MainAdjIn::count`. Skip empties
                // so the reply stays small.
                let counts = self
                    .adj_in
                    .iter()
                    .filter_map(|(ident, a)| {
                        let n = a.v4.0.len();
                        (n > 0).then_some((*ident, n))
                    })
                    .collect();
                let _ = reply.send(counts);
                Vec::new()
            }
            ShardMsg::MaxPrefixBarrierV4 { ident, seq } => {
                use bgp_packet::{Afi, Safi};
                vec![ShardOut::MaxPrefixBarrierV4 {
                    ident,
                    seq,
                    accepted: self.accepted_paths(ident, Afi::Ip, Safi::Unicast),
                    received: self.adj_in_count(ident, Afi::Ip, Safi::Unicast),
                }]
            }
            ShardMsg::RpkiAttach(view) => {
                self.rpki = view;
                Vec::new()
            }
            ShardMsg::RpkiRevalidateV4 { within, replay_all } => {
                self.rpki_revalidate_v4(within.as_deref(), replay_all)
            }
            ShardMsg::AspaReverifyV4 {
                neighbors,
                customers,
                replay_all,
            } => self.aspa_reverify_v4(&neighbors, customers.as_deref(), replay_all),
            ShardMsg::RpkiReplayV4 { expect, update } => self.rpki_replay_v4(&expect, update),
            ShardMsg::Show(_) | ShardMsg::Shutdown => Vec::new(),
        }
    }

    /// A2 step ② — this shard's slice of a session-up IPv4-unicast dump.
    /// Walk the shard-owned Loc-RIB slice (best paths, or every path under
    /// AddPath-send), build each egress route via the shared `&SyncCtx`
    /// (the `&Peer`-free snapshot) + out-policy, intern locally, bucket by
    /// the post-policy attr, encode, and enqueue on `ctx.packet_tx` —
    /// parking against the shared Tier-1b gauge between buckets so a slow
    /// peer can't let the dump outrun the writer (the shard is a dedicated
    /// thread, so it blocks rather than yielding the way the main-loop
    /// cursor does). Returns [`ShardOut::DumpDoneV4`] with this shard's
    /// UPDATE count for main's barrier. Recording the dump in the peer's
    /// Adj-RIB-Out (so a later withdraw reaches the peer) is step ③.
    fn handle_dump_v4(
        &mut self,
        req_id: u64,
        ctx: std::sync::Arc<super::super::route::SyncCtx>,
        params: super::msg::DumpParamsV4,
    ) -> Vec<ShardOut> {
        use super::super::route::{route_apply_policy_out, route_update_ipv4};
        use std::collections::HashMap;
        use std::sync::atomic::Ordering;

        // Snapshot this shard's slice first, releasing the Loc-RIB borrow
        // before the interning loop (`self.intern` needs `&mut self`) and
        // the parking send loop.
        let routes: Vec<(Ipv4Net, BgpRib)> = if params.add_path {
            self.v4
                .0
                .iter()
                .flat_map(|(prefix, ribs)| ribs.iter().map(move |rib| (prefix, rib.clone())))
                .collect()
        } else {
            self.v4
                .1
                .iter()
                .map(|(prefix, rib)| (prefix, rib.clone()))
                .collect()
        };

        // Build + out-policy each route via the SyncCtx; bucket by the
        // interned post-policy attr so one MP_REACH UPDATE carries every
        // NLRI sharing an attr-set (matching `send_ipv4_direct`).
        let mut buckets: HashMap<Arc<bgp_packet::BgpAttr>, Vec<Ipv4Nlri>> = HashMap::new();
        let mut advertised: Vec<(Ipv4Nlri, BgpRib)> = Vec::new();
        for (prefix, mut rib) in routes {
            // RFC 9494 §4.3: stale routes only go to LLGR peers.
            if rib.stale && !params.llgr_v4 {
                continue;
            }
            let Some((nlri, attr)) = route_update_ipv4(&ctx, &prefix, &rib, params.add_path) else {
                continue;
            };
            let Some(decision) =
                route_apply_policy_out(&ctx, &nlri, attr, rib.weight, rib.tag, rib.rpki)
            else {
                continue;
            };
            let arc = self.intern(decision.attr);
            buckets.entry(arc.clone()).or_default().push(nlri.clone());
            // The Adj-RIB-Out delta main records (step ③): the Loc-RIB row
            // with the post-policy attr it was advertised under.
            rib.attr = arc;
            advertised.push((nlri, rib));
        }

        // Encode + enqueue, parking on the Tier-1b gauge between buckets so
        // a slow writer bounds the in-flight queue. The writer (a separate
        // task) drains `ctx.packet_tx` and decrements the gauge while this
        // thread sleeps.
        let max = ctx.max_packet_size();
        let mut sent = 0usize;
        // No link-local for the extended next-hop yet: send nothing, but
        // report the rows so main records them and sends them once the
        // address is reported (review finding #29).
        let Some(enhe_v6) = params.enhe.for_send() else {
            return vec![ShardOut::DumpDoneV4 {
                req_id,
                ident: ctx.ident,
                sent,
                advertised,
            }];
        };
        for (attr, nlris) in buckets {
            while ctx.egress_depth.load(Ordering::Relaxed) > params.egress_high_water {
                std::thread::sleep(std::time::Duration::from_millis(DUMP_PARK_MS));
            }
            for buf in
                super::super::update_group::encode_ipv4_update(&attr, &nlris, max, ctx.as4, enhe_v6)
            {
                ctx.send_packet(buf);
                sent += 1;
            }
        }
        vec![ShardOut::DumpDoneV4 {
            req_id,
            ident: ctx.ident,
            sent,
            advertised,
        }]
    }

    /// Mirror one pool best-path delta into THIS shard's v4-unicast
    /// Loc-RIB, keeping it a read replica of the pool-owned table.
    ///
    /// At N>1, v4-unicast ingest + best-path run on the worker pool, so
    /// the main shard's `v4` is otherwise empty — and the synchronous
    /// main-task read paths (`route_sync_ipv4` reads `v4.1`; `show bgp
    /// ipv4` reads `v4.0`) would see nothing. The pool reduce, which
    /// already runs on main per delta, calls this to keep both the
    /// candidate (`v4.0`) and best-path (`v4.1`) tables in step, applying
    /// exactly the add / remove the owning pool shard applied — keyed by
    /// `(ident, remote_id)` (source peer + path-id), the same identity
    /// `LocalRibTable::update` uses.
    pub fn mirror_v4(
        &mut self,
        prefix: Ipv4Net,
        added: Option<&BgpRib>,
        replaced: &[BgpRib],
        best: Option<&BgpRib>,
    ) {
        if !replaced.is_empty() || added.is_some() {
            let cands = self.v4.0.entry(prefix).or_default();
            let counts = &mut self.v4.3;
            // What follows the candidate paths ([`PathJournal`]) is told
            // of every path that goes and of the one that comes, unless
            // the one that comes says what the row in its place said.
            let journal = &mut self.v4.5;
            if journal.is_recording() {
                let unchanged = added.filter(|a| cands.iter().any(|r| same_candidate(r, a)));
                let same_path =
                    |a: &BgpRib, b: &BgpRib| a.ident == b.ident && a.remote_id == b.remote_id;
                for gone in replaced {
                    if !unchanged.is_some_and(|a| same_path(a, gone)) {
                        journal.record(prefix, gone.ident, gone.remote_id);
                    }
                }
                if let Some(a) = added
                    && unchanged.is_none()
                    && !replaced.iter().any(|gone| same_path(a, gone))
                {
                    journal.record(prefix, a.ident, a.remote_id);
                }
            }
            let mut drop_rows = |gone: &dyn Fn(&BgpRib) -> bool| {
                cands.retain(|r| {
                    let drop_row = gone(r);
                    if drop_row {
                        counts.sub(r.ident, 1);
                    }
                    !drop_row
                });
            };
            if !replaced.is_empty() {
                drop_rows(&|r| {
                    replaced
                        .iter()
                        .any(|rr| rr.ident == r.ident && rr.remote_id == r.remote_id)
                });
            }
            if let Some(a) = added {
                drop_rows(&|r| r.ident == a.ident && r.remote_id == a.remote_id);
                cands.push(a.clone());
                counts.add(a.ident);
            }
            if cands.is_empty() {
                self.v4.0.remove(&prefix);
            }
        }
        self.v4.set_selected(prefix, best.cloned());
    }

    /// Copy the owning pool shard's selection flags (`best_path`,
    /// `multipath`, `best_reason`) onto the mirrored candidates of `prefix`,
    /// from the `selected` rows its delta reports (matched by source peer
    /// and path-id); a candidate `selected` does not hold lost, as
    /// `select_best_path` resets it. [`Self::mirror_v4`] adds a row as it
    /// was before selection, and a selection can change the flags of every
    /// other candidate, so without this the N>1 `show bgp ipv4` shows no
    /// `>` or `=`.
    pub fn mirror_v4_selection(&mut self, prefix: Ipv4Net, selected: &[BgpRib]) {
        let Some(cands) = self.v4.0.get_mut(&prefix) else {
            return;
        };
        for c in cands.iter_mut() {
            match selected
                .iter()
                .find(|s| s.ident == c.ident && s.remote_id == c.remote_id)
            {
                Some(s) => {
                    c.best_path = s.best_path;
                    c.multipath = s.multipath;
                    c.best_reason = s.best_reason;
                }
                None => {
                    c.best_path = false;
                    c.multipath = false;
                    c.best_reason = super::super::route::Reason::NotSelected;
                }
            }
        }
    }

    /// Replace mirrored candidates in place with `rows` (matched by source
    /// peer and path-id) — the N>1 read replica's half of a next-hop flip,
    /// which changes a candidate's reachability without adding or removing
    /// it. The AddPath session-up dump reads that flag (review finding #23).
    pub fn mirror_v4_refresh(&mut self, prefix: Ipv4Net, rows: &[BgpRib]) {
        let Some(cands) = self.v4.0.get_mut(&prefix) else {
            return;
        };
        for row in rows {
            if let Some(c) = cands
                .iter_mut()
                .find(|c| c.ident == row.ident && c.remote_id == row.remote_id)
            {
                *c = row.clone();
            }
        }
    }

    /// Expand a [`ShardMsg::RouteBatchV4`] into per-NLRI table ops. The
    /// shared attribute is cloned per prefix here — on the worker thread,
    /// in parallel across shards — instead of per prefix on the main task.
    fn handle_route_batch_v4(&mut self, b: ShardRouteBatchV4) -> Vec<ShardOut> {
        let mut outs = Vec::with_capacity(b.nlris.len());
        for nlri in b.nlris {
            outs.extend(self.handle_update_v4(ShardUpdateV4 {
                ident: b.ident,
                rd: None,
                nlri,
                peer_router_id: b.peer_router_id,
                typ: b.typ,
                from_client: b.from_client,
                peer_addr: b.peer_addr,
                attr: b.attr.clone(),
                label: None,
                nexthop: None,
                enhe_egress: b.enhe_egress,
                stale: b.stale,
                nexthop_reachable: b.nexthop_reachable,
                igp_metric: b.igp_metric,
                vrf_transit_only: false,
                aspa: b.aspa,
                signalled: b.signalled,
                decision: None,
                compute_policy: b.compute_policy,
                // The batch path is v4-unicast only (`rd: None`), so it
                // never mints a VPNv4 transit label.
            }));
        }
        outs
    }

    /// Shard half of `route_ipv4_update`: store Adj-RIB-In (pre-policy,
    /// un-interned like `BgpRib::new`), and — if main's policy-in
    /// permitted the route — intern the post-policy attribute, mint the
    /// VPNv4 transit label, update the Loc-RIB, and report the
    /// best-path delta. A denied route (`decision == None`) keeps its
    /// Adj-RIB-In entry but withdraws any prior Loc-RIB row.
    fn handle_update_v4(&mut self, u: ShardUpdateV4) -> Vec<ShardOut> {
        let ShardUpdateV4 {
            ident,
            rd,
            nlri,
            peer_router_id,
            typ,
            from_client,
            peer_addr,
            attr,
            label,
            nexthop,
            enhe_egress,
            stale,
            nexthop_reachable,
            igp_metric,
            vrf_transit_only,
            decision,
            compute_policy,
            aspa,
            signalled,
        } = u;

        // The message owns the pre-policy attr; move it straight into
        // the row's `Arc` (no deep clone) — it only feeds Adj-RIB-In
        // here, since the Loc-RIB row gets the interned post-policy attr.
        let mut rib = BgpRib::new_arc(
            ident,
            peer_router_id,
            typ,
            nlri.id,
            0,
            Arc::new(attr),
            label,
            nexthop,
            stale,
        );
        rib.enhe_egress = enhe_egress;
        rib.from_client = from_client;
        rib.peer_addr = peer_addr;
        // Origin validation (RFC 6811) of an IPv4 unicast route, before
        // inbound policy, which may match on the state. On the pre-policy
        // AS_PATH: a policy that prepends does not change who originated
        // the route. VPNv4 is not validated and stays not-found. The
        // outcome of the AS_PATH verification comes with the message.
        if rd.is_none() {
            rib.rpki = crate::rpki::Validity {
                origin: crate::bgp::rpki::received_origin(
                    &self.rpki,
                    ipnet::IpNet::V4(nlri.prefix),
                    &rib.attr,
                    signalled,
                ),
                aspa,
                signalled,
            };
        }
        // Adj-RIB-In keeps the pre-policy attribute (soft-reconfig replay).
        self.adj_in_add_v4(ident, rd, nlri.prefix, &rib);

        // RIB sharding Phase C: at N>1 the shard applies inbound policy
        // itself, off the main task — against the peer's replicated
        // snapshot ([`ShardMsg::PolicyReplace`]), falling back to
        // default-permit when none is present (no inbound policy bound, or
        // not yet replicated).
        let decision = if compute_policy {
            match self.in_policy.get(&ident) {
                Some(p) => crate::bgp::route::apply_policy_net(
                    &p.prefix_set,
                    &p.policy_list,
                    peer_router_id,
                    ipnet::IpNet::V4(nlri.prefix),
                    (*rib.attr).clone(),
                    0,
                    rib.tag,
                    rib.rpki,
                ),
                None => crate::bgp::route::apply_policy_net(
                    &Default::default(),
                    &Default::default(),
                    peer_router_id,
                    ipnet::IpNet::V4(nlri.prefix),
                    (*rib.attr).clone(),
                    0,
                    rib.tag,
                    rib.rpki,
                ),
            }
        } else {
            decision
        };

        // Lua import hook (Adj-RIB-In → Loc-RIB), run on the shard worker
        // thread (thread-local VM) right after native inbound policy.
        // Plain IPv4-unicast only (`rd == None`); VPNv4 is skipped. The
        // shard carries only router-id + IBGP/EBGP for the peer table —
        // remote-as / addresses are enriched in a later PR. A `Failure`
        // verdict denies the route (same drop path as a policy deny).
        #[cfg(feature = "lua")]
        let decision = decision.and_then(|mut d| {
            if rd.is_some() {
                return Some(d);
            }
            let peer = crate::script::PeerView {
                remote_as: 0,
                local_as: 0,
                remote_id: peer_router_id,
                local_id: std::net::Ipv4Addr::UNSPECIFIED,
                remote_address: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                state: String::new(),
                is_ibgp: matches!(typ, super::super::route::BgpRibType::IBGP),
            };
            let outcome =
                crate::script::loc_rib_import_v4(ipnet::IpNet::V4(nlri.prefix), &d.attr, &peer);
            match outcome.action {
                crate::script::Action::Failure => None,
                crate::script::Action::MatchAndChange => {
                    if let Some(attr) = outcome.attr {
                        d.attr = attr;
                    }
                    Some(d)
                }
                _ => Some(d),
            }
        });

        // The next hop main tracked and stamped the state of: the received
        // one (main does not see the policy's outcome). An RFC 8950 path
        // tracks none.
        let policy_ran = compute_policy && rd.is_none();
        let received_nexthop = if rib.enhe_egress.is_none() {
            super::super::nht::nht_target(&rib.attr)
        } else {
            None
        };

        let Some(decision) = decision else {
            // Inbound policy denied: drop any Loc-RIB row from this peer.
            let removed = self.remove(rd, nlri.prefix, nlri.id, ident);
            let release =
                self.received_nexthop_unused_v4(policy_ran, received_nexthop, nlri.prefix);
            // This peer had no path here (a route never accepted): the
            // selection is unchanged, so report no delta — main would
            // reinstall the survivor and re-advertise it, as on a no-op
            // withdraw.
            let mut outs = Vec::new();
            if !removed.is_empty() {
                outs.push(self.best_path_delta_v4(ident, rd, nlri.clone(), removed));
            }
            if let Some(nh) = release {
                outs.push(ShardOut::ReleaseNexthopV4 {
                    prefix: nlri.prefix,
                    nh,
                });
            }
            return outs;
        };

        rib.attr = self.intern(decision.attr);
        rib.weight = decision.weight;
        // The tag an ingress `set tag` stamped. Dropping this here was
        // the bug that made tag-based egress policy (SONiC's TSA
        // isolation: stamp on ingress, `match tag` on egress) a silent
        // no-op for every route that came through the shard.
        rib.tag = decision.tag;
        // Main resolved next-hop reachability via NHT; gate the row with
        // it before best-path (it's a tiebreaker / FIB-eligibility input).
        rib.nexthop_reachable = nexthop_reachable;
        rib.igp_metric = igp_metric;
        // Inbound policy (or the import hook) set another next hop: the
        // state main sent is not this one's. Pending until main tracks
        // it, as a next hop seen for the first time is.
        let track = self.policy_nexthop_v4(policy_ran, received_nexthop, &mut rib);
        rib.vrf_transit_only = vrf_transit_only;
        if let Some(rd) = rd
            && self.vpn_v4_transit
        {
            // VPNv4 transit local label (Inter-AS Option B): re-advertising
            // with next-hop-self forwards via a swap ILM keyed on this
            // label (`reconcile_swap_ilm`), so without it the ASBR sends a
            // pass-through label it holds no ILM for and the data plane
            // black-holes. Drawn from the shard's own label chunks (the
            // same allocator the BGP-LU path uses).
            // Gated on `vpn_v4_transit`: a route reflector (iBGP, next-hop
            // unchanged) never advertises a label of its own, so minting
            // one would only park a dead swap ILM in the kernel.
            rib.local_label = self.labels.label_vpn_v4(rd, nlri.prefix);
        }
        // Snapshot the row (for AddPath advertise) and stamp the
        // `local_id` the update assigns to it.
        let mut added = rib.clone();
        let (replaced, selected, next_id) = self.update(rd, nlri.prefix, rib);
        added.local_id = next_id;
        // Survivors are only read by main's NHT untrack, which runs
        // only when a row was displaced — skip the candidate walk
        // otherwise (the common add-a-candidate case), matching the
        // inline path's gating.
        let survivor_nexthops = if replaced.is_empty() {
            std::collections::BTreeSet::new()
        } else {
            self.candidate_nexthops_v4(rd, nlri.prefix)
        };
        let mut outs = vec![ShardOut::BestPathV4 {
            ident,
            rd,
            prefix: nlri.clone(),
            selected,
            replaced,
            added: Some(added),
            survivor_nexthops,
            nexthop_flipped: Vec::new(),
            refreshed: Vec::new(),
        }];
        if let Some(nh) = track {
            outs.push(ShardOut::TrackNexthopV4 {
                prefix: nlri.prefix,
                nh,
            });
            if let Some(nh) =
                self.received_nexthop_unused_v4(policy_ran, received_nexthop, nlri.prefix)
            {
                outs.push(ShardOut::ReleaseNexthopV4 {
                    prefix: nlri.prefix,
                    nh,
                });
            }
        }
        outs
    }

    /// The received next hop main tracked for `prefix` (`received`),
    /// when inbound policy ran (`policy_ran`) and no path of the prefix
    /// uses it now: for main to release. Inline shard only ([`ShardNht`]).
    fn received_nexthop_unused_v4(
        &self,
        policy_ran: bool,
        received: Option<std::net::IpAddr>,
        prefix: Ipv4Net,
    ) -> Option<std::net::IpAddr> {
        if self.nht != ShardNht::Inline || !policy_ran {
            return None;
        }
        let nh = received?;
        (!self.candidate_nexthops_v4(None, prefix).contains(&nh)).then_some(nh)
    }

    /// Of an IPv4-unicast row inbound policy accepted (`policy_ran`):
    /// when its next hop is not the one main tracked (`tracked`, the
    /// received next hop), put the row in pending and return the next
    /// hop for main to track. `None` when the instance tracks no next
    /// hops, or the row's next hop is the tracked one, or untracked
    /// (an RFC 8950 path).
    fn policy_nexthop_v4(
        &self,
        policy_ran: bool,
        tracked: Option<std::net::IpAddr>,
        rib: &mut BgpRib,
    ) -> Option<std::net::IpAddr> {
        if self.nht == ShardNht::Off || !policy_ran {
            return None;
        }
        let nh = super::super::nht::nht_tracked_target(rib)?;
        if Some(nh) == tracked {
            return None;
        }
        rib.nexthop_reachable = false;
        rib.igp_metric = 0;
        Some(nh)
    }

    /// Originate / withdraw one locally-configured `network` prefix in this
    /// shard — the pool half of `Bgp::route_add` / `route_del` at N>1. Builds
    /// the canonical originated row (typ `Originated`, weight 32768,
    /// `BgpAttr::new()`, always reachable) and runs best-path off the Loc-RIB
    /// ONLY — no Adj-RIB-In, since the route is not received from a peer —
    /// replying with the best-path delta for the reduce to FIB-install,
    /// advertise, and mirror into main's shard. The store tail mirrors
    /// `handle_update_v4`.
    fn handle_originate_v4(
        &mut self,
        prefix: Ipv4Net,
        remote_id: u32,
        attr: Option<bgp_packet::BgpAttr>,
        weight: u32,
        withdraw: bool,
    ) -> Vec<ShardOut> {
        let orig = super::super::route::ORIGINATED_PEER;
        let nlri = Ipv4Nlri { id: 0, prefix };
        if withdraw {
            let removed = self.remove(None, prefix, remote_id, orig);
            // No such origination: no delta, as `route_del` returns
            // (`best_path_delta_v4` would re-run the removal on an empty
            // set and report the unchanged selection).
            if removed.is_empty() {
                return Vec::new();
            }
            return vec![self.best_path_delta_v4(orig, None, nlri, removed)];
        }
        // Identical row to the synchronous `route_add` /
        // `route_redist_inject`, interned for dedup.
        let attr = match attr {
            Some(attr) => attr,
            // Not `BgpAttr::default()`, which has no ORIGIN, AS_PATH or MED.
            None => bgp_packet::BgpAttr::new(),
        };
        let mut rib = BgpRib::new(
            orig,
            std::net::Ipv4Addr::UNSPECIFIED,
            super::super::route::BgpRibType::Originated,
            remote_id,
            weight,
            &attr,
            None,
            None,
            false,
        );
        rib.nexthop_reachable = true;
        // The origin of a route without an AS_PATH is this router's own
        // AS (RFC 8481 section 4).
        rib.rpki.origin = self.rpki.state(ipnet::IpNet::V4(prefix), &attr);
        rib.attr = self.intern(attr);
        vec![self.originated_delta_v4(prefix, rib)]
    }

    /// Put `rib`, a route this router originates, into the Loc-RIB —
    /// in the place of the row it had there, if any — and answer with
    /// the best-path delta. Also the way a route goes whose origin
    /// validation state changed while an outbound policy reads it
    /// (`rpki_revalidate_v4`): originated again, with its new state.
    pub(in crate::bgp) fn originated_delta_v4(&mut self, prefix: Ipv4Net, rib: BgpRib) -> ShardOut {
        let mut added = rib.clone();
        let (replaced, selected, next_id) = self.update(None, prefix, rib);
        added.local_id = next_id;
        let survivor_nexthops = if replaced.is_empty() {
            std::collections::BTreeSet::new()
        } else {
            self.candidate_nexthops_v4(None, prefix)
        };
        ShardOut::BestPathV4 {
            ident: super::super::route::ORIGINATED_PEER,
            rd: None,
            prefix: Ipv4Nlri { id: 0, prefix },
            selected,
            replaced,
            added: Some(added),
            survivor_nexthops,
            nexthop_flipped: Vec::new(),
            refreshed: Vec::new(),
        }
    }

    /// Build a [`ShardOut::BestPathV4`] after removing a prefix from
    /// the Loc-RIB: re-select the winners and report the displaced
    /// rows + surviving next-hops. `extra_replaced` folds in rows the
    /// caller already removed (the policy-deny path).
    fn best_path_delta_v4(
        &mut self,
        ident: usize,
        rd: Option<RouteDistinguisher>,
        nlri: Ipv4Nlri,
        mut extra_replaced: Vec<BgpRib>,
    ) -> ShardOut {
        // For an explicit withdraw the caller passes an empty
        // `extra_replaced`; remove this peer's contribution here.
        if extra_replaced.is_empty() {
            extra_replaced = self.remove(rd, nlri.prefix, nlri.id, ident);
        }
        let selected = match rd {
            Some(rd) => self.select_best_path_vpn(&rd, nlri.prefix),
            None => self.select_best_path(nlri.prefix),
        };
        let survivor_nexthops = self.candidate_nexthops_v4(rd, nlri.prefix);
        ShardOut::BestPathV4 {
            ident,
            rd,
            prefix: nlri,
            selected,
            replaced: extra_replaced,
            added: None,
            survivor_nexthops,
            nexthop_flipped: Vec::new(),
            refreshed: Vec::new(),
        }
    }

    /// Adopt main's IPv4-unicast multipath policy and re-run best-path over
    /// every prefix this shard owns — the pool half of `multipath_resync`.
    /// Both directions need the re-run: raising `maximum-paths` discovers
    /// legs never selected, lowering it drops legs that no longer fit.
    /// Replies only for the prefixes whose set changed.
    fn handle_multipath_resync_v4(
        &mut self,
        cfg: super::super::route::MultipathCfg,
    ) -> Vec<ShardOut> {
        self.v4.2 = cfg;
        self.v4
            .reselect_changed()
            .into_iter()
            .map(|(prefix, selected)| ShardOut::MultipathV4 { prefix, selected })
            .collect()
    }

    /// Re-run best-path for the IPv4-unicast prefixes this shard learned
    /// only over RFC 8950 paths, after a MED knob change: the pool half of
    /// `bestpath_recompute_untracked`. Replies only for the prefixes whose
    /// winner moves; nothing is removed, and such a prefix has no tracked
    /// next-hop to report. `ident` is left 0, as in `reeval_nexthop_v4`.
    fn handle_reselect_untracked_v4(&mut self) -> Vec<ShardOut> {
        self.v4
            .reselect_untracked(super::super::route::MedPolicy::current())
            .into_iter()
            .map(|(prefix, selected)| ShardOut::BestPathV4 {
                ident: 0,
                rd: None,
                prefix: Ipv4Nlri { id: 0, prefix },
                selected,
                replaced: Vec::new(),
                added: None,
                survivor_nexthops: Default::default(),
                nexthop_flipped: Vec::new(),
                refreshed: Vec::new(),
            })
            .collect()
    }

    /// Re-evaluate one IPv4-unicast prefix after what its next-hop
    /// resolves to changed: refresh the gate flag and the IGP cost, and
    /// re-run best-path
    /// WITHOUT removing the row, then report the delta (RIB sharding — the
    /// pool-shard half of `Bgp::nht_reeval_dep` at N>1). `ident` is unused
    /// by the reduce's advertise (it keys split-horizon off the surviving
    /// path), so it is left 0.
    fn reeval_nexthop_v4(
        &mut self,
        nlri: Ipv4Nlri,
        nh: std::net::IpAddr,
        state: super::super::nht::NexthopState,
    ) -> ShardOut {
        let flipped = self.v4.set_nexthop_state(nlri.prefix, nh, state);
        let selected = self.select_best_path(nlri.prefix);
        let survivor_nexthops = self.candidate_nexthops_v4(None, nlri.prefix);
        // The candidates that track `nh`, now flipped: main re-runs the
        // AddPath advertise for them (review finding #23). None when the
        // flag was already `reachable` (a recompute, not a flip).
        // The candidates that track `nh`, as the state just set them:
        // main's read replica copies them, a change of cost alone too.
        let refreshed: Vec<BgpRib> = self
            .v4
            .candidates(nlri.prefix)
            .iter()
            .filter(|rib| super::super::nht::nht_tracked_target(rib) == Some(nh))
            .cloned()
            .collect();
        let nexthop_flipped = if flipped {
            refreshed.clone()
        } else {
            Vec::new()
        };
        ShardOut::BestPathV4 {
            ident: 0,
            rd: None,
            prefix: nlri,
            selected,
            replaced: Vec::new(),
            added: None,
            survivor_nexthops,
            nexthop_flipped,
            refreshed,
        }
    }

    /// Shard half of `route_ipv6_update`. Mirrors `handle_update_v4`:
    /// store the pre-policy attribute in Adj-RIB-In (un-interned, for
    /// soft-reconfig), then — if inbound policy permitted the route —
    /// intern the post-policy attribute into the Loc-RIB, gate with
    /// main's NHT result, update, and report the best-path delta. A
    /// denied route (`decision == None`) withdraws any prior Loc-RIB row.
    fn handle_update_v6(&mut self, u: ShardUpdateV6) -> Vec<ShardOut> {
        let ShardUpdateV6 {
            ident,
            rd,
            nlri,
            peer_router_id,
            typ,
            from_client,
            peer_addr,
            attr,
            label,
            nexthop,
            enhe_egress,
            stale,
            nexthop_reachable,
            igp_metric,
            vrf_transit_only,
            decision,
            rpki,
        } = u;

        // Adj-RIB-In keeps the pre-policy attribute (soft-reconfig
        // replay); move it straight into the row's `Arc` (no deep clone)
        // since the Loc-RIB row gets the interned post-policy attr.
        let mut rib = BgpRib::new_arc(
            ident,
            peer_router_id,
            typ,
            nlri.id,
            0,
            Arc::new(attr),
            label,
            nexthop,
            stale,
        );
        rib.enhe_egress = enhe_egress;
        rib.from_client = from_client;
        rib.peer_addr = peer_addr;
        rib.rpki = rpki;
        match rd {
            Some(rd) => self.adj_in_add_v6vpn(ident, rd, nlri.prefix, &rib),
            None => self.adj_in_add_v6(ident, nlri.prefix, &rib),
        }

        let Some(decision) = decision else {
            // Inbound policy denied: drop any Loc-RIB row from this peer.
            let removed = match rd {
                Some(rd) => self.remove_v6vpn(rd, nlri.prefix, nlri.id, ident),
                None => self.remove_v6(nlri.prefix, nlri.id, ident),
            };
            // Nothing removed: no delta, as in `handle_update_v4`.
            if removed.is_empty() {
                return Vec::new();
            }
            return vec![self.best_path_delta_v6(ident, rd, nlri, removed)];
        };

        rib.attr = self.intern(decision.attr);
        rib.weight = decision.weight;
        // Ingress `set tag` — same fix as the v4 twin above.
        rib.tag = decision.tag;
        rib.nexthop_reachable = nexthop_reachable;
        rib.igp_metric = igp_metric;
        rib.vrf_transit_only = vrf_transit_only;
        if let Some(rd) = rd
            && self.vpn_v6_transit
        {
            // VPNv6 transit local label (Inter-AS Option B), the twin of the
            // VPNv4 mint above: re-advertising with next-hop-self forwards
            // via a swap ILM keyed on this label, so without it the ASBR
            // sent the received label it holds no ILM for (review finding
            // #8). Gated on `vpn_v6_transit` for the same reason as VPNv4.
            rib.local_label = self.labels.label_vpn_v6(rd, nlri.prefix);
        }
        // VPNv6 AddPath: clone the candidate before it moves into the
        // table, then stamp its allocated `local_id` after the update so
        // main can advertise it as one of several paths.
        let rib_addpath = rd.is_some().then(|| rib.clone());
        let (replaced, selected, next_id) = match rd {
            Some(rd) => self.update_v6vpn(rd, nlri.prefix, rib),
            None => self.update_v6(nlri.prefix, rib),
        };
        let added = rib_addpath.map(|mut r| {
            r.local_id = next_id;
            r
        });
        let survivor_nexthops = if replaced.is_empty() {
            std::collections::BTreeSet::new()
        } else {
            self.candidate_nexthops_v6(rd, nlri.prefix)
        };
        vec![ShardOut::BestPathV6 {
            ident,
            rd,
            prefix: nlri,
            selected,
            replaced,
            added,
            survivor_nexthops,
        }]
    }

    /// v6 counterpart of [`Self::best_path_delta_v4`].
    fn best_path_delta_v6(
        &mut self,
        ident: usize,
        rd: Option<RouteDistinguisher>,
        nlri: Ipv6Nlri,
        mut extra_replaced: Vec<BgpRib>,
    ) -> ShardOut {
        if extra_replaced.is_empty() {
            extra_replaced = match rd {
                Some(rd) => self.remove_v6vpn(rd, nlri.prefix, nlri.id, ident),
                None => self.remove_v6(nlri.prefix, nlri.id, ident),
            };
        }
        let selected = match rd {
            Some(rd) => self.select_best_path_vpn_v6(&rd, nlri.prefix),
            None => self.select_best_path_v6(nlri.prefix),
        };
        let survivor_nexthops = self.candidate_nexthops_v6(rd, nlri.prefix);
        ShardOut::BestPathV6 {
            ident,
            rd,
            prefix: nlri,
            selected,
            replaced: extra_replaced,
            added: None,
            survivor_nexthops,
        }
    }

    /// Shard half of `route_labelv4_update` / `route_labelv6_update`.
    /// No inbound policy; when the family is a transit
    /// (`lu_v4_transit` / `lu_v6_transit`) the shard mints a per-prefix
    /// local label from its own label chunks; a reflector passes the
    /// received label through and mints nothing.
    fn handle_update_lu(&mut self, u: ShardUpdateLu) -> Vec<ShardOut> {
        let ShardUpdateLu {
            ident,
            nlri,
            peer_router_id,
            typ,
            from_client,
            peer_addr,
            attr,
            received_label,
            stale,
            nexthop_reachable,
            igp_metric,
        } = u;
        // No inbound policy (like v6): Adj-RIB-In and Loc-RIB share one
        // interned attr.
        let attr = self.intern(attr);
        let mut rib = BgpRib::new_arc(
            ident,
            peer_router_id,
            typ,
            nlri.id(),
            0,
            attr,
            Some(received_label),
            None,
            stale,
        );
        rib.from_client = from_client;
        rib.peer_addr = peer_addr;
        match &nlri {
            LuNlri::V4(n) => self.adj_in_add_v4lu(ident, n.prefix, &rib),
            LuNlri::V6(n) => self.adj_in_add_v6lu(ident, n.prefix, &rib),
        };
        rib.nexthop_reachable = nexthop_reachable;
        rib.igp_metric = igp_metric;
        let (replaced, selected, survivor_nexthops) = match &nlri {
            LuNlri::V4(n) => {
                rib.local_label = if self.lu_v4_transit {
                    self.labels.label_lu_v4(n.prefix)
                } else {
                    None
                };
                let (replaced, selected, _) = self.update_v4lu(n.prefix, rib);
                (replaced, selected, self.candidate_nexthops_v4lu(n.prefix))
            }
            LuNlri::V6(n) => {
                rib.local_label = if self.lu_v6_transit {
                    self.labels.label_lu_v6(n.prefix)
                } else {
                    None
                };
                let (replaced, selected, _) = self.update_v6lu(n.prefix, rib);
                (replaced, selected, self.candidate_nexthops_v6lu(n.prefix))
            }
        };
        vec![ShardOut::BestPathLu {
            ident,
            prefix: nlri,
            selected,
            replaced,
            survivor_nexthops,
        }]
    }

    /// LU counterpart of [`Self::best_path_delta_v4`].
    fn best_path_delta_lu(
        &mut self,
        ident: usize,
        nlri: LuNlri,
        mut extra_replaced: Vec<BgpRib>,
    ) -> ShardOut {
        if extra_replaced.is_empty() {
            extra_replaced = match &nlri {
                LuNlri::V4(n) => self.remove_v4lu(n.prefix, n.id, ident),
                LuNlri::V6(n) => self.remove_v6lu(n.prefix, n.id, ident),
            };
        }
        let (selected, survivor_nexthops) = match &nlri {
            LuNlri::V4(n) => (
                self.select_best_path_v4lu(n.prefix),
                self.candidate_nexthops_v4lu(n.prefix),
            ),
            LuNlri::V6(n) => (
                self.select_best_path_v6lu(n.prefix),
                self.candidate_nexthops_v6lu(n.prefix),
            ),
        };
        ShardOut::BestPathLu {
            ident,
            prefix: nlri,
            selected,
            replaced: extra_replaced,
            survivor_nexthops,
        }
    }

    /// Drop a departed peer's Adj-RIB-In slice and withdraw every IPv4
    /// route it contributed — the shard half of `route_clean` for the
    /// v4 families. Returns one withdrawal per affected prefix for main
    /// to fan out + tear down in the FIB.
    fn handle_peer_down(&mut self, ident: usize) -> Vec<ShardOut> {
        let mut out = Vec::new();
        // Collect the peer's received v4 prefixes from its Adj-RIB-In
        // slice (unicast + VPNv4), then withdraw each from the Loc-RIB.
        let (v4, v4vpn): (Vec<Ipv4Nlri>, Vec<(RouteDistinguisher, Ipv4Nlri)>) =
            match self.adj_in(ident) {
                Some(a) => {
                    let v4 =
                        a.v4.0
                            .iter()
                            .flat_map(|(p, ribs)| {
                                ribs.iter().map(move |r| Ipv4Nlri {
                                    id: r.remote_id,
                                    prefix: *p,
                                })
                            })
                            .collect();
                    let v4vpn = a
                        .v4vpn
                        .iter()
                        .flat_map(|(rd, t)| {
                            t.0.iter().flat_map(move |(p, ribs)| {
                                ribs.iter().map(move |r| {
                                    (
                                        *rd,
                                        Ipv4Nlri {
                                            id: r.remote_id,
                                            prefix: *p,
                                        },
                                    )
                                })
                            })
                        })
                        .collect();
                    (v4, v4vpn)
                }
                None => (Vec::new(), Vec::new()),
            };
        let (v6, v6vpn): (Vec<Ipv6Nlri>, Vec<(RouteDistinguisher, Ipv6Nlri)>) =
            match self.adj_in(ident) {
                Some(a) => {
                    let v6 =
                        a.v6.0
                            .iter()
                            .flat_map(|(p, ribs)| {
                                ribs.iter().map(move |r| Ipv6Nlri {
                                    id: r.remote_id,
                                    prefix: *p,
                                })
                            })
                            .collect();
                    let v6vpn = a
                        .v6vpn
                        .iter()
                        .flat_map(|(rd, t)| {
                            t.0.iter().flat_map(move |(p, ribs)| {
                                ribs.iter().map(move |r| {
                                    (
                                        *rd,
                                        Ipv6Nlri {
                                            id: r.remote_id,
                                            prefix: *p,
                                        },
                                    )
                                })
                            })
                        })
                        .collect();
                    (v6, v6vpn)
                }
                None => (Vec::new(), Vec::new()),
            };
        for nlri in v4 {
            // Re-select after removing this peer's row: another peer may
            // now win the prefix (then main re-advertises), or the
            // prefix is gone (empty winners ⇒ main withdraws).
            out.push(self.best_path_delta_v4(ident, None, nlri, Vec::new()));
        }
        for (rd, nlri) in v4vpn {
            out.push(self.best_path_delta_v4(ident, Some(rd), nlri, Vec::new()));
        }
        for nlri in v6 {
            out.push(self.best_path_delta_v6(ident, None, nlri, Vec::new()));
        }
        for (rd, nlri) in v6vpn {
            out.push(self.best_path_delta_v6(ident, Some(rd), nlri, Vec::new()));
        }
        // Labeled-Unicast (v4lu / v6lu).
        let lu: Vec<LuNlri> = match self.adj_in(ident) {
            Some(a) => a
                .v4lu
                .0
                .iter()
                .flat_map(|(p, ribs)| {
                    ribs.iter().map(move |r| {
                        LuNlri::V4(Ipv4Nlri {
                            id: r.remote_id,
                            prefix: *p,
                        })
                    })
                })
                .chain(a.v6lu.0.iter().flat_map(|(p, ribs)| {
                    ribs.iter().map(move |r| {
                        LuNlri::V6(Ipv6Nlri {
                            id: r.remote_id,
                            prefix: *p,
                        })
                    })
                }))
                .collect(),
            None => Vec::new(),
        };
        for nlri in lu {
            out.push(self.best_path_delta_lu(ident, nlri, Vec::new()));
        }
        // The slice goes whole, and nothing of that is noted for BMP: a
        // station is told of the session's end by one Peer Down. The
        // neighbor is no longer known by the Peer Up it had.
        self.adj_in_drop(ident);
        self.bmp_epochs.remove(&ident);
        out
    }

    /// Shard half of `route_soft_in_peer_table` (v4-unicast soft-reconfig):
    /// re-apply the peer's current inbound policy — the replicated
    /// `in_policy` snapshot, identical to what `compute_policy` consults —
    /// to every stored v4-unicast Adj-RIB-In row, and report the best-path
    /// deltas so a policy change re-converges the pool-owned Loc-RIB
    /// without the peer re-sending. Mirrors the synchronous path: a
    /// now-denied route drops its Loc-RIB row (Adj-RIB-In kept for the
    /// next replay), a permitted route re-interns + re-runs best-path; the
    /// async reduce drives FIB + advertise (incl. AddPath via `added`).
    /// v4-unicast only — VPNv4 soft-in stays on the synchronous shard.
    fn handle_soft_in_v4(&mut self, ident: usize, from_client: bool) -> Vec<ShardOut> {
        // Snapshot the stored rows so the per-row Loc-RIB mutation below
        // doesn't alias the Adj-RIB-In iteration.
        let entries: Vec<(Ipv4Net, Vec<BgpRib>)> = match self.adj_in(ident) {
            Some(a) => a.v4.0.iter().map(|(p, ribs)| (*p, ribs.clone())).collect(),
            None => return Vec::new(),
        };
        let mut outs = Vec::with_capacity(entries.len());
        for (prefix, ribs) in entries {
            for stored in ribs {
                let nlri = Ipv4Nlri {
                    id: stored.remote_id,
                    prefix,
                };
                // Re-run inbound policy against the pre-policy attr kept in
                // Adj-RIB-In, off the replicated snapshot (default-permit
                // when none is bound) — the same call `compute_policy` makes.
                let pre = (*stored.attr).clone();
                let decision = match self.in_policy.get(&ident) {
                    Some(p) => crate::bgp::route::apply_policy_net(
                        &p.prefix_set,
                        &p.policy_list,
                        stored.router_id,
                        ipnet::IpNet::V4(prefix),
                        pre,
                        0,
                        stored.tag,
                        // The state the stored row holds, which a
                        // change of the VRPs keeps current.
                        stored.rpki,
                    ),
                    None => crate::bgp::route::apply_policy_net(
                        &Default::default(),
                        &Default::default(),
                        stored.router_id,
                        ipnet::IpNet::V4(prefix),
                        pre,
                        0,
                        stored.tag,
                        // The state the stored row holds, which a
                        // change of the VRPs keeps current.
                        stored.rpki,
                    ),
                };
                match decision {
                    None => {
                        // Denied under the new policy: drop any Loc-RIB row
                        // from this peer (Adj-RIB-In stays for a later
                        // replay). A row the old policy denied too was not in
                        // the Loc-RIB, so it reports nothing.
                        let removed = self.remove(None, prefix, nlri.id, ident);
                        if !removed.is_empty() {
                            outs.push(self.best_path_delta_v4(ident, None, nlri, removed));
                        }
                    }
                    Some(d) => {
                        let mut new_rib = stored.clone();
                        new_rib.from_client = from_client;
                        new_rib.attr = self.intern(d.attr);
                        new_rib.weight = d.weight;
                        // The replayed policy may stamp a different tag
                        // than the stored row carries — same fix as the
                        // live-ingest path.
                        new_rib.tag = d.tag;
                        // The Loc-RIB row it replaces has the next hop's
                        // state; without one (a route the old policy
                        // denied, or a next hop the new one set), the row
                        // waits for main to track the next hop.
                        let track = if self.v4.inherit_nexthop_state(prefix, &mut new_rib) {
                            None
                        } else {
                            self.policy_nexthop_v4(true, None, &mut new_rib)
                        };
                        let mut added = new_rib.clone();
                        let (replaced, selected, next_id) = self.update(None, prefix, new_rib);
                        added.local_id = next_id;
                        let survivor_nexthops = if replaced.is_empty() {
                            std::collections::BTreeSet::new()
                        } else {
                            self.candidate_nexthops_v4(None, prefix)
                        };
                        outs.push(ShardOut::BestPathV4 {
                            ident,
                            rd: None,
                            prefix: nlri,
                            selected,
                            replaced,
                            added: Some(added),
                            survivor_nexthops,
                            nexthop_flipped: Vec::new(),
                            refreshed: Vec::new(),
                        });
                        if let Some(nh) = track {
                            outs.push(ShardOut::TrackNexthopV4 { prefix, nh });
                        }
                    }
                }
            }
        }
        outs
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::label_chunks::LabelChunks;
    use super::super::super::route::{BgpRibType, PolicyDecision};
    use super::super::ShardLabelPool;
    use super::*;
    use crate::rib::label_space::SharedLabelSpace;
    use bgp_packet::{BgpAttr, BgpNexthop};

    fn v4(s: &str) -> Ipv4Nlri {
        Ipv4Nlri {
            id: 0,
            prefix: s.parse().unwrap(),
        }
    }

    fn attr_with_nh(nh: &str) -> BgpAttr {
        BgpAttr {
            nexthop: Some(BgpNexthop::Ipv4(nh.parse().unwrap())),
            ..Default::default()
        }
    }

    fn update_v4(ident: usize, prefix: &str, nh: &str, permit: bool) -> ShardMsg {
        let attr = attr_with_nh(nh);
        ShardMsg::UpdateV4(ShardUpdateV4 {
            ident,
            rd: None,
            nlri: v4(prefix),
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 1),
            typ: BgpRibType::EBGP,
            from_client: false,
            peer_addr: None,
            attr: attr.clone(),
            label: None,
            nexthop: None,
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: permit.then_some(PolicyDecision {
                attr,
                weight: 100,
                tag: 0,
            }),
            compute_policy: false,
            aspa: crate::rpki::AspaState::Unverified,
            signalled: None,
        })
    }

    /// An UPDATE that asks the shard to compute inbound policy itself
    /// (`compute_policy: true`, no pre-computed `decision`) — the N>1 /
    /// RouteBatch path that consults the replicated `PolicyReplace`
    /// snapshot.
    fn update_v4_compute(ident: usize, prefix: &str, nh: &str) -> ShardMsg {
        let attr = attr_with_nh(nh);
        ShardMsg::UpdateV4(ShardUpdateV4 {
            ident,
            rd: None,
            nlri: v4(prefix),
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 1),
            typ: BgpRibType::EBGP,
            from_client: false,
            peer_addr: None,
            attr,
            label: None,
            nexthop: None,
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: None,
            compute_policy: true,
            aspa: crate::rpki::AspaState::Unverified,
            signalled: None,
        })
    }

    fn v6(s: &str) -> Ipv6Nlri {
        Ipv6Nlri {
            id: 0,
            prefix: s.parse().unwrap(),
        }
    }

    fn update_v6(ident: usize, prefix: &str) -> ShardMsg {
        let attr = BgpAttr {
            nexthop: Some(BgpNexthop::Ipv6("2001:db8::1".parse().unwrap())),
            ..Default::default()
        };
        ShardMsg::UpdateV6(ShardUpdateV6 {
            ident,
            rd: None,
            nlri: v6(prefix),
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 1),
            typ: BgpRibType::EBGP,
            from_client: false,
            peer_addr: None,
            attr: attr.clone(),
            label: None,
            nexthop: None,
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: Some(PolicyDecision {
                attr,
                weight: 100,
                tag: 0,
            }),
            rpki: crate::rpki::Validity::default(),
        })
    }

    fn update_lu_v4(ident: usize, prefix: &str, recv_label: u32) -> ShardMsg {
        ShardMsg::UpdateLu(ShardUpdateLu {
            ident,
            nlri: LuNlri::V4(v4(prefix)),
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 1),
            typ: BgpRibType::EBGP,
            from_client: false,
            peer_addr: None,
            attr: attr_with_nh("192.0.2.1"),
            received_label: bgp_packet::Label::new(recv_label, 0, true),
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
        })
    }

    /// The ingress `set tag` must survive the shard ingest. Copying
    /// `decision.attr` and `decision.weight` but dropping
    /// `decision.tag` silenced every tag-based egress policy — stamp on
    /// ingress, `match tag` on egress, SONiC's TSA isolation pattern —
    /// for every v4/v6-unicast route, while the policy unit tests (which
    /// exercise `apply_policy_net` alone) kept passing.
    #[test]
    fn update_v4_persists_the_policy_tag() {
        let mut shard = BgpShard::default();
        let attr = attr_with_nh("192.0.2.1");
        let out = shard.handle(ShardMsg::UpdateV4(ShardUpdateV4 {
            ident: 2,
            rd: None,
            nlri: v4("10.0.0.0/24"),
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 1),
            typ: BgpRibType::EBGP,
            from_client: false,
            peer_addr: None,
            attr: attr.clone(),
            label: None,
            nexthop: None,
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: Some(PolicyDecision {
                attr,
                weight: 100,
                tag: 202,
            }),
            compute_policy: false,
            aspa: crate::rpki::AspaState::Unverified,
            signalled: None,
        }));
        let [ShardOut::BestPathV4 { selected, .. }] = &out[..] else {
            panic!("expected one BestPathV4");
        };
        assert_eq!(selected[0].tag, 202, "ingress tag must reach the Loc-RIB");
    }

    /// v6 twin of `update_v4_persists_the_policy_tag`.
    #[test]
    fn update_v6_persists_the_policy_tag() {
        let mut shard = BgpShard::default();
        let attr = BgpAttr {
            nexthop: Some(BgpNexthop::Ipv6("2001:db8::1".parse().unwrap())),
            ..Default::default()
        };
        let out = shard.handle(ShardMsg::UpdateV6(ShardUpdateV6 {
            ident: 2,
            rd: None,
            nlri: v6("2001:db8:1::/48"),
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 1),
            typ: BgpRibType::EBGP,
            from_client: false,
            peer_addr: None,
            attr: attr.clone(),
            label: None,
            nexthop: None,
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: Some(PolicyDecision {
                attr,
                weight: 100,
                tag: 202,
            }),
            rpki: crate::rpki::Validity::default(),
        }));
        let [ShardOut::BestPathV6 { selected, .. }] = &out[..] else {
            panic!("expected one BestPathV6");
        };
        assert_eq!(selected[0].tag, 202, "ingress tag must reach the Loc-RIB");
    }

    /// A shard whose labels come from chunks of a label space of its own,
    /// as the global instance's inline shard does.
    fn minting_shard() -> (SharedLabelSpace, BgpShard) {
        let space = SharedLabelSpace::default();
        let shard = BgpShard {
            labels: ShardLabelPool::new(LabelChunks::new(
                space.clone(),
                "bgp",
                crate::rib::client::ProtoId::from_raw(0),
            )),
            ..Default::default()
        };
        (space, shard)
    }

    #[test]
    fn update_lu_v4_installs_and_mints_local_label() {
        // A transit (a `label-v4` peer gets next-hop-self) mints.
        let (_space, mut shard) = minting_shard();
        shard.lu_v4_transit = true;
        let out = shard.handle(update_lu_v4(2, "10.0.0.0/24", 50));
        assert_eq!(shard.v4lu.0.len(), 1);
        // The Loc-RIB row carries a local label minted from the pool.
        let row = shard.v4lu.0.values().next().unwrap().first().unwrap();
        assert_eq!(
            row.local_label,
            Some(24000),
            "minted from the shard's chunk"
        );
        assert!(matches!(&out[..], [ShardOut::BestPathLu { selected, .. }] if selected.len() == 1));
        // Peer down withdraws it (and re-elects if another peer had it).
        let down = shard.handle(ShardMsg::PeerDown { ident: 2 });
        assert!(
            matches!(&down[..], [ShardOut::BestPathLu { selected, .. }] if selected.is_empty())
        );
        assert!(shard.v4lu.0.is_empty());
    }

    #[test]
    fn update_lu_v4_reflector_mints_no_local_label() {
        // A labeled-unicast route reflector (iBGP, next-hop unchanged)
        // passes the received label through and never advertises one of
        // its own, so it must not mint — `lu_v4_transit` stays false.
        let (space, mut shard) = minting_shard();
        let out = shard.handle(update_lu_v4(2, "10.0.0.0/24", 50));
        let row = shard.v4lu.0.values().next().unwrap().first().unwrap();
        assert_eq!(row.local_label, None, "reflector must not mint a label");
        // No chunk was taken either.
        assert!(space.lock().held_blocks().is_empty());
        assert!(matches!(&out[..], [ShardOut::BestPathLu { selected, .. }] if selected.len() == 1));
    }

    #[test]
    fn update_v4_vpn_mints_transit_local_label() {
        // Inter-AS Option B: a received VPNv4 transit route must mint its
        // own local label (from the shard's chunks) so the ASBR can program
        // a swap ILM keyed on it. The bug was `handle` minting nothing,
        // leaving `local_label` unset and the data plane black-holing.
        // Regression guard.
        let (_space, mut shard) = minting_shard();
        shard.vpn_v4_transit = true;
        let rd = RouteDistinguisher::default();
        let out = shard.handle(ShardMsg::UpdateV4(ShardUpdateV4 {
            ident: 2,
            rd: Some(rd),
            nlri: v4("10.2.0.0/30"),
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 1),
            typ: BgpRibType::EBGP,
            from_client: false,
            peer_addr: None,
            attr: attr_with_nh("172.16.0.2"),
            label: Some(bgp_packet::Label::new(16, 0, true)),
            nexthop: None,
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: None,
            compute_policy: true,
            aspa: crate::rpki::AspaState::Unverified,
            signalled: None,
        }));
        let row = shard
            .v4vpn
            .get(&rd)
            .and_then(|t| t.0.values().next())
            .and_then(|c| c.first())
            .expect("vpnv4 transit row stored");
        assert_eq!(
            row.local_label,
            Some(24000),
            "transit label minted from the shard's chunk"
        );
        assert!(matches!(&out[..], [ShardOut::BestPathV4 { .. }]));
    }

    #[test]
    fn update_v4_vpn_reflector_mints_no_local_label() {
        // A VPNv4 route reflector (iBGP, next-hop unchanged) passes the
        // received label through and never advertises one of its own, so
        // it must not mint a transit label: that label would only park a
        // dead swap ILM in the kernel. `vpn_v4_transit` stays false.
        let (space, mut shard) = minting_shard();
        let rd = RouteDistinguisher::default();
        let out = shard.handle(ShardMsg::UpdateV4(ShardUpdateV4 {
            ident: 2,
            rd: Some(rd),
            nlri: v4("10.2.0.0/30"),
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 1),
            typ: BgpRibType::IBGP,
            from_client: false,
            peer_addr: None,
            attr: attr_with_nh("172.16.0.2"),
            label: Some(bgp_packet::Label::new(16, 0, true)),
            nexthop: None,
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: None,
            compute_policy: true,
            aspa: crate::rpki::AspaState::Unverified,
            signalled: None,
        }));
        let row = shard
            .v4vpn
            .get(&rd)
            .and_then(|t| t.0.values().next())
            .and_then(|c| c.first())
            .expect("vpnv4 row stored");
        assert_eq!(row.local_label, None, "reflector must not mint a label");
        // No chunk was taken either.
        assert!(space.lock().held_blocks().is_empty());
        assert!(matches!(&out[..], [ShardOut::BestPathV4 { .. }]));
    }

    /// Review finding #8: the VPNv6 twin of `update_v4_vpn_mints_transit_local_label`.
    #[test]
    fn update_v6_vpn_mints_transit_local_label() {
        let (_space, mut shard) = minting_shard();
        shard.vpn_v6_transit = true;
        let rd = RouteDistinguisher::default();
        let out = shard.handle(vpnv6_update(2, rd, "2001:db8:2::/64"));
        let row = shard
            .v6vpn
            .get(&rd)
            .and_then(|t| t.0.values().next())
            .and_then(|c| c.first())
            .expect("vpnv6 transit row stored");
        assert_eq!(
            row.local_label,
            Some(24000),
            "transit label minted from the shard's chunk"
        );
        assert!(matches!(&out[..], [ShardOut::BestPathV6 { .. }]));
    }

    /// A VPNv6 route reflector (iBGP, next-hop unchanged) must not mint.
    #[test]
    fn update_v6_vpn_reflector_mints_no_local_label() {
        let (space, mut shard) = minting_shard();
        let rd = RouteDistinguisher::default();
        let out = shard.handle(vpnv6_update(2, rd, "2001:db8:2::/64"));
        let row = shard
            .v6vpn
            .get(&rd)
            .and_then(|t| t.0.values().next())
            .and_then(|c| c.first())
            .expect("vpnv6 row stored");
        assert_eq!(row.local_label, None, "reflector must not mint a label");
        assert!(space.lock().held_blocks().is_empty(), "no chunk taken");
        assert!(matches!(&out[..], [ShardOut::BestPathV6 { .. }]));
    }

    /// A received VPNv6 route for `prefix` under `rd` with the originating
    /// PE's service label 16 and its IPv6 next-hop.
    fn vpnv6_update(ident: usize, rd: RouteDistinguisher, prefix: &str) -> ShardMsg {
        let nhop = bgp_packet::Vpnv6Nexthop {
            rd,
            nhop: "2001:db8::2".parse().unwrap(),
        };
        let attr = BgpAttr {
            nexthop: Some(BgpNexthop::Vpnv6(nhop.clone())),
            ..Default::default()
        };
        ShardMsg::UpdateV6(ShardUpdateV6 {
            ident,
            rd: Some(rd),
            nlri: v6(prefix),
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 1),
            typ: BgpRibType::EBGP,
            from_client: false,
            peer_addr: None,
            attr: attr.clone(),
            label: Some(bgp_packet::Label::new(16, 0, true)),
            nexthop: Some(super::super::super::route::VpnNexthop::V6(nhop)),
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: Some(PolicyDecision {
                attr,
                weight: 0,
                tag: 0,
            }),
            rpki: crate::rpki::Validity::default(),
        })
    }

    #[test]
    fn update_v6_installs_and_peer_down_withdraws() {
        let mut shard = BgpShard::default();
        // v6 has no inbound policy — the route always installs.
        let out = shard.handle(update_v6(4, "2001:db8:1::/64"));
        assert_eq!(shard.v6.0.len(), 1);
        assert_eq!(shard.adj_in(4).unwrap().v6.0.len(), 1);
        assert!(matches!(&out[..], [ShardOut::BestPathV6 { selected, .. }] if selected.len() == 1));
        // Peer down sweeps the v6 route too (handle_peer_down covers v6).
        let down = shard.handle(ShardMsg::PeerDown { ident: 4 });
        assert_eq!(down.len(), 1);
        assert!(
            matches!(&down[..], [ShardOut::BestPathV6 { selected, .. }] if selected.is_empty())
        );
        assert!(shard.v6.0.is_empty());
        assert!(shard.adj_in(4).is_none());
    }

    #[test]
    fn update_v4_installs_and_reports_best_path() {
        let mut shard = BgpShard::default();
        let out = shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        // Loc-RIB got the route.
        assert_eq!(shard.v4.0.len(), 1);
        // Adj-RIB-In stored the received route under the peer.
        assert_eq!(shard.adj_in(1).unwrap().v4.0.len(), 1);
        // The delta names the winner.
        match &out[..] {
            [ShardOut::BestPathV4 { selected, .. }] => {
                assert_eq!(selected.len(), 1, "one best path");
            }
            _ => panic!("expected one BestPathV4, got {out:?}"),
        }
    }

    /// A pool batch (`RouteBatchV4`, the N>1 ingest) keeps the peer
    /// address on both the Adj-RIB-In row and the Loc-RIB row: the
    /// lowest-peer-address tie-break reads it.
    #[test]
    fn route_batch_v4_stamps_the_peer_address() {
        let mut shard = BgpShard::default();
        let addr: std::net::IpAddr = "10.0.0.2".parse().unwrap();
        let prefix: ipnet::Ipv4Net = "10.0.0.0/24".parse().unwrap();
        shard.handle(ShardMsg::RouteBatchV4(ShardRouteBatchV4 {
            ident: 1,
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 1),
            typ: BgpRibType::IBGP,
            from_client: false,
            peer_addr: Some(addr),
            attr: attr_with_nh("192.0.2.1"),
            nlris: vec![v4("10.0.0.0/24")],
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            compute_policy: true,
            aspa: crate::rpki::AspaState::Unverified,
            signalled: None,
        }));
        let loc = shard.v4.0.get(&prefix).expect("Loc-RIB row");
        assert_eq!(loc[0].peer_addr, Some(addr));
        let adj = shard
            .adj_in(1)
            .unwrap()
            .v4
            .0
            .get(&prefix)
            .expect("Adj-RIB-In row");
        assert_eq!(adj[0].peer_addr, Some(addr));
    }

    #[test]
    fn denied_update_keeps_adj_in_but_withdraws_loc_rib() {
        let mut shard = BgpShard::default();
        // First a permitted route from peer 1.
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        assert_eq!(shard.v4.0.len(), 1);
        // Peer 1 re-sends the same prefix but policy now denies it.
        let out = shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", false));
        // Adj-RIB-In still holds it (for soft-reconfig); Loc-RIB drops it.
        assert_eq!(shard.adj_in(1).unwrap().v4.0.len(), 1);
        assert!(shard.v4.0.is_empty(), "denied route left no Loc-RIB winner");
        match &out[..] {
            [ShardOut::BestPathV4 { selected, .. }] => {
                assert!(selected.is_empty(), "no winner ⇒ main withdraws");
            }
            _ => panic!("expected BestPathV4 withdraw, got {out:?}"),
        }
    }

    /// The messages a shard handles write the Adj-RIB-In through the
    /// calls that note its changes for BMP: a route that comes, the same
    /// route again (nothing), a route policy denies (it was received all
    /// the same), and a withdrawal — of a route that is there, and not of
    /// one policy alone took out of the Loc-RIB (`rib_in` off).
    #[test]
    fn adj_in_notes_what_the_messages_change() {
        let mut shard = BgpShard::default();
        shard
            .bmp_received
            .set_enabled(crate::bgp::bmp::BmpFamily::Ipv4, true);
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        shard.handle(update_v4(1, "10.0.1.0/24", "192.0.2.1", false));
        let said = |shard: &mut BgpShard| -> Vec<(String, bool)> {
            shard
                .bmp_received
                .take()
                .iter()
                .map(|r| (r.nlri.prefix().to_string(), r.attr.is_some()))
                .collect()
        };
        assert_eq!(
            said(&mut shard),
            [
                ("10.0.0.0/24".to_string(), true),
                ("10.0.1.0/24".to_string(), true),
            ]
        );

        shard.handle(ShardMsg::WithdrawV4 {
            ident: 1,
            rd: None,
            nlri: v4("10.0.0.0/24"),
            rib_in: false,
        });
        assert!(shard.bmp_received.is_empty(), "the Adj-RIB-In keeps it");
        shard.handle(ShardMsg::WithdrawV4 {
            ident: 1,
            rd: None,
            nlri: v4("10.0.0.0/24"),
            rib_in: true,
        });
        shard.handle(ShardMsg::WithdrawV4 {
            ident: 1,
            rd: None,
            nlri: v4("10.0.0.0/24"),
            rib_in: true,
        });
        assert_eq!(said(&mut shard), [("10.0.0.0/24".to_string(), false)]);
    }

    /// What a pool worker hands over for BMP after a message: the
    /// changes the message made to the IPv4 Adj-RIBs-In, as (neighbor,
    /// prefix, epoch, announced).
    fn handed_over(shard: &mut BgpShard, msg: ShardMsg) -> Vec<(usize, String, Option<u32>, bool)> {
        handed_over_under(shard, msg)
            .into_iter()
            .flat_map(|(_, changes)| changes)
            .collect()
    }

    /// [`handed_over`], with the run each lot is handed over under.
    #[allow(clippy::type_complexity)]
    fn handed_over_under(
        shard: &mut BgpShard,
        msg: ShardMsg,
    ) -> Vec<(u32, Vec<(usize, String, Option<u32>, bool)>)> {
        let mut out = shard.handle(msg);
        shard.bmp_flush(&mut out);
        out.into_iter()
            .filter_map(|out| match out {
                ShardOut::BmpReceivedV4 { run, changes } => Some((
                    run,
                    changes
                        .iter()
                        .map(|r| {
                            let prefix = r.nlri.prefix().to_string();
                            (r.ident, prefix, r.epoch, r.attr.is_some())
                        })
                        .collect(),
                )),
                _ => None,
            })
            .collect()
    }

    /// A pool worker notes what changes in its IPv4 Adj-RIBs-In while it
    /// is told to, and hands that over after each message, marked with
    /// the Peer Up it knows the neighbor by. Of a neighbor it knows by
    /// none it hands over nothing. A session's end is no change of the
    /// table to report, and it ends the Peer Up: what the neighbor sends
    /// afterwards goes under the next one.
    #[test]
    fn a_worker_marks_what_it_notes_with_the_neighbors_peer_up() {
        let mut shard = BgpShard::default();
        shard.handle(ShardMsg::BmpPeer { ident: 1, epoch: 7 });
        let quiet = handed_over(&mut shard, update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        assert!(quiet.is_empty(), "not told to note anything: {quiet:?}");

        shard.handle(ShardMsg::BmpReceivedV4 { run: Some(3) });
        assert_eq!(
            handed_over_under(&mut shard, update_v4(1, "10.0.1.0/24", "192.0.2.1", true)),
            [(3, vec![(1, "10.0.1.0/24".to_string(), Some(7), true)])],
            "one lot, under the run the worker was told"
        );
        // Denied by policy, and received all the same.
        assert_eq!(
            handed_over(&mut shard, update_v4(1, "10.0.2.0/24", "192.0.2.1", false)),
            [(1, "10.0.2.0/24".to_string(), Some(7), true)]
        );
        assert_eq!(
            handed_over(
                &mut shard,
                ShardMsg::WithdrawV4 {
                    ident: 1,
                    rd: None,
                    nlri: v4("10.0.1.0/24"),
                    rib_in: true,
                }
            ),
            [(1, "10.0.1.0/24".to_string(), Some(7), false)]
        );

        // A neighbor no Peer Up is out for.
        let unknown = handed_over(&mut shard, update_v4(2, "10.0.3.0/24", "192.0.2.2", true));
        assert!(unknown.is_empty(), "{unknown:?}");
        assert!(
            shard.bmp_received.is_empty(),
            "and it is not kept for later"
        );

        // The session ends: the table goes, and nothing says so here.
        let down = handed_over(&mut shard, ShardMsg::PeerDown { ident: 1 });
        assert!(down.is_empty(), "{down:?}");
        assert!(shard.adj_in(1).is_none_or(|a| a.v4.0.is_empty()));
        let between = handed_over(&mut shard, update_v4(1, "10.0.4.0/24", "192.0.2.1", true));
        assert!(between.is_empty(), "the Peer Up ended: {between:?}");

        shard.handle(ShardMsg::BmpPeer { ident: 1, epoch: 9 });
        assert_eq!(
            handed_over(&mut shard, update_v4(1, "10.0.5.0/24", "192.0.2.1", true)),
            [(1, "10.0.5.0/24".to_string(), Some(9), true)]
        );

        shard.handle(ShardMsg::BmpReceivedV4 { run: None });
        let off = handed_over(&mut shard, update_v4(1, "10.0.6.0/24", "192.0.2.1", true));
        assert!(off.is_empty(), "{off:?}");

        // Told again: what it notes now is of another run.
        shard.handle(ShardMsg::BmpReceivedV4 { run: Some(4) });
        assert_eq!(
            handed_over_under(&mut shard, update_v4(1, "10.0.7.0/24", "192.0.2.1", true)),
            [(4, vec![(1, "10.0.7.0/24".to_string(), Some(9), true)])]
        );
    }

    /// The first pass of a BMP session over a neighbor's Adj-RIB-In asks
    /// a worker for its part of the table a chunk at a time: the
    /// prefixes after a position, no more than asked for, each with the
    /// paths the neighbor sent — a route policy denied among them — and
    /// whether the part ends there.
    #[test]
    fn a_worker_answers_for_a_neighbors_table_a_chunk_at_a_time() {
        let mut shard = BgpShard::default();
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        shard.handle(update_v4(1, "10.0.1.0/24", "192.0.2.1", false));
        shard.handle(update_v4(1, "10.0.2.0/24", "192.0.2.1", true));
        shard.handle(update_v4(2, "10.9.0.0/24", "192.0.2.2", true));
        let ask = |shard: &mut BgpShard, ident: usize, after: Option<&str>, max: usize| {
            let out = shard.handle(ShardMsg::BmpAdjInV4 {
                target: 4,
                session: 6,
                ident,
                after: after.map(|after| after.parse().unwrap()),
                max,
            });
            match &out[..] {
                [
                    ShardOut::BmpAdjInV4 {
                        target: 4,
                        session: 6,
                        ident: of,
                        rows,
                        done,
                    },
                ] if *of == ident => {
                    let prefixes: Vec<String> = rows
                        .iter()
                        .map(|(prefix, paths)| {
                            assert_eq!(paths.len(), 1, "{prefix}");
                            assert_eq!(paths[0].ident, ident, "{prefix}");
                            prefix.to_string()
                        })
                        .collect();
                    (prefixes, *done)
                }
                other => panic!("not the answer: {other:?}"),
            }
        };
        let chunk = |prefixes: &[&str], done: bool| {
            (
                prefixes.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
                done,
            )
        };
        assert_eq!(
            ask(&mut shard, 1, None, 2),
            chunk(&["10.0.0.0/24", "10.0.1.0/24"], false)
        );
        assert_eq!(
            ask(&mut shard, 1, Some("10.0.1.0/24"), 2),
            chunk(&["10.0.2.0/24"], true)
        );
        assert_eq!(
            ask(&mut shard, 1, None, 3),
            chunk(&["10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"], true)
        );
        assert_eq!(ask(&mut shard, 2, None, 8), chunk(&["10.9.0.0/24"], true));
        // A neighbor that sent this worker nothing.
        assert_eq!(ask(&mut shard, 3, None, 8), chunk(&[], true));
    }

    /// A pool worker answers a round of BMP's Statistics Reports once,
    /// with what it holds of the IPv4 Adj-RIB-In of every neighbor it
    /// knows by a Peer Up: nothing of the others, zero of one that sent
    /// it nothing, and the paths of one whose routes come with path
    /// identifiers. A route inbound policy denied is in the table.
    #[test]
    fn a_worker_counts_its_part_of_each_neighbors_table_for_a_round() {
        let mut shard = BgpShard::default();
        let ask = |shard: &mut BgpShard, add_path: &[usize]| {
            let out = shard.handle(ShardMsg::BmpStatsV4 {
                round: 11,
                add_path: add_path.to_vec(),
            });
            match &out[..] {
                [ShardOut::BmpStatsV4 { round: 11, counts }] => counts.clone(),
                other => panic!("not the answer: {other:?}"),
            }
        };
        // A worker that knows no neighbor answers all the same.
        assert_eq!(ask(&mut shard, &[]), []);

        shard.handle(ShardMsg::BmpPeer { ident: 1, epoch: 7 });
        shard.handle(ShardMsg::BmpPeer { ident: 2, epoch: 8 });
        shard.handle(ShardMsg::BmpPeer { ident: 3, epoch: 9 });
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        shard.handle(update_v4(1, "10.0.1.0/24", "192.0.2.1", false));
        // Two paths for one prefix, as a neighbor that sends path
        // identifiers has them.
        for id in [1, 2] {
            let ShardMsg::UpdateV4(mut update) = update_v4(2, "10.9.0.0/24", "192.0.2.2", true)
            else {
                unreachable!()
            };
            update.nlri.id = id;
            shard.handle(ShardMsg::UpdateV4(update));
        }
        shard.handle(update_v4(2, "10.9.1.0/24", "192.0.2.2", true));
        // A neighbor BMP was told nothing of.
        shard.handle(update_v4(4, "10.4.0.0/24", "192.0.2.4", true));

        assert_eq!(ask(&mut shard, &[]), [(1, 7, 2), (2, 8, 2), (3, 9, 0)]);
        assert_eq!(ask(&mut shard, &[2]), [(1, 7, 2), (2, 8, 3), (3, 9, 0)]);

        // A session that ended is no longer one to answer for.
        shard.handle(ShardMsg::PeerDown { ident: 1 });
        assert_eq!(ask(&mut shard, &[2]), [(2, 8, 3), (3, 9, 0)]);
    }

    #[test]
    fn withdraw_v4_removes_loc_rib_and_reports_replaced() {
        // The N>1 withdraw path: the `WithdrawV4` handler now removes the
        // Loc-RIB row itself (so the Lua hook can read its attrs) and
        // hands it to `best_path_delta_v4` as the already-removed set. The
        // delta must still report the row as `replaced` and empty the
        // Loc-RIB — identical to the pre-restructure behaviour.
        let mut shard = BgpShard::default();
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        assert_eq!(shard.v4.0.len(), 1);
        let out = shard.handle(ShardMsg::WithdrawV4 {
            ident: 1,
            rd: None,
            nlri: v4("10.0.0.0/24"),
            rib_in: true,
        });
        assert!(shard.v4.0.is_empty(), "withdraw cleared the Loc-RIB");
        assert!(
            shard.adj_in(1).is_none_or(|a| a.v4.0.is_empty()),
            "Adj-RIB-In row dropped too (rib_in)"
        );
        match &out[..] {
            [
                ShardOut::BestPathV4 {
                    selected, replaced, ..
                },
            ] => {
                assert!(selected.is_empty(), "no survivor ⇒ main withdraws");
                assert_eq!(
                    replaced.len(),
                    1,
                    "the withdrawn row is reported as replaced"
                );
            }
            _ => panic!("expected one BestPathV4, got {out:?}"),
        }
    }

    #[test]
    fn withdraw_v4_that_removes_nothing_reports_no_delta() {
        // A looped UPDATE (treat-as-withdraw) from a peer with no path in
        // the Loc-RIB changes nothing: no delta, so main neither reinstalls
        // the survivor nor re-advertises it. Its Adj-RIB-In row still goes.
        let mut shard = BgpShard::default();
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        shard.handle(update_v4(2, "10.0.0.0/24", "192.0.2.2", false));
        assert_eq!(shard.v4.candidates("10.0.0.0/24".parse().unwrap()).len(), 1);
        let out = shard.handle(ShardMsg::WithdrawV4 {
            ident: 2,
            rd: None,
            nlri: v4("10.0.0.0/24"),
            rib_in: true,
        });
        assert!(out.is_empty(), "no delta, got {out:?}");
        assert_eq!(shard.v4.candidates("10.0.0.0/24".parse().unwrap()).len(), 1);
        assert!(
            shard.adj_in(2).is_none_or(|a| a.v4.0.is_empty()),
            "Adj-RIB-In row dropped (rib_in)"
        );

        // An unknown prefix leaves no empty Loc-RIB entry behind.
        let out = shard.handle(ShardMsg::WithdrawV4 {
            ident: 2,
            rd: None,
            nlri: v4("10.9.0.0/24"),
            rib_in: true,
        });
        assert!(out.is_empty(), "no delta, got {out:?}");
        assert!(!shard.v4.0.contains_key(&"10.9.0.0/24".parse().unwrap()));
    }

    /// A deny-all inbound policy snapshot.
    fn deny_all() -> Option<Arc<super::super::InPolicy>> {
        use crate::policy::{PolicyAction, PolicyList};
        let mut deny = PolicyList::default();
        deny.entry(10).action = PolicyAction::Deny;
        Some(Arc::new(super::super::InPolicy {
            prefix_set: Default::default(),
            policy_list: crate::bgp::policy::PolicyListValue {
                name: Some("IN".into()),
                policy_list: Some(deny),
            },
        }))
    }

    #[test]
    fn soft_in_deny_of_a_route_never_accepted_reports_no_delta() {
        // Peer 2's route was denied on arrival, so only its Adj-RIB-In row
        // exists. A soft-in replay that denies it again changes nothing.
        let mut shard = BgpShard::default();
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        shard.handle(update_v4(2, "10.0.0.0/24", "192.0.2.2", false));
        shard.set_in_policy(2, deny_all());
        let out = shard.handle(ShardMsg::SoftInV4 {
            ident: 2,
            from_client: false,
        });
        assert!(out.is_empty(), "no delta, got {out:?}");
        assert_eq!(shard.v4.candidates("10.0.0.0/24".parse().unwrap()).len(), 1);

        // Control: denying peer 1's accepted route reports the change.
        shard.set_in_policy(1, deny_all());
        let out = shard.handle(ShardMsg::SoftInV4 {
            ident: 1,
            from_client: false,
        });
        assert_eq!(out.len(), 1, "one delta, got {out:?}");
        assert!(
            shard
                .v4
                .candidates("10.0.0.0/24".parse().unwrap())
                .is_empty()
        );
    }

    #[test]
    fn denied_update_v4_of_a_route_never_accepted_reports_no_delta() {
        let mut shard = BgpShard::default();
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        let out = shard.handle(update_v4(2, "10.0.0.0/24", "192.0.2.2", false));
        assert!(out.is_empty(), "no delta, got {out:?}");
        // Control: peer 1's own route, now denied, reports the removal.
        let out = shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", false));
        assert_eq!(out.len(), 1, "one delta, got {out:?}");
    }

    /// `network` is originated with the attribute it has without shards,
    /// so with a MED of 0; a redistributed route with the attribute and
    /// the weight its `redistribute` row gave it.
    #[test]
    fn originate_takes_the_attribute_and_weight_it_is_given() {
        let mut shard = BgpShard::default();
        let net: ipnet::Ipv4Net = "10.0.0.0/24".parse().unwrap();
        shard.handle(ShardMsg::OriginateV4 {
            prefix: net,
            remote_id: 0,
            attr: None,
            weight: 32768,
            withdraw: false,
        });
        let row = shard.v4.candidates(net)[0].clone();
        assert_eq!(*row.attr, bgp_packet::BgpAttr::new());
        assert_eq!(row.attr.med.as_ref().map(|m| m.med), Some(0));
        assert_eq!(row.weight, 32768);

        let redist: ipnet::Ipv4Net = "10.1.0.0/24".parse().unwrap();
        let mut attr = bgp_packet::BgpAttr::new();
        attr.med = Some(bgp_packet::Med::new(55));
        attr.local_pref = Some(bgp_packet::LocalPref::new(200));
        shard.handle(ShardMsg::OriginateV4 {
            prefix: redist,
            remote_id: 2,
            attr: Some(attr),
            weight: 100,
            withdraw: false,
        });
        let row = shard.v4.candidates(redist)[0].clone();
        assert_eq!(row.attr.med.as_ref().map(|m| m.med), Some(55));
        assert_eq!(
            row.attr.local_pref.as_ref().map(|l| l.local_pref),
            Some(200)
        );
        assert_eq!(row.weight, 100);
        assert_eq!(row.remote_id, 2);
    }

    #[test]
    fn originate_withdraw_that_removes_nothing_reports_no_delta() {
        // Removing a `network` that was never originated, while a peer's
        // path is best: no delta, so main neither reinstalls nor re-sends.
        let mut shard = BgpShard::default();
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        let out = shard.handle(ShardMsg::OriginateV4 {
            prefix: "10.0.0.0/24".parse().unwrap(),
            remote_id: 0,
            attr: None,
            weight: 32768,
            withdraw: true,
        });
        assert!(out.is_empty(), "no delta, got {out:?}");
        assert_eq!(shard.v4.candidates("10.0.0.0/24".parse().unwrap()).len(), 1);

        // Control: withdrawing one that was originated reports the peer's
        // path as the new selection.
        shard.handle(ShardMsg::OriginateV4 {
            prefix: "10.0.0.0/24".parse().unwrap(),
            remote_id: 0,
            attr: None,
            weight: 32768,
            withdraw: false,
        });
        let out = shard.handle(ShardMsg::OriginateV4 {
            prefix: "10.0.0.0/24".parse().unwrap(),
            remote_id: 0,
            attr: None,
            weight: 32768,
            withdraw: true,
        });
        assert_eq!(out.len(), 1, "one delta, got {out:?}");
    }

    /// Review finding #23: the N>1 next-hop re-evaluation must report the
    /// candidates it flipped — AddPath peers hold every candidate, and the
    /// selection alone does not tell main which path-ids to withdraw or
    /// re-send. A re-evaluation that flips nothing reports none.
    #[test]
    fn nexthop_reeval_reports_the_flipped_candidates() {
        let mut shard = BgpShard::default();
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        shard.handle(update_v4(2, "10.0.0.0/24", "192.0.2.2", true));
        let nh: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let reeval = |shard: &mut BgpShard, reachable: bool| {
            let out = shard.handle(ShardMsg::NexthopReachableBatchV4 {
                nlris: vec![v4("10.0.0.0/24")],
                nh,
                state: crate::bgp::nht::NexthopState {
                    reachable,
                    metric: 0,
                },
            });
            match out.as_slice() {
                [
                    ShardOut::BestPathV4 {
                        nexthop_flipped, ..
                    },
                ] => nexthop_flipped
                    .iter()
                    .map(|r| (r.ident, r.nexthop_reachable))
                    .collect::<Vec<_>>(),
                _ => panic!("expected one BestPathV4, got {out:?}"),
            }
        };
        assert_eq!(reeval(&mut shard, false), vec![(1, false)]);
        assert_eq!(reeval(&mut shard, false), vec![], "nothing flipped");
        assert_eq!(reeval(&mut shard, true), vec![(1, true)]);
    }

    /// A pool batch re-evaluation carries the IGP cost: the rows take it
    /// and the best path moves to the nearer next hop.
    #[test]
    fn nexthop_reeval_carries_the_igp_cost() {
        let mut shard = BgpShard::default();
        // Identical but for the next hop; the slot breaks the tie: 1.
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        shard.handle(update_v4(2, "10.0.0.0/24", "192.0.2.2", true));
        let prefix: ipnet::Ipv4Net = "10.0.0.0/24".parse().unwrap();
        let best = |shard: &BgpShard| {
            shard
                .v4
                .candidates(prefix)
                .iter()
                .find(|r| r.best_path)
                .unwrap()
                .ident
        };
        assert_eq!(best(&shard), 1);
        shard.handle(ShardMsg::NexthopReachableBatchV4 {
            nlris: vec![v4("10.0.0.0/24")],
            nh: "192.0.2.1".parse().unwrap(),
            state: crate::bgp::nht::NexthopState {
                reachable: true,
                metric: 20,
            },
        });
        let row = |ident| {
            shard
                .v4
                .candidates(prefix)
                .iter()
                .find(|r| r.ident == ident)
                .unwrap()
                .igp_metric
        };
        assert_eq!((row(1), row(2)), (20, 0));
        assert_eq!(best(&shard), 2, "the nearer next hop wins");
    }

    /// The counter `maximum-prefix` reads, against a full scan of the rows.
    fn scanned_v4(shard: &BgpShard, ident: usize) -> usize {
        shard
            .v4
            .0
            .iter()
            .map(|(_, rows)| rows.iter().filter(|r| r.ident == ident).count())
            .sum()
    }

    fn accepted_v4(shard: &BgpShard, ident: usize) -> usize {
        let count = shard.accepted_paths(ident, bgp_packet::Afi::Ip, bgp_packet::Safi::Unicast);
        assert_eq!(count, scanned_v4(shard, ident), "counter drifted from rows");
        count
    }

    #[test]
    fn accepted_paths_follows_every_loc_rib_change() {
        let mut shard = BgpShard::default();
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        shard.handle(update_v4(1, "10.0.1.0/24", "192.0.2.1", true));
        shard.handle(update_v4(2, "10.0.1.0/24", "192.0.2.2", true));
        assert_eq!(accepted_v4(&shard, 1), 2);
        assert_eq!(accepted_v4(&shard, 2), 1, "each peer counts its own rows");

        // Re-announcing replaces the row.
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.9", true));
        assert_eq!(accepted_v4(&shard, 1), 2);

        // A denied route stays in Adj-RIB-In but no longer counts.
        shard.handle(update_v4(1, "10.0.0.0/24", "192.0.2.9", false));
        assert_eq!(accepted_v4(&shard, 1), 1);
        assert_eq!(
            shard.adj_in_count(1, bgp_packet::Afi::Ip, bgp_packet::Safi::Unicast),
            2
        );

        // A route denied from the start never counts.
        shard.handle(update_v4(1, "10.0.2.0/24", "192.0.2.1", false));
        assert_eq!(accepted_v4(&shard, 1), 1);

        shard.handle(ShardMsg::WithdrawV4 {
            ident: 1,
            rd: None,
            nlri: v4("10.0.1.0/24"),
            rib_in: true,
        });
        assert_eq!(accepted_v4(&shard, 1), 0);
        assert_eq!(accepted_v4(&shard, 2), 1);

        shard.handle(ShardMsg::PeerDown { ident: 2 });
        assert_eq!(accepted_v4(&shard, 2), 0);
    }

    /// FRR counts per path, so path ids cannot get around the limit.
    #[test]
    fn accepted_paths_counts_each_add_path_path() {
        let mut shard = BgpShard::default();
        for id in 1..=3 {
            let mut msg = update_v4(1, "10.0.0.0/24", "192.0.2.1", true);
            if let ShardMsg::UpdateV4(u) = &mut msg {
                u.nlri.id = id;
            }
            shard.handle(msg);
        }
        assert_eq!(accepted_v4(&shard, 1), 3);
    }

    #[test]
    fn accepted_paths_counts_ipv6_on_its_own() {
        use bgp_packet::{Afi, Safi};
        let mut shard = BgpShard::default();
        shard.handle(update_v6(1, "2001:db8::/48"));
        assert_eq!(shard.accepted_paths(1, Afi::Ip6, Safi::Unicast), 1);
        assert_eq!(shard.accepted_paths(1, Afi::Ip, Safi::Unicast), 0);
    }

    /// `show` reads the read replica at N>1, so it must count like the pool.
    #[test]
    fn mirror_v4_keeps_the_same_count_as_the_pool_table() {
        let mut mirror = BgpShard::default();
        let mut pool = BgpShard::default();
        let apply = |mirror: &mut BgpShard, out: Vec<ShardOut>| {
            for o in out {
                if let ShardOut::BestPathV4 {
                    prefix,
                    selected,
                    replaced,
                    added,
                    ..
                } = o
                {
                    mirror.mirror_v4(prefix.prefix, added.as_ref(), &replaced, selected.first());
                }
            }
        };
        let out = pool.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        apply(&mut mirror, out);
        let out = pool.handle(update_v4(1, "10.0.1.0/24", "192.0.2.1", true));
        apply(&mut mirror, out);
        assert_eq!(accepted_v4(&mirror, 1), accepted_v4(&pool, 1));

        let out = pool.handle(update_v4(1, "10.0.0.0/24", "192.0.2.9", true));
        apply(&mut mirror, out);
        assert_eq!(accepted_v4(&mirror, 1), 2, "a replace does not add");

        let out = pool.handle(update_v4(1, "10.0.0.0/24", "192.0.2.9", false));
        apply(&mut mirror, out);
        assert_eq!(accepted_v4(&mirror, 1), 1, "a deny removes");

        let out = pool.handle(ShardMsg::PeerDown { ident: 1 });
        apply(&mut mirror, out);
        assert_eq!(accepted_v4(&mirror, 1), 0, "a peer-down sweep removes");
    }

    #[test]
    fn a_barrier_is_answered_with_the_counts() {
        let mut shard = BgpShard::default();
        shard.handle(update_v4(3, "10.0.0.0/24", "192.0.2.1", false));
        shard.handle(update_v4(3, "10.0.1.0/24", "192.0.2.1", true));
        let out = shard.handle(ShardMsg::MaxPrefixBarrierV4 { ident: 3, seq: 9 });
        assert!(
            matches!(
                out[..],
                [ShardOut::MaxPrefixBarrierV4 {
                    ident: 3,
                    seq: 9,
                    accepted: 1,
                    received: 2,
                }]
            ),
            "the answer reports the shard's counts: {out:?}"
        );
    }

    /// What follows the candidate paths is told by the mirror what the
    /// table of a single shard tells it: a path that came, changed or
    /// went, and nothing of one that is replaced by its like.
    #[test]
    fn mirror_v4_notes_the_paths_that_change() {
        let mut mirror = BgpShard::default();
        let mut pool = BgpShard::default();
        let prefix: Ipv4Net = "10.0.0.0/24".parse().unwrap();
        pool.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        let first = pool.v4.candidates(prefix)[0].clone();
        pool.handle(update_v4(1, "10.0.0.0/24", "192.0.2.9", true));
        let second = pool.v4.candidates(prefix)[0].clone();
        pool.handle(update_v4(2, "10.0.0.0/24", "192.0.2.2", true));
        let other = pool
            .v4
            .candidates(prefix)
            .iter()
            .find(|row| row.ident == 2)
            .unwrap()
            .clone();

        // Nobody follows: nothing is kept.
        mirror.mirror_v4(prefix, Some(&first), &[], Some(&first));
        assert!(mirror.v4.5.take().is_empty());
        mirror.mirror_v4(prefix, None, std::slice::from_ref(&first), None);

        mirror.v4.5.set_enabled(true);
        mirror.mirror_v4(prefix, Some(&first), &[], Some(&first));
        assert_eq!(mirror.v4.5.take(), [(prefix, 1, 0)], "a path comes");

        // Replaced by its like, as a soft reset that changes nothing
        // reports it — with the row it replaces, or without.
        mirror.mirror_v4(
            prefix,
            Some(&first),
            std::slice::from_ref(&first),
            Some(&first),
        );
        mirror.mirror_v4(prefix, Some(&first), &[], Some(&first));
        assert!(mirror.v4.5.is_empty(), "the same path again");

        // Replaced by other attributes: named once, not as gone and come.
        mirror.mirror_v4(
            prefix,
            Some(&second),
            std::slice::from_ref(&first),
            Some(&second),
        );
        assert_eq!(mirror.v4.5.take(), [(prefix, 1, 0)], "a path changes");

        // Kept past its session as stale, then sent again by the next:
        // each is a change, though the row reads the same.
        let mut kept = second.clone();
        kept.stale = true;
        mirror.mirror_v4(
            prefix,
            Some(&kept),
            std::slice::from_ref(&second),
            Some(&kept),
        );
        assert_eq!(mirror.v4.5.take(), [(prefix, 1, 0)], "kept as stale");
        mirror.mirror_v4(
            prefix,
            Some(&second),
            std::slice::from_ref(&kept),
            Some(&second),
        );
        assert_eq!(mirror.v4.5.take(), [(prefix, 1, 0)], "sent again");

        // A path of another neighbor comes beside it and is not selected.
        mirror.mirror_v4(prefix, Some(&other), &[], Some(&second));
        assert_eq!(mirror.v4.5.take(), [(prefix, 2, 0)], "another path");

        // One goes; a selection that changes with no path coming or
        // going is not a change of the candidates.
        mirror.mirror_v4(prefix, None, std::slice::from_ref(&second), Some(&other));
        assert_eq!(mirror.v4.5.take(), [(prefix, 1, 0)], "a path goes");
        mirror.mirror_v4(prefix, None, &[], Some(&other));
        assert!(mirror.v4.5.is_empty(), "only the selection");

        // Paused, as for the sweep of a session that ended.
        mirror.bmp_adj_in_pause(true);
        mirror.mirror_v4(prefix, None, std::slice::from_ref(&other), None);
        assert!(mirror.v4.5.is_empty(), "paused");
        assert!(mirror.v4.candidates(prefix).is_empty());
    }

    /// The read replica refreshes a flipped candidate in place.
    #[test]
    fn mirror_v4_refresh_replaces_the_row_in_place() {
        let mut mirror = BgpShard::default();
        let mut pool = BgpShard::default();
        pool.handle(update_v4(1, "10.0.0.0/24", "192.0.2.1", true));
        let prefix: Ipv4Net = "10.0.0.0/24".parse().unwrap();
        let row = pool.v4.candidates(prefix)[0].clone();
        mirror.mirror_v4(prefix, Some(&row), &[], Some(&row));
        let mut flipped = row.clone();
        flipped.nexthop_reachable = false;
        mirror.mirror_v4_refresh(prefix, &[flipped]);
        let cands = mirror.v4.candidates(prefix);
        assert_eq!(cands.len(), 1);
        assert!(!cands[0].nexthop_reachable);
    }

    #[test]
    fn peer_down_withdraws_all_its_routes_and_drops_slice() {
        let mut shard = BgpShard::default();
        shard.handle(update_v4(7, "10.0.0.0/24", "192.0.2.1", true));
        shard.handle(update_v4(7, "10.0.1.0/24", "192.0.2.1", true));
        assert_eq!(shard.v4.0.len(), 2);
        let out = shard.handle(ShardMsg::PeerDown { ident: 7 });
        // One BestPathV4 per contributed prefix, each an empty-winner
        // withdraw (peer 7 was the only contributor).
        assert_eq!(out.len(), 2, "one delta per contributed prefix");
        assert!(
            out.iter().all(|o| matches!(
                o,
                ShardOut::BestPathV4 { selected, .. } if selected.is_empty()
            )),
            "every prefix withdrawn (no surviving winner)"
        );
        // select_best_path pruned the now-empty Loc-RIB keys.
        assert!(shard.v4.0.is_empty(), "Loc-RIB emptied");
        assert!(shard.adj_in(7).is_none(), "peer's adj-in slice dropped");
    }

    /// `set next-hop <addr>` as peer `ident`'s replicated inbound policy.
    fn set_next_hop_policy(shard: &mut BgpShard, ident: usize, nh: &str) {
        use crate::bgp::policy::{PolicyListValue, PrefixSetValue};
        use crate::policy::{PolicyAction, PolicyList, SetNextHop};
        let mut list = PolicyList::default();
        list.entry(10).action = PolicyAction::Permit;
        list.entry(10).set_next_hop = Some(SetNextHop::Address(nh.parse().unwrap()));
        shard.set_in_policy(
            ident,
            Some(std::sync::Arc::new(super::super::InPolicy {
                prefix_set: PrefixSetValue::default(),
                policy_list: PolicyListValue {
                    name: Some("IN".into()),
                    policy_list: Some(list),
                },
            })),
        );
    }

    /// Main stamps a row with the state of the received next hop, the one
    /// it tracks. A row whose inbound policy set another goes in pending,
    /// and main is told to track the one the policy set.
    #[test]
    fn a_next_hop_the_inbound_policy_sets_goes_in_pending() {
        let mut shard = BgpShard {
            nht: ShardNht::Inline,
            ..BgpShard::default()
        };
        set_next_hop_policy(&mut shard, 7, "192.0.2.9");
        let out = shard.handle(update_v4_compute(7, "10.0.0.0/24", "192.0.2.1"));
        let prefix: Ipv4Net = "10.0.0.0/24".parse().unwrap();
        let set: std::net::IpAddr = "192.0.2.9".parse().unwrap();
        let received: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        assert!(
            matches!(
                &out[..],
                [
                    ShardOut::BestPathV4 { selected, .. },
                    ShardOut::TrackNexthopV4 { prefix: p, nh },
                    ShardOut::ReleaseNexthopV4 { prefix: q, nh: r },
                ] if selected.is_empty() && *p == prefix && *nh == set && *q == prefix && *r == received
            ),
            "pending: not selected; main tracks the policy's next hop and \
             releases the received one, got {out:?}"
        );
        let row = &shard.v4.candidates(prefix)[0];
        assert!(!row.nexthop_reachable);

        // The policy keeps the received next hop: main's state stands.
        set_next_hop_policy(&mut shard, 7, "192.0.2.1");
        let out = shard.handle(update_v4_compute(7, "10.0.0.0/24", "192.0.2.1"));
        assert!(
            matches!(&out[..], [ShardOut::BestPathV4 { selected, .. }] if selected.len() == 1),
            "{out:?}"
        );
    }

    /// A pool worker holds the row pending as the inline shard does, but
    /// hands back no received next hop: another neighbor's UPDATE for the
    /// prefix, with the same next hop, may be on its way to it.
    #[test]
    fn a_pool_worker_releases_no_received_next_hop() {
        let mut shard = BgpShard {
            nht: ShardNht::Pool,
            ..BgpShard::default()
        };
        set_next_hop_policy(&mut shard, 7, "192.0.2.9");
        let out = shard.handle(update_v4_compute(7, "10.0.0.0/24", "192.0.2.1"));
        assert!(
            matches!(
                &out[..],
                [ShardOut::BestPathV4 { .. }, ShardOut::TrackNexthopV4 { .. }]
            ),
            "{out:?}"
        );
    }

    /// The inline shard hands back the received next hop of a route its
    /// policy denies, unless another path of the prefix uses it.
    #[test]
    fn a_denied_routes_received_next_hop_is_handed_back() {
        use crate::bgp::policy::{PolicyListValue, PrefixSetValue};
        use crate::policy::{PolicyAction, PolicyList};
        let mut shard = BgpShard {
            nht: ShardNht::Inline,
            ..BgpShard::default()
        };
        let mut deny = PolicyList::default();
        deny.entry(10).action = PolicyAction::Deny;
        shard.set_in_policy(
            7,
            Some(std::sync::Arc::new(super::super::InPolicy {
                prefix_set: PrefixSetValue::default(),
                policy_list: PolicyListValue {
                    name: Some("IN".into()),
                    policy_list: Some(deny),
                },
            })),
        );
        let out = shard.handle(update_v4_compute(7, "10.0.0.0/24", "192.0.2.1"));
        assert!(
            matches!(&out[..], [ShardOut::ReleaseNexthopV4 { .. }]),
            "{out:?}"
        );

        // Peer 9's path uses the same next hop: kept.
        shard.handle(update_v4_compute(9, "10.0.0.0/24", "192.0.2.1"));
        let out = shard.handle(update_v4_compute(7, "10.0.0.0/24", "192.0.2.1"));
        assert!(out.is_empty(), "{out:?}");
    }

    /// A VRF instance tracks no next hops: what main sent stands, as
    /// before.
    #[test]
    fn without_next_hop_tracking_the_policy_next_hop_is_not_pending() {
        let mut shard = BgpShard::default();
        set_next_hop_policy(&mut shard, 7, "192.0.2.9");
        let out = shard.handle(update_v4_compute(7, "10.0.0.0/24", "192.0.2.1"));
        assert!(
            matches!(&out[..], [ShardOut::BestPathV4 { selected, .. }] if selected.len() == 1),
            "{out:?}"
        );
    }

    #[test]
    fn compute_policy_consults_replicated_snapshot() {
        use super::super::InPolicy;
        use crate::bgp::policy::{PolicyListValue, PrefixSetValue};

        let mut shard = BgpShard::default();

        // No snapshot ⇒ compute_policy falls back to default-permit.
        let out = shard.handle(update_v4_compute(7, "10.0.0.0/24", "192.0.2.1"));
        assert!(
            matches!(&out[..], [ShardOut::BestPathV4 { selected, .. }] if selected.len() == 1),
            "no snapshot ⇒ default-permit, route enters Loc-RIB"
        );

        // Replicate a deny: a prefix-set bound by name but unresolved
        // denies every prefix (apply_policy_net: name set + object None).
        let deny = std::sync::Arc::new(InPolicy {
            prefix_set: PrefixSetValue {
                name: Some("deny".into()),
                prefix_set: None,
            },
            policy_list: PolicyListValue::default(),
        });
        shard.set_in_policy(7, Some(deny));
        let out = shard.handle(update_v4_compute(7, "10.0.2.0/24", "192.0.2.1"));
        // A new prefix denied changes no selection, so there is no delta.
        assert!(
            out.is_empty(),
            "no delta for a denied new prefix, got {out:?}"
        );
        assert!(
            shard
                .v4
                .candidates("10.0.2.0/24".parse().unwrap())
                .is_empty(),
            "replicated deny ⇒ route rejected from Loc-RIB"
        );

        // A peer with no snapshot is unaffected (lookup is per-ident).
        let out = shard.handle(update_v4_compute(9, "10.0.3.0/24", "192.0.2.1"));
        assert!(
            matches!(&out[..], [ShardOut::BestPathV4 { selected, .. }] if selected.len() == 1),
            "other peer still default-permits"
        );

        // Clearing the snapshot restores default-permit for peer 7.
        shard.set_in_policy(7, None);
        let out = shard.handle(update_v4_compute(7, "10.0.4.0/24", "192.0.2.1"));
        assert!(
            matches!(&out[..], [ShardOut::BestPathV4 { selected, .. }] if selected.len() == 1),
            "cleared snapshot ⇒ default-permit again"
        );
    }

    fn dump_params() -> super::super::msg::DumpParamsV4 {
        super::super::msg::DumpParamsV4 {
            add_path: false,
            llgr_v4: true,
            enhe: super::super::super::route::EnheNextHop::Off,
            egress_high_water: 64,
        }
    }

    #[test]
    fn dump_v4_empty_slice_acks_zero() {
        // A2 step ② — an empty shard slice still acks so main's barrier can
        // count this shard.
        let mut shard = BgpShard::default();
        let ctx = std::sync::Arc::new(super::super::super::route::SyncCtx::for_test());
        let out = shard.handle(ShardMsg::DumpV4 {
            req_id: 42,
            ctx,
            params: dump_params(),
        });
        assert!(matches!(
            out.as_slice(),
            [ShardOut::DumpDoneV4 {
                req_id: 42,
                sent: 0,
                advertised,
                ..
            }] if advertised.is_empty()
        ));
    }

    #[test]
    fn dump_v4_sends_its_slice() {
        // A2 step ②/③ — the shard builds + encodes its Loc-RIB slice,
        // reports the UPDATE count, and returns the Adj-RIB-Out delta main
        // records. `for_test` has no writer (`packet_tx` None) so nothing
        // actually leaves, but the build + encode path still runs and
        // counts. The route is from a different peer (ident 5 ≠ the ctx's
        // ident 0), so split-horizon keeps it.
        let mut shard = BgpShard::default();
        shard.handle(update_v4_compute(5, "10.0.0.0/24", "192.0.2.1"));
        let ctx = std::sync::Arc::new(super::super::super::route::SyncCtx::for_test());
        let out = shard.handle(ShardMsg::DumpV4 {
            req_id: 7,
            ctx,
            params: dump_params(),
        });
        assert!(
            matches!(
                out.as_slice(),
                [ShardOut::DumpDoneV4 { req_id: 7, ident: 0, sent, advertised }]
                    if *sent >= 1 && advertised.len() == 1
            ),
            "the shard's one route is built + encoded into >=1 UPDATE and reported \
             as one adj_out delta: {out:?}"
        );
    }

    /// Review finding #29: toward an extended-next-hop peer with no
    /// link-local known yet the shard sends nothing — the legacy encoding
    /// would carry our router-id as the next-hop — but still reports the
    /// row, so main records it and sends it once the address is reported.
    #[test]
    fn dump_v4_holds_back_with_no_link_local() {
        let mut shard = BgpShard::default();
        shard.handle(update_v4_compute(5, "10.0.0.0/24", "192.0.2.1"));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut ctx = super::super::super::route::SyncCtx::for_test();
        ctx.packet_tx = Some(tx);
        let params = super::super::msg::DumpParamsV4 {
            enhe: super::super::super::route::EnheNextHop::Missing,
            ..dump_params()
        };
        let out = shard.handle(ShardMsg::DumpV4 {
            req_id: 8,
            ctx: std::sync::Arc::new(ctx),
            params,
        });
        assert!(
            matches!(
                out.as_slice(),
                [ShardOut::DumpDoneV4 { req_id: 8, sent: 0, advertised, .. }]
                    if advertised.len() == 1
            ),
            "nothing sent, the row reported: {out:?}"
        );
        assert!(rx.try_recv().is_err(), "no UPDATE left the shard");
    }
}
