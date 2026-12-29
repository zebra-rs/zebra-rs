//! Per-update-group egress task — **the engine (not yet reduce-wired)**.
//!
//! Plan: `docs/design/bgp-egress-group-task-migration.md`. One persistent task
//! per [`UpdateGroup`](super::update_group::UpdateGroup) that — at the end of
//! the migration — owns the group's adj-out + encode and fans bytes to its
//! member peers: **M tasks (groups), not N (peers)**, coalescing *and*
//! off-main-parallel. A per-peer egress task (PET) is the M=1 case.
//!
//! The lifecycle shell (member tracking, idle) came first. This step adds
//! the [`Engine`]: it captures each member's [`SyncCtx`] and can build one
//! best-path advertisement **once** (the shared group transform), record it in
//! the group's `adj_out`, encode it **once**, and **fan** the bytes to every
//! member except the path's source (split-horizon). It is the per-group twin
//! of the PET `Engine` — `send_ipv4_direct` fanned across members.
//!
//! The engine is **not wired into the reduce yet**: `attach`/`detach` feed the member
//! set live (so the engine holds real `SyncCtx`s at gate-on), but no
//! `Advertise`/`Withdraw` delta is routed to it — those land later. So
//! gate-on egress is unchanged; the engine is exercised by the unit tests.
//! Default off; gate-off is byte-identical.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use bgp_packet::{BgpAttr, Ipv4Nlri, UpdatePacket};
use bytes::BytesMut;
use ipnet::Ipv4Net;
use tokio::sync::mpsc::{self, UnboundedSender};

use crate::context::task::Task;

use super::adj_rib::{AdjRibTable, Out};
use super::bmp::egress::{self as bmp_egress, SentAnswer, SentCount, SentReport, SentTap};
use super::route::{BgpRib, EnheNextHop, SyncCtx};
use super::store::BgpAttrStore;
use super::update_group::{UpdateGroupId, encode_ipv4_update};

/// `ZEBRA_BGP_EGRESS_GROUP_TASK=1` opts into the per-update-group egress task
/// (the group-task migration). Default off: egress stays on the update-group
/// flush / the per-peer PET, unchanged. Read once — the egress model is fixed
/// for the instance lifetime, like the other sharding gates.
pub fn egress_group_task_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("ZEBRA_BGP_EGRESS_GROUP_TASK")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    })
}

/// One egress operation the `attach`/`detach` (and, later, the reduce)
/// machinery forwards to a group's task. `AddMember` carries the member's
/// `SyncCtx` (its packet sink and the shared egress identity) so the engine can
/// build and fan, plus the group's `add_path` flag. The split-horizon source
/// is the engine's to derive: an `Advertise` row's `ident`, a `Withdraw`'s
/// withdrawn Adj-RIB-Out row's.
#[derive(Debug)]
pub enum GroupEgressDeltaV4 {
    AddMember {
        ident: usize,
        ctx: Box<SyncCtx>,
        add_path: bool,
    },
    RemoveMember {
        ident: usize,
    },
    /// The new best path for `prefix`. The split-horizon source is the path's
    /// own origin (`rib.ident`), derived in the engine — no separate field.
    Advertise {
        prefix: Ipv4Net,
        rib: BgpRib,
    },
    /// A route the session-up sync (`route_sync_ipv4`) already sent to a NEW
    /// member directly — record it in the group `adj_out` *without* re-sending,
    /// so the group's later withdraws reach that member (a late peer that is
    /// the first of a new group would otherwise be invisible to the group).
    /// Mirrors the PET's DumpV4 ③ `RecordAdjOut`.
    RecordAdjOut {
        prefix: Ipv4Net,
        rib: BgpRib,
    },
    /// Send member `ident` the group's Adj-RIB-Out again. An `Advertise`
    /// does not send what the group was sent already, so main asks for it
    /// when the member asked (ROUTE-REFRESH) or the operator did (`clear …
    /// soft out`). It asks too after the member's extended next-hop
    /// changed, for the routes it was held back while it had none, or was
    /// sent with an old one: on the address event (after an `AddMember`
    /// carrying it), or when a sharded session-up dump built with the old
    /// one completes (review finding #29).
    Resend {
        ident: usize,
    },
    /// `prefix` (path `id` under AddPath, else the whole prefix) is gone.
    /// The member left out is the one whose path the withdrawn row was — it
    /// never received it (split-horizon); the engine reads it off its
    /// Adj-RIB-Out (review finding #22).
    Withdraw {
        prefix: Ipv4Net,
        id: u32,
    },
    /// A `show … advertised-routes` request at gate-on: reply with the group's
    /// whole `adj_out` (the caller filters split-horizon per queried peer and
    /// renders). The group adj-out lives here, not on the peer.
    DumpAdjOut {
        reply: tokio::sync::oneshot::Sender<Vec<(Ipv4Net, Vec<BgpRib>)>>,
    },
    /// A `show … summary` PfxSnt request at gate-on: the group `adj_out` is
    /// shared and split-horizon is applied at fan time (not stored), so reply
    /// with the COUNTS needed to derive each member's sent count —
    /// `(total prefix count, {ident → prefixes solely-sourced-by-that-ident})`.
    /// A member M never receives a prefix whose paths it ALL sourced, so
    /// `PfxSnt(M) = total − sole_source[M]`; in the usual case (the path
    /// sources are non-members) the map is empty and every member's PfxSnt is
    /// `total`. Counts only — no prefixes or attributes cross the channel
    /// (unlike [`Self::DumpAdjOut`]).
    CountAdjOut {
        reply: tokio::sync::oneshot::Sender<(usize, BTreeMap<usize, usize>)>,
    },
    /// BMP: how the session of member `ident` is reported now
    /// ([`bmp_egress::SentFollow`]); with `all`, the station is to be
    /// told all the member holds — its session has just begun, or it is
    /// sent all of it again with another next hop.
    BmpTap {
        ident: usize,
        tap: Option<SentTap>,
        all: bool,
    },
    /// BMP: the dump of a station's session asks for up to `max`
    /// prefixes that follow `after` of the table as member `ident` holds
    /// it: every path but its own.
    BmpDump {
        ident: usize,
        after: Option<Ipv4Net>,
        max: usize,
        answer: SentAnswer,
    },
}

/// Handle main keeps on each [`UpdateGroup`](super::update_group::UpdateGroup)
/// for its egress task. Dropping it — when the group empties in `detach`, or
/// when the whole map is torn down — aborts the task (abort-on-drop) and
/// closes the channel.
#[derive(Debug)]
pub struct GroupEgressTask {
    /// `attach` / `detach` (and, later, the reduce) push deltas here.
    delta_tx: UnboundedSender<GroupEgressDeltaV4>,
    /// BMP: the routes each member is sent, counted by the task while
    /// the instance reports to a target.
    pub sent: Arc<SentCount>,
    // Held only for its abort-on-drop teardown; the task is driven entirely by
    // the channel, so the handle is never read after spawn.
    #[allow(dead_code)]
    task: Task<()>,
}

impl GroupEgressTask {
    /// Spawn a group's egress task. The [`Engine`] starts empty and fills its
    /// member set from `AddMember` deltas. Exits when `delta_tx` is dropped
    /// (the group emptied).
    pub fn spawn(id: UpdateGroupId) -> Self {
        let (delta_tx, mut delta_rx) = mpsc::unbounded_channel::<GroupEgressDeltaV4>();
        // `spawn` is a plain constructor with no `BgpTracing` in reach, so
        // both this and the "exited" line below ride the process-global
        // `sharding` gate (see `bgp::tracing::TRACE_SHARDING`). Read once
        // here so the spawned task carries the decision instead of
        // re-reading the global after an unrelated config edit.
        let trace = crate::bgp::tracing::trace_sharding();
        if trace {
            tracing::info!(
                proto = "bgp",
                category = "sharding",
                "BGP egress group task: spawned (group {id:?})"
            );
        }
        let (bmp, sent) = SentReport::new();
        let task = Task::spawn(async move {
            let mut engine = Engine {
                bmp,
                ..Default::default()
            };
            // What BMP is to be told goes out when the instance's queue
            // has room, beside the deltas and never ahead of one that
            // is there.
            loop {
                let tx = engine.bmp.wants();
                tokio::select! {
                    biased;
                    delta = delta_rx.recv() => match delta {
                        Some(delta) => engine.handle(delta),
                        None => break,
                    },
                    permit = bmp_egress::permit(tx) => engine.bmp_send(permit),
                }
            }
            if trace {
                tracing::info!(
                    proto = "bgp",
                    category = "sharding",
                    "BGP egress group task: exited (group {id:?})"
                );
            }
        });
        GroupEgressTask {
            delta_tx,
            sent,
            task,
        }
    }

    /// Push a delta to the task. A send failure means the task has already
    /// gone (the group is tearing down), which is harmless here.
    pub fn send(&self, delta: GroupEgressDeltaV4) {
        let _ = self.delta_tx.send(delta);
    }

    /// Request the group's adj-out over a oneshot (for `show advertised-routes`
    /// at gate-on). Returns the receiver so the caller can drop any borrow of
    /// the task before awaiting.
    pub fn request_adj_out(&self) -> tokio::sync::oneshot::Receiver<Vec<(Ipv4Net, Vec<BgpRib>)>> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.send(GroupEgressDeltaV4::DumpAdjOut { reply });
        rx
    }

    /// Request the group's adj-out COUNTS over a oneshot (for `show … summary`
    /// PfxSnt at gate-on): `(total, {ident → solely-sourced prefix count})`,
    /// from which the caller derives each member's split-horizoned sent count.
    /// Returns the receiver so the caller can drop the task borrow before
    /// awaiting.
    pub fn request_count(&self) -> tokio::sync::oneshot::Receiver<(usize, BTreeMap<usize, usize>)> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.send(GroupEgressDeltaV4::CountAdjOut { reply });
        rx
    }

    /// Clone of the delta channel — lets a caller hand the sender off (e.g.
    /// record DumpV4 ③ rows in a loop) without holding a borrow of the task.
    pub fn delta_tx(&self) -> UnboundedSender<GroupEgressDeltaV4> {
        self.delta_tx.clone()
    }
}

/// A group's owned v4-unicast egress state + per-delta logic, run inside the
/// task. The build / out-policy / intern / `adj_out` dedup are identical to
/// the PET `Engine`; the only difference is the **send**: it encodes one
/// best-path advertisement once and fans the bytes to every member except the
/// path's source (split-horizon), instead of to a single peer.
#[derive(Default)]
struct Engine {
    /// Member peer → its `SyncCtx` (the packet sink; the egress-transform
    /// fields are shared across the group, so any member's ctx builds the
    /// canonical bytes).
    members: BTreeMap<usize, SyncCtx>,
    add_path: bool,
    adj_out: AdjRibTable<Out>,
    attr_store: BgpAttrStore,
    /// BMP: what the table changed, and the dumps' questions.
    bmp: SentReport,
}

impl Engine {
    fn handle(&mut self, delta: GroupEgressDeltaV4) {
        match delta {
            GroupEgressDeltaV4::AddMember {
                ident,
                ctx,
                add_path,
            } => {
                self.add_path = add_path;
                let joined = self.members.insert(ident, *ctx).is_none();
                self.bmp_taps();
                // A member that joins holds the table from here on: a
                // station that follows it is told all of it.
                if joined {
                    self.bmp.log.tell_all(ident);
                }
            }
            GroupEgressDeltaV4::Resend { ident } => self.resend_to(ident),
            GroupEgressDeltaV4::RemoveMember { ident } => {
                self.members.remove(&ident);
                self.bmp.log.forget(ident);
                self.bmp_taps();
            }
            GroupEgressDeltaV4::BmpTap { ident, tap, all } => {
                if let Some(member) = self.members.get_mut(&ident) {
                    member.bmp_sent = tap;
                    self.bmp_taps();
                    if all {
                        self.bmp.log.tell_all(ident);
                    }
                }
            }
            GroupEgressDeltaV4::BmpDump {
                ident,
                after,
                max,
                answer,
            } => self.bmp.ask(ident, after, max, answer),
            GroupEgressDeltaV4::Advertise { prefix, rib } => self.advertise(prefix, rib),
            GroupEgressDeltaV4::RecordAdjOut { prefix, rib } => self.record_adj_out(prefix, rib),
            GroupEgressDeltaV4::Withdraw { prefix, id } => self.withdraw(prefix, id),
            GroupEgressDeltaV4::DumpAdjOut { reply } => {
                let entries = self
                    .adj_out
                    .0
                    .iter()
                    .map(|(prefix, ribs)| (*prefix, ribs.clone()))
                    .collect();
                let _ = reply.send(entries);
            }
            GroupEgressDeltaV4::CountAdjOut { reply } => {
                // Counts for the summary's PfxSnt. `adj_out.0` is keyed by
                // prefix, so its len is the total prefix count. A prefix is
                // excluded from member M only when EVERY path is from M (fan
                // time drops just the member's own paths, split-horizon), so
                // tally the single-source prefixes per ident — the caller does
                // PfxSnt(M) = total − sole_source[M].
                let total = self.adj_out.0.len();
                let mut sole_source: BTreeMap<usize, usize> = BTreeMap::new();
                for ribs in self.adj_out.0.values() {
                    let mut idents = ribs.iter().map(|r| r.ident);
                    if let Some(first) = idents.next()
                        && idents.all(|id| id == first)
                    {
                        *sole_source.entry(first).or_default() += 1;
                    }
                }
                let _ = reply.send((total, sole_source));
            }
        }
    }

    /// Build one best path for the group's shared egress identity, record it
    /// in `adj_out` (dedup'd by interned-attr pointer identity), encode it
    /// once, and fan to every member except `source_ident`. A build / policy
    /// filter (split-horizon at the source, policy-deny) becomes a withdraw,
    /// exactly as the PET / gate-off `Withdraw` outcome.
    fn advertise(&mut self, prefix: Ipv4Net, mut rib: BgpRib) {
        // Split-horizon target is the path's own source peer.
        let source = rib.ident;
        let id = if self.add_path { rib.local_id } else { 0 };
        // Build with a NON-source member's ctx: `route_update_ipv4` drops the
        // advertise when `ctx.ident == rib.ident`, so the source member's ctx
        // would wrongly collapse the whole group advertise into a withdraw.
        // The transform is otherwise group-shared, so any non-source member
        // yields the canonical bytes.
        let Some(ctx) = self
            .members
            .iter()
            .find(|(id, _)| **id != source)
            .map(|(_, c)| c.clone())
        else {
            // Nobody is eligible to receive this route. Do not create a
            // phantom Adj-RIB-Out row: a later session join receives the
            // current Loc-RIB through its direct initial dump. What was
            // advertised before still goes — the source member held it.
            self.withdraw(prefix, id);
            return;
        };
        let built = super::route::route_update_ipv4(&ctx, &prefix, &rib, self.add_path).and_then(
            |(nlri, attr)| {
                super::route::route_apply_policy_out(
                    &ctx, &nlri, attr, rib.weight, rib.tag, rib.rpki,
                )
                .map(|d| (nlri, d))
            },
        );
        let Some((nlri, decision)) = built else {
            self.withdraw(prefix, id);
            return;
        };
        let arc = self.attr_store.intern(decision.attr);
        rib.attr = arc.clone();
        let was = self.bmp.log.before(&self.adj_out, &prefix);
        let prev = self.adj_out.record_out(prefix, rib, self.add_path);
        self.bmp.log.after(&self.adj_out, prefix, was);
        // The source member is skipped below (split-horizon), but it holds
        // the previous best, another source's path we sent it: withdraw
        // that from it, as the per-peer path does (review finding #22). An
        // AddPath row replaces the same path, from the same source.
        if !self.add_path
            && prev.as_ref().is_some_and(|p| p.ident != source)
            && let Some(ctx) = self.members.get(&source)
            && let Some(bytes) = self.withdraw_update(prefix, 0)
        {
            ctx.send_packet(bytes);
        }
        let prev_source = prev.as_ref().map(|p| p.ident);
        let already_sent = prev.is_some_and(|p| Arc::ptr_eq(&p.attr, &arc));
        if !already_sent {
            let legacy = encode_ipv4_update(
                &arc,
                std::slice::from_ref(&nlri),
                ctx.max_packet_size(),
                ctx.as4,
                None,
            );
            for (ident, member) in &self.members {
                if *ident != source {
                    send_route_to(member, &arc, &nlri, &legacy);
                }
            }
        } else if let Some(old) = prev_source
            && old != source
            && let Some(member) = self.members.get(&old)
        {
            // The UPDATE every member holds is unchanged, but its path moved
            // off the member it was kept from (split-horizon): that member
            // lacks it and is sent it now (review follow-up on #22).
            let legacy = encode_ipv4_update(
                &arc,
                std::slice::from_ref(&nlri),
                ctx.max_packet_size(),
                ctx.as4,
                None,
            );
            send_route_to(member, &arc, &nlri, &legacy);
        }
    }

    /// Send member `ident` every route of the group's Adj-RIB-Out but its
    /// own paths (split horizon), unless it waits for its extended next-hop.
    fn resend_to(&self, ident: usize) {
        let Some(member) = self.members.get(&ident) else {
            return;
        };
        let Some(enhe) = member.enhe.for_send() else {
            return;
        };
        let entries: Vec<(Arc<BgpAttr>, Ipv4Nlri)> = self
            .adj_out
            .0
            .iter()
            .flat_map(|(prefix, rows)| {
                rows.iter()
                    .filter(|row| row.ident != ident)
                    .map(move |row| {
                        let id = if self.add_path { row.local_id } else { 0 };
                        (
                            row.attr.clone(),
                            Ipv4Nlri {
                                id,
                                prefix: *prefix,
                            },
                        )
                    })
            })
            .collect();
        super::update_group::send_ipv4_direct(member, entries, enhe);
    }

    /// Record a session-up-sync row in `adj_out` **without** sending — sync
    /// already delivered the bytes to the new member directly. Re-intern the
    /// (already post-policy) attr in the group's store so the dedup against
    /// the event-driven path stays pointer-consistent. The PET's `record_adj_out`
    /// twin.
    fn record_adj_out(&mut self, prefix: Ipv4Net, mut rib: BgpRib) {
        rib.attr = self.attr_store.intern((*rib.attr).clone());
        let was = self.bmp.log.before(&self.adj_out, &prefix);
        self.adj_out.add(prefix, rib);
        self.bmp.log.after(&self.adj_out, prefix, was);
    }

    /// Drop a path from `adj_out` and, if it had been advertised, fan one
    /// withdraw to every member it was sent to. `id == 0` is the non-AddPath
    /// / whole-prefix withdraw (the wire carries id 0); `id != 0` is an
    /// AddPath per-path withdraw — remove just that path (`adj_out` keys by
    /// the Out local-id), leaving the prefix's other paths advertised.
    ///
    /// The member left out is the one whose paths the removed rows all were
    /// (split-horizon kept them from it), read off the rows rather than
    /// named by the caller: the next-hop, FIB-release and VRF-import callers
    /// have no source and named the first neighbor's index, which kept that
    /// neighbor on every route they withdrew (review finding #22).
    fn withdraw(&mut self, prefix: Ipv4Net, id: u32) {
        let was = self.bmp.log.before(&self.adj_out, &prefix);
        let removed: Vec<BgpRib> = if id == 0 {
            self.adj_out.0.remove(&prefix).unwrap_or_default()
        } else {
            self.adj_out.remove(prefix, id).into_iter().collect()
        };
        self.bmp.log.after(&self.adj_out, prefix, was);
        let Some(first) = removed.first().map(|r| r.ident) else {
            return;
        };
        let skip = removed.iter().all(|r| r.ident == first).then_some(first);
        if let Some(bytes) = self.withdraw_update(prefix, id) {
            self.fan(&[bytes], skip);
        }
    }

    /// BMP: a member's tap changed, or may have.
    fn bmp_taps(&mut self) {
        let taps = self
            .members
            .iter()
            .map(|(ident, ctx)| (*ident, ctx.bmp_sent.as_ref()));
        self.bmp.taps(taps, &self.adj_out, self.add_path);
    }

    /// BMP: send the next thing to say, in the room `permit` holds.
    fn bmp_send(&mut self, permit: Option<mpsc::OwnedPermit<super::inst::Message>>) {
        let members: Vec<(usize, u32)> = self
            .members
            .iter()
            .filter_map(|(ident, ctx)| {
                let tap = ctx.bmp_sent.as_ref().filter(|tap| tap.follow.shown)?;
                Some((*ident, tap.follow.epoch))
            })
            .collect();
        self.bmp
            .send(permit, &self.adj_out, self.add_path, &members);
    }

    /// One withdraw of `prefix` (path `id`), encoded.
    fn withdraw_update(&self, prefix: Ipv4Net, id: u32) -> Option<BytesMut> {
        let max = self
            .members
            .values()
            .next()
            .map(|c| c.max_packet_size())
            .unwrap_or(4096);
        let mut update = UpdatePacket::with_max_packet_size(max);
        update.ipv4_withdraw.push(Ipv4Nlri { id, prefix });
        // One withdrawn prefix cannot overflow a length field, but encode
        // through the checked path anyway so no emit site can put a frame on
        // the wire whose header contradicts its body.
        match update.try_emit() {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                tracing::warn!("dropping IPv4 withdraw for {}: {}", prefix, e);
                None
            }
        }
    }

    /// Fan pre-encoded UPDATE bytes (a withdraw) to every member but `skip` (the path's
    /// source, split-horizon). The encode happened once; this is a cheap
    /// per-member buffer clone + enqueue (the per-member backpressure rides
    /// each ctx's `send_packet`).
    fn fan(&self, bytes_list: &[BytesMut], skip: Option<usize>) {
        for (ident, ctx) in &self.members {
            if Some(*ident) == skip {
                continue;
            }
            for buf in bytes_list {
                ctx.send_packet(buf.clone());
            }
        }
    }
}

/// Send one built route to a member: the group's shared legacy bytes, or —
/// toward an RFC 8950 extended-next-hop member — an encode with its own
/// next-hop on its interface, or nothing while it has none yet (the route
/// is in the Adj-RIB-Out and goes out when the next-hop is reported). The
/// engine built every route with the legacy encoding only (review finding
/// #29).
fn send_route_to(member: &SyncCtx, attr: &Arc<BgpAttr>, nlri: &Ipv4Nlri, legacy: &[BytesMut]) {
    match member.enhe {
        EnheNextHop::Off => {
            for bytes in legacy {
                member.send_packet(bytes.clone());
            }
        }
        EnheNextHop::Ready(nh) => {
            for bytes in encode_ipv4_update(
                attr,
                std::slice::from_ref(nlri),
                member.max_packet_size(),
                member.as4,
                Some(nh),
            ) {
                member.send_packet(bytes);
            }
        }
        EnheNextHop::Missing => {}
    }
}

#[cfg(test)]
#[path = "tests/group_egress_review.rs"]
mod review_tests;

#[cfg(test)]
mod tests {
    use super::super::route::BgpRibType;
    use super::*;
    use bgp_packet::{BgpAttr, BgpNexthop};

    /// A best-path row from peer `ident`, next-hop `nh` (mirrors the PET
    /// test's `rib`).
    fn rib(ident: usize, nh: &str) -> BgpRib {
        let attr = BgpAttr {
            nexthop: Some(BgpNexthop::Ipv4(nh.parse().unwrap())),
            ..Default::default()
        };
        BgpRib::new_arc(
            ident,
            "10.0.0.1".parse().unwrap(),
            BgpRibType::EBGP,
            0,
            100,
            Arc::new(attr),
            None,
            None,
            false,
        )
    }

    /// Add a member with a readable packet channel via the real `AddMember`
    /// delta (so the protocol path is exercised end to end).
    fn member(engine: &mut Engine, ident: usize) -> mpsc::UnboundedReceiver<BytesMut> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut ctx = SyncCtx::for_test();
        ctx.packet_tx = Some(tx);
        engine.handle(GroupEgressDeltaV4::AddMember {
            ident,
            ctx: Box::new(ctx),
            add_path: false,
        });
        rx
    }

    /// `src` becomes the path's source (`rib.ident`) — the split-horizon
    /// target the engine derives.
    fn advertise(engine: &mut Engine, prefix: &str, src: usize) {
        engine.handle(GroupEgressDeltaV4::Advertise {
            prefix: prefix.parse().unwrap(),
            rib: rib(src, "192.0.2.1"),
        });
    }

    /// A ROUTE-REFRESH is answered: the member that asked is sent again
    /// what it was sent, not its own path, and the others are sent nothing.
    #[test]
    fn resend_sends_one_member_what_it_was_sent() {
        let mut engine = Engine::default();
        let mut asks = member(&mut engine, 1);
        let mut other = member(&mut engine, 2);
        advertise(&mut engine, "10.10.10.0/24", 99);
        advertise(&mut engine, "10.10.20.0/24", 1);
        advertise(&mut engine, "10.10.30.0/24", 2);
        while asks.try_recv().is_ok() {}
        while other.try_recv().is_ok() {}

        engine.handle(GroupEgressDeltaV4::Resend { ident: 1 });
        let mut sent = Vec::new();
        while let Ok(bytes) = asks.try_recv() {
            let update = UpdatePacket::parse_packet(&bytes, true, None).unwrap().1;
            sent.extend(update.ipv4_update.iter().map(|n| n.prefix.to_string()));
        }
        sent.sort();
        assert_eq!(sent, ["10.10.10.0/24", "10.10.30.0/24"]);
        assert!(other.try_recv().is_err());
    }

    /// An outbound policy that denies what is `invalid` and permits the
    /// rest.
    fn deny_invalid() -> Arc<super::super::policy::OutPolicy> {
        use crate::policy::{PolicyAction, PolicyList};
        let mut list = PolicyList::default();
        list.entry(10).match_rpki = Some(crate::rpki::RpkiState::Invalid);
        list.entry(10).action = PolicyAction::Deny;
        list.entry(20).action = PolicyAction::Permit;
        Arc::new(super::super::policy::OutPolicy {
            prefix_set: Default::default(),
            policy_list: super::super::policy::PolicyListValue {
                name: Some("DROP-INVALID".to_string()),
                policy_list: Some(list),
            },
        })
    }

    /// The group's outbound policy is given the row's origin validation
    /// state: with `match rpki invalid` and `action deny` an invalid
    /// route goes to no member, and one that turns invalid is withdrawn.
    #[test]
    fn the_out_policy_reads_the_rpki_state() {
        let mut engine = Engine::default();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut ctx = SyncCtx::for_test();
        ctx.packet_tx = Some(tx);
        ctx.out_policy = deny_invalid();
        engine.handle(GroupEgressDeltaV4::AddMember {
            ident: 1,
            ctx: Box::new(ctx),
            add_path: false,
        });
        let prefix: Ipv4Net = "10.10.10.0/24".parse().unwrap();
        let mut invalid = rib(99, "192.0.2.1");
        invalid.rpki.origin = crate::rpki::RpkiState::Invalid;

        engine.handle(GroupEgressDeltaV4::Advertise {
            prefix,
            rib: invalid.clone(),
        });
        assert!(rx.try_recv().is_err(), "an invalid route is not advertised");

        engine.handle(GroupEgressDeltaV4::Advertise {
            prefix,
            rib: rib(99, "192.0.2.1"),
        });
        assert!(rx.try_recv().is_ok(), "a not-found route is");
        let _ = std::iter::from_fn(|| rx.try_recv().ok()).count();

        engine.handle(GroupEgressDeltaV4::Advertise {
            prefix,
            rib: invalid,
        });
        assert!(
            rx.try_recv().is_ok(),
            "it is withdrawn when it turns invalid"
        );
    }

    #[test]
    fn advertise_encodes_once_and_fans_to_all_members_when_source_is_external() {
        let mut engine = Engine::default();
        let mut rx1 = member(&mut engine, 1);
        let mut rx2 = member(&mut engine, 2);
        // source 99 is not a member, so both members receive the advertisement.
        advertise(&mut engine, "10.10.10.0/24", 99);
        assert!(rx1.try_recv().is_ok(), "member 1 receives the advertise");
        assert!(rx2.try_recv().is_ok(), "member 2 receives the advertise");
    }

    #[test]
    fn advertise_excludes_the_source_member_split_horizon() {
        let mut engine = Engine::default();
        let mut rx1 = member(&mut engine, 1);
        let mut rx2 = member(&mut engine, 2);
        // The path's source is member 1 — it must NOT be advertised back to it.
        advertise(&mut engine, "10.10.10.0/24", 1);
        assert!(rx1.try_recv().is_err(), "source member 1 is excluded");
        assert!(rx2.try_recv().is_ok(), "member 2 still receives it");
    }

    #[test]
    fn sole_source_without_recipient_never_becomes_phantom_wire_state() {
        let source = 7;
        let prefix: Ipv4Net = "10.77.0.0/24".parse().unwrap();
        let mut engine = Engine::default();
        let mut source_rx = member(&mut engine, source);

        engine.handle(GroupEgressDeltaV4::Advertise {
            prefix,
            rib: rib(source, "192.0.2.7"),
        });

        assert!(source_rx.try_recv().is_err(), "split horizon sends nothing");
        assert!(
            !engine.adj_out.0.contains_key(&prefix),
            "a route received by no member is not actual Adj-RIB-Out"
        );
    }

    #[test]
    fn re_advertise_same_attr_dedups() {
        let mut engine = Engine::default();
        let mut rx1 = member(&mut engine, 1);
        advertise(&mut engine, "10.10.10.0/24", 99);
        assert!(rx1.try_recv().is_ok(), "first advertise sends");
        // Same path again: recorded but not re-sent (interned-attr ptr_eq).
        advertise(&mut engine, "10.10.10.0/24", 99);
        assert!(rx1.try_recv().is_err(), "identical re-advertise dedups");
    }

    #[test]
    fn removed_member_is_dropped_from_the_fan() {
        let mut engine = Engine::default();
        let mut rx1 = member(&mut engine, 1);
        engine.handle(GroupEgressDeltaV4::RemoveMember { ident: 1 });
        advertise(&mut engine, "10.10.10.0/24", 99);
        assert!(rx1.try_recv().is_err(), "removed member receives nothing");
    }

    #[test]
    fn withdraw_fans_to_non_source_members() {
        let mut engine = Engine::default();
        let mut rx1 = member(&mut engine, 1);
        let mut rx2 = member(&mut engine, 2);
        advertise(&mut engine, "10.10.10.0/24", 99);
        let _ = rx1.try_recv();
        let _ = rx2.try_recv();
        // Withdraw of an advertised prefix reaches the non-source members.
        engine.handle(GroupEgressDeltaV4::Withdraw {
            prefix: "10.10.10.0/24".parse().unwrap(),
            id: 0,
        });
        assert!(rx1.try_recv().is_ok(), "member 1 receives the withdraw");
        assert!(rx2.try_recv().is_ok(), "member 2 receives the withdraw");
    }

    #[test]
    fn addpath_filter_withdraws_only_the_local_path_id() {
        let mut engine = Engine::default();
        let mut rx = member(&mut engine, 1);
        engine.add_path = true;
        let prefix: Ipv4Net = "10.10.10.0/24".parse().unwrap();
        let mut path1 = rib(99, "192.0.2.1");
        path1.local_id = 11;
        let mut path2 = rib(98, "192.0.2.2");
        path2.local_id = 12;
        engine.advertise(prefix, path1.clone());
        engine.advertise(prefix, path2);
        let _ = std::iter::from_fn(|| rx.try_recv().ok()).count();

        // Every test SyncCtx has ident 0. Changing only the source makes
        // route_update_ipv4 filter path 1; remote-id is still zero, so this
        // exercises the local-id used by Add-Path Adj-RIB-Out and withdraw.
        path1.ident = 0;
        engine.advertise(prefix, path1);

        let packet = rx.try_recv().expect("filtered Add-Path row is withdrawn");
        assert_eq!(engine.adj_out.0[&prefix].len(), 1);
        assert_eq!(engine.adj_out.0[&prefix][0].local_id, 12);
        assert!(packet.windows(4).any(|bytes| bytes == 11_u32.to_be_bytes()));
    }

    /// Non-AddPath: a best-path change to a route under a different Loc-RIB
    /// local-id must replace the advertised row, not append. `add` keys Out
    /// rows by local-id, so before `record_out` the superseded local-id 1 row
    /// lingered as a phantom Adj-RIB-Out entry (two rows for one non-AddPath
    /// prefix).
    #[test]
    fn non_addpath_best_change_replaces_stale_adj_out_row() {
        let mut engine = Engine::default();
        let mut rx = member(&mut engine, 1);
        let prefix: Ipv4Net = "10.20.0.0/24".parse().unwrap();

        let mut first = rib(9, "192.0.2.1");
        first.local_id = 1;
        engine.advertise(prefix, first);
        let _ = std::iter::from_fn(|| rx.try_recv().ok()).count();

        // The best path changes to a route carrying a fresh Loc-RIB local-id.
        let mut second = rib(9, "192.0.2.2");
        second.local_id = 2;
        engine.advertise(prefix, second);

        // Exactly one advertised path remains — the new best. The old `add`
        // (keyed by local-id) left the superseded local-id 1 row behind.
        let rows = &engine.adj_out.0[&prefix];
        assert_eq!(
            rows.len(),
            1,
            "non-AddPath keeps exactly one advertised path"
        );
        assert_eq!(
            rows[0].local_id, 2,
            "the surviving row is the new best path"
        );
    }

    #[test]
    fn record_adj_out_makes_a_synced_route_withdrawable() {
        // The first member of a new group is sync'd directly by route_sync_ipv4
        // (no send via the task); RecordAdjOut puts the route in the group
        // adj_out so a later group withdraw still reaches that member.
        let mut engine = Engine::default();
        let mut rx1 = member(&mut engine, 1);
        engine.handle(GroupEgressDeltaV4::RecordAdjOut {
            prefix: "10.10.10.0/24".parse().unwrap(),
            rib: rib(5, "192.0.2.1"),
        });
        assert!(rx1.try_recv().is_err(), "record_adj_out sends nothing");
        engine.handle(GroupEgressDeltaV4::Withdraw {
            prefix: "10.10.10.0/24".parse().unwrap(),
            id: 0,
        });
        assert!(
            rx1.try_recv().is_ok(),
            "the withdraw reaches the sync-recorded member"
        );
    }

    #[test]
    fn count_adj_out_tallies_total_and_solely_sourced_prefixes() {
        // The summary's PfxSnt at group-gate-on: the engine reports the total
        // prefix count and, per ident, how many prefixes that ident SOLELY
        // sources — the ones split-horizon drops from that member's fan. The
        // caller derives PfxSnt(member) = total − sole_source[member].
        let mut engine = Engine::default();
        // Two prefixes solely from peer 5, one solely from peer 7.
        for p in ["10.0.0.0/24", "10.0.1.0/24"] {
            engine.handle(GroupEgressDeltaV4::RecordAdjOut {
                prefix: p.parse().unwrap(),
                rib: rib(5, "192.0.2.1"),
            });
        }
        engine.handle(GroupEgressDeltaV4::RecordAdjOut {
            prefix: "10.0.2.0/24".parse().unwrap(),
            rib: rib(7, "192.0.2.1"),
        });
        // A fourth prefix with paths from BOTH 5 and 7 (distinct local-ids so
        // they accumulate) — mixed-source, so it is NOT solely-sourced by
        // either: both members still receive the other's path.
        let mut a = rib(5, "192.0.2.1");
        a.local_id = 1;
        let mut b = rib(7, "192.0.2.1");
        b.local_id = 2;
        for r in [a, b] {
            engine.handle(GroupEgressDeltaV4::RecordAdjOut {
                prefix: "10.0.3.0/24".parse().unwrap(),
                rib: r,
            });
        }

        let (reply, mut reply_rx) = tokio::sync::oneshot::channel();
        engine.handle(GroupEgressDeltaV4::CountAdjOut { reply });
        let (total, sole) = reply_rx.try_recv().expect("CountAdjOut replied");

        assert_eq!(total, 4, "four prefixes in the group adj_out");
        assert_eq!(sole.get(&5), Some(&2), "peer 5 solely sources two prefixes");
        assert_eq!(
            sole.get(&7),
            Some(&1),
            "peer 7 solely sources one — the mixed prefix is excluded"
        );
        // Derived PfxSnt: source-5 member gets 4−2=2, source-7 gets 4−1=3, a
        // non-sourcing member gets all 4.
        let pfx_snt = |ident: usize| total - sole.get(&ident).copied().unwrap_or(0);
        assert_eq!(pfx_snt(5), 2);
        assert_eq!(pfx_snt(7), 3);
        assert_eq!(pfx_snt(9), 4);
    }

    /// BMP: the tap of a member, reported under the Peer Up `epoch`, on
    /// the queue `tx`.
    fn tap(
        epoch: u32,
        tx: &mpsc::Sender<super::super::inst::Message>,
    ) -> Option<super::super::bmp::egress::SentTap> {
        Some(super::super::bmp::egress::SentTap {
            follow: super::super::bmp::egress::SentFollow { epoch, shown: true },
            tx: tx.clone(),
        })
    }

    /// BMP: what the engine says next, as `ident prefix next-hop` per
    /// path (`gone` for a withdrawal), or `chunk ident: prefixes`.
    async fn said(
        engine: &mut Engine,
        tx: &mpsc::Sender<super::super::inst::Message>,
        rx: &mut mpsc::Receiver<super::super::inst::Message>,
    ) -> Vec<String> {
        use super::super::bmp::egress::SentNote;
        assert!(engine.bmp.wants().is_some(), "something to say");
        let permit = tx.clone().reserve_owned().await.ok();
        engine.bmp_send(permit);
        let Ok(super::super::inst::Message::BmpSent(note)) = rx.try_recv() else {
            panic!("nothing said");
        };
        match note {
            SentNote::Changes(changes) => changes
                .into_iter()
                .map(|change| {
                    let what = match change.row {
                        Some(row) => match row.attr.nexthop {
                            Some(BgpNexthop::Ipv4(nh)) => nh.to_string(),
                            _ => "?".to_string(),
                        },
                        None => "gone".to_string(),
                    };
                    format!("{}@{} {} {what}", change.ident, change.epoch, change.prefix)
                })
                .collect(),
            SentNote::Chunk { asked, chunk } => {
                let chunk = chunk.expect("an answer");
                let prefixes: Vec<String> = chunk.rows.iter().map(|(p, _)| p.to_string()).collect();
                vec![format!("chunk {}: {}", asked.ident, prefixes.join(" "))]
            }
        }
    }

    /// BMP: each member is told what the group's table holds for it —
    /// every path but its own — and a member that joins is told all of
    /// it. A dump's question is answered before what changed after it.
    #[tokio::test]
    async fn bmp_each_member_is_told_what_it_holds() {
        use super::super::bmp::egress::{SentAnswer, SentAsked};
        let (tx, mut rx) = mpsc::channel(16);
        let mut engine = Engine::default();
        // Members that are sent the next hop as it is, which tells the
        // paths apart here.
        let join = |engine: &mut Engine, ident: usize, bmp_sent| {
            let (packets, rx) = mpsc::unbounded_channel();
            let mut ctx = SyncCtx::for_test();
            ctx.packet_tx = Some(packets);
            ctx.unicast_next_hop_unchanged = true;
            ctx.bmp_sent = bmp_sent;
            engine.handle(GroupEgressDeltaV4::AddMember {
                ident,
                ctx: Box::new(ctx),
                add_path: false,
            });
            rx
        };
        let _one = join(&mut engine, 1, None);
        let _two = join(&mut engine, 2, None);
        // Not followed yet: nothing is noted.
        advertise(&mut engine, "10.1.0.0/16", 1);
        assert!(engine.bmp.wants().is_none());

        for (ident, epoch) in [(1, 11), (2, 12)] {
            engine.handle(GroupEgressDeltaV4::BmpTap {
                ident,
                tap: tap(epoch, &tx),
                all: false,
            });
        }
        advertise(&mut engine, "10.2.0.0/16", 2);
        assert_eq!(
            said(&mut engine, &tx, &mut rx).await,
            ["1@11 10.2.0.0/16 192.0.2.1"],
            "member 2 is not sent its own path"
        );
        assert!(engine.bmp.wants().is_none());

        // A member that joins is told the table.
        let _three = join(&mut engine, 3, tap(13, &tx));
        assert_eq!(
            said(&mut engine, &tx, &mut rx).await,
            ["3@13 10.1.0.0/16 192.0.2.1", "3@13 10.2.0.0/16 192.0.2.1"]
        );

        // A dump asks; then a route changes. The answer goes first.
        let asked = SentAsked {
            target: 1,
            session: 1,
            ident: 1,
        };
        let answer = SentAnswer::new(asked, tx.clone());
        engine.handle(GroupEgressDeltaV4::BmpDump {
            ident: 1,
            after: None,
            max: 10,
            answer,
        });
        engine.handle(GroupEgressDeltaV4::Advertise {
            prefix: "10.1.0.0/16".parse().unwrap(),
            rib: rib(1, "192.0.2.7"),
        });
        assert_eq!(
            said(&mut engine, &tx, &mut rx).await,
            ["chunk 1: 10.2.0.0/16"],
            "member 1 holds no path of its own"
        );
        assert_eq!(
            said(&mut engine, &tx, &mut rx).await,
            ["2@12 10.1.0.0/16 192.0.2.7", "3@13 10.1.0.0/16 192.0.2.7"]
        );

        // A member that leaves is told nothing more, and a dump's
        // question the engine drops unanswered says so.
        engine.handle(GroupEgressDeltaV4::RemoveMember { ident: 3 });
        advertise(&mut engine, "10.3.0.0/16", 1);
        assert_eq!(
            said(&mut engine, &tx, &mut rx).await,
            ["2@12 10.3.0.0/16 192.0.2.1"]
        );
        engine.handle(GroupEgressDeltaV4::BmpDump {
            ident: 2,
            after: None,
            max: 10,
            answer: SentAnswer::new(asked, tx.clone()),
        });
        drop(engine);
        let note = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap();
        assert!(matches!(
            note,
            Some(super::super::inst::Message::BmpSent(
                super::super::bmp::egress::SentNote::Chunk { chunk: None, .. }
            ))
        ));
    }
}
