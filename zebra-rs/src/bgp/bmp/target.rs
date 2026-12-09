//! One target: the task that keeps a BMP session to a monitoring station,
//! and the handle the BGP task holds on it.
//!
//! The task connects, backs off when it cannot, opens every session with an
//! Initiation, and then writes what the BGP task queues for it. It reads
//! only to notice that the station has gone: BMP is one way (RFC 7854 §3.2)
//! and whatever the station sends is thrown away.
//!
//! **The BGP task never waits for a station.** Each session has its own
//! bounded queue, created by the task when the session opens and handed to
//! BGP in [`BmpNotice::Up`]. BGP feeds it with `try_send`; a queue that is
//! full means the station does not keep up, and the answer is to end that
//! session and start again from nothing ([`TargetCtl::Overrun`]), never to
//! wait or to grow. A queue per session also means nothing queued for one
//! session can be written into the next.
//!
//! **A VRF's task feeds the same queue.** The default instance owns the
//! target: it starts the task, configures it and stops it. The task of a
//! VRF that reports to the target holds a handle that only *follows* it
//! ([`TargetHandle::follow`]) — the same queue, under the VRF's own
//! [`BmpInstance`], and no say over the task.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use bmp_packet::{
    BmpMessage, Initiation, InitiationTlv, PeerFlags, PerPeerHeader, RouteMonitoring,
    StatisticsReport, Termination, TerminationReason, TerminationTlv,
};
use bytes::BytesMut;
use ipnet::Ipv4Net;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::bgp::inst::Message;
use crate::context::{ProtoContext, Task};

use crate::bgp::route::BgpRib;

use super::adj_rib_in::{AdjInDump, DumpPeer, DumpStep};
use super::adj_rib_out::{self, SentAs};
use super::config::{BmpFamily, BmpTargetConfig, BmpView};
use super::event::{
    self, BmpEvent, BmpInstance, BmpNotice, BmpPeerId, BmpPeerUp, BmpRoute, Fed, NeighborRib,
};
use super::loc_rib::{self, DumpCursor, LocRibFeed, LocRibIdentity, LocRibOwner};
use super::stats::{StatsGather, WorkerCount};
use super::tables::{Position, RouteKey, RouteName};
use super::update;

/// Events a session's queue holds before the station counts as not keeping
/// up. An entry is small — a prefix and a reference to attributes the RIB
/// holds anyway — and the bound is there to be a bound.
pub const QUEUE_LEN: usize = 65_536;

/// Encoded octets waiting for the socket above which no more events are
/// taken off the queue: what is not yet encoded stays in the queue, where
/// it is counted.
const OUT_HIGH: usize = 64 * 1024;

/// How long a connection attempt may take. Left to itself, TCP gives up on
/// a station that does not answer only after minutes.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the last write of a session — what was encoded, then the
/// Termination — may take before the connection is closed anyway.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// A session that lived this long was a working one: the next connection
/// attempt waits `min-retry` again. A shorter one keeps the wait growing,
/// so that a station which accepts and drops cannot be dialed in a loop.
const STABLE_SESSION: Duration = Duration::from_secs(60);

/// TCP keepalive: a station that vanished is noticed even while there is
/// nothing to send it.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Numbers the targets and their sessions, across every task: a notice
/// names both, and neither is ever used twice.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// What an Initiation says about the router (RFC 7854 §4.3): both are
/// mandatory there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SysInfo {
    /// sysName: the host name.
    pub name: String,
    /// sysDescr: the software and its version.
    pub descr: String,
}

impl SysInfo {
    fn initiation(&self) -> BmpMessage {
        BmpMessage::Initiation(Initiation {
            tlvs: vec![
                InitiationTlv::SysDescr(self.descr.clone()),
                InitiationTlv::SysName(self.name.clone()),
            ],
        })
    }
}

/// The BGP task to a target task.
#[derive(Debug)]
pub enum TargetCtl {
    /// The target's configuration changed.
    Reconfig(BmpTargetConfig),
    /// The router's host name changed: say so in a new Initiation.
    SysInfo(SysInfo),
    /// The queue of this session was full: end the session.
    Overrun(u64),
    /// The target was deleted: end for good.
    Stop,
}

/// Where a target is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TargetState {
    /// No `address` or no `port`: nowhere to connect to.
    #[default]
    Idle,
    Connecting,
    /// Between two attempts.
    Waiting,
    Up,
}

impl TargetState {
    pub fn as_str(self) -> &'static str {
        match self {
            TargetState::Idle => "idle",
            TargetState::Connecting => "connecting",
            TargetState::Waiting => "waiting",
            TargetState::Up => "up",
        }
    }
}

/// What `show bgp bmp` reads about a target. Written by the target task.
#[derive(Debug, Default, Clone)]
pub struct TargetStatus {
    pub state: TargetState,
    /// When `state` was entered.
    pub since: Option<Instant>,
    /// In [`TargetState::Waiting`]: when the next attempt is made.
    pub retry_at: Option<Instant>,
    /// The session's own addresses, while it is up.
    pub local: Option<SocketAddr>,
    pub remote: Option<SocketAddr>,
    /// Sessions opened.
    pub sessions: u64,
    /// Connection attempts that failed.
    pub failures: u64,
    /// How the last session, or the last attempt, ended.
    pub last_close: Option<(Instant, String)>,
}

/// Shared between a target task and its handle.
#[derive(Debug, Default)]
pub struct TargetShared {
    pub status: Mutex<TargetStatus>,
    /// Messages sent, by BMP message type.
    pub sent: [AtomicU64; 7],
    /// Octets written to the socket.
    pub octets: AtomicU64,
    /// Sessions ended because their queue was full.
    overruns: AtomicU64,
    /// The last session that was.
    overrun: AtomicU64,
    /// Rounds of Statistics Reports that were due and not sent: a
    /// round of the default instance, or a VRF's part of one.
    stats_skipped: AtomicU64,
    /// Rows the initial dumps are queueing right now
    /// ([`DumpClaim`]): every instance that feeds the session has a
    /// dump of its own, and they share one half of one queue.
    dump_claimed: AtomicUsize,
}

impl TargetShared {
    pub fn status(&self) -> TargetStatus {
        self.status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    fn update(&self, f: impl FnOnce(&mut TargetStatus)) {
        let mut status = self.status.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut status);
    }

    fn enter(&self, state: TargetState) {
        self.update(|s| {
            s.state = state;
            s.since = Some(Instant::now());
            s.retry_at = None;
            if state != TargetState::Up {
                s.local = None;
                s.remote = None;
            }
        });
    }

    fn closed(&self, why: &str) {
        self.update(|s| s.last_close = Some((Instant::now(), why.to_string())));
    }

    fn count(&self, message: &BmpMessage) {
        if let Some(n) = self.sent.get(usize::from(message.typ())) {
            n.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn sent(&self, typ: u8) -> u64 {
        self.sent
            .get(usize::from(typ))
            .map_or(0, |n| n.load(Ordering::Relaxed))
    }

    /// The queue of `session` was found full. Every instance that feeds
    /// it may find it so; the session is counted once.
    fn overrun(&self, session: u64) {
        if self.overrun.swap(session, Ordering::Relaxed) != session {
            self.overruns.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The part of a session's queue a dump may fill with the chunk it is
/// about to queue, held until the chunk is queued.
///
/// The dumps together take no more than half of the queue. One instance
/// alone sees that from the queue's depth. The task of a VRF dumps on
/// the same queue at the same time, from another thread: each would
/// find the same room and take all of it. So a dump says what it takes
/// before it looks — what another has claimed and not yet queued is not
/// in the depth, and is taken off the room — and takes its word back
/// when its rows are in the queue, where the next look finds them.
///
/// One chunk is outside this: the one the default instance has asked a
/// shard worker for. It is queued when the answer comes, after the
/// tick that claimed its room, so with shard workers the dumps may be
/// over the half by that chunk.
#[derive(Debug)]
pub struct DumpClaim {
    shared: Arc<TargetShared>,
    rows: usize,
}

impl Drop for DumpClaim {
    fn drop(&mut self) {
        self.shared
            .dump_claimed
            .fetch_sub(self.rows, Ordering::AcqRel);
    }
}

/// The queue of one session, as the BGP task holds it, and what is fed
/// into it besides the neighbors' sessions.
#[derive(Debug)]
struct Feed {
    session: u64,
    tx: mpsc::Sender<Fed>,
    /// The Loc-RIB, once it has been announced on this session.
    loc_rib: Option<LocRibFeed>,
    /// The initial dump of the Adj-RIBs-In, until it is complete.
    adj_in: Option<AdjInDump>,
    /// Routes that dump sent, kept for `show` after it is complete.
    adj_in_dumped: u64,
    /// The initial dump of the Adj-RIBs-Out, until it is complete, and
    /// the routes it sent: behind that of the Adj-RIBs-In.
    adj_out: Option<AdjInDump>,
    adj_out_dumped: u64,
    /// A round of Statistics Reports that waits for the shard workers.
    stats: Option<StatsGather>,
    /// The most events the queue has held at once.
    peak: usize,
}

/// The next chunk of a session's initial dump: the table to read, and
/// the route to go on after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DumpJob {
    /// The Adj-RIB-In of the neighbor `ident`, which the session was told
    /// of as `peer`.
    Received {
        ident: usize,
        peer: DumpPeer,
        family: BmpFamily,
        after: Option<Position>,
        /// Where shard workers hold the table: the worker whose part is
        /// being walked, and whether it was asked for the chunk and has
        /// not answered.
        worker: usize,
        asked: bool,
    },
    /// The candidate paths, for what policy left of every neighbor's
    /// routes.
    Accepted {
        family: BmpFamily,
        after: Option<Position>,
    },
    /// The Adj-RIB-Out of the neighbor `ident`, which the session was
    /// told of as `peer`.
    Sent {
        ident: usize,
        peer: DumpPeer,
        family: BmpFamily,
        after: Option<Position>,
        /// Where an egress task holds the table: it was asked for the
        /// chunk and has not answered.
        asked: bool,
    },
    /// The selected paths: the Loc-RIB.
    LocRib {
        family: BmpFamily,
        after: Option<Position>,
    },
}

/// What the task of a VRF is given to report to a target: the target as
/// the default instance runs it, and the session that is open, if one is.
#[derive(Debug, Clone)]
pub struct TargetSeed {
    pub name: String,
    /// The incarnation of the target ([`TargetHandle::id`]).
    pub id: u64,
    pub config: BmpTargetConfig,
    shared: Arc<TargetShared>,
    ctl_tx: UnboundedSender<TargetCtl>,
    session: Option<(u64, mpsc::Sender<Fed>)>,
}

#[cfg(test)]
impl TargetSeed {
    /// A target that has no task, for a test that reads what an instance
    /// puts on a session's queue: `session` is the session that is open
    /// and the queue's sending end. Returns the seed, and the end of the
    /// control channel a task would read.
    pub fn without_task(
        name: &str,
        id: u64,
        session: Option<(u64, mpsc::Sender<Fed>)>,
    ) -> (Self, UnboundedReceiver<TargetCtl>) {
        let (ctl_tx, ctl_rx) = mpsc::unbounded_channel();
        let seed = TargetSeed {
            name: name.to_string(),
            id,
            config: BmpTargetConfig::default(),
            shared: Arc::default(),
            ctl_tx,
            session,
        };
        (seed, ctl_rx)
    }
}

/// A BGP task's end of a target: the default instance's, which runs the
/// target's task, or a VRF's, which follows it.
#[derive(Debug)]
pub struct TargetHandle {
    /// This incarnation of the target ([`BmpNotice::Up::id`]).
    pub id: u64,
    /// The configuration the task runs under.
    pub config: BmpTargetConfig,
    pub shared: Arc<TargetShared>,
    /// The instance that feeds through this handle.
    from: BmpInstance,
    ctl_tx: UnboundedSender<TargetCtl>,
    /// The task, in the default instance's handle; `None` there only
    /// after [`Self::stop`]. Dropping it aborts the task.
    task: Option<Task<()>>,
    /// The session being fed. `None` while there is none, and from the
    /// moment this side gives a session up until the task opens the next.
    feed: Option<Feed>,
}

impl TargetHandle {
    pub fn spawn(
        name: String,
        config: BmpTargetConfig,
        sys: SysInfo,
        bgp_tx: mpsc::Sender<Message>,
        ctx: ProtoContext,
    ) -> Self {
        Self::spawn_with_queue(name, config, sys, bgp_tx, ctx, QUEUE_LEN)
    }

    /// [`Self::spawn`] with the session queue of a given length, so that a
    /// test fills it with a handful of events.
    pub fn spawn_with_queue(
        name: String,
        config: BmpTargetConfig,
        sys: SysInfo,
        bgp_tx: mpsc::Sender<Message>,
        ctx: ProtoContext,
        queue_len: usize,
    ) -> Self {
        let id = next_id();
        let shared = Arc::new(TargetShared::default());
        let (ctl_tx, ctl_rx) = mpsc::unbounded_channel();
        let task = TargetTask {
            name,
            id,
            config: config.clone(),
            sys,
            bgp_tx,
            ctx,
            ctl_rx,
            shared: shared.clone(),
            backoff: Backoff::default(),
            queue_len,
        };
        TargetHandle {
            id,
            config,
            shared,
            from: BmpInstance::DEFAULT,
            ctl_tx,
            task: Some(Task::spawn(task.run())),
            feed: None,
        }
    }

    /// What a VRF's task needs to follow this target.
    pub fn seed(&self, name: &str) -> TargetSeed {
        TargetSeed {
            name: name.to_string(),
            id: self.id,
            config: self.config.clone(),
            shared: self.shared.clone(),
            ctl_tx: self.ctl_tx.clone(),
            session: self
                .feed
                .as_ref()
                .map(|feed| (feed.session, feed.tx.clone())),
        }
    }

    /// The handle the instance `from` — a VRF's task — reports to the
    /// target `seed` is of with. It feeds the session that is open, if
    /// one is; it neither configures the target's task nor stops it.
    pub fn follow(seed: TargetSeed, from: BmpInstance) -> Self {
        let mut handle = TargetHandle {
            id: seed.id,
            config: seed.config,
            shared: seed.shared,
            from,
            ctl_tx: seed.ctl_tx,
            task: None,
            feed: None,
        };
        if let Some((session, tx)) = seed.session {
            handle.attach(session, tx);
        }
        handle
    }

    /// The configuration changed. A session that cannot go on under the
    /// new one is given up here and now; the task, which draws the same
    /// conclusion from the same two configurations, closes it.
    pub fn reconfig(&mut self, config: &BmpTargetConfig) {
        if self.config == *config {
            return;
        }
        if self.config.session_changed(config) {
            self.feed = None;
        }
        self.config = config.clone();
        let _ = self.ctl_tx.send(TargetCtl::Reconfig(config.clone()));
    }

    /// The target as it is now, for a handle that follows it: `seed` is
    /// what the default instance holds, and it says which session is
    /// fed. A session this handle fed and the default instance no longer
    /// does is over or about to be, and is let go of. Says whether the
    /// handle now feeds a session it did not feed before.
    pub fn refollow(&mut self, seed: TargetSeed) -> bool {
        let fed = self.session();
        self.config = seed.config;
        match seed.session {
            Some((session, _)) if fed == Some(session) => false,
            Some((session, tx)) => {
                self.attach(session, tx);
                true
            }
            None => {
                self.feed = None;
                false
            }
        }
    }

    /// Sessions ended because their queue was full.
    pub fn overruns(&self) -> u64 {
        self.shared.overruns.load(Ordering::Relaxed)
    }

    /// Rounds of Statistics Reports that were due and not sent, by
    /// whichever instance: a VRF that skips its part counts as well.
    pub fn stats_skipped(&self) -> u64 {
        self.shared.stats_skipped.load(Ordering::Relaxed)
    }

    /// A round that was due is not sent.
    pub fn stats_skip(&self) {
        self.shared.stats_skipped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_sys_info(&self, sys: SysInfo) {
        let _ = self.ctl_tx.send(TargetCtl::SysInfo(sys));
    }

    /// The target was deleted. The task is not aborted: it is told to stop
    /// and left to itself, so that it can say goodbye to the station
    /// (Termination, reason 4) before it closes the connection.
    pub fn stop(mut self) {
        self.feed = None;
        let _ = self.ctl_tx.send(TargetCtl::Stop);
        if let Some(task) = self.task.take() {
            task.detach();
        }
    }

    /// [`BmpNotice::Up`]: the task opened a session.
    pub fn attach(&mut self, session: u64, tx: mpsc::Sender<Fed>) {
        self.feed = Some(Feed {
            session,
            tx,
            loc_rib: None,
            adj_in: None,
            adj_in_dumped: 0,
            adj_out: None,
            adj_out_dumped: 0,
            stats: None,
            peak: 0,
        });
    }

    /// [`BmpNotice::Down`]: the task closed a session. One this side gave
    /// up earlier is not the one being fed now.
    pub fn detach(&mut self, session: u64) {
        if self.feed.as_ref().is_some_and(|f| f.session == session) {
            self.feed = None;
        }
    }

    /// Whether a session is being fed.
    pub fn is_up(&self) -> bool {
        self.feed.is_some()
    }

    /// Queue an event for the session, if there is one. Never waits. A
    /// full queue ends the session: the station gets nothing more from it,
    /// and everything again from the next.
    pub fn feed(&mut self, name: &str, event: BmpEvent) {
        let Some(feed) = &mut self.feed else {
            return;
        };
        let fed = Fed {
            from: self.from,
            event,
        };
        match feed.tx.try_send(fed) {
            Ok(()) => {
                let queued = feed.tx.max_capacity() - feed.tx.capacity();
                feed.peak = feed.peak.max(queued);
            }
            Err(TrySendError::Full(_)) => {
                tracing::warn!(
                    bmp_target = %name,
                    "bmp: the monitoring station does not keep up; resetting the session",
                );
                self.shared.overrun(feed.session);
                let _ = self.ctl_tx.send(TargetCtl::Overrun(feed.session));
                self.feed = None;
            }
            // The task closed the session; its notice is on its way.
            Err(TrySendError::Closed(_)) => self.feed = None,
        }
    }

    /// Say that `session` overran, as [`Self::feed`] does: for the test of
    /// a word that reaches the task after that session is over.
    #[cfg(test)]
    pub fn overrun_of(&self, session: u64) {
        let _ = self.ctl_tx.send(TargetCtl::Overrun(session));
    }

    /// Events queued for the session and not yet encoded.
    pub fn queued(&self) -> usize {
        self.feed
            .as_ref()
            .map_or(0, |f| f.tx.max_capacity() - f.tx.capacity())
    }

    /// The most events the session's queue has held at once, and how
    /// many it holds at most.
    pub fn queue_peak(&self) -> (usize, usize) {
        self.feed
            .as_ref()
            .map_or((0, 0), |f| (f.peak, f.tx.max_capacity()))
    }

    /// How many rows the initial dump may queue now, at most a chunk,
    /// and the claim on them. The dumps take no more than half of the
    /// queue: the other half is for what changes meanwhile, which is not
    /// held back and cannot wait.
    fn dump_room(&self) -> (usize, DumpClaim) {
        let mut claim = DumpClaim {
            shared: self.shared.clone(),
            rows: 0,
        };
        let Some(feed) = &self.feed else {
            return (0, claim);
        };
        // The claim first, then the look ([`DumpClaim`]): a whole chunk,
        // cut down to what there is room for.
        let chunk = loc_rib::DUMP_CHUNK;
        let claimed = self.shared.dump_claimed.fetch_add(chunk, Ordering::AcqRel);
        let queued = feed.tx.max_capacity() - feed.tx.capacity();
        let room = (feed.tx.max_capacity() / 2)
            .saturating_sub(queued)
            .saturating_sub(claimed)
            .min(chunk);
        self.shared
            .dump_claimed
            .fetch_sub(chunk - room, Ordering::AcqRel);
        claim.rows = room;
        (room, claim)
    }

    /// Queue a round of Statistics Reports — this instance's part of
    /// one — whole or not at all. Says whether it is queued: not when
    /// it would take more than half of what is free. A round never
    /// fills the queue: what changes in the RIBs cannot wait, and a
    /// report can — the next round says as much. Its room is taken in
    /// one step, so that the instances whose parts come due together
    /// cannot take more between them than there is: no session ends
    /// for its reports.
    pub fn stats_feed(&mut self, round: Vec<BmpEvent>) -> bool {
        if round.is_empty() {
            return true;
        }
        let Some(feed) = &mut self.feed else {
            return false;
        };
        if round.len() > feed.tx.capacity() / 2 {
            return false;
        }
        let from = self.from;
        match feed.tx.try_reserve_many(round.len()) {
            Ok(room) => {
                for (slot, event) in room.zip(round) {
                    slot.send(Fed { from, event });
                }
            }
            // Another instance took the room since the look.
            Err(TrySendError::Full(())) => return false,
            // The task closed the session; its notice is on its way,
            // and nothing was skipped for want of room.
            Err(TrySendError::Closed(())) => return true,
        }
        let queued = feed.tx.max_capacity() - feed.tx.capacity();
        feed.peak = feed.peak.max(queued);
        true
    }

    /// A round of Statistics Reports on `session` is to wait for the
    /// answers of `workers` shard workers, under the name `round`. Not
    /// if that session is not the one being fed, or if a round of it
    /// still waits: says whether the workers are to be asked.
    pub fn stats_begin(&mut self, session: u64, round: u64, workers: usize) -> bool {
        match self.feed.as_mut().filter(|feed| feed.session == session) {
            Some(feed) if feed.stats.is_none() => {
                feed.stats = Some(StatsGather::new(round, workers));
                true
            }
            Some(_) => {
                self.stats_skip();
                false
            }
            None => false,
        }
    }

    /// Whether the session waits for the shard workers' answers to the
    /// round `round`.
    pub fn stats_waits_for(&self, round: u64) -> bool {
        self.feed
            .as_ref()
            .and_then(|feed| feed.stats.as_ref())
            .is_some_and(|gather| gather.round == round)
    }

    /// A shard worker answers for the round `round`. When it is the
    /// round this session waits for and the worker is the last to
    /// answer: the session, and what was gathered.
    pub fn stats_answer(
        &mut self,
        round: u64,
        counts: Vec<WorkerCount>,
    ) -> Option<(u64, StatsGather)> {
        let feed = self.feed.as_mut()?;
        let gather = feed.stats.as_mut().filter(|gather| gather.round == round)?;
        if !gather.answer(counts) {
            return None;
        }
        let session = feed.session;
        feed.stats.take().map(|gather| (session, gather))
    }

    /// The Loc-RIB as the session is fed it, if it is.
    pub fn loc_rib(&self) -> Option<&LocRibFeed> {
        self.feed.as_ref()?.loc_rib.as_ref()
    }

    /// Who the Loc-RIB is to be announced as on the session, the
    /// instance being `identity`: nobody without a session, without a
    /// Loc-RIB to show, or while the instance does not know who it is.
    fn loc_rib_wanted(&self, identity: LocRibIdentity) -> Option<LocRibIdentity> {
        (self.feed.is_some() && !self.loc_rib_families().is_empty() && identity.is_known())
            .then_some(identity)
    }

    /// The families whose Loc-RIB the session is shown, of the ones the
    /// instance that feeds it has one of ([`BmpInstance::holds`]).
    fn loc_rib_families(&self) -> Vec<BmpFamily> {
        let mut families = self.config.loc_rib_families();
        families.retain(|family| self.from.holds(*family));
        families
    }

    /// Whether the Loc-RIB is announced on the session as it should be.
    pub fn loc_rib_in_step(&self, identity: LocRibIdentity) -> bool {
        self.loc_rib().map(|l| l.identity) == self.loc_rib_wanted(identity)
    }

    /// Bring the Loc-RIB of `owner` on the session in step with who the
    /// instance is: announce it when it is not announced, and when the
    /// AS or the BGP Identifier it was announced with is no longer the
    /// instance's, take it back first (RFC 9069 §5.3). A Peer Down drops
    /// every route a station holds for the peer, so the dump starts
    /// over. Says whether a dump was started.
    pub fn loc_rib_sync(
        &mut self,
        name: &str,
        owner: &LocRibOwner,
        identity: LocRibIdentity,
        epoch: u32,
    ) -> bool {
        if self.loc_rib_in_step(identity) {
            return false;
        }
        if let Some(old) = self.loc_rib() {
            let down = Arc::new(loc_rib::peer_down(&old.up.up));
            self.feed(
                name,
                BmpEvent::PeerDown {
                    id: BmpPeerId::LocRib,
                    down,
                },
            );
            if let Some(feed) = &mut self.feed {
                feed.loc_rib = None;
            }
        }
        match self.loc_rib_wanted(identity) {
            Some(identity) => self.loc_rib_start(name, owner, identity, epoch),
            None => false,
        }
    }

    /// Announce the Loc-RIB on the session and start its dump.
    fn loc_rib_start(
        &mut self,
        name: &str,
        owner: &LocRibOwner,
        identity: LocRibIdentity,
        epoch: u32,
    ) -> bool {
        let families = self.loc_rib_families();
        if families.is_empty() || self.feed.is_none() {
            return false;
        }
        let Some(up) = loc_rib::peer_up(owner, identity, &families) else {
            return false;
        };
        let up = Arc::new(BmpPeerUp {
            id: BmpPeerId::LocRib,
            epoch,
            up,
            families: Default::default(),
        });
        self.feed(name, BmpEvent::PeerUp(up.clone()));
        let Some(feed) = &mut self.feed else {
            return false;
        };
        feed.loc_rib = Some(LocRibFeed {
            up,
            identity,
            dump: Some(DumpCursor::new(&families)),
            families,
            dumped: 0,
        });
        true
    }

    /// The selected path of the route `key` changed: `row` is the new
    /// one, or `None` when the route has none left.
    pub fn loc_rib_route(
        &mut self,
        name: &str,
        family: BmpFamily,
        key: &impl RouteName,
        row: Option<&BgpRib>,
        time: Option<SystemTime>,
    ) {
        let Some(loc_rib) = self.loc_rib().filter(|l| l.families.contains(&family)) else {
            return;
        };
        let route = BmpRoute::loc_rib(loc_rib.up.epoch, family, key, row, time);
        self.feed(name, BmpEvent::Route(route));
    }

    /// Start the initial dump of the Adj-RIBs-In on the session that
    /// just opened: `peers` are the neighbors it was told of. Says
    /// whether there is anything to dump.
    pub fn adj_in_start(&mut self, peers: impl Iterator<Item = (usize, DumpPeer)>) -> bool {
        let Some(feed) = &mut self.feed else {
            return false;
        };
        feed.adj_in = AdjInDump::new(&self.config, peers);
        feed.adj_in_dumped = 0;
        feed.adj_in.is_some()
    }

    /// Start the initial dump of the Adj-RIBs-Out on the session that
    /// just opened: `peers` are the neighbors it was told of. Says
    /// whether there is anything to dump.
    pub fn adj_out_start(&mut self, peers: impl Iterator<Item = (usize, DumpPeer)>) -> bool {
        let Some(feed) = &mut self.feed else {
            return false;
        };
        feed.adj_out = AdjInDump::sent(&self.config, peers);
        feed.adj_out_dumped = 0;
        feed.adj_out.is_some()
    }

    /// The initial dump of the Adj-RIBs-Out on the session, if the
    /// session is shown any: whether it is still running, and the routes
    /// it has sent.
    pub fn adj_out_dump(&self) -> Option<(bool, u64)> {
        let feed = self.feed.as_ref()?;
        let shown = self
            .config
            .afi_safi
            .values()
            .any(|views| views.adj_rib_out_post);
        shown.then_some((feed.adj_out.is_some(), feed.adj_out_dumped))
    }

    /// A route of a neighbor's Adj-RIB-In changed: `route` says how, in
    /// `view` of `family`. Queued when the session is shown that.
    pub fn adj_in_route(&mut self, name: &str, family: BmpFamily, view: BmpView, route: &BmpRoute) {
        if self.feed.is_some() && self.config.shows(family, view) {
            self.feed(name, BmpEvent::Route(route.clone()));
        }
    }

    /// The initial dump of the Adj-RIBs-In on the session, if the
    /// session is shown any: whether it is still running, and the routes
    /// it has sent.
    pub fn adj_in_dump(&self) -> Option<(bool, u64)> {
        let feed = self.feed.as_ref()?;
        let shown = self
            .config
            .afi_safi
            .values()
            .any(|views| views.adj_rib_in_pre || views.adj_rib_in_post);
        shown.then_some((feed.adj_in.is_some(), feed.adj_in_dumped))
    }

    /// Whether the initial dump of the session is still running.
    pub fn dump_running(&self) -> bool {
        self.feed
            .as_ref()
            .is_some_and(|f| f.adj_in.is_some() || f.adj_out.is_some())
            || self.loc_rib().is_some_and(|l| l.dump.is_some())
    }

    /// What the dump reads next, and how many rows it may queue now.
    /// `None` when there is no dump; zero rows when the queue is half
    /// full, and the dump is then parked until a later tick. The
    /// Adj-RIBs-In go first, then the Adj-RIBs-Out, then the Loc-RIB.
    /// The claim is to be held until the rows are queued.
    pub fn dump_job(&mut self) -> Option<(DumpJob, usize, DumpClaim)> {
        if !self.dump_running() {
            return None;
        }
        let (room, claim) = self.dump_room();
        let feed = self.feed.as_mut()?;
        if let Some(dump) = &mut feed.adj_in
            && let Some((step, after)) = dump.position()
        {
            dump.parked = room == 0;
            let (worker, asked) = dump.worker();
            let job = match step {
                DumpStep::Received { ident, family } => DumpJob::Received {
                    ident,
                    peer: dump.peer(ident)?,
                    family,
                    after,
                    worker,
                    asked,
                },
                DumpStep::Accepted { family } => DumpJob::Accepted { family, after },
                // Not a step of this dump ([`AdjInDump::new`]).
                DumpStep::Sent { .. } => return None,
            };
            return Some((job, room, claim));
        }
        if let Some(dump) = &mut feed.adj_out
            && let Some((DumpStep::Sent { ident, family }, after)) = dump.position()
        {
            dump.parked = room == 0;
            let job = DumpJob::Sent {
                ident,
                peer: dump.peer(ident)?,
                family,
                after,
                asked: dump.worker().1,
            };
            return Some((job, room, claim));
        }
        let cursor = feed.loc_rib.as_mut()?.dump.as_mut()?;
        let (family, after) = cursor.position()?;
        cursor.parked = room == 0;
        Some((DumpJob::LocRib { family, after }, room, claim))
    }

    /// `count` routes of the table the Adj-RIBs-In dump is walking were
    /// queued, `last` being the last route walked; `done` when the
    /// table ends there.
    fn adj_in_advance(&mut self, count: usize, last: Option<Position>, done: bool) {
        // The session may be gone by now: the queue was full after all.
        let Some(feed) = &mut self.feed else {
            return;
        };
        let Some(dump) = &mut feed.adj_in else {
            return;
        };
        dump.advance(count, last);
        feed.adj_in_dumped = dump.rows;
        if done && dump.step_done() {
            feed.adj_in = None;
        }
    }

    /// The table the Adj-RIBs-In dump was to walk is not walked: the
    /// neighbor it is of is no longer the one the session was told of,
    /// and a Peer Down has said so.
    pub fn dump_skip(&mut self) {
        self.adj_in_advance(0, None, true);
    }

    /// [`Self::adj_in_advance`] for the dump of the Adj-RIBs-Out.
    fn adj_out_advance(&mut self, count: usize, last: Option<Position>, done: bool) {
        // The session may be gone by now: the queue was full after all.
        let Some(feed) = &mut self.feed else {
            return;
        };
        let Some(dump) = &mut feed.adj_out else {
            return;
        };
        dump.advance(count, last);
        feed.adj_out_dumped = dump.rows;
        if done && dump.step_done() {
            feed.adj_out = None;
        }
    }

    /// [`Self::dump_skip`] for the dump of the Adj-RIBs-Out.
    pub fn dump_skip_sent(&mut self) {
        self.adj_out_advance(0, None, true);
    }

    /// Queue one chunk of a neighbor's Adj-RIB-Out: `rows` of `family`,
    /// each route with the rows the table has for it, which end the
    /// tables when `done`. `sent` says what the neighbor is sent of a
    /// row; a route it is not sent yet is passed by.
    pub fn dump_sent<K: RouteName>(
        &mut self,
        name: &str,
        rib: NeighborRib,
        family: BmpFamily,
        rows: Vec<(K, &Vec<BgpRib>)>,
        sent: SentAs,
        done: bool,
    ) {
        let add_path = rib.families.add_path_sent(family);
        let mut count = 0;
        let mut last = None;
        for (key, rows) in rows {
            for row in adj_rib_out::paths(rows, add_path) {
                if let Some(path) = sent.path(family, row) {
                    let nlri = sent.nlri(family, &key, row);
                    let route = rib.route_with(family, nlri, row.local_id, path, None);
                    self.feed(name, BmpEvent::Route(route));
                    count += 1;
                }
            }
            last = Some(key.into());
        }
        if done {
            self.feed(name, rib.end_of_rib(family));
        }
        self.adj_out_advance(count, last, done);
    }

    /// The egress task that holds the table the Adj-RIBs-Out dump is
    /// walking was asked for the next chunk. Its answer moves the dump
    /// on ([`Self::dump_sent`]); no tick does until then.
    pub fn dump_sent_asked(&mut self) {
        if let Some(dump) = self.feed.as_mut().and_then(|feed| feed.adj_out.as_mut()) {
            dump.asked();
        }
    }

    /// The task asked is gone and did not answer: the next tick asks
    /// again.
    pub fn dump_sent_unasked(&mut self) {
        if let Some(dump) = self.feed.as_mut().and_then(|feed| feed.adj_out.as_mut()) {
            dump.advance(0, None::<Position>);
        }
    }

    /// An egress task answers for a chunk of neighbor `ident`'s IPv4
    /// unicast Adj-RIB-Out, asked for on `session`. The neighbor as the
    /// session was told of it, if that is the answer the dump waits for:
    /// the session is still the one being fed, and its dump is at that
    /// neighbor's table and has asked.
    pub fn dump_sent_awaits(&self, session: u64, ident: usize) -> Option<DumpPeer> {
        let feed = self.feed.as_ref().filter(|feed| feed.session == session)?;
        let dump = feed.adj_out.as_ref()?;
        let at = DumpStep::Sent {
            ident,
            family: BmpFamily::Ipv4,
        };
        (dump.position()?.0 == at && dump.worker().1)
            .then(|| dump.peer(ident))
            .flatten()
    }

    /// The session that is being fed, if there is one.
    pub fn session(&self) -> Option<u64> {
        self.feed.as_ref().map(|feed| feed.session)
    }

    /// A shard worker was asked for the next chunk of the table the
    /// Adj-RIBs-In dump is walking. Its answer moves the dump on
    /// ([`Self::dump_gathered`]); no tick does until then.
    pub fn dump_asked(&mut self) {
        if let Some(dump) = self.feed.as_mut().and_then(|feed| feed.adj_in.as_mut()) {
            dump.asked();
        }
    }

    /// Whether the dump waits for a shard worker's answer.
    #[cfg(test)]
    pub fn dump_waiting(&self) -> bool {
        self.feed
            .as_ref()
            .and_then(|feed| feed.adj_in.as_ref())
            .is_some_and(|dump| dump.worker().1)
    }

    /// `worker` answers for a chunk of neighbor `ident`'s IPv4
    /// Adj-RIB-In, asked for on `session`. The neighbor as the session
    /// was told of it, if that is the answer the dump waits for: the
    /// session is still the one being fed, and its dump is at that
    /// neighbor's table, at that worker's part, and has asked.
    pub fn dump_awaits(&self, session: u64, ident: usize, worker: usize) -> Option<DumpPeer> {
        let feed = self.feed.as_ref().filter(|feed| feed.session == session)?;
        let dump = feed.adj_in.as_ref()?;
        let at = DumpStep::Received {
            ident,
            family: BmpFamily::Ipv4,
        };
        (dump.position()?.0 == at && dump.worker() == (worker, true))
            .then(|| dump.peer(ident))
            .flatten()
    }

    /// Queue the chunk a shard worker answered with: `rows` of a
    /// neighbor's IPv4 Adj-RIB-In, each prefix with the paths the
    /// neighbor sent for it. `done`: the worker has no more, and the
    /// walk goes on with the next worker's part — or, after the last
    /// worker's, the table is closed with its End-of-RIB.
    pub fn dump_gathered(
        &mut self,
        name: &str,
        rib: NeighborRib,
        rows: &[(Ipv4Net, Vec<BgpRib>)],
        done: bool,
        last_worker: bool,
    ) {
        let rows = rows
            .iter()
            .map(|(prefix, paths)| (RouteKey::from(*prefix), paths.as_slice()));
        if !done || last_worker {
            self.dump_received(name, rib, BmpFamily::Ipv4, rows, done);
            return;
        }
        // This worker's part ends here; the table does not.
        let (count, _) = self.received_rows(name, &rib, BmpFamily::Ipv4, rows);
        // The session may be gone by now: the queue was full after all.
        if let Some(feed) = &mut self.feed
            && let Some(dump) = &mut feed.adj_in
        {
            dump.advance(count, None::<Position>);
            feed.adj_in_dumped = dump.rows;
            dump.next_worker();
        }
    }

    /// Queue `rows` of a neighbor's Adj-RIB-In of `family`, each route
    /// with the paths the neighbor sent for it. Says how many routes
    /// that was and which was the last.
    fn received_rows<'a, K: RouteName>(
        &mut self,
        name: &str,
        rib: &NeighborRib,
        family: BmpFamily,
        rows: impl Iterator<Item = (K, &'a [BgpRib])>,
    ) -> (usize, Option<Position>) {
        let mut count = 0;
        let mut last = None;
        for (key, paths) in rows {
            for path in paths {
                let route = rib.route(family, &key, path.remote_id, Some(path), None);
                self.feed(name, BmpEvent::Route(route));
                count += 1;
            }
            last = Some(key.into());
        }
        (count, last)
    }

    /// Queue one chunk of a neighbor's Adj-RIB-In: `rows` of `family`,
    /// each route with the paths the neighbor sent for it, which end the
    /// table when `done`.
    pub fn dump_received<'a, K: RouteName>(
        &mut self,
        name: &str,
        rib: NeighborRib,
        family: BmpFamily,
        rows: impl Iterator<Item = (K, &'a [BgpRib])>,
        done: bool,
    ) {
        let (count, last) = self.received_rows(name, &rib, family, rows);
        if done {
            self.feed(name, rib.end_of_rib(family));
        }
        self.adj_in_advance(count, last, done);
    }

    /// Queue one chunk of what policy left of the neighbors' routes:
    /// `rows` are routes of `family` with their candidate paths, which
    /// end the table when `done`. A path is reported when it is from a
    /// neighbor the session was told of when it opened, and `current`
    /// still gives that neighbor the epoch it had then. No more than
    /// about `room` routes are queued; the walk goes on from where this
    /// stopped. At the end of the table each of those neighbors gets its
    /// End-of-RIB — in a chunk of their own when the routes of this one
    /// leave no room for them, so that a session with many neighbors
    /// does not close its dump with a burst on top of a full chunk.
    pub fn dump_accepted<'a, K: RouteName>(
        &mut self,
        name: &str,
        family: BmpFamily,
        rows: impl Iterator<Item = (K, &'a Vec<BgpRib>)>,
        done: bool,
        room: usize,
        current: impl Fn(usize) -> Option<u32>,
    ) {
        let Some(dump) = self.feed.as_ref().and_then(|f| f.adj_in.as_ref()) else {
            return;
        };
        let ribs: HashMap<usize, NeighborRib> = dump
            .peers()
            .filter(|(ident, peer)| {
                peer.families.add_path(family).is_some() && current(*ident) == Some(peer.epoch)
            })
            .map(|(ident, peer)| {
                let rib = NeighborRib {
                    ident,
                    epoch: peer.epoch,
                    families: peer.families,
                    post_policy: true,
                    out: false,
                };
                (ident, rib)
            })
            .collect();
        let mut count = 0;
        let mut last = None;
        let mut walked_all = true;
        for (key, paths) in rows {
            if count >= room {
                walked_all = false;
                break;
            }
            for path in paths {
                if let Some(rib) = ribs.get(&path.ident) {
                    let route = rib.route(family, &key, path.remote_id, Some(path), None);
                    self.feed(name, BmpEvent::Route(route));
                    count += 1;
                }
            }
            last = Some(key.into());
        }
        let done = done && walked_all && (count == 0 || count + ribs.len() <= room);
        if done {
            let mut ended: Vec<&NeighborRib> = ribs.values().collect();
            ended.sort_unstable_by_key(|rib| rib.ident);
            for rib in ended {
                self.feed(name, rib.end_of_rib(family));
            }
        }
        self.adj_in_advance(count, last, done);
    }

    /// Queue one chunk of the Loc-RIB's dump: `rows` of `family`, which
    /// end the family's table when `done`.
    pub fn dump_rows<'a, K: RouteName>(
        &mut self,
        name: &str,
        family: BmpFamily,
        rows: impl Iterator<Item = (K, &'a BgpRib)>,
        done: bool,
    ) {
        let Some(epoch) = self.loc_rib().map(|l| l.up.epoch) else {
            return;
        };
        let mut count = 0;
        let mut last: Option<Position> = None;
        for (key, row) in rows {
            let route = BmpRoute::loc_rib(epoch, family, &key, Some(row), None);
            self.feed(name, BmpEvent::Route(route));
            count += 1;
            last = Some(key.into());
        }
        if done {
            self.feed(
                name,
                BmpEvent::EndOfRib {
                    peer: BmpPeerId::LocRib,
                    epoch,
                    post_policy: false,
                    out: false,
                    family,
                },
            );
        }
        // The session may be gone by now: the queue was full after all.
        let Some(loc_rib) = self.feed.as_mut().and_then(|f| f.loc_rib.as_mut()) else {
            return;
        };
        let Some(cursor) = &mut loc_rib.dump else {
            return;
        };
        cursor.advance(count, last);
        loc_rib.dumped = cursor.rows;
        if done && cursor.family_done() {
            loc_rib.dump = None;
        }
    }
}

impl Drop for TargetHandle {
    /// A VRF's handle goes when the VRF stops reporting to the target,
    /// and when its task ends — which a task that is aborted cannot say
    /// itself. Whatever it had announced on the session that is open and
    /// has not taken back is over ([`BmpEvent::InstanceGone`]). A queue
    /// with no room for that ends the session: the next one starts
    /// without the VRF.
    fn drop(&mut self) {
        if self.from.is_default() {
            return;
        }
        let Some(feed) = &self.feed else {
            return;
        };
        let gone = Fed {
            from: self.from,
            event: BmpEvent::InstanceGone,
        };
        if let Err(TrySendError::Full(_)) = feed.tx.try_send(gone) {
            self.shared.overrun(feed.session);
            let _ = self.ctl_tx.send(TargetCtl::Overrun(feed.session));
        }
    }
}

/// The peers a session has announced and not taken back, each under the
/// instance that announced it: the Peer Up, which has the per-peer
/// header and the epoch its routes go under.
#[derive(Debug, Default)]
struct Announced(HashMap<(BmpInstance, BmpPeerId), Arc<BmpPeerUp>>);

impl Announced {
    /// Take out what an instance other than `from` announced that a
    /// station cannot tell from the peer `header` names — the same peer
    /// type, distinguisher and address — and return the Peer Up of each.
    ///
    /// The task of a VRF that is started again is another instance, and
    /// the one before says that it is gone only when it is dropped: a
    /// neighbor of the new one may be up before that, and its Loc-RIB
    /// announced. Then the old announcement ends here, ahead of the new
    /// Peer Up, and not after it, where a station would read it as the
    /// end of the new one.
    fn displaced(&mut self, from: BmpInstance, header: &PerPeerHeader) -> Vec<Arc<BmpPeerUp>> {
        let mut keys: Vec<(BmpInstance, BmpPeerId)> = self
            .0
            .iter()
            .filter(|((instance, _), other)| {
                let other = &other.up.peer;
                *instance != from
                    && other.peer_type == header.peer_type
                    && other.distinguisher == header.distinguisher
                    && other.address == header.address
            })
            .map(|(key, _)| *key)
            .collect();
        keys.sort_unstable();
        keys.into_iter()
            .filter_map(|key| self.0.remove(&key))
            .collect()
    }

    /// The header for a route of `peer`, which `from` reports under
    /// `epoch`, stamped with `time`; `rib` says which of a neighbor's
    /// RIBs the route is of: after policy (the L flag, RFC 7854 §4.2),
    /// and its Adj-RIB-Out (the O flag, RFC 8671 §4). `None` when that
    /// is not the announcement in force: the route is of a peer that is
    /// gone, or of an earlier life of it.
    fn header(
        &self,
        from: BmpInstance,
        peer: BmpPeerId,
        epoch: u32,
        rib: (bool, bool),
        time: Option<SystemTime>,
    ) -> Option<PerPeerHeader> {
        let up = self.0.get(&(from, peer))?;
        if up.epoch != epoch {
            return None;
        }
        let (post_policy, out) = rib;
        let mut header = up.up.peer.clone();
        header.flags = header
            .flags
            .with(PeerFlags::L, post_policy)
            .with(PeerFlags::O, out);
        match time {
            Some(time) => header.set_time(time),
            // RFC 7854 §4.2: zero when the time is not known.
            None => (header.ts_sec, header.ts_usec) = (0, 0),
        }
        Some(header)
    }
}

/// The wait before the next connection attempt: `min-retry` first, doubled
/// by every attempt that follows, never above `max-retry` (RFC 7854 §3.2).
#[derive(Debug, Default)]
pub struct Backoff {
    /// The wait the next call gives. `None`: start at `min-retry`.
    next: Option<Duration>,
}

impl Backoff {
    pub fn next(&mut self, min: Duration, max: Duration) -> Duration {
        let max = max.max(min);
        let wait = self.next.map_or(min, |wait| wait.clamp(min, max));
        self.next = Some(wait.saturating_mul(2).min(max));
        wait
    }

    pub fn reset(&mut self) {
        self.next = None;
    }
}

/// Why a session ended.
#[derive(Debug)]
enum SessionEnd {
    /// The station closed the connection.
    Closed,
    Io(io::Error),
    /// The queue was full.
    Overrun,
    /// `address`, `port`, `source-address` or what is monitored changed.
    Reconfigured,
    /// The target was deleted, or the BGP task is gone.
    Stopped,
}

impl SessionEnd {
    /// The Termination to end the session with, when the connection is
    /// still ours to write to.
    fn termination(&self) -> Option<TerminationReason> {
        match self {
            SessionEnd::Closed | SessionEnd::Io(_) => None,
            SessionEnd::Overrun => Some(TerminationReason::OutOfResources),
            SessionEnd::Reconfigured => Some(TerminationReason::AdminClosed),
            SessionEnd::Stopped => Some(TerminationReason::PermanentlyAdminClosed),
        }
    }

    /// Whether the next connection attempt waits `min-retry` again.
    ///
    /// After a session that lasted it does: that was a working station.
    /// After a shorter one the wait keeps growing, so that a station which
    /// accepts and drops is not dialed in a loop. An overrun never resets
    /// it, however long the session was: the next session costs the
    /// station everything again, and it did not keep up with this one.
    fn resets_backoff(&self, lived: Duration) -> bool {
        match self {
            SessionEnd::Closed | SessionEnd::Io(_) => lived >= STABLE_SESSION,
            SessionEnd::Overrun | SessionEnd::Stopped => false,
            // The operator pointed the target elsewhere: no reason to
            // make them wait.
            SessionEnd::Reconfigured => true,
        }
    }

    fn describe(&self) -> String {
        match self {
            SessionEnd::Closed => "the monitoring station closed the connection".to_string(),
            SessionEnd::Io(e) => format!("connection lost: {e}"),
            SessionEnd::Overrun => "the monitoring station did not keep up".to_string(),
            SessionEnd::Reconfigured => "the target's configuration changed".to_string(),
            SessionEnd::Stopped => "the target was deleted".to_string(),
        }
    }
}

/// What a control message means to a task that has no session.
enum Idle {
    /// Nothing that changes what the task is doing.
    Carry,
    /// Start over: there is somewhere new to connect to.
    Restart,
    Exit,
}

struct TargetTask {
    name: String,
    id: u64,
    config: BmpTargetConfig,
    sys: SysInfo,
    bgp_tx: mpsc::Sender<Message>,
    ctx: ProtoContext,
    ctl_rx: UnboundedReceiver<TargetCtl>,
    shared: Arc<TargetShared>,
    backoff: Backoff,
    queue_len: usize,
}

impl TargetTask {
    async fn run(mut self) {
        loop {
            let Some(remote) = self.config.remote() else {
                self.shared.enter(TargetState::Idle);
                match self.ctl_rx.recv().await.map(|ctl| self.idle_ctl(ctl)) {
                    None | Some(Idle::Exit) => return,
                    Some(Idle::Carry | Idle::Restart) => continue,
                }
            };

            self.shared.enter(TargetState::Connecting);
            let source = self.config.source_address;
            let connected = tokio::select! {
                biased;
                ctl = self.ctl_rx.recv() => match ctl.map(|ctl| self.idle_ctl(ctl)) {
                    None | Some(Idle::Exit) => return,
                    // The attempt in flight is dropped with this branch.
                    Some(Idle::Restart | Idle::Carry) => continue,
                },
                connected = connect(&self.ctx, remote, source) => connected,
            };

            let wait = match connected {
                Ok(stream) => {
                    let opened = Instant::now();
                    let end = self.session(stream, remote).await;
                    let lived = opened.elapsed();
                    self.shared.closed(&end.describe());
                    if end.resets_backoff(lived) {
                        self.backoff.reset();
                    }
                    match end {
                        SessionEnd::Stopped => return,
                        SessionEnd::Reconfigured => continue,
                        SessionEnd::Overrun | SessionEnd::Closed | SessionEnd::Io(_) => {
                            self.next_wait()
                        }
                    }
                }
                Err(e) => {
                    self.shared.update(|s| s.failures += 1);
                    self.shared.closed(&format!("connect failed: {e}"));
                    self.next_wait()
                }
            };

            if !self.wait(wait).await {
                return;
            }
        }
    }

    fn next_wait(&mut self) -> Duration {
        self.backoff
            .next(self.config.min_retry(), self.config.max_retry())
    }

    /// A control message outside a session.
    fn idle_ctl(&mut self, ctl: TargetCtl) -> Idle {
        match ctl {
            TargetCtl::Stop => Idle::Exit,
            TargetCtl::Reconfig(config) => {
                let moved = self.config.endpoint_changed(&config);
                self.config = config;
                if moved {
                    self.backoff.reset();
                    Idle::Restart
                } else {
                    Idle::Carry
                }
            }
            TargetCtl::SysInfo(sys) => {
                self.sys = sys;
                Idle::Carry
            }
            // About a session that is over.
            TargetCtl::Overrun(_) => Idle::Carry,
        }
    }

    /// Sit out the time before the next attempt. `false`: the task ends.
    async fn wait(&mut self, wait: Duration) -> bool {
        let until = Instant::now() + wait;
        self.shared.enter(TargetState::Waiting);
        self.shared.update(|s| s.retry_at = Some(until));
        let sleep = tokio::time::sleep(wait);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                biased;
                ctl = self.ctl_rx.recv() => match ctl.map(|ctl| self.idle_ctl(ctl)) {
                    None | Some(Idle::Exit) => return false,
                    Some(Idle::Restart) => return true,
                    Some(Idle::Carry) => {}
                },
                () = &mut sleep => return true,
            }
        }
    }

    /// Run one session over `stream`, to its end.
    async fn session(&mut self, stream: TcpStream, remote: SocketAddr) -> SessionEnd {
        let session = next_id();
        let local = stream.local_addr().ok();
        let (mut rd, mut wr) = stream.into_split();
        let (tx, mut rx) = mpsc::channel(self.queue_len);

        // The Initiation is the first thing in the buffer, so it is the
        // first thing on the wire whatever BGP queues after the notice.
        let mut out = BytesMut::with_capacity(4096);
        self.emit(&self.sys.initiation(), &mut out);

        self.shared.enter(TargetState::Up);
        self.shared.update(|s| {
            s.sessions += 1;
            s.local = local;
            s.remote = Some(remote);
        });
        let up = BmpNotice::Up {
            target: self.name.clone(),
            id: self.id,
            session,
            tx,
        };
        if self.bgp_tx.send(Message::Bmp(up)).await.is_err() {
            return SessionEnd::Stopped;
        }

        // What the station sends is read to be thrown away, and to see the
        // connection close.
        let mut scratch = [0u8; 512];
        // Every task that fed the queue let go of it. The default
        // instance does that when it gives the session up, and then it
        // says why on the control channel; until that arrives there is
        // only nothing more to take.
        let mut fed = true;
        let mut announced = Announced::default();
        // When the next round of Statistics Reports is due: one
        // `stats-interval` after the session opened, after the last
        // round, or after the interval was changed.
        let mut stats_at = self.stats_at();
        let end = loop {
            tokio::select! {
                biased;
                ctl = self.ctl_rx.recv() => match ctl {
                    None | Some(TargetCtl::Stop) => break SessionEnd::Stopped,
                    Some(TargetCtl::Reconfig(config)) => {
                        let restart = self.config.session_changed(&config);
                        let retimed = self.config.stats_interval != config.stats_interval;
                        self.config = config;
                        if restart {
                            break SessionEnd::Reconfigured;
                        }
                        if retimed {
                            stats_at = self.stats_at();
                        }
                    }
                    Some(TargetCtl::SysInfo(sys)) => {
                        // RFC 7854 §4.3: an Initiation may be sent again
                        // when something it says has changed.
                        if sys != self.sys {
                            self.sys = sys;
                            self.emit(&self.sys.initiation(), &mut out);
                        }
                    }
                    Some(TargetCtl::Overrun(of)) => {
                        if of == session {
                            break SessionEnd::Overrun;
                        }
                    }
                },
                read = rd.read(&mut scratch) => match read {
                    Ok(0) => break SessionEnd::Closed,
                    Ok(_) => {}
                    Err(e) => break SessionEnd::Io(e),
                },
                () = due(stats_at), if stats_at.is_some() => {
                    stats_at = self.stats_at();
                    // The BGP task holds the numbers. If it is too busy
                    // to be asked, this round is not made: the session
                    // is not held up for it, and the next round is as
                    // good.
                    let ask = BmpNotice::StatsDue {
                        target: self.name.clone(),
                        id: self.id,
                        session,
                    };
                    let _ = self.bgp_tx.try_send(Message::Bmp(ask));
                }
                event = rx.recv(), if fed && out.len() < OUT_HIGH => match event {
                    Some(event) => self.encode(event, &mut announced, &mut out),
                    None => fed = false,
                },
                written = wr.write_buf(&mut out), if !out.is_empty() => match written {
                    Ok(n) => {
                        self.shared.octets.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e) => break SessionEnd::Io(e),
                },
            }
        };

        // `out` holds whole messages, of which the first may be half
        // written: the rest of it has to go out before anything else can.
        if let Some(reason) = end.termination() {
            let bye = BmpMessage::Termination(Termination {
                tlvs: vec![TerminationTlv::Reason(reason)],
            });
            self.emit(&bye, &mut out);
            let flushed = tokio::time::timeout(CLOSE_TIMEOUT, async {
                let before = out.len();
                let result = wr.write_all_buf(&mut out).await;
                self.shared
                    .octets
                    .fetch_add((before - out.len()) as u64, Ordering::Relaxed);
                if result.is_ok() {
                    let _ = wr.shutdown().await;
                }
            })
            .await;
            if flushed.is_err() {
                tracing::debug!(bmp_target = %self.name, "bmp: session closed before it was flushed");
            }
        }
        drop(rx);

        let down = BmpNotice::Down {
            target: self.name.clone(),
            id: self.id,
            session,
            reason: end.describe(),
        };
        if self.bgp_tx.send(Message::Bmp(down)).await.is_err() {
            return SessionEnd::Stopped;
        }
        end
    }

    fn emit(&self, message: &BmpMessage, out: &mut BytesMut) {
        message.emit(out);
        self.shared.count(message);
    }

    /// When the next round of Statistics Reports is due, counted from
    /// now. `None`: none are sent.
    fn stats_at(&self) -> Option<tokio::time::Instant> {
        self.config
            .stats_interval()
            .map(|every| tokio::time::Instant::now() + every)
    }

    fn encode(&self, fed: Fed, announced: &mut Announced, out: &mut BytesMut) {
        let Fed { from, event } = fed;
        let message = match event {
            BmpEvent::PeerUp(up) => {
                for old in announced.displaced(from, &up.up.peer) {
                    let down = event::peer_down_with_instance(&old);
                    self.emit(&BmpMessage::PeerDown(down), out);
                }
                announced.0.insert((from, up.id), up.clone());
                BmpMessage::PeerUp(up.up.clone())
            }
            BmpEvent::PeerDown { id, down } => {
                // A peer that is not announced has been taken back
                // already ([`Announced::displaced`]): a second Peer Down
                // would be read as the end of whoever has its place.
                if announced.0.remove(&(from, id)).is_none() {
                    return;
                }
                BmpMessage::PeerDown((*down).clone())
            }
            BmpEvent::InstanceGone => {
                // In the order of the peers' idents, and the Loc-RIB
                // after the neighbors: a station is told the same
                // whatever order the map holds them in.
                let mut ended: Vec<BmpPeerId> = announced
                    .0
                    .keys()
                    .filter(|(instance, _)| *instance == from)
                    .map(|(_, id)| *id)
                    .collect();
                ended.sort_unstable();
                for id in ended {
                    let Some(up) = announced.0.remove(&(from, id)) else {
                        continue;
                    };
                    let down = event::peer_down_with_instance(&up);
                    self.emit(&BmpMessage::PeerDown(down), out);
                }
                return;
            }
            BmpEvent::Route(route) => {
                let rib = (route.post_policy, route.out);
                let Some(peer) = announced.header(from, route.peer, route.epoch, rib, route.time)
                else {
                    return;
                };
                let Some(update) = update::route(&route) else {
                    tracing::warn!(
                        bmp_target = %self.name,
                        route = %route.nlri,
                        "bmp: a route has no encoding as an UPDATE; not reported",
                    );
                    return;
                };
                BmpMessage::RouteMonitoring(RouteMonitoring { peer, update })
            }
            BmpEvent::EndOfRib {
                peer,
                epoch,
                post_policy,
                out,
                family,
            } => {
                let Some(peer) = announced.header(from, peer, epoch, (post_policy, out), None)
                else {
                    return;
                };
                let Some(update) = update::end_of_rib(family) else {
                    return;
                };
                BmpMessage::RouteMonitoring(RouteMonitoring { peer, update })
            }
            BmpEvent::Stats {
                peer,
                epoch,
                time,
                stats,
            } => {
                // Neither flag: a report is of the peer, not of one of
                // its RIBs (RFC 8671 §6.2).
                let Some(peer) = announced.header(from, peer, epoch, (false, false), Some(time))
                else {
                    return;
                };
                BmpMessage::StatisticsReport(StatisticsReport { peer, stats })
            }
        };
        self.emit(&message, out);
    }
}

/// Wait until `at`. With no time to wait for, forever: the caller does
/// not wait then.
async fn due(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Open the TCP connection to the station, from `source` when one is
/// configured.
async fn connect(
    ctx: &ProtoContext,
    remote: SocketAddr,
    source: Option<IpAddr>,
) -> io::Result<TcpStream> {
    let socket = match remote {
        SocketAddr::V4(_) => ctx.tcp_socket_v4()?,
        SocketAddr::V6(_) => ctx.tcp_socket_v6()?,
    };
    if let Some(source) = source {
        if source.is_ipv4() != remote.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source-address is not of the address family of address",
            ));
        }
        socket.bind(SocketAddr::new(source, 0))?;
    }
    let stream = match tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(remote)).await {
        Ok(connected) => connected?,
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "no answer from the monitoring station",
            ));
        }
    };
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    // Not worth losing the session over.
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(30);
    const MAX: Duration = Duration::from_secs(720);

    #[test]
    fn only_a_session_that_worked_resets_the_wait() {
        let lasted = STABLE_SESSION;
        let short = STABLE_SESSION - Duration::from_millis(1);
        let lost = || SessionEnd::Io(io::ErrorKind::BrokenPipe.into());

        assert!(SessionEnd::Closed.resets_backoff(lasted));
        assert!(lost().resets_backoff(lasted));
        // Accepted and dropped: the wait keeps growing.
        assert!(!SessionEnd::Closed.resets_backoff(short));
        assert!(!lost().resets_backoff(short));
        // A station that did not keep up, however long it was connected.
        assert!(!SessionEnd::Overrun.resets_backoff(lasted));
        // Pointed elsewhere by the operator: at once.
        assert!(SessionEnd::Reconfigured.resets_backoff(Duration::ZERO));
    }

    #[test]
    fn backoff_doubles_from_min_to_max() {
        let mut backoff = Backoff::default();
        let waits: Vec<u64> = (0..7).map(|_| backoff.next(MIN, MAX).as_secs()).collect();
        assert_eq!(waits, [30, 60, 120, 240, 480, 720, 720]);
    }

    #[test]
    fn backoff_starts_again_after_a_reset() {
        let mut backoff = Backoff::default();
        backoff.next(MIN, MAX);
        backoff.next(MIN, MAX);
        backoff.reset();
        assert_eq!(backoff.next(MIN, MAX), MIN);
    }

    /// The two leaves can change between two attempts: the wait that was
    /// due is brought inside the new bounds.
    #[test]
    fn backoff_follows_new_bounds() {
        let mut backoff = Backoff::default();
        for _ in 0..4 {
            backoff.next(MIN, MAX);
        }
        // 480 s was due.
        assert_eq!(
            backoff.next(MIN, Duration::from_secs(100)),
            Duration::from_secs(100)
        );
        assert_eq!(
            backoff.next(Duration::from_secs(300), MAX),
            Duration::from_secs(300)
        );
    }

    #[test]
    fn backoff_with_max_below_min_stays_at_min() {
        let mut backoff = Backoff::default();
        let max = Duration::from_secs(10);
        assert_eq!(backoff.next(MIN, max), MIN);
        assert_eq!(backoff.next(MIN, max), MIN);
    }
}
