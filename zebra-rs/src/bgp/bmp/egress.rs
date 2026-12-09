//! The IPv4 unicast Adj-RIBs-Out that an egress task holds, as a
//! monitoring station sees them.
//!
//! Under two opt-in egress models the BGP task does not hold a
//! neighbor's IPv4 unicast Adj-RIB-Out: the per-peer egress task
//! (`router bgp sharding peer-sharding`) keeps one table for its
//! neighbor, and the per-update-group task one for all the members of
//! its group, each of which is sent every path of it but its own (split
//! horizon is applied when a route is fanned, and is not in the table).
//! The task of the instance — the default one, or a VRF's — still does
//! the reporting: the egress task tells it what to say.
//!
//! * **Who is followed.** The instance's task says of each neighbor how
//!   its session is reported ([`SentFollow`]): under which Peer Up, and
//!   whether a target is shown what it is sent. That is kept on the
//!   neighbor and goes to the egress task in the neighbor's egress
//!   snapshot ([`SentTap`]), so every snapshot the task is given — when
//!   the neighbor joins a group, after a change of policy — carries it,
//!   and on its own when nothing else changed.
//! * **The changes.** The egress task compares what a prefix's rows said
//!   before and after each write of its table ([`SentLog`]) and notes the
//!   paths that differ. When the instance's queue has room it resolves
//!   the notes, each path as it is then, for every member that is
//!   followed ([`SentLog::report`]), and sends them
//!   ([`SentNote::Changes`]). A member is told a path it holds now, if
//!   what it says changed or the member did not hold it before, and is
//!   told of the withdrawal of one it held and holds no more: a path
//!   that moves to another neighbor of the group is withdrawn from the
//!   one it now comes from and told to the one it came from.
//! * **All of a table.** A member is told the whole table — less its own
//!   paths — when its session begins, when it joins a group whose table
//!   it was not told of, and when it is sent all of it again with
//!   another next hop (RFC 8950): a walk that goes on with each report.
//! * **The dump.** The dump of a station's session asks the egress task
//!   for a neighbor's table chunk by chunk ([`Holder::dump`]). The
//!   answer goes the way the changes go, before them ([`SentNote::Chunk`]):
//!   a chunk and a change are each read from the table when they are
//!   sent, in the order they arrive. A task that is gone before it
//!   answers says so ([`SentAnswer`]), and the dump asks again, of the
//!   task that holds the table then, if one does.
//! * **The counts.** The egress task counts the paths each member holds
//!   while the instance reports to a target at all, where the
//!   instance's task reads them for the Statistics Reports
//!   ([`SentCount`]).
//! * **A session that ended.** What an egress task says is marked with
//!   the Peer Up it was told of. The instance's task drops what is
//!   marked with another: a note that was on its way when the session
//!   ended.

use std::collections::{BTreeMap, VecDeque};
use std::ops::Bound;
use std::sync::{Arc, Mutex, MutexGuard};

use bgp_packet::{Afi, AfiSafi, BgpAttr, Safi};
use ipnet::Ipv4Net;
use tokio::sync::mpsc;

use crate::bgp::adj_rib::{AdjRibTable, Out};
use crate::bgp::group_egress::{GroupEgressDeltaV4, GroupEgressTask};
use crate::bgp::inst::Message;
use crate::bgp::peer::Peer;
use crate::bgp::peer_egress::{EgressDeltaV4, PeerEgressTask};
use crate::bgp::route::BgpRib;
use crate::bgp::update_group::UpdateGroupMap;

use super::adj_rib_out::paths;

/// The most paths one report says. A change is said to every member of
/// a group, so a report may be over this by the members of one.
pub const REPORT_MAX: usize = 256;

/// How the session of a neighbor is reported, for the task that holds
/// its IPv4 unicast Adj-RIB-Out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentFollow {
    /// The epoch of the Peer Up the session was reported with.
    pub epoch: u32,
    /// A target is shown what the neighbor is sent of IPv4 unicast.
    pub shown: bool,
}

/// [`SentFollow`] with the queue of the instance's task, as an egress
/// task is given it.
#[derive(Debug, Clone)]
pub struct SentTap {
    pub follow: SentFollow,
    pub tx: mpsc::Sender<Message>,
}

/// One path of a neighbor's IPv4 unicast Adj-RIB-Out, as the egress
/// task that holds it says it.
#[derive(Debug, Clone)]
pub struct SentV4 {
    /// The neighbor, and the Peer Up its session was reported with.
    pub ident: usize,
    pub epoch: u32,
    pub prefix: Ipv4Net,
    /// The identifier of the path: of its row where the neighbor is sent
    /// path identifiers, zero otherwise.
    pub id: u32,
    /// The path as the neighbor holds it now. `None`: it is withdrawn.
    pub row: Option<BgpRib>,
}

/// A part of a neighbor's IPv4 unicast Adj-RIB-Out: the prefixes that
/// follow a position, each with the paths the neighbor holds, and
/// whether the table ends with them.
#[derive(Debug, Default)]
pub struct SentChunk {
    pub rows: Vec<(Ipv4Net, Vec<BgpRib>)>,
    pub done: bool,
}

/// The dump that asked for a chunk: the target, its session, and the
/// neighbor whose table it is at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentAsked {
    pub target: u64,
    pub session: u64,
    pub ident: usize,
}

/// What an egress task tells the task of its instance.
#[derive(Debug)]
pub enum SentNote {
    /// Paths that changed in the table it holds.
    Changes(Vec<SentV4>),
    /// The answer to a dump. `None`: the task that was asked is gone.
    Chunk {
        asked: SentAsked,
        chunk: Option<SentChunk>,
    },
}

/// The paths each neighbor is sent of a table an egress task holds, kept
/// by that task for the instance's task to read. Not counted while the
/// instance reports to no target.
#[derive(Debug, Default)]
pub struct SentCount(Mutex<Counted>);

#[derive(Debug, Default)]
struct Counted {
    on: bool,
    /// The paths of the table.
    total: u64,
    /// Of them, those that are a member's own, which it is not sent.
    own: BTreeMap<usize, u64>,
}

impl SentCount {
    fn lock(&self) -> MutexGuard<'_, Counted> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The routes the neighbor `ident` is sent. `None` while they are
    /// not counted.
    pub fn of(&self, ident: usize) -> Option<u64> {
        let counted = self.lock();
        counted.on.then(|| {
            counted
                .total
                .saturating_sub(counted.own.get(&ident).copied().unwrap_or(0))
        })
    }
}

/// What the table says of one prefix, as a neighbor is told it: each
/// path by its identifier, with the neighbor it is from and its
/// attributes.
type Held = Vec<(u32, usize, Arc<BgpAttr>)>;

fn held(table: &AdjRibTable<Out>, prefix: &Ipv4Net, add_path: bool) -> Held {
    let rows = table.0.get(prefix).map(Vec::as_slice).unwrap_or_default();
    paths(rows, add_path)
        .iter()
        .map(|row| {
            let id = if add_path { row.local_id } else { 0 };
            (id, row.ident, row.attr.clone())
        })
        .collect()
}

/// The paths of `rows` the member `ident` holds: all that are not its
/// own.
fn sent_to(rows: &[BgpRib], add_path: bool, ident: usize) -> impl Iterator<Item = &BgpRib> {
    paths(rows, add_path)
        .iter()
        .filter(move |row| row.ident != ident)
}

/// Up to `max` prefixes of `table` that follow `after`, each with the
/// paths the member `ident` holds of it, and whether the table ends
/// with them. A prefix the member holds no path of is passed by.
pub fn chunk(
    table: &AdjRibTable<Out>,
    add_path: bool,
    ident: usize,
    after: Option<Ipv4Net>,
    max: usize,
) -> SentChunk {
    let from = after.map_or(Bound::Unbounded, Bound::Excluded);
    let mut walk = table.0.range((from, Bound::Unbounded));
    let mut rows = Vec::new();
    let done = loop {
        if rows.len() >= max {
            break false;
        }
        let Some((prefix, held)) = walk.next() else {
            break true;
        };
        let held: Vec<BgpRib> = sent_to(held, add_path, ident).cloned().collect();
        if !held.is_empty() {
            rows.push((*prefix, held));
        }
    };
    SentChunk { rows, done }
}

/// An egress task's side: what its table changed, who is to be told all
/// of it, and the counts.
#[derive(Debug)]
pub struct SentLog {
    count: Arc<SentCount>,
    /// The instance reports to a target: the paths are counted.
    counting: bool,
    /// A member is followed and shown: the changes are noted.
    following: bool,
    /// Whether the paths counted are told apart by an identifier.
    add_path: bool,
    /// The paths that changed since they were last said: the neighbor
    /// each was from before the first change (`None`: there was no such
    /// path), and whether what it says changed.
    noted: BTreeMap<(Ipv4Net, u32), (Option<usize>, bool)>,
    /// The members to be told the whole table, each with the prefix the
    /// walk has come to.
    all: BTreeMap<usize, Option<Ipv4Net>>,
}

impl SentLog {
    /// A log, and the counts it keeps for the instance's task.
    pub fn new() -> (Self, Arc<SentCount>) {
        let count = Arc::new(SentCount::default());
        let log = SentLog {
            count: count.clone(),
            counting: false,
            following: false,
            add_path: false,
            noted: BTreeMap::new(),
            all: BTreeMap::new(),
        };
        (log, count)
    }

    /// The members' taps may have changed: `counting` says whether any
    /// member's session is reported at all, `following` whether one is
    /// shown what it is sent. The paths of `table` are counted from when
    /// the first is; what was noted is dropped when nobody is shown it.
    pub fn taps(
        &mut self,
        counting: bool,
        following: bool,
        table: &AdjRibTable<Out>,
        add_path: bool,
    ) {
        if counting && (!self.counting || add_path != self.add_path) {
            let mut counted = Counted {
                on: true,
                ..Default::default()
            };
            for rows in table.0.values() {
                for row in paths(rows, add_path) {
                    counted.total += 1;
                    *counted.own.entry(row.ident).or_default() += 1;
                }
            }
            *self.count.lock() = counted;
        } else if !counting && self.counting {
            *self.count.lock() = Counted::default();
        }
        self.counting = counting;
        self.add_path = add_path;
        self.following = following;
        if !following {
            self.noted.clear();
            self.all.clear();
        }
    }

    /// What `table` says of `prefix` before it is written. `None` when
    /// nobody is told: there is then nothing to do after either.
    pub fn before(&self, table: &AdjRibTable<Out>, prefix: &Ipv4Net) -> Option<Held> {
        self.counting.then(|| held(table, prefix, self.add_path))
    }

    /// `table` was written at `prefix`, which said `was` before
    /// ([`Self::before`]): count what it says now, and note the paths
    /// that differ.
    pub fn after(&mut self, table: &AdjRibTable<Out>, prefix: Ipv4Net, was: Option<Held>) {
        let Some(was) = was else {
            return;
        };
        let now = held(table, &prefix, self.add_path);
        {
            let mut counted = self.count.lock();
            for (_, source, _) in &was {
                counted.total = counted.total.saturating_sub(1);
                if let Some(own) = counted.own.get_mut(source) {
                    *own = own.saturating_sub(1);
                    if *own == 0 {
                        counted.own.remove(source);
                    }
                }
            }
            for (_, source, _) in &now {
                counted.total += 1;
                *counted.own.entry(*source).or_default() += 1;
            }
        }
        if !self.following {
            return;
        }
        for (id, source, attr) in &was {
            let same = now.iter().find(|(now_id, _, _)| now_id == id);
            match same {
                Some((_, now_source, now_attr))
                    if now_source == source && Arc::ptr_eq(now_attr, attr) => {}
                Some((_, _, now_attr)) => {
                    self.note(prefix, *id, Some(*source), !Arc::ptr_eq(now_attr, attr))
                }
                None => self.note(prefix, *id, Some(*source), true),
            }
        }
        for (id, _, _) in &now {
            if !was.iter().any(|(was_id, _, _)| was_id == id) {
                self.note(prefix, *id, None, true);
            }
        }
    }

    fn note(&mut self, prefix: Ipv4Net, id: u32, was: Option<usize>, changed: bool) {
        let noted = self.noted.entry((prefix, id)).or_insert((was, false));
        noted.1 |= changed;
    }

    /// The member `ident` is to be told the whole table.
    pub fn tell_all(&mut self, ident: usize) {
        if self.following {
            self.all.insert(ident, None);
        }
    }

    /// The member `ident` is no longer one.
    pub fn forget(&mut self, ident: usize) {
        self.all.remove(&ident);
    }

    /// Whether there is something to say.
    pub fn pending(&self) -> bool {
        self.following && !(self.noted.is_empty() && self.all.is_empty())
    }

    /// Nobody listens any more: drop what was to be said.
    pub fn clear(&mut self) {
        self.noted.clear();
        self.all.clear();
    }

    /// The next of what is to be said, about [`REPORT_MAX`] paths of
    /// it: what was noted, each path as `table` has it now, then the
    /// next part of the table for each member that is to be told all of
    /// it. `members` are the members that are followed and shown, each
    /// with the epoch of its Peer Up.
    pub fn report(&mut self, table: &AdjRibTable<Out>, members: &[(usize, u32)]) -> Vec<SentV4> {
        let add_path = self.add_path;
        let mut out = Vec::new();
        while out.len() < REPORT_MAX
            && let Some(((prefix, id), (was, changed))) = self.noted.pop_first()
        {
            let rows = table.0.get(&prefix).map(Vec::as_slice).unwrap_or_default();
            let row = paths(rows, add_path)
                .iter()
                .find(|row| !add_path || row.local_id == id);
            for (ident, epoch) in members {
                let before = was.is_some_and(|source| source != *ident);
                let now = row.filter(|row| row.ident != *ident);
                let said = match now {
                    Some(row) if changed || !before => Some(row.clone()),
                    Some(_) => continue,
                    None if before => None,
                    None => continue,
                };
                out.push(SentV4 {
                    ident: *ident,
                    epoch: *epoch,
                    prefix,
                    id: said.as_ref().map_or(id, |row| row.local_id),
                    row: said,
                });
            }
        }
        // A member that is no longer followed is told nothing more.
        self.all
            .retain(|ident, _| members.iter().any(|(member, _)| member == ident));
        let walking: Vec<usize> = self.all.keys().copied().collect();
        for ident in walking {
            if out.len() >= REPORT_MAX {
                break;
            }
            let Some((_, epoch)) = members.iter().find(|(member, _)| *member == ident) else {
                continue;
            };
            let after = self.all.get(&ident).copied().flatten();
            let part = chunk(table, add_path, ident, after, REPORT_MAX - out.len());
            match (part.done, part.rows.last()) {
                (true, _) => {
                    self.all.remove(&ident);
                }
                (false, Some((last, _))) => {
                    self.all.insert(ident, Some(*last));
                }
                (false, None) => {}
            }
            for (prefix, rows) in part.rows {
                for row in rows {
                    out.push(SentV4 {
                        ident,
                        epoch: *epoch,
                        prefix,
                        id: row.local_id,
                        row: Some(row),
                    });
                }
            }
        }
        out
    }
}

/// A dump's question, as the egress task holds it until it answers.
/// Dropped unanswered — the task is gone — it says so, with no chunk:
/// the dump does not wait for ever.
#[derive(Debug)]
pub struct SentAnswer {
    asked: SentAsked,
    tx: Option<mpsc::Sender<Message>>,
}

impl SentAnswer {
    /// The question `asked`, to be answered on `tx`.
    pub fn new(asked: SentAsked, tx: mpsc::Sender<Message>) -> Self {
        SentAnswer {
            asked,
            tx: Some(tx),
        }
    }

    /// Answer with `chunk`, in the room `permit` holds.
    fn send(mut self, permit: mpsc::OwnedPermit<Message>, chunk: SentChunk) {
        self.tx = None;
        let note = SentNote::Chunk {
            asked: self.asked,
            chunk: Some(chunk),
        };
        permit.send(Message::BmpSent(note));
    }
}

impl Drop for SentAnswer {
    fn drop(&mut self) {
        let Some(tx) = self.tx.take() else {
            return;
        };
        let note = SentNote::Chunk {
            asked: self.asked,
            chunk: None,
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = tx.send(Message::BmpSent(note)).await;
            });
        }
    }
}

/// A question of a dump, waiting for its answer.
#[derive(Debug)]
struct Ask {
    answer: SentAnswer,
    ident: usize,
    after: Option<Ipv4Net>,
    max: usize,
}

/// All an egress task does for BMP: the log of its table, the dumps'
/// questions, and where to send.
#[derive(Debug)]
pub struct SentReport {
    pub log: SentLog,
    asks: VecDeque<Ask>,
    /// The queue of the instance's task, while a member's session is
    /// reported.
    tx: Option<mpsc::Sender<Message>>,
}

impl Default for SentReport {
    fn default() -> Self {
        Self::new().0
    }
}

impl SentReport {
    /// A reporter, and the counts it keeps for the instance's task.
    pub fn new() -> (Self, Arc<SentCount>) {
        let (log, count) = SentLog::new();
        let report = SentReport {
            log,
            asks: VecDeque::new(),
            tx: None,
        };
        (report, count)
    }

    /// The members' taps may have changed: they are `taps`, each with
    /// the member's ident. `table` is the one the task holds, its paths
    /// told apart by an identifier when `add_path`.
    pub fn taps<'a>(
        &mut self,
        taps: impl Iterator<Item = (usize, Option<&'a SentTap>)>,
        table: &AdjRibTable<Out>,
        add_path: bool,
    ) {
        let (mut counting, mut following) = (false, false);
        let mut tx = None;
        for (_, tap) in taps {
            if let Some(tap) = tap {
                counting = true;
                following |= tap.follow.shown;
                tx.get_or_insert_with(|| tap.tx.clone());
            }
        }
        self.tx = tx;
        self.log.taps(counting, following, table, add_path);
    }

    /// A dump asks for up to `max` prefixes of the table, as the member
    /// `ident` holds it, that follow `after`.
    pub fn ask(&mut self, ident: usize, after: Option<Ipv4Net>, max: usize, answer: SentAnswer) {
        self.asks.push_back(Ask {
            answer,
            ident,
            after,
            max,
        });
    }

    /// Where to send now, when there is something to say.
    pub fn wants(&self) -> Option<mpsc::Sender<Message>> {
        if let Some(ask) = self.asks.front() {
            return ask.answer.tx.clone();
        }
        self.log.pending().then(|| self.tx.clone()).flatten()
    }

    /// Send the next thing to say in the room `permit` holds — `None`:
    /// the instance's task is gone, and so is what was to be said. A
    /// dump's question is answered first, then what changed, for
    /// `members`, each with the epoch of its Peer Up.
    pub fn send(
        &mut self,
        permit: Option<mpsc::OwnedPermit<Message>>,
        table: &AdjRibTable<Out>,
        add_path: bool,
        members: &[(usize, u32)],
    ) {
        let Some(permit) = permit else {
            self.log.clear();
            self.asks.clear();
            return;
        };
        if let Some(ask) = self.asks.pop_front() {
            let part = chunk(table, add_path, ask.ident, ask.after, ask.max);
            ask.answer.send(permit, part);
            return;
        }
        let changes = self.log.report(table, members);
        if !changes.is_empty() {
            permit.send(Message::BmpSent(SentNote::Changes(changes)));
        }
    }
}

/// Room for one message in the queue of the instance's task, when `tx`
/// is that queue: an egress task waits for it beside its own work, and
/// is not held up by it. Without a queue there is nothing to say, and
/// this never ends. `None`: the instance's task is gone.
pub async fn permit(tx: Option<mpsc::Sender<Message>>) -> Option<mpsc::OwnedPermit<Message>> {
    match tx {
        Some(tx) => tx.reserve_owned().await.ok(),
        None => std::future::pending().await,
    }
}

/// The egress task that holds a neighbor's IPv4 unicast Adj-RIB-Out.
#[derive(Debug, Clone, Copy)]
pub enum Holder<'a> {
    /// The task of its update group, which holds one table for all the
    /// members.
    Group(&'a GroupEgressTask),
    /// Its own.
    Peer(&'a PeerEgressTask),
}

/// The egress task that holds the IPv4 unicast Adj-RIB-Out of `peer`,
/// when one does: the task of its update group where that runs, else
/// its own, as on the advertise path. `update_groups` are those of the
/// instance; without them only a per-peer task is found.
pub fn holder<'a>(peer: &'a Peer, update_groups: Option<&'a UpdateGroupMap>) -> Option<Holder<'a>> {
    let v4 = AfiSafi::new(Afi::Ip, Safi::Unicast);
    let group = update_groups
        .and_then(|groups| {
            let id = peer.update_group_id.get(&v4)?;
            groups.get(&v4)?.group_by_id(id)
        })
        .and_then(|group| group.task.as_ref());
    match group {
        Some(task) => Some(Holder::Group(task)),
        None => peer.pet.as_ref().map(Holder::Peer),
    }
}

impl Holder<'_> {
    /// Tell the task how the session of `peer` is reported now, and with
    /// `all` that the neighbor is to be told all it holds: its session
    /// has just begun.
    pub fn tap(&self, peer: &Peer, all: bool) {
        let tap = peer.sent_tap();
        match self {
            Holder::Group(task) => task.send(GroupEgressDeltaV4::BmpTap {
                ident: peer.ident,
                tap,
                all,
            }),
            Holder::Peer(task) => {
                let _ = task.delta_tx.send(EgressDeltaV4::BmpTap { tap, all });
            }
        }
    }

    /// The routes the neighbor `ident` is sent, if the task counts them.
    pub fn count(&self, ident: usize) -> Option<u64> {
        match self {
            Holder::Group(task) => task.sent.of(ident),
            Holder::Peer(task) => task.sent.of(ident),
        }
    }

    /// Ask the task for up to `max` prefixes of the table of the
    /// neighbor `asked.ident` that follow `after`. The answer goes to
    /// `tx`, the queue of the instance's task, as a
    /// [`SentNote::Chunk`] — with no chunk when the task is gone before
    /// it answers.
    pub fn dump(
        &self,
        asked: SentAsked,
        after: Option<Ipv4Net>,
        max: usize,
        tx: mpsc::Sender<Message>,
    ) {
        let answer = SentAnswer::new(asked, tx);
        match self {
            Holder::Group(task) => task.send(GroupEgressDeltaV4::BmpDump {
                ident: asked.ident,
                after,
                max,
                answer,
            }),
            Holder::Peer(task) => {
                let _ = task
                    .delta_tx
                    .send(EgressDeltaV4::BmpDump { after, max, answer });
            }
        }
    }
}

/// Where an egress task holds the IPv4 unicast Adj-RIB-Out of `peer`:
/// the routes it counted the neighbor is sent, if it counts them. `None`
/// where no task holds it.
pub fn count(peer: &Peer, update_groups: &UpdateGroupMap) -> Option<Option<u64>> {
    holder(peer, Some(update_groups)).map(|holder| holder.count(peer.ident))
}

/// Tell the egress task that holds the IPv4 unicast Adj-RIB-Out of
/// `peer`, if one does, how the neighbor's session is reported now
/// ([`Holder::tap`]).
pub fn tell(peer: &Peer, update_groups: &UpdateGroupMap, all: bool) {
    if let Some(holder) = holder(peer, Some(update_groups)) {
        holder.tap(peer, all);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bgp_packet::BgpNexthop;

    use crate::bgp::route::BgpRibType;

    use super::*;

    fn prefix(third: u8) -> Ipv4Net {
        Ipv4Net::new(Ipv4Addr::new(10, 0, third, 0), 24).unwrap()
    }

    fn attr(next_hop: u8) -> Arc<BgpAttr> {
        Arc::new(BgpAttr {
            nexthop: Some(BgpNexthop::Ipv4(Ipv4Addr::new(192, 0, 2, next_hop))),
            ..Default::default()
        })
    }

    /// A path from the neighbor `source`, under the identifier `id`.
    fn row(source: usize, id: u32, attr: &Arc<BgpAttr>) -> BgpRib {
        let mut row = BgpRib::new_arc(
            source,
            Ipv4Addr::new(10, 0, 0, 1),
            BgpRibType::EBGP,
            0,
            100,
            attr.clone(),
            None,
            None,
            false,
        );
        row.local_id = id;
        row
    }

    /// A table and its log, written as an egress task writes them.
    struct Task {
        table: AdjRibTable<Out>,
        log: SentLog,
        count: Arc<SentCount>,
        add_path: bool,
    }

    impl Task {
        fn new(add_path: bool) -> Self {
            let (mut log, count) = SentLog::new();
            let table = AdjRibTable::new();
            log.taps(true, true, &table, add_path);
            Task {
                table,
                log,
                count,
                add_path,
            }
        }

        fn record(&mut self, prefix: Ipv4Net, row: BgpRib) {
            let was = self.log.before(&self.table, &prefix);
            self.table.record_out(prefix, row, self.add_path);
            self.log.after(&self.table, prefix, was);
        }

        fn remove(&mut self, prefix: Ipv4Net) {
            let was = self.log.before(&self.table, &prefix);
            self.table.0.remove(&prefix);
            self.log.after(&self.table, prefix, was);
        }

        /// What is said to `members`, each change as `neighbor prefix`
        /// and what it is: the next hop it goes out with, or `gone`.
        fn said(&mut self, members: &[(usize, u32)]) -> Vec<String> {
            self.log
                .report(&self.table, members)
                .into_iter()
                .map(|change| {
                    let what = match &change.row {
                        Some(row) => match row.attr.nexthop {
                            Some(BgpNexthop::Ipv4(next_hop)) => next_hop.to_string(),
                            _ => "?".to_string(),
                        },
                        None => "gone".to_string(),
                    };
                    assert_eq!(
                        Some(change.epoch),
                        members
                            .iter()
                            .find(|(member, _)| *member == change.ident)
                            .map(|(_, epoch)| *epoch),
                        "a change is marked with the member's Peer Up"
                    );
                    format!("{} {} {what}", change.ident, change.prefix)
                })
                .collect()
        }
    }

    /// A path is said to every member but the one it is from, once for
    /// all that happened to it since the last report; one that is sent
    /// again as it is says nothing.
    #[test]
    fn a_change_is_said_to_every_member_but_its_source() {
        let mut task = Task::new(false);
        let members = [(1, 11), (2, 12), (3, 13)];
        let (one, two) = (attr(1), attr(2));

        task.record(prefix(1), row(1, 5, &one));
        assert_eq!(
            task.said(&members),
            ["2 10.0.1.0/24 192.0.2.1", "3 10.0.1.0/24 192.0.2.1"],
            "the member it is from is told nothing: it held nothing"
        );
        assert!(!task.log.pending());

        task.record(prefix(1), row(1, 5, &one));
        assert!(!task.log.pending(), "the same again says nothing");

        // Twice in one turn: said once, as it is in the end.
        task.record(prefix(1), row(1, 5, &two));
        task.record(prefix(1), row(1, 5, &one));
        task.record(prefix(1), row(1, 5, &two));
        assert_eq!(
            task.said(&members),
            ["2 10.0.1.0/24 192.0.2.2", "3 10.0.1.0/24 192.0.2.2"]
        );

        task.remove(prefix(1));
        assert_eq!(
            task.said(&members),
            ["2 10.0.1.0/24 gone", "3 10.0.1.0/24 gone"]
        );
        assert!(task.said(&members).is_empty());
    }

    /// A path that moves from one member to another with the same
    /// attributes changes for those two alone: the one it now comes
    /// from loses it, the one it came from is told it.
    #[test]
    fn a_path_that_moves_to_another_member_changes_for_the_two() {
        let mut task = Task::new(false);
        let members = [(1, 11), (2, 12), (3, 13)];
        let one = attr(1);
        task.record(prefix(1), row(1, 5, &one));
        task.said(&members);

        task.record(prefix(1), row(2, 6, &one));
        assert_eq!(
            task.said(&members),
            ["1 10.0.1.0/24 192.0.2.1", "2 10.0.1.0/24 gone"],
            "the third member holds what it held"
        );

        // With other attributes it changes for the third too.
        task.record(prefix(1), row(1, 5, &attr(3)));
        assert_eq!(
            task.said(&members),
            [
                "1 10.0.1.0/24 gone",
                "2 10.0.1.0/24 192.0.2.3",
                "3 10.0.1.0/24 192.0.2.3"
            ]
        );
    }

    /// Where path identifiers are sent each path is a route of its own.
    #[test]
    fn with_path_identifiers_each_path_is_said() {
        let mut task = Task::new(true);
        let members = [(9, 1)];
        task.record(prefix(1), row(1, 5, &attr(1)));
        task.record(prefix(1), row(2, 6, &attr(2)));
        let said = task.log.report(&task.table, &members);
        let ids: Vec<u32> = said.iter().map(|change| change.id).collect();
        assert_eq!(ids, [5, 6]);
        assert_eq!(task.count.of(9), Some(2));

        let was = task.log.before(&task.table, &prefix(1));
        task.table.remove(prefix(1), 5);
        task.log.after(&task.table, prefix(1), was);
        let said = task.log.report(&task.table, &members);
        assert_eq!(said.len(), 1);
        assert_eq!((said[0].id, said[0].row.is_none()), (5, true));
        assert_eq!(task.count.of(9), Some(1));
    }

    /// A member that is to be told the whole table is told all of it but
    /// its own paths, a report at a time, and what changes meanwhile.
    #[test]
    fn a_member_is_told_the_whole_table_in_parts() {
        let mut task = Task::new(false);
        let members = [(1, 11), (2, 12)];
        let one = attr(1);
        let routes = REPORT_MAX as u32 * 2;
        let at = |n: u32| Ipv4Net::new(Ipv4Addr::from(0x0a00_0000 + (n << 8)), 24).unwrap();
        for n in 0..routes {
            // Every fourth is the second member's own.
            let source = if n % 4 == 0 { 2 } else { 1 };
            task.record(at(n), row(source, n + 1, &one));
        }
        while task.log.pending() {
            task.log.report(&task.table, &members);
        }

        task.log.tell_all(2);
        assert!(task.log.pending());
        let first = task.log.report(&task.table, &members);
        assert_eq!(first.len(), REPORT_MAX);
        assert!(task.log.pending(), "the table goes on");
        let rest = task.log.report(&task.table, &members);
        assert!(!task.log.pending());
        let told: Vec<Ipv4Net> = first.iter().chain(&rest).map(|c| c.prefix).collect();
        let held: Vec<Ipv4Net> = (0..routes).filter(|n| n % 4 != 0).map(at).collect();
        assert_eq!(told, held);
        assert!(
            first
                .iter()
                .chain(&rest)
                .all(|c| c.ident == 2 && c.epoch == 12)
        );
    }

    /// A member that left, or is no longer shown, is told nothing more.
    #[test]
    fn a_member_that_is_not_followed_is_told_nothing() {
        let mut task = Task::new(false);
        task.record(prefix(1), row(1, 5, &attr(1)));
        task.log.tell_all(2);
        assert!(
            task.said(&[(3, 13)])
                .iter()
                .all(|said| said.starts_with("3 "))
        );
        assert!(!task.log.pending(), "the walk for the member is dropped");

        // Nobody is shown: nothing is noted, and what was is dropped.
        task.record(prefix(2), row(1, 6, &attr(1)));
        assert!(task.log.pending());
        task.log.taps(true, false, &task.table, false);
        assert!(!task.log.pending());
        task.record(prefix(3), row(1, 7, &attr(1)));
        task.log.tell_all(2);
        assert!(!task.log.pending());
        assert_eq!(task.count.of(2), Some(3), "it is counted all the same");
    }

    /// The counts: each member is sent the paths that are not its own;
    /// they are made from the table when counting begins, and are not
    /// kept when it ends.
    #[test]
    fn the_paths_each_member_is_sent_are_counted() {
        let (mut log, count) = SentLog::new();
        let mut table: AdjRibTable<Out> = AdjRibTable::new();
        let one = attr(1);
        assert_eq!(count.of(1), None, "not counted yet");
        assert!(log.before(&table, &prefix(1)).is_none());
        table.record_out(prefix(1), row(1, 5, &one), false);
        table.record_out(prefix(2), row(2, 6, &one), false);
        table.record_out(prefix(3), row(2, 7, &one), false);

        log.taps(true, false, &table, false);
        assert_eq!(
            (count.of(1), count.of(2), count.of(3)),
            (Some(2), Some(1), Some(3))
        );

        let was = log.before(&table, &prefix(2));
        table.record_out(prefix(2), row(1, 8, &one), false);
        log.after(&table, prefix(2), was);
        assert_eq!(
            (count.of(1), count.of(2), count.of(3)),
            (Some(1), Some(2), Some(3))
        );

        let was = log.before(&table, &prefix(3));
        table.0.remove(&prefix(3));
        log.after(&table, prefix(3), was);
        assert_eq!(
            (count.of(1), count.of(2), count.of(3)),
            (Some(0), Some(2), Some(2))
        );
        assert!(!log.pending(), "nobody is shown: nothing is noted");

        log.taps(false, false, &table, false);
        assert_eq!(count.of(1), None);
    }

    /// A chunk goes on after a prefix, passes by what the member does
    /// not hold, and says when the table ends.
    #[test]
    fn a_chunk_follows_a_position() {
        let mut table: AdjRibTable<Out> = AdjRibTable::new();
        let one = attr(1);
        for n in 1..=5 {
            let source = if n == 2 { 7 } else { 1 };
            table.record_out(prefix(n), row(source, n as u32, &one), false);
        }
        let prefixes = |part: &SentChunk| -> Vec<Ipv4Net> {
            part.rows.iter().map(|(prefix, _)| *prefix).collect()
        };
        let part = chunk(&table, false, 7, None, 2);
        assert_eq!(prefixes(&part), [prefix(1), prefix(3)]);
        assert!(!part.done);
        let part = chunk(&table, false, 7, Some(prefix(3)), 2);
        assert_eq!(prefixes(&part), [prefix(4), prefix(5)]);
        assert!(!part.done, "the end is found by the next look");
        let part = chunk(&table, false, 7, Some(prefix(5)), 2);
        assert!(part.rows.is_empty() && part.done);
        let part = chunk(&table, false, 1, None, 9);
        assert_eq!(prefixes(&part), [prefix(2)]);
        assert!(part.done);
    }
}
