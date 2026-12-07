//! `rpki cache …`: the caches VRPs are learned from over RTR.
//!
//! ```text
//! set rpki cache rpki1 address 192.0.2.10
//! set rpki cache rpki1 port 3323
//! set rpki cache rpki1 retry-interval 30
//! ```
//!
//! A cache is known by its name. Each has one RTR session
//! ([`super::rtr::Session`]) and one bit of a VRP's sources, so that the
//! database holds the union of what the caches and the static
//! configuration say: a VRP two caches have stays in effect until the
//! second of them takes it back.
//!
//! This is the part of the RPKI task that sits between the session and
//! the rest: it opens the connections the session asks for, hands it
//! the PDUs that come, and writes what an End of Data brings into the
//! database, in one step, before the subscribers are told.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use rtr_packet::{Packet, RTR_PORT};
use tokio::sync::mpsc::UnboundedSender;

use crate::config::{Args, ConfigOp};

use super::conn::{ConnCmd, ConnEvent};
use super::inst::{CHANGED_ALL_ABOVE, LastChange, Rpki, changed};
use super::rtr::{Action, Overrides, Session, State, Update};
use super::table::{MAX_CACHES, Sources, Vrp, VrpTable};

const CACHE: &str = "/rpki/cache";

/// More changes than this in one End of Data are made to a copy of the
/// table, which then takes the table's place: the routes being validated
/// meanwhile wait for the exchange of the two, not for the changes.
const SWAP_ABOVE: usize = 10_000;

/// A leaf as configured: the word it was written with, and its value.
///
/// A changed leaf reaches the task as a `Delete` of the old word and a
/// `Set` of the new one, in no promised order. So a `Delete` takes a
/// value away only when it names the word that is there.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Leaf<T> {
    word: String,
    value: T,
}

fn value<T: Copy>(leaf: &Option<Leaf<T>>) -> Option<T> {
    leaf.as_ref().map(|leaf| leaf.value)
}

/// `Set` or `Delete` of one leaf.
fn edit<T: FromStr>(slot: &mut Option<Leaf<T>>, set: bool, word: String) -> Result<()> {
    if set {
        let value = word.parse().ok().context("not a value it can take")?;
        *slot = Some(Leaf { word, value });
    } else if slot.as_ref().is_some_and(|leaf| leaf.word == word) {
        *slot = None;
    }
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Leaves {
    address: Option<Leaf<IpAddr>>,
    port: Option<Leaf<u16>>,
    refresh: Option<Leaf<u32>>,
    retry: Option<Leaf<u32>>,
    expire: Option<Leaf<u32>>,
}

/// One cache as configured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheEntry {
    /// Without one there is nothing to connect to: the cache stays idle.
    pub address: Option<IpAddr>,
    pub port: Option<u16>,
    pub overrides: Overrides,
}

impl CacheEntry {
    /// Where the cache listens, if it has an address: on the RTR port
    /// (323) unless one is configured.
    pub fn remote(&self) -> Option<SocketAddr> {
        self.address
            .map(|address| SocketAddr::new(address, self.port.unwrap_or(RTR_PORT)))
    }
}

/// The `rpki cache` list as configured.
#[derive(Default)]
pub struct CacheConfig {
    entries: BTreeMap<String, Leaves>,
}

impl CacheConfig {
    /// Whether `path` is a node of the `rpki cache` list.
    pub fn handles(path: &str) -> bool {
        path == CACHE
            || path
                .strip_prefix(CACHE)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// Take one configuration line: `Set` or `Delete` of a node of the
    /// list. A line of a leaf may come before its cache's own, and
    /// deleting a cache sends a line for each leaf under it as well: a
    /// `Set` makes the cache if it is not there, a `Delete` of what is
    /// not there is not an error.
    pub fn exec(&mut self, path: &str, mut args: Args, op: ConfigOp) -> Result<()> {
        let set = match op {
            ConfigOp::Set => true,
            ConfigOp::Delete => false,
            _ => bail!("rpki cache: neither a set nor a delete"),
        };
        let name = args.string().context("rpki cache: missing name")?;
        if path == CACHE {
            if set {
                self.entries.entry(name).or_default();
            } else {
                self.entries.remove(&name);
            }
            return Ok(());
        }
        let leaf = path.strip_prefix(CACHE).unwrap_or_default();
        let word = args
            .string()
            .with_context(|| format!("rpki cache {name}: missing value"))?;
        if !set && !self.entries.contains_key(&name) {
            return Ok(());
        }
        let entry = self.entries.entry(name.clone()).or_default();
        let what = format!("rpki cache {name} {} {word}", leaf.trim_start_matches('/'));
        match leaf {
            "/address" => edit(&mut entry.address, set, word),
            "/port" => edit(&mut entry.port, set, word),
            "/refresh-interval" => edit(&mut entry.refresh, set, word),
            "/retry-interval" => edit(&mut entry.retry, set, word),
            "/expire-interval" => edit(&mut entry.expire, set, word),
            _ => bail!("{what}: unknown node"),
        }
        .context(what)
    }

    /// The caches the configuration stands for, by name.
    pub fn caches(&self) -> BTreeMap<String, CacheEntry> {
        self.entries
            .iter()
            .map(|(name, leaves)| {
                let entry = CacheEntry {
                    address: value(&leaves.address),
                    port: value(&leaves.port),
                    overrides: Overrides {
                        refresh: value(&leaves.refresh),
                        retry: value(&leaves.retry),
                        expire: value(&leaves.expire),
                    },
                };
                (name.clone(), entry)
            })
            .collect()
    }
}

/// An open connection, or one being opened.
struct Conn {
    id: u64,
    tx: UnboundedSender<ConnCmd>,
}

/// One cache of the `rpki cache` list, as it runs.
pub struct Cache {
    pub name: String,
    /// The cache's bit of a VRP's sources.
    pub source: Sources,
    pub entry: CacheEntry,
    pub session: Session,
    conn: Option<Conn>,
    /// VRPs the database holds from this cache.
    pub v4: usize,
    pub v6: usize,
    /// The session's state as last looked at, and since when.
    pub state: State,
    pub since: Instant,
    /// The error last looked at, and the last one logged as a warning.
    seen_error: Option<(Instant, String)>,
    warned: Option<String>,
    seen_syncs: u64,
}

impl Cache {
    fn new(name: String, source: Sources, entry: CacheEntry, now: Instant) -> Self {
        let session = Session::new(entry.overrides);
        Self {
            name,
            source,
            entry,
            state: session.state(),
            session,
            conn: None,
            v4: 0,
            v6: 0,
            since: now,
            seen_error: None,
            warned: None,
            seen_syncs: 0,
        }
    }

    fn conn_is(&self, id: u64) -> bool {
        self.conn.as_ref().is_some_and(|conn| conn.id == id)
    }
}

/// What a change to the table came to.
#[derive(Default)]
struct Applied {
    /// VRPs that came into effect, and went out of it. A VRP another
    /// source holds too is neither.
    added: usize,
    removed: usize,
    /// The prefixes of those, up to the number past which every route is
    /// looked at again anyway.
    prefixes: BTreeSet<IpNet>,
    /// By how much what the source holds grew, per family.
    v4: isize,
    v6: isize,
}

impl Applied {
    fn touch(&mut self, prefix: IpNet) {
        if self.prefixes.len() <= CHANGED_ALL_ABOVE {
            self.prefixes.insert(prefix);
        }
    }

    fn count(&mut self, vrp: &Vrp, by: isize) {
        match vrp.prefix {
            IpNet::V4(_) => self.v4 += by,
            IpNet::V6(_) => self.v6 += by,
        }
    }
}

/// `source` no longer holds `withdraw` and now holds `announce`.
fn apply(table: &mut VrpTable, source: Sources, announce: &[Vrp], withdraw: &[Vrp]) -> Applied {
    let mut applied = Applied::default();
    for vrp in withdraw {
        if !table.holds(vrp, source) {
            continue;
        }
        applied.count(vrp, -1);
        if table.remove(vrp, source) {
            applied.removed += 1;
            applied.touch(vrp.prefix);
        }
    }
    for vrp in announce {
        if table.holds(vrp, source) {
            continue;
        }
        applied.count(vrp, 1);
        if table.insert(*vrp, source) {
            applied.added += 1;
            applied.touch(vrp.prefix);
        }
    }
    applied
}

impl Rpki {
    /// One configuration line of the `rpki cache` list. The caches
    /// follow at the commit's end.
    pub(super) fn cache_line(&mut self, path: &str, args: Args, op: ConfigOp) {
        match self.cache_config.exec(path, args, op) {
            Ok(()) => self.caches_dirty = true,
            Err(e) => tracing::warn!("{e:#}"),
        }
    }

    /// The lowest source bit no cache has.
    fn free_source(&self) -> Option<Sources> {
        let used: Sources = self.caches.values().map(|cache| cache.source).sum();
        (0..MAX_CACHES)
            .map(|bit| 1 << bit)
            .find(|source| used & source == 0)
    }

    /// Bring the caches to what the configuration now stands for.
    ///
    /// A cache that is gone takes its VRPs with it, at once. One whose
    /// address or port changed starts over, as `clear rpki cache` does:
    /// what was learned at the old address stays in use until the first
    /// End of Data from the new one, or until Expire.
    pub(super) fn commit_caches(&mut self, now: Instant) {
        if !std::mem::take(&mut self.caches_dirty) {
            return;
        }
        let wanted = self.cache_config.caches();
        let gone: Vec<String> = self
            .caches
            .keys()
            .filter(|name| !wanted.contains_key(*name))
            .cloned()
            .collect();
        for name in gone {
            let Some(mut cache) = self.caches.remove(&name) else {
                continue;
            };
            if self.tracing.session() {
                tracing::info!("rpki cache {name}: removed");
            }
            self.install_cache(&mut cache, Update::Full(BTreeSet::new()), now);
            self.db.set_source(cache.source, false);
            // The connection closes as `cache` is dropped.
        }
        for (name, entry) in wanted {
            let mut cache = match self.caches.remove(&name) {
                Some(mut cache) => {
                    let moved = cache.entry.remote() != entry.remote();
                    cache.entry = entry;
                    cache.session.set_overrides(entry.overrides);
                    if moved {
                        let actions = match entry.remote() {
                            Some(_) => cache.session.restart(now),
                            None => cache.session.stop(),
                        };
                        self.act(&mut cache, actions, now);
                    }
                    cache
                }
                None => {
                    let Some(source) = self.free_source() else {
                        tracing::warn!(
                            "rpki cache {name}: not started, there are {MAX_CACHES} caches already"
                        );
                        continue;
                    };
                    let mut cache = Cache::new(name.clone(), source, entry, now);
                    // From here on `rpki` is in use, whether or not the
                    // cache has sent anything yet.
                    self.db.set_source(source, true);
                    if entry.remote().is_some() {
                        let actions = cache.session.start(now);
                        self.act(&mut cache, actions, now);
                    }
                    cache
                }
            };
            self.note(&mut cache, now);
            self.caches.insert(name, cache);
        }
    }

    /// `clear rpki cache [NAME]`: start over with the cache, or with
    /// each. Its data stays in use until the answer to the Reset Query
    /// is complete.
    pub(super) fn clear_caches(&mut self, only: Option<&str>, now: Instant) {
        let names: Vec<String> = self
            .caches
            .keys()
            .filter(|name| only.is_none_or(|only| only == name.as_str()))
            .cloned()
            .collect();
        if names.is_empty()
            && let Some(only) = only
        {
            tracing::warn!("clear rpki cache {only}: no such cache");
        }
        for name in names {
            self.with_cache(&name, now, |rpki, cache| {
                if cache.entry.remote().is_some() {
                    let actions = cache.session.restart(now);
                    rpki.act(cache, actions, now);
                }
            });
        }
    }

    /// Run `f` on the cache `name`, then log what became of it.
    fn with_cache(&mut self, name: &str, now: Instant, f: impl FnOnce(&mut Self, &mut Cache)) {
        let Some(mut cache) = self.caches.remove(name) else {
            return;
        };
        f(self, &mut cache);
        self.note(&mut cache, now);
        self.caches.insert(cache.name.clone(), cache);
    }

    /// When [`Self::tick`] has something to do, if nothing happens
    /// before.
    pub fn deadline(&self) -> Option<Instant> {
        self.caches
            .values()
            .filter_map(|cache| cache.session.deadline())
            .min()
    }

    /// Time has passed: the timers of every session.
    pub fn tick(&mut self, now: Instant) {
        let names: Vec<String> = self.caches.keys().cloned().collect();
        for name in names {
            self.with_cache(&name, now, |rpki, cache| {
                let actions = cache.session.tick(now);
                rpki.act(cache, actions, now);
            });
        }
    }

    /// One event of connection `id`. A connection the task has given up
    /// since is not looked for: what it still says is of no interest.
    pub fn conn_event(&mut self, now: Instant, id: u64, event: ConnEvent) {
        let Some(name) = self
            .caches
            .values()
            .find(|cache| cache.conn_is(id))
            .map(|cache| cache.name.clone())
        else {
            return;
        };
        self.with_cache(&name, now, |rpki, cache| match event {
            ConnEvent::Open => {
                let actions = cache.session.connected(now);
                rpki.act(cache, actions, now);
            }
            ConnEvent::Pdus(pdus) => {
                let (db, source) = (rpki.db.clone(), cache.source);
                // One lookup under the read lock, taken for that lookup:
                // an End of Data among these PDUs writes the table.
                let holds = |vrp: &Vrp| db.read().holds(vrp, source);
                for packet in &pdus {
                    // An earlier PDU of these ended the session.
                    if !cache.conn_is(id) {
                        break;
                    }
                    rpki.trace_packet(cache, "recv", packet);
                    let actions = cache.session.packet(now, packet, &holds);
                    rpki.act(cache, actions, now);
                }
            }
            ConnEvent::Garbled { error, front } => {
                let actions = cache.session.garbled(now, &error, &front);
                rpki.act(cache, actions, now);
            }
            ConnEvent::Lost(why) => {
                cache.conn = None;
                let actions = cache.session.lost(now, &why);
                rpki.act(cache, actions, now);
            }
        });
    }

    /// Carry out what a session asks for.
    fn act(&mut self, cache: &mut Cache, actions: Vec<Action>, now: Instant) {
        for action in actions {
            match action {
                Action::Connect => {
                    let Some(remote) = cache.entry.remote() else {
                        continue;
                    };
                    let id = self.next_conn;
                    self.next_conn += 1;
                    let tx = (self.connector)(id, remote, self.conn_tx.clone());
                    cache.conn = Some(Conn { id, tx });
                }
                Action::Send(packet) => {
                    self.trace_packet(cache, "send", &packet);
                    if let Some(conn) = &cache.conn {
                        let _ = conn.tx.send(ConnCmd::Send(packet));
                    }
                }
                Action::Close(last) => {
                    // The connection closes as its sender is dropped,
                    // after what was sent to it before.
                    if let (Some(conn), Some(packet)) = (cache.conn.take(), last) {
                        self.trace_packet(cache, "send", &packet);
                        let _ = conn.tx.send(ConnCmd::Close(packet));
                    }
                }
                Action::Install(update) => self.install_cache(cache, update, now),
                Action::Flush => self.install_cache(cache, Update::Full(BTreeSet::new()), now),
            }
        }
    }

    /// Bring what the database holds from `cache` to `update`, in one
    /// step: a route is validated against the VRPs of before or against
    /// those of after, never against a mix. The subscribers are told
    /// which prefixes' VRPs are no longer the same once the database
    /// holds the change.
    fn install_cache(&mut self, cache: &mut Cache, update: Update, now: Instant) {
        let source = cache.source;
        let (announce, withdraw): (Vec<Vrp>, Vec<Vrp>) = match update {
            Update::Full(vrps) => {
                let table = self.db.read();
                let withdraw = table
                    .held_by(source)
                    .filter(|vrp| !vrps.contains(vrp))
                    .collect();
                let announce = vrps
                    .into_iter()
                    .filter(|vrp| !table.holds(vrp, source))
                    .collect();
                (announce, withdraw)
            }
            Update::Delta { announce, withdraw } => (announce, withdraw),
        };
        if announce.is_empty() && withdraw.is_empty() {
            return;
        }
        // This task is the table's only writer: nothing changes between
        // the copy and the exchange.
        let applied = if announce.len() + withdraw.len() > SWAP_ABOVE {
            let mut table = self.db.read().clone();
            let applied = apply(&mut table, source, &announce, &withdraw);
            self.db.replace(table);
            applied
        } else {
            apply(&mut self.db.write(), source, &announce, &withdraw)
        };
        cache.v4 = cache.v4.saturating_add_signed(applied.v4);
        cache.v6 = cache.v6.saturating_add_signed(applied.v6);
        if self.tracing.table() {
            tracing::info!(
                "rpki cache {}: {} VRPs announced, {} withdrawn; {} came into effect, {} went out",
                cache.name,
                announce.len(),
                withdraw.len(),
                applied.added,
                applied.removed
            );
        }
        if applied.added + applied.removed > 0 {
            self.last_change = Some(LastChange {
                at: now,
                added: applied.added,
                removed: applied.removed,
            });
        }
        if let Some(msg) = changed(&applied.prefixes) {
            self.notify(msg);
        }
    }

    fn trace_packet(&self, cache: &Cache, way: &str, packet: &Packet) {
        if self.tracing.packet() {
            tracing::info!("rpki cache {}: {way} {packet}", cache.name);
        }
    }

    /// Log what became of `cache` since it was last looked at.
    ///
    /// An error is a warning the first time, and again after the cache
    /// has answered a query: a cache that is down says so once, not at
    /// every Retry interval. `rpki tracing session` shows each.
    fn note(&self, cache: &mut Cache, now: Instant) {
        let stats = &cache.session.stats;
        if stats.syncs != cache.seen_syncs {
            cache.seen_syncs = stats.syncs;
            cache.warned = None;
            if self.tracing.session()
                && let Some(held) = cache.session.held()
            {
                tracing::info!(
                    "rpki cache {}: End of Data, session {} serial {}, {} VRPs",
                    cache.name,
                    held.session_id,
                    held.serial,
                    cache.v4 + cache.v6
                );
            }
        }
        if stats.last_error != cache.seen_error {
            cache.seen_error = stats.last_error.clone();
            if let Some((_, why)) = &cache.seen_error {
                if cache.warned.as_ref() != Some(why) {
                    tracing::warn!("rpki cache {}: {why}", cache.name);
                    cache.warned = Some(why.clone());
                } else if self.tracing.session() {
                    tracing::info!("rpki cache {}: {why}", cache.name);
                }
            }
        }
        let state = cache.session.state();
        if state != cache.state {
            if self.tracing.session() {
                tracing::info!(
                    "rpki cache {}: {} -> {}",
                    cache.name,
                    cache.state.as_str(),
                    state.as_str()
                );
            }
            cache.state = state;
            cache.since = now;
        }
    }
}
