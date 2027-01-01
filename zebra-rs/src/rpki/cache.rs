//! `rpki cache …`: the caches VRPs and ASPA records are learned from
//! over RTR.
//!
//! ```text
//! set rpki cache rpki1 address 192.0.2.10
//! set rpki cache rpki1 port 3323
//! set rpki cache rpki1 retry-interval 30
//! set rpki cache rpki1 vrf mgmt
//! set rpki cache rpki1 source-address 192.0.2.1
//! set rpki cache rpki1 tcp-ao key-chain RTR
//! ```
//!
//! A cache is known by its name. Each has one RTR session
//! ([`super::rtr::Session`]) and one bit of a VRP's sources, so that the
//! database holds the union of what the caches and the static
//! configuration say: a VRP two caches have stays in effect until the
//! second of them takes it back. The same bit marks the cache's ASPA
//! records, which a version 2 session brings.
//!
//! This is the part of the RPKI task that sits between the session and
//! the rest: it opens the connections the session asks for, hands it
//! the PDUs that come, and writes what an End of Data brings into the
//! database, in one step, before the subscribers are told.
//!
//! A cache has a session while there is a way to open a connection to it
//! as configured ([`Dial`]): an address, its VRF in the kernel, a key of
//! its key chain that can be used. Until then it waits ([`Waiting`]),
//! and it starts the moment the last of them is there. A cache with
//! `tcp-ao` is never spoken to without it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use rtr_packet::{Packet, RTR_PORT, Version};
use tokio::sync::mpsc::UnboundedSender;

use crate::bgp::auth::AoConfig;
use crate::bgp::auth::rollover::{AoKeys, can_follow};
use crate::config::{Args, ConfigOp};
use crate::policy::{self, KeyChainScope, PolicyRx, PolicyType};
use crate::rib::api::RibRx;

use super::aspa::AspaTable;
use super::conn::{ConnCmd, ConnEvent, Dial, VrfDevice};
use super::inst::{CHANGED_ALL_ABOVE, LastChange, Rpki, aspa_changed, changed};
use super::rtr::{Action, Holdings, OPEN_VERSION, Overrides, Session, State, Totals, Update};
use super::table::{MAX_CACHES, RpkiDb, Sources, Vrp, VrpTable};

const CACHE: &str = "/rpki/cache";

/// The name the policy task knows this one by.
pub(super) const PROTO: &str = "rpki";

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

fn value<T: Clone>(leaf: &Option<Leaf<T>>) -> Option<T> {
    leaf.as_ref().map(|leaf| leaf.value.clone())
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
    vrf: Option<Leaf<String>>,
    source: Option<Leaf<IpAddr>>,
    /// `tcp-ao` itself, which is there with or without its leaves.
    ao: bool,
    ao_key_chain: Option<Leaf<String>>,
    ao_tcp_options: Option<Leaf<bool>>,
    refresh: Option<Leaf<u32>>,
    retry: Option<Leaf<u32>>,
    expire: Option<Leaf<u32>>,
}

/// One cache as configured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheEntry {
    /// Without one there is nothing to connect to: the cache stays idle.
    pub address: Option<IpAddr>,
    pub port: Option<u16>,
    /// The VRF the cache is reached through, when not the global table.
    pub vrf: Option<String>,
    /// The local address of the connection, when not the kernel's choice.
    pub source: Option<IpAddr>,
    /// `tcp-ao`. Its key chain is empty when none is named.
    pub ao: Option<AoConfig>,
    pub overrides: Overrides,
}

impl CacheEntry {
    /// Where the cache listens, if it has an address: on the RTR port
    /// (323) unless one is configured.
    pub fn remote(&self) -> Option<SocketAddr> {
        self.address
            .map(|address| SocketAddr::new(address, self.port.unwrap_or(RTR_PORT)))
    }

    /// Which cache this is: where it listens, in which routing table.
    /// The same address in another VRF is another host.
    fn target(&self) -> (Option<SocketAddr>, Option<&str>) {
        (self.remote(), self.vrf.as_deref())
    }

    /// The key chain a session to the cache needs a key of.
    fn key_chain(&self) -> Option<&str> {
        self.ao
            .as_ref()
            .map(|ao| ao.key_chain.as_str())
            .filter(|name| !name.is_empty())
    }
}

/// What a cache is waiting for before it has a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Waiting {
    /// `address`.
    Address,
    /// A `source-address` of the family of `address`. The commit check
    /// refuses the pair; a startup configuration is only warned about.
    SourceFamily,
    /// The VRF: it is not in the kernel (yet).
    Vrf(String),
    /// `tcp-ao key-chain`.
    KeyChain,
    /// A key of the chain that TCP-AO can use: with an algorithm, a
    /// send-id, a recv-id and a key string. The chain may not be there
    /// at all.
    Key(String),
}

impl std::fmt::Display for Waiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Waiting::Address => write!(f, "no address"),
            Waiting::SourceFamily => {
                write!(f, "source-address is not of the family of address")
            }
            Waiting::Vrf(name) => write!(f, "vrf {name} not ready"),
            Waiting::KeyChain => write!(f, "tcp-ao has no key-chain"),
            Waiting::Key(name) => write!(f, "key-chain {name} has no usable key"),
        }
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
        if !set && !self.entries.contains_key(&name) {
            return Ok(());
        }
        if leaf == "/tcp-ao" {
            // The container, which a line of its own sets and deletes.
            // Deleting it sends a line for each leaf under it as well.
            self.entries.entry(name).or_default().ao = set;
            return Ok(());
        }
        let word = args
            .string()
            .with_context(|| format!("rpki cache {name}: missing value"))?;
        let entry = self.entries.entry(name.clone()).or_default();
        let what = format!("rpki cache {name} {} {word}", leaf.trim_start_matches('/'));
        match leaf {
            "/address" => edit(&mut entry.address, set, word),
            "/port" => edit(&mut entry.port, set, word),
            "/vrf" => edit(&mut entry.vrf, set, word),
            "/source-address" => edit(&mut entry.source, set, word),
            "/tcp-ao/key-chain" => edit(&mut entry.ao_key_chain, set, word),
            "/tcp-ao/include-tcp-options" => edit(&mut entry.ao_tcp_options, set, word),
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
                let key_chain = value(&leaves.ao_key_chain);
                // A leaf of `tcp-ao` stands for the container: its own
                // line may come after them.
                let ao = leaves.ao || key_chain.is_some() || leaves.ao_tcp_options.is_some();
                let entry = CacheEntry {
                    address: value(&leaves.address),
                    port: value(&leaves.port),
                    vrf: value(&leaves.vrf),
                    source: value(&leaves.source),
                    ao: ao.then(|| AoConfig {
                        key_chain: key_chain.unwrap_or_default(),
                        include_tcp_options: value(&leaves.ao_tcp_options).unwrap_or(true),
                    }),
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
    /// It has reported itself open.
    open: bool,
    tx: UnboundedSender<ConnCmd>,
}

/// One cache of the `rpki cache` list, as it runs.
pub struct Cache {
    pub name: String,
    /// The cache's bit of a VRP's sources.
    pub source: Sources,
    pub entry: CacheEntry,
    pub session: Session,
    /// What the session's connections are opened with. There is none
    /// while the cache waits, and the session is then idle.
    pub dial: Option<Dial>,
    /// What the cache waits for, when it has no session for the want of
    /// it.
    pub waiting: Option<Waiting>,
    /// Whether the session is to start over when it next starts: the
    /// cache it had been speaking to was another one, or `clear rpki
    /// cache` asked for it.
    anew: bool,
    conn: Option<Conn>,
    /// VRPs the database holds from this cache.
    pub v4: usize,
    pub v6: usize,
    /// ASPA records the database holds from this cache, and the
    /// provider ASes they name.
    pub aspas: usize,
    pub providers: usize,
    /// The session's state as last looked at, with what the cache was
    /// waiting for, and since when.
    pub state: State,
    seen_waiting: Option<Waiting>,
    pub since: Instant,
    /// The error last looked at, and the last one logged as a warning.
    seen_error: Option<(Instant, String)>,
    warned: Option<String>,
    seen_syncs: u64,
    /// The version of the session at its last End of Data.
    synced_version: Option<Version>,
}

impl Cache {
    fn new(name: String, source: Sources, entry: CacheEntry, now: Instant) -> Self {
        let session = Session::new(entry.overrides);
        Self {
            name,
            source,
            entry,
            state: session.state(),
            seen_waiting: None,
            session,
            dial: None,
            waiting: None,
            anew: false,
            conn: None,
            v4: 0,
            v6: 0,
            aspas: 0,
            providers: 0,
            since: now,
            seen_error: None,
            warned: None,
            seen_syncs: 0,
            synced_version: None,
        }
    }

    /// How much the database holds from this cache.
    fn totals(&self) -> Totals {
        Totals {
            vrps: self.v4 + self.v6,
            aspas: self.aspas,
            providers: self.providers,
        }
    }

    /// Have the open connection go over to the keys `keys`, when it was
    /// opened as `now` says but for the key, and can. Whether it does.
    fn follow(&self, now: &Dial, keys: Option<AoKeys>) -> bool {
        let (Some(was), Some(conn), Some(keys)) = (&self.dial, &self.conn, keys) else {
            return false;
        };
        let but_for_the_key = Dial {
            ao: was.ao.clone(),
            ..now.clone()
        };
        conn.open
            && *was == but_for_the_key
            && was.ao.as_ref().is_some_and(|ao| can_follow(ao, &keys.key))
            && conn.tx.send(ConnCmd::Keys(keys)).is_ok()
    }

    fn conn_is(&self, id: u64) -> bool {
        self.conn.as_ref().is_some_and(|conn| conn.id == id)
    }

    /// Where the session stands, as `show rpki` says it: with what the
    /// cache waits for, when it has no session.
    pub fn standing(&self) -> String {
        standing(self.state, self.waiting.as_ref())
    }
}

fn standing(state: State, waiting: Option<&Waiting>) -> String {
    match waiting {
        Some(waiting) => format!("{} ({waiting})", state.as_str()),
        None => state.as_str().to_string(),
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

/// What a change to the ASPA table came to.
#[derive(Default)]
pub(super) struct AspaApplied {
    /// The customer ASes whose providers in effect are no longer the
    /// same.
    pub customers: BTreeSet<u32>,
    /// By how much what the source holds grew: records, and the
    /// provider ASes in them.
    pub records: isize,
    pub providers: isize,
}

/// `source` no longer has a record for the customer ASes `remove`, and
/// has the records `set`, each in the place of the one it had for that
/// customer AS.
pub(super) fn apply_aspas(
    table: &mut AspaTable,
    source: Sources,
    set: &[(u32, Vec<u32>)],
    remove: &[u32],
) -> AspaApplied {
    let mut applied = AspaApplied::default();
    let none: &[u32] = &[];
    let removes = remove.iter().map(|customer| (*customer, none));
    let sets = set
        .iter()
        .map(|(customer, providers)| (*customer, providers.as_slice()));
    for (customer, providers) in removes.chain(sets) {
        let held = |table: &AspaTable| table.given(customer, source).map(<[u32]>::len);
        let before = held(table);
        // With no provider this takes the record away.
        if table.set(customer, source, providers) {
            applied.customers.insert(customer);
        }
        let after = held(table);
        applied.records += isize::from(after.is_some()) - isize::from(before.is_some());
        applied.providers += after.unwrap_or(0) as isize - before.unwrap_or(0) as isize;
    }
    applied
}

/// What the database holds from one cache, as its session asks.
struct Held<'a> {
    db: &'a RpkiDb,
    source: Sources,
    totals: Totals,
}

// One lookup under the read lock, taken for that lookup: an End of Data
// among the PDUs of one read writes the tables.
impl Holdings for Held<'_> {
    fn vrp(&self, vrp: &Vrp) -> bool {
        self.db.read().holds(vrp, self.source)
    }

    fn aspa(&self, customer: u32) -> Option<usize> {
        self.db
            .aspa()
            .given(customer, self.source)
            .map(<[u32]>::len)
    }

    fn totals(&self) -> Totals {
        self.totals
    }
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

    /// How a connection to the cache of `entry` is opened, or what there
    /// is to wait for before one can be.
    fn dial_of(&self, entry: &CacheEntry) -> Result<Dial, Waiting> {
        let remote = entry.remote().ok_or(Waiting::Address)?;
        if entry
            .source
            .is_some_and(|source| source.is_ipv4() != remote.is_ipv4())
        {
            return Err(Waiting::SourceFamily);
        }
        let vrf = match &entry.vrf {
            Some(name) => Some(
                self.vrfs
                    .get(name)
                    .cloned()
                    .ok_or_else(|| Waiting::Vrf(name.clone()))?,
            ),
            None => None,
        };
        let ao = match &entry.ao {
            Some(ao) if ao.key_chain.is_empty() => return Err(Waiting::KeyChain),
            Some(ao) => Some(
                ao.resolve(&self.key_chains, chrono::Utc::now())
                    .ok_or_else(|| Waiting::Key(ao.key_chain.clone()))?,
            ),
            None => None,
        };
        Ok(Dial {
            remote,
            vrf,
            source: entry.source,
            ao,
        })
    }

    /// Bring the session of `cache` to what its configuration, the VRFs
    /// and the key chains now make of it.
    ///
    /// With nothing to wait for it has a session. One that is to start
    /// anew asks for everything; one whose way to the same cache changed
    /// (the source address, the key, the VRF's device) opens a new
    /// connection and asks for what changed since the serial it holds. An
    /// open connection goes over to another key as it is, if the key has
    /// IDs of its own ([`crate::bgp::auth::rollover`]).
    /// A cache that waits has none, and what it sent stays in use until
    /// Expire.
    fn settle(&mut self, cache: &mut Cache, now: Instant) {
        let actions = match self.dial_of(&cache.entry) {
            Err(waiting) => {
                cache.waiting = Some(waiting);
                cache.dial = None;
                cache.session.stop()
            }
            Ok(dial) => {
                cache.waiting = None;
                let anew = std::mem::take(&mut cache.anew);
                let keys = cache
                    .entry
                    .ao
                    .as_ref()
                    .and_then(|ao| ao.keys(&self.key_chains, chrono::Utc::now()));
                let same = cache.dial.as_ref() == Some(&dial);
                let follows = !anew && cache.follow(&dial, keys);
                cache.dial = Some(dial);
                if anew {
                    cache.session.restart(now)
                } else if same || follows {
                    Vec::new()
                } else {
                    let mut actions = cache.session.stop();
                    actions.extend(cache.session.start(now));
                    actions
                }
            }
        };
        self.act(cache, actions, now);
    }

    /// [`Self::settle`] for each cache `of` picks by its configuration.
    fn settle_each(&mut self, now: Instant, of: impl Fn(&CacheEntry) -> bool) {
        let names: Vec<String> = self
            .caches
            .values()
            .filter(|cache| of(&cache.entry))
            .map(|cache| cache.name.clone())
            .collect();
        for name in names {
            self.with_cache(&name, now, |rpki, cache| rpki.settle(cache, now));
        }
    }

    /// One message of the RIB, at `now`. Of all it tells a subscriber,
    /// the VRFs are what this task is after: a cache in a VRF has its
    /// session while the VRF is in the kernel. A VRF that comes back as
    /// another device has the connections in it made again.
    pub fn rib_msg(&mut self, now: Instant, msg: RibRx) {
        let name = match msg {
            RibRx::VrfAdd {
                name,
                table_id,
                ifindex,
            } => {
                let device = VrfDevice {
                    name: name.clone(),
                    table_id,
                    ifindex,
                };
                if self.vrfs.get(&name) == Some(&device) {
                    return;
                }
                self.vrfs.insert(name.clone(), device);
                name
            }
            // The VRF is about to be deleted, and is still there. Its
            // caches are without it from now on, as after `VrfDel`,
            // which then finds nothing to do. Each connection in it
            // takes a hold on it along, to let go when its socket is
            // closed: the cache at the other end sees the connection
            // closed, which it could not once the device is gone.
            RibRx::VrfGoing { name, hold } => {
                if self.vrfs.remove(&name).is_none() {
                    return;
                }
                for cache in self.caches.values() {
                    if cache.entry.vrf.as_deref() == Some(name.as_str())
                        && let Some(conn) = &cache.conn
                    {
                        let _ = conn.tx.send(ConnCmd::Hold(hold.clone()));
                    }
                }
                name
            }
            RibRx::VrfDel { name } => {
                if self.vrfs.remove(&name).is_none() {
                    return;
                }
                name
            }
            _ => return,
        };
        self.settle_each(now, |entry| entry.vrf.as_deref() == Some(name.as_str()));
    }

    /// One message of the policy task, at `now`: a key chain a cache
    /// names was made, changed or deleted.
    pub fn policy_msg(&mut self, now: Instant, msg: PolicyRx) {
        let PolicyRx::KeyChain {
            name, key_chain, ..
        } = msg
        else {
            return;
        };
        // What is said of a chain no cache names any more is old news.
        if !self.key_chains_watched.contains(&name) {
            return;
        }
        match key_chain {
            Some(key_chain) => self.key_chains.insert(name.clone(), key_chain),
            None => self.key_chains.remove(&name),
        };
        self.settle_each(now, |entry| entry.key_chain() == Some(name.as_str()));
    }

    /// Have the policy task tell of the key chains `wanted`, and of no
    /// other. It answers a new one with the chain as it is, if it is
    /// there; a chain that is not asked for any more is forgotten here.
    fn watch_key_chains(&mut self, wanted: BTreeSet<String>) {
        let policy_type = PolicyType::KeyChain(KeyChainScope::RpkiCache);
        let send = |msg: policy::Message| {
            if let Some(tx) = &self.policy_tx {
                let _ = tx.send(msg);
            }
        };
        for name in self.key_chains_watched.difference(&wanted) {
            self.key_chains.remove(name);
            send(policy::Message::Unregister {
                proto: PROTO.to_string(),
                name: name.clone(),
                ident: 0,
                policy_type,
            });
        }
        for name in wanted.difference(&self.key_chains_watched) {
            send(policy::Message::Register {
                proto: PROTO.to_string(),
                name: name.clone(),
                ident: 0,
                policy_type,
            });
        }
        self.key_chains_watched = wanted;
    }

    /// Bring the caches to what the configuration now stands for.
    ///
    /// A cache that is gone takes its VRPs and its ASPA records with it,
    /// at once. One that is now another cache (its address, port or VRF changed) starts over,
    /// as `clear rpki cache` does: what was learned from the old one
    /// stays in use until the first End of Data from the new one, or
    /// until Expire.
    pub(super) fn commit_caches(&mut self, now: Instant) {
        if !std::mem::take(&mut self.caches_dirty) {
            return;
        }
        let wanted = self.cache_config.caches();
        self.watch_key_chains(
            wanted
                .values()
                .filter_map(|entry| entry.key_chain().map(str::to_string))
                .collect(),
        );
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
            self.install_cache(&mut cache, Update::nothing(), now);
            self.db.set_source(cache.source, false);
            // The connection closes as `cache` is dropped.
        }
        for (name, entry) in wanted {
            let mut cache = match self.caches.remove(&name) {
                Some(mut cache) => {
                    cache.anew |= cache.entry.target() != entry.target();
                    cache.session.set_overrides(entry.overrides);
                    cache.entry = entry;
                    cache
                }
                None => {
                    let Some(source) = self.free_source() else {
                        tracing::warn!(
                            "rpki cache {name}: not started, there are {MAX_CACHES} caches already"
                        );
                        continue;
                    };
                    // From here on `rpki` is in use, whether or not the
                    // cache has sent anything yet.
                    self.db.set_source(source, true);
                    Cache::new(name.clone(), source, entry, now)
                }
            };
            self.settle(&mut cache, now);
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
                cache.anew = true;
                rpki.settle(cache, now);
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
                if let Some(conn) = &mut cache.conn {
                    conn.open = true;
                }
                let actions = cache.session.connected(now);
                rpki.act(cache, actions, now);
            }
            ConnEvent::Pdus(pdus) => {
                let db = rpki.db.clone();
                for packet in &pdus {
                    // An earlier PDU of these ended the session.
                    if !cache.conn_is(id) {
                        break;
                    }
                    rpki.trace_packet(cache, "recv", packet);
                    let held = Held {
                        db: &db,
                        source: cache.source,
                        totals: cache.totals(),
                    };
                    let actions = cache.session.packet(now, packet, &held);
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
            ConnEvent::Undialed(why) => {
                cache.conn = None;
                let actions = cache.session.undialed(now, &why);
                rpki.act(cache, actions, now);
            }
        });
    }

    /// Carry out what a session asks for.
    fn act(&mut self, cache: &mut Cache, actions: Vec<Action>, now: Instant) {
        for action in actions {
            match action {
                Action::Connect => {
                    let Some(dial) = cache.dial.clone() else {
                        continue;
                    };
                    let id = self.next_conn;
                    self.next_conn += 1;
                    let tx = (self.connector)(id, dial, self.conn_tx.clone());
                    cache.conn = Some(Conn {
                        id,
                        open: false,
                        tx,
                    });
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
                Action::Flush => self.install_cache(cache, Update::nothing(), now),
            }
        }
    }

    /// Bring what the database holds from `cache` to `update`: its
    /// VRPs, then its ASPA records, each table in one step.
    fn install_cache(&mut self, cache: &mut Cache, update: Update, now: Instant) {
        let source = cache.source;
        match update {
            Update::Full { vrps, aspas } => {
                let (announce, withdraw) = {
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
                };
                let (set, remove) = {
                    let table = self.db.aspa();
                    let remove = table
                        .held_by(source)
                        .filter(|customer| !aspas.contains_key(customer))
                        .collect();
                    let set = aspas
                        .into_iter()
                        .filter(|(customer, providers)| {
                            table.given(*customer, source) != Some(providers.as_slice())
                        })
                        .collect();
                    (set, remove)
                };
                self.install_vrps(cache, announce, withdraw, now);
                self.install_aspas(cache, set, remove);
            }
            Update::Delta {
                announce,
                withdraw,
                aspa_announce,
                aspa_withdraw,
            } => {
                self.install_vrps(cache, announce, withdraw, now);
                self.install_aspas(cache, aspa_announce, aspa_withdraw);
            }
        }
    }

    /// `cache` no longer holds the ASPA records of the customer ASes
    /// `remove`, and holds the records `set`, in one step. The
    /// subscribers are told of the customer ASes whose providers in
    /// effect are no longer the same once the table holds the change.
    fn install_aspas(&mut self, cache: &mut Cache, set: Vec<(u32, Vec<u32>)>, remove: Vec<u32>) {
        if set.is_empty() && remove.is_empty() {
            return;
        }
        let applied = apply_aspas(&mut self.db.aspa_write(), cache.source, &set, &remove);
        cache.aspas = cache.aspas.saturating_add_signed(applied.records);
        cache.providers = cache.providers.saturating_add_signed(applied.providers);
        if self.tracing.table() {
            tracing::info!(
                "rpki cache {}: {} ASPA records announced, {} withdrawn; \
                 the providers of {} customer ASes changed",
                cache.name,
                set.len(),
                remove.len(),
                applied.customers.len()
            );
        }
        if let Some(msg) = aspa_changed(&applied.customers) {
            self.notify(msg);
        }
    }

    /// `cache` no longer holds `withdraw` and now holds `announce`, in
    /// one step: a route is validated against the VRPs of before or
    /// against those of after, never against a mix. The subscribers are
    /// told which prefixes' VRPs are no longer the same once the
    /// database holds the change.
    fn install_vrps(
        &mut self,
        cache: &mut Cache,
        announce: Vec<Vrp>,
        withdraw: Vec<Vrp>,
        now: Instant,
    ) {
        let source = cache.source;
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
                    "rpki cache {}: End of Data, session {} serial {}, {} VRPs, {} ASPA records",
                    cache.name,
                    held.session_id,
                    held.serial,
                    cache.v4 + cache.v6,
                    cache.aspas
                );
            }
            // "Routers and caches SHOULD log … version changes enacted
            // in accordance with this section" (8210bis §7): a cache
            // that turns out to speak a lower version than it is asked
            // in, once, and any version it speaks from then on that is
            // not the one before.
            let version = cache.session.version();
            if cache.synced_version != Some(version) {
                if version < OPEN_VERSION || cache.synced_version.is_some() {
                    match &stats.lowered {
                        Some(why) => {
                            tracing::info!(
                                "rpki cache {}: RTR version {version}: {why}",
                                cache.name
                            )
                        }
                        None => tracing::info!("rpki cache {}: RTR version {version}", cache.name),
                    }
                }
                cache.synced_version = Some(version);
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
        if state != cache.state || cache.waiting != cache.seen_waiting {
            if self.tracing.session() {
                tracing::info!(
                    "rpki cache {}: {} -> {}",
                    cache.name,
                    standing(cache.state, cache.seen_waiting.as_ref()),
                    standing(state, cache.waiting.as_ref())
                );
            }
            cache.state = state;
            cache.seen_waiting = cache.waiting.clone();
            cache.since = now;
        }
    }
}
