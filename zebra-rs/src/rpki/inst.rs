//! The RPKI task: owner of the `rpki` configuration and of the
//! validation database.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

use anyhow::Error;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::config::{
    Args, ConfigChannel, ConfigOp, ConfigRequest, DisplayRequest, ShowChannel, path_from_command,
};
use crate::policy::{self, KeyChain, PolicyRx};
use crate::rib::api::RibRx;
use crate::rib::client::RibClient;

use super::cache::apply_aspas;
use super::cache::{Cache, CacheConfig, PROTO};
use super::config::{AspaConfig, StaticConfig};
use super::conn::{self, ConnEvent, Connector, VrfDevice};
use super::table::{RpkiDb, SOURCE_STATIC, Vrp};
use super::tracing::Tracing;

pub type ShowCallback = fn(&Rpki, Args, bool) -> Result<String, Error>;

/// To the RPKI task, from a task that validates routes.
pub enum Message {
    /// Tell `who` of every change to the VRPs and to the ASPA records in
    /// effect from now on. The first things it is told are
    /// [`RpkiRx::ChangedAll`] and [`RpkiRx::AspaChangedAll`]: what it
    /// validated before it subscribed may be out of date.
    Subscribe {
        who: String,
        tx: UnboundedSender<RpkiRx>,
    },
}

/// From the RPKI task to its subscribers, always after the database
/// holds the change it tells of. A route validated just before the
/// write is validated again when its task reads the message, and one
/// validated just after already has the new answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpkiRx {
    /// VRPs of these prefixes came into effect or went out of it. Only a
    /// route to a prefix inside one of them can have changed state. No
    /// prefix of a list lies inside another of that list.
    Changed {
        v4: Arc<[Ipv4Net]>,
        v6: Arc<[Ipv6Net]>,
    },
    /// The state of any route may have changed.
    ChangedAll,
    /// The providers in effect of these customer ASes are no longer the
    /// same (aspa-verification §5.8). Only a route whose AS_PATH has
    /// one of them can have come out of the verification otherwise. In
    /// increasing order, each AS once.
    AspaChanged { customers: Arc<[u32]> },
    /// The outcome of the verification of any route may have changed:
    /// more customer ASes than are worth naming, or the verification
    /// came into use or went out of it.
    AspaChangedAll,
}

/// More changed prefixes than this in one step are told as
/// [`RpkiRx::ChangedAll`]: one walk of every route is then cheaper than
/// a range scan for each.
pub(super) const CHANGED_ALL_ABOVE: usize = 10_000;

/// What a task that validates routes holds of the RPKI task: the
/// database to read, and where to subscribe to its changes.
#[derive(Clone)]
pub struct Handle {
    pub db: Arc<RpkiDb>,
    pub tx: UnboundedSender<Message>,
}

/// `prefixes` without those that lie inside another of them.
fn outermost<P>(prefixes: BTreeSet<P>, contains: impl Fn(&P, &P) -> bool) -> Arc<[P]>
where
    P: Copy + Ord,
{
    // A prefix sorts before every prefix inside it (network address,
    // then length), so the last one kept is the only one to ask.
    let mut out: Vec<P> = Vec::with_capacity(prefixes.len());
    for prefix in prefixes {
        if out.last().is_none_or(|last| !contains(last, &prefix)) {
            out.push(prefix);
        }
    }
    out.into()
}

/// The message that tells of a change to the VRPs of `prefixes`, or
/// `None` when there are none.
pub(super) fn changed(prefixes: &BTreeSet<IpNet>) -> Option<RpkiRx> {
    if prefixes.is_empty() {
        return None;
    }
    if prefixes.len() > CHANGED_ALL_ABOVE {
        return Some(RpkiRx::ChangedAll);
    }
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    for prefix in prefixes {
        match prefix {
            IpNet::V4(p) => {
                v4.insert(*p);
            }
            IpNet::V6(p) => {
                v6.insert(*p);
            }
        }
    }
    Some(RpkiRx::Changed {
        v4: outermost(v4, |a: &Ipv4Net, b| a.contains(b)),
        v6: outermost(v6, |a: &Ipv6Net, b| a.contains(b)),
    })
}

/// The message that tells of a change to the providers in effect of
/// `customers`, or `None` when there are none.
pub(super) fn aspa_changed(customers: &BTreeSet<u32>) -> Option<RpkiRx> {
    if customers.is_empty() {
        return None;
    }
    // Every route of a verified neighbor is looked at either way: past
    // this many the list tells the reader of few routes it may skip.
    if customers.len() > CHANGED_ALL_ABOVE {
        return Some(RpkiRx::AspaChangedAll);
    }
    Some(RpkiRx::AspaChanged {
        customers: customers.iter().copied().collect(),
    })
}

/// The last time the VRPs in effect changed, and by how many.
pub struct LastChange {
    pub at: Instant,
    pub added: usize,
    pub removed: usize,
}

pub struct Rpki {
    pub cm: ConfigChannel,
    pub show: ShowChannel,
    pub(super) show_cb: HashMap<String, ShowCallback>,
    /// Where the tasks that validate routes subscribe.
    pub tx: UnboundedSender<Message>,
    rx: UnboundedReceiver<Message>,
    /// Who is told of a change, by name: `bgp`, and a VRF's instance.
    subscribers: BTreeMap<String, UnboundedSender<RpkiRx>>,
    /// The validation database. This task is its only writer.
    pub db: Arc<RpkiDb>,
    /// `rpki static` as configured.
    statics: StaticConfig,
    /// Whether a line of the commit in progress was one of `statics`.
    statics_dirty: bool,
    /// The VRPs the database holds from the static configuration.
    pub(super) static_vrps: BTreeSet<Vrp>,
    /// `rpki aspa` as configured.
    aspas: AspaConfig,
    /// Whether a line of the commit in progress was one of `aspas`.
    aspas_dirty: bool,
    pub(super) last_change: Option<LastChange>,
    /// `rpki cache` as configured.
    pub(super) cache_config: CacheConfig,
    /// Whether a line of the commit in progress was one of
    /// `cache_config`.
    pub(super) caches_dirty: bool,
    /// The caches as they run, by name.
    pub(super) caches: BTreeMap<String, Cache>,
    /// How a connection to a cache is opened.
    pub(super) connector: Connector,
    /// The number of the next connection.
    pub(super) next_conn: u64,
    /// Where every connection reports, and where this task reads them.
    pub(super) conn_tx: mpsc::Sender<(u64, ConnEvent)>,
    conn_rx: mpsc::Receiver<(u64, ConnEvent)>,
    /// The VRFs the kernel has, as the RIB tells of them: a cache in a
    /// VRF is reached through the VRF's device.
    pub(super) vrfs: BTreeMap<String, VrfDevice>,
    /// What the RIB tells this task. `None` in a task no RIB was given
    /// to.
    rib_rx: Option<UnboundedReceiver<RibRx>>,
    /// The key chains the caches name, those the policy task has told
    /// of, and the names it was asked to tell of.
    pub(super) key_chains: BTreeMap<String, KeyChain>,
    pub(super) key_chains_watched: BTreeSet<String>,
    /// Where the policy task is asked, and where it answers.
    pub(super) policy_tx: Option<UnboundedSender<policy::Message>>,
    policy_rx_tx: UnboundedSender<PolicyRx>,
    policy_rx: UnboundedReceiver<PolicyRx>,
    /// `rpki tracing`.
    pub(super) tracing: Tracing,
}

/// The time on the clock the timers of this task run by.
fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

/// Wait until `deadline`, or for ever when there is none.
async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => std::future::pending().await,
    }
}

/// The next message of `rx`, or none ever when there is no `rx`.
async fn next<T>(rx: &mut Option<UnboundedReceiver<T>>) -> Option<T> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

impl Rpki {
    /// The task of the daemon. `rib` is its handle on the RIB and
    /// `rib_rx` what the RIB tells it, of which it takes the VRFs;
    /// `policy_tx` is where it asks the policy task for the key chains
    /// its caches name.
    pub fn new(
        rib: RibClient,
        rib_rx: UnboundedReceiver<RibRx>,
        policy_tx: UnboundedSender<policy::Message>,
    ) -> Self {
        let mut rpki = Self::with_connector(conn::tcp(rib));
        rpki.rib_attach(rib_rx);
        rpki.policy_attach(policy_tx);
        rpki
    }

    /// Take what the RIB tells from `rib_rx` from now on.
    pub(super) fn rib_attach(&mut self, rib_rx: UnboundedReceiver<RibRx>) {
        self.rib_rx = Some(rib_rx);
    }

    /// For a test: a task with no RIB and no policy task behind it. It
    /// is told of a VRF or of a key chain by the test, and its
    /// connections are TCP in the global table.
    #[cfg(test)]
    pub fn for_test() -> Self {
        Self::with_connector(conn::tcp(conn::parked_rib()))
    }

    /// Ask `policy_tx` for key chains from now on: it is told where the
    /// answers go.
    pub(super) fn policy_attach(&mut self, policy_tx: UnboundedSender<policy::Message>) {
        let _ = policy_tx.send(policy::Message::Subscribe {
            proto: PROTO.to_string(),
            tx: self.policy_rx_tx.clone(),
        });
        self.policy_tx = Some(policy_tx);
    }

    /// A task that reaches its caches through `connector`, and is told
    /// of no VRF and of no key chain but by its own functions.
    pub(super) fn with_connector(connector: Connector) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let (conn_tx, conn_rx) = mpsc::channel(conn::EVENT_QUEUE);
        let (policy_rx_tx, policy_rx) = mpsc::unbounded_channel();
        let mut rpki = Self {
            cm: ConfigChannel::new(),
            show: ShowChannel::new(),
            show_cb: HashMap::new(),
            tx,
            rx,
            subscribers: BTreeMap::new(),
            db: Arc::new(RpkiDb::default()),
            statics: StaticConfig::default(),
            statics_dirty: false,
            static_vrps: BTreeSet::new(),
            aspas: AspaConfig::default(),
            aspas_dirty: false,
            last_change: None,
            cache_config: CacheConfig::default(),
            caches_dirty: false,
            caches: BTreeMap::new(),
            connector,
            next_conn: 1,
            conn_tx,
            conn_rx,
            vrfs: BTreeMap::new(),
            rib_rx: None,
            key_chains: BTreeMap::new(),
            key_chains_watched: BTreeSet::new(),
            policy_tx: None,
            policy_rx_tx,
            policy_rx,
            tracing: Tracing::default(),
        };
        rpki.show_build();
        rpki
    }

    /// The handle a task that validates routes is given.
    pub fn handle(&self) -> Handle {
        Handle {
            db: self.db.clone(),
            tx: self.tx.clone(),
        }
    }

    /// One message of a task that validates routes.
    pub fn process_msg(&mut self, msg: Message) {
        match msg {
            Message::Subscribe { who, tx } => {
                // Whatever it validated so far was against a table this
                // task may have changed since.
                let _ = tx.send(RpkiRx::ChangedAll);
                let _ = tx.send(RpkiRx::AspaChangedAll);
                self.subscribers.insert(who, tx);
            }
        }
    }

    /// Tell every subscriber of a change the database now holds. One
    /// whose task has ended is forgotten.
    pub(super) fn notify(&mut self, msg: RpkiRx) {
        self.subscribers
            .retain(|_, tx| tx.send(msg.clone()).is_ok());
    }

    /// One message of the configuration manager. The lines of a commit
    /// edit the configured entries; the database and the caches follow
    /// at the commit's end, in one step.
    pub fn process_cm_msg(&mut self, msg: ConfigRequest) {
        match msg.op {
            ConfigOp::Set | ConfigOp::Delete => {
                let (path, args) = path_from_command(&msg.paths);
                if StaticConfig::handles(&path) {
                    match self.statics.exec(&path, args, msg.op) {
                        Ok(()) => self.statics_dirty = true,
                        Err(e) => tracing::warn!("{e:#}"),
                    }
                } else if AspaConfig::handles(&path) {
                    self.aspa_line(&path, args, msg.op);
                } else if CacheConfig::handles(&path) {
                    self.cache_line(&path, args, msg.op);
                } else if Tracing::handles(&path)
                    && let Err(e) = self.tracing.exec(&path, msg.op)
                {
                    tracing::warn!("{e:#}");
                }
            }
            ConfigOp::CommitEnd => self.commit(now()),
            ConfigOp::Clear => {
                let (path, mut args) = path_from_command(&msg.paths);
                if path == "/clear/rpki/cache" {
                    self.clear_caches(args.string().as_deref(), now());
                }
            }
            _ => {}
        }
    }

    /// The end of a commit, at `now`: the static VRPs and ASPA records,
    /// then the caches.
    pub(super) fn commit(&mut self, now: Instant) {
        let verifying = self.db.aspa_active();
        self.commit_statics();
        self.commit_aspas();
        self.commit_caches(now);
        // The first cache or record of the configuration brings the
        // verification of AS_PATHs into use, the last to go takes it
        // out: every verified route has another outcome then, whatever
        // the table holds.
        if verifying != self.db.aspa_active() {
            self.notify(RpkiRx::AspaChangedAll);
        }
    }

    /// One line of `rpki aspa`. The table follows at the commit's end.
    pub(super) fn aspa_line(&mut self, path: &str, args: Args, op: ConfigOp) {
        match self.aspas.exec(path, args, op) {
            Ok(()) => self.aspas_dirty = true,
            Err(e) => tracing::warn!("{e:#}"),
        }
    }

    /// Bring the ASPA table to what `rpki aspa` now stands for, in one
    /// write: the configuration is one more source of records, beside
    /// the caches.
    fn commit_aspas(&mut self) {
        if !std::mem::take(&mut self.aspas_dirty) {
            return;
        }
        let (records, refused) = self.aspas.records();
        for line in refused {
            tracing::warn!("{line}; not installed");
        }
        // Before the table and the message, as for the VRPs.
        self.db.set_aspa_static(!records.is_empty());
        let (set, remove) = {
            let table = self.db.aspa();
            let remove: Vec<u32> = table
                .held_by(SOURCE_STATIC)
                .filter(|customer| !records.contains_key(customer))
                .collect();
            let set: Vec<(u32, Vec<u32>)> = records
                .into_iter()
                .filter(|(customer, providers)| {
                    table.given(*customer, SOURCE_STATIC) != Some(providers.as_slice())
                })
                .collect();
            (set, remove)
        };
        if set.is_empty() && remove.is_empty() {
            return;
        }
        let applied = apply_aspas(&mut self.db.aspa_write(), SOURCE_STATIC, &set, &remove);
        if self.tracing.table() {
            tracing::info!(
                "rpki aspa: {} records set, {} removed; \
                 the providers of {} customer ASes changed",
                set.len(),
                remove.len(),
                applied.customers.len()
            );
        }
        if let Some(msg) = aspa_changed(&applied.customers) {
            self.notify(msg);
        }
    }

    /// Bring the database to what the static configuration now stands
    /// for. A reader sees the VRPs of before the commit or those of
    /// after it, never a mix.
    fn commit_statics(&mut self) {
        if !std::mem::take(&mut self.statics_dirty) {
            return;
        }
        let (vrps, refused) = self.statics.vrps();
        for line in refused {
            tracing::warn!("{line}; not installed");
        }
        self.install_statics(vrps);
    }

    /// Make `vrps` the VRPs the database holds from the static
    /// configuration, in one write, and tell the subscribers which
    /// prefixes' VRPs are no longer the same.
    fn install_statics(&mut self, vrps: BTreeSet<Vrp>) {
        let (mut added, mut removed) = (0, 0);
        // The prefixes whose VRPs in effect are no longer the same.
        let mut prefixes = BTreeSet::new();
        {
            let mut table = self.db.write();
            for vrp in self.static_vrps.difference(&vrps) {
                if table.remove(vrp, SOURCE_STATIC) {
                    removed += 1;
                    prefixes.insert(vrp.prefix);
                }
            }
            for vrp in vrps.difference(&self.static_vrps) {
                if table.insert(*vrp, SOURCE_STATIC) {
                    added += 1;
                    prefixes.insert(vrp.prefix);
                }
            }
        }
        // Before the message: a route validated between the two is
        // validated again when its task reads the message.
        self.db.set_source(SOURCE_STATIC, !vrps.is_empty());
        self.static_vrps = vrps;
        if added + removed > 0 {
            self.last_change = Some(LastChange {
                at: Instant::now(),
                added,
                removed,
            });
        }
        if let Some(msg) = changed(&prefixes) {
            self.notify(msg);
        }
    }

    /// For the tests of the tasks that validate routes: make `vrps`
    /// (prefix, max-length, origin AS) the static VRPs, as a commit of
    /// `rpki static` does, after taking in what those tasks sent.
    #[cfg(test)]
    pub fn set_statics_for_test(&mut self, vrps: &[(&str, u8, u32)]) {
        self.pump_for_test();
        let vrps = vrps
            .iter()
            .map(|(prefix, max_len, asn)| Vrp {
                prefix: prefix.parse().unwrap(),
                max_len: *max_len,
                asn: *asn,
            })
            .collect();
        self.install_statics(vrps);
    }

    /// For the tests of the tasks that verify AS_PATHs: make `records`
    /// (customer AS, its provider ASes) the configured ASPA records, as
    /// a commit of `rpki aspa` does, after taking in what those tasks
    /// sent. `[0]` is the record of a customer AS without a provider.
    #[cfg(test)]
    pub fn set_aspas_for_test(&mut self, records: &[(u32, &[u32])]) {
        self.pump_for_test();
        self.aspas = AspaConfig::default();
        for (customer, providers) in records {
            for provider in *providers {
                let words = [customer.to_string(), provider.to_string()];
                self.aspas
                    .exec(
                        "/rpki/aspa/customer/provider",
                        Args(words.into()),
                        ConfigOp::Set,
                    )
                    .unwrap();
            }
        }
        self.aspas_dirty = true;
        self.commit(Instant::now());
    }

    /// Take in every message the tasks that validate routes have sent.
    #[cfg(test)]
    pub fn pump_for_test(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            self.process_msg(msg);
        }
    }

    /// The paths `show rpki …` is answered under, sorted.
    #[cfg(test)]
    pub fn show_paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = self.show_cb.keys().cloned().collect();
        paths.sort_unstable();
        paths
    }

    async fn process_show_msg(&self, msg: DisplayRequest) {
        let (path, args) = path_from_command(&msg.paths);
        if let Some(f) = self.show_cb.get(&path) {
            let output = match f(self, args, msg.json) {
                Ok(result) => result,
                Err(e) => format!("{e}"),
            };
            let _ = msg.resp.send(output).await;
        }
    }

    pub async fn event_loop(&mut self) {
        loop {
            let deadline = self.deadline();
            tokio::select! {
                Some(msg) = self.cm.rx.recv() => {
                    self.process_cm_msg(msg);
                }
                Some(msg) = self.show.rx.recv() => {
                    self.process_show_msg(msg).await;
                }
                Some(msg) = self.rx.recv() => {
                    self.process_msg(msg);
                }
                Some((id, event)) = self.conn_rx.recv() => {
                    self.conn_event(now(), id, event);
                }
                Some(msg) = next(&mut self.rib_rx) => {
                    self.rib_msg(now(), msg);
                }
                Some(msg) = self.policy_rx.recv() => {
                    self.policy_msg(now(), msg);
                }
                () = until(deadline) => {
                    self.tick(now());
                }
            }
        }
    }
}

pub fn serve(mut rpki: Rpki) {
    tokio::spawn(async move {
        rpki.event_loop().await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CommandPath;
    use crate::rpki::table::RpkiState;
    use bgp_packet::OriginAs;

    /// The task as the daemon makes it listens to the RIB it is given,
    /// and has told the policy task where its answers go.
    #[tokio::test]
    async fn the_daemon_s_task_is_wired_to_the_rib_and_the_policy_task() {
        let (rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (policy_tx, mut policy_rx) = mpsc::unbounded_channel();
        let mut rpki = Rpki::new(conn::parked_rib(), rib_rx, policy_tx);
        let answers = match policy_rx.try_recv() {
            Ok(policy::Message::Subscribe { proto, tx }) => {
                assert_eq!(proto, "rpki");
                tx
            }
            _ => panic!("not subscribed"),
        };
        assert!(policy_rx.try_recv().is_err());

        // What the RIB says comes out of the task's end of it.
        rib_tx.send(RibRx::EoR).unwrap();
        assert!(matches!(next(&mut rpki.rib_rx).await, Some(RibRx::EoR)));
        // And what the policy task answers, out of the task's.
        let said = PolicyRx::KeyChain {
            name: "RTR".to_string(),
            ident: 0,
            policy_type: policy::PolicyType::KeyChain(policy::KeyChainScope::RpkiCache),
            key_chain: None,
        };
        answers.send(said).unwrap();
        assert!(matches!(
            rpki.policy_rx.recv().await,
            Some(PolicyRx::KeyChain { name, .. }) if name == "RTR"
        ));
        // A key chain is asked for where the daemon's policy task is.
        rpki.cache_line(
            "/rpki/cache/tcp-ao/key-chain",
            Args(["c1".to_string(), "RTR".to_string()].into()),
            ConfigOp::Set,
        );
        rpki.commit(Instant::now());
        assert!(matches!(
            policy_rx.try_recv(),
            Ok(policy::Message::Register { name, .. }) if name == "RTR"
        ));
    }

    // `YangMatch` values of the vty protocol, as `path_from_command`
    // reads them: a node name, and the value of a key or a leaf.
    const DIR: i32 = 0;
    const KEY: i32 = 2;
    const KEY_MATCHED: i32 = 3;
    const LEAF: i32 = 4;
    const LEAF_MATCHED: i32 = 5;

    fn cp(name: &str, ymatch: i32) -> CommandPath {
        CommandPath {
            name: name.to_string(),
            ymatch,
            ..Default::default()
        }
    }

    /// `rpki static <prefix> [origin-as <as> [max-length <n>]]` as the
    /// manager parses the line.
    fn line(prefix: &str, origin: Option<&str>, max_len: Option<&str>) -> Vec<CommandPath> {
        let mut paths = vec![cp("rpki", DIR), cp("static", KEY), cp(prefix, KEY_MATCHED)];
        if let Some(asn) = origin {
            paths.push(cp("origin-as", KEY));
            paths.push(cp(asn, KEY_MATCHED));
        }
        if let Some(len) = max_len {
            paths.push(cp("max-length", LEAF));
            paths.push(cp(len, LEAF_MATCHED));
        }
        paths
    }

    fn send(rpki: &mut Rpki, paths: Vec<CommandPath>, op: ConfigOp) {
        rpki.process_cm_msg(ConfigRequest::new(paths, op));
    }

    fn commit_end(rpki: &mut Rpki) {
        send(rpki, Vec::new(), ConfigOp::CommitEnd);
    }

    fn state(rpki: &Rpki, prefix: &str, origin: u32) -> RpkiState {
        rpki.db
            .read()
            .validate(prefix.parse().unwrap(), OriginAs::As(origin))
    }

    fn change(rpki: &Rpki) -> Option<(usize, usize)> {
        rpki.last_change.as_ref().map(|c| (c.added, c.removed))
    }

    /// The paths above are what `path_from_command` turns into the
    /// callback paths and arguments the static configuration takes.
    #[test]
    fn a_config_line_reaches_the_static_configuration() {
        let (path, args) = path_from_command(&line("192.0.2.0/24", Some("65001"), Some("28")));
        assert_eq!(path, "/rpki/static/origin-as/max-length");
        assert_eq!(
            args.0.iter().collect::<Vec<_>>(),
            ["192.0.2.0/24", "65001", "28"]
        );
    }

    /// Nothing of a commit is in the database before its end, and all
    /// of it is there after.
    #[test]
    fn the_database_follows_at_the_end_of_the_commit() {
        let mut rpki = Rpki::for_test();
        send(&mut rpki, line("192.0.2.0/24", None, None), ConfigOp::Set);
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), None),
            ConfigOp::Set,
        );
        send(
            &mut rpki,
            line("2001:db8::/32", Some("65002"), Some("48")),
            ConfigOp::Set,
        );
        assert_eq!(state(&rpki, "192.0.2.0/24", 65001), RpkiState::NotFound);
        assert_eq!(change(&rpki), None);

        commit_end(&mut rpki);
        assert_eq!(state(&rpki, "192.0.2.0/24", 65001), RpkiState::Valid);
        assert_eq!(state(&rpki, "192.0.2.0/24", 65002), RpkiState::Invalid);
        assert_eq!(state(&rpki, "2001:db8:1::/48", 65002), RpkiState::Valid);
        assert_eq!(state(&rpki, "198.51.100.0/24", 65001), RpkiState::NotFound);
        assert_eq!(change(&rpki), Some((2, 0)));
        assert_eq!((rpki.db.read().v4_len(), rpki.db.read().v6_len()), (1, 1));
    }

    /// A commit that changes one entry removes the old VRP and adds the
    /// new one; a commit that changes nothing of `rpki static` leaves
    /// the record of the last change alone.
    #[test]
    fn a_later_commit_changes_only_what_differs() {
        let mut rpki = Rpki::for_test();
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), None),
            ConfigOp::Set,
        );
        send(
            &mut rpki,
            line("198.51.100.0/24", Some("65003"), None),
            ConfigOp::Set,
        );
        commit_end(&mut rpki);
        assert_eq!(change(&rpki), Some((2, 0)));

        // max-length 24 (the default) becomes 28: one VRP for another.
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), Some("28")),
            ConfigOp::Set,
        );
        commit_end(&mut rpki);
        assert_eq!(change(&rpki), Some((1, 1)));
        assert_eq!(state(&rpki, "192.0.2.0/28", 65001), RpkiState::Valid);
        assert_eq!(state(&rpki, "198.51.100.0/24", 65003), RpkiState::Valid);
        assert_eq!(rpki.db.read().v4_len(), 2);

        // A commit of something else, and one that says the same again.
        let at = rpki.last_change.as_ref().unwrap().at;
        commit_end(&mut rpki);
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), Some("28")),
            ConfigOp::Set,
        );
        send(
            &mut rpki,
            vec![
                cp("system", DIR),
                cp("hostname", LEAF),
                cp("r1", LEAF_MATCHED),
            ],
            ConfigOp::Set,
        );
        commit_end(&mut rpki);
        assert_eq!(rpki.last_change.as_ref().unwrap().at, at);
        assert_eq!(change(&rpki), Some((1, 1)));

        // Deleting the prefix takes its VRP out; the other one stays.
        send(
            &mut rpki,
            line("192.0.2.0/24", None, None),
            ConfigOp::Delete,
        );
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), None),
            ConfigOp::Delete,
        );
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), Some("28")),
            ConfigOp::Delete,
        );
        assert_eq!(state(&rpki, "192.0.2.0/28", 65001), RpkiState::Valid);
        commit_end(&mut rpki);
        assert_eq!(state(&rpki, "192.0.2.0/28", 65001), RpkiState::NotFound);
        assert_eq!(state(&rpki, "198.51.100.0/24", 65003), RpkiState::Valid);
        assert_eq!(change(&rpki), Some((0, 1)));
        assert_eq!(rpki.db.read().v4_len(), 1);
        assert_eq!(rpki.static_vrps.len(), 1);
    }

    /// An entry whose max-length is outside the prefix's range is not
    /// installed, and the rest of the commit is.
    #[test]
    fn an_entry_that_stands_for_no_vrp_is_left_out() {
        let mut rpki = Rpki::for_test();
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), Some("16")),
            ConfigOp::Set,
        );
        send(
            &mut rpki,
            line("198.51.100.0/24", Some("65003"), None),
            ConfigOp::Set,
        );
        commit_end(&mut rpki);
        assert_eq!(state(&rpki, "192.0.2.0/24", 65001), RpkiState::NotFound);
        assert_eq!(state(&rpki, "198.51.100.0/24", 65003), RpkiState::Valid);
        assert_eq!(change(&rpki), Some((1, 0)));
    }

    /// Lines of other subsystems, and a malformed one of this one, are
    /// passed over.
    #[test]
    fn other_lines_are_not_this_tasks() {
        let mut rpki = Rpki::for_test();
        send(
            &mut rpki,
            vec![cp("router", DIR), cp("static", DIR)],
            ConfigOp::Set,
        );
        send(&mut rpki, vec![cp("rpki", DIR)], ConfigOp::Set);
        send(
            &mut rpki,
            vec![cp("rpki", DIR), cp("static", KEY)],
            ConfigOp::Set,
        );
        send(&mut rpki, Vec::new(), ConfigOp::CommitStart);
        commit_end(&mut rpki);
        assert_eq!(change(&rpki), None);
        assert_eq!(rpki.db.read().v4_len(), 0);
    }

    /// A subscriber on its channel, as BGP attaches itself.
    fn subscribe(rpki: &mut Rpki, who: &str) -> tokio::sync::mpsc::UnboundedReceiver<RpkiRx> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        rpki.tx
            .send(Message::Subscribe {
                who: who.to_string(),
                tx,
            })
            .unwrap();
        rpki.pump_for_test();
        rx
    }

    fn told(rx: &mut tokio::sync::mpsc::UnboundedReceiver<RpkiRx>) -> Vec<RpkiRx> {
        let mut out = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            out.push(msg);
        }
        out
    }

    fn changed_msg(v4: &[&str], v6: &[&str]) -> RpkiRx {
        RpkiRx::Changed {
            v4: v4.iter().map(|p| p.parse().unwrap()).collect(),
            v6: v6.iter().map(|p| p.parse().unwrap()).collect(),
        }
    }

    /// Whatever a new subscriber validated before, it validated against
    /// a table that may have changed since: it is told to look at
    /// everything, once.
    #[test]
    fn a_subscriber_is_first_told_that_anything_may_have_changed() {
        let mut rpki = Rpki::for_test();
        let mut rx = subscribe(&mut rpki, "bgp");
        assert_eq!(told(&mut rx), [RpkiRx::ChangedAll, RpkiRx::AspaChangedAll]);
        commit_end(&mut rpki);
        assert_eq!(told(&mut rx), []);
    }

    /// A commit tells of the prefixes whose VRPs changed: each once,
    /// however many of its VRPs did, and none that lies inside another
    /// one of the list. The database holds the change by then.
    #[test]
    fn a_commit_tells_the_subscribers_which_prefixes_changed() {
        let mut rpki = Rpki::for_test();
        let mut rx = subscribe(&mut rpki, "bgp");
        let mut other = subscribe(&mut rpki, "bgp-vrf:red");
        told(&mut rx);
        told(&mut other);

        for (prefix, asn) in [
            ("192.0.2.0/24", "65001"),
            ("192.0.2.0/24", "65002"),
            ("192.0.2.128/25", "65001"),
            ("198.51.100.0/24", "65001"),
            ("2001:db8::/32", "65001"),
            ("2001:db8:1::/48", "65001"),
        ] {
            send(&mut rpki, line(prefix, Some(asn), None), ConfigOp::Set);
        }
        assert_eq!(told(&mut rx), [], "nothing before the commit ends");
        commit_end(&mut rpki);
        assert_eq!(state(&rpki, "192.0.2.0/24", 65002), RpkiState::Valid);
        let want = changed_msg(&["192.0.2.0/24", "198.51.100.0/24"], &["2001:db8::/32"]);
        assert_eq!(told(&mut rx), std::slice::from_ref(&want));
        assert_eq!(told(&mut other), [want]);

        // A commit that leaves the VRPs as they are tells nothing.
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), None),
            ConfigOp::Set,
        );
        commit_end(&mut rpki);
        assert_eq!(told(&mut rx), []);

        // One VRP of a prefix goes, the other stays: the prefix changed.
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65002"), None),
            ConfigOp::Delete,
        );
        // And a prefix inside one that did not change is told by itself.
        send(
            &mut rpki,
            line("2001:db8:1::/48", Some("65001"), None),
            ConfigOp::Delete,
        );
        commit_end(&mut rpki);
        assert_eq!(state(&rpki, "192.0.2.0/24", 65002), RpkiState::Invalid);
        assert_eq!(
            told(&mut rx),
            [changed_msg(&["192.0.2.0/24"], &["2001:db8:1::/48"])]
        );
    }

    /// The database says it is in use while something feeds it, and the
    /// subscribers read that before they read of the change: a route is
    /// not-found, without a lookup, until the first VRP is configured
    /// and again after the last one goes.
    #[test]
    fn the_database_is_in_use_while_a_static_vrp_is_configured() {
        let mut rpki = Rpki::for_test();
        let mut rx = subscribe(&mut rpki, "bgp");
        told(&mut rx);
        let origin = OriginAs::As(65009);
        let prefix: IpNet = "192.0.2.0/24".parse().unwrap();
        assert!(!rpki.db.active());

        // An entry that stands for no VRP does not put it in use.
        send(&mut rpki, line("192.0.2.0/24", None, None), ConfigOp::Set);
        commit_end(&mut rpki);
        assert!(!rpki.db.active());
        assert_eq!(told(&mut rx), []);

        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), None),
            ConfigOp::Set,
        );
        commit_end(&mut rpki);
        assert!(rpki.db.active());
        assert_eq!(rpki.db.validate(prefix, origin), RpkiState::Invalid);
        assert_eq!(told(&mut rx), [changed_msg(&["192.0.2.0/24"], &[])]);

        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), None),
            ConfigOp::Delete,
        );
        commit_end(&mut rpki);
        assert!(!rpki.db.active());
        assert_eq!(rpki.db.validate(prefix, origin), RpkiState::NotFound);
        assert_eq!(told(&mut rx), [changed_msg(&["192.0.2.0/24"], &[])]);
    }

    /// A subscriber whose task has ended is dropped at the next change;
    /// one that subscribes again under its name takes its own place.
    #[test]
    fn a_subscriber_that_is_gone_is_forgotten() {
        let mut rpki = Rpki::for_test();
        let gone = subscribe(&mut rpki, "bgp");
        let mut stays = subscribe(&mut rpki, "bgp-vrf:red");
        assert_eq!(rpki.subscribers.len(), 2);
        drop(gone);
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), None),
            ConfigOp::Set,
        );
        commit_end(&mut rpki);
        assert_eq!(rpki.subscribers.keys().collect::<Vec<_>>(), ["bgp-vrf:red"]);
        assert_eq!(
            told(&mut stays),
            [
                RpkiRx::ChangedAll,
                RpkiRx::AspaChangedAll,
                changed_msg(&["192.0.2.0/24"], &[])
            ]
        );

        let mut again = subscribe(&mut rpki, "bgp-vrf:red");
        assert_eq!(rpki.subscribers.len(), 1);
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), None),
            ConfigOp::Delete,
        );
        commit_end(&mut rpki);
        assert_eq!(told(&mut stays), [], "its channel was replaced");
        assert_eq!(
            told(&mut again),
            [
                RpkiRx::ChangedAll,
                RpkiRx::AspaChangedAll,
                changed_msg(&["192.0.2.0/24"], &[])
            ]
        );
    }

    /// No prefixes, no message; more than a subscriber should be handed
    /// one by one, and it is told to look at everything.
    #[test]
    fn a_change_too_large_to_list_is_everything() {
        assert_eq!(changed(&BTreeSet::new()), None);
        let hosts = |n: u32| -> BTreeSet<IpNet> {
            (0..n)
                .map(|i| {
                    IpNet::V4(Ipv4Net::new(std::net::Ipv4Addr::from(0x0a00_0000 + i), 32).unwrap())
                })
                .collect()
        };
        let at = CHANGED_ALL_ABOVE as u32;
        let Some(RpkiRx::Changed { v4, v6 }) = changed(&hosts(at)) else {
            panic!("the limit itself is still a list");
        };
        assert_eq!((v4.len(), v6.len()), (CHANGED_ALL_ABOVE, 0));
        assert_eq!(changed(&hosts(at + 1)), Some(RpkiRx::ChangedAll));
    }

    /// The customer ASes whose providers changed are named in order, up
    /// to the same number; above it every route is to be looked at.
    #[test]
    fn more_customer_ases_than_are_worth_naming_are_everything() {
        assert_eq!(aspa_changed(&BTreeSet::new()), None);
        assert_eq!(
            aspa_changed(&[64499, 64496].into()),
            Some(RpkiRx::AspaChanged {
                customers: [64496, 64499].into()
            })
        );
        let ases = |n: u32| -> BTreeSet<u32> { (1..=n).collect() };
        let Some(RpkiRx::AspaChanged { customers }) = aspa_changed(&ases(10_000)) else {
            panic!("the limit itself is still a list");
        };
        assert_eq!(customers.len(), 10_000);
        assert_eq!(customers[0], 1);
        assert_eq!(customers[9_999], 10_000);
        assert_eq!(aspa_changed(&ases(10_001)), Some(RpkiRx::AspaChangedAll));
    }

    /// Of the prefixes of a change only those inside no other one are
    /// listed, each family by itself and in order.
    #[test]
    fn a_prefix_inside_another_one_of_the_change_is_left_out() {
        let prefixes: BTreeSet<IpNet> = [
            "10.0.0.0/8",
            "10.1.0.0/16",
            "10.1.2.0/24",
            "10.255.255.255/32",
            "11.0.0.0/8",
            "192.0.2.0/25",
            "192.0.2.128/25",
            "2001:db8::/32",
            "2001:db8:ffff::/48",
            "2001:db9::/32",
        ]
        .iter()
        .map(|p| p.parse().unwrap())
        .collect();
        assert_eq!(
            changed(&prefixes),
            Some(changed_msg(
                &["10.0.0.0/8", "11.0.0.0/8", "192.0.2.0/25", "192.0.2.128/25"],
                &["2001:db8::/32", "2001:db9::/32"]
            ))
        );
    }
}
