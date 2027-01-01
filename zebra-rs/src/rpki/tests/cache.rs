//! The caches of the RPKI task against scripted connections: what a
//! commit, a connection's events and the clock do to the database, to
//! the subscribers and to `show rpki`.
//!
//! No socket is opened. The task is given a connector that notes each
//! connection it is asked for ([`recorder`]); a test plays the cache by
//! handing the task that connection's events, and reads what the task
//! sent to it.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bgp_packet::OriginAs;
use ipnet::IpNet;
use rtr_packet::{EndOfData, Ipv4Prefix, Ipv6Prefix, Packet, Pdu, Timers, Version};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::mpsc::{self, UnboundedReceiver};

use crate::bgp::auth::{AoConfig, ResolvedAoKey};
use crate::config::{Args, ConfigOp};
use crate::policy::{self, CryptoAlgorithm, Key, KeyChain, KeyChainScope, PolicyRx, PolicyType};
use crate::rib::api::{RibRx, VrfReleased, vrf_hold};

use super::cache::{CacheConfig, CacheEntry};
use super::conn::{self, ConnCmd, ConnEvent, Connector, Events, VrfDevice};
use super::inst::{Message, Rpki, RpkiRx};
use super::rtr::{Overrides, State};
use super::show;
use super::table::{RpkiState, SOURCE_STATIC, Vrp};

const NONE: [&str; 0] = [];

/// The intervals the scripted cache sends.
const T: Timers = Timers {
    refresh: 300,
    retry: 60,
    expire: 900,
};

/// A connection the task asked for.
pub(crate) struct Dial {
    pub id: u64,
    pub remote: SocketAddr,
    /// All it was to be opened with, `remote` among it.
    pub how: conn::Dial,
    /// Where the connection reports, for a test that runs the task's
    /// event loop.
    pub events: Events,
    /// What the task sends to it.
    pub rx: UnboundedReceiver<ConnCmd>,
}

pub(crate) type Dials = Arc<Mutex<Vec<Dial>>>;

/// A connector that opens nothing and notes what it was asked for.
pub(crate) fn recorder() -> (Connector, Dials) {
    let dials = Dials::default();
    let noted = dials.clone();
    let connector: Connector = Box::new(move |id, how, events| {
        let (tx, rx) = mpsc::unbounded_channel();
        noted.lock().unwrap().push(Dial {
            id,
            remote: how.remote,
            how,
            events,
            rx,
        });
        tx
    });
    (connector, dials)
}

/// An RPKI task that opens no socket, and the connections it asks for.
pub(crate) fn rpki() -> (Rpki, Dials) {
    let (connector, dials) = recorder();
    (Rpki::with_connector(connector), dials)
}

fn vrp(prefix: &str, max_len: u8, asn: u32) -> Vrp {
    Vrp::new(prefix.parse().unwrap(), max_len, asn).unwrap()
}

fn a() -> Vrp {
    vrp("192.0.2.0/24", 24, 65001)
}

fn b() -> Vrp {
    vrp("198.51.100.0/24", 26, 65002)
}

fn c() -> Vrp {
    vrp("2001:db8::/32", 48, 65003)
}

const A: &str = "192.0.2.0/24 24 65001";
const B: &str = "198.51.100.0/24 26 65002";
const C: &str = "2001:db8::/32 48 65003";

fn response(session_id: u16) -> Pdu {
    Pdu::CacheResponse { session_id }
}

fn notify(session_id: u16, serial: u32) -> Pdu {
    Pdu::SerialNotify { session_id, serial }
}

fn prefix(announce: bool, v: Vrp) -> Pdu {
    match v.prefix {
        IpNet::V4(net) => Pdu::Ipv4Prefix(Ipv4Prefix {
            announce,
            addr: net.addr(),
            prefix_len: net.prefix_len(),
            max_len: v.max_len,
            asn: v.asn,
        }),
        IpNet::V6(net) => Pdu::Ipv6Prefix(Ipv6Prefix {
            announce,
            addr: net.addr(),
            prefix_len: net.prefix_len(),
            max_len: v.max_len,
            asn: v.asn,
        }),
    }
}

fn announce(v: Vrp) -> Pdu {
    prefix(true, v)
}

fn withdraw(v: Vrp) -> Pdu {
    prefix(false, v)
}

/// End of Data with the intervals [`T`].
fn end(session_id: u16, serial: u32) -> Pdu {
    Pdu::EndOfData(EndOfData {
        session_id,
        serial,
        timers: Some(T),
    })
}

/// What the task sent to `dial` since the last call, and `closed` once
/// it has closed the connection.
fn sent(dial: &mut Dial) -> Vec<String> {
    let mut out = Vec::new();
    loop {
        match dial.rx.try_recv() {
            Ok(ConnCmd::Send(packet)) => out.push(format!("send {packet}")),
            Ok(ConnCmd::Close(packet)) => out.push(format!("close {packet}")),
            // The hold is the connection's from here, and is dropped
            // with this: what the task itself kept is still held.
            Ok(ConnCmd::Hold(_)) => out.push("hold".to_string()),
            Ok(ConnCmd::Keys(keys)) => {
                out.push(format!("key {} of {}", keys.key.send_id, keys.accept.len()))
            }
            Err(TryRecvError::Empty) => return out,
            Err(TryRecvError::Disconnected) => {
                out.push("closed".to_string());
                return out;
            }
        }
    }
}

fn changed(v4: &[&str], v6: &[&str]) -> RpkiRx {
    RpkiRx::Changed {
        v4: v4.iter().map(|p| p.parse().unwrap()).collect(),
        v6: v6.iter().map(|p| p.parse().unwrap()).collect(),
    }
}

/// A key chain of one key, `key_id`, that TCP-AO can use: HMAC-SHA-1,
/// send-id 5, recv-id 6.
fn chain(key_id: u64, secret: &str) -> KeyChain {
    let key = Key {
        algo: Some(CryptoAlgorithm::HmacSha1),
        key_material: secret.as_bytes().to_vec(),
        send_id: Some(5),
        recv_id: Some(6),
        ..Key::default()
    };
    KeyChain {
        keys: [(key_id, key)].into(),
        ..KeyChain::default()
    }
}

/// The key of [`chain`] as a connection is opened under it.
fn key(secret: &str) -> ResolvedAoKey {
    ResolvedAoKey {
        alg_name: "hmac(sha1)",
        key_material: secret.as_bytes().to_vec(),
        send_id: 5,
        recv_id: 6,
        include_tcp_options: true,
    }
}

fn device(name: &str, table_id: u32, ifindex: u32) -> VrfDevice {
    VrfDevice {
        name: name.to_string(),
        table_id,
        ifindex,
    }
}

/// The task, the clock it is told the time by, its connections, a
/// subscriber, and what it asks the policy task.
struct Lab {
    rpki: Rpki,
    dials: Dials,
    t0: Instant,
    told: UnboundedReceiver<RpkiRx>,
    /// What the subscriber was told and no test has read yet: of the
    /// VRPs, and of the ASPA records.
    told_vrps: Vec<RpkiRx>,
    told_aspas: Vec<RpkiRx>,
    policy: UnboundedReceiver<policy::Message>,
}

impl Lab {
    fn new() -> Self {
        let (mut rpki, dials) = rpki();
        let (tx, mut told) = mpsc::unbounded_channel();
        rpki.process_msg(Message::Subscribe {
            who: "bgp".to_string(),
            tx,
        });
        assert_eq!(told.try_recv(), Ok(RpkiRx::ChangedAll));
        assert_eq!(told.try_recv(), Ok(RpkiRx::AspaChangedAll));
        let (policy_tx, mut policy) = mpsc::unbounded_channel();
        rpki.policy_attach(policy_tx);
        // Where its answers are to go, before anything is asked.
        match policy.try_recv() {
            Ok(policy::Message::Subscribe { proto, .. }) => assert_eq!(proto, "rpki"),
            _ => panic!("not subscribed to the policy task"),
        }
        Self {
            rpki,
            dials,
            t0: Instant::now(),
            told,
            told_vrps: Vec::new(),
            told_aspas: Vec::new(),
            policy,
        }
    }

    /// The key chains the task asked the policy task to tell of, and
    /// those it asked it to tell of no more, since the last call.
    fn asked(&mut self) -> Vec<String> {
        let scope = PolicyType::KeyChain(KeyChainScope::RpkiCache);
        let mut out = Vec::new();
        while let Ok(msg) = self.policy.try_recv() {
            let (what, proto, name, policy_type) = match msg {
                policy::Message::Register {
                    proto,
                    name,
                    policy_type,
                    ..
                } => ("register", proto, name, policy_type),
                policy::Message::Unregister {
                    proto,
                    name,
                    policy_type,
                    ..
                } => ("unregister", proto, name, policy_type),
                _ => panic!("neither a register nor an unregister"),
            };
            assert_eq!((proto.as_str(), policy_type), ("rpki", scope));
            out.push(format!("{what} {name}"));
        }
        out
    }

    /// The RIB tells of a VRF in the kernel.
    fn vrf_add(&mut self, secs: u64, name: &str, table_id: u32, ifindex: u32) {
        let msg = RibRx::VrfAdd {
            name: name.to_string(),
            table_id,
            ifindex,
        };
        self.rpki.rib_msg(self.at(secs), msg);
    }

    fn vrf_del(&mut self, secs: u64, name: &str) {
        let name = name.to_string();
        self.rpki.rib_msg(self.at(secs), RibRx::VrfDel { name });
    }

    /// The RIB says the VRF `name` is about to be deleted. What is
    /// returned tells whether anything still holds it.
    fn vrf_going(&mut self, secs: u64, name: &str) -> VrfReleased {
        let (hold, released) = vrf_hold();
        let name = name.to_string();
        self.rpki
            .rib_msg(self.at(secs), RibRx::VrfGoing { name, hold });
        released
    }

    /// The policy task tells of the key chain `name`: what it is now, or
    /// that it is gone.
    fn key_chain(&mut self, secs: u64, name: &str, key_chain: Option<KeyChain>) {
        let msg = PolicyRx::KeyChain {
            name: name.to_string(),
            ident: 0,
            policy_type: PolicyType::KeyChain(KeyChainScope::RpkiCache),
            key_chain,
        };
        self.rpki.policy_msg(self.at(secs), msg);
    }

    /// Where the session of `name` stands, as `show rpki` says it.
    fn standing(&self, name: &str) -> String {
        self.rpki.caches[name].standing()
    }

    fn at(&self, secs: u64) -> Instant {
        self.t0 + Duration::from_secs(secs)
    }

    /// One line of `rpki cache`: a name, or a name, a leaf and its
    /// value.
    fn line(&mut self, words: &str, op: ConfigOp) {
        let mut words: VecDeque<String> = words.split_whitespace().map(String::from).collect();
        let path = match words.len() {
            1 => "/rpki/cache".to_string(),
            _ => format!("/rpki/cache/{}", words.remove(1).unwrap()),
        };
        self.rpki.cache_line(&path, Args(words), op);
    }

    fn set(&mut self, words: &str) {
        self.line(words, ConfigOp::Set);
    }

    fn delete(&mut self, words: &str) {
        self.line(words, ConfigOp::Delete);
    }

    fn commit(&mut self, secs: u64) {
        self.rpki.commit(self.at(secs));
    }

    /// The connections the task asked for since the last call.
    fn dials(&mut self) -> Vec<Dial> {
        std::mem::take(&mut *self.dials.lock().unwrap())
    }

    /// The one connection the task asked for since the last call.
    fn dial(&mut self) -> Dial {
        let mut dials = self.dials();
        assert_eq!(dials.len(), 1, "one connection asked for");
        dials.remove(0)
    }

    fn event(&mut self, secs: u64, dial: &Dial, event: ConnEvent) {
        self.rpki.conn_event(self.at(secs), dial.id, event);
    }

    fn open(&mut self, secs: u64, dial: &Dial) {
        self.event(secs, dial, ConnEvent::Open);
    }

    fn lost(&mut self, secs: u64, dial: &Dial) {
        let why = "the cache closed the connection".to_string();
        self.event(secs, dial, ConnEvent::Lost(why));
    }

    /// The first answer of the cache on `dial`, at `secs`: `vrps` under
    /// Session ID 7 and serial 1.
    fn first_answer(&mut self, secs: u64, dial: &mut Dial, vrps: &[Vrp]) {
        self.open(secs, dial);
        assert_eq!(sent(dial), ["send v2 Reset Query"]);
        let mut pdus = vec![response(7)];
        pdus.extend(vrps.iter().copied().map(announce));
        pdus.push(end(7, 1));
        self.pdus(secs, dial, pdus);
    }

    /// Version 2 PDUs from the cache, in one event.
    fn pdus(&mut self, secs: u64, dial: &Dial, pdus: Vec<Pdu>) {
        let pdus = pdus
            .into_iter()
            .map(|pdu| Packet::new(Version::V2, pdu))
            .collect();
        self.event(secs, dial, ConnEvent::Pdus(pdus));
    }

    fn tick(&mut self, secs: u64) {
        self.rpki.tick(self.at(secs));
    }

    /// A cache `name` at `address`, configured and synced at `secs` with
    /// `vrps`, under Session ID 7 and serial 1.
    fn synced(&mut self, name: &str, address: &str, secs: u64, vrps: &[Vrp]) -> Dial {
        self.set(&format!("{name} address {address}"));
        self.commit(secs);
        let mut dial = self.dial();
        self.open(secs, &dial);
        assert_eq!(sent(&mut dial), ["send v2 Reset Query"]);
        let mut pdus = vec![response(7)];
        pdus.extend(vrps.iter().copied().map(announce));
        pdus.push(end(7, 1));
        self.pdus(secs, &dial, pdus);
        assert_eq!(self.state(name), State::Synced);
        dial
    }

    /// The cache's changes since serial `from`, at `secs`: a Serial
    /// Notify, and the answer to the query it draws.
    fn changes(&mut self, secs: u64, dial: &mut Dial, from: u32, changes: Vec<Pdu>) {
        self.pdus(secs, dial, vec![notify(7, from + 1)]);
        assert_eq!(
            sent(dial),
            [format!("send v2 Serial Query session 7 serial {from}")]
        );
        let mut pdus = vec![response(7)];
        pdus.extend(changes);
        pdus.push(end(7, from + 1));
        self.pdus(secs, dial, pdus);
    }

    fn state(&self, name: &str) -> State {
        self.rpki.caches[name].session.state()
    }

    /// Sort what the subscriber was told into what is of the VRPs and
    /// what is of the ASPA records: a test reads the one it is about.
    fn sort_told(&mut self) {
        while let Ok(msg) = self.told.try_recv() {
            match msg {
                RpkiRx::Changed { .. } | RpkiRx::ChangedAll => self.told_vrps.push(msg),
                RpkiRx::AspaChanged { .. } | RpkiRx::AspaChangedAll => self.told_aspas.push(msg),
            }
        }
    }

    /// Everything the subscriber was told of the VRPs since the last
    /// call.
    fn told(&mut self) -> Vec<RpkiRx> {
        self.sort_told();
        std::mem::take(&mut self.told_vrps)
    }

    /// Everything the subscriber was told of the ASPA records since the
    /// last call: the customer ASes of each message, `all` for
    /// [`RpkiRx::AspaChangedAll`].
    fn told_aspa(&mut self) -> Vec<String> {
        self.sort_told();
        std::mem::take(&mut self.told_aspas)
            .into_iter()
            .map(|msg| match msg {
                RpkiRx::AspaChanged { customers } => customers
                    .iter()
                    .map(|asn| asn.to_string())
                    .collect::<Vec<_>>()
                    .join(" "),
                _ => "all".to_string(),
            })
            .collect()
    }

    fn show(&self, path: &str, args: &[&str], json: bool) -> String {
        let args = Args(args.iter().map(|w| w.to_string()).collect());
        self.rpki.show_cb[path](&self.rpki, args, json).unwrap()
    }

    /// `show rpki table`, a line per VRP: prefix, max-length, origin AS,
    /// sources.
    fn table(&self) -> Vec<String> {
        self.show("/show/rpki/table", &[], false)
            .lines()
            .skip(1)
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect()
    }

    fn validate(&self, prefix: &str, origin: u32) -> RpkiState {
        self.rpki
            .db
            .validate(prefix.parse().unwrap(), OriginAs::As(origin))
    }

    fn change(&self) -> Option<(Instant, usize, usize)> {
        self.rpki
            .last_change
            .as_ref()
            .map(|c| (c.at, c.added, c.removed))
    }
}

fn exec(config: &mut CacheConfig, words: &str, op: ConfigOp) -> anyhow::Result<()> {
    let mut words: VecDeque<String> = words.split_whitespace().map(String::from).collect();
    let path = match words.len() {
        1 => "/rpki/cache".to_string(),
        _ => format!("/rpki/cache/{}", words.remove(1).unwrap()),
    };
    config.exec(&path, Args(words), op)
}

#[test]
fn the_cache_list_is_read_a_line_at_a_time_in_any_order() {
    use ConfigOp::{Delete, Set};
    let mut config = CacheConfig::default();
    assert!(CacheConfig::handles("/rpki/cache"));
    assert!(CacheConfig::handles("/rpki/cache/address"));
    assert!(!CacheConfig::handles("/rpki/caches"));
    assert!(!CacheConfig::handles("/rpki/static"));

    // A leaf's line before its cache's own.
    exec(&mut config, "c1 address 192.0.2.1", Set).unwrap();
    exec(&mut config, "c1", Set).unwrap();
    let caches = config.caches();
    assert_eq!(caches.len(), 1);
    assert_eq!(
        caches["c1"],
        CacheEntry {
            address: Some("192.0.2.1".parse().unwrap()),
            ..CacheEntry::default()
        }
    );
    // The RTR port unless one is configured.
    assert_eq!(
        caches["c1"].remote(),
        Some("192.0.2.1:323".parse().unwrap())
    );

    exec(&mut config, "c1 port 3323", Set).unwrap();
    exec(&mut config, "c1 refresh-interval 120", Set).unwrap();
    exec(&mut config, "c1 retry-interval 5", Set).unwrap();
    exec(&mut config, "c1 expire-interval 700", Set).unwrap();
    let entry = config.caches()["c1"].clone();
    assert_eq!(entry.remote(), Some("192.0.2.1:3323".parse().unwrap()));
    assert_eq!(
        entry.overrides,
        Overrides {
            refresh: Some(120),
            retry: Some(5),
            expire: Some(700)
        }
    );

    // A changed leaf: the new value's `Set` before the old one's
    // `Delete`, and the other way round.
    exec(&mut config, "c1 port 8282", Set).unwrap();
    exec(&mut config, "c1 port 3323", Delete).unwrap();
    assert_eq!(config.caches()["c1"].port, Some(8282));
    exec(&mut config, "c1 address 192.0.2.1", Delete).unwrap();
    assert_eq!(config.caches()["c1"].remote(), None);
    exec(&mut config, "c1 address 2001:db8::1", Set).unwrap();
    assert_eq!(
        config.caches()["c1"].remote(),
        Some("[2001:db8::1]:8282".parse().unwrap())
    );

    // Each leaf deleted.
    exec(&mut config, "c1 port 8282", Delete).unwrap();
    exec(&mut config, "c1 refresh-interval 120", Delete).unwrap();
    exec(&mut config, "c1 retry-interval 5", Delete).unwrap();
    exec(&mut config, "c1 expire-interval 700", Delete).unwrap();
    let entry = config.caches()["c1"].clone();
    assert_eq!(entry.port, None);
    assert_eq!(entry.overrides, Overrides::default());

    // The cache deleted: its leaves' lines may come after its own, and
    // do not bring it back.
    exec(&mut config, "c1", Delete).unwrap();
    exec(&mut config, "c1 address 2001:db8::1", Delete).unwrap();
    assert!(config.caches().is_empty());

    // A cache with no address is a cache.
    exec(&mut config, "c2", Set).unwrap();
    assert_eq!(config.caches()["c2"], CacheEntry::default());

    // What the schema would not have let through.
    assert!(exec(&mut config, "c2 address nonsense", Set).is_err());
    assert!(exec(&mut config, "c2 port 70000", Set).is_err());
    assert!(exec(&mut config, "c2 bogus 1", Set).is_err());
    assert!(
        config
            .exec("/rpki/cache", Args(VecDeque::new()), Set)
            .is_err()
    );
    assert!(
        config
            .exec(
                "/rpki/cache/port",
                Args(VecDeque::from(["c2".to_string()])),
                Set
            )
            .is_err()
    );
    assert!(exec(&mut config, "c2", ConfigOp::CommitEnd).is_err());
    assert_eq!(config.caches()["c2"], CacheEntry::default());
}

/// How a cache is reached, as its lines say it: `vrf`, `source-address`
/// and `tcp-ao`, which is there by its own line or by a leaf of it.
#[test]
fn how_a_cache_is_reached_is_read_from_its_lines() {
    use ConfigOp::{Delete, Set};
    let mut config = CacheConfig::default();
    let entry = |config: &CacheConfig| config.caches()["c1"].clone();
    let ao = |key_chain: &str, include_tcp_options: bool| {
        Some(AoConfig {
            key_chain: key_chain.to_string(),
            include_tcp_options,
        })
    };

    exec(&mut config, "c1 vrf mgmt", Set).unwrap();
    exec(&mut config, "c1 source-address 2001:db8::9", Set).unwrap();
    assert_eq!(
        entry(&config),
        CacheEntry {
            vrf: Some("mgmt".to_string()),
            source: Some("2001:db8::9".parse().unwrap()),
            ..CacheEntry::default()
        }
    );
    // A changed leaf: the new word, then the old one deleted.
    exec(&mut config, "c1 vrf red", Set).unwrap();
    exec(&mut config, "c1 vrf mgmt", Delete).unwrap();
    exec(&mut config, "c1 source-address 192.0.2.9", Set).unwrap();
    exec(&mut config, "c1 source-address 2001:db8::9", Delete).unwrap();
    assert_eq!(entry(&config).vrf.as_deref(), Some("red"));
    assert_eq!(entry(&config).source, Some("192.0.2.9".parse().unwrap()));
    exec(&mut config, "c1 vrf red", Delete).unwrap();
    exec(&mut config, "c1 source-address 192.0.2.9", Delete).unwrap();
    assert_eq!(entry(&config), CacheEntry::default());
    assert!(exec(&mut config, "c1 source-address eth0", Set).is_err());

    // `tcp-ao` alone: there, with no key chain named.
    exec(&mut config, "c1 tcp-ao", Set).unwrap();
    assert_eq!(entry(&config).ao, ao("", true));
    exec(&mut config, "c1 tcp-ao", Delete).unwrap();
    assert_eq!(entry(&config).ao, None);
    // Deleting it of a cache that is not there is nothing.
    exec(&mut config, "c9 tcp-ao", Delete).unwrap();
    assert!(!config.caches().contains_key("c9"));

    // A leaf of it before its own line, or without.
    exec(&mut config, "c1 tcp-ao/include-tcp-options false", Set).unwrap();
    assert_eq!(entry(&config).ao, ao("", false));
    exec(&mut config, "c1 tcp-ao/key-chain RTR", Set).unwrap();
    assert_eq!(entry(&config).ao, ao("RTR", false));
    exec(&mut config, "c1 tcp-ao/include-tcp-options false", Delete).unwrap();
    assert_eq!(entry(&config).ao, ao("RTR", true));
    exec(&mut config, "c1 tcp-ao/include-tcp-options true", Set).unwrap();
    assert_eq!(entry(&config).ao, ao("RTR", true));
    assert!(exec(&mut config, "c1 tcp-ao/include-tcp-options maybe", Set).is_err());
    // Another chain: the new name, then the old one deleted.
    exec(&mut config, "c1 tcp-ao/key-chain RTR2", Set).unwrap();
    exec(&mut config, "c1 tcp-ao/key-chain RTR", Delete).unwrap();
    assert_eq!(entry(&config).ao, ao("RTR2", true));

    // Deleted as a whole: its own line and one for each leaf.
    exec(&mut config, "c1 tcp-ao", Set).unwrap();
    exec(&mut config, "c1 tcp-ao", Delete).unwrap();
    exec(&mut config, "c1 tcp-ao/include-tcp-options true", Delete).unwrap();
    assert_eq!(entry(&config).ao, ao("RTR2", true));
    exec(&mut config, "c1 tcp-ao/key-chain RTR2", Delete).unwrap();
    assert_eq!(entry(&config).ao, None);
    assert!(exec(&mut config, "c1 tcp-ao/nonsense x", Set).is_err());
}

#[test]
fn a_cache_is_dialed_asked_and_its_answer_installed_in_one_step() {
    let mut lab = Lab::new();
    assert!(!lab.rpki.db.active());
    lab.set("c1 address 192.0.2.1");
    // Nothing before the commit's end.
    assert!(lab.dials().is_empty());
    lab.commit(0);
    // `rpki` is in use from the commit on, before the cache has sent
    // anything.
    assert!(lab.rpki.db.active());
    let mut dial = lab.dial();
    assert_eq!(dial.remote, "192.0.2.1:323".parse().unwrap());
    assert_eq!(lab.state("c1"), State::Connecting);
    assert_eq!(sent(&mut dial), NONE);

    lab.open(0, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Reset Query"]);

    lab.pdus(0, &dial, vec![response(7), announce(a()), announce(c())]);
    assert_eq!(lab.table(), NONE);
    assert_eq!(lab.told(), []);
    assert_eq!(lab.validate("192.0.2.0/24", 65001), RpkiState::NotFound);

    lab.pdus(1, &dial, vec![end(7, 10)]);
    assert_eq!(lab.table(), [format!("{A} c1"), format!("{C} c1")]);
    assert_eq!(lab.told(), [changed(&["192.0.2.0/24"], &["2001:db8::/32"])]);
    assert_eq!(lab.validate("192.0.2.0/24", 65001), RpkiState::Valid);
    assert_eq!(lab.validate("192.0.2.0/24", 65009), RpkiState::Invalid);
    assert_eq!(lab.change(), Some((lab.at(1), 2, 0)));
    let cache = &lab.rpki.caches["c1"];
    assert_eq!((cache.v4, cache.v6), (1, 1));
    assert_eq!(sent(&mut dial), NONE);
    // The connection stays open.
    assert_eq!(lab.state("c1"), State::Synced);

    // A commit that does not touch the caches leaves them alone.
    lab.commit(2);
    assert!(lab.dials().is_empty());
    assert_eq!(sent(&mut dial), NONE);
}

#[test]
fn an_answer_and_what_follows_it_in_one_read_are_taken_in_order() {
    let mut lab = Lab::new();
    lab.set("c1 address 192.0.2.1");
    lab.commit(0);
    let mut dial = lab.dial();
    lab.open(0, &dial);
    sent(&mut dial);
    // The whole answer and a Serial Notify behind it.
    lab.pdus(
        0,
        &dial,
        vec![response(7), announce(a()), end(7, 1), notify(7, 2)],
    );
    assert_eq!(lab.table(), [format!("{A} c1")]);
    assert_eq!(sent(&mut dial), ["send v2 Serial Query session 7 serial 1"]);

    // The answer to that is checked against what the first one left:
    // the withdrawal is of a VRP that is held.
    lab.pdus(
        0,
        &dial,
        vec![response(7), withdraw(a()), announce(b()), end(7, 2)],
    );
    assert_eq!(lab.table(), [format!("{B} c1")]);
    assert_eq!(lab.state("c1"), State::Synced);
    let cache = &lab.rpki.caches["c1"];
    assert_eq!((cache.v4, cache.v6), (1, 0));
}

#[test]
fn what_follows_the_pdu_that_ended_the_session_is_not_looked_at() {
    let mut lab = Lab::new();
    lab.set("c1 address 192.0.2.1");
    lab.commit(0);
    let mut dial = lab.dial();
    lab.open(0, &dial);
    sent(&mut dial);
    // The second announcement of `a` ends the session; the End of Data
    // behind it would have installed the answer.
    lab.pdus(
        0,
        &dial,
        vec![response(7), announce(a()), announce(a()), end(7, 1)],
    );
    assert_eq!(lab.table(), NONE);
    assert_eq!(lab.told(), []);
    assert_eq!(lab.state("c1"), State::Retry);
    let said = sent(&mut dial);
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(
        said[0].starts_with("close v2 Error Report 7 (Duplicate Announcement Received)"),
        "{said:?}"
    );
    assert_eq!(said[1], "closed");
    assert_eq!(lab.rpki.caches["c1"].session.stats.failures, 1);
}

/// The database holds the union of its sources: a VRP is in effect while
/// one of them has it.
#[test]
fn a_vrp_stays_in_effect_while_one_source_has_it() {
    let mut lab = Lab::new();
    let mut d1 = lab.synced("c1", "192.0.2.1", 0, &[a(), b()]);
    assert_eq!(
        lab.told(),
        [changed(&["192.0.2.0/24", "198.51.100.0/24"], &[])]
    );
    assert_eq!(lab.change(), Some((lab.at(0), 2, 0)));

    // A second cache with one of them: nothing comes into effect, and
    // nobody is told.
    let mut d2 = lab.synced("c2", "192.0.2.2", 1, &[a()]);
    assert_eq!(lab.told(), []);
    assert_eq!(lab.change(), Some((lab.at(0), 2, 0)));
    assert_eq!(lab.table(), [format!("{A} c1,c2"), format!("{B} c1")]);

    // And the static configuration.
    lab.rpki
        .set_statics_for_test(&[("192.0.2.0/24", 24, 65001)]);
    assert_eq!(lab.told(), []);
    assert_eq!(
        lab.table(),
        [format!("{A} c1,c2,static"), format!("{B} c1")]
    );

    // The first cache takes it back: two sources still have it.
    lab.changes(2, &mut d1, 1, vec![withdraw(a())]);
    assert_eq!(lab.told(), []);
    assert_eq!(lab.change(), Some((lab.at(0), 2, 0)));
    assert_eq!(lab.table(), [format!("{A} c2,static"), format!("{B} c1")]);
    let (c1, c2) = (&lab.rpki.caches["c1"], &lab.rpki.caches["c2"]);
    assert_eq!((c1.v4, c2.v4), (1, 1));

    // The second cache: one source still has it.
    lab.changes(3, &mut d2, 1, vec![withdraw(a())]);
    assert_eq!(lab.told(), []);
    assert_eq!(lab.table(), [format!("{A} static"), format!("{B} c1")]);
    assert_eq!(lab.rpki.caches["c2"].v4, 0);
    assert_eq!(lab.validate("192.0.2.0/24", 65001), RpkiState::Valid);

    // The static configuration: now it is gone, and that is told.
    lab.rpki.set_statics_for_test(&[]);
    assert_eq!(lab.told(), [changed(&["192.0.2.0/24"], &[])]);
    assert_eq!(lab.table(), [format!("{B} c1")]);
    assert_eq!(lab.validate("192.0.2.0/24", 65001), RpkiState::NotFound);

    // A cache announces what only the other had: in effect already.
    lab.changes(4, &mut d2, 2, vec![announce(b()), announce(c())]);
    assert_eq!(lab.told(), [changed(&[], &["2001:db8::/32"])]);
    assert_eq!(lab.change(), Some((lab.at(4), 1, 0)));
    assert_eq!(lab.table(), [format!("{B} c1,c2"), format!("{C} c2")]);
    let c2 = &lab.rpki.caches["c2"];
    assert_eq!((c2.v4, c2.v6), (1, 1));
}
/// A VRP is its prefix, its max-length and its origin AS. One that
/// differs from a held one in the max-length or in the AS alone is
/// another VRP, not a second announcement of it; and a full answer that
/// has a VRP no longer takes it out, in both families.
#[test]
fn a_vrp_is_told_from_the_others_of_its_prefix() {
    let mut lab = Lab::new();
    let mut dial = lab.synced("c1", "192.0.2.1", 0, &[a(), c()]);
    let longer = vrp("192.0.2.0/24", 25, 65001);
    let other = vrp("192.0.2.0/24", 24, 65009);
    let sorted = |mut rows: Vec<String>| {
        rows.sort();
        rows
    };

    lab.changes(1, &mut dial, 1, vec![announce(longer), announce(other)]);
    assert_eq!(lab.state("c1"), State::Synced);
    assert_eq!(
        sorted(lab.table()),
        [
            "192.0.2.0/24 24 65001 c1",
            "192.0.2.0/24 24 65009 c1",
            "192.0.2.0/24 25 65001 c1",
            "2001:db8::/32 48 65003 c1",
        ]
    );
    assert_eq!(lab.validate("192.0.2.0/25", 65001), RpkiState::Valid);
    assert_eq!(lab.validate("192.0.2.0/24", 65009), RpkiState::Valid);

    // The cache is asked for everything again, and has two of the four.
    lab.pdus(2, &dial, vec![notify(7, 3)]);
    assert_eq!(sent(&mut dial), ["send v2 Serial Query session 7 serial 2"]);
    lab.pdus(2, &dial, vec![Pdu::CacheReset]);
    assert_eq!(sent(&mut dial), ["send v2 Reset Query"]);
    let all = vec![response(7), announce(longer), announce(other), end(7, 3)];
    lab.pdus(2, &dial, all);
    assert_eq!(
        sorted(lab.table()),
        ["192.0.2.0/24 24 65009 c1", "192.0.2.0/24 25 65001 c1"]
    );
    assert_eq!(lab.validate("2001:db8::/32", 65003), RpkiState::NotFound);
}

/// A whole table at once: the subscribers are told to look at every
/// route, and the table is exchanged, not written entry by entry.
#[test]
fn a_large_answer_is_installed_whole() {
    let many: Vec<Vrp> = (0..10_002u32)
        .map(|i| vrp(&format!("10.{}.{}.0/24", i / 256, i % 256), 24, 65000))
        .collect();
    let mut lab = Lab::new();
    lab.rpki
        .set_statics_for_test(&[("192.0.2.0/24", 24, 65001)]);
    lab.told();
    let mut dial = lab.synced("c1", "192.0.2.1", 0, &many);
    assert_eq!(lab.told(), [RpkiRx::ChangedAll]);
    assert_eq!(lab.change(), Some((lab.at(0), 10_002, 0)));
    assert_eq!(lab.rpki.caches["c1"].v4, 10_002);
    assert_eq!(lab.rpki.db.read().v4_len(), 10_003);
    assert_eq!(lab.validate("10.39.16.0/24", 65000), RpkiState::Valid);
    // What another source holds is in the exchanged table too.
    assert_eq!(lab.validate("192.0.2.0/24", 65001), RpkiState::Valid);

    // The cache starts over and has one VRP left.
    lab.rpki.clear_caches(None, lab.at(5));
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    lab.open(5, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Reset Query"]);
    // The old answer is in use until the new one is complete.
    lab.pdus(5, &dial, vec![response(8), announce(many[0])]);
    assert_eq!(lab.rpki.db.read().v4_len(), 10_003);
    lab.pdus(6, &dial, vec![end(8, 1)]);
    assert_eq!(lab.told(), [RpkiRx::ChangedAll]);
    assert_eq!(lab.change(), Some((lab.at(6), 0, 10_001)));
    assert_eq!(lab.rpki.caches["c1"].v4, 1);
    assert_eq!(lab.rpki.db.read().v4_len(), 2);
    assert_eq!(lab.validate("10.0.0.0/24", 65000), RpkiState::Valid);
    assert_eq!(lab.validate("10.39.16.0/24", 65000), RpkiState::NotFound);
}

/// RFC 8210 §6: the loss of the connection takes nothing; the Expire
/// interval does.
#[test]
fn the_data_of_a_cache_that_is_gone_stays_until_expire() {
    let mut lab = Lab::new();
    let mut dial = lab.synced("c1", "192.0.2.1", 0, &[a()]);
    lab.told();
    assert_eq!(lab.rpki.deadline(), Some(lab.at(300)));

    lab.lost(10, &dial);
    assert_eq!(sent(&mut dial), ["closed"]);
    assert_eq!(lab.state("c1"), State::Retry);
    assert_eq!(lab.table(), [format!("{A} c1")]);
    assert_eq!(lab.rpki.deadline(), Some(lab.at(70)));

    // The cache does not come back.
    lab.tick(69);
    assert!(lab.dials().is_empty());
    lab.tick(70);
    let retry = lab.dial();
    assert_eq!(lab.rpki.deadline(), Some(lab.at(900)));
    lab.tick(899);
    assert_eq!(lab.table(), [format!("{A} c1")]);
    assert_eq!(lab.told(), []);

    lab.tick(900);
    assert_eq!(lab.table(), NONE);
    assert_eq!(lab.told(), [changed(&["192.0.2.0/24"], &[])]);
    assert_eq!(lab.change(), Some((lab.at(900), 0, 1)));
    assert_eq!(lab.validate("192.0.2.0/24", 65001), RpkiState::NotFound);
    assert_eq!(lab.rpki.caches["c1"].v4, 0);
    // The cache is still configured: `rpki` is still in use.
    assert!(lab.rpki.db.active());
    assert_eq!(lab.rpki.deadline(), None);

    // When it does come back it is asked for everything.
    lab.open(1000, &retry);
    let mut retry = retry;
    assert_eq!(sent(&mut retry), ["send v2 Reset Query"]);
}

/// RFC 8210 §5.1: a Session ID that does not match takes the data at
/// once.
#[test]
fn another_session_id_takes_the_data_at_once() {
    let mut lab = Lab::new();
    let mut dial = lab.synced("c1", "192.0.2.1", 0, &[a()]);
    lab.told();
    lab.pdus(5, &dial, vec![notify(7, 2)]);
    lab.pdus(5, &dial, vec![response(8)]);
    assert_eq!(
        sent(&mut dial),
        [
            "send v2 Serial Query session 7 serial 1",
            "close v2 Error Report 0 (Corrupt Data): \
             Session ID 8, not 7: the cache's data is dropped",
            "closed"
        ]
    );
    assert_eq!(lab.table(), NONE);
    assert_eq!(lab.told(), [changed(&["192.0.2.0/24"], &[])]);
    assert_eq!(lab.rpki.caches["c1"].v4, 0);

    // A new connection, at once. What the old one still says is not
    // listened to.
    let mut again = lab.dial();
    assert_ne!(again.id, dial.id);
    assert_eq!(lab.state("c1"), State::Connecting);
    lab.pdus(5, &dial, vec![announce(b()), end(8, 2)]);
    lab.lost(5, &dial);
    assert_eq!(lab.state("c1"), State::Connecting);
    assert_eq!(lab.rpki.caches["c1"].session.stats.failures, 1);
    assert_eq!(lab.table(), NONE);

    lab.open(5, &again);
    assert_eq!(sent(&mut again), ["send v2 Reset Query"]);
    lab.pdus(5, &again, vec![response(8), announce(a()), end(8, 2)]);
    assert_eq!(lab.table(), [format!("{A} c1")]);
}

#[test]
fn what_cannot_be_read_is_answered_and_the_session_ends() {
    let mut lab = Lab::new();
    let mut dial = lab.synced("c1", "192.0.2.1", 0, &[a()]);
    lab.told();
    let bad = vec![2u8, 99, 0, 0, 0, 0, 0, 8];
    let error = Packet::parse(&bad).unwrap_err();
    lab.event(5, &dial, ConnEvent::Garbled { error, front: bad });
    let said = sent(&mut dial);
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(
        said[0].starts_with("close v2 Error Report 5 (Unsupported PDU Type)"),
        "{said:?}"
    );
    assert_eq!(said[1], "closed");
    assert_eq!(lab.state("c1"), State::Retry);
    // The error is fatal, and the session one of version 2: the data
    // goes with it (8210bis §12), and the subscriber is told.
    assert_eq!(lab.table(), NONE);
    assert_eq!(lab.told(), [changed(&["192.0.2.0/24"], &[])]);
    assert_eq!(lab.rpki.caches["c1"].session.stats.flushes, 1);
}

#[test]
fn clear_starts_a_cache_over_and_keeps_its_data_meanwhile() {
    let mut lab = Lab::new();
    let mut d1 = lab.synced("c1", "192.0.2.1", 0, &[a(), b()]);
    let mut d2 = lab.synced("c2", "192.0.2.2", 0, &[c()]);
    lab.set("c3");
    lab.commit(0);
    lab.told();

    lab.rpki.clear_caches(Some("c1"), lab.at(5));
    assert_eq!(sent(&mut d1), ["closed"]);
    assert_eq!(sent(&mut d2), NONE);
    let mut d1 = lab.dial();
    assert_eq!(d1.remote, "192.0.2.1:323".parse().unwrap());
    assert_eq!(
        lab.table(),
        [format!("{A} c1"), format!("{B} c1"), format!("{C} c2")]
    );
    assert_eq!(lab.told(), []);

    lab.open(5, &d1);
    assert_eq!(sent(&mut d1), ["send v2 Reset Query"]);
    lab.pdus(5, &d1, vec![response(9), announce(b()), end(9, 1)]);
    assert_eq!(lab.table(), [format!("{B} c1"), format!("{C} c2")]);
    assert_eq!(lab.told(), [changed(&["192.0.2.0/24"], &[])]);

    // A name there is no cache of: nothing.
    lab.rpki.clear_caches(Some("nope"), lab.at(6));
    assert!(lab.dials().is_empty());
    assert_eq!(sent(&mut d1), NONE);

    // Bare: each cache that has an address.
    lab.rpki.clear_caches(None, lab.at(7));
    assert_eq!(sent(&mut d1), ["closed"]);
    assert_eq!(sent(&mut d2), ["closed"]);
    let remotes: Vec<String> = lab.dials().iter().map(|d| d.remote.to_string()).collect();
    assert_eq!(remotes, ["192.0.2.1:323", "192.0.2.2:323"]);
    assert_eq!(lab.state("c3"), State::Idle);
}

#[test]
fn a_changed_address_or_port_starts_the_cache_over() {
    let mut lab = Lab::new();
    let mut dial = lab.synced("c1", "192.0.2.1", 0, &[a()]);
    lab.told();

    // An interval: the session goes on.
    lab.set("c1 retry-interval 5");
    lab.commit(5);
    assert!(lab.dials().is_empty());
    assert_eq!(sent(&mut dial), NONE);
    assert_eq!(lab.rpki.caches["c1"].session.timers().retry, 5);
    assert_eq!(lab.state("c1"), State::Synced);

    // The port.
    lab.set("c1 port 3323");
    lab.commit(6);
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    assert_eq!(dial.remote, "192.0.2.1:3323".parse().unwrap());
    // What was learned at the old one stays in use meanwhile.
    assert_eq!(lab.table(), [format!("{A} c1")]);
    lab.open(6, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Reset Query"]);

    // The address.
    lab.delete("c1 address 192.0.2.1");
    lab.set("c1 address 2001:db8::1");
    lab.commit(7);
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    assert_eq!(dial.remote, "[2001:db8::1]:3323".parse().unwrap());
    lab.open(7, &dial);
    lab.pdus(7, &dial, vec![response(3), announce(b()), end(3, 1)]);
    assert_eq!(lab.table(), [format!("{B} c1")]);
    sent(&mut dial);

    // No address any more: no session, and the data until Expire.
    lab.delete("c1 address 2001:db8::1");
    lab.commit(8);
    assert_eq!(sent(&mut dial), ["closed"]);
    assert!(lab.dials().is_empty());
    assert_eq!(lab.state("c1"), State::Idle);
    assert_eq!(lab.table(), [format!("{B} c1")]);
    lab.tick(906);
    assert_eq!(lab.table(), [format!("{B} c1")]);
    lab.tick(907);
    assert_eq!(lab.table(), NONE);

    // An address again.
    lab.set("c1 address 192.0.2.9");
    lab.commit(910);
    assert_eq!(lab.dial().remote, "192.0.2.9:3323".parse().unwrap());
}

#[test]
fn a_deleted_cache_takes_its_vrps_with_it_at_once() {
    let mut lab = Lab::new();
    let mut d1 = lab.synced("c1", "192.0.2.1", 0, &[a(), b()]);
    let mut d2 = lab.synced("c2", "192.0.2.2", 0, &[a()]);
    lab.told();

    lab.delete("c1");
    lab.commit(5);
    assert_eq!(sent(&mut d1), ["closed"]);
    assert_eq!(sent(&mut d2), NONE);
    // What the other cache has too is still in effect.
    assert_eq!(lab.table(), [format!("{A} c2")]);
    assert_eq!(lab.told(), [changed(&["198.51.100.0/24"], &[])]);
    assert_eq!(lab.change(), Some((lab.at(5), 0, 1)));
    assert!(!lab.rpki.caches.contains_key("c1"));
    assert!(lab.rpki.db.active());
    // Its connection is nobody's now.
    lab.pdus(5, &d1, vec![notify(7, 2)]);
    lab.lost(5, &d1);
    assert!(lab.dials().is_empty());

    lab.delete("c2");
    lab.commit(6);
    assert_eq!(sent(&mut d2), ["closed"]);
    assert_eq!(lab.table(), NONE);
    assert_eq!(lab.told(), [changed(&["192.0.2.0/24"], &[])]);
    // Nothing feeds the table any more.
    assert!(!lab.rpki.db.active());
    assert_eq!(lab.rpki.deadline(), None);
}

/// A word of a command as the manager sends it: `ymatch` 0 for a node
/// that is part of the path, 2 for a list, 3 for its key, 4 for a leaf.
fn word(name: &str, ymatch: i32) -> crate::config::CommandPath {
    crate::config::CommandPath {
        name: name.to_string(),
        ymatch,
        ..Default::default()
    }
}

/// Every task is sent every `clear`: `clear rpki cache` alone is this
/// one's.
#[test]
fn a_clear_of_something_else_is_not_taken() {
    use crate::config::ConfigRequest;

    let mut lab = Lab::new();
    let mut d1 = lab.synced("c1", "192.0.2.1", 0, &[a()]);
    let mut d2 = lab.synced("c2", "192.0.2.2", 0, &[b()]);
    let clear = |words: &[(&str, i32)]| {
        let paths = words.iter().map(|(name, m)| word(name, *m)).collect();
        ConfigRequest::new(paths, ConfigOp::Clear)
    };

    for other in [
        &[
            ("clear", 0),
            ("bgp", 0),
            ("ipv4", 0),
            ("neighbor", 2),
            ("all", 3),
        ][..],
        &[("clear", 0), ("isis", 0), ("spf", 0)],
        &[("clear", 0), ("rpki", 0)],
        &[("clear", 0), ("rpki", 0), ("caches", 0)],
    ] {
        lab.rpki.process_cm_msg(clear(other));
    }
    assert!(lab.dials().is_empty());
    assert_eq!(sent(&mut d1), NONE);
    assert_eq!(sent(&mut d2), NONE);

    // By name: that cache.
    lab.rpki
        .process_cm_msg(clear(&[("clear", 0), ("rpki", 0), ("cache", 2), ("c2", 3)]));
    assert_eq!(sent(&mut d1), NONE);
    assert_eq!(sent(&mut d2), ["closed"]);
    assert_eq!(lab.dial().remote, "192.0.2.2:323".parse().unwrap());

    // Bare: each.
    lab.rpki
        .process_cm_msg(clear(&[("clear", 0), ("rpki", 0), ("cache", 2)]));
    assert_eq!(sent(&mut d1), ["closed"]);
    assert_eq!(lab.dials().len(), 2);
}

/// `rpki tracing` is in force from its line on, not from the commit's
/// end.
#[test]
fn a_tracing_line_is_in_force_at_once() {
    use crate::config::ConfigRequest;

    let mut lab = Lab::new();
    let line = |leaf: &str, op| {
        let paths = vec![word("rpki", 0), word("tracing", 0), word(leaf, 4)];
        ConfigRequest::new(paths, op)
    };
    assert!(!lab.rpki.tracing.packet());
    lab.rpki.process_cm_msg(line("packet", ConfigOp::Set));
    assert!(lab.rpki.tracing.packet());
    assert!(!lab.rpki.tracing.session() && !lab.rpki.tracing.table());
    lab.rpki.process_cm_msg(line("packet", ConfigOp::Delete));
    assert!(!lab.rpki.tracing.packet());
}

/// The task wakes for the earliest timer of its caches.
#[test]
fn the_earliest_timer_of_the_caches_is_the_tasks() {
    let mut lab = Lab::new();
    assert_eq!(lab.rpki.deadline(), None);
    let d1 = lab.synced("c1", "192.0.2.1", 0, &[a()]);
    let _d2 = lab.synced("c2", "192.0.2.2", 100, &[b()]);
    // Refresh of the first, 300 s after its End of Data.
    assert_eq!(lab.rpki.deadline(), Some(lab.at(300)));
    // The first loses its connection: its Retry interval is over before
    // the second's Refresh.
    lab.lost(110, &d1);
    assert_eq!(lab.rpki.deadline(), Some(lab.at(170)));
    lab.tick(170);
    lab.dial();
    // Connecting: nothing to wait for but the second's Refresh, then the
    // first's Expire.
    assert_eq!(lab.rpki.deadline(), Some(lab.at(400)));
    lab.tick(400);
    assert_eq!(lab.state("c2"), State::Syncing(super::rtr::Query::Serial));
    // The second's query: an answer within a minute.
    assert_eq!(lab.rpki.deadline(), Some(lab.at(460)));
}

#[test]
fn a_cache_without_an_address_is_idle() {
    let mut lab = Lab::new();
    lab.set("c1");
    lab.set("c1 port 3323");
    lab.commit(0);
    assert!(lab.dials().is_empty());
    assert_eq!(lab.state("c1"), State::Idle);
    // It is configured, so `rpki` is in use.
    assert!(lab.rpki.db.active());
    lab.rpki.clear_caches(Some("c1"), lab.at(1));
    assert!(lab.dials().is_empty());

    lab.set("c1 address 192.0.2.1");
    lab.commit(2);
    assert_eq!(lab.dial().remote, "192.0.2.1:3323".parse().unwrap());
}

/// Each cache has a bit of a VRP's sources; a deleted cache's bit is
/// free for the next.
#[test]
fn each_cache_has_a_source_of_its_own() {
    let mut lab = Lab::new();
    for i in 0..31 {
        lab.set(&format!("c{i:02}"));
    }
    lab.commit(0);
    let sources: Vec<u32> = lab.rpki.caches.values().map(|c| c.source).collect();
    assert_eq!(sources, (0..31).map(|bit| 1 << bit).collect::<Vec<u32>>());

    // No bit left for one more.
    lab.set("zz");
    lab.commit(1);
    assert_eq!(lab.rpki.caches.len(), 31);
    assert!(!lab.rpki.caches.contains_key("zz"));

    // Until one is deleted.
    lab.delete("c05");
    lab.commit(2);
    assert_eq!(lab.rpki.caches.len(), 31);
    assert_eq!(lab.rpki.caches["zz"].source, 1 << 5);
}

/// A VRF that is about to be deleted is still there, and so is the way
/// to the caches in it. Their connections are closed now, when the
/// cache at the other end still sees it, each with a hold on the VRF
/// that is the connection's to let go.
#[test]
fn a_vrf_about_to_go_has_its_connections_closed_under_a_hold() {
    let mut lab = Lab::new();
    lab.set("c1 address 192.0.2.1");
    lab.set("c1 vrf mgmt");
    lab.set("c2 address 192.0.2.2");
    lab.set("c2 vrf mgmt");
    lab.set("c3 address 192.0.2.3");
    lab.set("c3 vrf red");
    lab.set("c4 address 192.0.2.4");
    lab.commit(0);
    let mut d4 = lab.dial();
    lab.vrf_add(1, "red", 101, 8);
    let mut d3 = lab.dial();
    lab.vrf_add(1, "mgmt", 100, 7);
    let mut dials = lab.dials();
    assert_eq!(dials.len(), 2);
    let mut d2 = dials.pop().unwrap();
    let mut d1 = dials.pop().unwrap();
    assert_eq!(
        (d1.remote, d2.remote),
        (
            "192.0.2.1:323".parse().unwrap(),
            "192.0.2.2:323".parse().unwrap()
        )
    );
    // One of the VRF's connections is open and has data, the other is
    // still being opened.
    lab.first_answer(1, &mut d1, &[a()]);
    assert_eq!(lab.table(), [format!("{A} c1")]);

    // A VRF nobody has heard of: nothing to hold, nothing to close.
    assert!(lab.vrf_going(2, "blue").is_released());
    for dial in [&mut d1, &mut d2, &mut d3, &mut d4] {
        assert_eq!(sent(dial), NONE);
    }

    let mut released = lab.vrf_going(2, "mgmt");
    // The caches of the VRF are without it from now on, and keep what
    // they have until Expire.
    assert_eq!(lab.standing("c1"), "idle (vrf mgmt not ready)");
    assert_eq!(lab.standing("c2"), "idle (vrf mgmt not ready)");
    assert_eq!(lab.table(), [format!("{A} c1")]);
    assert!(lab.dials().is_empty());
    // A cache of another VRF, and one of none, are not concerned.
    assert_eq!(sent(&mut d3), NONE);
    assert_eq!(sent(&mut d4), NONE);
    assert_eq!(lab.standing("c3"), "connecting");
    // Each connection in the VRF was given a hold and then closed,
    // open or not. The task has kept none: the VRF is held by the
    // connections alone, and released with the last of them.
    assert!(!released.is_released());
    assert_eq!(sent(&mut d1), ["hold", "closed"]);
    assert!(!released.is_released());
    assert_eq!(sent(&mut d2), ["hold", "closed"]);
    assert!(released.is_released());

    // The device is gone: that was done already.
    lab.vrf_del(3, "mgmt");
    assert!(lab.dials().is_empty());
    assert_eq!(lab.standing("c1"), "idle (vrf mgmt not ready)");
    // Said again of a VRF it has no connection in: nothing is held.
    assert!(lab.vrf_going(3, "mgmt").is_released());

    // The VRF is back: the same cache, asked for what changed.
    lab.vrf_add(4, "mgmt", 100, 9);
    let mut dials = lab.dials();
    assert_eq!(dials.len(), 2);
    let mut d1 = dials.remove(0);
    assert_eq!(d1.how.vrf, Some(device("mgmt", 100, 9)));
    lab.open(4, &d1);
    assert_eq!(sent(&mut d1), ["send v2 Serial Query session 7 serial 1"]);

    // A cache of the VRF with no connection, between two attempts: it
    // waits for the VRF as the others do, and holds nothing.
    let d2 = dials.remove(0);
    lab.event(
        4,
        &d2,
        ConnEvent::Lost("connect failed: refused".to_string()),
    );
    assert!(
        lab.standing("c2").starts_with("retry"),
        "{}",
        lab.standing("c2")
    );
    let mut released = lab.vrf_going(5, "mgmt");
    assert_eq!(lab.standing("c2"), "idle (vrf mgmt not ready)");
    assert!(!released.is_released());
    assert_eq!(sent(&mut d1), ["hold", "closed"]);
    assert!(released.is_released());
}

/// A cache in a VRF has its session while the VRF is in the kernel.
#[test]
fn a_cache_in_a_vrf_waits_for_the_vrf() {
    let mut lab = Lab::new();
    lab.set("c1 address 192.0.2.1");
    lab.set("c1 vrf mgmt");
    lab.commit(0);
    assert!(lab.dials().is_empty());
    assert_eq!(lab.standing("c1"), "idle (vrf mgmt not ready)");
    // It is configured, so `rpki` is in use.
    assert!(lab.rpki.db.active());
    // Nothing runs out while it waits.
    assert_eq!(lab.rpki.deadline(), None);

    // Another VRF is not it.
    lab.vrf_add(1, "red", 101, 8);
    assert!(lab.dials().is_empty());

    lab.vrf_add(2, "mgmt", 100, 7);
    let mut dial = lab.dial();
    assert_eq!(dial.remote, "192.0.2.1:323".parse().unwrap());
    assert_eq!(dial.how.vrf, Some(device("mgmt", 100, 7)));
    assert_eq!((dial.how.source, &dial.how.ao), (None, &None));
    assert_eq!(lab.standing("c1"), "connecting");
    lab.first_answer(2, &mut dial, &[a()]);
    assert_eq!(lab.standing("c1"), "synced");

    // Told of it again as it is: the session goes on.
    lab.vrf_add(3, "mgmt", 100, 7);
    assert!(lab.dials().is_empty());
    assert_eq!(sent(&mut dial), NONE);
    // Nor is the going of another VRF anything to it.
    lab.vrf_del(3, "red");
    assert_eq!(sent(&mut dial), NONE);

    // The VRF goes: no session, and the data until Expire.
    lab.vrf_del(4, "mgmt");
    assert_eq!(sent(&mut dial), ["closed"]);
    assert!(lab.dials().is_empty());
    assert_eq!(lab.standing("c1"), "idle (vrf mgmt not ready)");
    assert_eq!(lab.table(), [format!("{A} c1")]);
    // Said twice, it is gone once.
    lab.vrf_del(4, "mgmt");
    assert!(lab.dials().is_empty());

    // Back, as another device: the same cache, asked for what changed.
    lab.vrf_add(5, "mgmt", 100, 9);
    let mut dial = lab.dial();
    assert_eq!(dial.how.vrf, Some(device("mgmt", 100, 9)));
    lab.open(5, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Serial Query session 7 serial 1"]);
    lab.pdus(5, &dial, vec![response(7), end(7, 1)]);
    assert_eq!(lab.standing("c1"), "synced");

    // Another device under the name, with no word of the old one going:
    // the connection in the old one is not kept.
    lab.vrf_add(6, "mgmt", 100, 11);
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    assert_eq!(dial.how.vrf, Some(device("mgmt", 100, 11)));
    lab.open(6, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Serial Query session 7 serial 1"]);
    // And another table.
    lab.vrf_add(7, "mgmt", 102, 11);
    assert_eq!(sent(&mut dial), ["closed"]);
    assert_eq!(lab.dial().how.vrf, Some(device("mgmt", 102, 11)));

    // What a cache sent is dropped at Expire, waiting or not: 900 s from
    // the End of Data at 5.
    lab.vrf_del(8, "mgmt");
    lab.tick(904);
    assert_eq!(lab.table(), [format!("{A} c1")]);
    lab.tick(905);
    assert_eq!(lab.table(), NONE);
}

/// The same address in another VRF is another cache: it is asked for
/// everything, and what the old one sent stays in use meanwhile.
#[test]
fn the_vrf_is_part_of_which_cache_it_is() {
    let mut lab = Lab::new();
    lab.vrf_add(0, "mgmt", 100, 7);
    let mut dial = lab.synced("c1", "192.0.2.1", 0, &[a()]);
    assert_eq!(dial.how.vrf, None);

    lab.set("c1 vrf mgmt");
    lab.commit(1);
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    assert_eq!(dial.how.vrf, Some(device("mgmt", 100, 7)));
    lab.open(1, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Reset Query"]);
    assert_eq!(lab.table(), [format!("{A} c1")]);
    lab.pdus(1, &dial, vec![response(9), announce(b()), end(9, 4)]);
    assert_eq!(lab.table(), [format!("{B} c1")]);

    // To a VRF that is not there: it waits, and starts over when it is.
    lab.delete("c1 vrf mgmt");
    lab.set("c1 vrf red");
    lab.commit(2);
    assert_eq!(sent(&mut dial), ["closed"]);
    assert!(lab.dials().is_empty());
    assert_eq!(lab.standing("c1"), "idle (vrf red not ready)");
    lab.vrf_add(3, "red", 101, 8);
    let mut dial = lab.dial();
    assert_eq!(dial.how.vrf, Some(device("red", 101, 8)));
    lab.open(3, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Reset Query"]);
    lab.pdus(3, &dial, vec![response(9), announce(b()), end(9, 4)]);

    // Out of the VRF, into the global table.
    lab.delete("c1 vrf red");
    lab.commit(4);
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    assert_eq!(dial.how.vrf, None);
    lab.open(4, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Reset Query"]);
}

/// `clear rpki cache` on a cache that waits is kept for when it starts.
#[test]
fn a_clear_of_a_cache_that_waits_is_not_lost() {
    let mut lab = Lab::new();
    lab.vrf_add(0, "mgmt", 100, 7);
    lab.set("c1 vrf mgmt");
    let mut dial = lab.synced("c1", "192.0.2.1", 0, &[a()]);
    lab.vrf_del(1, "mgmt");
    assert_eq!(sent(&mut dial), ["closed"]);

    lab.rpki.clear_caches(Some("c1"), lab.at(2));
    assert!(lab.dials().is_empty());
    assert_eq!(lab.standing("c1"), "idle (vrf mgmt not ready)");
    // Nor by a commit that leaves it the cache it is.
    lab.set("c1 retry-interval 30");
    lab.commit(2);
    assert!(lab.dials().is_empty());
    lab.vrf_add(3, "mgmt", 100, 7);
    let mut dial = lab.dial();
    lab.open(3, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Reset Query"]);
    // Once: the next time it is the cache it was.
    lab.pdus(3, &dial, vec![response(7), announce(a()), end(7, 1)]);
    lab.vrf_del(4, "mgmt");
    lab.vrf_add(5, "mgmt", 100, 7);
    let mut dial = lab.dial();
    lab.open(5, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Serial Query session 7 serial 1"]);
}

/// `source-address` is where the connection is made from. Another one
/// is another way to the same cache.
#[test]
fn a_connection_is_made_from_the_source_address() {
    let mut lab = Lab::new();
    lab.set("c1 address 192.0.2.1");
    lab.set("c1 source-address 192.0.2.9");
    lab.commit(0);
    let mut dial = lab.dial();
    assert_eq!(dial.how.source, Some("192.0.2.9".parse().unwrap()));
    lab.first_answer(0, &mut dial, &[a()]);

    // Another: a new connection, and what changed since.
    lab.delete("c1 source-address 192.0.2.9");
    lab.set("c1 source-address 192.0.2.8");
    lab.commit(1);
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    assert_eq!(dial.how.source, Some("192.0.2.8".parse().unwrap()));
    lab.open(1, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Serial Query session 7 serial 1"]);
    lab.pdus(1, &dial, vec![response(7), end(7, 1)]);

    // The same one set again is nothing.
    lab.set("c1 source-address 192.0.2.8");
    lab.commit(2);
    assert!(lab.dials().is_empty());
    assert_eq!(sent(&mut dial), NONE);

    // None: the kernel's choice.
    lab.delete("c1 source-address 192.0.2.8");
    lab.commit(3);
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    assert_eq!(dial.how.source, None);

    // One of the other family: the commit check refuses it, a startup
    // configuration can have it. Nothing is dialed with it.
    lab.set("c1 source-address 2001:db8::9");
    lab.commit(4);
    assert_eq!(sent(&mut dial), ["closed"]);
    assert!(lab.dials().is_empty());
    assert_eq!(
        lab.standing("c1"),
        "idle (source-address is not of the family of address)"
    );
    lab.delete("c1 address 192.0.2.1");
    lab.set("c1 address 2001:db8::1");
    lab.commit(5);
    let dial = lab.dial();
    assert_eq!(dial.remote, "[2001:db8::1]:323".parse().unwrap());
    assert_eq!(dial.how.source, Some("2001:db8::9".parse().unwrap()));
}

/// A cache with `tcp-ao` has its session under a key of its key chain,
/// and none while the chain has no key to use: it is never spoken to
/// without.
#[test]
fn a_cache_with_tcp_ao_is_never_dialed_without_its_key() {
    let mut lab = Lab::new();
    lab.set("c1 address 192.0.2.1");
    lab.set("c1 tcp-ao");
    lab.set("c1 tcp-ao/key-chain RTR");
    lab.commit(0);
    assert_eq!(lab.asked(), ["register RTR"]);
    assert!(lab.dials().is_empty());
    assert_eq!(lab.standing("c1"), "idle (key-chain RTR has no usable key)");

    // The chain with a key that lacks its send-id: not one to use.
    let mut lacking = chain(1, "secret");
    lacking.keys.get_mut(&1).unwrap().send_id = None;
    lab.key_chain(1, "RTR", Some(lacking));
    assert!(lab.dials().is_empty());
    assert_eq!(lab.standing("c1"), "idle (key-chain RTR has no usable key)");

    lab.key_chain(2, "RTR", Some(chain(1, "secret")));
    let mut dial = lab.dial();
    assert_eq!(dial.how.ao, Some(key("secret")));
    assert_eq!(lab.standing("c1"), "connecting");
    lab.first_answer(2, &mut dial, &[a()]);

    // Told of the chain again as it is: the session goes on.
    lab.key_chain(3, "RTR", Some(chain(1, "secret")));
    assert!(lab.dials().is_empty());
    assert_eq!(sent(&mut dial), ["key 5 of 1"]);
    // A chain it did not ask about is not looked at.
    lab.key_chain(3, "OTHER", Some(chain(1, "other")));
    assert!(lab.rpki.key_chains.keys().eq(["RTR"]));

    // Another key string: a connection under it, to the same cache.
    lab.key_chain(4, "RTR", Some(chain(1, "changed")));
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    assert_eq!(dial.how.ao, Some(key("changed")));
    lab.open(4, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Serial Query session 7 serial 1"]);
    lab.pdus(4, &dial, vec![response(7), end(7, 1)]);

    // The chain is deleted: no session, and the data until Expire.
    lab.key_chain(5, "RTR", None);
    assert_eq!(sent(&mut dial), ["closed"]);
    assert!(lab.dials().is_empty());
    assert_eq!(lab.standing("c1"), "idle (key-chain RTR has no usable key)");
    assert_eq!(lab.table(), [format!("{A} c1")]);
    lab.key_chain(6, "RTR", Some(chain(1, "changed")));
    let mut dial = lab.dial();
    lab.open(6, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Serial Query session 7 serial 1"]);
    lab.pdus(6, &dial, vec![response(7), end(7, 1)]);

    // Whether the MAC covers the TCP options is part of the key.
    lab.set("c1 tcp-ao/include-tcp-options false");
    lab.commit(7);
    assert_eq!(lab.asked(), NONE);
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    let without_options = ResolvedAoKey {
        include_tcp_options: false,
        ..key("changed")
    };
    assert_eq!(dial.how.ao, Some(without_options));
    lab.delete("c1 tcp-ao/include-tcp-options false");
    lab.commit(8);
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    assert_eq!(dial.how.ao, Some(key("changed")));

    // Another chain: the old one is asked about no more and forgotten,
    // and nothing is dialed until the new one is told of.
    lab.delete("c1 tcp-ao/key-chain RTR");
    lab.set("c1 tcp-ao/key-chain RTR2");
    lab.commit(9);
    assert_eq!(lab.asked(), ["unregister RTR", "register RTR2"]);
    assert_eq!(sent(&mut dial), ["closed"]);
    assert!(lab.dials().is_empty());
    assert_eq!(
        lab.standing("c1"),
        "idle (key-chain RTR2 has no usable key)"
    );
    assert!(lab.rpki.key_chains.is_empty());
    // What the policy task still had to say of the old one is old news.
    lab.key_chain(9, "RTR", Some(chain(1, "changed")));
    assert!(lab.dials().is_empty());
    assert!(lab.rpki.key_chains.is_empty());
    lab.key_chain(10, "RTR2", Some(chain(3, "second")));
    let mut dial = lab.dial();
    assert_eq!(dial.how.ao, Some(key("second")));

    // `tcp-ao` with no key chain: the commit check refuses it, a startup
    // configuration can have it. It is not a cache without TCP-AO.
    lab.delete("c1 tcp-ao/key-chain RTR2");
    lab.commit(11);
    assert_eq!(lab.asked(), ["unregister RTR2"]);
    assert_eq!(sent(&mut dial), ["closed"]);
    assert!(lab.dials().is_empty());
    assert_eq!(lab.standing("c1"), "idle (tcp-ao has no key-chain)");

    // No `tcp-ao` any more: a connection without.
    lab.delete("c1 tcp-ao");
    lab.commit(12);
    assert_eq!(lab.asked(), NONE);
    let mut dial = lab.dial();
    assert_eq!(dial.how.ao, None);
    lab.open(12, &dial);
    assert_eq!(sent(&mut dial), ["send v2 Serial Query session 7 serial 1"]);
}

/// An open connection goes over to a key with other IDs, and the session
/// does not notice. One that is not open yet is given up for another.
#[test]
fn an_open_connection_changes_its_key() {
    // A key whose SendID and RecvID are its key ID.
    let chain = |id: u8, secret: &str| {
        let mut chain = chain(id.into(), secret);
        let key = chain.keys.get_mut(&id.into()).unwrap();
        (key.send_id, key.recv_id) = (Some(id), Some(id));
        chain
    };
    let mut lab = Lab::new();
    lab.set("c1 address 192.0.2.1");
    lab.set("c1 tcp-ao/key-chain RTR");
    lab.commit(0);
    lab.key_chain(1, "RTR", Some(chain(5, "five")));
    let mut dial = lab.dial();
    lab.key_chain(2, "RTR", Some(chain(4, "four")));
    assert_eq!(sent(&mut dial), ["closed"]);
    let mut dial = lab.dial();
    assert_eq!(
        dial.how.ao,
        Some(ResolvedAoKey {
            send_id: 4,
            recv_id: 4,
            ..key("four")
        })
    );
    lab.first_answer(2, &mut dial, &[a()]);

    let mut both = chain(4, "four");
    both.keys.extend(chain(3, "three").keys);
    lab.key_chain(3, "RTR", Some(both));
    assert_eq!(sent(&mut dial), ["key 3 of 2"]);
    lab.key_chain(4, "RTR", Some(chain(3, "three")));
    assert_eq!(sent(&mut dial), ["key 3 of 1"]);
    assert!(lab.dials().is_empty());
    assert_eq!(lab.table(), [format!("{A} c1")]);

    // Something else than the key with it: a new connection.
    lab.set("c1 source-address 192.0.2.9");
    lab.commit(5);
    assert_eq!(sent(&mut dial), ["closed"]);
    assert_eq!(lab.dials().len(), 1);
}

/// The key of a chain is its lowest key that TCP-AO can use... as a BGP
/// neighbor's is: the lowest key ID, or none when that one is short of
/// something.
#[test]
fn the_key_is_the_chain_s_first() {
    let mut lab = Lab::new();
    lab.set("c1 address 192.0.2.1");
    lab.set("c1 tcp-ao/key-chain RTR");
    lab.commit(0);
    assert_eq!(lab.asked(), ["register RTR"]);

    let mut two = chain(7, "seven");
    two.keys.extend(chain(3, "three").keys);
    lab.key_chain(1, "RTR", Some(two));
    assert_eq!(lab.dial().how.ao, Some(key("three")));

    // MD5 is no algorithm of TCP-AO.
    let mut md5 = chain(1, "one");
    md5.keys.get_mut(&1).unwrap().algo = Some(CryptoAlgorithm::Md5);
    md5.keys.extend(chain(3, "three").keys);
    lab.key_chain(2, "RTR", Some(md5));
    assert!(lab.dials().is_empty());
    assert_eq!(lab.standing("c1"), "idle (key-chain RTR has no usable key)");
}

/// The policy task is asked about a chain once, however many caches name
/// it, and until the last of them does not.
#[test]
fn a_key_chain_is_asked_about_while_a_cache_names_it() {
    let mut lab = Lab::new();
    lab.set("c1 address 192.0.2.1");
    lab.set("c1 tcp-ao/key-chain RTR");
    lab.set("c2 address 192.0.2.2");
    lab.set("c2 tcp-ao/key-chain RTR");
    lab.set("c3 address 192.0.2.3");
    lab.set("c3 tcp-ao/key-chain OTHER");
    lab.commit(0);
    assert_eq!(lab.asked(), ["register OTHER", "register RTR"]);

    // One answer starts both caches of the chain, and only them.
    lab.key_chain(1, "RTR", Some(chain(1, "secret")));
    let remotes: Vec<String> = lab.dials().iter().map(|d| d.remote.to_string()).collect();
    assert_eq!(remotes, ["192.0.2.1:323", "192.0.2.2:323"]);

    // A commit that changes no chain asks nothing.
    lab.set("c1 retry-interval 30");
    lab.commit(2);
    assert_eq!(lab.asked(), NONE);

    lab.delete("c1");
    lab.commit(3);
    assert_eq!(lab.asked(), NONE);
    assert!(lab.rpki.key_chains.contains_key("RTR"));
    lab.delete("c2");
    lab.commit(4);
    assert_eq!(lab.asked(), ["unregister RTR"]);
    assert!(!lab.rpki.key_chains.contains_key("RTR"));
}

/// A connection that could not be attempted is not a query that failed:
/// it is tried again in five seconds, not after the Retry interval.
#[test]
fn a_connection_that_could_not_be_attempted_is_tried_again_soon() {
    let mut lab = Lab::new();
    lab.set("c1 address 192.0.2.1");
    lab.commit(0);
    let dial = lab.dial();
    let why = "connect failed: Network is unreachable (os error 101)";
    lab.event(0, &dial, ConnEvent::Undialed(why.to_string()));
    assert_eq!(lab.state("c1"), State::Retry);
    assert_eq!(lab.rpki.deadline(), Some(lab.at(5)));
    let stats = &lab.rpki.caches["c1"].session.stats;
    assert_eq!(stats.failures, 1);
    assert_eq!(stats.last_error, Some((lab.at(0), why.to_string())));
    lab.tick(4);
    assert!(lab.dials().is_empty());
    lab.tick(5);
    let dial = lab.dial();

    // One the cache did not take waits the Retry interval out: 600 s
    // until the cache has sent its own.
    lab.event(5, &dial, ConnEvent::Lost("connect failed: refused".into()));
    assert_eq!(lab.rpki.deadline(), Some(lab.at(605)));
    lab.tick(605);
    let dial = lab.dial();

    // A Retry interval under five seconds is not made longer.
    lab.set("c1 retry-interval 2");
    lab.commit(605);
    lab.event(606, &dial, ConnEvent::Undialed(why.to_string()));
    assert_eq!(lab.rpki.deadline(), Some(lab.at(608)));
}

#[test]
fn show_names_the_sources_and_the_caches() {
    let mut lab = Lab::new();
    lab.synced("rtr1", "192.0.2.1", 0, &[a(), c()]);
    lab.rpki
        .set_statics_for_test(&[("192.0.2.0/24", 24, 65001)]);
    lab.set("rtr2");
    lab.commit(0);
    lab.set("rtr3 address 2001:db8::3");
    lab.set("rtr3 port 8282");
    lab.set("rtr3 retry-interval 30");
    lab.commit(89);
    let d3 = lab.dial();
    lab.event(90, &d3, ConnEvent::Lost("connect failed: refused".into()));

    assert_eq!(
        lab.show("/show/rpki/table", &[], false),
        "Prefix         Max  Origin AS   Source\n\
         192.0.2.0/24    24  65001       rtr1,static\n\
         2001:db8::/32   48  65003       rtr1\n"
    );
    assert_eq!(
        lab.show(
            "/show/rpki/prefix/origin-as",
            &["192.0.2.0/24", "65001"],
            false
        ),
        "Route 192.0.2.0/24 from AS 65001: valid\n\
         Prefix        Max  Origin AS   Source       Result\n\
         192.0.2.0/24   24  65001       rtr1,static  match\n"
    );
    let json: serde_json::Value =
        serde_json::from_str(&lab.show("/show/rpki/table", &[], true)).unwrap();
    assert_eq!(json[0]["sources"], serde_json::json!(["rtr1", "static"]));
    assert_eq!(json[1]["sources"], serde_json::json!(["rtr1"]));

    assert_eq!(
        show::summary(&lab.rpki, lab.at(100), false).unwrap(),
        "RPKI validation database\n\
         \x20 VRPs: 2 (IPv4 1, IPv6 1)\n\
         \x20 ASPA records: 0\n\
         \x20 Sources:\n\
         \x20   rtr1: 2, synced\n\
         \x20   rtr2: 0, idle (no address)\n\
         \x20   rtr3: 0, retry\n\
         \x20   static: 1\n\
         \x20 Last change: 00:01:40 ago, 2 added, 0 removed\n"
    );
    let json: serde_json::Value =
        serde_json::from_str(&show::summary(&lab.rpki, lab.at(100), true).unwrap()).unwrap();
    assert_eq!(
        json["sources"],
        serde_json::json!([
            {"source": "rtr1", "vrps": 2, "aspas": 0, "state": "synced"},
            {"source": "rtr2", "vrps": 0, "aspas": 0, "state": "idle (no address)"},
            {"source": "rtr3", "vrps": 0, "aspas": 0, "state": "retry"},
            {"source": "static", "vrps": 1, "aspas": 0},
        ])
    );

    assert_eq!(
        show::caches(&lab.rpki, None, lab.at(100), false).unwrap(),
        "RPKI cache rtr1\n\
         \x20 Address: 192.0.2.1, port 323\n\
         \x20 State: synced, for 00:01:40\n\
         \x20 Protocol version: 2\n\
         \x20 Session ID: 7, serial: 1\n\
         \x20 VRPs: 2 (IPv4 1, IPv6 1)\n\
         \x20 ASPA records: 0 (provider ASes 0)\n\
         \x20 Intervals in seconds:\n\
         \x20             Configured  Received  In use  Remaining\n\
         \x20   Refresh            -       300     300   00:03:20\n\
         \x20   Retry              -        60      60          -\n\
         \x20   Expire             -       900     900   00:13:20\n\
         \x20 Last End of Data: 00:01:40 ago\n\
         \x20 Connections: 1, Reset Queries: 1, Serial Queries: 0\n\
         \x20 Failures: 0, flushes: 0\n\
         \x20 Last error: none\n\
         \n\
         RPKI cache rtr2\n\
         \x20 Address: not configured\n\
         \x20 State: idle (no address), for 00:01:40\n\
         \x20 Protocol version: 2\n\
         \x20 Session ID: none\n\
         \x20 VRPs: 0 (IPv4 0, IPv6 0)\n\
         \x20 ASPA records: 0 (provider ASes 0)\n\
         \x20 Intervals in seconds:\n\
         \x20             Configured  Received  In use  Remaining\n\
         \x20   Refresh            -         -    3600          -\n\
         \x20   Retry              -         -     600          -\n\
         \x20   Expire             -         -    7200          -\n\
         \x20 Last End of Data: never\n\
         \x20 Connections: 0, Reset Queries: 0, Serial Queries: 0\n\
         \x20 Failures: 0, flushes: 0\n\
         \x20 Last error: none\n\
         \n\
         RPKI cache rtr3\n\
         \x20 Address: 2001:db8::3, port 8282\n\
         \x20 State: retry, for 00:00:10\n\
         \x20 Protocol version: 2\n\
         \x20 Session ID: none\n\
         \x20 VRPs: 0 (IPv4 0, IPv6 0)\n\
         \x20 ASPA records: 0 (provider ASes 0)\n\
         \x20 Intervals in seconds:\n\
         \x20             Configured  Received  In use  Remaining\n\
         \x20   Refresh            -         -    3600          -\n\
         \x20   Retry             30         -      30   00:00:20\n\
         \x20   Expire             -         -    7200          -\n\
         \x20 Last End of Data: never\n\
         \x20 Connections: 0, Reset Queries: 0, Serial Queries: 0\n\
         \x20 Failures: 1, flushes: 0\n\
         \x20 Last error: 00:00:10 ago, connect failed: refused\n"
    );

    // One cache by name, and a name there is no cache of.
    let one = show::caches(&lab.rpki, Some("rtr2"), lab.at(100), false).unwrap();
    assert!(one.starts_with("RPKI cache rtr2\n"), "{one}");
    assert!(!one.contains("rtr1") && !one.contains("rtr3"), "{one}");
    assert_eq!(
        show::caches(&lab.rpki, Some("rtr9"), lab.at(100), false).unwrap(),
        "% RPKI cache rtr9 is not configured\n"
    );
    assert_eq!(
        show::caches(&lab.rpki, Some("rtr9"), lab.at(100), true).unwrap(),
        "[]"
    );

    // While it waits to retry, the Retry interval is the one that runs.
    let json: serde_json::Value =
        serde_json::from_str(&show::caches(&lab.rpki, Some("rtr3"), lab.at(100), true).unwrap())
            .unwrap();
    assert_eq!(
        json,
        serde_json::json!([{
            "name": "rtr3",
            "address": "2001:db8::3",
            "port": 8282,
            "state": "retry",
            "state_seconds": 10,
            "protocol_version": 2,
            "vrps": {"total": 0, "ipv4": 0, "ipv6": 0},
            "aspas": {"records": 0, "provider_ases": 0},
            "refresh": {"in_use": 3600},
            "retry": {"configured": 30, "in_use": 30, "remaining": 20},
            "expire": {"in_use": 7200},
            "connections": 0,
            "reset_queries": 0,
            "serial_queries": 0,
            "failures": 1,
            "flushes": 0,
            "last_error": {"seconds_ago": 10, "text": "connect failed: refused"},
        }])
    );
    let json: serde_json::Value =
        serde_json::from_str(&show::caches(&lab.rpki, Some("rtr1"), lab.at(100), true).unwrap())
            .unwrap();
    assert_eq!(
        json,
        serde_json::json!([{
            "name": "rtr1",
            "address": "192.0.2.1",
            "port": 323,
            "state": "synced",
            "state_seconds": 100,
            "protocol_version": 2,
            "session_id": 7,
            "serial": 1,
            "vrps": {"total": 2, "ipv4": 1, "ipv6": 1},
            "aspas": {"records": 0, "provider_ases": 0},
            "refresh": {"received": 300, "in_use": 300, "remaining": 200},
            "retry": {"received": 60, "in_use": 60},
            "expire": {"received": 900, "in_use": 900, "remaining": 800},
            "last_end_of_data_seconds_ago": 100,
            "connections": 1,
            "reset_queries": 1,
            "serial_queries": 0,
            "failures": 0,
            "flushes": 0,
        }])
    );
}

/// How a cache is reached, in `show rpki cache`: the VRF, the source
/// address, and of `tcp-ao` the chain and the IDs of its key. The key
/// is not shown.
#[test]
fn show_says_how_a_cache_is_reached() {
    let mut lab = Lab::new();
    lab.set("rtr1 address 192.0.2.1");
    lab.set("rtr1 vrf mgmt");
    lab.set("rtr1 source-address 192.0.2.9");
    lab.set("rtr1 tcp-ao/key-chain RTR");
    lab.set("rtr1 tcp-ao/include-tcp-options false");
    lab.commit(0);
    let text = |lab: &Lab, secs: u64| {
        let all = show::caches(&lab.rpki, Some("rtr1"), lab.at(secs), false).unwrap();
        let upto = all
            .find("  Protocol version")
            .expect("the line after the state");
        all[..upto].to_string()
    };
    let json = |lab: &Lab, secs: u64| -> serde_json::Value {
        let all = show::caches(&lab.rpki, Some("rtr1"), lab.at(secs), true).unwrap();
        serde_json::from_str(&all).unwrap()
    };

    // The VRF is not there, and the chain has no key.
    assert_eq!(
        text(&lab, 10),
        "RPKI cache rtr1\n\
         \x20 Address: 192.0.2.1, port 323\n\
         \x20 VRF: mgmt\n\
         \x20 Source address: 192.0.2.9\n\
         \x20 TCP-AO: key-chain RTR, no usable key, TCP options not in the MAC\n\
         \x20 State: idle (vrf mgmt not ready), for 00:00:10\n"
    );
    let got = json(&lab, 10);
    assert_eq!(got[0]["vrf"], "mgmt");
    assert_eq!(got[0]["source_address"], "192.0.2.9");
    assert_eq!(
        got[0]["tcp_ao"],
        serde_json::json!({"key_chain": "RTR", "include_tcp_options": false})
    );
    assert_eq!(got[0]["state"], "idle (vrf mgmt not ready)");
    assert_eq!(
        show::summary(&lab.rpki, lab.at(10), false).unwrap(),
        "RPKI validation database\n\
         \x20 VRPs: 0 (IPv4 0, IPv6 0)\n\
         \x20 ASPA records: 0\n\
         \x20 Sources:\n\
         \x20   rtr1: 0, idle (vrf mgmt not ready)\n\
         \x20   static: 0\n\
         \x20 Last change: never\n"
    );

    // The VRF is: what it waits for now is said, and since when.
    lab.vrf_add(20, "mgmt", 100, 7);
    assert_eq!(
        text(&lab, 25),
        "RPKI cache rtr1\n\
         \x20 Address: 192.0.2.1, port 323\n\
         \x20 VRF: mgmt\n\
         \x20 Source address: 192.0.2.9\n\
         \x20 TCP-AO: key-chain RTR, no usable key, TCP options not in the MAC\n\
         \x20 State: idle (key-chain RTR has no usable key), for 00:00:05\n"
    );

    // The key: its IDs, and nothing of the key itself.
    lab.key_chain(30, "RTR", Some(chain(1, "a-secret-not-to-be-shown")));
    lab.delete("rtr1 tcp-ao/include-tcp-options false");
    lab.commit(30);
    assert_eq!(
        text(&lab, 31),
        "RPKI cache rtr1\n\
         \x20 Address: 192.0.2.1, port 323\n\
         \x20 VRF: mgmt\n\
         \x20 Source address: 192.0.2.9\n\
         \x20 TCP-AO: key-chain RTR, send-id 5, recv-id 6\n\
         \x20 State: connecting, for 00:00:01\n"
    );
    let got = json(&lab, 31);
    assert_eq!(
        got[0]["tcp_ao"],
        serde_json::json!({
            "key_chain": "RTR",
            "include_tcp_options": true,
            "send_id": 5,
            "recv_id": 6,
        })
    );
    for all in [
        show::caches(&lab.rpki, None, lab.at(31), false).unwrap(),
        show::caches(&lab.rpki, None, lab.at(31), true).unwrap(),
    ] {
        assert!(!all.contains("a-secret"), "{all}");
    }

    // `tcp-ao` and no chain named.
    lab.delete("rtr1 tcp-ao/key-chain RTR");
    lab.set("rtr1 tcp-ao");
    lab.commit(40);
    assert_eq!(
        text(&lab, 40),
        "RPKI cache rtr1\n\
         \x20 Address: 192.0.2.1, port 323\n\
         \x20 VRF: mgmt\n\
         \x20 Source address: 192.0.2.9\n\
         \x20 TCP-AO: no key-chain, no usable key\n\
         \x20 State: idle (tcp-ao has no key-chain), for 00:00:00\n"
    );

    // None of the three: none of the three lines.
    lab.delete("rtr1 tcp-ao");
    lab.delete("rtr1 vrf mgmt");
    lab.delete("rtr1 source-address 192.0.2.9");
    lab.commit(50);
    assert_eq!(
        text(&lab, 50),
        "RPKI cache rtr1\n\
         \x20 Address: 192.0.2.1, port 323\n\
         \x20 State: connecting, for 00:00:00\n"
    );
    let got = json(&lab, 50);
    for key in ["vrf", "source_address", "tcp_ao"] {
        assert!(got[0].get(key).is_none(), "{key}");
    }
}

#[test]
fn show_with_no_cache() {
    let lab = Lab::new();
    assert_eq!(
        show::caches(&lab.rpki, None, lab.at(0), false).unwrap(),
        "No RPKI cache is configured\n"
    );
    assert_eq!(
        show::caches(&lab.rpki, None, lab.at(0), true).unwrap(),
        "[]"
    );
    // The command as the task answers it.
    assert_eq!(
        lab.show("/show/rpki/cache", &[], false),
        "No RPKI cache is configured\n"
    );
    assert_eq!(
        lab.show("/show/rpki/cache", &["rtr1"], false),
        "% RPKI cache rtr1 is not configured\n"
    );
}

/// Run `test` on a runtime of its own, and fail when it is not done in
/// thirty seconds of real time. A task that spins — a timer that is due
/// and is never taken — leaves a current-thread runtime no turn for the
/// test, and a test that waits for what never comes has no end: either
/// would hang where it should fail.
pub(crate) fn on_a_runtime_of_its_own<F, Fut>(paused: bool, test: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    use std::sync::mpsc::RecvTimeoutError;

    let (done, wait) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let mut builder = tokio::runtime::Builder::new_current_thread();
        builder.enable_all();
        if paused {
            builder.start_paused(true);
        }
        builder.build().unwrap().block_on(test());
        let _ = done.send(());
    });
    match wait.recv_timeout(Duration::from_secs(30)) {
        Ok(()) => thread.join().unwrap(),
        Err(RecvTimeoutError::Timeout) => {
            panic!("not done in 30 seconds: the task spins, or what the test waits for never comes")
        }
        // The test failed: its own panic is the one to show.
        Err(RecvTimeoutError::Disconnected) => {
            if let Err(panic) = thread.join() {
                std::panic::resume_unwind(panic);
            }
        }
    }
}

/// The task as it runs: its event loop takes the connections' events
/// and keeps the sessions' timers, on the clock of the runtime.
#[test]
fn the_task_runs_its_caches_by_the_clock() {
    on_a_runtime_of_its_own(true, by_the_clock);
}

async fn by_the_clock() {
    use crate::config::{CommandPath, ConfigRequest, DisplayRequest};

    fn cp(name: &str, ymatch: i32) -> CommandPath {
        CommandPath {
            name: name.to_string(),
            ymatch,
            ..Default::default()
        }
    }

    async fn table(show: &mpsc::UnboundedSender<DisplayRequest>) -> String {
        let (resp, mut rx) = mpsc::channel(1);
        let paths = vec![cp("show", 0), cp("rpki", 0), cp("table", 0)];
        show.send(DisplayRequest {
            paths,
            json: false,
            resp,
        })
        .unwrap();
        rx.recv().await.unwrap()
    }

    async fn dialed(dials: &Dials) -> Dial {
        for _ in 0..1000 {
            if let Some(dial) = dials.lock().unwrap().pop() {
                return dial;
            }
            tokio::task::yield_now().await;
        }
        panic!("no connection asked for");
    }

    let (mut rpki, dials) = rpki();
    let (cm, show) = (rpki.cm.tx.clone(), rpki.show.tx.clone());
    tokio::spawn(async move { rpki.event_loop().await });

    // set rpki cache c1 address 192.0.2.1
    let line = vec![
        cp("rpki", 0),
        cp("cache", 2),
        cp("c1", 3),
        cp("address", 4),
        cp("192.0.2.1", 5),
    ];
    cm.send(ConfigRequest::new(line, ConfigOp::Set)).unwrap();
    cm.send(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd))
        .unwrap();
    let mut dial = dialed(&dials).await;
    assert_eq!(dial.remote, "192.0.2.1:323".parse().unwrap());

    // The connection's events come in through the queue.
    let v2 = |pdu| Packet::new(Version::V2, pdu);
    dial.events.send((dial.id, ConnEvent::Open)).await.unwrap();
    assert!(matches!(
        dial.rx.recv().await,
        Some(ConnCmd::Send(packet)) if packet == v2(Pdu::ResetQuery)
    ));
    let pdus = vec![v2(response(7)), v2(announce(a())), v2(end(7, 1))];
    dial.events
        .send((dial.id, ConnEvent::Pdus(pdus)))
        .await
        .unwrap();
    for _ in 0..1000 {
        if table(&show).await.contains("192.0.2.0/24") {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(table(&show).await.contains("192.0.2.0/24"));
    let synced = tokio::time::Instant::now();

    // The Refresh interval: the task asks by itself.
    let query = dial.rx.recv().await;
    assert_eq!(synced.elapsed(), Duration::from_secs(300));
    assert!(matches!(
        query,
        Some(ConnCmd::Send(packet)) if packet == v2(Pdu::SerialQuery { session_id: 7, serial: 1 })
    ));

    // No answer: a minute later the connection is closed.
    assert!(dial.rx.recv().await.is_none());
    assert_eq!(synced.elapsed(), Duration::from_secs(360));

    // The Retry interval: a new connection.
    let again = dialed_at(&dials).await;
    let after = synced.elapsed();
    assert!(
        (Duration::from_secs(420)..Duration::from_secs(421)).contains(&after),
        "{after:?}"
    );
    assert_ne!(again.id, dial.id);

    // And with the cache still silent, the Expire interval: the data is
    // gone.
    assert!(table(&show).await.contains("192.0.2.0/24"));
    tokio::time::sleep_until(synced + Duration::from_secs(899)).await;
    assert!(table(&show).await.contains("192.0.2.0/24"));
    tokio::time::sleep_until(synced + Duration::from_secs(901)).await;
    assert_eq!(table(&show).await, "No VRPs\n");

    /// The next connection asked for, waited for on the clock for up to
    /// an hour of it.
    async fn dialed_at(dials: &Dials) -> Dial {
        for _ in 0..36_000 {
            if let Some(dial) = dials.lock().unwrap().pop() {
                return dial;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no connection asked for in an hour");
    }
}

/// The whole of it over TCP: the task, its connector, and a cache that
/// is a listener on the loopback.
/// The task with the RIB and the policy task beside it, as in the
/// daemon: a cache in a VRF under TCP-AO has its session when the RIB
/// has told of the VRF and the policy task of a key of the chain.
#[test]
fn the_task_hears_the_rib_and_the_policy_task() {
    on_a_runtime_of_its_own(false, with_the_rib_and_the_policy_task);
}

async fn with_the_rib_and_the_policy_task() {
    use crate::config::{CommandPath, ConfigRequest};

    // A line of configuration as the manager sends it: `=` before a
    // word that is the value of the key or the leaf before it.
    fn line(words: &str) -> Vec<CommandPath> {
        let (mut list, mut out) = (false, Vec::new());
        for word in words.split_whitespace() {
            let (name, ymatch) = match word.strip_prefix('=') {
                Some(value) if list => (value, 3),
                Some(value) => (value, 5),
                None => {
                    list = matches!(word, "cache" | "key-chain" | "key");
                    let leaf = !list && !matches!(word, "rpki" | "key-chains" | "key-string");
                    (
                        word,
                        if list {
                            2
                        } else if leaf {
                            4
                        } else {
                            0
                        },
                    )
                }
            };
            out.push(CommandPath {
                name: name.to_string(),
                ymatch,
                ..Default::default()
            });
        }
        out
    }

    fn commit(to: &mpsc::UnboundedSender<ConfigRequest>, op: ConfigOp, lines: &[&str]) {
        for words in lines {
            to.send(ConfigRequest::new(line(words), op)).unwrap();
        }
        to.send(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd))
            .unwrap();
    }

    /// The connection the task asks for, or `None` when it asks for none
    /// in a while.
    async fn dialed(dials: &Dials) -> Option<Dial> {
        for _ in 0..40 {
            if let Some(dial) = dials.lock().unwrap().pop() {
                return Some(dial);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        None
    }

    let policy = policy::Policy::new();
    let (policy_tx, policy_cm) = (policy.tx.clone(), policy.cm.tx.clone());
    policy::serve(policy);

    let (connector, dials) = recorder();
    let mut rpki = Rpki::with_connector(connector);
    let (rib_tx, rib_rx) = mpsc::unbounded_channel();
    rpki.rib_attach(rib_rx);
    rpki.policy_attach(policy_tx);
    let cm = rpki.cm.tx.clone();
    tokio::spawn(async move { rpki.event_loop().await });

    commit(
        &cm,
        ConfigOp::Set,
        &[
            "rpki cache =c1 address =192.0.2.1",
            "rpki cache =c1 vrf =mgmt",
            "rpki cache =c1 tcp-ao key-chain =RTR",
        ],
    );
    // No VRF, no chain.
    assert!(dialed(&dials).await.is_none());

    // What else the RIB tells its subscribers is not for this task.
    rib_tx.send(RibRx::EoR).unwrap();
    rib_tx
        .send(RibRx::VrfAdd {
            name: "mgmt".to_string(),
            table_id: 100,
            ifindex: 7,
        })
        .unwrap();
    // No chain.
    assert!(dialed(&dials).await.is_none());

    // The chain is made after the cache that names it: the policy task
    // tells of it, as the task asked it to.
    let chain = [
        "key-chains key-chain =RTR",
        "key-chains key-chain =RTR key =1",
        "key-chains key-chain =RTR key =1 crypto-algorithm =hmac-sha-1",
        "key-chains key-chain =RTR key =1 key-string keystring =secret",
        "key-chains key-chain =RTR key =1 send-id =5",
        "key-chains key-chain =RTR key =1 recv-id =6",
    ];
    commit(&policy_cm, ConfigOp::Set, &chain);
    let dial = dialed(&dials).await.expect("dialed");
    assert_eq!(dial.remote, "192.0.2.1:323".parse().unwrap());
    assert_eq!(dial.how.vrf, Some(device("mgmt", 100, 7)));
    assert_eq!(dial.how.ao, Some(key("secret")));

    // Another key string: a connection under it.
    commit(
        &policy_cm,
        ConfigOp::Set,
        &["key-chains key-chain =RTR key =1 key-string keystring =changed"],
    );
    let mut dial = dialed(&dials).await.expect("dialed under the new key");
    assert_eq!(dial.how.ao, Some(key("changed")));

    // The chain is deleted: the connection is given up, and there is no
    // session, whatever the VRF does. Back: one again.
    commit(&policy_cm, ConfigOp::Delete, &["key-chains key-chain =RTR"]);
    let given_up = tokio::time::timeout(Duration::from_secs(5), dial.rx.recv()).await;
    assert!(matches!(given_up, Ok(None)), "{given_up:?}");
    rib_tx
        .send(RibRx::VrfAdd {
            name: "mgmt".to_string(),
            table_id: 100,
            ifindex: 9,
        })
        .unwrap();
    assert!(dialed(&dials).await.is_none());
    commit(&policy_cm, ConfigOp::Set, &chain);
    let dial = dialed(&dials).await.expect("dialed again");
    assert_eq!(dial.how.vrf, Some(device("mgmt", 100, 9)));
    assert_eq!(dial.how.ao, Some(key("secret")));

    // A second cache that names the chain: the task has it.
    commit(
        &cm,
        ConfigOp::Set,
        &[
            "rpki cache =c2 address =192.0.2.2",
            "rpki cache =c2 tcp-ao key-chain =RTR",
        ],
    );
    let dial = dialed(&dials).await.expect("the second cache dialed");
    assert_eq!(dial.remote, "192.0.2.2:323".parse().unwrap());
    assert_eq!(dial.how.ao, Some(key("secret")));

    // A chain that is there before a cache names it: the policy task
    // tells of it when it is asked.
    let other: Vec<String> = chain
        .iter()
        .map(|line| line.replace("=RTR", "=OTHER").replace("=secret", "=other"))
        .collect();
    let other: Vec<&str> = other.iter().map(String::as_str).collect();
    commit(&policy_cm, ConfigOp::Set, &other);
    commit(
        &cm,
        ConfigOp::Set,
        &[
            "rpki cache =c3 address =192.0.2.3",
            "rpki cache =c3 tcp-ao key-chain =OTHER",
        ],
    );
    let dial = dialed(&dials).await.expect("the third cache dialed");
    assert_eq!(dial.remote, "192.0.2.3:323".parse().unwrap());
    assert_eq!(dial.how.ao, Some(key("other")));

    // The VRF goes: its cache has no session when it is cleared, the
    // others have.
    rib_tx
        .send(RibRx::VrfDel {
            name: "mgmt".to_string(),
        })
        .unwrap();
    assert!(dialed(&dials).await.is_none());
    let clear = vec![
        CommandPath {
            name: "clear".to_string(),
            ..Default::default()
        },
        CommandPath {
            name: "rpki".to_string(),
            ..Default::default()
        },
        CommandPath {
            name: "cache".to_string(),
            ..Default::default()
        },
    ];
    cm.send(ConfigRequest::new(clear, ConfigOp::Clear)).unwrap();
    let mut remotes = Vec::new();
    while let Some(dial) = dialed(&dials).await {
        remotes.push(dial.remote.to_string());
    }
    remotes.sort();
    assert_eq!(remotes, ["192.0.2.2:323", "192.0.2.3:323"]);
}

#[test]
fn a_cache_over_tcp() {
    on_a_runtime_of_its_own(false, over_tcp);
}

async fn over_tcp() {
    use bytes::BytesMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::config::{CommandPath, ConfigRequest};

    fn cp(name: &str, ymatch: i32) -> CommandPath {
        CommandPath {
            name: name.to_string(),
            ymatch,
            ..Default::default()
        }
    }

    fn line(leaf: &str, value: &str) -> Vec<CommandPath> {
        vec![
            cp("rpki", 0),
            cp("cache", 2),
            cp("c1", 3),
            cp(leaf, 4),
            cp(value, 5),
        ]
    }

    fn wire(pdus: &[Pdu]) -> BytesMut {
        let mut out = BytesMut::new();
        for pdu in pdus {
            Packet::new(Version::V2, pdu.clone()).emit(&mut out);
        }
        out
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut rpki = Rpki::for_test();
    let cm = rpki.cm.tx.clone();
    let db = rpki.db.clone();
    let (tx, mut told) = mpsc::unbounded_channel();
    rpki.tx
        .send(Message::Subscribe {
            who: "bgp".to_string(),
            tx,
        })
        .unwrap();
    tokio::spawn(async move { rpki.event_loop().await });
    assert_eq!(told.recv().await, Some(RpkiRx::ChangedAll));
    assert_eq!(told.recv().await, Some(RpkiRx::AspaChangedAll));

    cm.send(ConfigRequest::new(
        line("address", "127.0.0.1"),
        ConfigOp::Set,
    ))
    .unwrap();
    cm.send(ConfigRequest::new(
        line("port", &port.to_string()),
        ConfigOp::Set,
    ))
    .unwrap();
    cm.send(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd))
        .unwrap();

    let (mut cache, _) = listener.accept().await.unwrap();
    let mut query = [0u8; 8];
    cache.read_exact(&mut query).await.unwrap();
    assert_eq!(&query[..], &wire(&[Pdu::ResetQuery])[..]);
    cache
        .write_all(&wire(&[
            response(7),
            announce(a()),
            announce(c()),
            end(7, 1),
        ]))
        .await
        .unwrap();
    // The commit of the cache came first: something now feeds the ASPA
    // table, and the routes are verified against it.
    assert_eq!(told.recv().await, Some(RpkiRx::AspaChangedAll));
    assert_eq!(
        told.recv().await,
        Some(changed(&["192.0.2.0/24"], &["2001:db8::/32"]))
    );
    assert_eq!(
        db.validate("192.0.2.0/24".parse().unwrap(), OriginAs::As(65001)),
        RpkiState::Valid
    );

    // A Serial Notify draws a Serial Query; its answer takes one VRP
    // out.
    cache.write_all(&wire(&[notify(7, 2)])).await.unwrap();
    let mut query = [0u8; 12];
    cache.read_exact(&mut query).await.unwrap();
    assert_eq!(
        &query[..],
        &wire(&[Pdu::SerialQuery {
            session_id: 7,
            serial: 1
        }])[..]
    );
    cache
        .write_all(&wire(&[response(7), withdraw(a()), end(7, 2)]))
        .await
        .unwrap();
    assert_eq!(told.recv().await, Some(changed(&["192.0.2.0/24"], &[])));
    assert_eq!(
        db.validate("192.0.2.0/24".parse().unwrap(), OriginAs::As(65001)),
        RpkiState::NotFound
    );

    // A PDU of no known type: the Error Report, and the connection
    // closed behind it.
    cache.write_all(&[2u8, 99, 0, 0, 0, 0, 0, 8]).await.unwrap();
    let mut rest = Vec::new();
    cache.read_to_end(&mut rest).await.unwrap();
    let report = Packet::parse(&rest).unwrap();
    assert_eq!(report.version, Version::V2);
    match report.pdu {
        Pdu::ErrorReport(report) => {
            assert_eq!(report.code, 5);
            assert_eq!(report.pdu, [2u8, 99, 0, 0, 0, 0, 0, 8]);
        }
        other => panic!("{other:?}"),
    }
    // A fatal error in a version 2 session: the data goes with it.
    assert_eq!(told.recv().await, Some(changed(&[], &["2001:db8::/32"])));
    assert_eq!(
        db.validate("2001:db8::/32".parse().unwrap(), OriginAs::As(65003)),
        RpkiState::NotFound
    );
}

/// AS `customer` names `providers`: an ASPA PDU, as a version 2 cache
/// sends it.
fn aspa(customer: u32, providers: &[u32]) -> Pdu {
    Pdu::Aspa(rtr_packet::Aspa {
        announce: true,
        customer,
        providers: providers.to_vec(),
    })
}

/// The cache has no record for `customer` any more.
fn no_aspa(customer: u32) -> Pdu {
    Pdu::Aspa(rtr_packet::Aspa {
        announce: false,
        customer,
        providers: Vec::new(),
    })
}

impl Lab {
    /// The ASPA records in effect: `customer: providers (sources)`.
    fn aspas(&self) -> Vec<String> {
        let table = self.rpki.db.aspa();
        table
            .iter()
            .map(|entry| {
                let providers: Vec<String> = entry.providers.iter().map(u32::to_string).collect();
                let configured = entry.sources() & SOURCE_STATIC != 0;
                let sources: Vec<&str> = self
                    .rpki
                    .caches
                    .values()
                    .filter(|cache| entry.sources() & cache.source != 0)
                    .map(|cache| cache.name.as_str())
                    .chain(configured.then_some("static"))
                    .collect();
                format!(
                    "{}: {} ({})",
                    entry.customer,
                    providers.join(" "),
                    sources.join(",")
                )
            })
            .collect()
    }

    /// One line of `rpki aspa customer`: a customer AS, or a customer
    /// AS, `provider` and a provider AS.
    fn aspa_line(&mut self, words: &str, op: ConfigOp) {
        let mut words: VecDeque<String> = words.split_whitespace().map(String::from).collect();
        let path = match words.len() {
            1 => "/rpki/aspa/customer".to_string(),
            _ => format!("/rpki/aspa/customer/{}", words.remove(1).unwrap()),
        };
        self.rpki.aspa_line(&path, Args(words), op);
    }

    /// The ASPA records and the provider ASes the task counts for the
    /// cache `name`.
    fn aspa_counts(&self, name: &str) -> (usize, usize) {
        let cache = &self.rpki.caches[name];
        (cache.aspas, cache.providers)
    }

    /// A cache `name` at `address`, configured and synced at `secs` with
    /// the ASPA records `aspas`, under Session ID 7 and serial 1.
    fn synced_with_aspas(
        &mut self,
        name: &str,
        address: &str,
        secs: u64,
        aspas: &[(u32, &[u32])],
    ) -> Dial {
        self.set(&format!("{name} address {address}"));
        self.commit(secs);
        let mut dial = self.dial();
        self.open(secs, &dial);
        assert_eq!(sent(&mut dial), ["send v2 Reset Query"]);
        let mut pdus = vec![response(7)];
        pdus.extend(
            aspas
                .iter()
                .map(|(customer, providers)| aspa(*customer, providers)),
        );
        pdus.push(end(7, 1));
        self.pdus(secs, &dial, pdus);
        assert_eq!(self.state(name), State::Synced);
        dial
    }
}

/// 8210bis §5.12 and §10: the ASPA records of a version 2 cache are in
/// the table from its End of Data on, each under the cache's name, and
/// what is in effect for a customer AS is what any cache names for it.
#[test]
fn the_aspa_records_of_the_caches_are_in_the_table() {
    let mut lab = Lab::new();
    let mut d1 = lab.synced_with_aspas(
        "c1",
        "192.0.2.1",
        0,
        &[(64496, &[64497, 64498]), (64499, &[0])],
    );
    assert_eq!(lab.aspas(), ["64496: 64497 64498 (c1)", "64499: 0 (c1)"]);
    assert_eq!(lab.aspa_counts("c1"), (2, 3));
    // An ASPA record is no VRP: origin validation has nothing new.
    assert_eq!(lab.table(), NONE);
    assert_eq!(lab.told(), []);
    // The cache is a source of ASPA records from the commit that
    // configured it; its answer then names two customer ASes.
    assert_eq!(lab.told_aspa(), ["all", "64496 64499"]);

    // A second cache: a provider the first does not name, a provider
    // for the AS the first has AS 0 for, and a customer AS of its own.
    let d2 = lab.synced_with_aspas(
        "c2",
        "192.0.2.2",
        1,
        &[
            (64496, &[64498, 64500]),
            (64499, &[64497]),
            (64501, &[64497]),
        ],
    );
    assert_eq!(
        lab.aspas(),
        [
            "64496: 64497 64498 64500 (c1,c2)",
            "64499: 64497 (c1,c2)",
            "64501: 64497 (c2)",
        ]
    );
    assert_eq!(lab.aspa_counts("c1"), (2, 3));
    assert_eq!(lab.aspa_counts("c2"), (3, 4));
    assert_eq!(lab.told_aspa(), ["64496 64499 64501"]);

    // A delta: one record in the place of another, one gone, one new.
    lab.changes(
        2,
        &mut d1,
        1,
        vec![
            aspa(64496, &[64497]),
            no_aspa(64499),
            aspa(64502, &[64503, 64504]),
        ],
    );
    assert_eq!(
        lab.aspas(),
        [
            "64496: 64497 64498 64500 (c1,c2)",
            "64499: 64497 (c2)",
            "64501: 64497 (c2)",
            "64502: 64503 64504 (c1)",
        ]
    );
    assert_eq!(lab.aspa_counts("c1"), (2, 3));
    assert_eq!(lab.state("c1"), State::Synced);
    // What is in effect for 64496 and 64499 is as it was: the second
    // cache names all of it.
    assert_eq!(lab.told_aspa(), ["64502"]);

    // What `show rpki aspa` makes of it.
    assert_eq!(
        lab.show("/show/rpki/aspa", &[], false),
        "Customer AS  Providers          Source\n\
         64496        64497 64498 64500  c1,c2\n\
         64499        64497              c2\n\
         64501        64497              c2\n\
         64502        64503 64504        c1\n"
    );
    assert_eq!(
        lab.show("/show/rpki/aspa/customer", &["64496"], false),
        "ASPA record of AS 64496\n\
         \x20 Providers in effect: 64497 64498 64500\n\
         \x20 From c1: 64497\n\
         \x20 From c2: 64498 64500\n"
    );
    let json: serde_json::Value =
        serde_json::from_str(&lab.show("/show/rpki/aspa/customer", &["64496"], true)).unwrap();
    assert_eq!(
        json,
        serde_json::json!([{
            "customer_as": 64496,
            "providers": [64497, 64498, 64500],
            "sources": [
                { "source": "c1", "providers": [64497] },
                { "source": "c2", "providers": [64498, 64500] },
            ],
        }])
    );
    let summary = show::summary(&lab.rpki, lab.at(3), false).unwrap();
    assert!(summary.contains("\n  ASPA records: 4\n"), "{summary}");
    let json: serde_json::Value =
        serde_json::from_str(&show::summary(&lab.rpki, lab.at(3), true).unwrap()).unwrap();
    assert_eq!(json["aspas"], 4);
    assert_eq!(json["sources"][0]["aspas"], 2);
    assert_eq!(json["sources"][1]["aspas"], 3);
    let cache = show::caches(&lab.rpki, Some("c2"), lab.at(3), false).unwrap();
    assert!(
        cache.contains("\n  ASPA records: 3 (provider ASes 4)\n"),
        "{cache}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&show::caches(&lab.rpki, Some("c2"), lab.at(3), true).unwrap())
            .unwrap();
    assert_eq!(
        json[0]["aspas"],
        serde_json::json!({"records": 3, "provider_ases": 4})
    );

    // A cache taken out of the configuration takes its records along.
    lab.delete("c2");
    lab.commit(4);
    assert_eq!(
        lab.aspas(),
        ["64496: 64497 (c1)", "64502: 64503 64504 (c1)"]
    );
    drop(d2);
    assert_eq!(lab.told_aspa(), ["64496 64499 64501"]);

    // A full answer is all the cache has: what it does not name is gone.
    lab.pdus(5, &d1, vec![notify(7, 3)]);
    assert_eq!(sent(&mut d1), ["send v2 Serial Query session 7 serial 2"]);
    lab.pdus(5, &d1, vec![Pdu::CacheReset]);
    assert_eq!(sent(&mut d1), ["send v2 Reset Query"]);
    lab.pdus(
        5,
        &d1,
        vec![
            response(7),
            aspa(64502, &[64503]),
            aspa(64505, &[64497]),
            end(7, 3),
        ],
    );
    assert_eq!(lab.aspas(), ["64502: 64503 (c1)", "64505: 64497 (c1)"]);
    assert_eq!(lab.aspa_counts("c1"), (2, 2));
    assert_eq!(lab.told_aspa(), ["64496 64502 64505"]);
}

/// What takes a cache's VRPs takes its ASPA records: a fatal error in
/// its version 2 session, and the Expire interval.
#[test]
fn a_flush_takes_the_aspa_records_of_a_cache() {
    let mut lab = Lab::new();
    let mut dial = lab.synced_with_aspas("c1", "192.0.2.1", 0, &[(64496, &[64497])]);
    lab.changes(1, &mut dial, 1, vec![announce(a())]);
    assert_eq!(lab.aspas(), ["64496: 64497 (c1)"]);
    assert_eq!(lab.table(), [format!("{A} c1")]);
    lab.told();
    assert_eq!(lab.told_aspa(), ["all", "64496"]);

    // A withdrawal of a record the cache does not have (8210bis §12,
    // code 6).
    lab.pdus(2, &dial, vec![notify(7, 3)]);
    sent(&mut dial);
    lab.pdus(2, &dial, vec![response(7), no_aspa(64499)]);
    let said = sent(&mut dial);
    assert!(
        said[0].starts_with("close v2 Error Report 6 (Withdrawal of Unknown Record)"),
        "{said:?}"
    );
    assert_eq!(lab.state("c1"), State::Retry);
    assert_eq!(lab.aspas(), NONE);
    assert_eq!(lab.aspa_counts("c1"), (0, 0));
    assert_eq!(lab.table(), NONE);
    assert_eq!(lab.told(), [changed(&["192.0.2.0/24"], &[])]);
    // The cache is still configured. Its customer ASes have no record
    // now, which is not the same as nothing being verified.
    assert_eq!(lab.told_aspa(), ["64496"]);
    assert!(lab.rpki.db.aspa_active());

    // Expire.
    let mut lab = Lab::new();
    let dial = lab.synced_with_aspas("c1", "192.0.2.1", 0, &[(64496, &[64497])]);
    lab.lost(10, &dial);
    assert_eq!(lab.aspas(), ["64496: 64497 (c1)"]);
    lab.tick(899);
    assert_eq!(lab.aspas(), ["64496: 64497 (c1)"]);
    assert_eq!(lab.told_aspa(), ["all", "64496"]);
    lab.tick(900);
    assert_eq!(lab.aspas(), NONE);
    assert_eq!(lab.aspa_counts("c1"), (0, 0));
    assert_eq!(lab.told_aspa(), ["64496"]);
}

/// A cache that speaks version 1 has no ASPA records, and one that
/// comes back speaking it has none any more.
#[test]
fn a_version_1_answer_takes_the_place_of_the_aspa_records() {
    let mut lab = Lab::new();
    let dial = lab.synced_with_aspas("c1", "192.0.2.1", 0, &[(64496, &[64497])]);
    lab.lost(10, &dial);
    assert_eq!(lab.aspas(), ["64496: 64497 (c1)"]);
    // The Retry interval of the scripted cache.
    lab.tick(70);
    let mut again = lab.dial();
    lab.open(70, &again);
    assert_eq!(
        sent(&mut again),
        ["send v2 Serial Query session 7 serial 1"]
    );
    let v1 = |pdu| Packet::new(Version::V1, pdu);
    let refused = Pdu::ErrorReport(rtr_packet::ErrorReport::new(
        rtr_packet::ErrorCode::UnsupportedVersion,
        &[],
        "version 1 only",
    ));
    lab.event(70, &again, ConnEvent::Pdus(vec![v1(refused)]));
    // Asked again at once, in the cache's version.
    assert_eq!(sent(&mut again), ["closed"]);
    let mut lower = lab.dial();
    lab.open(70, &lower);
    assert_eq!(sent(&mut lower), ["send v1 Reset Query"]);
    assert_eq!(lab.rpki.caches["c1"].session.stats.failures, 1);
    // The records stay in use until the answer is whole.
    assert_eq!(lab.aspas(), ["64496: 64497 (c1)"]);
    lab.event(
        71,
        &lower,
        ConnEvent::Pdus(vec![v1(response(9)), v1(announce(a())), v1(end(9, 1))]),
    );
    assert_eq!(lab.state("c1"), State::Synced);
    assert_eq!(lab.aspas(), NONE);
    assert_eq!(lab.aspa_counts("c1"), (0, 0));
    assert_eq!(lab.table(), [format!("{A} c1")]);
    // The commit, the version 2 answer, and the version 1 answer that
    // took its place.
    assert_eq!(lab.told_aspa(), ["all", "64496", "64496"]);
    // Which version, and why it is not the one the cache was asked in.
    // It is no error of the session.
    let cache = show::caches(&lab.rpki, Some("c1"), lab.at(72), false).unwrap();
    assert!(
        cache.contains(
            "\n  Protocol version: 1 (the cache speaks version 1, not 2: \
             Unsupported Protocol Version (4): version 1 only)\n"
        ),
        "{cache}"
    );
    assert!(
        cache.contains("\n  Last error: 00:01:02 ago, the cache closed the connection\n"),
        "{cache}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&show::caches(&lab.rpki, Some("c1"), lab.at(72), true).unwrap())
            .unwrap();
    assert_eq!(json[0]["protocol_version"], 1);
    assert_eq!(
        json[0]["protocol_version_reason"],
        "the cache speaks version 1, not 2: Unsupported Protocol Version (4): version 1 only"
    );
}

/// 8210bis §10: the configuration is one more source of ASPA records.
/// What is in effect for a customer AS is what the configuration and
/// the caches name between them, and AS 0 from one of them gives way to
/// a provider from another (aspa-verification §5.3).
#[test]
fn a_configured_aspa_record_and_those_of_the_caches_are_one() {
    let mut lab = Lab::new();
    lab.aspa_line("64496 provider 64500", ConfigOp::Set);
    lab.aspa_line("64499 provider 0", ConfigOp::Set);
    lab.aspa_line("64501 provider 64497", ConfigOp::Set);
    assert_eq!(lab.aspas(), NONE, "nothing before the commit ends");
    lab.commit(0);
    assert_eq!(
        lab.aspas(),
        [
            "64496: 64500 (static)",
            "64499: 0 (static)",
            "64501: 64497 (static)",
        ]
    );
    // A configured ASPA record puts origin validation to no use.
    assert!(!lab.rpki.db.active());
    assert_eq!(lab.told(), []);
    // It does put the verification of AS_PATHs to use: the customer
    // ASes of the records, then every route.
    assert!(lab.rpki.db.aspa_active());
    assert_eq!(lab.told_aspa(), ["64496 64499 64501", "all"]);

    let mut dial = lab.synced_with_aspas(
        "c1",
        "192.0.2.1",
        1,
        &[(64496, &[64497]), (64499, &[64497]), (64502, &[0])],
    );
    assert_eq!(
        lab.aspas(),
        [
            "64496: 64497 64500 (c1,static)",
            "64499: 64497 (c1,static)",
            "64501: 64497 (static)",
            "64502: 0 (c1)",
        ]
    );
    // A cache beside the records brings nothing into use that was not.
    assert_eq!(lab.told_aspa(), ["64496 64499 64502"]);
    assert_eq!(
        lab.show("/show/rpki/aspa", &[], false),
        "Customer AS  Providers    Source\n\
         64496        64497 64500  c1,static\n\
         64499        64497        c1,static\n\
         64501        64497        static\n\
         64502        none (AS 0)  c1\n"
    );
    assert_eq!(
        lab.show("/show/rpki/aspa/customer", &["64499"], false),
        "ASPA record of AS 64499\n\
         \x20 Providers in effect: 64497\n\
         \x20 From c1: 64497\n\
         \x20 From static: none (AS 0)\n"
    );
    let json: serde_json::Value =
        serde_json::from_str(&show::summary(&lab.rpki, lab.at(2), true).unwrap()).unwrap();
    assert_eq!(json["aspas"], 4);
    assert_eq!(
        json["sources"],
        serde_json::json!([
            {"source": "c1", "vrps": 0, "aspas": 3, "state": "synced"},
            {"source": "static", "vrps": 0, "aspas": 3},
        ])
    );
    // The cache's count is of its own records.
    assert_eq!(lab.aspa_counts("c1"), (3, 3));

    // The configuration changes under the cache's records: a provider
    // more, a record less.
    lab.aspa_line("64499 provider 0", ConfigOp::Delete);
    lab.aspa_line("64499 provider 64503", ConfigOp::Set);
    lab.aspa_line("64501", ConfigOp::Delete);
    lab.commit(3);
    assert_eq!(
        lab.aspas(),
        [
            "64496: 64497 64500 (c1,static)",
            "64499: 64497 64503 (c1,static)",
            "64502: 0 (c1)",
        ]
    );
    assert_eq!(lab.told_aspa(), ["64499 64501"]);
    assert_eq!(lab.aspa_counts("c1"), (3, 3));

    // The cache's data dropped: what is configured stays.
    lab.pdus(4, &dial, vec![Pdu::CacheReset]);
    let said = sent(&mut dial);
    assert!(
        said[0].starts_with("close v2 Error Report 0 (Corrupt Data)"),
        "{said:?}"
    );
    assert_eq!(
        lab.aspas(),
        ["64496: 64500 (static)", "64499: 64503 (static)"]
    );
    assert_eq!(lab.aspa_counts("c1"), (0, 0));
    assert_eq!(lab.told_aspa(), ["64496 64499 64502"]);

    // A commit that changes nothing writes nothing.
    lab.aspa_line("64496 provider 64500", ConfigOp::Set);
    lab.commit(5);
    assert_eq!(
        lab.aspas(),
        ["64496: 64500 (static)", "64499: 64503 (static)"]
    );
    assert_eq!(lab.told_aspa(), NONE);
}

/// The verification of AS_PATHs is in use while something is configured
/// to feed the ASPA table: a cache, whatever it has sent and whatever
/// the state of its session, or a record of `rpki aspa`. A static VRP
/// is not such a thing. The subscribers are told when that changes:
/// every verified route has another outcome then, whatever the table
/// holds.
#[test]
fn the_verification_is_in_use_while_a_source_of_records_is_configured() {
    let mut lab = Lab::new();
    assert!(!lab.rpki.db.aspa_active());
    lab.rpki
        .set_statics_for_test(&[("192.0.2.0/24", 24, 65001)]);
    assert!(lab.rpki.db.active());
    assert!(!lab.rpki.db.aspa_active());
    assert_eq!(lab.told(), [changed(&["192.0.2.0/24"], &[])]);
    assert_eq!(lab.told_aspa(), NONE);

    // A cache that has answered nothing yet.
    lab.set("c1 address 192.0.2.1");
    lab.commit(0);
    assert!(lab.rpki.db.aspa_active());
    assert_eq!(lab.told_aspa(), ["all"]);

    // A second cache, and a record beside them, bring nothing into use
    // that was not: the record's customer AS is all there is to tell.
    lab.set("c2 address 192.0.2.2");
    lab.commit(1);
    assert_eq!(lab.told_aspa(), NONE);
    lab.aspa_line("64496 provider 64497", ConfigOp::Set);
    lab.commit(2);
    assert_eq!(lab.told_aspa(), ["64496"]);

    // The caches go, one by one. The record keeps it in use.
    lab.delete("c1");
    lab.commit(3);
    assert_eq!(lab.told_aspa(), NONE);
    lab.delete("c2");
    lab.commit(4);
    assert!(lab.rpki.db.aspa_active());
    assert_eq!(lab.told_aspa(), NONE);

    // The record goes: nothing is left to feed the table.
    lab.aspa_line("64496", ConfigOp::Delete);
    lab.commit(5);
    assert!(!lab.rpki.db.aspa_active());
    assert_eq!(lab.told_aspa(), ["64496", "all"]);
    // The static VRP is there all along, and nothing more was told of
    // the VRPs.
    assert!(lab.rpki.db.active());
    assert_eq!(lab.told(), []);

    // A record and a cache in one commit, and out in one commit: told
    // once each way.
    lab.aspa_line("64496 provider 64497", ConfigOp::Set);
    lab.set("c1 address 192.0.2.1");
    lab.commit(6);
    assert!(lab.rpki.db.aspa_active());
    assert_eq!(lab.told_aspa(), ["64496", "all"]);
    lab.aspa_line("64496", ConfigOp::Delete);
    lab.delete("c1");
    lab.commit(7);
    assert!(!lab.rpki.db.aspa_active());
    assert_eq!(lab.told_aspa(), ["64496", "all"]);

    // A commit that touches neither tells nothing.
    lab.commit(8);
    assert_eq!(lab.told_aspa(), NONE);
}
