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

use crate::config::{Args, ConfigOp};

use super::cache::{CacheConfig, CacheEntry};
use super::conn::{ConnCmd, ConnEvent, Connector, Events};
use super::inst::{Message, Rpki, RpkiRx};
use super::rtr::{Overrides, State};
use super::show;
use super::table::{RpkiState, Vrp};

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
    let connector: Connector = Box::new(move |id, remote, events| {
        let (tx, rx) = mpsc::unbounded_channel();
        noted.lock().unwrap().push(Dial {
            id,
            remote,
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

/// The task, the clock it is told the time by, its connections, and a
/// subscriber.
struct Lab {
    rpki: Rpki,
    dials: Dials,
    t0: Instant,
    told: UnboundedReceiver<RpkiRx>,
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
        Self {
            rpki,
            dials,
            t0: Instant::now(),
            told,
        }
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

    /// Version 1 PDUs from the cache, in one event.
    fn pdus(&mut self, secs: u64, dial: &Dial, pdus: Vec<Pdu>) {
        let pdus = pdus
            .into_iter()
            .map(|pdu| Packet::new(Version::V1, pdu))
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
        assert_eq!(sent(&mut dial), ["send v1 Reset Query"]);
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
            [format!("send v1 Serial Query session 7 serial {from}")]
        );
        let mut pdus = vec![response(7)];
        pdus.extend(changes);
        pdus.push(end(7, from + 1));
        self.pdus(secs, dial, pdus);
    }

    fn state(&self, name: &str) -> State {
        self.rpki.caches[name].session.state()
    }

    /// Everything the subscriber was told since the last call.
    fn told(&mut self) -> Vec<RpkiRx> {
        let mut out = Vec::new();
        while let Ok(msg) = self.told.try_recv() {
            out.push(msg);
        }
        out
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
            port: None,
            overrides: Overrides::default(),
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
    let entry = config.caches()["c1"];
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
    let entry = config.caches()["c1"];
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
    assert_eq!(sent(&mut dial), ["send v1 Reset Query"]);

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
    assert_eq!(sent(&mut dial), ["send v1 Serial Query session 7 serial 1"]);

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
        said[0].starts_with("close v1 Error Report 7 (Duplicate Announcement Received)"),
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
    assert_eq!(sent(&mut dial), ["send v1 Serial Query session 7 serial 2"]);
    lab.pdus(2, &dial, vec![Pdu::CacheReset]);
    assert_eq!(sent(&mut dial), ["send v1 Reset Query"]);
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
    assert_eq!(sent(&mut dial), ["send v1 Reset Query"]);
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
    assert_eq!(sent(&mut retry), ["send v1 Reset Query"]);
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
            "send v1 Serial Query session 7 serial 1",
            "close v1 Error Report 0 (Corrupt Data): \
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
    assert_eq!(sent(&mut again), ["send v1 Reset Query"]);
    lab.pdus(5, &again, vec![response(8), announce(a()), end(8, 2)]);
    assert_eq!(lab.table(), [format!("{A} c1")]);
}

#[test]
fn what_cannot_be_read_is_answered_and_the_session_ends() {
    let mut lab = Lab::new();
    let mut dial = lab.synced("c1", "192.0.2.1", 0, &[a()]);
    let bad = vec![1u8, 99, 0, 0, 0, 0, 0, 8];
    let error = Packet::parse(&bad).unwrap_err();
    lab.event(5, &dial, ConnEvent::Garbled { error, front: bad });
    let said = sent(&mut dial);
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(
        said[0].starts_with("close v1 Error Report 5 (Unsupported PDU Type)"),
        "{said:?}"
    );
    assert_eq!(said[1], "closed");
    assert_eq!(lab.state("c1"), State::Retry);
    // The data stays.
    assert_eq!(lab.table(), [format!("{A} c1")]);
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
    assert_eq!(sent(&mut d1), ["send v1 Reset Query"]);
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
    assert_eq!(sent(&mut dial), ["send v1 Reset Query"]);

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
            {"source": "rtr1", "vrps": 2, "state": "synced"},
            {"source": "rtr2", "vrps": 0, "state": "idle (no address)"},
            {"source": "rtr3", "vrps": 0, "state": "retry"},
            {"source": "static", "vrps": 1},
        ])
    );

    assert_eq!(
        show::caches(&lab.rpki, None, lab.at(100), false).unwrap(),
        "RPKI cache rtr1\n\
         \x20 Address: 192.0.2.1, port 323\n\
         \x20 State: synced, for 00:01:40\n\
         \x20 Protocol version: 1\n\
         \x20 Session ID: 7, serial: 1\n\
         \x20 VRPs: 2 (IPv4 1, IPv6 1)\n\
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
         \x20 Protocol version: 1\n\
         \x20 Session ID: none\n\
         \x20 VRPs: 0 (IPv4 0, IPv6 0)\n\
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
         \x20 Protocol version: 1\n\
         \x20 Session ID: none\n\
         \x20 VRPs: 0 (IPv4 0, IPv6 0)\n\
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
            "protocol_version": 1,
            "vrps": {"total": 0, "ipv4": 0, "ipv6": 0},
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
            "protocol_version": 1,
            "session_id": 7,
            "serial": 1,
            "vrps": {"total": 2, "ipv4": 1, "ipv6": 1},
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
fn on_a_runtime_of_its_own<F, Fut>(paused: bool, test: F)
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
    let v1 = |pdu| Packet::new(Version::V1, pdu);
    dial.events.send((dial.id, ConnEvent::Open)).await.unwrap();
    assert!(matches!(
        dial.rx.recv().await,
        Some(ConnCmd::Send(packet)) if packet == v1(Pdu::ResetQuery)
    ));
    let pdus = vec![v1(response(7)), v1(announce(a())), v1(end(7, 1))];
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
        Some(ConnCmd::Send(packet)) if packet == v1(Pdu::SerialQuery { session_id: 7, serial: 1 })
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
            Packet::new(Version::V1, pdu.clone()).emit(&mut out);
        }
        out
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut rpki = Rpki::new();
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
    cache.write_all(&[1u8, 99, 0, 0, 0, 0, 0, 8]).await.unwrap();
    let mut rest = Vec::new();
    cache.read_to_end(&mut rest).await.unwrap();
    let report = Packet::parse(&rest).unwrap();
    match report.pdu {
        Pdu::ErrorReport(report) => {
            assert_eq!(report.code, 5);
            assert_eq!(report.pdu, [1u8, 99, 0, 0, 0, 0, 0, 8]);
        }
        other => panic!("{other:?}"),
    }
    // The data stays.
    assert_eq!(
        db.validate("2001:db8::/32".parse().unwrap(), OriginAs::As(65003)),
        RpkiState::Valid
    );
}
