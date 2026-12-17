//! The RTR session against a scripted cache: each test hands the session
//! the PDUs a cache would send and reads what it wants done.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use ipnet::IpNet;
use rtr_packet::{
    Aspa, EndOfData, ErrorCode, ErrorReport, Ipv4Prefix, Ipv6Prefix, Packet, Pdu, RouterKey,
    Timers, Version,
};

use super::rtr::{
    Action, Held, Holdings, OPEN_VERSION, Overrides, Query, Session, State, Totals, Update,
};
use super::table::Vrp;

const NONE: [&str; 0] = [];

/// The intervals the scripted cache sends.
const T: Timers = Timers {
    refresh: 300,
    retry: 60,
    expire: 900,
};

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

/// `a`, `b` or `c` for those; anything else in full.
fn name(v: &Vrp) -> String {
    for (known, name) in [(a(), "a"), (b(), "b"), (c(), "c")] {
        if *v == known {
            return name.to_string();
        }
    }
    format!("{} {} {}", v.prefix, v.max_len, v.asn)
}

fn names<'a>(vrps: impl IntoIterator<Item = &'a Vrp>) -> String {
    let names: Vec<String> = vrps.into_iter().map(name).collect();
    format!("[{}]", names.join(", "))
}

fn v1(pdu: Pdu) -> Packet {
    Packet::new(Version::V1, pdu)
}

fn v0(pdu: Pdu) -> Packet {
    Packet::new(Version::V0, pdu)
}

/// Version 2 (draft-ietf-sidrops-8210bis): the version a session is
/// opened in.
fn v2(pdu: Pdu) -> Packet {
    Packet::new(Version::V2, pdu)
}

/// `customer` names `providers`.
fn aspa(customer: u32, providers: &[u32]) -> Pdu {
    Pdu::Aspa(Aspa {
        announce: true,
        customer,
        providers: providers.to_vec(),
    })
}

/// The cache has no record for `customer` any more: the twelve octets
/// of 8210bis §5.12.
fn no_aspa(customer: u32) -> Pdu {
    Pdu::Aspa(Aspa {
        announce: false,
        customer,
        providers: Vec::new(),
    })
}

fn bytes(packet: &Packet) -> Vec<u8> {
    let mut out = BytesMut::new();
    packet.emit(&mut out);
    out.to_vec()
}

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
    end_with(session_id, serial, Some(T))
}

fn end_with(session_id: u16, serial: u32, timers: Option<Timers>) -> Pdu {
    Pdu::EndOfData(EndOfData {
        session_id,
        serial,
        timers,
    })
}

fn error(code: ErrorCode, text: &str) -> Pdu {
    Pdu::ErrorReport(ErrorReport::new(code, &[], text))
}

fn router_key() -> Pdu {
    Pdu::RouterKey(RouterKey {
        announce: true,
        ski: [7; 20],
        asn: 65001,
        spki: vec![1, 2, 3],
    })
}

/// The part of the database that is one cache's.
#[derive(Default)]
struct Db {
    vrps: BTreeSet<Vrp>,
    /// By customer AS.
    aspas: BTreeMap<u32, Vec<u32>>,
}

impl Holdings for Db {
    fn vrp(&self, vrp: &Vrp) -> bool {
        self.vrps.contains(vrp)
    }

    fn aspa(&self, customer: u32) -> Option<usize> {
        self.aspas.get(&customer).map(Vec::len)
    }

    fn totals(&self) -> Totals {
        Totals {
            vrps: self.vrps.len(),
            aspas: self.aspas.len(),
            providers: self.aspas.values().map(Vec::len).sum(),
        }
    }
}

/// ASPA records as words: `64496: 64497 64498`.
fn records<'a>(aspas: impl IntoIterator<Item = (&'a u32, &'a Vec<u32>)>) -> String {
    let records: Vec<String> = aspas
        .into_iter()
        .map(|(customer, providers)| {
            let providers: Vec<String> = providers.iter().map(u32::to_string).collect();
            format!("{customer}: {}", providers.join(" "))
        })
        .collect();
    format!("[{}]", records.join(", "))
}

/// A session, the clock it is told the time by, and the part of the
/// database that is its cache's.
struct Peer {
    session: Session,
    t0: Instant,
    /// What `Install` and `Flush` have left.
    db: Db,
    /// The actions of the last call.
    last: Vec<Action>,
}

impl Peer {
    fn new() -> Self {
        Self::with(Overrides::default())
    }

    fn with(overrides: Overrides) -> Self {
        Self {
            session: Session::new(overrides),
            t0: Instant::now(),
            db: Db::default(),
            last: Vec::new(),
        }
    }

    fn at(&self, secs: u64) -> Instant {
        self.t0 + Duration::from_secs(secs)
    }

    /// Do to the database what the actions ask, and write each as a
    /// line. The ASPA records of an answer are on the line when it has
    /// any.
    fn done(&mut self, actions: Vec<Action>) -> Vec<String> {
        self.last = actions.clone();
        actions
            .into_iter()
            .map(|action| match action {
                Action::Connect => "connect".to_string(),
                Action::Send(packet) => format!("send {packet}"),
                Action::Close(None) => "close".to_string(),
                Action::Close(Some(packet)) => format!("close {packet}"),
                Action::Install(Update::Full { vrps, aspas }) => {
                    let mut line = format!("install all {}", names(&vrps));
                    if !aspas.is_empty() {
                        line += &format!(" aspa {}", records(&aspas));
                    }
                    self.db = Db { vrps, aspas };
                    line
                }
                Action::Install(Update::Delta {
                    announce,
                    withdraw,
                    aspa_announce,
                    aspa_withdraw,
                }) => {
                    for v in &withdraw {
                        assert!(self.db.vrps.remove(v), "withdrawn but not held: {v:?}");
                    }
                    for v in &announce {
                        assert!(self.db.vrps.insert(*v), "announced but held: {v:?}");
                    }
                    let mut line = format!("install +{} -{}", names(&announce), names(&withdraw));
                    if !aspa_announce.is_empty() || !aspa_withdraw.is_empty() {
                        let gone: Vec<String> = aspa_withdraw.iter().map(u32::to_string).collect();
                        line += &format!(
                            " aspa +{} -[{}]",
                            records(aspa_announce.iter().map(|(c, p)| (c, p))),
                            gone.join(", ")
                        );
                    }
                    for customer in &aspa_withdraw {
                        assert!(
                            self.db.aspas.remove(customer).is_some(),
                            "ASPA withdrawn but not held: {customer}"
                        );
                    }
                    self.db.aspas.extend(aspa_announce);
                    line
                }
                Action::Flush => {
                    self.db = Db::default();
                    "flush".to_string()
                }
            })
            .collect()
    }

    fn start(&mut self, secs: u64) -> Vec<String> {
        let actions = self.session.start(self.at(secs));
        self.done(actions)
    }

    fn stop(&mut self) -> Vec<String> {
        let actions = self.session.stop();
        self.done(actions)
    }

    fn restart(&mut self, secs: u64) -> Vec<String> {
        let actions = self.session.restart(self.at(secs));
        self.done(actions)
    }

    fn connected(&mut self, secs: u64) -> Vec<String> {
        let actions = self.session.connected(self.at(secs));
        self.done(actions)
    }

    fn lost(&mut self, secs: u64, why: &str) -> Vec<String> {
        let actions = self.session.lost(self.at(secs), why);
        self.done(actions)
    }

    fn tick(&mut self, secs: u64) -> Vec<String> {
        let actions = self.session.tick(self.at(secs));
        self.done(actions)
    }

    fn feed(&mut self, secs: u64, packet: Packet) -> Vec<String> {
        let actions = self.session.packet(self.at(secs), &packet, &self.db);
        self.done(actions)
    }

    fn garbled(&mut self, secs: u64, bad: &[u8]) -> Vec<String> {
        let error = Packet::parse(bad).unwrap_err();
        let actions = self.session.garbled(self.at(secs), &error, bad);
        self.done(actions)
    }

    /// The Error Report the last call closed the connection with.
    fn report(&self) -> ErrorReport {
        self.last
            .iter()
            .find_map(|action| match action {
                Action::Close(Some(Packet {
                    pdu: Pdu::ErrorReport(report),
                    ..
                })) => Some(report.clone()),
                _ => None,
            })
            .expect("closed with an Error Report")
    }

    /// The second the Refresh interval runs out.
    fn refresh(&self) -> u64 {
        let at = self.session.refresh_at().expect("Refresh runs");
        at.duration_since(self.t0).as_secs()
    }

    fn held(&self) -> String {
        names(&self.db.vrps)
    }

    /// The ASPA records held.
    fn aspas(&self) -> String {
        records(&self.db.aspas)
    }

    fn last_error(&self) -> &str {
        &self.session.stats.last_error.as_ref().expect("an error").1
    }
}

/// A session with its first query out, at second 0.
fn asking() -> Peer {
    let mut peer = Peer::new();
    assert_eq!(peer.start(0), ["connect"]);
    assert_eq!(peer.connected(0), ["send v2 Reset Query"]);
    peer
}

/// A session that holds `vrps` as of second 0, under Session ID 7 and
/// serial 10, in version 2 and with the intervals [`T`].
fn synced(vrps: &[Vrp]) -> Peer {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v2(response(7))), NONE);
    for v in vrps {
        assert_eq!(peer.feed(0, v2(announce(*v))), NONE);
    }
    peer.feed(0, v2(end(7, 10)));
    assert_eq!(peer.session.state(), State::Synced);
    peer
}

fn v(version: Version, pdu: Pdu) -> Packet {
    Packet::new(version, pdu)
}

/// A session with a cache that speaks `version` at most, the query in
/// that version out at second 0: the cache has answered the version 2
/// query with Unsupported Protocol Version in its own.
fn asking_in(version: Version) -> Peer {
    let mut peer = asking();
    if version < OPEN_VERSION {
        assert_eq!(
            peer.feed(0, v(version, error(ErrorCode::UnsupportedVersion, ""))),
            ["close", "connect"]
        );
        assert_eq!(peer.connected(0), [format!("send v{version} Reset Query")]);
    }
    peer
}

/// As [`synced`], in a session of `version`. A version 0 End of Data
/// has no intervals: such a session runs on the defaults.
fn synced_in(version: Version, vrps: &[Vrp]) -> Peer {
    let mut peer = asking_in(version);
    assert_eq!(peer.feed(0, v(version, response(7))), NONE);
    for vrp in vrps {
        assert_eq!(peer.feed(0, v(version, announce(*vrp))), NONE);
    }
    let timers = (version > Version::V0).then_some(T);
    peer.feed(0, v(version, end_with(7, 10, timers)));
    assert_eq!(peer.session.state(), State::Synced);
    assert_eq!(peer.session.version(), version);
    peer
}

#[test]
fn a_new_session_asks_for_everything_and_installs_it_at_end_of_data() {
    let mut peer = Peer::new();
    assert_eq!(peer.session.state(), State::Idle);
    assert_eq!(peer.session.deadline(), None);

    assert_eq!(peer.start(0), ["connect"]);
    assert_eq!(peer.session.state(), State::Connecting);
    assert_eq!(peer.start(0), NONE);
    assert_eq!(peer.session.deadline(), None);

    // RFC 8210 §7: the router speaks first, in the highest version it
    // holds a session in.
    assert_eq!(peer.connected(1), ["send v2 Reset Query"]);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    assert_eq!(peer.connected(1), NONE);

    // Nothing is handed over before End of Data.
    assert_eq!(peer.feed(1, v2(response(7))), NONE);
    assert_eq!(peer.feed(1, v2(announce(c()))), NONE);
    assert_eq!(peer.feed(1, v2(announce(a()))), NONE);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.session.expire_at(), None);

    assert_eq!(peer.feed(2, v2(end(7, 10))), ["install all [a, c]"]);
    assert_eq!(peer.session.state(), State::Synced);
    assert_eq!(
        peer.session.held(),
        Some(Held {
            version: Version::V2,
            session_id: 7,
            serial: 10
        })
    );
    // The cache's intervals, counted from the End of Data.
    assert_eq!(peer.session.received(), Some(T));
    assert_eq!(peer.session.timers(), T);
    assert_eq!(peer.session.refresh_at(), Some(peer.at(302)));
    assert_eq!(peer.session.expire_at(), Some(peer.at(902)));
    assert_eq!(peer.session.retry_at(), None);
    assert_eq!(peer.session.deadline(), Some(peer.at(302)));

    let stats = &peer.session.stats;
    assert_eq!(
        (stats.connects, stats.reset_queries, stats.serial_queries),
        (1, 1, 0)
    );
    assert_eq!((stats.syncs, stats.failures, stats.flushes), (1, 0, 0));
    assert_eq!(stats.last_sync, Some(peer.at(2)));
    assert!(stats.last_error.is_none());
}

#[test]
fn the_refresh_interval_asks_for_what_changed() {
    let mut peer = synced(&[a(), c()]);
    assert_eq!(peer.tick(299), NONE);
    assert_eq!(peer.tick(300), ["send v2 Serial Query session 7 serial 10"]);
    assert_eq!(peer.session.state(), State::Syncing(Query::Serial));
    assert_eq!(peer.session.refresh_at(), None);

    assert_eq!(peer.feed(300, v2(response(7))), NONE);
    assert_eq!(peer.feed(300, v2(announce(b()))), NONE);
    assert_eq!(peer.feed(300, v2(withdraw(a()))), NONE);
    assert_eq!(peer.session.state(), State::Syncing(Query::Serial));
    assert_eq!(peer.held(), "[a, c]");
    assert_eq!(peer.feed(301, v2(end(7, 11))), ["install +[b] -[a]"]);
    assert_eq!(peer.held(), "[b, c]");
    assert_eq!(peer.session.held().unwrap().serial, 11);
    // Both timers start again at the End of Data.
    assert_eq!(peer.session.refresh_at(), Some(peer.at(601)));
    assert_eq!(peer.session.expire_at(), Some(peer.at(1201)));

    // An answer with nothing in it: the cache is alive, and the timers
    // start again.
    assert_eq!(peer.tick(600), NONE);
    assert_eq!(peer.tick(601), ["send v2 Serial Query session 7 serial 11"]);
    assert_eq!(peer.feed(601, v2(response(7))), NONE);
    assert_eq!(peer.feed(602, v2(end(7, 11))), ["install +[] -[]"]);
    assert_eq!(peer.session.expire_at(), Some(peer.at(1502)));
    assert_eq!(
        (peer.session.stats.serial_queries, peer.session.stats.syncs),
        (2, 3)
    );
}

#[test]
fn a_serial_notify_asks_at_once() {
    let mut peer = synced(&[a()]);
    // The serial held: nothing new.
    assert_eq!(peer.feed(5, v2(notify(7, 10))), NONE);
    assert_eq!(
        peer.feed(6, v2(notify(7, 11))),
        ["send v2 Serial Query session 7 serial 10"]
    );
    // The query is out: a second notify does not send a second one.
    assert_eq!(peer.feed(6, v2(notify(7, 12))), NONE);
    assert_eq!(peer.feed(6, v2(response(7))), NONE);

    // One inside the answer, for a serial past the one the answer ends
    // on: asked for as soon as the answer is complete.
    assert_eq!(peer.feed(6, v2(notify(7, 12))), NONE);
    assert_eq!(
        peer.feed(7, v2(end(7, 11))),
        [
            "install +[] -[]",
            "send v2 Serial Query session 7 serial 11"
        ]
    );
    assert_eq!(peer.session.state(), State::Syncing(Query::Serial));

    // One for the serial the answer ends on: nothing more to ask.
    assert_eq!(peer.feed(7, v2(response(7))), NONE);
    assert_eq!(peer.feed(7, v2(notify(7, 12))), NONE);
    assert_eq!(peer.feed(8, v2(end(7, 12))), ["install +[] -[]"]);
    assert_eq!(peer.session.state(), State::Synced);

    // One of another answer's session is not this answer's business.
    assert_eq!(
        peer.feed(9, v2(notify(7, 13))),
        ["send v2 Serial Query session 7 serial 12"]
    );
    assert_eq!(peer.feed(9, v2(response(7))), NONE);
    assert_eq!(peer.feed(9, v2(notify(8, 99))), NONE);
    assert_eq!(peer.feed(9, v2(end(7, 13))), ["install +[] -[]"]);
    assert_eq!(peer.session.state(), State::Synced);
}

/// A Serial Notify taken note of during an answer is that connection's:
/// it asks nothing of the next one.
#[test]
fn a_serial_notify_does_not_outlive_its_connection() {
    let mut peer = synced(&[a()]);
    assert_eq!(peer.tick(300), ["send v2 Serial Query session 7 serial 10"]);
    assert_eq!(peer.feed(300, v2(response(7))), NONE);
    // The answer may end short of serial 12: noted.
    assert_eq!(peer.feed(300, v2(notify(7, 12))), NONE);
    assert_eq!(peer.lost(301, "gone"), ["close"]);

    assert_eq!(peer.tick(361), ["connect"]);
    assert_eq!(
        peer.connected(361),
        ["send v2 Serial Query session 7 serial 10"]
    );
    assert_eq!(peer.feed(361, v2(response(7))), NONE);
    // This answer ends at 11, and nothing on this connection said there
    // is more.
    assert_eq!(peer.feed(361, v2(end(7, 11))), ["install +[] -[]"]);
    assert_eq!(peer.session.state(), State::Synced);
}

/// RFC 8210 §7: "The router MUST ignore any Serial Notify PDUs it might
/// receive from the cache during this initial startup period, regardless
/// of the Protocol Version field".
#[test]
fn a_serial_notify_before_the_first_answer_is_ignored() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v0(notify(3, 99))), NONE);
    assert_eq!(peer.feed(0, v2(notify(3, 99))), NONE);
    // Neither was taken for the cache's version, nor for its answer.
    assert_eq!(peer.session.version(), Version::V2);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    // The version 0 answer that follows is still the first one.
    assert_eq!(peer.feed(0, v0(response(3))), NONE);
    assert_eq!(peer.session.version(), Version::V0);

    // One in a version above the router's own is ignored like the rest.
    let mut peer = asking();
    assert_eq!(peer.feed(0, v2(notify(3, 99))), NONE);
    assert_eq!(peer.session.version(), Version::V2);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    assert_eq!(peer.feed(0, v2(response(3))), NONE);
    assert_eq!(peer.feed(0, v2(end(3, 1))), ["install all []"]);
}

/// RFC 8210 §8.3.
#[test]
fn a_cache_reset_is_answered_with_a_reset_query_on_the_same_connection() {
    let mut peer = synced(&[a(), b()]);
    assert_eq!(peer.tick(300), ["send v2 Serial Query session 7 serial 10"]);
    assert_eq!(peer.feed(300, v2(Pdu::CacheReset)), ["send v2 Reset Query"]);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    // What is held stays in use until the answer is complete.
    assert_eq!(peer.held(), "[a, b]");
    assert_eq!(peer.session.expire_at(), Some(peer.at(900)));

    // The answer may be under a Session ID of its own.
    assert_eq!(peer.feed(300, v2(response(8))), NONE);
    assert_eq!(peer.feed(300, v2(announce(b()))), NONE);
    assert_eq!(peer.feed(300, v2(announce(c()))), NONE);
    assert_eq!(peer.feed(301, v2(end(8, 1))), ["install all [b, c]"]);
    assert_eq!(
        peer.session.held(),
        Some(Held {
            version: Version::V2,
            session_id: 8,
            serial: 1
        })
    );
    assert_eq!(peer.session.stats.reset_queries, 2);
    // One connection for all of it.
    assert_eq!(peer.session.stats.connects, 1);
}

/// RFC 8210 §5.1: "the party which detects the mismatch MUST immediately
/// terminate the session with an Error Report PDU with code 0 ("Corrupt
/// Data"), and the router MUST flush all data learned from that cache."
#[test]
fn another_session_id_ends_the_session_and_flushes() {
    let mut peer = synced(&[a()]);
    assert_eq!(peer.tick(300), ["send v2 Serial Query session 7 serial 10"]);
    assert_eq!(
        peer.feed(300, v2(response(8))),
        [
            "close v2 Error Report 0 (Corrupt Data): \
             Session ID 8, not 7: the cache's data is dropped",
            "connect",
            "flush"
        ]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(response(8))));
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.state(), State::Connecting);
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.session.expire_at(), None);
    assert_eq!(peer.session.stats.flushes, 1);
    // Everything is asked for, at once.
    assert_eq!(peer.connected(300), ["send v2 Reset Query"]);

    // The End of Data is not of the session of its Cache Response
    // (§5.8). The cache was dialed at once a moment ago and nothing
    // came of it: this time the Retry interval is waited out.
    assert_eq!(peer.feed(300, v2(response(8))), NONE);
    assert_eq!(peer.feed(300, v2(announce(b()))), NONE);
    assert_eq!(
        peer.feed(300, v2(end(9, 1))),
        [
            "close v2 Error Report 0 (Corrupt Data): \
             Session ID 9, not 8: the cache's data is dropped",
            "flush"
        ]
    );
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.retry_at(), Some(peer.at(360)));

    // An answer in between, and the next mismatch reconnects at once
    // again: a Serial Notify of another session.
    assert_eq!(peer.tick(360), ["connect"]);
    assert_eq!(peer.connected(360), ["send v2 Reset Query"]);
    assert_eq!(peer.feed(360, v2(response(8))), NONE);
    assert_eq!(peer.feed(360, v2(announce(b()))), NONE);
    assert_eq!(peer.feed(360, v2(end(8, 1))), ["install all [b]"]);
    assert_eq!(
        peer.feed(361, v2(notify(9, 2))),
        [
            "close v2 Error Report 0 (Corrupt Data): \
             Session ID 9, not 8: the cache's data is dropped",
            "connect",
            "flush"
        ]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(notify(9, 2))));
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.stats.flushes, 3);
    // The Refresh timer of the session that ended does not run on.
    assert_eq!(peer.session.refresh_at(), None);
}

/// RFC 8210 §5.6 and §12, in the answer to a Reset Query.
#[test]
fn a_vrp_twice_in_a_full_answer_is_an_error() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v2(response(7))), NONE);
    assert_eq!(peer.feed(0, v2(announce(a()))), NONE);
    assert_eq!(
        peer.feed(1, v2(announce(a()))),
        [
            "close v2 Error Report 7 (Duplicate Announcement Received): \
          Duplicate Announcement Received: 192.0.2.0/24 max-length 24 AS 65001"
        ]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(announce(a()))));
    assert_eq!(peer.session.state(), State::Retry);
    // Before the first End of Data: the default Retry interval (§6).
    assert_eq!(peer.session.retry_at(), Some(peer.at(601)));
    assert_eq!(peer.session.deadline(), Some(peer.at(601)));
    assert_eq!(peer.session.stats.failures, 1);
    assert_eq!(
        peer.last_error(),
        "Duplicate Announcement Received: 192.0.2.0/24 max-length 24 AS 65001"
    );
    // Nothing of the answer was handed over.
    assert_eq!(peer.held(), "[]");

    assert_eq!(peer.tick(600), NONE);
    assert_eq!(peer.tick(601), ["connect"]);
    assert_eq!(peer.connected(601), ["send v2 Reset Query"]);

    // A withdrawal of what the answer has not announced.
    assert_eq!(peer.feed(601, v2(response(7))), NONE);
    assert_eq!(peer.feed(601, v2(announce(a()))), NONE);
    assert_eq!(
        peer.feed(601, v2(withdraw(c()))),
        ["close v2 Error Report 6 (Withdrawal of Unknown Record): \
          Withdrawal of Unknown Record: 2001:db8::/32 max-length 48 AS 65003"]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(withdraw(c()))));
}

#[test]
fn a_withdrawal_of_what_a_full_answer_announced_takes_it_out() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v2(response(7))), NONE);
    assert_eq!(peer.feed(0, v2(announce(a()))), NONE);
    assert_eq!(peer.feed(0, v2(announce(b()))), NONE);
    assert_eq!(peer.feed(0, v2(withdraw(a()))), NONE);
    assert_eq!(peer.feed(0, v2(end(7, 1))), ["install all [b]"]);
}

/// The same in the answer to a Serial Query, where what the cache has is
/// what the database holds from it plus the answer so far.
#[test]
fn a_change_that_changes_nothing_is_an_error() {
    // Announced, and held already.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v2(response(7))), NONE);
    assert_eq!(
        peer.feed(300, v2(announce(a()))),
        [
            "close v2 Error Report 7 (Duplicate Announcement Received): \
             Duplicate Announcement Received: 192.0.2.0/24 max-length 24 AS 65001",
            "flush"
        ]
    );
    // What is held and what the cache has are not the same any more.
    // Both codes are fatal: in a version 2 session the data goes
    // (8210bis §12), and everything is asked for after the Retry
    // interval.
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.session.expire_at(), None);
    assert_eq!(peer.session.retry_at(), Some(peer.at(360)));
    assert_eq!(peer.tick(360), ["connect"]);
    assert_eq!(peer.connected(360), ["send v2 Reset Query"]);

    // Withdrawn, and not held.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v2(response(7))), NONE);
    assert_eq!(
        peer.feed(300, v2(withdraw(b()))),
        [
            "close v2 Error Report 6 (Withdrawal of Unknown Record): \
             Withdrawal of Unknown Record: 198.51.100.0/24 max-length 26 AS 65002",
            "flush"
        ]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(withdraw(b()))));

    // In a version 1 session the data stays; the point reached does
    // not.
    let mut peer = synced_in(Version::V1, &[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v1(response(7))), NONE);
    assert_eq!(
        peer.feed(300, v1(announce(a()))),
        [
            "close v1 Error Report 7 (Duplicate Announcement Received): \
          Duplicate Announcement Received: 192.0.2.0/24 max-length 24 AS 65001"
        ]
    );
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.session.expire_at(), Some(peer.at(900)));

    // Announced twice in the answer.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v2(response(7))), NONE);
    assert_eq!(peer.feed(300, v2(announce(b()))), NONE);
    assert!(
        peer.feed(300, v2(announce(b())))[0].starts_with("close v2 Error Report 7 "),
        "{:?}",
        peer.last
    );

    // Withdrawn twice in the answer.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v2(response(7))), NONE);
    assert_eq!(peer.feed(300, v2(withdraw(a()))), NONE);
    assert!(
        peer.feed(300, v2(withdraw(a())))[0].starts_with("close v2 Error Report 6 "),
        "{:?}",
        peer.last
    );
}

#[test]
fn changes_that_cancel_out_in_one_answer_come_to_nothing() {
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v2(response(7))), NONE);
    // Came and went.
    assert_eq!(peer.feed(300, v2(announce(b()))), NONE);
    assert_eq!(peer.feed(300, v2(withdraw(b()))), NONE);
    // Went and came back.
    assert_eq!(peer.feed(300, v2(withdraw(a()))), NONE);
    assert_eq!(peer.feed(300, v2(announce(a()))), NONE);
    assert_eq!(peer.feed(300, v2(announce(c()))), NONE);
    assert_eq!(peer.feed(300, v2(end(7, 12))), ["install +[c] -[]"]);
    assert_eq!(peer.held(), "[a, c]");
}

/// RFC 8210 §6: only Expire takes the data, not the loss of the
/// connection.
#[test]
fn the_data_outlives_the_connection() {
    let mut peer = synced(&[a()]);
    assert_eq!(peer.lost(10, "the cache closed the connection"), ["close"]);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.retry_at(), Some(peer.at(70)));
    assert_eq!(peer.session.refresh_at(), None);
    assert_eq!(peer.session.expire_at(), Some(peer.at(900)));
    assert_eq!(
        peer.session.stats.last_error,
        Some((peer.at(10), "the cache closed the connection".to_string()))
    );
    // Lost twice is lost once.
    assert_eq!(peer.lost(11, "again"), NONE);
    assert_eq!(peer.session.stats.failures, 1);

    // The session is picked up where it was (§8.1).
    assert_eq!(peer.tick(69), NONE);
    assert_eq!(peer.tick(70), ["connect"]);
    assert_eq!(peer.session.retry_at(), None);
    assert_eq!(
        peer.connected(70),
        ["send v2 Serial Query session 7 serial 10"]
    );
    assert_eq!(peer.session.stats.connects, 2);

    // A cache that closes on the Serial Query is asked for everything
    // the next time. The data is still there.
    assert_eq!(peer.lost(71, "the cache closed the connection"), ["close"]);
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.tick(131), ["connect"]);
    assert_eq!(peer.connected(131), ["send v2 Reset Query"]);

    // A connection that does not open is one more failure.
    let mut peer = synced(&[a()]);
    peer.lost(10, "the cache closed the connection");
    assert_eq!(peer.tick(70), ["connect"]);
    assert_eq!(peer.lost(71, "connect failed: refused"), ["close"]);
    assert_eq!(peer.session.retry_at(), Some(peer.at(131)));
    assert_eq!(peer.tick(131), ["connect"]);
    assert_eq!(
        peer.connected(131),
        ["send v2 Serial Query session 7 serial 10"]
    );
}

/// RFC 8210 §6: "The router MUST NOT retain the data past the time
/// indicated by this parameter."
#[test]
fn expire_drops_the_data_whatever_the_connection_does() {
    // With the cache out of reach.
    let mut peer = synced(&[a()]);
    peer.lost(10, "gone");
    assert_eq!(peer.tick(70), ["connect"]);
    assert_eq!(peer.session.deadline(), Some(peer.at(900)));
    assert_eq!(peer.tick(899), NONE);
    assert_eq!(peer.tick(900), ["flush"]);
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.session.expire_at(), None);
    assert_eq!(peer.session.deadline(), None);
    assert_eq!(peer.session.stats.flushes, 1);
    assert_eq!(
        peer.session.stats.last_error,
        Some((
            peer.at(900),
            "no End of Data within the Expire interval: the cache's data is dropped".to_string()
        ))
    );
    assert_eq!(peer.tick(901), NONE);
    assert_eq!(peer.connected(901), ["send v2 Reset Query"]);

    // While waiting to retry: the wait goes on.
    let mut peer = synced(&[a()]);
    peer.lost(890, "gone");
    assert_eq!(peer.tick(900), ["flush"]);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.tick(950), ["connect"]);

    // With the connection open and nothing asked: everything is asked
    // for there and then.
    let mut peer = synced(&[a()]);
    assert_eq!(peer.tick(900), ["flush", "send v2 Reset Query"]);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    assert_eq!(peer.held(), "[]");

    // With changes on their way: they are changes to what is gone.
    let mut peer = synced(&[a()]);
    assert_eq!(peer.tick(300), ["send v2 Serial Query session 7 serial 10"]);
    assert_eq!(peer.feed(899, v2(response(7))), NONE);
    assert_eq!(peer.feed(899, v2(announce(b()))), NONE);
    assert_eq!(peer.tick(900), ["flush", "close", "connect"]);
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.connected(900), ["send v2 Reset Query"]);

    // The same before the Cache Response.
    let mut peer = synced(&[a()]);
    peer.session.set_overrides(Overrides {
        refresh: Some(890),
        ..Overrides::default()
    });
    peer.tick(300);
    peer.feed(300, v2(response(7)));
    peer.feed(301, v2(end(7, 10)));
    assert_eq!(peer.session.refresh_at(), Some(peer.at(1191)));
    assert_eq!(peer.session.expire_at(), Some(peer.at(1201)));
    assert_eq!(
        peer.tick(1191),
        ["send v2 Serial Query session 7 serial 10"]
    );
    assert_eq!(peer.tick(1201), ["flush", "close", "connect"]);

    // With everything on its way: the answer is let through.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v2(Pdu::CacheReset)), ["send v2 Reset Query"]);
    assert_eq!(peer.feed(899, v2(response(8))), NONE);
    assert_eq!(peer.tick(900), ["flush"]);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    assert_eq!(peer.feed(900, v2(announce(b()))), NONE);
    assert_eq!(peer.feed(901, v2(end(8, 1))), ["install all [b]"]);
    assert_eq!(peer.held(), "[b]");
}

/// RFC 8210 §8.4 and 8210bis §12.
#[test]
fn an_error_report_ends_the_session_and_is_not_answered() {
    // No Data Available, to the first query.
    let mut peer = asking();
    assert_eq!(
        peer.feed(0, v2(error(ErrorCode::NoDataAvailable, "still loading"))),
        ["close"]
    );
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.retry_at(), Some(peer.at(600)));
    assert_eq!(
        peer.last_error(),
        "the cache reported No Data Available (2): still loading"
    );

    // No Data Available with data held: it stays in use, and everything
    // is asked for the next time (§8.4).
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(
        peer.feed(300, v2(error(ErrorCode::NoDataAvailable, ""))),
        ["close"]
    );
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.expire_at(), Some(peer.at(900)));
    assert_eq!(
        peer.last_error(),
        "the cache reported No Data Available (2)"
    );
    assert_eq!(peer.tick(360), ["connect"]);
    assert_eq!(peer.connected(360), ["send v2 Reset Query"]);

    // A fatal one out of the blue: "the router MUST flush all data
    // learned from that cache" (8210bis §12).
    let mut peer = synced(&[a()]);
    assert_eq!(
        peer.feed(5, v2(error(ErrorCode::InternalError, "out of memory"))),
        ["close", "flush"]
    );
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.session.expire_at(), None);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.retry_at(), Some(peer.at(65)));
    assert_eq!(
        (peer.session.stats.failures, peer.session.stats.flushes),
        (1, 1)
    );
    assert_eq!(
        peer.last_error(),
        "the cache reported Internal Error (1): out of memory: the cache's data is dropped"
    );
    assert_eq!(peer.tick(65), ["connect"]);
    assert_eq!(peer.connected(65), ["send v2 Reset Query"]);

    // A code there is no name for: "an Error Report PDU with an error
    // code that is invalid" ends the session as a fatal error does.
    let mut peer = synced(&[a()]);
    let unknown = Pdu::ErrorReport(ErrorReport {
        code: 99,
        pdu: Vec::new(),
        text: String::new(),
    });
    assert_eq!(peer.feed(5, v2(unknown)), ["close", "flush"]);
    assert_eq!(
        peer.last_error(),
        "the cache reported error 99: the cache's data is dropped"
    );
}

/// 8210bis §12, each code a cache can send in a version 2 session:
/// "Errors which are considered fatal MUST cause the session to be
/// dropped, and the router MUST flush all data learned from that cache."
#[test]
fn a_fatal_error_report_in_a_version_2_session_flushes() {
    for (code, fatal) in [
        (ErrorCode::CorruptData, true),
        (ErrorCode::InternalError, true),
        (ErrorCode::NoDataAvailable, false),
        (ErrorCode::InvalidRequest, true),
        (ErrorCode::UnsupportedVersion, false),
        (ErrorCode::UnsupportedPduType, true),
        (ErrorCode::WithdrawalOfUnknownRecord, true),
        (ErrorCode::DuplicateAnnouncement, true),
        (ErrorCode::UnexpectedVersion, true),
        (ErrorCode::AspaProviderList, true),
        (ErrorCode::TransportFailure, true),
        (ErrorCode::OrderingError, true),
        (ErrorCode::CacheRestart, false),
        (ErrorCode::CacheShutdown, true),
    ] {
        let mut peer = synced(&[a()]);
        let done = peer.feed(5, v2(error(code, "")));
        if fatal {
            assert_eq!(done, ["close", "flush"], "{code}");
            assert_eq!(peer.held(), "[]", "{code}");
            assert_eq!(peer.session.expire_at(), None, "{code}");
            assert_eq!(peer.session.stats.flushes, 1, "{code}");
        } else {
            assert_eq!(done, ["close"], "{code}");
            assert_eq!(peer.held(), "[a]", "{code}");
            assert_eq!(peer.session.expire_at(), Some(peer.at(900)), "{code}");
            assert_eq!(peer.session.stats.flushes, 0, "{code}");
        }
        // Either way the session is over and everything is asked for
        // the next time.
        assert_eq!(peer.session.state(), State::Retry, "{code}");
        assert_eq!(peer.session.held(), None, "{code}");
        assert_eq!(peer.session.stats.failures, 1, "{code}");
    }

    // With nothing held there is nothing to drop, and no flush is
    // counted.
    let mut peer = asking();
    assert_eq!(
        peer.feed(0, v2(error(ErrorCode::InternalError, ""))),
        ["close"]
    );
    assert_eq!(peer.session.stats.flushes, 0);
    assert_eq!(peer.last_error(), "the cache reported Internal Error (1)");
}

/// RFC 8210 and RFC 6810 have no such rule: the data of a session in
/// their versions stays in use until Expire, whatever ends the session.
#[test]
fn a_fatal_error_in_a_version_1_or_0_session_leaves_the_data_until_expire() {
    for version in [Version::V1, Version::V0] {
        // The cache reports one.
        let mut peer = synced_in(version, &[a()]);
        assert_eq!(
            peer.feed(5, v(version, error(ErrorCode::InternalError, ""))),
            ["close"],
            "{version}"
        );
        assert_eq!(peer.held(), "[a]");
        assert_eq!(peer.session.held(), None);
        assert!(peer.session.expire_at().is_some());
        assert_eq!(peer.session.stats.flushes, 0);
        assert_eq!(peer.last_error(), "the cache reported Internal Error (1)");

        // The router finds one.
        let mut peer = synced_in(version, &[a()]);
        assert!(
            peer.feed(5, v(version, announce(b())))[0].contains("Error Report 0 (Corrupt Data)"),
            "{:?}",
            peer.last
        );
        assert_eq!(peer.last.len(), 1);
        assert_eq!(peer.held(), "[a]");
        assert_eq!(peer.session.stats.flushes, 0);
    }

    // Cache Restart and Cache Shutdown are codes of version 2. In a
    // version 1 session they are numbers without a meaning, and such a
    // report ends the session.
    let mut peer = synced_in(Version::V1, &[a()]);
    assert_eq!(
        peer.feed(5, v1(error(ErrorCode::CacheShutdown, "bye"))),
        ["close"]
    );
    assert_eq!(peer.last_error(), "the cache reported error 13: bye");
    assert_eq!(peer.held(), "[a]");
    // The cache's intervals stay the ones in use.
    assert_eq!(peer.session.timers(), T);
}

/// 8210bis §8.7: "Following a Cache Restart, client routers SHOULD retry
/// periodically using the Retry Interval … previously provided by the
/// cache", and the data goes only "if the session could not be resumed
/// or reinitialized within the Expire Interval".
#[test]
fn a_cache_restart_keeps_the_data() {
    let mut peer = synced(&[a()]);
    assert_eq!(
        peer.feed(5, v2(error(ErrorCode::CacheRestart, "back in a minute"))),
        ["close"]
    );
    assert_eq!(peer.held(), "[a]");
    assert_eq!(
        peer.last_error(),
        "the cache reported Cache Restart (12): back in a minute"
    );
    // The cache's Retry interval, and its Expire interval still runs.
    assert_eq!(peer.session.retry_at(), Some(peer.at(65)));
    assert_eq!(peer.session.expire_at(), Some(peer.at(900)));
    assert_eq!(peer.session.stats.flushes, 0);
    // A cache that has started again has its data under another Session
    // ID: everything is asked for, and what is held stays in use until
    // the answer is whole.
    assert_eq!(peer.tick(65), ["connect"]);
    assert_eq!(peer.connected(65), ["send v2 Reset Query"]);
    assert_eq!(peer.feed(65, v2(response(8))), NONE);
    assert_eq!(peer.feed(65, v2(announce(b()))), NONE);
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.feed(66, v2(end(8, 1))), ["install all [b]"]);

    // A cache that does not come back: Expire takes the data.
    let mut peer = synced(&[a()]);
    peer.feed(5, v2(error(ErrorCode::CacheRestart, "")));
    assert_eq!(peer.tick(65), ["connect"]);
    assert_eq!(peer.lost(66, "connect failed: refused"), ["close"]);
    assert_eq!(peer.tick(899), ["connect"]);
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.tick(900), ["flush"]);
    assert_eq!(peer.held(), "[]");
}

/// 8210bis §8.8: the operator of the cache "wishes all client routers to
/// flush all data learned from the cache", and "client routers SHOULD
/// retry periodically using the default Retry Interval".
#[test]
fn a_cache_shutdown_drops_the_data() {
    let mut peer = synced(&[a()]);
    assert_eq!(peer.session.timers(), T);
    assert_eq!(
        peer.feed(5, v2(error(ErrorCode::CacheShutdown, "decommissioned"))),
        ["close", "flush"]
    );
    assert_eq!(peer.held(), "[]");
    assert_eq!(
        peer.last_error(),
        "the cache reported Cache Shutdown (13): decommissioned: the cache's data is dropped"
    );
    assert_eq!(peer.session.stats.flushes, 1);
    // Not the cache's 60 seconds: the default, and the cache's
    // intervals are gone with its data.
    assert_eq!(peer.session.retry_at(), Some(peer.at(605)));
    assert_eq!(peer.session.received(), None);
    assert_eq!(peer.session.timers(), Timers::DEFAULT);
    assert_eq!(peer.tick(604), NONE);
    assert_eq!(peer.tick(605), ["connect"]);
    assert_eq!(peer.connected(605), ["send v2 Reset Query"]);

    // A configured Retry interval is the operator's, here as anywhere.
    let mut peer = Peer::with(Overrides {
        retry: Some(30),
        ..Overrides::default()
    });
    peer.start(0);
    peer.connected(0);
    peer.feed(0, v2(response(7)));
    peer.feed(0, v2(end(7, 10)));
    assert_eq!(
        peer.feed(5, v2(error(ErrorCode::CacheShutdown, ""))),
        ["close", "flush"]
    );
    assert_eq!(peer.session.retry_at(), Some(peer.at(35)));
}

/// RFC 8210 §5.1, from the cache's side: a cache that finds the Session
/// ID of a Serial Query is not its own says Corrupt Data, "and the
/// router MUST flush all data learned from that cache".
#[test]
fn corrupt_data_in_answer_to_a_serial_query_flushes() {
    // In every version, and with a Reset Query at once: it is not the
    // query that failed.
    for version in [Version::V2, Version::V1, Version::V0] {
        let mut peer = synced_in(version, &[a()]);
        let refresh = peer.refresh();
        assert_eq!(peer.tick(refresh).len(), 1, "{version}");
        assert_eq!(peer.session.state(), State::Syncing(Query::Serial));
        assert_eq!(
            peer.feed(
                refresh,
                v(version, error(ErrorCode::CorruptData, "no such session"))
            ),
            ["close", "connect", "flush"],
            "{version}"
        );
        assert_eq!(peer.held(), "[]");
        assert_eq!(peer.session.expire_at(), None);
        assert_eq!(peer.session.version(), version);
        assert_eq!(
            peer.connected(refresh),
            [format!("send v{version} Reset Query")]
        );
    }

    // In answer to a Reset Query it is one more fatal error: there was
    // no Session ID in the query. The Retry interval is waited out.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v2(Pdu::CacheReset)), ["send v2 Reset Query"]);
    assert_eq!(
        peer.feed(300, v2(error(ErrorCode::CorruptData, ""))),
        ["close", "flush"]
    );
    assert_eq!(peer.session.state(), State::Retry);

    // And so it is once the answer has begun.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    peer.feed(300, v2(response(7)));
    assert_eq!(
        peer.feed(300, v2(error(ErrorCode::CorruptData, ""))),
        ["close", "flush"]
    );
    assert_eq!(peer.session.state(), State::Retry);
}

/// 8210bis §7: a session is opened "with the highest version of this
/// protocol the router implements".
#[test]
fn a_session_is_opened_in_the_highest_version() {
    assert_eq!(OPEN_VERSION, Version::V2);
    // A codec that reads a version above the one a session is opened in
    // makes `Session::other_version` answer for it: a cache that
    // answers above the query is refused there.
    assert_eq!(OPEN_VERSION, Version::LATEST);
    assert_eq!(Session::new(Overrides::default()).version(), Version::V2);
    let mut peer = Peer::new();
    peer.start(0);
    assert_eq!(peer.connected(0), ["send v2 Reset Query"]);
}

/// 8210bis §7: a cache whose highest version C is below the query's
/// "MUST send an Error Report PDU with Protocol Version C and Error Code
/// 4", and "the router SHOULD send another query with a Protocol Version
/// Q with Q == the version C in the Error Report PDU". §6: it "MAY send
/// the first Serial Query or Reset Query immediately".
#[test]
fn a_cache_that_speaks_a_lower_version_is_asked_in_it_at_once() {
    for version in [Version::V1, Version::V0] {
        let mut peer = asking();
        assert_eq!(
            peer.feed(
                0,
                v(version, error(ErrorCode::UnsupportedVersion, "too new"))
            ),
            ["close", "connect"],
            "{version}"
        );
        assert_eq!(peer.session.version(), version);
        assert_eq!(peer.session.state(), State::Connecting);
        // A cache speaks the versions it speaks: that is no failure.
        assert_eq!(peer.session.stats.failures, 0);
        assert_eq!(peer.session.stats.last_error, None);
        assert_eq!(
            peer.session.stats.lowered,
            Some(format!(
                "the cache speaks version {version}, not 2: \
                 Unsupported Protocol Version (4): too new"
            ))
        );
        assert_eq!(peer.session.retry_at(), None);
        assert_eq!(peer.connected(0), [format!("send v{version} Reset Query")]);
        // The answer in that version then goes through.
        assert_eq!(peer.feed(0, v(version, response(5))), NONE);
        assert_eq!(peer.feed(0, v(version, announce(a()))), NONE);
        let timers = (version > Version::V0).then_some(T);
        assert_eq!(
            peer.feed(1, v(version, end_with(5, 3, timers))),
            ["install all [a]"]
        );
        assert_eq!(
            peer.session.held(),
            Some(Held {
                version,
                session_id: 5,
                serial: 3
            })
        );
        assert_eq!(peer.session.stats.connects, 2);
        // The Serial Notify of a session in that version is heard.
        assert_eq!(
            peer.feed(2, v(version, notify(5, 4))),
            [format!("send v{version} Serial Query session 5 serial 3")]
        );
    }
}

/// A cache that does not speak the version of the query and says so in
/// that version (and not, as 8210bis §7 has it, in its own) does not
/// say which it speaks: the next lower one is tried. "If the router
/// requests Q == 0 and it still fails … negotiation is hopeless."
#[test]
fn a_cache_that_refuses_a_version_in_that_version_is_asked_one_lower() {
    let mut peer = asking();
    assert_eq!(
        peer.feed(0, v2(error(ErrorCode::UnsupportedVersion, "v0 only"))),
        ["close", "connect"]
    );
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(
        peer.session.stats.lowered.as_deref(),
        Some("the cache reported Unsupported Protocol Version (4): v0 only")
    );
    assert_eq!(peer.connected(0), ["send v1 Reset Query"]);
    assert_eq!(
        peer.feed(0, v1(error(ErrorCode::UnsupportedVersion, "v0 only"))),
        ["close", "connect"]
    );
    assert_eq!(peer.session.version(), Version::V0);
    assert_eq!(peer.session.stats.failures, 0);
    assert_eq!(peer.connected(0), ["send v0 Reset Query"]);
    // The version 0 answer then goes through.
    assert_eq!(peer.feed(0, v0(response(5))), NONE);
    assert_eq!(peer.feed(0, v0(end_with(5, 1, None))), ["install all []"]);
    assert_eq!(peer.session.stats.connects, 3);

    // A cache that refuses version 0 as well: the session has failed,
    // and the next attempt is from the top, after the Retry interval.
    let mut peer = asking();
    peer.feed(0, v2(error(ErrorCode::UnsupportedVersion, "")));
    peer.connected(0);
    peer.feed(0, v1(error(ErrorCode::UnsupportedVersion, "")));
    peer.connected(0);
    assert_eq!(
        peer.feed(1, v0(error(ErrorCode::UnsupportedVersion, "none at all"))),
        ["close"]
    );
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.retry_at(), Some(peer.at(601)));
    assert_eq!(peer.session.stats.failures, 1);
    assert_eq!(
        peer.last_error(),
        "the cache reported Unsupported Protocol Version (4): none at all"
    );
    assert_eq!(peer.tick(601), ["connect"]);
    assert_eq!(peer.session.version(), Version::V2);
    assert_eq!(peer.session.stats.lowered, None);
    assert_eq!(peer.connected(601), ["send v2 Reset Query"]);

    // Once the cache has answered, the code is not about the query any
    // more. It is not fatal: "data previously learned need not be
    // flushed" (8210bis §12).
    let mut peer = synced(&[a()]);
    assert_eq!(
        peer.feed(5, v2(error(ErrorCode::UnsupportedVersion, ""))),
        ["close"]
    );
    assert_eq!(peer.session.version(), Version::V2);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.held(), "[a]");
}

/// RFC 8210 §7, case 2: "The cache may reply with a version 0 response.
/// In this case, the router MUST either downgrade to version 0 or
/// terminate the connection." 8210bis has a cache refuse the query; one
/// that answers it in its own version is carried on with.
#[test]
fn a_lower_version_answer_to_a_reset_query_is_carried_on_with() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v0(response(5))), NONE);
    assert_eq!(peer.session.version(), Version::V0);
    assert_eq!(
        peer.session.stats.lowered.as_deref(),
        Some("the cache speaks version 0, not 2")
    );
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    assert_eq!(peer.feed(0, v0(announce(a()))), NONE);
    // A version 0 End of Data has no intervals: the defaults (§6).
    assert_eq!(peer.feed(1, v0(end_with(5, 3, None))), ["install all [a]"]);
    assert_eq!(peer.session.received(), None);
    assert_eq!(peer.session.timers(), Timers::DEFAULT);
    assert_eq!(
        peer.session.held(),
        Some(Held {
            version: Version::V0,
            session_id: 5,
            serial: 3
        })
    );
    assert_eq!(peer.session.stats.connects, 1);
    assert_eq!(peer.session.stats.failures, 0);

    // From here on the session is a version 0 one.
    assert_eq!(peer.tick(3601), ["send v0 Serial Query session 5 serial 3"]);
    assert_eq!(peer.feed(3601, v0(response(5))), NONE);
    assert_eq!(
        peer.feed(3601, v0(end_with(5, 4, None))),
        ["install +[] -[]"]
    );

    // A version 1 answer the same way.
    let mut peer = asking();
    assert_eq!(peer.feed(0, v1(response(7))), NONE);
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(peer.feed(0, v1(end(7, 10))), ["install all []"]);
}

/// 8210bis §7: every connection after a wait opens "with the highest
/// version of this protocol the router implements". A cache that has
/// learned version 2 since is spoken to in it from then on, and one
/// that has not costs a second connection.
#[test]
fn each_attempt_starts_in_the_highest_version() {
    let mut peer = synced_in(Version::V1, &[a()]);
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(peer.lost(10, "the cache closed the connection"), ["close"]);
    // The version the cache spoke shows while the session waits.
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(peer.tick(70), ["connect"]);
    assert_eq!(peer.session.version(), Version::V2);
    assert_eq!(peer.session.stats.lowered, None);
    // The serial held is one of version 1: in version 2 everything is
    // asked for.
    assert_eq!(peer.connected(70), ["send v2 Reset Query"]);

    // The cache still speaks version 1: the session is picked up where
    // it was, in version 1.
    assert_eq!(
        peer.feed(70, v1(error(ErrorCode::UnsupportedVersion, ""))),
        ["close", "connect"]
    );
    assert_eq!(
        peer.connected(70),
        ["send v1 Serial Query session 7 serial 10"]
    );
    assert_eq!(peer.feed(70, v1(response(7))), NONE);
    assert_eq!(peer.feed(70, v1(announce(b()))), NONE);
    assert_eq!(peer.feed(71, v1(end(7, 11))), ["install +[b] -[]"]);
    assert_eq!(peer.held(), "[a, b]");
    // What ended the session before is still the last error.
    assert_eq!(peer.last_error(), "the cache closed the connection");
    assert_eq!(peer.session.stats.failures, 1);

    // The cache comes back speaking version 2: its answer takes the
    // place of what version 1 brought, and has the ASPA records.
    assert_eq!(peer.lost(80, "the cache closed the connection"), ["close"]);
    assert_eq!(peer.tick(140), ["connect"]);
    assert_eq!(peer.connected(140), ["send v2 Reset Query"]);
    assert_eq!(peer.feed(140, v2(response(9))), NONE);
    assert_eq!(peer.feed(140, v2(announce(a()))), NONE);
    assert_eq!(peer.feed(140, v2(aspa(64496, &[64497]))), NONE);
    assert_eq!(
        peer.feed(141, v2(end(9, 1))),
        ["install all [a] aspa [64496: 64497]"]
    );
    assert_eq!(
        peer.session.held(),
        Some(Held {
            version: Version::V2,
            session_id: 9,
            serial: 1
        })
    );
    assert_eq!(peer.session.stats.lowered, None);
}

/// RFC 8210 §5.1: "routers MUST treat sessions with different Protocol
/// Version fields as separate sessions even if they do happen to have
/// the same Session ID."
#[test]
fn a_serial_of_one_version_is_not_asked_from_in_another() {
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v2(response(7))), NONE);
    assert_eq!(peer.feed(300, v2(aspa(64496, &[64497]))), NONE);
    assert_eq!(
        peer.feed(300, v2(end(7, 11))),
        ["install +[] -[] aspa +[64496: 64497] -[]"]
    );
    peer.lost(310, "gone");
    assert_eq!(peer.tick(370), ["connect"]);
    assert_eq!(
        peer.connected(370),
        ["send v2 Serial Query session 7 serial 11"]
    );
    // The cache came back speaking version 1, and answers under the
    // same Session ID. Its changes are not changes to what is held.
    assert_eq!(peer.feed(370, v1(response(7))), ["close", "connect"]);
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(
        peer.session.stats.lowered.as_deref(),
        Some("the cache speaks version 1, not 2")
    );
    // Nothing is flushed for it: the data is replaced by the answer,
    // which in version 1 has no ASPA record.
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.aspas(), "[64496: 64497]");
    assert_eq!(peer.connected(370), ["send v1 Reset Query"]);
    assert_eq!(peer.feed(370, v1(response(7))), NONE);
    assert_eq!(peer.feed(370, v1(announce(b()))), NONE);
    assert_eq!(peer.feed(371, v1(end(7, 11))), ["install all [b]"]);
    assert_eq!(peer.aspas(), "[]");
}

/// A query is in a version below the first of its attempt because the
/// cache did not speak that one. A cache that answers it in a version
/// above the query's breaks 8210bis §7 ("the cache MUST establish the
/// session at protocol version Q"): no version is taken from it.
#[test]
fn an_answer_above_the_query_is_refused() {
    let mut peer = asking_in(Version::V1);
    assert_eq!(
        peer.feed(0, v2(response(7))),
        ["close v1 Error Report 4 (Unsupported Protocol Version): \
          the cache answers a version 1 query in version 2"]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(response(7))));
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.retry_at(), Some(peer.at(600)));
    assert_eq!(peer.session.stats.failures, 1);
    // From the top again.
    assert_eq!(peer.tick(600), ["connect"]);
    assert_eq!(peer.connected(600), ["send v2 Reset Query"]);

    // An Error Report is not answered with one.
    let mut peer = asking_in(Version::V0);
    assert_eq!(
        peer.feed(0, v1(error(ErrorCode::UnsupportedVersion, "v1 it is"))),
        ["close"]
    );
    assert_eq!(
        peer.last_error(),
        "the cache answers a version 0 query in version 1: \
         Unsupported Protocol Version (4): v1 it is"
    );
    assert_eq!(peer.session.state(), State::Retry);

    // A cache that answers a Serial Query so is not asked from that
    // serial again: everything is asked for, in whatever version it
    // then speaks. The data stays.
    let mut peer = synced_in(Version::V1, &[a()]);
    peer.lost(10, "gone");
    assert_eq!(peer.tick(70), ["connect"]);
    assert_eq!(peer.connected(70), ["send v2 Reset Query"]);
    assert_eq!(
        peer.feed(70, v1(error(ErrorCode::UnsupportedVersion, ""))),
        ["close", "connect"]
    );
    assert_eq!(
        peer.connected(70),
        ["send v1 Serial Query session 7 serial 10"]
    );
    assert_eq!(
        peer.feed(70, v2(response(7))),
        ["close v1 Error Report 4 (Unsupported Protocol Version): \
          the cache answers a version 1 query in version 2"]
    );
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.tick(130), ["connect"]);
    assert_eq!(peer.connected(130), ["send v2 Reset Query"]);
    assert_eq!(
        peer.feed(130, v1(error(ErrorCode::UnsupportedVersion, ""))),
        ["close", "connect"]
    );
    assert_eq!(peer.connected(130), ["send v1 Reset Query"]);
}

/// 8210bis §7: "If either party receives a PDU for a different Protocol
/// Version once the above negotiation completes, that party MUST drop
/// the session; unless the PDU containing the unexpected Protocol
/// Version was itself an Error Report PDU, the party dropping the
/// session SHOULD send an Error Report PDU with Error Code 8".
#[test]
fn another_version_inside_a_session_ends_it() {
    // Code 8 is fatal: in version 2 the data goes with the session.
    let mut peer = synced(&[a()]);
    assert_eq!(
        peer.feed(5, v1(notify(7, 11))),
        [
            "close v2 Error Report 8 (Unexpected Protocol Version): \
             a version 1 PDU in a version 2 session",
            "flush"
        ]
    );
    assert_eq!(peer.report().pdu, bytes(&v1(notify(7, 11))));
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.held(), None);

    // An Error Report is not answered with one.
    let mut peer = synced(&[a()]);
    assert_eq!(
        peer.feed(5, v0(error(ErrorCode::InternalError, ""))),
        ["close", "flush"]
    );
    assert_eq!(
        peer.last_error(),
        "a version 0 PDU in a version 2 session: the cache's data is dropped"
    );

    // Inside the first answer as well.
    let mut peer = asking();
    assert_eq!(peer.feed(0, v2(response(7))), NONE);
    assert!(
        peer.feed(0, v0(announce(a())))[0].starts_with("close v2 Error Report 8 "),
        "{:?}",
        peer.last
    );

    // A version 2 PDU inside a version 1 session. No ASPA PDU reaches
    // the answer that is being received.
    let mut peer = synced_in(Version::V1, &[a()]);
    assert_eq!(
        peer.feed(5, v2(aspa(64496, &[64497]))),
        ["close v1 Error Report 8 (Unexpected Protocol Version): \
          a version 2 PDU in a version 1 session"]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(aspa(64496, &[64497]))));
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.aspas(), "[]");

    // RFC 6810 has no code 8. "Implementations MUST send errors only
    // with error codes that were defined by the specification that
    // corresponds to the version of the relevant session" (8210bis
    // §12): in a version 0 session it is the code that version has for
    // a version.
    let mut peer = synced_in(Version::V0, &[a()]);
    assert_eq!(
        peer.feed(5, v1(notify(7, 11))),
        ["close v0 Error Report 4 (Unsupported Protocol Version): \
          a version 1 PDU in a version 0 session"]
    );
    assert_eq!(peer.report().pdu, bytes(&v1(notify(7, 11))));
    assert_eq!(peer.held(), "[a]");

    // And inside a first answer whose version the session took: a cache
    // that answers a version 2 query in version 1 has settled on that.
    let mut peer = asking();
    assert_eq!(peer.feed(0, v1(response(7))), NONE);
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(
        peer.feed(0, v2(announce(a()))),
        ["close v1 Error Report 8 (Unexpected Protocol Version): \
          a version 2 PDU in a version 1 session"]
    );
    assert_eq!(peer.session.state(), State::Retry);
}

/// 8210bis §5.12: the ASPA records of a cache come among its prefixes,
/// and are handed over with them at End of Data.
#[test]
fn aspa_records_come_with_the_answer_to_a_reset_query() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v2(response(7))), NONE);
    assert_eq!(peer.feed(0, v2(announce(a()))), NONE);
    assert_eq!(peer.feed(0, v2(aspa(64496, &[64497, 64498]))), NONE);
    // AS 0 alone: the customer states that it has no provider.
    assert_eq!(peer.feed(0, v2(aspa(64499, &[0]))), NONE);
    assert_eq!(peer.aspas(), "[]");
    assert_eq!(
        peer.feed(1, v2(end(7, 10))),
        ["install all [a] aspa [64496: 64497 64498, 64499: 0]"]
    );
    assert_eq!(peer.aspas(), "[64496: 64497 64498, 64499: 0]");

    // "Receipt of an ASPA PDU announcement … when the router already
    // has an ASPA PDU with the same Customer ASN from that cache
    // replaces the previous one": a second one in an answer is no
    // Duplicate Announcement, as a prefix is.
    let mut peer = asking();
    peer.feed(0, v2(response(7)));
    assert_eq!(peer.feed(0, v2(aspa(64496, &[64497, 64498]))), NONE);
    assert_eq!(peer.feed(0, v2(aspa(64496, &[64499]))), NONE);
    assert_eq!(
        peer.feed(1, v2(end(7, 10))),
        ["install all [] aspa [64496: 64499]"]
    );

    // A withdrawal of what the answer announced takes it out; one of
    // what it did not is code 6.
    let mut peer = asking();
    peer.feed(0, v2(response(7)));
    assert_eq!(peer.feed(0, v2(aspa(64496, &[64497]))), NONE);
    assert_eq!(peer.feed(0, v2(aspa(64499, &[64497]))), NONE);
    assert_eq!(peer.feed(0, v2(no_aspa(64496))), NONE);
    assert_eq!(
        peer.feed(1, v2(end(7, 10))),
        ["install all [] aspa [64499: 64497]"]
    );
    let mut peer = asking();
    peer.feed(0, v2(response(7)));
    assert_eq!(peer.feed(0, v2(aspa(64496, &[64497]))), NONE);
    assert_eq!(peer.feed(0, v2(aspa(64499, &[64497]))), NONE);
    assert_eq!(peer.feed(0, v2(no_aspa(64496))), NONE);
    // Gone from the answer: a second withdrawal finds nothing.
    assert_eq!(
        peer.feed(0, v2(no_aspa(64496))),
        ["close v2 Error Report 6 (Withdrawal of Unknown Record): \
          Withdrawal of Unknown Record: ASPA of AS 64496"]
    );
    let mut peer = asking();
    peer.feed(0, v2(response(7)));
    assert_eq!(peer.feed(0, v2(aspa(64496, &[64497]))), NONE);
    assert_eq!(
        peer.feed(0, v2(no_aspa(64500))),
        ["close v2 Error Report 6 (Withdrawal of Unknown Record): \
          Withdrawal of Unknown Record: ASPA of AS 64500"]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(no_aspa(64500))));
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.aspas(), "[]");
}

/// 8210bis §5.12 in the answer to a Serial Query: an announcement is the
/// record from now on, a withdrawal "MUST remove the entire ASPA record
/// from that cache for that Customer AS".
#[test]
fn an_aspa_pdu_of_a_delta_replaces_or_removes_the_record() {
    let mut peer = asking();
    peer.feed(0, v2(response(7)));
    peer.feed(0, v2(announce(a())));
    peer.feed(0, v2(aspa(64496, &[64497, 64498])));
    peer.feed(0, v2(aspa(64499, &[0])));
    peer.feed(0, v2(end(7, 10)));

    assert_eq!(peer.tick(300), ["send v2 Serial Query session 7 serial 10"]);
    assert_eq!(peer.feed(300, v2(response(7))), NONE);
    // A record in the place of the one held, a new one, and one gone.
    assert_eq!(peer.feed(300, v2(aspa(64496, &[64498, 64500]))), NONE);
    assert_eq!(peer.feed(300, v2(aspa(64501, &[64497]))), NONE);
    assert_eq!(peer.feed(300, v2(no_aspa(64499))), NONE);
    // Nothing changes before End of Data.
    assert_eq!(peer.aspas(), "[64496: 64497 64498, 64499: 0]");
    assert_eq!(
        peer.feed(301, v2(end(7, 11))),
        ["install +[] -[] aspa +[64496: 64498 64500, 64501: 64497] -[64499]"]
    );
    assert_eq!(peer.aspas(), "[64496: 64498 64500, 64501: 64497]");
    assert_eq!(peer.held(), "[a]");

    // RTRTR 0.3.3 withdraws a record with its providers after the
    // customer AS. They are not looked at.
    peer.tick(601);
    peer.feed(601, v2(response(7)));
    let fat = Pdu::Aspa(Aspa {
        announce: false,
        customer: 64501,
        providers: vec![64497],
    });
    assert_eq!(peer.feed(601, v2(fat)), NONE);
    assert_eq!(
        peer.feed(602, v2(end(7, 12))),
        ["install +[] -[] aspa +[] -[64501]"]
    );
    assert_eq!(peer.aspas(), "[64496: 64498 64500]");
}

/// 8210bis §12, code 6: "Customer Autonomous System for an ASPA PDU does
/// not exist in the receiver's database". What the cache has is what the
/// database holds from it plus the answer so far.
#[test]
fn an_aspa_withdrawal_of_no_record_is_an_error() {
    let with_aspa = || {
        let mut peer = asking();
        peer.feed(0, v2(response(7)));
        peer.feed(0, v2(aspa(64496, &[64497])));
        peer.feed(0, v2(end(7, 10)));
        peer.tick(300);
        assert_eq!(peer.feed(300, v2(response(7))), NONE);
        peer
    };

    // Not held. Code 6 is fatal: the data goes with the session.
    let mut peer = with_aspa();
    assert_eq!(
        peer.feed(300, v2(no_aspa(64499))),
        [
            "close v2 Error Report 6 (Withdrawal of Unknown Record): \
             Withdrawal of Unknown Record: ASPA of AS 64499",
            "flush"
        ]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(no_aspa(64499))));
    assert_eq!(peer.aspas(), "[]");
    assert_eq!(
        peer.last_error(),
        "Withdrawal of Unknown Record: ASPA of AS 64499: the cache's data is dropped"
    );

    // Withdrawn twice in the answer.
    let mut peer = with_aspa();
    assert_eq!(peer.feed(300, v2(no_aspa(64496))), NONE);
    assert!(
        peer.feed(300, v2(no_aspa(64496)))[0].starts_with("close v2 Error Report 6 "),
        "{:?}",
        peer.last
    );

    // Announced in the answer and withdrawn again: no error, and no
    // change at End of Data.
    let mut peer = with_aspa();
    assert_eq!(peer.feed(300, v2(aspa(64499, &[64497]))), NONE);
    assert_eq!(peer.feed(300, v2(no_aspa(64499))), NONE);
    // Withdrawn and announced again: the record it has from now on.
    assert_eq!(peer.feed(300, v2(no_aspa(64496))), NONE);
    assert_eq!(peer.feed(300, v2(aspa(64496, &[64498]))), NONE);
    assert_eq!(
        peer.feed(301, v2(end(7, 11))),
        ["install +[] -[] aspa +[64496: 64498] -[]"]
    );
    assert_eq!(peer.aspas(), "[64496: 64498]");
}

/// An ASPA PDU has its place between Cache Response and End of Data.
#[test]
fn an_aspa_pdu_out_of_an_answer_is_corrupt_data() {
    let mut peer = asking();
    assert_eq!(
        peer.feed(0, v2(aspa(64496, &[64497]))),
        ["close v2 Error Report 0 (Corrupt Data): ASPA while syncing (reset)"]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(aspa(64496, &[64497]))));

    let mut peer = synced(&[a()]);
    assert_eq!(
        peer.feed(5, v2(no_aspa(64496))),
        [
            "close v2 Error Report 0 (Corrupt Data): ASPA while synced",
            "flush"
        ]
    );
}

/// A cache is held to a number of ASPA records and to a number of
/// provider ASes in them, as it is to a number of VRPs.
#[test]
fn an_answer_with_too_many_aspa_records_is_refused() {
    let limited = || {
        let mut peer = asking();
        peer.session.set_max_aspas(2, 5);
        assert_eq!(peer.feed(0, v2(response(7))), NONE);
        peer
    };

    // PDUs in one answer.
    let mut peer = limited();
    assert_eq!(peer.feed(0, v2(aspa(64496, &[64497]))), NONE);
    assert_eq!(peer.feed(0, v2(aspa(64499, &[64497]))), NONE);
    assert_eq!(
        peer.feed(1, v2(aspa(64500, &[64497]))),
        ["close v2 Error Report 1 (Internal Error): more than 2 ASPA PDUs in one answer"]
    );
    // RFC 8210 §5.11: about no PDU.
    assert_eq!(peer.report().pdu, Vec::<u8>::new());
    assert_eq!(peer.session.state(), State::Retry);

    // The same customer AS again and again is as many PDUs.
    let mut peer = limited();
    assert_eq!(peer.feed(0, v2(aspa(64496, &[64497]))), NONE);
    assert_eq!(peer.feed(0, v2(aspa(64496, &[64498]))), NONE);
    assert!(
        peer.feed(1, v2(aspa(64496, &[64499])))[0].contains("more than 2 ASPA PDUs"),
        "{:?}",
        peer.last
    );

    // Provider ASes in one answer: five are held, the sixth is not.
    let mut peer = limited();
    assert_eq!(peer.feed(0, v2(aspa(64496, &[1, 2, 3]))), NONE);
    assert_eq!(peer.feed(0, v2(aspa(64499, &[1, 2]))), NONE);
    assert_eq!(peer.feed(1, v2(end(7, 10))).len(), 1);
    let mut peer = limited();
    assert_eq!(peer.feed(0, v2(aspa(64496, &[1, 2, 3]))), NONE);
    assert_eq!(
        peer.feed(1, v2(aspa(64499, &[1, 2, 3]))),
        ["close v2 Error Report 1 (Internal Error): \
          more than 5 provider ASes in the ASPA PDUs of one answer"]
    );
    // A withdrawal names no provider that is kept.
    let mut peer = limited();
    assert_eq!(peer.feed(0, v2(aspa(64496, &[1, 2, 3, 4, 5]))), NONE);
    let fat = Pdu::Aspa(Aspa {
        announce: false,
        customer: 64496,
        providers: vec![1, 2, 3, 4, 5],
    });
    assert_eq!(peer.feed(0, v2(fat)), NONE);
}

/// The bounds are on what a cache has the router hold, not on one
/// answer alone: a series of answers to Serial Queries, each within
/// them, does not go past them.
#[test]
fn a_series_of_deltas_is_held_to_the_bounds() {
    // VRPs: two are held, a third is not.
    let mut peer = synced(&[a(), b()]);
    peer.session.set_max_vrps(2);
    peer.tick(300);
    peer.feed(300, v2(response(7)));
    assert_eq!(peer.feed(300, v2(announce(c()))), NONE);
    assert_eq!(
        peer.feed(301, v2(end(7, 11))),
        [
            "close v2 Error Report 1 (Internal Error): more than 2 VRPs from the cache",
            "flush"
        ]
    );
    assert_eq!(peer.report().pdu, Vec::<u8>::new());
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.session.state(), State::Retry);
    // One in the place of another is within the bound.
    let mut peer = synced(&[a(), b()]);
    peer.session.set_max_vrps(2);
    peer.tick(300);
    peer.feed(300, v2(response(7)));
    peer.feed(300, v2(announce(c())));
    peer.feed(300, v2(withdraw(a())));
    assert_eq!(peer.feed(301, v2(end(7, 11))), ["install +[c] -[a]"]);

    // ASPA records: two of them with five provider ASes are held.
    let with_aspas = || {
        let mut peer = asking();
        peer.session.set_max_aspas(2, 5);
        peer.feed(0, v2(response(7)));
        peer.feed(0, v2(aspa(64496, &[1, 2, 3])));
        peer.feed(0, v2(aspa(64499, &[1, 2])));
        assert_eq!(peer.feed(0, v2(end(7, 10))).len(), 1);
        peer.tick(300);
        peer.feed(300, v2(response(7)));
        peer
    };
    // A third record.
    let mut peer = with_aspas();
    assert_eq!(peer.feed(300, v2(aspa(64500, &[1]))), NONE);
    assert_eq!(
        peer.feed(301, v2(end(7, 11))),
        [
            "close v2 Error Report 1 (Internal Error): \
             more than 2 ASPA records from the cache",
            "flush"
        ]
    );
    assert_eq!(peer.aspas(), "[]");
    // A record that grows by one provider AS.
    let mut peer = with_aspas();
    assert_eq!(peer.feed(300, v2(aspa(64499, &[1, 2, 3]))), NONE);
    assert_eq!(
        peer.feed(301, v2(end(7, 11))),
        [
            "close v2 Error Report 1 (Internal Error): \
             more than 5 provider ASes in the ASPA records of the cache",
            "flush"
        ]
    );
    // A record in the place of another: within the bounds.
    let mut peer = with_aspas();
    assert_eq!(peer.feed(300, v2(no_aspa(64499))), NONE);
    assert_eq!(peer.feed(300, v2(aspa(64500, &[7, 8]))), NONE);
    assert_eq!(
        peer.feed(301, v2(end(7, 11))),
        ["install +[] -[] aspa +[64500: 7 8] -[64499]"]
    );
    // A provider moved from one record to the other: as many as before.
    let mut peer = with_aspas();
    assert_eq!(peer.feed(300, v2(aspa(64496, &[1, 2, 3, 4]))), NONE);
    assert_eq!(peer.feed(300, v2(aspa(64499, &[1]))), NONE);
    assert_eq!(
        peer.feed(301, v2(end(7, 11))),
        ["install +[] -[] aspa +[64496: 1 2 3 4, 64499: 1] -[]"]
    );
}

#[test]
fn a_pdu_out_of_place_is_corrupt_data() {
    // The query is out and the Cache Response has not come.
    for (pdu, name) in [
        (announce(a()), "IPv4 Prefix"),
        (announce(c()), "IPv6 Prefix"),
        (end(7, 1), "End of Data"),
        (Pdu::CacheReset, "Cache Reset"),
        (router_key(), "Router Key"),
        (Pdu::ResetQuery, "Reset Query"),
    ] {
        let mut peer = asking();
        assert_eq!(
            peer.feed(0, v2(pdu.clone())),
            [format!(
                "close v2 Error Report 0 (Corrupt Data): {name} while syncing (reset)"
            )]
        );
        assert_eq!(peer.report().pdu, bytes(&v2(pdu)));
        assert_eq!(peer.session.state(), State::Retry);
    }

    // Inside an answer.
    for (pdu, name) in [
        (response(7), "Cache Response"),
        (Pdu::CacheReset, "Cache Reset"),
        (
            Pdu::SerialQuery {
                session_id: 7,
                serial: 1,
            },
            "Serial Query",
        ),
    ] {
        let mut peer = asking();
        assert_eq!(peer.feed(0, v2(response(7))), NONE);
        assert_eq!(
            peer.feed(0, v2(pdu)),
            [format!(
                "close v2 Error Report 0 (Corrupt Data): {name} while syncing (reset)"
            )]
        );
    }

    // With nothing asked.
    for (pdu, name) in [
        (response(7), "Cache Response"),
        (announce(b()), "IPv4 Prefix"),
        (end(7, 11), "End of Data"),
        (Pdu::CacheReset, "Cache Reset"),
        (router_key(), "Router Key"),
    ] {
        // Corrupt Data is fatal: the data of a version 2 session goes.
        let mut peer = synced(&[a()]);
        assert_eq!(
            peer.feed(5, v2(pdu.clone())),
            [
                format!("close v2 Error Report 0 (Corrupt Data): {name} while synced"),
                "flush".to_string()
            ]
        );
        assert_eq!(peer.held(), "[]");
        assert_eq!(peer.session.held(), None);

        // That of a version 1 session stays, and everything is asked
        // for the next time.
        let mut peer = synced_in(Version::V1, &[a()]);
        assert_eq!(
            peer.feed(5, v1(pdu)),
            [format!(
                "close v1 Error Report 0 (Corrupt Data): {name} while synced"
            )]
        );
        assert_eq!(peer.held(), "[a]");
        assert_eq!(peer.session.held(), None);
    }

    // A Cache Response to a Serial Query comes once.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v2(response(7))), NONE);
    assert_eq!(
        peer.feed(300, v2(response(7))),
        [
            "close v2 Error Report 0 (Corrupt Data): Cache Response while syncing (serial)",
            "flush"
        ]
    );
}

/// RFC 8210 §5.10: router keys are part of an answer. Nothing here uses
/// them.
#[test]
fn a_router_key_inside_an_answer_is_passed_over() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v2(response(7))), NONE);
    assert_eq!(peer.feed(0, v2(router_key())), NONE);
    assert_eq!(peer.feed(0, v2(announce(a()))), NONE);
    assert_eq!(peer.feed(0, v2(end(7, 1))), ["install all [a]"]);
}

#[test]
fn what_cannot_be_read_is_reported_with_its_octets() {
    let mut peer = synced(&[a()]);
    // A PDU type there is none of.
    let bad = [2u8, 99, 0, 0, 0, 0, 0, 8];
    let why = Packet::parse(&bad).unwrap_err().to_string();
    assert_eq!(
        peer.garbled(20, &bad),
        [
            format!("close v2 Error Report 5 (Unsupported PDU Type): {why}"),
            "flush".to_string()
        ]
    );
    assert_eq!(peer.report().pdu, bad);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(
        peer.last_error(),
        format!("unreadable PDU: {why}: the cache's data is dropped")
    );
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.held(), None);

    // A PDU that is wrong in itself: an ASPA PDU that lists a provider
    // twice (8210bis §5.12: "an Error Report PDU with Error Code 9 …
    // MUST be returned by the router"), and an End of Data of the wrong
    // length.
    let twice = [
        2u8, 11, 1, 0, 0, 0, 0, 20, 0, 0, 0xfb, 0xf0, 0, 0, 0xfb, 0xf1, 0, 0, 0xfb, 0xf1,
    ];
    let short = [2u8, 7, 0, 7, 0, 0, 0, 12, 0, 0, 0, 10];
    for (bad, code) in [
        (&twice[..], "9 (ASPA Provider List Error)"),
        (&short[..], "0 (Corrupt Data)"),
    ] {
        let mut peer = synced(&[a()]);
        let why = Packet::parse(bad).unwrap_err().to_string();
        assert_eq!(
            peer.garbled(20, bad),
            [
                format!("close v2 Error Report {code}: {why}"),
                "flush".to_string()
            ]
        );
        assert_eq!(peer.report().pdu, bad);
        assert_eq!(peer.session.state(), State::Retry);
    }

    // RFC 8210 §5.11: "An Error Report PDU MUST NOT be sent for an Error
    // Report PDU." This one's two lengths do not add up to its Length.
    // 8210bis §12: "an implementation that receives an invalid Error
    // Report PDU should simply drop the session (and in the case of a
    // router, flush all data learned from that cache)".
    let mut peer = synced(&[a()]);
    let bad = [2u8, 10, 0, 0, 0, 0, 0, 16, 0, 0, 0, 99, 0, 0, 0, 0];
    assert_eq!(peer.garbled(20, &bad), ["close", "flush"]);
    assert_eq!(peer.session.state(), State::Retry);

    // With no connection there is nobody to tell.
    assert_eq!(peer.garbled(21, &bad), NONE);
}

/// 8210bis §7: once the version is settled, a PDU of another one is
/// reported for its version, whatever else is wrong with it.
#[test]
fn an_unreadable_pdu_of_another_version_is_reported_for_its_version() {
    // A version there is none of, inside a session. Code 8 is fatal.
    let mut peer = synced(&[a()]);
    let bad = [9u8, 3, 0, 0, 0, 0, 0, 8];
    let why = Packet::parse(&bad).unwrap_err().to_string();
    assert_eq!(
        peer.garbled(20, &bad),
        [
            format!("close v2 Error Report 8 (Unexpected Protocol Version): {why}"),
            "flush".to_string()
        ]
    );
    assert_eq!(peer.report().pdu, bad);

    // A malformed version 2 PDU inside a version 1 session: ASPA
    // Provider List Error is no code of version 1, and is not what is
    // wrong with it first.
    let twice = [
        2u8, 11, 1, 0, 0, 0, 0, 20, 0, 0, 0xfb, 0xf0, 0, 0, 0xfb, 0xf1, 0, 0, 0xfb, 0xf1,
    ];
    let mut peer = synced_in(Version::V1, &[a()]);
    let why = Packet::parse(&twice).unwrap_err().to_string();
    assert_eq!(
        peer.garbled(20, &twice),
        [format!(
            "close v1 Error Report 8 (Unexpected Protocol Version): {why}"
        )]
    );
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.held(), None);

    // RFC 6810 has no code 8: in a version 0 session it goes as the
    // code that version has for a version.
    let mut peer = synced_in(Version::V0, &[a()]);
    let bad = [1u8, 99, 0, 0, 0, 0, 0, 8];
    let why = Packet::parse(&bad).unwrap_err().to_string();
    assert_eq!(
        peer.garbled(20, &bad),
        [format!(
            "close v0 Error Report 4 (Unsupported Protocol Version): {why}"
        )]
    );
    // A PDU of the session's own version is reported for what it is,
    // in that version.
    let mut peer = synced_in(Version::V0, &[a()]);
    let bad = [0u8, 99, 0, 0, 0, 0, 0, 8];
    assert!(
        peer.garbled(20, &bad)[0].starts_with("close v0 Error Report 5 (Unsupported PDU Type): "),
        "{:?}",
        peer.last
    );
}

/// 8210bis §7: a cache that speaks only versions above the query's says
/// so in one of its own, "as negotiation is hopeless". This router does
/// not read that version. Nothing is settled with such a cache, and
/// "data previously learned need not be flushed" (§12, code 4).
#[test]
fn a_first_answer_that_cannot_be_read_settles_no_version() {
    // Data held from an earlier session, and a new connection.
    let again = || {
        let mut peer = synced(&[a()]);
        peer.lost(10, "gone");
        assert_eq!(peer.tick(70), ["connect"]);
        assert_eq!(
            peer.connected(70),
            ["send v2 Serial Query session 7 serial 10"]
        );
        peer
    };

    // An Error Report of version 3: not answered, as none is.
    let mut peer = again();
    let bad = [3u8, 10, 0, 4, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(peer.garbled(70, &bad), ["close"]);
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.retry_at(), Some(peer.at(130)));
    assert_eq!(peer.session.stats.flushes, 0);
    // The same query again, from the top, after the wait.
    assert_eq!(peer.tick(130), ["connect"]);
    assert_eq!(peer.connected(130), ["send v2 Reset Query"]);

    // Another PDU of version 3.
    let mut peer = again();
    let bad = [3u8, 3, 0, 7, 0, 0, 0, 8];
    let why = Packet::parse(&bad).unwrap_err().to_string();
    assert_eq!(
        peer.garbled(70, &bad),
        [format!(
            "close v2 Error Report 4 (Unsupported Protocol Version): {why}"
        )]
    );
    assert_eq!(peer.held(), "[a]");

    // A PDU of the query's version that cannot be read is Corrupt Data
    // or the like, and fatal. The cache has not answered in version 2
    // on this connection: what is held may not be of a version 2
    // session, and is left to the Expire interval.
    let mut peer = again();
    let bad = [2u8, 99, 0, 0, 0, 0, 0, 8];
    assert!(
        peer.garbled(70, &bad)[0].starts_with("close v2 Error Report 5 (Unsupported PDU Type): "),
        "{:?}",
        peer.last
    );
    assert_eq!(peer.last.len(), 1);
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.held(), None);
    // Nor is a PDU of a lower version reported for its version before
    // one is settled.
    let mut peer = again();
    let bad = [1u8, 99, 0, 0, 0, 0, 0, 8];
    assert!(
        peer.garbled(70, &bad)[0].starts_with("close v2 Error Report 5 (Unsupported PDU Type): "),
        "{:?}",
        peer.last
    );
    assert_eq!(peer.held(), "[a]");
}

#[test]
fn a_query_that_is_not_answered_is_given_up() {
    let mut peer = asking();
    assert_eq!(peer.session.deadline(), Some(peer.at(60)));
    assert_eq!(peer.tick(59), NONE);
    // Each PDU of the answer gives it another minute.
    assert_eq!(peer.feed(59, v2(response(7))), NONE);
    assert_eq!(peer.session.deadline(), Some(peer.at(119)));
    assert_eq!(peer.tick(118), NONE);
    assert_eq!(peer.tick(119), ["close"]);
    assert_eq!(peer.last_error(), "no answer from the cache in 60 s");
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.retry_at(), Some(peer.at(719)));

    // Before the Cache Response as well.
    let mut peer = asking();
    assert_eq!(peer.tick(60), ["close"]);

    // With nothing asked there is nothing to wait for but the Refresh
    // interval.
    let mut peer = synced(&[a()]);
    assert_eq!(peer.session.deadline(), Some(peer.at(300)));
    assert_eq!(peer.tick(120), NONE);

    // What is held is asked from again: the cache said nothing wrong.
    assert_eq!(peer.tick(300), ["send v2 Serial Query session 7 serial 10"]);
    assert_eq!(peer.tick(360), ["close"]);
    assert_eq!(peer.tick(420), ["connect"]);
    assert_eq!(
        peer.connected(420),
        ["send v2 Serial Query session 7 serial 10"]
    );
}

#[test]
fn the_cache_s_intervals_are_held_to_their_ranges() {
    let mut peer = asking();
    peer.feed(0, v2(response(7)));
    let sent = Timers {
        refresh: 0,
        retry: 100_000,
        expire: 5,
    };
    peer.feed(0, v2(end_with(7, 1, Some(sent))));
    assert_eq!(peer.session.received(), Some(sent));
    assert_eq!(
        peer.session.timers(),
        Timers {
            refresh: 1,
            retry: 7200,
            expire: 600
        }
    );
    assert_eq!(peer.session.refresh_at(), Some(peer.at(1)));
    assert_eq!(peer.session.expire_at(), Some(peer.at(600)));
}

#[test]
fn a_configured_interval_takes_the_place_of_the_cache_s() {
    let mut peer = Peer::with(Overrides {
        refresh: Some(120),
        retry: Some(5),
        expire: None,
    });
    // Before the cache has sent any: over the defaults.
    assert_eq!(
        peer.session.timers(),
        Timers {
            refresh: 120,
            retry: 5,
            expire: 7200
        }
    );
    assert_eq!(peer.start(0), ["connect"]);
    assert_eq!(peer.lost(1, "connect failed: refused"), ["close"]);
    assert_eq!(peer.session.retry_at(), Some(peer.at(6)));
    assert_eq!(peer.tick(6), ["connect"]);
    assert_eq!(peer.connected(6), ["send v2 Reset Query"]);
    peer.feed(6, v2(response(7)));
    peer.feed(6, v2(end(7, 1)));
    // What the cache sent is shown as it sent it.
    assert_eq!(peer.session.received(), Some(T));
    assert_eq!(
        peer.session.timers(),
        Timers {
            refresh: 120,
            retry: 5,
            expire: 900
        }
    );
    assert_eq!(peer.session.refresh_at(), Some(peer.at(126)));
    assert_eq!(peer.session.expire_at(), Some(peer.at(906)));
    assert_eq!(
        peer.session.overrides(),
        Overrides {
            refresh: Some(120),
            retry: Some(5),
            expire: None
        }
    );

    // A configured Expire interval.
    let mut peer = Peer::with(Overrides {
        expire: Some(1000),
        ..Overrides::default()
    });
    peer.start(0);
    peer.connected(0);
    peer.feed(0, v2(response(7)));
    peer.feed(0, v2(end(7, 1)));
    assert_eq!(peer.session.expire_at(), Some(peer.at(1000)));
}

/// A Refresh interval that is not below the Expire interval would have
/// the data dropped before it is asked for again, each time round.
#[test]
fn the_cache_is_asked_again_before_its_data_expires() {
    // A configured Expire interval below the cache's Refresh interval.
    let mut peer = Peer::with(Overrides {
        expire: Some(600),
        ..Overrides::default()
    });
    assert_eq!(peer.session.timers().refresh, 300);
    peer.start(0);
    peer.connected(0);
    peer.feed(0, v2(response(7)));
    let sent = Timers {
        refresh: 3600,
        retry: 600,
        expire: 7200,
    };
    peer.feed(0, v2(end_with(7, 1, Some(sent))));
    assert_eq!(
        peer.session.timers(),
        Timers {
            refresh: 300,
            retry: 600,
            expire: 600
        }
    );
    assert_eq!(peer.session.refresh_at(), Some(peer.at(300)));

    // A pair the cache may not send (RFC 8210 §6).
    let mut peer = asking();
    peer.feed(0, v2(response(7)));
    let sent = Timers {
        refresh: 7200,
        retry: 600,
        expire: 7200,
    };
    peer.feed(0, v2(end_with(7, 1, Some(sent))));
    assert_eq!(peer.session.timers().refresh, 3600);
    assert_eq!(peer.session.timers().expire, 7200);

    // One below the other is left as it is.
    let mut peer = asking();
    peer.feed(0, v2(response(7)));
    let sent = Timers {
        refresh: 7199,
        retry: 600,
        expire: 7200,
    };
    peer.feed(0, v2(end_with(7, 1, Some(sent))));
    assert_eq!(peer.session.timers(), sent);
}

#[test]
fn a_changed_interval_is_used_when_its_timer_next_starts() {
    let mut peer = synced(&[a()]);
    assert_eq!(peer.session.refresh_at(), Some(peer.at(300)));
    peer.session.set_overrides(Overrides {
        refresh: Some(10),
        retry: Some(7),
        expire: Some(700),
    });
    assert_eq!(
        peer.session.timers(),
        Timers {
            refresh: 10,
            retry: 7,
            expire: 700
        }
    );
    // The timers that run are left alone.
    assert_eq!(peer.session.refresh_at(), Some(peer.at(300)));
    assert_eq!(peer.session.expire_at(), Some(peer.at(900)));
    peer.tick(300);
    peer.feed(300, v2(response(7)));
    peer.feed(300, v2(end(7, 11)));
    assert_eq!(peer.session.refresh_at(), Some(peer.at(310)));
    assert_eq!(peer.session.expire_at(), Some(peer.at(1000)));
    assert_eq!(peer.lost(301, "gone"), ["close"]);
    assert_eq!(peer.session.retry_at(), Some(peer.at(308)));

    // Taken back: the cache's own are in use again, not the defaults.
    peer.session.set_overrides(Overrides::default());
    assert_eq!(peer.session.timers(), T);
}

/// The cache's intervals stay inside their ranges when a change of the
/// configuration has them worked out again.
#[test]
fn a_changed_interval_leaves_the_cache_s_others_in_their_ranges() {
    let mut peer = asking();
    peer.feed(0, v2(response(7)));
    let wild = Timers {
        refresh: 0,
        retry: 100_000,
        expire: 30,
    };
    peer.feed(0, v2(end_with(7, 10, Some(wild))));
    assert_eq!(peer.session.received(), Some(wild));
    let held = Timers {
        refresh: 1,
        retry: 7200,
        expire: 600,
    };
    assert_eq!(peer.session.timers(), held);

    peer.session.set_overrides(Overrides {
        refresh: Some(50),
        retry: None,
        expire: None,
    });
    assert_eq!(
        peer.session.timers(),
        Timers {
            refresh: 50,
            ..held
        }
    );
    peer.session.set_overrides(Overrides::default());
    assert_eq!(peer.session.timers(), held);
}

/// The text of an Error Report is the cache's: it is kept, logged and
/// shown with its control characters replaced.
#[test]
fn the_text_of_a_cache_s_report_is_not_taken_as_it_comes() {
    let mut peer = synced(&[a()]);
    let text = "no\r\n2026-12-07 WARN forged\x1b[2J\0";
    assert_eq!(
        peer.feed(5, v2(error(ErrorCode::NoDataAvailable, text))),
        ["close"]
    );
    assert_eq!(
        peer.last_error(),
        "the cache reported No Data Available (2): \
         no\u{fffd}\u{fffd}2026-12-07 WARN forged\u{fffd}[2J"
    );

    // And where the report makes the session change version.
    let mut peer = asking();
    peer.feed(0, v0(error(ErrorCode::UnsupportedVersion, "v0\nonly\0")));
    assert_eq!(
        peer.session.stats.lowered.as_deref(),
        Some(
            "the cache speaks version 0, not 2: \
             Unsupported Protocol Version (4): v0\u{fffd}only"
        )
    );
}

#[test]
fn an_answer_with_too_many_vrps_is_refused() {
    let mut peer = asking();
    peer.session.set_max_vrps(2);
    peer.feed(0, v2(response(7)));
    assert_eq!(peer.feed(0, v2(announce(a()))), NONE);
    assert_eq!(peer.feed(0, v2(announce(b()))), NONE);
    assert_eq!(
        peer.feed(0, v2(announce(c()))),
        ["close v2 Error Report 1 (Internal Error): more than 2 VRPs in one answer"]
    );
    // RFC 8210 §5.11: not about one PDU, so it carries none.
    assert!(peer.report().pdu.is_empty());
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.held(), "[]");

    // The changes of an answer to a Serial Query count the same.
    let mut peer = synced(&[a()]);
    peer.session.set_max_vrps(1);
    peer.tick(300);
    peer.feed(300, v2(response(7)));
    assert_eq!(peer.feed(300, v2(announce(b()))), NONE);
    assert_eq!(
        peer.feed(300, v2(announce(c()))),
        [
            "close v2 Error Report 1 (Internal Error): more than 1 VRPs in one answer",
            "flush"
        ]
    );
    assert_eq!(peer.held(), "[]");
    // The cache is asked for everything next, not from this serial again.
    assert_eq!(peer.session.held(), None);
}

#[test]
fn a_restart_asks_for_everything_in_the_version_a_session_is_opened_in() {
    let mut peer = synced(&[a()]);
    assert_eq!(peer.restart(5), ["close", "connect"]);
    assert_eq!(peer.session.state(), State::Connecting);
    assert_eq!(peer.session.held(), None);
    // The data stays in use until the answer is complete, and no longer
    // than its Expire interval.
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.expire_at(), Some(peer.at(900)));
    assert_eq!(peer.session.refresh_at(), None);
    assert_eq!(peer.connected(5), ["send v2 Reset Query"]);
    peer.feed(5, v2(response(8)));
    peer.feed(5, v2(announce(b())));
    assert_eq!(peer.feed(6, v2(end(8, 1))), ["install all [b]"]);

    // A session that had come down to version 0: the version it is
    // opened in again, and no word left of why it was lower.
    let mut peer = asking();
    peer.feed(0, v0(response(5)));
    peer.feed(0, v0(end_with(5, 1, None)));
    assert_eq!(peer.session.version(), Version::V0);
    assert_eq!(
        peer.session.stats.lowered.as_deref(),
        Some("the cache speaks version 0, not 2")
    );
    assert_eq!(peer.restart(5), ["close", "connect"]);
    assert_eq!(peer.session.version(), Version::V2);
    assert_eq!(peer.session.stats.lowered, None);
    assert_eq!(peer.connected(5), ["send v2 Reset Query"]);

    // One that waits to retry has no connection to close.
    let mut peer = synced(&[a()]);
    peer.lost(10, "gone");
    assert_eq!(peer.restart(11), ["connect"]);
    assert_eq!(peer.session.retry_at(), None);

    // After a restart the cache may be dialed at once again for a
    // Session ID that does not match.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v2(response(8))).len(), 3);
    assert_eq!(peer.restart(301), ["close", "connect"]);
    peer.connected(301);
    peer.feed(301, v2(response(8)));
    assert_eq!(
        peer.feed(301, v2(end(9, 1))),
        [
            "close v2 Error Report 0 (Corrupt Data): \
             Session ID 9, not 8: the cache's data is dropped",
            "connect",
            "flush"
        ]
    );
}

#[test]
fn a_stopped_session_keeps_its_data_until_expire() {
    let mut peer = synced(&[a()]);
    assert_eq!(peer.stop(), ["close"]);
    assert_eq!(peer.session.state(), State::Idle);
    assert_eq!(peer.stop(), NONE);
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.deadline(), Some(peer.at(900)));
    // Nothing is asked while it is stopped.
    assert_eq!(peer.tick(300), NONE);
    assert_eq!(peer.tick(900), ["flush"]);
    assert_eq!(peer.session.deadline(), None);

    assert_eq!(peer.start(901), ["connect"]);
    assert_eq!(peer.connected(901), ["send v2 Reset Query"]);

    // Stopped while it waits to retry: the wait is over.
    let mut peer = synced(&[a()]);
    peer.lost(10, "gone");
    assert_eq!(peer.stop(), NONE);
    assert_eq!(peer.session.state(), State::Idle);
    assert_eq!(peer.tick(70), NONE);
}

#[test]
fn what_comes_without_a_connection_is_passed_over() {
    let mut peer = Peer::new();
    assert_eq!(peer.feed(0, v2(response(7))), NONE);
    assert_eq!(peer.connected(0), NONE);
    assert_eq!(peer.lost(0, "gone"), NONE);
    assert_eq!(peer.tick(10_000), NONE);
    assert_eq!(peer.session.state(), State::Idle);
    assert_eq!(peer.session.stats.failures, 0);

    // While the connection is being opened.
    assert_eq!(peer.start(0), ["connect"]);
    assert_eq!(peer.feed(0, v2(response(7))), NONE);
    assert_eq!(peer.session.state(), State::Connecting);

    // While waiting to retry.
    assert_eq!(peer.lost(1, "connect failed: refused"), ["close"]);
    assert_eq!(peer.feed(2, v2(response(7))), NONE);
    assert_eq!(peer.connected(2), NONE);
    assert_eq!(peer.session.state(), State::Retry);
}

/// A connection that could not be attempted (`undialed`) is not a query
/// the cache did not answer: it is tried again in five seconds, or in the
/// Retry interval when that is shorter.
#[test]
fn a_connection_that_could_not_be_attempted_is_tried_again_soon() {
    let mut peer = Peer::new();
    assert_eq!(peer.start(0), ["connect"]);
    let actions = peer
        .session
        .undialed(peer.at(1), "vrf mgmt: no such device");
    assert_eq!(peer.done(actions), ["close"]);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.stats.failures, 1);
    assert_eq!(peer.last_error(), "vrf mgmt: no such device");
    assert_eq!(peer.session.retry_at(), Some(peer.at(6)));
    assert_eq!(peer.session.deadline(), Some(peer.at(6)));
    assert_eq!(peer.tick(5), NONE);
    assert_eq!(peer.tick(6), ["connect"]);
    // Again, and again in five seconds: it is not counted against the
    // cache.
    let actions = peer.session.undialed(peer.at(6), "again");
    assert_eq!(peer.done(actions), ["close"]);
    assert_eq!(peer.session.stats.failures, 2);
    assert_eq!(peer.tick(10), NONE);
    assert_eq!(peer.tick(11), ["connect"]);
    assert_eq!(peer.connected(11), ["send v2 Reset Query"]);

    // A shorter Retry interval is the one: the configured one...
    let mut peer = Peer::with(Overrides {
        retry: Some(2),
        ..Overrides::default()
    });
    peer.start(0);
    let actions = peer.session.undialed(peer.at(0), "x");
    assert_eq!(peer.done(actions), ["close"]);
    assert_eq!(peer.session.retry_at(), Some(peer.at(2)));
    // ...or the cache's.
    let mut peer = asking();
    let short = Timers { retry: 3, ..T };
    peer.feed(0, v2(response(7)));
    peer.feed(0, v2(end_with(7, 10, Some(short))));
    assert_eq!(peer.lost(1, "gone"), ["close"]);
    assert_eq!(peer.tick(4), ["connect"]);
    let actions = peer.session.undialed(peer.at(4), "x");
    assert_eq!(peer.done(actions), ["close"]);
    assert_eq!(peer.session.retry_at(), Some(peer.at(7)));

    // What is held is asked from when the connection is there: nothing
    // was said to the cache, and it said nothing wrong.
    let mut peer = synced(&[a()]);
    assert_eq!(peer.lost(1, "gone"), ["close"]);
    assert_eq!(peer.tick(61), ["connect"]);
    let actions = peer.session.undialed(peer.at(61), "x");
    assert_eq!(peer.done(actions), ["close"]);
    assert_eq!(peer.held(), names(&[a()]));
    assert_eq!(peer.tick(66), ["connect"]);
    assert_eq!(
        peer.connected(66),
        ["send v2 Serial Query session 7 serial 10"]
    );
}

/// `undialed` is of a connection that is being opened, and of no other.
#[test]
fn undialed_is_of_a_connection_that_is_being_opened() {
    // No session.
    let mut peer = Peer::new();
    assert!(peer.session.undialed(peer.at(0), "x").is_empty());
    assert_eq!(peer.session.state(), State::Idle);

    // Waiting to retry: the wait is not cut short.
    assert_eq!(peer.start(0), ["connect"]);
    assert_eq!(peer.lost(0, "connect failed: refused"), ["close"]);
    assert!(peer.session.undialed(peer.at(1), "x").is_empty());
    assert_eq!(peer.session.retry_at(), Some(peer.at(600)));
    assert_eq!(peer.session.stats.failures, 1);

    // A query out.
    let mut peer = asking();
    assert!(peer.session.undialed(peer.at(1), "x").is_empty());
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));

    // Synced.
    let mut peer = synced(&[a()]);
    assert!(peer.session.undialed(peer.at(1), "x").is_empty());
    assert_eq!(peer.session.state(), State::Synced);
    assert_eq!(peer.session.stats.failures, 0);
}

#[test]
fn the_states_have_names() {
    for (state, name) in [
        (State::Idle, "idle"),
        (State::Connecting, "connecting"),
        (State::Syncing(Query::Reset), "syncing (reset)"),
        (State::Syncing(Query::Serial), "syncing (serial)"),
        (State::Synced, "synced"),
        (State::Retry, "retry"),
    ] {
        assert_eq!(state.as_str(), name);
    }
}
