//! The RTR session against a scripted cache: each test hands the session
//! the PDUs a cache would send and reads what it wants done.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use ipnet::IpNet;
use rtr_packet::{
    Aspa, EndOfData, ErrorCode, ErrorReport, Ipv4Prefix, Ipv6Prefix, Packet, Pdu, RouterKey,
    Timers, Version,
};

use super::rtr::{Action, Held, OPEN_VERSION, Overrides, Query, Session, State, Update};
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

/// Version 2 (draft-ietf-sidrops-8210bis): read by the codec, and not a
/// version a session is held in.
fn v2(pdu: Pdu) -> Packet {
    Packet::new(Version::V2, pdu)
}

/// AS 64496 names AS 64497 and AS 64498 as its providers.
fn aspa() -> Pdu {
    Pdu::Aspa(Aspa {
        announce: true,
        customer: 64496,
        providers: vec![64497, 64498],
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

/// A session, the clock it is told the time by, and the part of the
/// database that is its cache's.
struct Peer {
    session: Session,
    t0: Instant,
    /// What `Install` and `Flush` have left: the cache's VRPs.
    held: BTreeSet<Vrp>,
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
            held: BTreeSet::new(),
            last: Vec::new(),
        }
    }

    fn at(&self, secs: u64) -> Instant {
        self.t0 + Duration::from_secs(secs)
    }

    /// Do to the database what the actions ask, and write each as a
    /// line.
    fn done(&mut self, actions: Vec<Action>) -> Vec<String> {
        self.last = actions.clone();
        actions
            .into_iter()
            .map(|action| match action {
                Action::Connect => "connect".to_string(),
                Action::Send(packet) => format!("send {packet}"),
                Action::Close(None) => "close".to_string(),
                Action::Close(Some(packet)) => format!("close {packet}"),
                Action::Install(Update::Full(vrps)) => {
                    let line = format!("install all {}", names(&vrps));
                    self.held = vrps;
                    line
                }
                Action::Install(Update::Delta { announce, withdraw }) => {
                    for v in &withdraw {
                        assert!(self.held.remove(v), "withdrawn but not held: {v:?}");
                    }
                    for v in &announce {
                        assert!(self.held.insert(*v), "announced but held: {v:?}");
                    }
                    format!("install +{} -{}", names(&announce), names(&withdraw))
                }
                Action::Flush => {
                    self.held.clear();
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
        let held = &self.held;
        let actions = self
            .session
            .packet(self.t0 + Duration::from_secs(secs), &packet, &|v| {
                held.contains(v)
            });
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

    fn held(&self) -> String {
        names(&self.held)
    }

    fn last_error(&self) -> &str {
        &self.session.stats.last_error.as_ref().expect("an error").1
    }
}

/// A session with its first query out, at second 0.
fn asking() -> Peer {
    let mut peer = Peer::new();
    assert_eq!(peer.start(0), ["connect"]);
    assert_eq!(peer.connected(0), ["send v1 Reset Query"]);
    peer
}

/// A session that holds `vrps` as of second 0, under Session ID 7 and
/// serial 10, in version 1 and with the intervals [`T`].
fn synced(vrps: &[Vrp]) -> Peer {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v1(response(7))), NONE);
    for v in vrps {
        assert_eq!(peer.feed(0, v1(announce(*v))), NONE);
    }
    peer.feed(0, v1(end(7, 10)));
    assert_eq!(peer.session.state(), State::Synced);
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
    assert_eq!(peer.connected(1), ["send v1 Reset Query"]);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    assert_eq!(peer.connected(1), NONE);

    // Nothing is handed over before End of Data.
    assert_eq!(peer.feed(1, v1(response(7))), NONE);
    assert_eq!(peer.feed(1, v1(announce(c()))), NONE);
    assert_eq!(peer.feed(1, v1(announce(a()))), NONE);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.session.expire_at(), None);

    assert_eq!(peer.feed(2, v1(end(7, 10))), ["install all [a, c]"]);
    assert_eq!(peer.session.state(), State::Synced);
    assert_eq!(
        peer.session.held(),
        Some(Held {
            version: Version::V1,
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
    assert_eq!(peer.tick(300), ["send v1 Serial Query session 7 serial 10"]);
    assert_eq!(peer.session.state(), State::Syncing(Query::Serial));
    assert_eq!(peer.session.refresh_at(), None);

    assert_eq!(peer.feed(300, v1(response(7))), NONE);
    assert_eq!(peer.feed(300, v1(announce(b()))), NONE);
    assert_eq!(peer.feed(300, v1(withdraw(a()))), NONE);
    assert_eq!(peer.session.state(), State::Syncing(Query::Serial));
    assert_eq!(peer.held(), "[a, c]");
    assert_eq!(peer.feed(301, v1(end(7, 11))), ["install +[b] -[a]"]);
    assert_eq!(peer.held(), "[b, c]");
    assert_eq!(peer.session.held().unwrap().serial, 11);
    // Both timers start again at the End of Data.
    assert_eq!(peer.session.refresh_at(), Some(peer.at(601)));
    assert_eq!(peer.session.expire_at(), Some(peer.at(1201)));

    // An answer with nothing in it: the cache is alive, and the timers
    // start again.
    assert_eq!(peer.tick(600), NONE);
    assert_eq!(peer.tick(601), ["send v1 Serial Query session 7 serial 11"]);
    assert_eq!(peer.feed(601, v1(response(7))), NONE);
    assert_eq!(peer.feed(602, v1(end(7, 11))), ["install +[] -[]"]);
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
    assert_eq!(peer.feed(5, v1(notify(7, 10))), NONE);
    assert_eq!(
        peer.feed(6, v1(notify(7, 11))),
        ["send v1 Serial Query session 7 serial 10"]
    );
    // The query is out: a second notify does not send a second one.
    assert_eq!(peer.feed(6, v1(notify(7, 12))), NONE);
    assert_eq!(peer.feed(6, v1(response(7))), NONE);

    // One inside the answer, for a serial past the one the answer ends
    // on: asked for as soon as the answer is complete.
    assert_eq!(peer.feed(6, v1(notify(7, 12))), NONE);
    assert_eq!(
        peer.feed(7, v1(end(7, 11))),
        [
            "install +[] -[]",
            "send v1 Serial Query session 7 serial 11"
        ]
    );
    assert_eq!(peer.session.state(), State::Syncing(Query::Serial));

    // One for the serial the answer ends on: nothing more to ask.
    assert_eq!(peer.feed(7, v1(response(7))), NONE);
    assert_eq!(peer.feed(7, v1(notify(7, 12))), NONE);
    assert_eq!(peer.feed(8, v1(end(7, 12))), ["install +[] -[]"]);
    assert_eq!(peer.session.state(), State::Synced);

    // One of another answer's session is not this answer's business.
    assert_eq!(
        peer.feed(9, v1(notify(7, 13))),
        ["send v1 Serial Query session 7 serial 12"]
    );
    assert_eq!(peer.feed(9, v1(response(7))), NONE);
    assert_eq!(peer.feed(9, v1(notify(8, 99))), NONE);
    assert_eq!(peer.feed(9, v1(end(7, 13))), ["install +[] -[]"]);
    assert_eq!(peer.session.state(), State::Synced);
}

/// A Serial Notify taken note of during an answer is that connection's:
/// it asks nothing of the next one.
#[test]
fn a_serial_notify_does_not_outlive_its_connection() {
    let mut peer = synced(&[a()]);
    assert_eq!(peer.tick(300), ["send v1 Serial Query session 7 serial 10"]);
    assert_eq!(peer.feed(300, v1(response(7))), NONE);
    // The answer may end short of serial 12: noted.
    assert_eq!(peer.feed(300, v1(notify(7, 12))), NONE);
    assert_eq!(peer.lost(301, "gone"), ["close"]);

    assert_eq!(peer.tick(361), ["connect"]);
    assert_eq!(
        peer.connected(361),
        ["send v1 Serial Query session 7 serial 10"]
    );
    assert_eq!(peer.feed(361, v1(response(7))), NONE);
    // This answer ends at 11, and nothing on this connection said there
    // is more.
    assert_eq!(peer.feed(361, v1(end(7, 11))), ["install +[] -[]"]);
    assert_eq!(peer.session.state(), State::Synced);
}

/// RFC 8210 §7: "The router MUST ignore any Serial Notify PDUs it might
/// receive from the cache during this initial startup period, regardless
/// of the Protocol Version field".
#[test]
fn a_serial_notify_before_the_first_answer_is_ignored() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v0(notify(3, 99))), NONE);
    assert_eq!(peer.feed(0, v1(notify(3, 99))), NONE);
    // Neither was taken for the cache's version, nor for its answer.
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    // The version 0 answer that follows is still the first one.
    assert_eq!(peer.feed(0, v0(response(3))), NONE);
    assert_eq!(peer.session.version(), Version::V0);

    // One in a version above the router's own is ignored like the rest.
    let mut peer = asking();
    assert_eq!(peer.feed(0, v2(notify(3, 99))), NONE);
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    assert_eq!(peer.feed(0, v1(response(3))), NONE);
    assert_eq!(peer.feed(0, v1(end(3, 1))), ["install all []"]);
}

/// RFC 8210 §8.3.
#[test]
fn a_cache_reset_is_answered_with_a_reset_query_on_the_same_connection() {
    let mut peer = synced(&[a(), b()]);
    assert_eq!(peer.tick(300), ["send v1 Serial Query session 7 serial 10"]);
    assert_eq!(peer.feed(300, v1(Pdu::CacheReset)), ["send v1 Reset Query"]);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    // What is held stays in use until the answer is complete.
    assert_eq!(peer.held(), "[a, b]");
    assert_eq!(peer.session.expire_at(), Some(peer.at(900)));

    // The answer may be under a Session ID of its own.
    assert_eq!(peer.feed(300, v1(response(8))), NONE);
    assert_eq!(peer.feed(300, v1(announce(b()))), NONE);
    assert_eq!(peer.feed(300, v1(announce(c()))), NONE);
    assert_eq!(peer.feed(301, v1(end(8, 1))), ["install all [b, c]"]);
    assert_eq!(
        peer.session.held(),
        Some(Held {
            version: Version::V1,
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
    assert_eq!(peer.tick(300), ["send v1 Serial Query session 7 serial 10"]);
    assert_eq!(
        peer.feed(300, v1(response(8))),
        [
            "close v1 Error Report 0 (Corrupt Data): \
             Session ID 8, not 7: the cache's data is dropped",
            "connect",
            "flush"
        ]
    );
    assert_eq!(peer.report().pdu, bytes(&v1(response(8))));
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.state(), State::Connecting);
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.session.expire_at(), None);
    assert_eq!(peer.session.stats.flushes, 1);
    // Everything is asked for, at once.
    assert_eq!(peer.connected(300), ["send v1 Reset Query"]);

    // The End of Data is not of the session of its Cache Response
    // (§5.8). The cache was dialed at once a moment ago and nothing
    // came of it: this time the Retry interval is waited out.
    assert_eq!(peer.feed(300, v1(response(8))), NONE);
    assert_eq!(peer.feed(300, v1(announce(b()))), NONE);
    assert_eq!(
        peer.feed(300, v1(end(9, 1))),
        [
            "close v1 Error Report 0 (Corrupt Data): \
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
    assert_eq!(peer.connected(360), ["send v1 Reset Query"]);
    assert_eq!(peer.feed(360, v1(response(8))), NONE);
    assert_eq!(peer.feed(360, v1(announce(b()))), NONE);
    assert_eq!(peer.feed(360, v1(end(8, 1))), ["install all [b]"]);
    assert_eq!(
        peer.feed(361, v1(notify(9, 2))),
        [
            "close v1 Error Report 0 (Corrupt Data): \
             Session ID 9, not 8: the cache's data is dropped",
            "connect",
            "flush"
        ]
    );
    assert_eq!(peer.report().pdu, bytes(&v1(notify(9, 2))));
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.stats.flushes, 3);
    // The Refresh timer of the session that ended does not run on.
    assert_eq!(peer.session.refresh_at(), None);
}

/// RFC 8210 §5.6 and §12, in the answer to a Reset Query.
#[test]
fn a_vrp_twice_in_a_full_answer_is_an_error() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v1(response(7))), NONE);
    assert_eq!(peer.feed(0, v1(announce(a()))), NONE);
    assert_eq!(
        peer.feed(1, v1(announce(a()))),
        [
            "close v1 Error Report 7 (Duplicate Announcement Received): \
          Duplicate Announcement Received: 192.0.2.0/24 max-length 24 AS 65001"
        ]
    );
    assert_eq!(peer.report().pdu, bytes(&v1(announce(a()))));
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
    assert_eq!(peer.connected(601), ["send v1 Reset Query"]);

    // A withdrawal of what the answer has not announced.
    assert_eq!(peer.feed(601, v1(response(7))), NONE);
    assert_eq!(peer.feed(601, v1(announce(a()))), NONE);
    assert_eq!(
        peer.feed(601, v1(withdraw(c()))),
        ["close v1 Error Report 6 (Withdrawal of Unknown Record): \
          Withdrawal of Unknown Record: 2001:db8::/32 max-length 48 AS 65003"]
    );
    assert_eq!(peer.report().pdu, bytes(&v1(withdraw(c()))));
}

#[test]
fn a_withdrawal_of_what_a_full_answer_announced_takes_it_out() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v1(response(7))), NONE);
    assert_eq!(peer.feed(0, v1(announce(a()))), NONE);
    assert_eq!(peer.feed(0, v1(announce(b()))), NONE);
    assert_eq!(peer.feed(0, v1(withdraw(a()))), NONE);
    assert_eq!(peer.feed(0, v1(end(7, 1))), ["install all [b]"]);
}

/// The same in the answer to a Serial Query, where what the cache has is
/// what the database holds from it plus the answer so far.
#[test]
fn a_change_that_changes_nothing_is_an_error() {
    // Announced, and held already.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v1(response(7))), NONE);
    assert_eq!(
        peer.feed(300, v1(announce(a()))),
        [
            "close v1 Error Report 7 (Duplicate Announcement Received): \
          Duplicate Announcement Received: 192.0.2.0/24 max-length 24 AS 65001"
        ]
    );
    // The data stays; the point reached does not: what is held and what
    // the cache has are not the same any more.
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.held(), None);
    assert_eq!(peer.session.expire_at(), Some(peer.at(900)));
    assert_eq!(peer.session.retry_at(), Some(peer.at(360)));
    assert_eq!(peer.tick(360), ["connect"]);
    assert_eq!(peer.connected(360), ["send v1 Reset Query"]);

    // Withdrawn, and not held.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v1(response(7))), NONE);
    assert_eq!(
        peer.feed(300, v1(withdraw(b()))),
        ["close v1 Error Report 6 (Withdrawal of Unknown Record): \
          Withdrawal of Unknown Record: 198.51.100.0/24 max-length 26 AS 65002"]
    );
    assert_eq!(peer.report().pdu, bytes(&v1(withdraw(b()))));

    // Announced twice in the answer.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v1(response(7))), NONE);
    assert_eq!(peer.feed(300, v1(announce(b()))), NONE);
    assert!(
        peer.feed(300, v1(announce(b())))[0].starts_with("close v1 Error Report 7 "),
        "{:?}",
        peer.last
    );

    // Withdrawn twice in the answer.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v1(response(7))), NONE);
    assert_eq!(peer.feed(300, v1(withdraw(a()))), NONE);
    assert!(
        peer.feed(300, v1(withdraw(a())))[0].starts_with("close v1 Error Report 6 "),
        "{:?}",
        peer.last
    );
}

#[test]
fn changes_that_cancel_out_in_one_answer_come_to_nothing() {
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v1(response(7))), NONE);
    // Came and went.
    assert_eq!(peer.feed(300, v1(announce(b()))), NONE);
    assert_eq!(peer.feed(300, v1(withdraw(b()))), NONE);
    // Went and came back.
    assert_eq!(peer.feed(300, v1(withdraw(a()))), NONE);
    assert_eq!(peer.feed(300, v1(announce(a()))), NONE);
    assert_eq!(peer.feed(300, v1(announce(c()))), NONE);
    assert_eq!(peer.feed(300, v1(end(7, 12))), ["install +[c] -[]"]);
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
        ["send v1 Serial Query session 7 serial 10"]
    );
    assert_eq!(peer.session.stats.connects, 2);

    // A cache that closes on the Serial Query is asked for everything
    // the next time. The data is still there.
    assert_eq!(peer.lost(71, "the cache closed the connection"), ["close"]);
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.tick(131), ["connect"]);
    assert_eq!(peer.connected(131), ["send v1 Reset Query"]);

    // A connection that does not open is one more failure.
    let mut peer = synced(&[a()]);
    peer.lost(10, "the cache closed the connection");
    assert_eq!(peer.tick(70), ["connect"]);
    assert_eq!(peer.lost(71, "connect failed: refused"), ["close"]);
    assert_eq!(peer.session.retry_at(), Some(peer.at(131)));
    assert_eq!(peer.tick(131), ["connect"]);
    assert_eq!(
        peer.connected(131),
        ["send v1 Serial Query session 7 serial 10"]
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
    assert_eq!(peer.connected(901), ["send v1 Reset Query"]);

    // While waiting to retry: the wait goes on.
    let mut peer = synced(&[a()]);
    peer.lost(890, "gone");
    assert_eq!(peer.tick(900), ["flush"]);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.tick(950), ["connect"]);

    // With the connection open and nothing asked: everything is asked
    // for there and then.
    let mut peer = synced(&[a()]);
    assert_eq!(peer.tick(900), ["flush", "send v1 Reset Query"]);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    assert_eq!(peer.held(), "[]");

    // With changes on their way: they are changes to what is gone.
    let mut peer = synced(&[a()]);
    assert_eq!(peer.tick(300), ["send v1 Serial Query session 7 serial 10"]);
    assert_eq!(peer.feed(899, v1(response(7))), NONE);
    assert_eq!(peer.feed(899, v1(announce(b()))), NONE);
    assert_eq!(peer.tick(900), ["flush", "close", "connect"]);
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.connected(900), ["send v1 Reset Query"]);

    // The same before the Cache Response.
    let mut peer = synced(&[a()]);
    peer.session.set_overrides(Overrides {
        refresh: Some(890),
        ..Overrides::default()
    });
    peer.tick(300);
    peer.feed(300, v1(response(7)));
    peer.feed(301, v1(end(7, 10)));
    assert_eq!(peer.session.refresh_at(), Some(peer.at(1191)));
    assert_eq!(peer.session.expire_at(), Some(peer.at(1201)));
    assert_eq!(
        peer.tick(1191),
        ["send v1 Serial Query session 7 serial 10"]
    );
    assert_eq!(peer.tick(1201), ["flush", "close", "connect"]);

    // With everything on its way: the answer is let through.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v1(Pdu::CacheReset)), ["send v1 Reset Query"]);
    assert_eq!(peer.feed(899, v1(response(8))), NONE);
    assert_eq!(peer.tick(900), ["flush"]);
    assert_eq!(peer.session.state(), State::Syncing(Query::Reset));
    assert_eq!(peer.feed(900, v1(announce(b()))), NONE);
    assert_eq!(peer.feed(901, v1(end(8, 1))), ["install all [b]"]);
    assert_eq!(peer.held(), "[b]");
}

/// RFC 8210 §8.4 and §12.
#[test]
fn an_error_report_ends_the_session_and_is_not_answered() {
    // No Data Available, to the first query.
    let mut peer = asking();
    assert_eq!(
        peer.feed(0, v1(error(ErrorCode::NoDataAvailable, "still loading"))),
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
        peer.feed(300, v1(error(ErrorCode::NoDataAvailable, ""))),
        ["close"]
    );
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.expire_at(), Some(peer.at(900)));
    assert_eq!(
        peer.last_error(),
        "the cache reported No Data Available (2)"
    );
    assert_eq!(peer.tick(360), ["connect"]);
    assert_eq!(peer.connected(360), ["send v1 Reset Query"]);

    // A fatal one out of the blue.
    let mut peer = synced(&[a()]);
    assert_eq!(
        peer.feed(5, v1(error(ErrorCode::InternalError, "out of memory"))),
        ["close"]
    );
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.held(), None);

    // A code there is no name for.
    let mut peer = synced(&[a()]);
    let unknown = Pdu::ErrorReport(ErrorReport {
        code: 99,
        pdu: Vec::new(),
        text: String::new(),
    });
    assert_eq!(peer.feed(5, v1(unknown)), ["close"]);
    assert_eq!(peer.last_error(), "the cache reported error 99");
}

/// RFC 8210 §5.1, from the cache's side: a cache that finds the Session
/// ID of a Serial Query is not its own says Corrupt Data, "and the
/// router MUST flush all data learned from that cache".
#[test]
fn corrupt_data_in_answer_to_a_serial_query_flushes() {
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(
        peer.feed(300, v1(error(ErrorCode::CorruptData, "no such session"))),
        ["close", "connect", "flush"]
    );
    assert_eq!(peer.held(), "[]");
    assert_eq!(peer.session.expire_at(), None);
    assert_eq!(peer.connected(300), ["send v1 Reset Query"]);

    // In answer to a Reset Query it is one more fatal error: there was
    // no Session ID in the query.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v1(Pdu::CacheReset)), ["send v1 Reset Query"]);
    assert_eq!(
        peer.feed(300, v1(error(ErrorCode::CorruptData, ""))),
        ["close"]
    );
    assert_eq!(peer.held(), "[a]");

    // And so it is once the answer has begun.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    peer.feed(300, v1(response(7)));
    assert_eq!(
        peer.feed(300, v1(error(ErrorCode::CorruptData, ""))),
        ["close"]
    );
    assert_eq!(peer.held(), "[a]");
}

/// RFC 8210 §7, case 2: "The cache may reply with a version 0 response.
/// In this case, the router MUST either downgrade to version 0 or
/// terminate the connection."
#[test]
fn a_version_0_answer_to_a_reset_query_is_carried_on_with() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v0(response(5))), NONE);
    assert_eq!(peer.session.version(), Version::V0);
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

    // From here on the session is a version 0 one.
    assert_eq!(peer.tick(3601), ["send v0 Serial Query session 5 serial 3"]);
    assert_eq!(peer.feed(3601, v0(response(5))), NONE);
    assert_eq!(
        peer.feed(3601, v0(end_with(5, 4, None))),
        ["install +[] -[]"]
    );

    // And the version is remembered for the next connection.
    assert_eq!(peer.lost(3700, "gone"), ["close"]);
    assert_eq!(peer.tick(4300), ["connect"]);
    assert_eq!(
        peer.connected(4300),
        ["send v0 Serial Query session 5 serial 4"]
    );
}

/// RFC 8210 §7, case 1, and §6: "if the router needs to downgrade to a
/// lower protocol version number, it MAY send the first Serial Query or
/// Reset Query immediately."
#[test]
fn unsupported_version_is_answered_in_the_cache_s_version_at_once() {
    // A version 0 cache says so in version 0.
    let mut peer = asking();
    assert_eq!(
        peer.feed(0, v0(error(ErrorCode::UnsupportedVersion, ""))),
        ["close", "connect"]
    );
    assert_eq!(peer.session.version(), Version::V0);
    assert_eq!(
        peer.last_error(),
        "the cache speaks version 0, not 1: Unsupported Protocol Version (4)"
    );
    assert_eq!(peer.connected(0), ["send v0 Reset Query"]);

    // If it does not speak that either, the top version is tried again,
    // after the Retry interval.
    assert_eq!(
        peer.feed(0, v0(error(ErrorCode::UnsupportedVersion, ""))),
        ["close"]
    );
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.retry_at(), Some(peer.at(600)));

    // A cache that says it in the version of the query: one lower.
    let mut peer = asking();
    assert_eq!(
        peer.feed(0, v1(error(ErrorCode::UnsupportedVersion, "v0 only"))),
        ["close", "connect"]
    );
    assert_eq!(peer.session.version(), Version::V0);
    assert_eq!(
        peer.last_error(),
        "the cache reported Unsupported Protocol Version (4): v0 only"
    );
    assert_eq!(peer.connected(0), ["send v0 Reset Query"]);
    // The version 0 answer then goes through.
    assert_eq!(peer.feed(0, v0(response(5))), NONE);
    assert_eq!(peer.feed(0, v0(end_with(5, 1, None))), ["install all []"]);

    // Once the cache has answered, the code is one more fatal error.
    let mut peer = synced(&[a()]);
    assert_eq!(
        peer.feed(5, v1(error(ErrorCode::UnsupportedVersion, ""))),
        ["close"]
    );
    assert_eq!(peer.session.version(), Version::V1);
}

/// RFC 8210 §5.1: "routers MUST treat sessions with different Protocol
/// Version fields as separate sessions even if they do happen to have
/// the same Session ID."
#[test]
fn a_serial_of_one_version_is_not_asked_from_in_another() {
    let mut peer = synced(&[a()]);
    peer.lost(10, "gone");
    assert_eq!(peer.tick(70), ["connect"]);
    assert_eq!(
        peer.connected(70),
        ["send v1 Serial Query session 7 serial 10"]
    );
    // The cache came back speaking version 0, and answers under the
    // same Session ID. Its changes are not changes to what is held.
    assert_eq!(peer.feed(70, v0(response(7))), ["close", "connect"]);
    assert_eq!(peer.session.version(), Version::V0);
    assert_eq!(peer.last_error(), "the cache speaks version 0, not 1");
    // Nothing is flushed for it: the data is replaced by the answer.
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.connected(70), ["send v0 Reset Query"]);
    assert_eq!(peer.feed(70, v0(response(7))), NONE);
    assert_eq!(peer.feed(70, v0(announce(b()))), NONE);
    assert_eq!(
        peer.feed(71, v0(end_with(7, 10, None))),
        ["install all [b]"]
    );

    // And back: the cache answers a version 0 query with a version 1
    // Error Report. Version 1 it is, with everything asked for.
    peer.lost(80, "gone");
    assert_eq!(peer.tick(680), ["connect"]);
    assert_eq!(
        peer.connected(680),
        ["send v0 Serial Query session 7 serial 10"]
    );
    assert_eq!(
        peer.feed(680, v1(error(ErrorCode::UnsupportedVersion, ""))),
        ["close", "connect"]
    );
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(peer.connected(680), ["send v1 Reset Query"]);
}

/// RFC 8210 §7: "If either party receives a PDU for a different Protocol
/// Version once the above negotiation completes, that party MUST drop
/// the session; unless the PDU containing the unexpected Protocol
/// Version was itself an Error Report PDU, the party dropping the
/// session SHOULD send an Error Report with an error code of 8".
#[test]
fn another_version_inside_a_session_ends_it() {
    let mut peer = synced(&[a()]);
    assert_eq!(
        peer.feed(5, v0(notify(7, 11))),
        ["close v1 Error Report 8 (Unexpected Protocol Version): \
          a version 0 PDU in a version 1 session"]
    );
    assert_eq!(peer.report().pdu, bytes(&v0(notify(7, 11))));
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.held(), None);

    // An Error Report is not answered with one.
    let mut peer = synced(&[a()]);
    assert_eq!(
        peer.feed(5, v0(error(ErrorCode::InternalError, ""))),
        ["close"]
    );
    assert_eq!(peer.last_error(), "a version 0 PDU in a version 1 session");

    // Inside the first answer as well.
    let mut peer = asking();
    assert_eq!(peer.feed(0, v1(response(7))), NONE);
    assert!(
        peer.feed(0, v0(announce(a())))[0].starts_with("close v1 Error Report 8 "),
        "{:?}",
        peer.last
    );

    // And inside a first answer whose version the session took: a cache
    // that answers a version 1 query in version 0 has settled on that.
    let mut peer = asking();
    assert_eq!(peer.feed(0, v0(response(7))), NONE);
    assert_eq!(peer.session.version(), Version::V0);
    assert_eq!(
        peer.feed(0, v1(announce(a()))),
        ["close v0 Error Report 8 (Unexpected Protocol Version): \
          a version 1 PDU in a version 0 session"]
    );
    assert_eq!(peer.session.state(), State::Retry);
}

/// A session is opened in version 1 and held in no version above it: the
/// codec reads version 2, and the ASPA PDUs of a version 2 cache have no
/// table here yet.
#[test]
fn a_session_is_opened_in_version_1() {
    assert_eq!(OPEN_VERSION, Version::V1);
    assert!(OPEN_VERSION < Version::LATEST);
    assert_eq!(Session::new(Overrides::default()).version(), Version::V1);
}

/// 8210bis §7: a cache that supports no version as low as the query's
/// "MUST send an Error Report PDU with Protocol Version C and Error Code
/// 4 and disconnect the transport, as negotiation is hopeless". C is
/// above what the router speaks, so there is nothing to fall back to:
/// the same query again, after the Retry interval.
#[test]
fn a_cache_that_speaks_only_a_higher_version_is_tried_again_later() {
    let mut peer = asking();
    assert_eq!(
        peer.feed(
            0,
            v2(error(ErrorCode::UnsupportedVersion, "version 2 only"))
        ),
        ["close"]
    );
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.retry_at(), Some(peer.at(600)));
    assert_eq!(
        peer.last_error(),
        "the cache speaks version 2, which this router does not: \
         Unsupported Protocol Version (4): version 2 only"
    );
    assert_eq!(peer.tick(599), NONE);
    assert_eq!(peer.tick(600), ["connect"]);
    assert_eq!(peer.connected(600), ["send v1 Reset Query"]);

    // What was held is not asked from any more, and stays in use until
    // Expire.
    let mut peer = synced(&[a()]);
    peer.lost(10, "gone");
    assert_eq!(peer.tick(70), ["connect"]);
    assert_eq!(
        peer.connected(70),
        ["send v1 Serial Query session 7 serial 10"]
    );
    assert_eq!(
        peer.feed(70, v2(error(ErrorCode::UnsupportedVersion, ""))),
        ["close"]
    );
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.held(), None);
}

/// A cache that answers a version 1 query in version 2 breaks 8210bis
/// §7 ("the cache MUST establish the session at protocol version Q").
/// Its answer is not taken for the version of the session, as a version
/// 0 answer is: it is refused, and the session stays where it was.
#[test]
fn an_answer_in_a_higher_version_is_refused() {
    let mut peer = asking();
    assert_eq!(
        peer.feed(0, v2(response(7))),
        ["close v1 Error Report 4 (Unsupported Protocol Version): \
          the cache speaks version 2, which this router does not"]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(response(7))));
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.session.retry_at(), Some(peer.at(600)));

    // The first PDU of a version 2 answer may be an ASPA PDU for all the
    // session knows: it is refused the same way.
    let mut peer = asking();
    assert!(
        peer.feed(0, v2(aspa()))[0]
            .starts_with("close v1 Error Report 4 (Unsupported Protocol Version): "),
        "{:?}",
        peer.last
    );
    assert_eq!(peer.session.version(), Version::V1);
}

/// Once the cache has answered in version 1, a version 2 PDU is one of
/// another version like any other (RFC 8210 §7, Error Code 8). No ASPA
/// PDU reaches the answer that is being received.
#[test]
fn a_version_2_pdu_inside_a_version_1_session_ends_it() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v1(response(7))), NONE);
    assert_eq!(peer.feed(0, v1(announce(a()))), NONE);
    assert_eq!(
        peer.feed(0, v2(aspa())),
        ["close v1 Error Report 8 (Unexpected Protocol Version): \
          a version 2 PDU in a version 1 session"]
    );
    assert_eq!(peer.report().pdu, bytes(&v2(aspa())));
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.held(), "[]");

    // The codec gives no ASPA PDU in version 1 (it is not a type of that
    // version). One made by hand has no place in an answer.
    let mut peer = asking();
    assert_eq!(peer.feed(0, v1(response(7))), NONE);
    assert_eq!(
        peer.feed(0, v1(aspa())),
        ["close v1 Error Report 0 (Corrupt Data): ASPA while syncing (reset)"]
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
            peer.feed(0, v1(pdu.clone())),
            [format!(
                "close v1 Error Report 0 (Corrupt Data): {name} while syncing (reset)"
            )]
        );
        assert_eq!(peer.report().pdu, bytes(&v1(pdu)));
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
        assert_eq!(peer.feed(0, v1(response(7))), NONE);
        assert_eq!(
            peer.feed(0, v1(pdu)),
            [format!(
                "close v1 Error Report 0 (Corrupt Data): {name} while syncing (reset)"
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
        let mut peer = synced(&[a()]);
        assert_eq!(
            peer.feed(5, v1(pdu)),
            [format!(
                "close v1 Error Report 0 (Corrupt Data): {name} while synced"
            )]
        );
        // The data stays, and everything is asked for the next time.
        assert_eq!(peer.held(), "[a]");
        assert_eq!(peer.session.held(), None);
    }

    // A Cache Response to a Serial Query comes once.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v1(response(7))), NONE);
    assert_eq!(
        peer.feed(300, v1(response(7))),
        ["close v1 Error Report 0 (Corrupt Data): Cache Response while syncing (serial)"]
    );
}

/// RFC 8210 §5.10: router keys are part of an answer. Nothing here uses
/// them.
#[test]
fn a_router_key_inside_an_answer_is_passed_over() {
    let mut peer = asking();
    assert_eq!(peer.feed(0, v1(response(7))), NONE);
    assert_eq!(peer.feed(0, v1(router_key())), NONE);
    assert_eq!(peer.feed(0, v1(announce(a()))), NONE);
    assert_eq!(peer.feed(0, v1(end(7, 1))), ["install all [a]"]);
}

#[test]
fn what_cannot_be_read_is_reported_with_its_octets() {
    let mut peer = synced(&[a()]);
    // A PDU type there is none of.
    let bad = [1u8, 99, 0, 0, 0, 0, 0, 8];
    let why = Packet::parse(&bad).unwrap_err().to_string();
    assert_eq!(
        peer.garbled(20, &bad),
        [format!(
            "close v1 Error Report 5 (Unsupported PDU Type): {why}"
        )]
    );
    assert_eq!(peer.report().pdu, bad);
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.last_error(), format!("unreadable PDU: {why}"));
    assert_eq!(peer.held(), "[a]");
    assert_eq!(peer.session.held(), None);

    // A version there is none of.
    let mut peer = synced(&[a()]);
    let bad = [9u8, 3, 0, 0, 0, 0, 0, 8];
    assert!(
        peer.garbled(20, &bad)[0]
            .starts_with("close v1 Error Report 4 (Unsupported Protocol Version): "),
        "{:?}",
        peer.last
    );

    // A version the codec reads and no session is held in, in a PDU
    // that is wrong in itself: an ASPA PDU that lists a provider twice,
    // and an End of Data of the wrong length. Its version is what is
    // reported; ASPA Provider List Error is no code of version 1.
    for bad in [
        &[
            2u8, 11, 1, 0, 0, 0, 0, 20, 0, 0, 0xfb, 0xf0, 0, 0, 0xfb, 0xf1, 0, 0, 0xfb, 0xf1,
        ][..],
        &[2u8, 7, 0, 7, 0, 0, 0, 12, 0, 0, 0, 10][..],
    ] {
        let mut peer = synced(&[a()]);
        let why = Packet::parse(bad).unwrap_err().to_string();
        assert_eq!(
            peer.garbled(20, bad),
            [format!(
                "close v1 Error Report 4 (Unsupported Protocol Version): {why}"
            )]
        );
        assert_eq!(peer.report().pdu, bad);
        assert_eq!(peer.session.state(), State::Retry);
        assert_eq!(peer.session.version(), Version::V1);
    }

    // RFC 8210 §5.11: "An Error Report PDU MUST NOT be sent for an Error
    // Report PDU." This one's two lengths do not add up to its Length.
    let mut peer = synced(&[a()]);
    let bad = [1u8, 10, 0, 0, 0, 0, 0, 16, 0, 0, 0, 99, 0, 0, 0, 0];
    assert_eq!(peer.garbled(20, &bad), ["close"]);
    assert_eq!(peer.session.state(), State::Retry);

    // With no connection there is nobody to tell.
    assert_eq!(peer.garbled(21, &bad), NONE);

    // The report is in the version the session is in.
    let mut peer = asking();
    peer.feed(0, v0(response(7)));
    peer.feed(0, v0(end_with(7, 10, None)));
    assert_eq!(peer.session.version(), Version::V0);
    let bad = [0u8, 99, 0, 0, 0, 0, 0, 8];
    assert!(
        peer.garbled(20, &bad)[0].starts_with("close v0 Error Report 5 (Unsupported PDU Type): "),
        "{:?}",
        peer.last
    );
}

#[test]
fn a_query_that_is_not_answered_is_given_up() {
    let mut peer = asking();
    assert_eq!(peer.session.deadline(), Some(peer.at(60)));
    assert_eq!(peer.tick(59), NONE);
    // Each PDU of the answer gives it another minute.
    assert_eq!(peer.feed(59, v1(response(7))), NONE);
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
    assert_eq!(peer.tick(300), ["send v1 Serial Query session 7 serial 10"]);
    assert_eq!(peer.tick(360), ["close"]);
    assert_eq!(peer.tick(420), ["connect"]);
    assert_eq!(
        peer.connected(420),
        ["send v1 Serial Query session 7 serial 10"]
    );
}

#[test]
fn the_cache_s_intervals_are_held_to_their_ranges() {
    let mut peer = asking();
    peer.feed(0, v1(response(7)));
    let sent = Timers {
        refresh: 0,
        retry: 100_000,
        expire: 5,
    };
    peer.feed(0, v1(end_with(7, 1, Some(sent))));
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
    assert_eq!(peer.connected(6), ["send v1 Reset Query"]);
    peer.feed(6, v1(response(7)));
    peer.feed(6, v1(end(7, 1)));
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
    peer.feed(0, v1(response(7)));
    peer.feed(0, v1(end(7, 1)));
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
    peer.feed(0, v1(response(7)));
    let sent = Timers {
        refresh: 3600,
        retry: 600,
        expire: 7200,
    };
    peer.feed(0, v1(end_with(7, 1, Some(sent))));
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
    peer.feed(0, v1(response(7)));
    let sent = Timers {
        refresh: 7200,
        retry: 600,
        expire: 7200,
    };
    peer.feed(0, v1(end_with(7, 1, Some(sent))));
    assert_eq!(peer.session.timers().refresh, 3600);
    assert_eq!(peer.session.timers().expire, 7200);

    // One below the other is left as it is.
    let mut peer = asking();
    peer.feed(0, v1(response(7)));
    let sent = Timers {
        refresh: 7199,
        retry: 600,
        expire: 7200,
    };
    peer.feed(0, v1(end_with(7, 1, Some(sent))));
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
    peer.feed(300, v1(response(7)));
    peer.feed(300, v1(end(7, 11)));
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
    peer.feed(0, v1(response(7)));
    let wild = Timers {
        refresh: 0,
        retry: 100_000,
        expire: 30,
    };
    peer.feed(0, v1(end_with(7, 10, Some(wild))));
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
        peer.feed(5, v1(error(ErrorCode::NoDataAvailable, text))),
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
        peer.last_error(),
        "the cache speaks version 0, not 1: \
         Unsupported Protocol Version (4): v0\u{fffd}only"
    );
}

#[test]
fn an_answer_with_too_many_vrps_is_refused() {
    let mut peer = asking();
    peer.session.set_max_vrps(2);
    peer.feed(0, v1(response(7)));
    assert_eq!(peer.feed(0, v1(announce(a()))), NONE);
    assert_eq!(peer.feed(0, v1(announce(b()))), NONE);
    assert_eq!(
        peer.feed(0, v1(announce(c()))),
        ["close v1 Error Report 1 (Internal Error): more than 2 VRPs in one answer"]
    );
    // RFC 8210 §5.11: not about one PDU, so it carries none.
    assert!(peer.report().pdu.is_empty());
    assert_eq!(peer.session.state(), State::Retry);
    assert_eq!(peer.held(), "[]");

    // The changes of an answer to a Serial Query count the same.
    let mut peer = synced(&[a()]);
    peer.session.set_max_vrps(1);
    peer.tick(300);
    peer.feed(300, v1(response(7)));
    assert_eq!(peer.feed(300, v1(announce(b()))), NONE);
    assert!(
        peer.feed(300, v1(announce(c())))[0].starts_with("close v1 Error Report 1 "),
        "{:?}",
        peer.last
    );
    assert_eq!(peer.held(), "[a]");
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
    assert_eq!(peer.connected(5), ["send v1 Reset Query"]);
    peer.feed(5, v1(response(8)));
    peer.feed(5, v1(announce(b())));
    assert_eq!(peer.feed(6, v1(end(8, 1))), ["install all [b]"]);

    // A session that had come down to version 0.
    let mut peer = asking();
    peer.feed(0, v0(response(5)));
    peer.feed(0, v0(end_with(5, 1, None)));
    assert_eq!(peer.session.version(), Version::V0);
    assert_eq!(peer.restart(5), ["close", "connect"]);
    assert_eq!(peer.session.version(), Version::V1);
    assert_eq!(peer.connected(5), ["send v1 Reset Query"]);

    // One that waits to retry has no connection to close.
    let mut peer = synced(&[a()]);
    peer.lost(10, "gone");
    assert_eq!(peer.restart(11), ["connect"]);
    assert_eq!(peer.session.retry_at(), None);

    // After a restart the cache may be dialed at once again for a
    // Session ID that does not match.
    let mut peer = synced(&[a()]);
    peer.tick(300);
    assert_eq!(peer.feed(300, v1(response(8))).len(), 3);
    assert_eq!(peer.restart(301), ["close", "connect"]);
    peer.connected(301);
    peer.feed(301, v1(response(8)));
    assert_eq!(
        peer.feed(301, v1(end(9, 1))),
        [
            "close v1 Error Report 0 (Corrupt Data): \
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
    assert_eq!(peer.connected(901), ["send v1 Reset Query"]);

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
    assert_eq!(peer.feed(0, v1(response(7))), NONE);
    assert_eq!(peer.connected(0), NONE);
    assert_eq!(peer.lost(0, "gone"), NONE);
    assert_eq!(peer.tick(10_000), NONE);
    assert_eq!(peer.session.state(), State::Idle);
    assert_eq!(peer.session.stats.failures, 0);

    // While the connection is being opened.
    assert_eq!(peer.start(0), ["connect"]);
    assert_eq!(peer.feed(0, v1(response(7))), NONE);
    assert_eq!(peer.session.state(), State::Connecting);

    // While waiting to retry.
    assert_eq!(peer.lost(1, "connect failed: refused"), ["close"]);
    assert_eq!(peer.feed(2, v1(response(7))), NONE);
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
    assert_eq!(peer.connected(11), ["send v1 Reset Query"]);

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
    peer.feed(0, v1(response(7)));
    peer.feed(0, v1(end_with(7, 10, Some(short))));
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
        ["send v1 Serial Query session 7 serial 10"]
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
