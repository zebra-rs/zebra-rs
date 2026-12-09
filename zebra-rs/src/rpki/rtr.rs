//! One RTR session with a cache (draft-ietf-sidrops-8210bis for version
//! 2, RFC 8210 for version 1, RFC 6810 for version 0): what to ask the
//! cache, what each of its answers means, and when to ask again.
//!
//! [`Session`] reads no socket and no clock. It is told what happened and
//! when (the connection opened, a PDU came, time passed) and answers
//! with what to do about it, as a list of [`Action`]. The RPKI task
//! carries the actions out; a test plays the cache by handing in PDUs.
//!
//! ```text
//!            start                  connected
//!   Idle ───────────► Connecting ───────────────► Syncing (reset | serial)
//!                         ▲                           │          ▲
//!                         │ Retry interval            │ End of   │ Refresh interval,
//!                         │                           ▼ Data     │ Serial Notify
//!                       Retry ◄──── any failure ──── Synced ─────┘
//! ```
//!
//! What the cache sent between Cache Response and End of Data is held
//! back here and handed over in one piece at End of Data
//! ([`Action::Install`]): the database never holds half an answer.
//!
//! The data of a cache outlives its connection. These take it away: the
//! Expire interval running out with no End of Data (RFC 8210 §6), a
//! Session ID that is not the one the data came under (§5.1), the
//! removal of the cache from the configuration, and, in a version 2
//! session, an error that version calls fatal (8210bis §12).
//!
//! The version is settled anew each time the cache is dialed after a
//! wait: the first query is in [`OPEN_VERSION`], and a cache that does
//! not speak it is asked again at once in the version it does (8210bis
//! §7). So a cache that learns a higher version is spoken to in it from
//! its next connection on.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use ipnet::IpNet;
use rtr_packet::{
    Aspa, EndOfData, ErrorCode, ErrorReport, Packet, ParseError, Pdu, Timers, Version,
};

use super::table::Vrp;

/// The version a session is opened in: "the highest version of this
/// protocol the router implements" (8210bis §7). It is the highest the
/// codec reads, and the one that has the ASPA PDU.
pub const OPEN_VERSION: Version = Version::V2;

/// The most VRPs one cache may hold here. The global RPKI holds well
/// under a million; a cache that sends more than this is broken or
/// hostile, and its answer is refused rather than kept in memory.
pub const MAX_VRPS: usize = 4_000_000;

/// The most ASPA records one cache may hold here: one for each customer
/// AS it knows of. Fewer than a hundred thousand ASes are in the global
/// routing table.
pub const MAX_ASPAS: usize = 1_000_000;

/// The most provider ASes the ASPA records of one cache may name in
/// all. The bound on the records is not one on this: a single ASPA PDU
/// has room for 16,380 providers.
pub const MAX_PROVIDER_ASES: usize = 4_000_000;

/// How long a query may go without a PDU of its answer. RFC 8210 has no
/// such limit, and TCP keepalive does not see a cache that holds the
/// connection open and says nothing.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

/// How long until a connection that could not be attempted is tried
/// again, when the Retry interval is not shorter. Nothing went to the
/// cache: there was no route to it yet, no such source address yet, the
/// interface was not in its VRF yet. That is the first try of a router
/// that has just started, and the Retry interval, ten minutes until the
/// cache has sent its own, is the cache's say over the load put on it,
/// not over what the router does before it has sent anything.
pub const UNDIALED_RETRY: Duration = Duration::from_secs(5);

/// The intervals the configuration sets in the place of the cache's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Overrides {
    pub refresh: Option<u32>,
    pub retry: Option<u32>,
    pub expire: Option<u32>,
}

impl Overrides {
    /// The intervals to run with, given the cache's (or the defaults,
    /// when it has sent none).
    ///
    /// A Refresh interval no shorter than the Expire interval would have
    /// the data dropped before it is asked for again, at every round.
    /// RFC 8210 §6 forbids a cache to send such a pair, and the commit
    /// check refuses a configured one, but a configured interval next to
    /// a received one can still come to it. The cache is then asked
    /// twice in each Expire interval.
    fn over(self, timers: Timers) -> Timers {
        let expire = self.expire.unwrap_or(timers.expire);
        let refresh = self.refresh.unwrap_or(timers.refresh);
        Timers {
            refresh: if refresh < expire {
                refresh
            } else {
                (expire / 2).max(Timers::REFRESH_MIN)
            },
            retry: self.retry.unwrap_or(timers.retry),
            expire,
        }
    }
}

/// The two queries a router has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Query {
    /// Everything the cache has.
    Reset,
    /// What changed since the serial held.
    Serial,
}

/// Where a session stands, as `show rpki cache` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Not started, or stopped: there is no address to connect to.
    Idle,
    Connecting,
    /// A query is out and its End of Data has not come.
    Syncing(Query),
    /// Up to date as of the last End of Data, with the connection open.
    Synced,
    /// Waiting out the Retry interval after a failure.
    Retry,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Idle => "idle",
            State::Connecting => "connecting",
            State::Syncing(Query::Reset) => "syncing (reset)",
            State::Syncing(Query::Serial) => "syncing (serial)",
            State::Synced => "synced",
            State::Retry => "retry",
        }
    }
}

/// The point of the cache's data that was reached: the next Serial Query
/// asks from here. Serial numbers of one Session ID in two protocol
/// versions have nothing to do with each other (RFC 8210 §5.1), so the
/// version is part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    pub version: Version,
    pub session_id: u16,
    pub serial: u32,
}

/// How much the database holds from one cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub vrps: usize,
    /// ASPA records: customer ASes.
    pub aspas: usize,
    /// The provider ASes those records name, counted in each.
    pub providers: usize,
}

/// What the database holds from the session's cache. The answer to a
/// Serial Query is a list of changes to it, and is checked against it.
pub trait Holdings {
    /// Whether it holds `vrp`.
    fn vrp(&self, vrp: &Vrp) -> bool;
    /// How many providers its ASPA record for `customer` names, if it
    /// has one.
    fn aspa(&self, customer: u32) -> Option<usize>;
    /// How much it holds in all.
    fn totals(&self) -> Totals;
}

/// What an End of Data brings. An ASPA record is a customer AS and the
/// providers it names; only a version 2 answer has any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// The answer to a Reset Query: every VRP and every ASPA record the
    /// cache has.
    Full {
        vrps: BTreeSet<Vrp>,
        aspas: BTreeMap<u32, Vec<u32>>,
    },
    /// The answer to a Serial Query: the VRPs the cache has that it had
    /// not, and those it had and has no more; the ASPA records it has
    /// from now on, each in the place of the one it had for that
    /// customer AS if it had one, and the customer ASes it has a record
    /// for no more.
    Delta {
        announce: Vec<Vrp>,
        withdraw: Vec<Vrp>,
        aspa_announce: Vec<(u32, Vec<u32>)>,
        aspa_withdraw: Vec<u32>,
    },
}

impl Update {
    /// The cache has nothing: what a flush comes to.
    pub fn nothing() -> Self {
        Update::Full {
            vrps: BTreeSet::new(),
            aspas: BTreeMap::new(),
        }
    }
}

/// What the RPKI task is to do for a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Open a connection to the cache.
    Connect,
    /// Send this on the open connection.
    Send(Packet),
    /// Close the connection, or give up opening it; with a PDU, after
    /// sending that.
    Close(Option<Packet>),
    /// Bring what the database holds from the cache to this.
    Install(Update),
    /// Take everything learned from the cache out of the database.
    Flush,
}

/// What a session counts, for `show rpki cache`.
#[derive(Debug, Clone, Default)]
pub struct Stats {
    /// Connections opened.
    pub connects: u64,
    pub reset_queries: u64,
    pub serial_queries: u64,
    /// Queries answered through to End of Data.
    pub syncs: u64,
    /// The last End of Data.
    pub last_sync: Option<Instant>,
    /// Sessions and connection attempts that ended in an error.
    pub failures: u64,
    /// Times the cache's data was dropped: Expire, a Session ID that
    /// did not match, a fatal error in a version 2 session.
    pub flushes: u64,
    /// The last error, and when.
    pub last_error: Option<(Instant, String)>,
    /// Why the session is in a version below [`OPEN_VERSION`], while it
    /// is: what the cache answered the query in that version with. It
    /// is not an error: a cache speaks the versions it speaks.
    pub lowered: Option<String>,
}

/// The payload PDUs of an answer that has not reached End of Data.
enum Pending {
    /// Of a Reset Query: the cache's VRPs and ASPA records.
    Full {
        vrps: BTreeSet<Vrp>,
        aspas: BTreeMap<u32, Vec<u32>>,
    },
    /// Of a Serial Query: the VRPs that change, `true` for one the cache
    /// has from now on, and the customer ASes whose ASPA record changes,
    /// with the record the cache has from now on or `None` for none.
    Delta {
        vrps: BTreeMap<Vrp, bool>,
        aspas: BTreeMap<u32, Option<Vec<u32>>>,
    },
}

impl Pending {
    fn vrps(&self) -> usize {
        match self {
            Pending::Full { vrps, .. } => vrps.len(),
            Pending::Delta { vrps, .. } => vrps.len(),
        }
    }

    fn query(&self) -> Query {
        match self {
            Pending::Full { .. } => Query::Reset,
            Pending::Delta { .. } => Query::Serial,
        }
    }
}

enum Phase {
    Idle,
    /// Until `retry_at`.
    Retry,
    Connecting,
    /// A query is out; its Cache Response has not come.
    Query(Query),
    /// Between Cache Response and End of Data.
    Receiving {
        session_id: u16,
        pending: Pending,
        /// The ASPA PDUs of the answer so far, and the provider ASes in
        /// those that announce.
        aspa_pdus: usize,
        provider_ases: usize,
    },
    Synced,
}

pub struct Session {
    /// The version the next query is sent in. It is [`OPEN_VERSION`]
    /// each time the cache is dialed after a wait, and follows what the
    /// cache turns out to speak from there (8210bis §7).
    version: Version,
    /// Whether the cache has answered on this connection: from then on
    /// every PDU has to be in `version`.
    negotiated: bool,
    /// Whether a connection was opened without waiting out the Retry
    /// interval, and no End of Data has come since. The next failure
    /// then waits: a cache cannot be dialed in a loop.
    hurried: bool,
    held: Option<Held>,
    phase: Phase,
    overrides: Overrides,
    /// The intervals of the last End of Data, as the cache sent them.
    received: Option<Timers>,
    /// The intervals in use.
    timers: Timers,
    refresh_at: Option<Instant>,
    retry_at: Option<Instant>,
    /// When the cache's data is dropped, if no End of Data comes before.
    /// It runs whatever becomes of the connection.
    expire_at: Option<Instant>,
    /// When the query that is out is given up.
    answer_by: Option<Instant>,
    /// The serial of a Serial Notify that came inside an answer.
    notified: Option<u32>,
    max_vrps: usize,
    max_aspas: usize,
    max_provider_ases: usize,
    pub stats: Stats,
}

fn secs(seconds: u32) -> Duration {
    Duration::from_secs(u64::from(seconds))
}

fn due(at: Option<Instant>, now: Instant) -> bool {
    at.is_some_and(|at| at <= now)
}

/// An Error Report of a `version` session as a line of text. A code
/// that version does not have goes by its number alone. The report's
/// own text is the cache's: it goes to the log and to `show rpki cache`
/// with its control characters replaced.
fn describe(report: &ErrorReport, version: Version) -> String {
    let code = match report.error_code().filter(|code| code.in_version(version)) {
        Some(code) => format!("{code} ({})", report.code),
        None => format!("error {}", report.code),
    };
    let text = report.printable_text();
    if text.is_empty() {
        code
    } else {
        format!("{code}: {text}")
    }
}

impl Session {
    pub fn new(overrides: Overrides) -> Self {
        Self {
            version: OPEN_VERSION,
            negotiated: false,
            hurried: false,
            held: None,
            phase: Phase::Idle,
            overrides,
            received: None,
            // RFC 8210 §6: the defaults, until a query has succeeded.
            timers: overrides.over(Timers::DEFAULT),
            refresh_at: None,
            retry_at: None,
            expire_at: None,
            answer_by: None,
            notified: None,
            max_vrps: MAX_VRPS,
            max_aspas: MAX_ASPAS,
            max_provider_ases: MAX_PROVIDER_ASES,
            stats: Stats::default(),
        }
    }

    pub fn state(&self) -> State {
        match &self.phase {
            Phase::Idle => State::Idle,
            Phase::Retry => State::Retry,
            Phase::Connecting => State::Connecting,
            Phase::Query(query) => State::Syncing(*query),
            Phase::Receiving { pending, .. } => State::Syncing(pending.query()),
            Phase::Synced => State::Synced,
        }
    }

    pub fn version(&self) -> Version {
        self.version
    }

    pub fn held(&self) -> Option<Held> {
        self.held
    }

    pub fn overrides(&self) -> Overrides {
        self.overrides
    }

    /// The intervals of the last End of Data, as the cache sent them.
    pub fn received(&self) -> Option<Timers> {
        self.received
    }

    /// The intervals in use.
    pub fn timers(&self) -> Timers {
        self.timers
    }

    /// When the next Serial Query is due.
    pub fn refresh_at(&self) -> Option<Instant> {
        self.refresh_at
    }

    /// When the next connection attempt is due.
    pub fn retry_at(&self) -> Option<Instant> {
        self.retry_at
    }

    /// When the cache's data is dropped.
    pub fn expire_at(&self) -> Option<Instant> {
        self.expire_at
    }

    /// The configured intervals changed. Each is used from the next time
    /// its timer is started: Refresh and Expire at the next End of Data,
    /// Retry at the next failure. A timer that is running is left alone,
    /// so shortening `expire-interval` drops nothing on the spot.
    pub fn set_overrides(&mut self, overrides: Overrides) {
        self.overrides = overrides;
        let base = self.received.map_or(Timers::DEFAULT, Timers::clamped);
        self.timers = overrides.over(base);
    }

    #[cfg(test)]
    pub fn set_max_vrps(&mut self, max: usize) {
        self.max_vrps = max;
    }

    /// The most ASPA records, and the most provider ASes in them.
    #[cfg(test)]
    pub fn set_max_aspas(&mut self, records: usize, provider_ases: usize) {
        self.max_aspas = records;
        self.max_provider_ases = provider_ases;
    }

    /// When [`Self::tick`] has something to do, if nothing happens
    /// before.
    pub fn deadline(&self) -> Option<Instant> {
        let phase = match self.phase {
            Phase::Retry => self.retry_at,
            Phase::Synced => self.refresh_at,
            Phase::Query(_) | Phase::Receiving { .. } => self.answer_by,
            Phase::Idle | Phase::Connecting => None,
        };
        [phase, self.expire_at].into_iter().flatten().min()
    }

    /// Whether a connection is open.
    fn open(&self) -> bool {
        matches!(
            self.phase,
            Phase::Query(_) | Phase::Receiving { .. } | Phase::Synced
        )
    }

    /// There is a cache to connect to. It is asked in the highest
    /// version again, whatever version it spoke before: a session is
    /// opened "with the highest version of this protocol the router
    /// implements" (8210bis §7).
    pub fn start(&mut self, _now: Instant) -> Vec<Action> {
        match self.phase {
            Phase::Idle | Phase::Retry => {
                self.phase = Phase::Connecting;
                self.retry_at = None;
                self.version = OPEN_VERSION;
                self.stats.lowered = None;
                vec![Action::Connect]
            }
            _ => Vec::new(),
        }
    }

    /// There is no cache to connect to any more. What was learned from
    /// it stays until Expire.
    pub fn stop(&mut self) -> Vec<Action> {
        let actions = match self.phase {
            Phase::Idle | Phase::Retry => Vec::new(),
            _ => vec![Action::Close(None)],
        };
        self.phase = Phase::Idle;
        self.disarm();
        actions
    }

    /// Start over: drop the connection and ask the cache for everything,
    /// in the version a session is opened in. The data stays in use
    /// until the answer is complete. For `clear rpki cache`, and for a
    /// cache whose address or port changed.
    pub fn restart(&mut self, _now: Instant) -> Vec<Action> {
        let mut actions = self.stop();
        self.version = OPEN_VERSION;
        self.stats.lowered = None;
        self.held = None;
        self.hurried = false;
        self.phase = Phase::Connecting;
        actions.push(Action::Connect);
        actions
    }

    /// The connection is open: RFC 8210 §7 has the router speak first.
    pub fn connected(&mut self, now: Instant) -> Vec<Action> {
        if !matches!(self.phase, Phase::Connecting) {
            return Vec::new();
        }
        self.stats.connects += 1;
        self.negotiated = false;
        vec![self.query(now)]
    }

    /// The connection could not be opened, or is gone.
    pub fn lost(&mut self, now: Instant, why: &str) -> Vec<Action> {
        match self.phase {
            Phase::Idle | Phase::Retry => Vec::new(),
            Phase::Query(Query::Serial) => {
                // A cache that closes on a Serial Query, with no word of
                // why, may do so every time: ask for everything next.
                self.held = None;
                self.fail(now, why.to_string(), None)
            }
            _ => self.fail(now, why.to_string(), None),
        }
    }

    /// The connection could not be attempted: nothing went to the cache.
    /// It is not a failed query (RFC 8210 §6), so it is tried again in
    /// [`UNDIALED_RETRY`] and not after the whole Retry interval.
    pub fn undialed(&mut self, now: Instant, why: &str) -> Vec<Action> {
        if !matches!(self.phase, Phase::Connecting) {
            return Vec::new();
        }
        let actions = self.fail(now, why.to_string(), None);
        self.retry_at = Some(now + UNDIALED_RETRY.min(secs(self.timers.retry)));
        actions
    }

    /// What came from the cache cannot be read as a PDU. `front` is the
    /// start of it, for the Error Report.
    pub fn garbled(&mut self, now: Instant, error: &ParseError, front: &[u8]) -> Vec<Action> {
        if !self.open() {
            return Vec::new();
        }
        let text = error.to_string();
        // Once the version is settled, what is wrong with a PDU of
        // another one is its version, whatever else the codec finds in
        // it (8210bis §7).
        let other = self.negotiated
            && error
                .header()
                .is_some_and(|header| header.version != self.version.as_u8());
        let code = if other {
            ErrorCode::UnexpectedVersion
        } else {
            error.error_code()
        };
        // RFC 8210 §5.11: no Error Report about an Error Report.
        let report = error.reportable().then(|| self.error(code, front, &text));
        let why = format!("unreadable PDU: {text}");
        if code == ErrorCode::UnsupportedVersion {
            // A version this router does not read: "data previously
            // learned need not be flushed" (8210bis §12).
            self.held = None;
            return self.fail(now, why, report);
        }
        self.fatal(now, why, report)
    }

    /// Time has passed.
    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        if due(self.expire_at, now) {
            let why = "no End of Data within the Expire interval: the cache's data is dropped";
            self.forget();
            actions.push(Action::Flush);
            match self.phase {
                // Nothing is held any more, so this asks for everything.
                Phase::Synced => {
                    self.stats.last_error = Some((now, why.to_string()));
                    actions.push(self.query(now));
                }
                // The changes that are on their way are changes to what
                // was just dropped.
                Phase::Query(Query::Serial)
                | Phase::Receiving {
                    pending: Pending::Delta { .. },
                    ..
                } => actions.extend(self.hurry(now, why.to_string(), None)),
                _ => self.stats.last_error = Some((now, why.to_string())),
            }
        }
        match self.phase {
            Phase::Retry if due(self.retry_at, now) => actions.extend(self.start(now)),
            Phase::Synced if due(self.refresh_at, now) => actions.push(self.query(now)),
            Phase::Query(_) | Phase::Receiving { .. } if due(self.answer_by, now) => {
                let why = format!("no answer from the cache in {} s", ANSWER_TIMEOUT.as_secs());
                actions.extend(self.fail(now, why, None));
            }
            _ => {}
        }
        actions
    }

    /// A PDU came from the cache. `holds` is what the database holds
    /// from this cache: an answer to a Serial Query is checked against
    /// it.
    pub fn packet(&mut self, now: Instant, packet: &Packet, holds: &dyn Holdings) -> Vec<Action> {
        if !self.open() {
            return Vec::new();
        }
        let mut first = false;
        if !self.negotiated {
            // RFC 8210 §7: ignored until the cache has answered the
            // query, whatever version it is in.
            if matches!(packet.pdu, Pdu::SerialNotify { .. }) {
                return Vec::new();
            }
            if packet.version != self.version {
                return self.other_version(now, packet, holds);
            }
            self.negotiated = true;
            first = true;
        } else if packet.version != self.version {
            // RFC 8210 §7: the version is settled for the life of the
            // session.
            let why = format!(
                "a version {} PDU in a version {} session",
                packet.version, self.version
            );
            let report = (!matches!(packet.pdu, Pdu::ErrorReport(_)))
                .then(|| self.report(ErrorCode::UnexpectedVersion, packet, &why));
            return self.fatal(now, why, report);
        }
        self.dispatch(now, packet, holds, first)
    }

    /// The cache's first answer on this connection is in a version other
    /// than the query's.
    fn other_version(
        &mut self,
        now: Instant,
        packet: &Packet,
        holds: &dyn Holdings,
    ) -> Vec<Action> {
        let asked = self.version;
        let said = match &packet.pdu {
            Pdu::ErrorReport(report) => format!(": {}", describe(report, packet.version)),
            _ => String::new(),
        };
        if packet.version > asked {
            // The query was in a lower version than the first of this
            // attempt because the cache did not speak that one. A cache
            // that now answers above the query makes no sense: no
            // version is taken from it, and the next attempt starts
            // from the top.
            let why = format!(
                "the cache answers a version {asked} query in version {}{said}",
                packet.version
            );
            let report = (!matches!(packet.pdu, Pdu::ErrorReport(_)))
                .then(|| self.report(ErrorCode::UnsupportedVersion, packet, &why));
            self.held = None;
            return self.fail(now, why, report);
        }
        // A lower one is the version the cache speaks (8210bis §7).
        let why = format!(
            "the cache speaks version {}, not {asked}{said}",
            packet.version
        );
        // The answer to a Reset Query is as good in the cache's version.
        // That to a Serial Query is not: the serial asked from is one of
        // the other version's.
        if matches!(self.phase, Phase::Query(Query::Reset))
            && matches!(packet.pdu, Pdu::CacheResponse { .. })
        {
            self.version = packet.version;
            self.stats.lowered = Some(why);
            self.negotiated = true;
            return self.dispatch(now, packet, holds, true);
        }
        self.lower(packet.version, why)
    }

    /// The cache does not speak the version of the query: ask it in
    /// `version`, which is lower, on a new connection and at once
    /// (8210bis §6: the first query after a downgrade need not wait out
    /// the Retry interval). A cache speaks the versions it speaks, so
    /// this is no failure of the session. Each step is to a lower
    /// version: there are two of them at most before a wait.
    fn lower(&mut self, version: Version, why: String) -> Vec<Action> {
        self.version = version;
        self.stats.lowered = Some(why);
        self.disarm();
        self.phase = Phase::Connecting;
        vec![Action::Close(None), Action::Connect]
    }

    fn dispatch(
        &mut self,
        now: Instant,
        packet: &Packet,
        holds: &dyn Holdings,
        first: bool,
    ) -> Vec<Action> {
        if matches!(self.phase, Phase::Query(_) | Phase::Receiving { .. }) {
            self.answer_by = Some(now + ANSWER_TIMEOUT);
        }
        match &packet.pdu {
            Pdu::ErrorReport(report) => self.error_report(now, report, first),
            Pdu::SerialNotify { session_id, serial } => {
                self.serial_notify(now, packet, *session_id, *serial)
            }
            Pdu::CacheResponse { session_id } => self.cache_response(now, packet, *session_id),
            Pdu::Ipv4Prefix(p) => {
                let vrp = Vrp::new(IpNet::V4(p.net()), p.max_len, p.asn);
                self.prefix(now, packet, p.announce, vrp, holds)
            }
            Pdu::Ipv6Prefix(p) => {
                let vrp = Vrp::new(IpNet::V6(p.net()), p.max_len, p.asn);
                self.prefix(now, packet, p.announce, vrp, holds)
            }
            Pdu::EndOfData(end) => self.end_of_data(now, packet, end, holds),
            Pdu::CacheReset => self.cache_reset(now, packet),
            Pdu::Aspa(aspa) => self.aspa(now, packet, aspa, holds),
            // BGPsec router keys: nothing here uses them.
            Pdu::RouterKey(_) if matches!(self.phase, Phase::Receiving { .. }) => Vec::new(),
            Pdu::RouterKey(_) | Pdu::SerialQuery { .. } | Pdu::ResetQuery => {
                self.unexpected(now, packet)
            }
        }
    }

    /// The cache reports an error. RFC 8210 §5.11: never answered with
    /// an Error Report.
    fn error_report(&mut self, now: Instant, report: &ErrorReport, first: bool) -> Vec<Action> {
        let why = format!("the cache reported {}", describe(report, self.version));
        // A code the session's version does not have is no code of
        // this session: "an Error Report PDU with an error code that is
        // invalid" ends it as a fatal error does (8210bis §12).
        let code = report
            .error_code()
            .filter(|code| code.in_version(self.version));
        match code {
            // The cache does not speak the version of the query, and
            // says so in that version.
            Some(ErrorCode::UnsupportedVersion) if first => match self.version.lower() {
                Some(lower) => self.lower(lower, why),
                // "If the router requests Q == 0 and it still fails …
                // negotiation is hopeless" (8210bis §7). From the top
                // again, after the wait.
                None => self.fail(now, why, None),
            },
            // RFC 8210 §5.1: a cache that finds the Session ID of a
            // Serial Query is not its own ends the session with Corrupt
            // Data, and the router flushes. A Serial Query holds nothing
            // else for a cache to find corrupt.
            Some(ErrorCode::CorruptData) if matches!(self.phase, Phase::Query(Query::Serial)) => {
                self.forget();
                let mut actions = self.hurry(now, why, None);
                actions.push(Action::Flush);
                actions
            }
            // Not fatal in this version. No Data Available (8210bis
            // §8.4: Reset Queries until the cache has data again),
            // Unsupported Protocol Version past the first answer ("data
            // previously learned need not be flushed", §12), Cache
            // Restart (§8.7: the Retry interval, and the Expire
            // interval is what takes the data if the cache stays
            // away). What is held stays in use, and the next query asks
            // for everything: the same one would meet the same answer.
            Some(code) if !code.is_fatal(self.version) => {
                self.held = None;
                self.fail(now, why, None)
            }
            // 8210bis §8.8: the operator of the cache "wishes all client
            // routers to flush all data learned from the cache", and the
            // router retries "using the default Retry Interval". The
            // cache's own intervals go with its data.
            Some(ErrorCode::CacheShutdown) => {
                self.received = None;
                self.timers = self.overrides.over(Timers::DEFAULT);
                self.fatal(now, why, None)
            }
            _ => self.fatal(now, why, None),
        }
    }

    fn serial_notify(
        &mut self,
        now: Instant,
        packet: &Packet,
        session_id: u16,
        serial: u32,
    ) -> Vec<Action> {
        match (&self.phase, self.held) {
            (Phase::Synced, Some(held)) => {
                if session_id != held.session_id {
                    return self.mismatch(now, packet, session_id, held.session_id);
                }
                if serial == held.serial {
                    return Vec::new();
                }
                vec![self.query(now)]
            }
            // The answer in progress may end short of this serial.
            (
                Phase::Receiving {
                    session_id: current,
                    ..
                },
                _,
            ) if *current == session_id => {
                self.notified = Some(serial);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn cache_response(&mut self, now: Instant, packet: &Packet, session_id: u16) -> Vec<Action> {
        let pending = match (&self.phase, self.held) {
            (Phase::Query(Query::Serial), Some(held)) => {
                if session_id != held.session_id {
                    return self.mismatch(now, packet, session_id, held.session_id);
                }
                Pending::Delta {
                    vrps: BTreeMap::new(),
                    aspas: BTreeMap::new(),
                }
            }
            (Phase::Query(Query::Reset), _) => Pending::Full {
                vrps: BTreeSet::new(),
                aspas: BTreeMap::new(),
            },
            _ => return self.unexpected(now, packet),
        };
        self.phase = Phase::Receiving {
            session_id,
            pending,
            aspa_pdus: 0,
            provider_ases: 0,
        };
        Vec::new()
    }

    /// A prefix PDU, announced or withdrawn. RFC 8210 §5.6: a cache has
    /// a VRP once, so an announcement of one it has and a withdrawal of
    /// one it does not have are errors.
    fn prefix(
        &mut self,
        now: Instant,
        packet: &Packet,
        announce: bool,
        vrp: Option<Vrp>,
        holds: &dyn Holdings,
    ) -> Vec<Action> {
        let (Phase::Receiving { pending, .. }, Some(vrp)) = (&mut self.phase, vrp) else {
            return self.unexpected(now, packet);
        };
        let changed = match pending {
            Pending::Full { vrps, .. } => {
                if announce {
                    vrps.insert(vrp)
                } else {
                    vrps.remove(&vrp)
                }
            }
            Pending::Delta { vrps, .. } => {
                let had = vrps.get(&vrp).copied().unwrap_or_else(|| holds.vrp(&vrp));
                if had != announce {
                    vrps.insert(vrp, announce);
                }
                had != announce
            }
        };
        let len = pending.vrps();
        if !changed {
            let code = if announce {
                ErrorCode::DuplicateAnnouncement
            } else {
                ErrorCode::WithdrawalOfUnknownRecord
            };
            let why = format!(
                "{code}: {} max-length {} AS {}",
                vrp.prefix, vrp.max_len, vrp.asn
            );
            let report = self.report(code, packet, &why);
            return self.fatal(now, why, Some(report));
        }
        if len > self.max_vrps {
            return self.too_much(
                now,
                format!("more than {} VRPs in one answer", self.max_vrps),
            );
        }
        Vec::new()
    }

    /// An ASPA PDU: the record of a customer AS, announced or withdrawn
    /// (8210bis §5.12). A cache has one record for a customer AS. An
    /// announcement "replaces the previous one", so one for a customer
    /// AS the cache has a record of is no error, as it is for a prefix.
    /// A withdrawal of a record the cache does not have is one (§12,
    /// code 6).
    ///
    /// The list of an announcement is in order, without an AS twice and
    /// with AS 0 only alone: the codec does not read one that is not.
    /// What a withdrawal carries after the customer AS is not looked
    /// at.
    fn aspa(
        &mut self,
        now: Instant,
        packet: &Packet,
        aspa: &Aspa,
        holds: &dyn Holdings,
    ) -> Vec<Action> {
        let Phase::Receiving {
            pending,
            aspa_pdus,
            provider_ases,
            ..
        } = &mut self.phase
        else {
            return self.unexpected(now, packet);
        };
        let customer = aspa.customer;
        let known = match pending {
            Pending::Full { aspas, .. } => {
                if aspa.announce {
                    aspas.insert(customer, aspa.providers.clone());
                    true
                } else {
                    aspas.remove(&customer).is_some()
                }
            }
            Pending::Delta { aspas, .. } => {
                let had = match aspas.get(&customer) {
                    Some(change) => change.is_some(),
                    None => holds.aspa(customer).is_some(),
                };
                if aspa.announce {
                    aspas.insert(customer, Some(aspa.providers.clone()));
                } else if had {
                    aspas.insert(customer, None);
                }
                aspa.announce || had
            }
        };
        // Counted as they come, whatever they come to: a customer AS
        // announced a thousand times is a thousand PDUs to keep.
        *aspa_pdus += 1;
        if aspa.announce {
            *provider_ases += aspa.providers.len();
        }
        let (pdus, ases) = (*aspa_pdus, *provider_ases);
        if !known {
            let code = ErrorCode::WithdrawalOfUnknownRecord;
            let why = format!("{code}: ASPA of AS {customer}");
            let report = self.report(code, packet, &why);
            return self.fatal(now, why, Some(report));
        }
        if pdus > self.max_aspas {
            let why = format!("more than {} ASPA PDUs in one answer", self.max_aspas);
            return self.too_much(now, why);
        }
        if ases > self.max_provider_ases {
            let why = format!(
                "more than {} provider ASes in the ASPA PDUs of one answer",
                self.max_provider_ases
            );
            return self.too_much(now, why);
        }
        Vec::new()
    }

    /// The cache sends more than is kept from one cache: the session
    /// ends with Internal Error.
    fn too_much(&mut self, now: Instant, why: String) -> Vec<Action> {
        // RFC 8210 §5.11: an error that is not about one PDU carries
        // none.
        let report = self.error(ErrorCode::InternalError, &[], &why);
        self.fatal(now, why, Some(report))
    }

    fn end_of_data(
        &mut self,
        now: Instant,
        packet: &Packet,
        end: &EndOfData,
        holds: &dyn Holdings,
    ) -> Vec<Action> {
        let (session_id, pending) = match std::mem::replace(&mut self.phase, Phase::Synced) {
            Phase::Receiving {
                session_id,
                pending,
                ..
            } => (session_id, pending),
            other => {
                self.phase = other;
                return self.unexpected(now, packet);
            }
        };
        // RFC 8210 §5.8: that of the Cache Response it closes.
        if end.session_id != session_id {
            return self.mismatch(now, packet, end.session_id, session_id);
        }
        let update = match pending {
            Pending::Full { vrps, aspas } => Update::Full { vrps, aspas },
            Pending::Delta { vrps, aspas } => {
                // What the cache holds here once the changes are made.
                let mut after = holds.totals();
                let (mut announce, mut withdraw) = (Vec::new(), Vec::new());
                for (vrp, has) in vrps {
                    // Announced and withdrawn again in one answer comes
                    // to no change.
                    if has == holds.vrp(&vrp) {
                        continue;
                    }
                    if has {
                        after.vrps += 1;
                        announce.push(vrp);
                    } else {
                        after.vrps = after.vrps.saturating_sub(1);
                        withdraw.push(vrp);
                    }
                }
                let (mut aspa_announce, mut aspa_withdraw) = (Vec::new(), Vec::new());
                for (customer, record) in aspas {
                    let had = holds.aspa(customer);
                    if let Some(had) = had {
                        after.aspas = after.aspas.saturating_sub(1);
                        after.providers = after.providers.saturating_sub(had);
                    }
                    match record {
                        Some(providers) => {
                            after.aspas += 1;
                            after.providers += providers.len();
                            aspa_announce.push((customer, providers));
                        }
                        None if had.is_some() => aspa_withdraw.push(customer),
                        // Announced and withdrawn again in one answer.
                        None => {}
                    }
                }
                // An answer is held to the bounds as it comes. A series
                // of them, each within the bounds, is held to them here.
                if let Some(why) = self.beyond(after) {
                    return self.too_much(now, why);
                }
                Update::Delta {
                    announce,
                    withdraw,
                    aspa_announce,
                    aspa_withdraw,
                }
            }
        };
        self.held = Some(Held {
            version: self.version,
            session_id,
            serial: end.serial,
        });
        // A version 0 End of Data has no intervals.
        self.received = end.timers;
        self.timers = self
            .overrides
            .over(end.timers.map_or(Timers::DEFAULT, Timers::clamped));
        self.refresh_at = Some(now + secs(self.timers.refresh));
        self.expire_at = Some(now + secs(self.timers.expire));
        self.answer_by = None;
        self.hurried = false;
        self.stats.syncs += 1;
        self.stats.last_sync = Some(now);
        let mut actions = vec![Action::Install(update)];
        if self
            .notified
            .take()
            .is_some_and(|serial| serial != end.serial)
        {
            actions.push(self.query(now));
        }
        actions
    }

    /// The first bound `totals` is beyond, as a line of text.
    fn beyond(&self, totals: Totals) -> Option<String> {
        if totals.vrps > self.max_vrps {
            Some(format!("more than {} VRPs from the cache", self.max_vrps))
        } else if totals.aspas > self.max_aspas {
            Some(format!(
                "more than {} ASPA records from the cache",
                self.max_aspas
            ))
        } else if totals.providers > self.max_provider_ases {
            Some(format!(
                "more than {} provider ASes in the ASPA records of the cache",
                self.max_provider_ases
            ))
        } else {
            None
        }
    }

    /// RFC 8210 §8.3: the cache cannot say what changed since the serial
    /// asked from.
    fn cache_reset(&mut self, now: Instant, packet: &Packet) -> Vec<Action> {
        if !matches!(self.phase, Phase::Query(Query::Serial)) {
            return self.unexpected(now, packet);
        }
        self.held = None;
        vec![self.query(now)]
    }

    /// The query to send now: for what changed, when the point reached
    /// is known in the version spoken, and for everything otherwise.
    fn query(&mut self, now: Instant) -> Action {
        let pdu = match self.held.filter(|held| held.version == self.version) {
            Some(held) => {
                self.phase = Phase::Query(Query::Serial);
                self.stats.serial_queries += 1;
                Pdu::SerialQuery {
                    session_id: held.session_id,
                    serial: held.serial,
                }
            }
            None => {
                self.phase = Phase::Query(Query::Reset);
                self.stats.reset_queries += 1;
                Pdu::ResetQuery
            }
        };
        self.refresh_at = None;
        self.answer_by = Some(now + ANSWER_TIMEOUT);
        Action::Send(Packet::new(self.version, pdu))
    }

    /// An Error Report about `about`.
    fn report(&self, code: ErrorCode, about: &Packet, text: &str) -> Packet {
        let mut pdu = BytesMut::new();
        about.emit(&mut pdu);
        self.error(code, &pdu, text)
    }

    /// An Error Report of this session, about the octets `pdu` or, with
    /// none, about no PDU. Every one the session sends is made here.
    ///
    /// "Implementations MUST send errors only with error codes that were
    /// defined by the specification that corresponds to the version of
    /// the relevant session" (8210bis §12). RFC 6810 has no Unexpected
    /// Protocol Version: a PDU of another version inside a version 0
    /// session is reported with the code it has for that: "The Protocol
    /// Version is not known by the receiver of the PDU". Nothing else
    /// the session finds wrong has a code of a higher version than its
    /// own; if it did, Corrupt Data is in every version.
    fn error(&self, code: ErrorCode, pdu: &[u8], text: &str) -> Packet {
        let code = match code {
            code if code.in_version(self.version) => code,
            ErrorCode::UnexpectedVersion => ErrorCode::UnsupportedVersion,
            _ => ErrorCode::CorruptData,
        };
        Packet::new(
            self.version,
            Pdu::ErrorReport(ErrorReport::new(code, pdu, text)),
        )
    }

    /// A PDU that has no place where the session stands.
    fn unexpected(&mut self, now: Instant, packet: &Packet) -> Vec<Action> {
        let why = format!(
            "{} while {}",
            packet.pdu.pdu_type().name(),
            self.state().as_str()
        );
        let report = self.report(ErrorCode::CorruptData, packet, &why);
        self.fatal(now, why, Some(report))
    }

    /// RFC 8210 §5.1: the Session ID is not the one the data came under.
    /// The session ends with Corrupt Data and the data is flushed.
    fn mismatch(&mut self, now: Instant, packet: &Packet, got: u16, want: u16) -> Vec<Action> {
        let why = format!("Session ID {got}, not {want}: the cache's data is dropped");
        let report = self.report(ErrorCode::CorruptData, packet, &why);
        self.forget();
        // A Reset Query is not the query that failed: no Retry interval
        // to wait out.
        let mut actions = self.hurry(now, why, Some(report));
        actions.push(Action::Flush);
        actions
    }

    /// The cache's data is given up.
    fn forget(&mut self) {
        self.held = None;
        self.expire_at = None;
        self.stats.flushes += 1;
    }

    /// No timer of the connection runs any more. Expire is not one of
    /// them.
    fn disarm(&mut self) {
        self.negotiated = false;
        self.notified = None;
        self.answer_by = None;
        self.refresh_at = None;
        self.retry_at = None;
    }

    /// The session, or the attempt to open it, is over: close, with
    /// `report` as the last word if there is one, and try again after
    /// the Retry interval.
    fn fail(&mut self, now: Instant, why: String, report: Option<Packet>) -> Vec<Action> {
        self.stats.failures += 1;
        self.stats.last_error = Some((now, why));
        self.disarm();
        self.phase = Phase::Retry;
        self.retry_at = Some(now + secs(self.timers.retry));
        vec![Action::Close(report)]
    }

    /// The session ends on an error its version calls fatal. In version
    /// 2 "the router MUST flush all data learned from that cache"
    /// (8210bis §12); RFC 8210 and RFC 6810 have no such rule, and the
    /// data of a session in their versions stays in use until Expire.
    /// A session is one of version 2 once the cache has answered in it
    /// on this connection. Either way the next query asks for
    /// everything.
    fn fatal(&mut self, now: Instant, why: String, report: Option<Packet>) -> Vec<Action> {
        // The Expire interval runs while there is data to drop.
        let flush = self.negotiated && self.version >= Version::V2 && self.expire_at.is_some();
        self.held = None;
        if !flush {
            return self.fail(now, why, report);
        }
        self.forget();
        let why = format!("{why}: the cache's data is dropped");
        let mut actions = self.fail(now, why, report);
        actions.push(Action::Flush);
        actions
    }

    /// As [`Self::fail`], but connect again at once, unless that was
    /// done already and nothing came of it.
    fn hurry(&mut self, now: Instant, why: String, report: Option<Packet>) -> Vec<Action> {
        if self.hurried {
            return self.fail(now, why, report);
        }
        self.stats.failures += 1;
        self.stats.last_error = Some((now, why));
        self.disarm();
        self.hurried = true;
        self.phase = Phase::Connecting;
        vec![Action::Close(report), Action::Connect]
    }
}
