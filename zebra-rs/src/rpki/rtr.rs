//! One RTR session with a cache (RFC 8210, and RFC 6810 for version 0):
//! what to ask the cache, what each of its answers means, and when to
//! ask again.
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
//! The data of a cache outlives its connection. Only three things take
//! it away: the Expire interval running out with no End of Data
//! (RFC 8210 §6), a Session ID that is not the one the data came under
//! (§5.1), and the removal of the cache from the configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use ipnet::IpNet;
use rtr_packet::{EndOfData, ErrorCode, ErrorReport, Packet, ParseError, Pdu, Timers, Version};

use super::table::Vrp;

/// The version a session is opened in, and the highest one it is held
/// in: the highest of which this client takes every PDU (RFC 8210 §7).
///
/// The codec reads version 2 (draft-ietf-sidrops-8210bis). A version 2
/// cache sends ASPA PDUs among the prefixes, and there is no table for
/// them here yet, so a cache is asked in version 1 and answers in it.
pub const OPEN_VERSION: Version = Version::V1;

/// The most VRPs one cache may hold here. The global RPKI holds well
/// under a million; a cache that sends more than this is broken or
/// hostile, and its answer is refused rather than kept in memory.
pub const MAX_VRPS: usize = 4_000_000;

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

/// What an End of Data brings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// The answer to a Reset Query: every VRP the cache has.
    Full(BTreeSet<Vrp>),
    /// The answer to a Serial Query: the VRPs the cache has that it had
    /// not, and those it had and has no more.
    Delta {
        announce: Vec<Vrp>,
        withdraw: Vec<Vrp>,
    },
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
    /// Times the cache's data was dropped: Expire, or a Session ID that
    /// did not match.
    pub flushes: u64,
    /// The last error, and when.
    pub last_error: Option<(Instant, String)>,
}

/// The payload PDUs of an answer that has not reached End of Data.
enum Pending {
    /// Of a Reset Query: the cache's VRPs.
    Full(BTreeSet<Vrp>),
    /// Of a Serial Query: the VRPs that change, `true` for one the cache
    /// has from now on.
    Delta(BTreeMap<Vrp, bool>),
}

impl Pending {
    fn len(&self) -> usize {
        match self {
            Pending::Full(vrps) => vrps.len(),
            Pending::Delta(changes) => changes.len(),
        }
    }

    fn query(&self) -> Query {
        match self {
            Pending::Full(_) => Query::Reset,
            Pending::Delta(_) => Query::Serial,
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
    },
    Synced,
}

pub struct Session {
    /// The version the next query is sent in. It starts at
    /// [`OPEN_VERSION`] and follows what the cache turns out to speak
    /// (RFC 8210 §7); it is kept from one connection to the next.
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
    pub stats: Stats,
}

fn secs(seconds: u32) -> Duration {
    Duration::from_secs(u64::from(seconds))
}

fn due(at: Option<Instant>, now: Instant) -> bool {
    at.is_some_and(|at| at <= now)
}

/// An Error Report as a line of text. The report's own text is the
/// cache's: it goes to the log and to `show rpki cache` with its control
/// characters replaced.
fn describe(report: &ErrorReport) -> String {
    let code = match report.error_code() {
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

    /// There is a cache to connect to.
    pub fn start(&mut self, _now: Instant) -> Vec<Action> {
        match self.phase {
            Phase::Idle | Phase::Retry => {
                self.phase = Phase::Connecting;
                self.retry_at = None;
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
        // What is wrong with a PDU of a version no session is held in is
        // its version, whatever else the codec finds in it. The code
        // for the rest may be one the session's version does not have,
        // and a party sends "only … error codes that were defined by the
        // specification that corresponds to the version of the relevant
        // session" (8210bis §12).
        let above = error
            .header()
            .is_some_and(|header| header.version > OPEN_VERSION.as_u8());
        let code = if above {
            ErrorCode::UnsupportedVersion
        } else {
            error.error_code()
        };
        // RFC 8210 §5.11: no Error Report about an Error Report.
        let report = error.reportable().then(|| {
            Packet::new(
                self.version,
                Pdu::ErrorReport(ErrorReport::new(code, front, &text)),
            )
        });
        self.held = None;
        self.fail(now, format!("unreadable PDU: {text}"), report)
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
                    pending: Pending::Delta(_),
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

    /// A PDU came from the cache. `holds` says whether the database
    /// holds a VRP from this cache: an answer to a Serial Query is
    /// checked against it.
    pub fn packet(
        &mut self,
        now: Instant,
        packet: &Packet,
        holds: &dyn Fn(&Vrp) -> bool,
    ) -> Vec<Action> {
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
            self.held = None;
            return self.fail(now, why, report);
        }
        self.dispatch(now, packet, holds, first)
    }

    /// The cache's first answer on this connection is in a version other
    /// than the query's: that is the version it speaks.
    fn other_version(
        &mut self,
        now: Instant,
        packet: &Packet,
        holds: &dyn Fn(&Vrp) -> bool,
    ) -> Vec<Action> {
        let was = self.version;
        if packet.version > OPEN_VERSION {
            // A version above the query's is not one to fall back to. A
            // cache that speaks nothing as low as the query says so with
            // an Error Report in its own version, and "the router MUST
            // abort the transport connection, as negotiation is
            // hopeless" (8210bis §7); one that answers the query in a
            // higher version breaks that section. Either way the next
            // attempt asks as this one did, after the Retry interval.
            let why = match &packet.pdu {
                Pdu::ErrorReport(report) => format!(
                    "the cache speaks version {}, which this router does not: {}",
                    packet.version,
                    describe(report)
                ),
                _ => format!(
                    "the cache speaks version {}, which this router does not",
                    packet.version
                ),
            };
            let report = (!matches!(packet.pdu, Pdu::ErrorReport(_)))
                .then(|| self.report(ErrorCode::UnsupportedVersion, packet, &why));
            self.held = None;
            return self.fail(now, why, report);
        }
        self.version = packet.version;
        // The answer to a Reset Query is as good in the cache's version.
        // That to a Serial Query is not: the serial asked from is one of
        // the other version's.
        if matches!(self.phase, Phase::Query(Query::Reset))
            && matches!(packet.pdu, Pdu::CacheResponse { .. })
        {
            self.negotiated = true;
            return self.dispatch(now, packet, holds, true);
        }
        let why = match &packet.pdu {
            Pdu::ErrorReport(report) => format!(
                "the cache speaks version {}, not {was}: {}",
                packet.version,
                describe(report)
            ),
            _ => format!("the cache speaks version {}, not {was}", packet.version),
        };
        // RFC 8210 §6: the first query in the other version need not
        // wait out the Retry interval.
        self.hurry(now, why, None)
    }

    fn dispatch(
        &mut self,
        now: Instant,
        packet: &Packet,
        holds: &dyn Fn(&Vrp) -> bool,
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
            // BGPsec router keys: nothing here uses them.
            Pdu::RouterKey(_) if matches!(self.phase, Phase::Receiving { .. }) => Vec::new(),
            // An ASPA PDU is one of version 2, and no session is held in
            // a version above `OPEN_VERSION`: it does not come this far.
            Pdu::RouterKey(_) | Pdu::SerialQuery { .. } | Pdu::ResetQuery | Pdu::Aspa(_) => {
                self.unexpected(now, packet)
            }
        }
    }

    /// The cache reports an error. RFC 8210 §5.11: never answered with
    /// an Error Report.
    fn error_report(&mut self, now: Instant, report: &ErrorReport, first: bool) -> Vec<Action> {
        let why = format!("the cache reported {}", describe(report));
        match report.error_code() {
            // The cache does not speak the version of the query, and
            // says so in that version.
            Some(ErrorCode::UnsupportedVersion) if first => match self.version.lower() {
                Some(lower) => {
                    self.version = lower;
                    self.hurry(now, why, None)
                }
                None => {
                    // Nothing lower to try: from the top again, later.
                    self.version = OPEN_VERSION;
                    self.fail(now, why, None)
                }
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
            // No Data Available (§8.4: Reset Queries until the cache has
            // data again; what is held stays in use), and every fatal
            // error: the same query would meet the same answer.
            _ => {
                self.held = None;
                self.fail(now, why, None)
            }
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
                Pending::Delta(BTreeMap::new())
            }
            (Phase::Query(Query::Reset), _) => Pending::Full(BTreeSet::new()),
            _ => return self.unexpected(now, packet),
        };
        self.phase = Phase::Receiving {
            session_id,
            pending,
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
        holds: &dyn Fn(&Vrp) -> bool,
    ) -> Vec<Action> {
        let (Phase::Receiving { pending, .. }, Some(vrp)) = (&mut self.phase, vrp) else {
            return self.unexpected(now, packet);
        };
        let changed = match pending {
            Pending::Full(vrps) => {
                if announce {
                    vrps.insert(vrp)
                } else {
                    vrps.remove(&vrp)
                }
            }
            Pending::Delta(changes) => {
                let had = changes.get(&vrp).copied().unwrap_or_else(|| holds(&vrp));
                if had != announce {
                    changes.insert(vrp, announce);
                }
                had != announce
            }
        };
        let len = pending.len();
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
            self.held = None;
            return self.fail(now, why, Some(report));
        }
        if len > self.max_vrps {
            let why = format!("more than {} VRPs in one answer", self.max_vrps);
            // RFC 8210 §5.11: an error that is not about one PDU carries
            // none.
            let report = Packet::new(
                self.version,
                Pdu::ErrorReport(ErrorReport::new(ErrorCode::InternalError, &[], &why)),
            );
            self.held = None;
            return self.fail(now, why, Some(report));
        }
        Vec::new()
    }

    fn end_of_data(
        &mut self,
        now: Instant,
        packet: &Packet,
        end: &EndOfData,
        holds: &dyn Fn(&Vrp) -> bool,
    ) -> Vec<Action> {
        let (session_id, pending) = match std::mem::replace(&mut self.phase, Phase::Synced) {
            Phase::Receiving {
                session_id,
                pending,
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
            Pending::Full(vrps) => Update::Full(vrps),
            Pending::Delta(changes) => {
                let (mut announce, mut withdraw) = (Vec::new(), Vec::new());
                for (vrp, has) in changes {
                    // Announced and withdrawn again in one answer comes
                    // to no change.
                    if has == holds(&vrp) {
                        continue;
                    }
                    if has {
                        announce.push(vrp);
                    } else {
                        withdraw.push(vrp);
                    }
                }
                Update::Delta { announce, withdraw }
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
        Packet::new(
            self.version,
            Pdu::ErrorReport(ErrorReport::new(code, &pdu, text)),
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
        self.held = None;
        self.fail(now, why, Some(report))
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
