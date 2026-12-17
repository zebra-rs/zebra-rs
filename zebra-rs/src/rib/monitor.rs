//! Live monitor of the daemon's log events: `vtyctl monitor`.
//!
//! A [`MonitorLayer`] sits in the subscriber next to the log layer
//! (`logging.rs`). Each client that asks gets a subscription: a filter
//! and a bounded channel. An event that matches is rendered once per
//! form (text or JSON) and handed over with `try_send`: the layer runs
//! inside the task that logged, and a slow client must never hold up a
//! protocol. What does not fit is counted, and the count rides on the
//! next line that does.
//!
//! The layer sees `info` and above only, whatever `RUST_LOG` says: a
//! monitor never makes a `debug!` or `trace!` call site live.
//!
//! Design: `docs/design/monitor-plan.md`.

use std::borrow::Cow;
use std::fmt::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, RwLock};

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::Filtered;
use tracing_subscriber::layer::{Context, Filter};
use tracing_subscriber::registry::LookupSpan;

/// Lines a subscription holds for its client before it counts drops.
pub const MONITOR_QUEUE: usize = 1024;

/// Subscriptions at once, of every client but root. Each one is
/// matched against every event in the task that logged it: without a
/// limit, clients that open many would slow every protocol down. Root's
/// are not counted here, so no other user can lock it out.
pub const MONITOR_MAX: usize = 16;

/// Subscriptions at once of one uid (root included), or of the clients
/// without credentials (TCP) together.
pub const MONITOR_PER_UID: usize = 4;

/// Why a subscription was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// [`MONITOR_MAX`] are running already.
    Full,
    /// [`MONITOR_PER_UID`] of this client's uid are running already.
    OwnerFull,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Full => write!(f, "{MONITOR_MAX} monitors are running already"),
            Refused::OwnerFull => {
                write!(
                    f,
                    "{MONITOR_PER_UID} monitors of this user are running already"
                )
            }
        }
    }
}

/// What a client asked to see. `None` matches anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorSpec {
    pub proto: Option<String>,
    pub category: Option<String>,
    pub peer: Option<String>,
    /// The least severe event sent.
    pub severity: Level,
    /// A substring of the message or of a field value.
    pub pattern: Option<String>,
    pub json: bool,
    /// The event's `packet` field (a BGP message type).
    pub packet: Option<String>,
    /// The event's `direction` field: `send` or `receive`.
    pub direction: Option<String>,
    /// Open the trace gate the filter names — `proto`, `category`,
    /// `peer`, `packet`, `direction` — for as long as the subscription
    /// lasts: the events are made where the configuration does not trace
    /// them, and kept out of the log. See [`traced`].
    pub trace: bool,
}

impl Default for MonitorSpec {
    fn default() -> Self {
        Self {
            proto: None,
            category: None,
            peer: None,
            severity: Level::INFO,
            pattern: None,
            json: false,
            packet: None,
            direction: None,
            trace: false,
        }
    }
}

/// `severity` as a client writes it: empty is `info`. `debug` and
/// `trace` are refused: the monitor never sees them.
pub fn parse_severity(s: &str) -> Result<Level, String> {
    match s.to_ascii_lowercase().as_str() {
        "" | "info" => Ok(Level::INFO),
        "warn" | "warning" => Ok(Level::WARN),
        "error" => Ok(Level::ERROR),
        "debug" | "trace" => Err(format!(
            "severity {s}: the monitor shows info and above; \
             debug and trace go to the log only (RUST_LOG)"
        )),
        _ => Err(format!("severity {s}: not one of error, warn, info")),
    }
}

/// One line for the client. `line` is empty when the line only says
/// that events were left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorLine {
    pub line: String,
    pub dropped: u64,
}

/// An event's message and fields, in the order they were recorded.
#[derive(Debug, Default)]
struct Fields {
    message: String,
    values: Vec<(&'static str, Value)>,
}

impl Fields {
    fn get(&self, name: &str) -> Option<&Value> {
        self.values.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }

    fn get_str(&self, name: &str) -> Option<String> {
        self.get(name).map(value_text)
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            self.values
                .push((field.name(), Value::String(format!("{value:?}"))));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            self.values
                .push((field.name(), Value::String(value.to_string())));
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.values.push((field.name(), json!(value)));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.values.push((field.name(), json!(value)));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.values.push((field.name(), json!(value)));
    }
}

/// A field value as text: a string as it is, anything else as JSON.
fn value_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Two peer addresses are one when both parse to the same address
/// (`2001:db8::1` is `2001:DB8:0::1`), else when the text is the same.
fn same_peer(want: &str, got: &str) -> bool {
    match (want.parse::<IpAddr>(), got.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => want == got,
    }
}

impl MonitorSpec {
    fn matches(&self, level: Level, fields: &Fields) -> bool {
        // tracing orders levels by verbosity: ERROR < WARN < INFO.
        if level > self.severity {
            return false;
        }
        let field_is = |name: &str, want: &Option<String>| match want {
            None => true,
            Some(want) => fields
                .get_str(name)
                .is_some_and(|got| got.eq_ignore_ascii_case(want)),
        };
        if !field_is("proto", &self.proto)
            || !field_is("category", &self.category)
            || !field_is("packet", &self.packet)
            || !field_is("direction", &self.direction)
        {
            return false;
        }
        if let Some(want) = &self.peer
            && !fields
                .get_str("peer")
                .is_some_and(|got| same_peer(want, &got))
        {
            return false;
        }
        if let Some(pattern) = &self.pattern
            && !fields.message.contains(pattern.as_str())
            && !fields
                .values
                .iter()
                .any(|(_, v)| value_text(v).contains(pattern.as_str()))
        {
            return false;
        }
        true
    }
}

/// What a trace gate asks of the monitors: is this traced for one of
/// them? The fields are those its event would carry.
#[derive(Debug, Clone, Copy)]
pub struct Gate<'a> {
    pub proto: &'a str,
    pub category: &'a str,
    pub peer: Option<IpAddr>,
    pub packet: Option<&'a str>,
    pub direction: Option<&'a str>,
}

impl MonitorSpec {
    /// Does this spec open `gate`? A field the spec leaves out opens it
    /// for any value; `peer` is the spec's, parsed.
    fn opens(&self, peer: Option<IpAddr>, gate: &Gate<'_>) -> bool {
        let same = |want: &Option<String>, got: Option<&str>| match want {
            None => true,
            Some(want) => got.is_some_and(|got| got.eq_ignore_ascii_case(want)),
        };
        self.trace
            && same(&self.proto, Some(gate.proto))
            && same(&self.category, Some(gate.category))
            && (self.peer.is_none() || (peer.is_some() && peer == gate.peer))
            && same(&self.packet, gate.packet)
            && same(&self.direction, gate.direction)
    }
}

/// A control character a terminal would act on: every one but tab.
/// Line feed counts: it would start what reads as an event of its own.
fn acted_on(c: char) -> bool {
    c.is_control() && c != '\t'
}

/// Where a line feed leaves the next line: indented, so that no text an
/// event carries can start a line that reads as an event of its own.
const CONTINUATION: &str = "\n    ";

/// `s` with the control characters a terminal would act on written out
/// as `\u{1b}`, and a line feed followed by an indent. An event can
/// carry what a peer sent — a hostname, a shutdown message — and the
/// text form goes straight to a terminal.
fn terminal_safe(s: &str) -> Cow<'_, str> {
    if !s.chars().any(acted_on) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c == '\n' {
            out.push_str(CONTINUATION);
        } else if acted_on(c) {
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// `2026-12-16T10:02:11.402Z  INFO bgp fsm 10.0.0.5: message key=value`.
/// `proto`, `category` and `peer` lead, when the event has them; the
/// other fields follow the message, a value with a space quoted. No
/// control character a terminal would act on is left in.
fn render_text(now: DateTime<Utc>, level: Level, fields: &Fields) -> String {
    let mut out = format!(
        "{} {:>5} ",
        now.to_rfc3339_opts(SecondsFormat::Millis, true),
        level
    );
    let lead: Vec<String> = ["proto", "category", "peer"]
        .iter()
        .filter_map(|name| fields.get_str(name))
        .map(|text| terminal_safe(&text).into_owned())
        .collect();
    if !lead.is_empty() {
        out.push_str(&lead.join(" "));
        out.push_str(": ");
    }
    out.push_str(&terminal_safe(&fields.message));
    for (name, value) in fields.values.iter() {
        if matches!(*name, "proto" | "category" | "peer") {
            continue;
        }
        let text = value_text(value);
        // Quoted with Debug, which escapes control characters itself.
        if text.is_empty() || text.contains(char::is_whitespace) {
            let _ = write!(out, " {name}={text:?}");
        } else {
            let _ = write!(out, " {name}={}", terminal_safe(&text));
        }
    }
    out
}

/// The layout of `--log-format json`: the message among the fields.
fn render_json(now: DateTime<Utc>, level: Level, target: &str, fields: &Fields) -> String {
    let mut map = Map::new();
    map.insert("message".to_string(), Value::String(fields.message.clone()));
    for (name, value) in fields.values.iter() {
        map.insert(name.to_string(), value.clone());
    }
    json!({
        "timestamp": now.to_rfc3339_opts(SecondsFormat::Micros, true),
        "level": level.to_string(),
        "target": target,
        "fields": Value::Object(map),
    })
    .to_string()
}

struct Subscription {
    id: u64,
    /// `spec.peer`, parsed once: a gate asks per event.
    peer: Option<IpAddr>,
    /// The client's uid; `None` without credentials (TCP).
    owner: Option<u32>,
    spec: MonitorSpec,
    tx: mpsc::Sender<MonitorLine>,
    dropped: AtomicU64,
}

impl Subscription {
    /// Hand `line` over without waiting. A full queue counts a drop; the
    /// count rides on the next line that goes.
    fn send(&self, line: String) {
        let dropped = self.dropped.swap(0, Ordering::Relaxed);
        match self.tx.try_send(MonitorLine { line, dropped }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(dropped + 1, Ordering::Relaxed);
            }
            // The client went; its handle takes the subscription away.
            Err(TrySendError::Closed(_)) => {}
        }
    }
}

/// The subscriptions one layer serves.
#[derive(Default)]
pub struct MonitorTable {
    subs: RwLock<Vec<Arc<Subscription>>>,
    /// `subs.len()`, read per event without the lock.
    active: AtomicUsize,
    /// The subscriptions that open a gate, read per gate without the
    /// lock: none is the common case, and then a gate costs one load.
    tracing: AtomicUsize,
    next_id: AtomicU64,
}

impl MonitorTable {
    /// Add a subscription for the client of uid `owner`. It lasts as
    /// long as the handle.
    pub fn subscribe(
        self: &Arc<Self>,
        spec: MonitorSpec,
        queue: usize,
        owner: Option<u32>,
    ) -> Result<(MonitorHandle, mpsc::Receiver<MonitorLine>), Refused> {
        let (tx, rx) = mpsc::channel(queue);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let peer = spec.peer.as_deref().and_then(|p| p.parse().ok());
        let sub = Arc::new(Subscription {
            id,
            peer,
            owner,
            spec,
            tx,
            dropped: AtomicU64::new(0),
        });
        // Nothing may log while the write lock is held: `dispatch` would
        // take the read lock on this thread.
        let mut subs = self.subs.write().unwrap_or_else(|e| e.into_inner());
        if subs.iter().filter(|s| s.owner == owner).count() >= MONITOR_PER_UID {
            return Err(Refused::OwnerFull);
        }
        if owner != Some(0) && subs.iter().filter(|s| s.owner != Some(0)).count() >= MONITOR_MAX {
            return Err(Refused::Full);
        }
        subs.push(sub.clone());
        self.count(&subs);
        drop(subs);
        let handle = MonitorHandle {
            table: self.clone(),
            sub,
        };
        Ok((handle, rx))
    }

    fn remove(&self, id: u64) {
        let mut subs = self.subs.write().unwrap_or_else(|e| e.into_inner());
        subs.retain(|s| s.id != id);
        self.count(&subs);
    }

    fn count(&self, subs: &[Arc<Subscription>]) {
        self.active.store(subs.len(), Ordering::Relaxed);
        let tracing = subs.iter().filter(|s| s.spec.trace).count();
        self.tracing.store(tracing, Ordering::Relaxed);
    }

    /// Is `gate` open for a subscription?
    pub fn traced(&self, gate: &Gate<'_>) -> bool {
        if self.tracing.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let subs = self.subs.read().unwrap_or_else(|e| e.into_inner());
        subs.iter().any(|s| s.spec.opens(s.peer, gate))
    }

    /// Subscriptions now.
    pub fn len(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn dispatch(&self, level: Level, target: &str, fields: &Fields) {
        let subs = self.subs.read().unwrap_or_else(|e| e.into_inner());
        if subs.is_empty() {
            return;
        }
        let now = Utc::now();
        let mut text: Option<String> = None;
        let mut json: Option<String> = None;
        for sub in subs.iter() {
            if !sub.spec.matches(level, fields) {
                continue;
            }
            let line = if sub.spec.json {
                json.get_or_insert_with(|| render_json(now, level, target, fields))
                    .clone()
            } else {
                text.get_or_insert_with(|| render_text(now, level, fields))
                    .clone()
            };
            sub.send(line);
        }
    }
}

/// A subscription's life: dropping the handle ends it.
pub struct MonitorHandle {
    table: Arc<MonitorTable>,
    sub: Arc<Subscription>,
}

impl MonitorHandle {
    /// Drops counted since the last line went, taken: for a client the
    /// events stopped coming to after the queue overflowed.
    pub fn take_dropped(&self) -> u64 {
        self.sub.dropped.swap(0, Ordering::Relaxed)
    }
}

impl Drop for MonitorHandle {
    fn drop(&mut self) {
        self.table.remove(self.sub.id);
    }
}

/// The layer: renders and hands over the events its filter lets in.
pub struct MonitorLayer {
    table: Arc<MonitorTable>,
}

impl<S: Subscriber> Layer<S> for MonitorLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let meta = event.metadata();
        self.table.dispatch(*meta.level(), meta.target(), &fields);
    }
}

/// The layer's own filter: events at `info` and above, and only while
/// someone watches.
pub struct MonitorGate {
    table: Arc<MonitorTable>,
}

fn monitored(meta: &Metadata<'_>) -> bool {
    meta.is_event() && *meta.level() <= Level::INFO
}

impl<S> Filter<S> for MonitorGate {
    fn enabled(&self, meta: &Metadata<'_>, _cx: &Context<'_, S>) -> bool {
        monitored(meta) && !self.table.is_empty()
    }

    fn callsite_enabled(&self, meta: &'static Metadata<'static>) -> Interest {
        if monitored(meta) {
            Interest::sometimes()
        } else {
            Interest::never()
        }
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::INFO)
    }
}

/// The layer serving `table`, behind its filter.
pub fn layer_for<S>(table: Arc<MonitorTable>) -> Filtered<MonitorLayer, MonitorGate, S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    MonitorLayer {
        table: table.clone(),
    }
    .with_filter(MonitorGate { table })
}

/// The daemon's subscriptions.
static TABLE: LazyLock<Arc<MonitorTable>> = LazyLock::new(Arc::default);

/// Set once the daemon's subscriber, with the layer in it, is installed.
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// The layer serving the daemon's subscriptions.
pub fn layer<S>() -> Filtered<MonitorLayer, MonitorGate, S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    layer_for(TABLE.clone())
}

pub(crate) fn set_installed() {
    INSTALLED.store(true, Ordering::Relaxed);
}

/// Is the layer in the daemon's subscriber? Not with `TOKIO_CONSOLE`.
pub fn installed() -> bool {
    INSTALLED.load(Ordering::Relaxed)
}

/// The daemon's subscriptions now.
#[cfg(test)]
pub fn subscriptions() -> usize {
    TABLE.len()
}

/// Is `gate` open for one of the daemon's monitors? A trace site asks
/// this when the configuration does not trace it, and logs to
/// [`MONITOR_TARGET`] when it is.
pub fn traced(gate: &Gate<'_>) -> bool {
    TABLE.traced(gate)
}

/// Where a line a trace gate lets through goes: to the log, as the
/// configuration traces it, or only to the monitors, because one of them
/// opened the gate ([`traced`]). A site that asks once and logs later,
/// or that logs through a macro taking it, reads this rather than two
/// booleans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trace {
    Off,
    Log,
    Monitor,
}

impl Trace {
    /// `Log` when the configuration traces the line, else `Monitor` when
    /// a monitor opened its gate (asked only then), else `Off`.
    pub fn of(configured: bool, monitored: impl FnOnce() -> bool) -> Self {
        if configured {
            Trace::Log
        } else if monitored() {
            Trace::Monitor
        } else {
            Trace::Off
        }
    }
}

/// The target of an event made only because a monitor opened its gate:
/// the log layer's filter leaves it out (`logging.rs`).
pub const MONITOR_TARGET: &str = "zebra_monitor";

/// Subscribe to the daemon's events for the client of uid `owner`.
pub fn subscribe(
    spec: MonitorSpec,
    owner: Option<u32>,
) -> Result<(MonitorHandle, mpsc::Receiver<MonitorLine>), Refused> {
    TABLE.subscribe(spec, MONITOR_QUEUE, owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt;

    fn fields(message: &str, values: &[(&'static str, Value)]) -> Fields {
        Fields {
            message: message.to_string(),
            values: values.to_vec(),
        }
    }

    fn bgp_fsm() -> Fields {
        fields(
            "OpenConfirm -> Established",
            &[
                ("proto", json!("bgp")),
                ("category", json!("fsm")),
                ("peer", json!("10.0.0.5")),
            ],
        )
    }

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-16T10:02:11.402Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn levels_order_by_verbosity() {
        // `matches` and `monitored` rest on this.
        assert!(Level::ERROR < Level::WARN);
        assert!(Level::WARN < Level::INFO);
        assert!(Level::INFO < Level::DEBUG);
    }

    #[test]
    fn severity_parses_and_refuses_debug() {
        assert_eq!(parse_severity(""), Ok(Level::INFO));
        assert_eq!(parse_severity("WARN"), Ok(Level::WARN));
        assert_eq!(parse_severity("warning"), Ok(Level::WARN));
        assert_eq!(parse_severity("error"), Ok(Level::ERROR));
        assert!(
            parse_severity("debug")
                .unwrap_err()
                .contains("info and above")
        );
        assert!(parse_severity("trace").is_err());
        assert!(parse_severity("loud").is_err());
    }

    #[test]
    fn an_empty_spec_matches_every_event_at_info_and_above() {
        let spec = MonitorSpec::default();
        assert!(spec.matches(Level::INFO, &bgp_fsm()));
        assert!(spec.matches(Level::ERROR, &fields("x", &[])));
        assert!(!spec.matches(Level::DEBUG, &bgp_fsm()));
    }

    #[test]
    fn severity_leaves_out_the_less_severe() {
        let spec = MonitorSpec {
            severity: Level::WARN,
            ..Default::default()
        };
        assert!(!spec.matches(Level::INFO, &bgp_fsm()));
        assert!(spec.matches(Level::WARN, &bgp_fsm()));
        assert!(spec.matches(Level::ERROR, &bgp_fsm()));
    }

    #[test]
    fn proto_and_category_match_their_fields() {
        let spec = MonitorSpec {
            proto: Some("BGP".into()),
            category: Some("fsm".into()),
            ..Default::default()
        };
        assert!(spec.matches(Level::INFO, &bgp_fsm()));
        let isis = fields("Hello", &[("proto", json!("isis"))]);
        assert!(!spec.matches(Level::INFO, &isis));
        // An event without the field does not match a spec that names it.
        assert!(!spec.matches(Level::INFO, &fields("no fields", &[])));
    }

    #[test]
    fn peer_compares_addresses() {
        let v6 = fields("up", &[("peer", json!("2001:db8::1"))]);
        let spec = MonitorSpec {
            peer: Some("2001:DB8:0::1".into()),
            ..Default::default()
        };
        assert!(spec.matches(Level::INFO, &v6));
        let other = MonitorSpec {
            peer: Some("10.0.0.6".into()),
            ..Default::default()
        };
        assert!(!other.matches(Level::INFO, &bgp_fsm()));
    }

    #[test]
    fn pattern_finds_the_message_or_a_field_value() {
        let in_message = MonitorSpec {
            pattern: Some("Established".into()),
            ..Default::default()
        };
        assert!(in_message.matches(Level::INFO, &bgp_fsm()));
        let in_field = MonitorSpec {
            pattern: Some("10.0.0".into()),
            ..Default::default()
        };
        assert!(in_field.matches(Level::INFO, &bgp_fsm()));
        let nowhere = MonitorSpec {
            pattern: Some("Idle".into()),
            ..Default::default()
        };
        assert!(!nowhere.matches(Level::INFO, &bgp_fsm()));
    }

    #[test]
    fn text_leads_with_proto_category_and_peer() {
        let mut f = bgp_fsm();
        f.values.push(("reason", json!("hold timer expired")));
        f.values.push(("count", json!(3)));
        assert_eq!(
            render_text(now(), Level::INFO, &f),
            "2026-12-16T10:02:11.402Z  INFO bgp fsm 10.0.0.5: \
             OpenConfirm -> Established reason=\"hold timer expired\" count=3"
        );
        assert_eq!(
            render_text(now(), Level::WARN, &fields("plain", &[])),
            "2026-12-16T10:02:11.402Z  WARN plain"
        );
    }

    #[test]
    fn text_writes_out_what_a_terminal_would_act_on() {
        let f = fields(
            "peer says \u{1b}[2Jhi\r",
            &[
                ("hostname", json!("r1\u{1b}]0;x\u{7}")),
                ("quoted", json!("a b\u{1b}")),
            ],
        );
        let line = render_text(now(), Level::INFO, &f);
        assert!(!line.contains(acted_on), "{line:?}");
        assert!(
            line.ends_with(
                "peer says \\u{1b}[2Jhi\\u{d} hostname=r1\\u{1b}]0;x\\u{7} quoted=\"a b\\u{1b}\""
            ),
            "{line}"
        );
        // Tab is left as it is; a line after a line feed is indented, so
        // no text can start a line that reads as an event.
        assert_eq!(terminal_safe("a\tb"), "a\tb");
        let forged = render_text(
            now(),
            Level::INFO,
            &fields("up\n2026-12-16T10:02:11.402Z  WARN forged", &[]),
        );
        assert_eq!(
            forged,
            "2026-12-16T10:02:11.402Z  INFO up\n    2026-12-16T10:02:11.402Z  WARN forged"
        );
    }

    #[test]
    fn json_is_the_log_layout() {
        let line = render_json(now(), Level::INFO, "zebra_rs::bgp::peer", &bgp_fsm());
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["level"], "INFO");
        assert_eq!(v["target"], "zebra_rs::bgp::peer");
        assert_eq!(v["fields"]["message"], "OpenConfirm -> Established");
        assert_eq!(v["fields"]["category"], "fsm");
        assert_eq!(v["fields"]["peer"], "10.0.0.5");
        assert_eq!(v["timestamp"], "2026-12-16T10:02:11.402000Z");
    }

    #[test]
    fn a_full_queue_counts_drops_and_the_next_line_carries_them() {
        let table = Arc::new(MonitorTable::default());
        let (handle, mut rx) = table.subscribe(MonitorSpec::default(), 2, None).unwrap();
        for _ in 0..5 {
            table.dispatch(Level::INFO, "t", &bgp_fsm());
        }
        assert_eq!(rx.try_recv().unwrap().dropped, 0);
        assert_eq!(rx.try_recv().unwrap().dropped, 0);
        assert!(rx.try_recv().is_err());
        table.dispatch(Level::INFO, "t", &bgp_fsm());
        assert_eq!(rx.try_recv().unwrap().dropped, 3);
        // Taken by the line: nothing left for the handle.
        assert_eq!(handle.take_dropped(), 0);
    }

    #[test]
    fn drops_with_no_line_after_are_left_for_the_handle() {
        let table = Arc::new(MonitorTable::default());
        let (handle, _rx) = table.subscribe(MonitorSpec::default(), 1, None).unwrap();
        for _ in 0..4 {
            table.dispatch(Level::INFO, "t", &bgp_fsm());
        }
        assert_eq!(handle.take_dropped(), 3);
        assert_eq!(handle.take_dropped(), 0);
    }

    #[test]
    fn each_subscription_gets_its_own_form() {
        let table = Arc::new(MonitorTable::default());
        let (_h1, mut text) = table.subscribe(MonitorSpec::default(), 4, None).unwrap();
        let (_h2, mut json) = table
            .subscribe(
                MonitorSpec {
                    json: true,
                    ..Default::default()
                },
                4,
                None,
            )
            .unwrap();
        let (_h3, mut isis) = table
            .subscribe(
                MonitorSpec {
                    proto: Some("isis".into()),
                    ..Default::default()
                },
                4,
                None,
            )
            .unwrap();
        table.dispatch(Level::INFO, "t", &bgp_fsm());
        assert!(text.try_recv().unwrap().line.contains("INFO bgp fsm"));
        assert!(json.try_recv().unwrap().line.starts_with('{'));
        assert!(isis.try_recv().is_err());
    }

    #[test]
    fn no_more_than_the_limit_at_once() {
        let table = Arc::new(MonitorTable::default());
        let held: Vec<_> = (0..MONITOR_MAX)
            .map(|i| {
                let uid = 1000 + (i / MONITOR_PER_UID) as u32;
                table
                    .subscribe(MonitorSpec::default(), 1, Some(uid))
                    .unwrap()
            })
            .collect();
        assert_eq!(
            table.subscribe(MonitorSpec::default(), 1, Some(2000)).err(),
            Some(Refused::Full)
        );
        // Root is not counted with the others: no user locks it out.
        let root: Vec<_> = (0..MONITOR_PER_UID)
            .map(|_| table.subscribe(MonitorSpec::default(), 1, Some(0)).unwrap())
            .collect();
        assert_eq!(
            table.subscribe(MonitorSpec::default(), 1, Some(0)).err(),
            Some(Refused::OwnerFull)
        );
        drop(held);
        drop(root);
        assert!(
            table
                .subscribe(MonitorSpec::default(), 1, Some(2000))
                .is_ok()
        );
    }

    #[test]
    fn no_more_than_the_limit_of_one_user() {
        let table = Arc::new(MonitorTable::default());
        let held: Vec<_> = (0..MONITOR_PER_UID)
            .map(|_| {
                table
                    .subscribe(MonitorSpec::default(), 1, Some(1000))
                    .unwrap()
            })
            .collect();
        assert_eq!(
            table.subscribe(MonitorSpec::default(), 1, Some(1000)).err(),
            Some(Refused::OwnerFull)
        );
        // Another user is not held back by it.
        assert!(
            table
                .subscribe(MonitorSpec::default(), 1, Some(1001))
                .is_ok()
        );
        // The clients without credentials share one allowance.
        let tcp: Vec<_> = (0..MONITOR_PER_UID)
            .map(|_| table.subscribe(MonitorSpec::default(), 1, None).unwrap())
            .collect();
        assert!(table.subscribe(MonitorSpec::default(), 1, None).is_err());
        drop(held);
        drop(tcp);
    }

    fn bgp_gate<'a>(category: &'a str, peer: &str, packet: Option<&'a str>) -> Gate<'a> {
        Gate {
            proto: "bgp",
            category,
            peer: Some(peer.parse().unwrap()),
            packet,
            direction: packet.map(|_| "receive"),
        }
    }

    #[test]
    fn a_gate_is_open_while_a_tracing_subscription_names_it() {
        let table = Arc::new(MonitorTable::default());
        let gate = bgp_gate("fsm", "10.0.0.5", None);
        // A subscription that only filters opens nothing.
        let (_plain, _rx) = table
            .subscribe(
                MonitorSpec {
                    proto: Some("bgp".into()),
                    category: Some("fsm".into()),
                    ..Default::default()
                },
                1,
                None,
            )
            .unwrap();
        assert!(!table.traced(&gate));
        let (handle, _rx) = table
            .subscribe(
                MonitorSpec {
                    proto: Some("bgp".into()),
                    category: Some("fsm".into()),
                    peer: Some("10.0.0.5".into()),
                    trace: true,
                    ..Default::default()
                },
                1,
                None,
            )
            .unwrap();
        assert!(table.traced(&gate));
        // Another neighbor, another category: closed.
        assert!(!table.traced(&bgp_gate("fsm", "10.0.0.6", None)));
        assert!(!table.traced(&bgp_gate("adj-in", "10.0.0.5", None)));
        drop(handle);
        assert!(!table.traced(&gate));
    }

    #[test]
    fn a_gate_without_a_peer_is_every_peer_and_packet_narrows_it() {
        let table = Arc::new(MonitorTable::default());
        let (_h, _rx) = table
            .subscribe(
                MonitorSpec {
                    proto: Some("bgp".into()),
                    category: Some("packet".into()),
                    packet: Some("update".into()),
                    trace: true,
                    ..Default::default()
                },
                1,
                None,
            )
            .unwrap();
        assert!(table.traced(&bgp_gate("packet", "10.0.0.5", Some("update"))));
        assert!(table.traced(&bgp_gate("packet", "2001:db8::1", Some("update"))));
        assert!(!table.traced(&bgp_gate("packet", "10.0.0.5", Some("keepalive"))));
    }

    #[test]
    fn two_subscriptions_keep_a_gate_open_until_both_go() {
        let table = Arc::new(MonitorTable::default());
        let spec = MonitorSpec {
            proto: Some("bgp".into()),
            category: Some("fsm".into()),
            trace: true,
            ..Default::default()
        };
        let gate = bgp_gate("fsm", "10.0.0.5", None);
        let (a, _ra) = table.subscribe(spec.clone(), 1, None).unwrap();
        let (b, _rb) = table.subscribe(spec, 1, None).unwrap();
        drop(a);
        assert!(table.traced(&gate));
        drop(b);
        assert!(!table.traced(&gate));
    }

    #[test]
    fn packet_and_direction_filter_events() {
        let spec = MonitorSpec {
            packet: Some("update".into()),
            direction: Some("receive".into()),
            ..Default::default()
        };
        let update = fields(
            "recv UPDATE",
            &[("packet", json!("update")), ("direction", json!("receive"))],
        );
        let keepalive = fields(
            "recv KEEPALIVE",
            &[
                ("packet", json!("keepalive")),
                ("direction", json!("receive")),
            ],
        );
        assert!(spec.matches(Level::INFO, &update));
        assert!(!spec.matches(Level::INFO, &keepalive));
    }

    #[test]
    fn dropping_the_handle_ends_the_subscription() {
        let table = Arc::new(MonitorTable::default());
        let (h1, _rx1) = table.subscribe(MonitorSpec::default(), 4, None).unwrap();
        let (h2, _rx2) = table.subscribe(MonitorSpec::default(), 4, None).unwrap();
        assert_eq!(table.len(), 2);
        drop(h1);
        assert_eq!(table.len(), 1);
        drop(h2);
        assert!(table.is_empty());
    }

    /// Through a subscriber: an `info` event reaches the client, a
    /// `debug` one does not, and nothing does once the handle is gone.
    /// Each event has a call site of its own, hit by this test only
    /// (see `test_log::logs` on the process-wide interest cache).
    #[test]
    fn the_layer_takes_info_and_above_from_a_subscriber() {
        let table = Arc::new(MonitorTable::default());
        let subscriber = tracing_subscriber::registry().with(layer_for(table.clone()));
        let (handle, mut rx) = table.subscribe(MonitorSpec::default(), 8, None).unwrap();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(proto = "bgp", peer = %"10.0.0.5", "monitor-test info line");
            tracing::debug!(proto = "bgp", "monitor-test debug line");
            tracing::warn!("monitor-test warn line");
        });
        let first = rx.try_recv().unwrap().line;
        assert!(
            first.ends_with("INFO bgp 10.0.0.5: monitor-test info line"),
            "{first}"
        );
        let second = rx.try_recv().unwrap().line;
        assert!(second.ends_with("WARN monitor-test warn line"), "{second}");
        assert!(rx.try_recv().is_err());
        drop(handle);
        let subscriber = tracing_subscriber::registry().with(layer_for(table.clone()));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("monitor-test after the handle");
        });
        assert!(rx.try_recv().is_err());
    }
}
