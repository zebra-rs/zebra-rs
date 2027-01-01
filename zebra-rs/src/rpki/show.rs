//! `show rpki …`.

use std::fmt::Write;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Error, Result};
use bgp_packet::OriginAs;
use ipnet::IpNet;
use serde::Serialize;

use crate::config::{Args, Builder};

use super::aspa::Entry;
use super::cache::Cache;
use super::inst::{Rpki, ShowCallback};
use super::table::{RpkiState, SOURCE_STATIC, Sources, Vrp, VrpTable};

impl Rpki {
    pub(super) fn show_build(&mut self) {
        self.show_cb = Builder::<ShowCallback>::default()
            .path("/show/rpki")
            .set(show_summary)
            .path("/show/rpki/table")
            .set(show_table)
            .path("/show/rpki/table/ipv4")
            .set(show_table_v4)
            .path("/show/rpki/table/ipv6")
            .set(show_table_v6)
            .path("/show/rpki/prefix")
            .set(show_prefix)
            .path("/show/rpki/prefix/origin-as")
            .set(show_prefix_origin)
            .path("/show/rpki/as-number")
            .set(show_as_number)
            .path("/show/rpki/cache")
            .set(show_cache)
            .path("/show/rpki/aspa")
            .set(show_aspa)
            .path("/show/rpki/aspa/customer")
            .set(show_aspa_customer)
            .map();
    }
}

/// The names of the sources in `sources`: the caches by name, the local
/// configuration last.
fn source_names(rpki: &Rpki, sources: Sources) -> Vec<String> {
    let mut names: Vec<String> = rpki
        .caches
        .values()
        .filter(|cache| sources & cache.source != 0)
        .map(|cache| cache.name.clone())
        .collect();
    if sources & SOURCE_STATIC != 0 {
        names.push("static".to_string());
    }
    names
}

#[derive(Serialize)]
struct VrpJson {
    prefix: String,
    max_length: u8,
    origin_as: u32,
    sources: Vec<String>,
    /// With `origin-as`: whether this VRP matches the route asked about.
    #[serde(skip_serializing_if = "Option::is_none")]
    matches: Option<bool>,
    /// With `origin-as`, on a VRP that does not match: why.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

/// One line of a VRP listing.
struct Row {
    vrp: Vrp,
    sources: Sources,
    /// With `origin-as`: the result against the route asked about.
    result: Option<Result<(), &'static str>>,
}

impl Row {
    fn new((vrp, sources): (Vrp, Sources)) -> Self {
        Self {
            vrp,
            sources,
            result: None,
        }
    }

    fn json(&self, rpki: &Rpki) -> VrpJson {
        VrpJson {
            prefix: self.vrp.prefix.to_string(),
            max_length: self.vrp.max_len,
            origin_as: self.vrp.asn,
            sources: source_names(rpki, self.sources),
            matches: self.result.map(|r| r.is_ok()),
            reason: self.result.and_then(|r| r.err()),
        }
    }
}

/// The rows as a table. The prefix column is as wide as its longest
/// prefix (an IPv6 one can take 43 columns and most take far fewer), and
/// so is the source column when a result follows it.
fn write_rows(buf: &mut String, rpki: &Rpki, rows: &[Row]) -> std::fmt::Result {
    let prefixes: Vec<String> = rows.iter().map(|r| r.vrp.prefix.to_string()).collect();
    let sources: Vec<String> = rows
        .iter()
        .map(|r| source_names(rpki, r.sources).join(","))
        .collect();
    let width = prefixes.iter().map(String::len).max().unwrap_or(0).max(6);
    let source_width = sources.iter().map(String::len).max().unwrap_or(0).max(6);
    let with_result = rows.iter().any(|r| r.result.is_some());

    write!(
        buf,
        "{:<width$}  {:>3}  {:<10}  ",
        "Prefix", "Max", "Origin AS"
    )?;
    if with_result {
        writeln!(buf, "{:<source_width$}  Result", "Source")?;
    } else {
        writeln!(buf, "Source")?;
    }
    for ((row, prefix), source) in rows.iter().zip(&prefixes).zip(&sources) {
        write!(
            buf,
            "{:<width$}  {:>3}  {:<10}  ",
            prefix, row.vrp.max_len, row.vrp.asn
        )?;
        match row.result {
            Some(result) => writeln!(
                buf,
                "{:<source_width$}  {}",
                source,
                result.err().unwrap_or("match")
            )?,
            None => writeln!(buf, "{source}")?,
        }
    }
    Ok(())
}

fn rows_json(rpki: &Rpki, rows: &[Row]) -> Vec<VrpJson> {
    rows.iter().map(|row| row.json(rpki)).collect()
}

/// A listing of VRPs, or `empty` when there is none to list.
fn render_rows(rpki: &Rpki, rows: &[Row], empty: &str, json: bool) -> Result<String, Error> {
    if json {
        return Ok(serde_json::to_string_pretty(&rows_json(rpki, rows))?);
    }
    let mut buf = String::new();
    if rows.is_empty() {
        writeln!(buf, "{empty}")?;
    } else {
        write_rows(&mut buf, rpki, rows)?;
    }
    Ok(buf)
}

/// `HH:MM:SS`, or `NdHHhMMm` past a day.
fn format_elapsed(d: Duration) -> String {
    let secs = d.as_secs();
    let (days, h, m, s) = (
        secs / 86400,
        (secs % 86400) / 3600,
        (secs % 3600) / 60,
        secs % 60,
    );
    if days > 0 {
        format!("{days}d{h:02}h{m:02}m")
    } else {
        format!("{h:02}:{m:02}:{s:02}")
    }
}

#[derive(Serialize)]
struct CountsJson {
    total: usize,
    ipv4: usize,
    ipv6: usize,
}

#[derive(Serialize)]
struct SourceJson {
    source: String,
    vrps: usize,
    /// The ASPA records the source has: one for a customer AS.
    aspas: usize,
    /// Of a cache: where its session stands.
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<String>,
}

#[derive(Serialize)]
struct LastChangeJson {
    seconds_ago: u64,
    added: usize,
    removed: usize,
}

#[derive(Serialize)]
struct SummaryJson {
    vrps: CountsJson,
    /// The customer ASes an ASPA record is in effect for.
    aspas: usize,
    sources: Vec<SourceJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_change: Option<LastChangeJson>,
}

/// `show rpki` as of `now`.
pub(super) fn summary(rpki: &Rpki, now: Instant, json: bool) -> Result<String, Error> {
    let (ipv4, ipv6) = {
        let table = rpki.db.read();
        (table.v4_len(), table.v6_len())
    };
    let (aspas, static_aspas) = {
        let table = rpki.db.aspa();
        (table.customers(), table.held_by(SOURCE_STATIC).count())
    };
    let last = rpki.last_change.as_ref().map(|c| LastChangeJson {
        seconds_ago: now.saturating_duration_since(c.at).as_secs(),
        added: c.added,
        removed: c.removed,
    });
    let summary = SummaryJson {
        vrps: CountsJson {
            total: ipv4 + ipv6,
            ipv4,
            ipv6,
        },
        aspas,
        sources: rpki
            .caches
            .values()
            .map(|cache| SourceJson {
                source: cache.name.clone(),
                vrps: cache.v4 + cache.v6,
                aspas: cache.aspas,
                state: Some(cache.standing()),
            })
            .chain([SourceJson {
                source: "static".to_string(),
                vrps: rpki.static_vrps.len(),
                aspas: static_aspas,
                state: None,
            }])
            .collect(),
        last_change: last,
    };
    if json {
        return Ok(serde_json::to_string_pretty(&summary)?);
    }

    let mut buf = String::new();
    writeln!(buf, "RPKI validation database")?;
    writeln!(
        buf,
        "  VRPs: {} (IPv4 {}, IPv6 {})",
        summary.vrps.total, summary.vrps.ipv4, summary.vrps.ipv6
    )?;
    writeln!(buf, "  ASPA records: {}", summary.aspas)?;
    writeln!(buf, "  Sources:")?;
    for source in &summary.sources {
        match &source.state {
            Some(state) => writeln!(buf, "    {}: {}, {state}", source.source, source.vrps)?,
            None => writeln!(buf, "    {}: {}", source.source, source.vrps)?,
        }
    }
    match &summary.last_change {
        Some(last) => writeln!(
            buf,
            "  Last change: {} ago, {} added, {} removed",
            format_elapsed(Duration::from_secs(last.seconds_ago)),
            last.added,
            last.removed
        )?,
        None => writeln!(buf, "  Last change: never")?,
    }
    Ok(buf)
}

fn show_summary(rpki: &Rpki, _args: Args, json: bool) -> Result<String, Error> {
    summary(rpki, Instant::now(), json)
}

fn table_rows(table: &VrpTable, v4: bool, v6: bool) -> Vec<Row> {
    let mut rows = Vec::new();
    if v4 {
        rows.extend(table.iter_v4().map(Row::new));
    }
    if v6 {
        rows.extend(table.iter_v6().map(Row::new));
    }
    rows
}

fn show_table(rpki: &Rpki, _args: Args, json: bool) -> Result<String, Error> {
    let rows = table_rows(&rpki.db.read(), true, true);
    render_rows(rpki, &rows, "No VRPs", json)
}

fn show_table_v4(rpki: &Rpki, _args: Args, json: bool) -> Result<String, Error> {
    let rows = table_rows(&rpki.db.read(), true, false);
    render_rows(rpki, &rows, "No IPv4 VRPs", json)
}

fn show_table_v6(rpki: &Rpki, _args: Args, json: bool) -> Result<String, Error> {
    let rows = table_rows(&rpki.db.read(), false, true);
    render_rows(rpki, &rows, "No IPv6 VRPs", json)
}

/// The prefix a `show rpki prefix` asks about: a prefix, or an address,
/// which stands for its host route.
fn route_prefix(args: &mut Args) -> Result<IpNet> {
    let word = args.string().context("missing prefix")?;
    if let Ok(net) = word.parse::<IpNet>() {
        return Ok(net.trunc());
    }
    let addr: IpAddr = word
        .parse()
        .ok()
        .with_context(|| format!("{word}: not a prefix or an address"))?;
    Ok(IpNet::from(addr))
}

#[derive(Serialize)]
struct PrefixJson {
    prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin_as: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    validation_state: Option<&'static str>,
    vrps: Vec<VrpJson>,
}

fn show_prefix(rpki: &Rpki, mut args: Args, json: bool) -> Result<String, Error> {
    let prefix = route_prefix(&mut args)?;
    let rows: Vec<Row> = rpki
        .db
        .read()
        .covering(prefix)
        .into_iter()
        .map(Row::new)
        .collect();
    if json {
        return Ok(serde_json::to_string_pretty(&PrefixJson {
            prefix: prefix.to_string(),
            origin_as: None,
            validation_state: None,
            vrps: rows_json(rpki, &rows),
        })?);
    }
    let mut buf = String::new();
    if rows.is_empty() {
        writeln!(buf, "No VRP covers {prefix}")?;
    } else {
        writeln!(buf, "VRPs covering {prefix}:")?;
        write_rows(&mut buf, rpki, &rows)?;
    }
    Ok(buf)
}

fn show_prefix_origin(rpki: &Rpki, mut args: Args, json: bool) -> Result<String, Error> {
    let prefix = route_prefix(&mut args)?;
    let asn = args.u32().context("missing origin AS")?;
    let origin = OriginAs::As(asn);

    // One read of the table for the state and for the rows behind it.
    let (state, rows): (RpkiState, Vec<Row>) = {
        let table = rpki.db.read();
        let rows = table
            .covering(prefix)
            .into_iter()
            .map(|(vrp, sources)| Row {
                vrp,
                sources,
                result: Some(
                    vrp.matches(prefix.prefix_len(), origin)
                        .map_err(|why| why.as_str()),
                ),
            })
            .collect();
        (table.validate(prefix, origin), rows)
    };
    if json {
        return Ok(serde_json::to_string_pretty(&PrefixJson {
            prefix: prefix.to_string(),
            origin_as: Some(asn),
            validation_state: Some(state.as_str()),
            vrps: rows_json(rpki, &rows),
        })?);
    }
    let mut buf = String::new();
    writeln!(buf, "Route {prefix} from AS {asn}: {state}")?;
    if rows.is_empty() {
        writeln!(buf, "No VRP covers {prefix}")?;
    } else {
        write_rows(&mut buf, rpki, &rows)?;
    }
    Ok(buf)
}

fn show_as_number(rpki: &Rpki, mut args: Args, json: bool) -> Result<String, Error> {
    let asn = args.u32().context("missing AS number")?;
    let rows: Vec<Row> = {
        let table = rpki.db.read();
        table
            .iter_v4()
            .chain(table.iter_v6())
            .filter(|(vrp, _)| vrp.asn == asn)
            .map(Row::new)
            .collect()
    };
    render_rows(rpki, &rows, &format!("No VRP names AS {asn}"), json)
}

/// Past this many, a line of `show rpki aspa` has the first providers
/// of a record and how many there are in all: one ASPA PDU has room for
/// 16,380 of them. `show rpki aspa customer` and the JSON have each.
const LISTED_PROVIDERS: usize = 8;

/// A set of providers as words: the first `most` ASes, or what AS 0
/// alone says.
fn providers_text(providers: &[u32], most: usize) -> String {
    if providers == [0] {
        return "none (AS 0)".to_string();
    }
    let listed: Vec<String> = providers.iter().take(most).map(u32::to_string).collect();
    let mut text = listed.join(" ");
    if providers.len() > most {
        let _ = write!(text, " … ({} in all)", providers.len());
    }
    text
}

/// What one source gave for a customer AS.
#[derive(Serialize)]
struct AspaSourceJson {
    source: String,
    providers: Vec<u32>,
}

#[derive(Serialize)]
struct AspaJson {
    customer_as: u32,
    /// The providers in effect: every AS a source names, and AS 0 only
    /// when no source names another.
    providers: Vec<u32>,
    sources: Vec<AspaSourceJson>,
}

fn aspa_json(rpki: &Rpki, entry: &Entry<'_>) -> AspaJson {
    AspaJson {
        customer_as: entry.customer,
        providers: entry.providers.to_vec(),
        sources: entry
            .given()
            .map(|(source, providers)| AspaSourceJson {
                source: source_names(rpki, source).join(","),
                providers: providers.to_vec(),
            })
            .collect(),
    }
}

/// `show rpki aspa`: every record in effect, by customer AS.
fn show_aspa(rpki: &Rpki, _args: Args, json: bool) -> Result<String, Error> {
    let table = rpki.db.aspa();
    if json {
        let records: Vec<AspaJson> = table.iter().map(|entry| aspa_json(rpki, &entry)).collect();
        return Ok(serde_json::to_string_pretty(&records)?);
    }
    let rows: Vec<(String, String, String)> = table
        .iter()
        .map(|entry| {
            (
                entry.customer.to_string(),
                providers_text(entry.providers, LISTED_PROVIDERS),
                source_names(rpki, entry.sources()).join(","),
            )
        })
        .collect();
    let mut buf = String::new();
    if rows.is_empty() {
        writeln!(buf, "No ASPA records")?;
        return Ok(buf);
    }
    // The longest list is as wide as its column; "…" is one column.
    let width = rows
        .iter()
        .map(|(_, providers, _)| providers.chars().count())
        .max()
        .unwrap_or(0)
        .max(9);
    writeln!(
        buf,
        "{:<11}  {:<width$}  Source",
        "Customer AS", "Providers"
    )?;
    for (customer, providers, sources) in &rows {
        let pad = width - providers.chars().count();
        writeln!(buf, "{customer:<11}  {providers}{:pad$}  {sources}", "")?;
    }
    Ok(buf)
}

/// `show rpki aspa customer N`: the record in effect for one customer
/// AS, and what each source gave for it.
fn show_aspa_customer(rpki: &Rpki, mut args: Args, json: bool) -> Result<String, Error> {
    let customer = args.u32().context("missing customer AS")?;
    let table = rpki.db.aspa();
    let entry = table.get(customer);
    if json {
        let records: Vec<AspaJson> = entry.iter().map(|entry| aspa_json(rpki, entry)).collect();
        return Ok(serde_json::to_string_pretty(&records)?);
    }
    let mut buf = String::new();
    let Some(entry) = entry else {
        writeln!(buf, "No ASPA record for AS {customer}")?;
        return Ok(buf);
    };
    writeln!(buf, "ASPA record of AS {customer}")?;
    writeln!(
        buf,
        "  Providers in effect: {}",
        providers_text(entry.providers, usize::MAX)
    )?;
    for (source, providers) in entry.given() {
        writeln!(
            buf,
            "  From {}: {}",
            source_names(rpki, source).join(","),
            providers_text(providers, usize::MAX)
        )?;
    }
    Ok(buf)
}

/// One of a cache's three intervals.
#[derive(Serialize)]
struct IntervalJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    configured: Option<u32>,
    /// As the cache sent it in its last End of Data.
    #[serde(skip_serializing_if = "Option::is_none")]
    received: Option<u32>,
    in_use: u32,
    /// Seconds until the timer of this interval runs out, while it runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining: Option<u64>,
}

#[derive(Serialize)]
struct ErrorJson {
    seconds_ago: u64,
    text: String,
}

/// `tcp-ao` of a cache. The key itself is not shown.
#[derive(Serialize)]
struct TcpAoJson {
    key_chain: String,
    include_tcp_options: bool,
    /// The key of the chain a connection is made under, by the IDs it
    /// has on the wire. Not there while the chain has no key to use.
    #[serde(skip_serializing_if = "Option::is_none")]
    send_id: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recv_id: Option<u8>,
}

/// The ASPA records the database holds from a cache.
#[derive(Serialize)]
struct AspaCountsJson {
    records: usize,
    /// The provider ASes the records name, counted in each.
    provider_ases: usize,
}

#[derive(Serialize)]
struct CacheJson {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    vrf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_ao: Option<TcpAoJson>,
    state: String,
    state_seconds: u64,
    protocol_version: u8,
    /// Why the session is in a version below the one it was opened in.
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol_version_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    serial: Option<u32>,
    vrps: CountsJson,
    aspas: AspaCountsJson,
    refresh: IntervalJson,
    retry: IntervalJson,
    expire: IntervalJson,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_end_of_data_seconds_ago: Option<u64>,
    connections: u64,
    reset_queries: u64,
    serial_queries: u64,
    failures: u64,
    flushes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error: Option<ErrorJson>,
}

fn cache_json(rpki: &Rpki, cache: &Cache, now: Instant) -> CacheJson {
    let session = &cache.session;
    let tcp_ao = cache.entry.ao.as_ref().map(|ao| {
        let key = ao.resolve(&rpki.key_chains, chrono::Utc::now());
        TcpAoJson {
            key_chain: ao.key_chain.clone(),
            include_tcp_options: ao.include_tcp_options,
            send_id: key.as_ref().map(|key| key.send_id),
            recv_id: key.as_ref().map(|key| key.recv_id),
        }
    });
    let (overrides, received, in_use) = (session.overrides(), session.received(), session.timers());
    let ago = |at: Instant| now.saturating_duration_since(at).as_secs();
    let left = |at: Option<Instant>| at.map(|at| at.saturating_duration_since(now).as_secs());
    let held = session.held();
    CacheJson {
        name: cache.name.clone(),
        address: cache.entry.address.map(|address| address.to_string()),
        port: cache.entry.port.unwrap_or(rtr_packet::RTR_PORT),
        vrf: cache.entry.vrf.clone(),
        source_address: cache.entry.source.map(|source| source.to_string()),
        tcp_ao,
        state: cache.standing(),
        state_seconds: ago(cache.since),
        protocol_version: session.version().as_u8(),
        protocol_version_reason: session.stats.lowered.clone(),
        session_id: held.map(|held| held.session_id),
        serial: held.map(|held| held.serial),
        vrps: CountsJson {
            total: cache.v4 + cache.v6,
            ipv4: cache.v4,
            ipv6: cache.v6,
        },
        aspas: AspaCountsJson {
            records: cache.aspas,
            provider_ases: cache.providers,
        },
        refresh: IntervalJson {
            configured: overrides.refresh,
            received: received.map(|t| t.refresh),
            in_use: in_use.refresh,
            remaining: left(session.refresh_at()),
        },
        retry: IntervalJson {
            configured: overrides.retry,
            received: received.map(|t| t.retry),
            in_use: in_use.retry,
            remaining: left(session.retry_at()),
        },
        expire: IntervalJson {
            configured: overrides.expire,
            received: received.map(|t| t.expire),
            in_use: in_use.expire,
            remaining: left(session.expire_at()),
        },
        last_end_of_data_seconds_ago: session.stats.last_sync.map(ago),
        connections: session.stats.connects,
        reset_queries: session.stats.reset_queries,
        serial_queries: session.stats.serial_queries,
        failures: session.stats.failures,
        flushes: session.stats.flushes,
        last_error: session
            .stats
            .last_error
            .as_ref()
            .map(|(at, text)| ErrorJson {
                seconds_ago: ago(*at),
                text: text.clone(),
            }),
    }
}

fn write_interval(buf: &mut String, name: &str, interval: &IntervalJson) -> std::fmt::Result {
    let or_dash = |value: Option<u32>| value.map_or("-".to_string(), |v| v.to_string());
    writeln!(
        buf,
        "    {:<8}  {:>10}  {:>8}  {:>6}  {:>9}",
        name,
        or_dash(interval.configured),
        or_dash(interval.received),
        interval.in_use,
        interval
            .remaining
            .map_or("-".to_string(), |secs| format_elapsed(Duration::from_secs(
                secs
            ))),
    )
}

fn write_cache(buf: &mut String, cache: &CacheJson) -> std::fmt::Result {
    writeln!(buf, "RPKI cache {}", cache.name)?;
    match &cache.address {
        Some(address) => writeln!(buf, "  Address: {address}, port {}", cache.port)?,
        None => writeln!(buf, "  Address: not configured")?,
    }
    if let Some(vrf) = &cache.vrf {
        writeln!(buf, "  VRF: {vrf}")?;
    }
    if let Some(source) = &cache.source_address {
        writeln!(buf, "  Source address: {source}")?;
    }
    if let Some(ao) = &cache.tcp_ao {
        let chain = match ao.key_chain.as_str() {
            "" => "no key-chain".to_string(),
            name => format!("key-chain {name}"),
        };
        let key = match (ao.send_id, ao.recv_id) {
            (Some(send_id), Some(recv_id)) => format!("send-id {send_id}, recv-id {recv_id}"),
            _ => "no usable key".to_string(),
        };
        let options = match ao.include_tcp_options {
            true => "",
            false => ", TCP options not in the MAC",
        };
        writeln!(buf, "  TCP-AO: {chain}, {key}{options}")?;
    }
    writeln!(
        buf,
        "  State: {}, for {}",
        cache.state,
        format_elapsed(Duration::from_secs(cache.state_seconds))
    )?;
    match &cache.protocol_version_reason {
        Some(why) => writeln!(
            buf,
            "  Protocol version: {} ({why})",
            cache.protocol_version
        )?,
        None => writeln!(buf, "  Protocol version: {}", cache.protocol_version)?,
    }
    match (cache.session_id, cache.serial) {
        (Some(session_id), Some(serial)) => {
            writeln!(buf, "  Session ID: {session_id}, serial: {serial}")?
        }
        _ => writeln!(buf, "  Session ID: none")?,
    }
    writeln!(
        buf,
        "  VRPs: {} (IPv4 {}, IPv6 {})",
        cache.vrps.total, cache.vrps.ipv4, cache.vrps.ipv6
    )?;
    writeln!(
        buf,
        "  ASPA records: {} (provider ASes {})",
        cache.aspas.records, cache.aspas.provider_ases
    )?;
    writeln!(
        buf,
        "  Intervals in seconds:\n    {:<8}  {:>10}  {:>8}  {:>6}  {:>9}",
        "", "Configured", "Received", "In use", "Remaining"
    )?;
    write_interval(buf, "Refresh", &cache.refresh)?;
    write_interval(buf, "Retry", &cache.retry)?;
    write_interval(buf, "Expire", &cache.expire)?;
    match cache.last_end_of_data_seconds_ago {
        Some(secs) => writeln!(
            buf,
            "  Last End of Data: {} ago",
            format_elapsed(Duration::from_secs(secs))
        )?,
        None => writeln!(buf, "  Last End of Data: never")?,
    }
    writeln!(
        buf,
        "  Connections: {}, Reset Queries: {}, Serial Queries: {}",
        cache.connections, cache.reset_queries, cache.serial_queries
    )?;
    writeln!(
        buf,
        "  Failures: {}, flushes: {}",
        cache.failures, cache.flushes
    )?;
    match &cache.last_error {
        Some(error) => writeln!(
            buf,
            "  Last error: {} ago, {}",
            format_elapsed(Duration::from_secs(error.seconds_ago)),
            error.text
        ),
        None => writeln!(buf, "  Last error: none"),
    }
}

/// `show rpki cache [NAME]` as of `now`: the cache `only`, or each.
pub(super) fn caches(
    rpki: &Rpki,
    only: Option<&str>,
    now: Instant,
    json: bool,
) -> Result<String, Error> {
    let caches: Vec<CacheJson> = rpki
        .caches
        .values()
        .filter(|cache| only.is_none_or(|only| only == cache.name))
        .map(|cache| cache_json(rpki, cache, now))
        .collect();
    if json {
        return Ok(serde_json::to_string_pretty(&caches)?);
    }
    let mut buf = String::new();
    match (caches.is_empty(), only) {
        (true, Some(only)) => writeln!(buf, "% RPKI cache {only} is not configured")?,
        (true, None) => writeln!(buf, "No RPKI cache is configured")?,
        (false, _) => {
            for (i, cache) in caches.iter().enumerate() {
                if i > 0 {
                    writeln!(buf)?;
                }
                write_cache(&mut buf, cache)?;
            }
        }
    }
    Ok(buf)
}

fn show_cache(rpki: &Rpki, mut args: Args, json: bool) -> Result<String, Error> {
    let now = tokio::time::Instant::now().into_std();
    caches(rpki, args.string().as_deref(), now, json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpki::inst::LastChange;
    use std::collections::VecDeque;

    fn args(words: &[&str]) -> Args {
        Args(words.iter().map(|w| w.to_string()).collect::<VecDeque<_>>())
    }

    fn vrp(prefix: &str, max_len: u8, asn: u32) -> Vrp {
        Vrp::new(prefix.parse().unwrap(), max_len, asn).unwrap()
    }

    /// An actor whose database holds `vrps` from the static source.
    fn rpki(vrps: &[Vrp]) -> Rpki {
        let mut rpki = Rpki::for_test();
        for v in vrps {
            rpki.db.write().insert(*v, SOURCE_STATIC);
            rpki.static_vrps.insert(*v);
        }
        rpki
    }

    fn sample() -> Rpki {
        rpki(&[
            vrp("192.0.2.0/24", 24, 65001),
            vrp("192.0.2.0/24", 24, 65002),
            vrp("10.0.0.0/8", 16, 65001),
            vrp("203.0.113.0/24", 32, 0),
            vrp("2001:db8::/32", 48, 65001),
        ])
    }

    fn run(rpki: &Rpki, path: &str, words: &[&str], json: bool) -> String {
        let f = rpki
            .show_cb
            .get(path)
            .unwrap_or_else(|| panic!("no show handler for {path}"));
        f(rpki, args(words), json).unwrap()
    }

    fn json(rpki: &Rpki, path: &str, words: &[&str]) -> serde_json::Value {
        serde_json::from_str(&run(rpki, path, words, true)).unwrap()
    }

    /// An actor whose database holds these ASPA records from the static
    /// source: a customer AS and its providers.
    fn with_aspas(records: &[(u32, &[u32])]) -> Rpki {
        let rpki = Rpki::for_test();
        for (customer, providers) in records {
            rpki.db
                .aspa_write()
                .set(*customer, SOURCE_STATIC, providers);
        }
        rpki
    }

    #[test]
    fn aspa_records_are_listed_by_customer_as() {
        let rpki = Rpki::for_test();
        assert_eq!(
            run(&rpki, "/show/rpki/aspa", &[], false),
            "No ASPA records\n"
        );
        assert_eq!(json(&rpki, "/show/rpki/aspa", &[]), serde_json::json!([]));

        let rpki = with_aspas(&[
            (64500, &[64497]),
            (64496, &[64497, 64498]),
            // AS 0 alone: the customer states that it has no provider.
            (4200000000, &[0]),
        ]);
        assert_eq!(
            run(&rpki, "/show/rpki/aspa", &[], false),
            "Customer AS  Providers    Source\n\
             64496        64497 64498  static\n\
             64500        64497        static\n\
             4200000000   none (AS 0)  static\n"
        );
        assert_eq!(
            json(&rpki, "/show/rpki/aspa", &[]),
            serde_json::json!([
                {
                    "customer_as": 64496,
                    "providers": [64497, 64498],
                    "sources": [ { "source": "static", "providers": [64497, 64498] } ],
                },
                {
                    "customer_as": 64500,
                    "providers": [64497],
                    "sources": [ { "source": "static", "providers": [64497] } ],
                },
                {
                    "customer_as": 4200000000u32,
                    "providers": [0],
                    "sources": [ { "source": "static", "providers": [0] } ],
                },
            ])
        );
        // The summary counts customer ASes.
        assert!(
            summary(&rpki, Instant::now(), false)
                .unwrap()
                .contains("\n  ASPA records: 3\n")
        );
        let value = json(&rpki, "/show/rpki", &[]);
        assert_eq!(value["aspas"], 3);
        assert_eq!(
            value["sources"],
            serde_json::json!([ { "source": "static", "vrps": 0, "aspas": 3 } ])
        );
    }

    /// One ASPA PDU has room for 16,380 providers: the listing has the
    /// first of a long record and says how many there are; the record
    /// asked for by its customer AS, and the JSON, have each.
    #[test]
    fn a_long_aspa_record_is_cut_short_in_the_listing_only() {
        let eight: Vec<u32> = (65001..=65008).collect();
        let nine: Vec<u32> = (65001..=65009).collect();
        let rpki = with_aspas(&[(64496, &eight), (64500, &nine)]);
        assert_eq!(
            run(&rpki, "/show/rpki/aspa", &[], false),
            "Customer AS  Providers                                                     Source\n\
             64496        65001 65002 65003 65004 65005 65006 65007 65008               static\n\
             64500        65001 65002 65003 65004 65005 65006 65007 65008 … (9 in all)  static\n"
        );
        assert_eq!(
            run(&rpki, "/show/rpki/aspa/customer", &["64500"], false),
            "ASPA record of AS 64500\n\
             \x20 Providers in effect: 65001 65002 65003 65004 65005 65006 65007 65008 65009\n\
             \x20 From static: 65001 65002 65003 65004 65005 65006 65007 65008 65009\n"
        );
        let value = json(&rpki, "/show/rpki/aspa", &[]);
        assert_eq!(value[1]["providers"].as_array().unwrap().len(), 9);
    }

    #[test]
    fn the_aspa_record_of_one_customer_as() {
        let rpki = with_aspas(&[(64496, &[64497, 64498]), (64499, &[0])]);
        assert_eq!(
            run(&rpki, "/show/rpki/aspa/customer", &["64496"], false),
            "ASPA record of AS 64496\n\
             \x20 Providers in effect: 64497 64498\n\
             \x20 From static: 64497 64498\n"
        );
        assert_eq!(
            run(&rpki, "/show/rpki/aspa/customer", &["64499"], false),
            "ASPA record of AS 64499\n\
             \x20 Providers in effect: none (AS 0)\n\
             \x20 From static: none (AS 0)\n"
        );
        assert_eq!(
            json(&rpki, "/show/rpki/aspa/customer", &["64496"]),
            serde_json::json!([{
                "customer_as": 64496,
                "providers": [64497, 64498],
                "sources": [ { "source": "static", "providers": [64497, 64498] } ],
            }])
        );
        // A provider of others that names none itself has no record.
        assert_eq!(
            run(&rpki, "/show/rpki/aspa/customer", &["64497"], false),
            "No ASPA record for AS 64497\n"
        );
        assert_eq!(
            json(&rpki, "/show/rpki/aspa/customer", &["64497"]),
            serde_json::json!([])
        );
        // The schema has an AS number there; without one it is said.
        let f = rpki.show_cb.get("/show/rpki/aspa/customer").unwrap();
        assert_eq!(
            f(&rpki, args(&[]), false).unwrap_err().to_string(),
            "missing customer AS"
        );
    }

    #[test]
    fn every_show_path_has_a_handler() {
        let rpki = Rpki::for_test();
        let mut paths: Vec<&str> = rpki.show_cb.keys().map(String::as_str).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "/show/rpki",
                "/show/rpki/as-number",
                "/show/rpki/aspa",
                "/show/rpki/aspa/customer",
                "/show/rpki/cache",
                "/show/rpki/prefix",
                "/show/rpki/prefix/origin-as",
                "/show/rpki/table",
                "/show/rpki/table/ipv4",
                "/show/rpki/table/ipv6",
            ]
        );
    }

    #[test]
    fn summary_of_an_empty_database() {
        let rpki = Rpki::for_test();
        assert_eq!(
            summary(&rpki, Instant::now(), false).unwrap(),
            "RPKI validation database\n\
             \x20 VRPs: 0 (IPv4 0, IPv6 0)\n\
             \x20 ASPA records: 0\n\
             \x20 Sources:\n\
             \x20   static: 0\n\
             \x20 Last change: never\n"
        );
        assert_eq!(
            json(&rpki, "/show/rpki", &[]),
            serde_json::json!({
                "vrps": { "total": 0, "ipv4": 0, "ipv6": 0 },
                "aspas": 0,
                "sources": [ { "source": "static", "vrps": 0, "aspas": 0 } ],
            })
        );
    }

    #[test]
    fn summary_counts_and_dates_the_last_change() {
        let mut rpki = sample();
        let at = Instant::now();
        rpki.last_change = Some(LastChange {
            at,
            added: 5,
            removed: 2,
        });
        let now = at + Duration::from_secs(3723);
        assert_eq!(
            summary(&rpki, now, false).unwrap(),
            "RPKI validation database\n\
             \x20 VRPs: 5 (IPv4 4, IPv6 1)\n\
             \x20 ASPA records: 0\n\
             \x20 Sources:\n\
             \x20   static: 5\n\
             \x20 Last change: 01:02:03 ago, 5 added, 2 removed\n"
        );
        let value: serde_json::Value =
            serde_json::from_str(&summary(&rpki, now, true).unwrap()).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "vrps": { "total": 5, "ipv4": 4, "ipv6": 1 },
                "aspas": 0,
                "sources": [ { "source": "static", "vrps": 5, "aspas": 0 } ],
                "last_change": { "seconds_ago": 3723, "added": 5, "removed": 2 },
            })
        );
        // A clock read before the change was stamped is no time ago.
        assert!(
            summary(&rpki, at - Duration::from_secs(1), false)
                .unwrap()
                .contains("Last change: 00:00:00 ago")
        );
    }

    #[test]
    fn elapsed_time_turns_to_days_past_one() {
        assert_eq!(format_elapsed(Duration::from_secs(0)), "00:00:00");
        assert_eq!(format_elapsed(Duration::from_secs(86399)), "23:59:59");
        assert_eq!(format_elapsed(Duration::from_secs(86400)), "1d00h00m");
        assert_eq!(format_elapsed(Duration::from_secs(200_000)), "2d07h33m");
    }

    #[test]
    fn the_table_lists_ipv4_then_ipv6_in_prefix_order() {
        let rpki = sample();
        assert_eq!(
            run(&rpki, "/show/rpki/table", &[], false),
            "Prefix          Max  Origin AS   Source\n\
             10.0.0.0/8       16  65001       static\n\
             192.0.2.0/24     24  65001       static\n\
             192.0.2.0/24     24  65002       static\n\
             203.0.113.0/24   32  0           static\n\
             2001:db8::/32    48  65001       static\n"
        );
        assert_eq!(
            run(&rpki, "/show/rpki/table/ipv6", &[], false),
            "Prefix         Max  Origin AS   Source\n\
             2001:db8::/32   48  65001       static\n"
        );
        let v4 = run(&rpki, "/show/rpki/table/ipv4", &[], false);
        assert_eq!(v4.lines().count(), 5);
        assert!(!v4.contains("2001:db8"));
    }

    #[test]
    fn the_table_as_json() {
        let rpki = rpki(&[
            vrp("192.0.2.0/24", 28, 65001),
            vrp("2001:db8::/32", 48, 4_200_000_000),
        ]);
        assert_eq!(
            json(&rpki, "/show/rpki/table", &[]),
            serde_json::json!([
                {
                    "prefix": "192.0.2.0/24",
                    "max_length": 28,
                    "origin_as": 65001,
                    "sources": ["static"],
                },
                {
                    "prefix": "2001:db8::/32",
                    "max_length": 48,
                    "origin_as": 4_200_000_000u32,
                    "sources": ["static"],
                },
            ])
        );
        assert_eq!(
            json(&rpki, "/show/rpki/table/ipv4", &[])
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn an_empty_listing_says_so_and_is_an_empty_array_in_json() {
        let rpki = Rpki::for_test();
        assert_eq!(run(&rpki, "/show/rpki/table", &[], false), "No VRPs\n");
        assert_eq!(
            run(&rpki, "/show/rpki/table/ipv4", &[], false),
            "No IPv4 VRPs\n"
        );
        assert_eq!(
            run(&rpki, "/show/rpki/table/ipv6", &[], false),
            "No IPv6 VRPs\n"
        );
        assert_eq!(
            run(&rpki, "/show/rpki/as-number", &["65001"], false),
            "No VRP names AS 65001\n"
        );
        assert_eq!(json(&rpki, "/show/rpki/table", &[]), serde_json::json!([]));
        assert_eq!(
            json(&rpki, "/show/rpki/as-number", &["65001"]),
            serde_json::json!([])
        );
    }

    /// The prefix column grows to the longest prefix listed.
    #[test]
    fn the_prefix_column_fits_the_longest_prefix() {
        let rpki = rpki(&[
            vrp("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ff00/120", 128, 65001),
            vrp("2001:db8::/32", 32, 65002),
        ]);
        assert_eq!(
            run(&rpki, "/show/rpki/table", &[], false),
            "Prefix                                      Max  Origin AS   Source\n\
             2001:db8::/32                                32  65002       static\n\
             2001:db8:aaaa:bbbb:cccc:dddd:eeee:ff00/120  128  65001       static\n"
        );
        // And is never narrower than its heading.
        let narrow = Rpki::for_test();
        narrow.db.write().insert(vrp("::/0", 0, 1), SOURCE_STATIC);
        assert_eq!(
            run(&narrow, "/show/rpki/table", &[], false),
            "Prefix  Max  Origin AS   Source\n\
             ::/0      0  1           static\n"
        );
    }

    // The sources of a VRP named after its caches, and `show rpki cache`:
    // `tests/cache.rs`, where there are caches to name.
    #[test]
    fn the_static_source_is_named() {
        let rpki = Rpki::for_test();
        assert_eq!(source_names(&rpki, SOURCE_STATIC), ["static"]);
        assert!(source_names(&rpki, 0).is_empty());
        // A bit no cache has names nothing.
        assert!(source_names(&rpki, 1).is_empty());
    }

    #[test]
    fn prefix_lists_the_covering_vrps() {
        let rpki = rpki(&[
            vrp("10.0.0.0/8", 16, 65001),
            vrp("10.1.0.0/16", 24, 65002),
            vrp("10.2.0.0/16", 24, 65003),
        ]);
        assert_eq!(
            run(&rpki, "/show/rpki/prefix", &["10.1.2.0/24"], false),
            "VRPs covering 10.1.2.0/24:\n\
             Prefix       Max  Origin AS   Source\n\
             10.0.0.0/8    16  65001       static\n\
             10.1.0.0/16   24  65002       static\n"
        );
        assert_eq!(
            run(&rpki, "/show/rpki/prefix", &["192.0.2.0/24"], false),
            "No VRP covers 192.0.2.0/24\n"
        );
        assert_eq!(
            json(&rpki, "/show/rpki/prefix", &["10.2.0.0/16"]),
            serde_json::json!({
                "prefix": "10.2.0.0/16",
                "vrps": [
                    {
                        "prefix": "10.0.0.0/8",
                        "max_length": 16,
                        "origin_as": 65001,
                        "sources": ["static"],
                    },
                    {
                        "prefix": "10.2.0.0/16",
                        "max_length": 24,
                        "origin_as": 65003,
                        "sources": ["static"],
                    },
                ],
            })
        );
        assert_eq!(
            json(&rpki, "/show/rpki/prefix", &["192.0.2.0/24"]),
            serde_json::json!({ "prefix": "192.0.2.0/24", "vrps": [] })
        );
    }

    /// An address is its host route; a prefix with host bits is its
    /// network.
    #[test]
    fn prefix_takes_an_address_or_a_prefix() {
        let rpki = rpki(&[
            vrp("192.0.2.0/24", 24, 65001),
            vrp("2001:db8::/32", 48, 65001),
        ]);
        let out = run(&rpki, "/show/rpki/prefix", &["192.0.2.7"], false);
        assert!(out.starts_with("VRPs covering 192.0.2.7/32:\n"), "{out}");
        let out = run(&rpki, "/show/rpki/prefix", &["192.0.2.7/25"], false);
        assert!(out.starts_with("VRPs covering 192.0.2.0/25:\n"), "{out}");
        let out = run(&rpki, "/show/rpki/prefix", &["2001:db8::1"], false);
        assert!(out.starts_with("VRPs covering 2001:db8::1/128:\n"), "{out}");

        let f = rpki.show_cb["/show/rpki/prefix"];
        assert!(f(&rpki, args(&[]), false).is_err());
        let err = f(&rpki, args(&["nonsense"]), false).unwrap_err();
        assert_eq!(err.to_string(), "nonsense: not a prefix or an address");
    }

    #[test]
    fn prefix_with_an_origin_gives_the_state_and_each_vrps_result() {
        let rpki = sample();
        let path = "/show/rpki/prefix/origin-as";
        assert_eq!(
            run(&rpki, path, &["192.0.2.0/24", "65001"], false),
            "Route 192.0.2.0/24 from AS 65001: valid\n\
             Prefix        Max  Origin AS   Source  Result\n\
             192.0.2.0/24   24  65001       static  match\n\
             192.0.2.0/24   24  65002       static  origin AS differs\n"
        );
        assert_eq!(
            run(&rpki, path, &["192.0.2.0/25", "65001"], false),
            "Route 192.0.2.0/25 from AS 65001: invalid\n\
             Prefix        Max  Origin AS   Source  Result\n\
             192.0.2.0/24   24  65001       static  longer than max-length\n\
             192.0.2.0/24   24  65002       static  origin AS differs\n"
        );
        assert_eq!(
            run(&rpki, path, &["203.0.113.0/24", "0"], false),
            "Route 203.0.113.0/24 from AS 0: invalid\n\
             Prefix          Max  Origin AS   Source  Result\n\
             203.0.113.0/24   32  0           static  AS 0 matches no route\n"
        );
        assert_eq!(
            run(&rpki, path, &["198.51.100.0/24", "65001"], false),
            "Route 198.51.100.0/24 from AS 65001: not-found\n\
             No VRP covers 198.51.100.0/24\n"
        );
        // An address is validated as its host route.
        assert!(
            run(&rpki, path, &["10.1.2.3", "65001"], false)
                .starts_with("Route 10.1.2.3/32 from AS 65001: invalid\n")
        );
        assert!(
            run(&rpki, path, &["10.1.0.0/16", "65001"], false)
                .starts_with("Route 10.1.0.0/16 from AS 65001: valid\n")
        );
        let f = rpki.show_cb[path];
        assert!(f(&rpki, args(&["192.0.2.0/24"]), false).is_err());
    }

    #[test]
    fn prefix_with_an_origin_as_json() {
        let rpki = sample();
        assert_eq!(
            json(
                &rpki,
                "/show/rpki/prefix/origin-as",
                &["192.0.2.0/25", "65002"]
            ),
            serde_json::json!({
                "prefix": "192.0.2.0/25",
                "origin_as": 65002,
                "validation_state": "invalid",
                "vrps": [
                    {
                        "prefix": "192.0.2.0/24",
                        "max_length": 24,
                        "origin_as": 65001,
                        "sources": ["static"],
                        "matches": false,
                        "reason": "origin AS differs",
                    },
                    {
                        "prefix": "192.0.2.0/24",
                        "max_length": 24,
                        "origin_as": 65002,
                        "sources": ["static"],
                        "matches": false,
                        "reason": "longer than max-length",
                    },
                ],
            })
        );
        assert_eq!(
            json(
                &rpki,
                "/show/rpki/prefix/origin-as",
                &["2001:db8:1::/48", "65001"]
            ),
            serde_json::json!({
                "prefix": "2001:db8:1::/48",
                "origin_as": 65001,
                "validation_state": "valid",
                "vrps": [
                    {
                        "prefix": "2001:db8::/32",
                        "max_length": 48,
                        "origin_as": 65001,
                        "sources": ["static"],
                        "matches": true,
                    },
                ],
            })
        );
        assert_eq!(
            json(
                &rpki,
                "/show/rpki/prefix/origin-as",
                &["198.51.100.0/24", "1"]
            ),
            serde_json::json!({
                "prefix": "198.51.100.0/24",
                "origin_as": 1,
                "validation_state": "not-found",
                "vrps": [],
            })
        );
    }

    #[test]
    fn as_number_lists_the_vrps_naming_that_as_in_both_families() {
        let rpki = sample();
        assert_eq!(
            run(&rpki, "/show/rpki/as-number", &["65001"], false),
            "Prefix         Max  Origin AS   Source\n\
             10.0.0.0/8      16  65001       static\n\
             192.0.2.0/24    24  65001       static\n\
             2001:db8::/32   48  65001       static\n"
        );
        assert_eq!(
            run(&rpki, "/show/rpki/as-number", &["0"], false),
            "Prefix          Max  Origin AS   Source\n\
             203.0.113.0/24   32  0           static\n"
        );
        assert_eq!(
            json(&rpki, "/show/rpki/as-number", &["65002"])
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let f = rpki.show_cb["/show/rpki/as-number"];
        assert!(f(&rpki, args(&[]), false).is_err());
        assert!(f(&rpki, args(&["x"]), false).is_err());
    }
}
