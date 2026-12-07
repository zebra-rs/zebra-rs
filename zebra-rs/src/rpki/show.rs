//! `show rpki …`.

use std::fmt::Write;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Error, Result};
use bgp_packet::OriginAs;
use ipnet::IpNet;
use serde::Serialize;

use crate::config::{Args, Builder};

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
            .map();
    }
}

/// The names of the sources in `sources`, the local configuration last.
fn source_names(sources: Sources) -> Vec<String> {
    let mut names: Vec<String> = (0..31)
        .filter(|bit| sources & (1 << bit) != 0)
        .map(|bit| format!("cache-{bit}"))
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

    fn json(&self) -> VrpJson {
        VrpJson {
            prefix: self.vrp.prefix.to_string(),
            max_length: self.vrp.max_len,
            origin_as: self.vrp.asn,
            sources: source_names(self.sources),
            matches: self.result.map(|r| r.is_ok()),
            reason: self.result.and_then(|r| r.err()),
        }
    }
}

/// The rows as a table. The prefix column is as wide as its longest
/// prefix (an IPv6 one can take 43 columns and most take far fewer), and
/// so is the source column when a result follows it.
fn write_rows(buf: &mut String, rows: &[Row]) -> std::fmt::Result {
    let prefixes: Vec<String> = rows.iter().map(|r| r.vrp.prefix.to_string()).collect();
    let sources: Vec<String> = rows
        .iter()
        .map(|r| source_names(r.sources).join(","))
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

fn rows_json(rows: &[Row]) -> Vec<VrpJson> {
    rows.iter().map(Row::json).collect()
}

/// A listing of VRPs, or `empty` when there is none to list.
fn render_rows(rows: &[Row], empty: &str, json: bool) -> Result<String, Error> {
    if json {
        return Ok(serde_json::to_string_pretty(&rows_json(rows))?);
    }
    let mut buf = String::new();
    if rows.is_empty() {
        writeln!(buf, "{empty}")?;
    } else {
        write_rows(&mut buf, rows)?;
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
    sources: Vec<SourceJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_change: Option<LastChangeJson>,
}

/// `show rpki` as of `now`.
fn summary(rpki: &Rpki, now: Instant, json: bool) -> Result<String, Error> {
    let (ipv4, ipv6) = {
        let table = rpki.db.read();
        (table.v4_len(), table.v6_len())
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
        sources: vec![SourceJson {
            source: "static".to_string(),
            vrps: rpki.static_vrps.len(),
        }],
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
    writeln!(buf, "  Sources:")?;
    for source in &summary.sources {
        writeln!(buf, "    {}: {}", source.source, source.vrps)?;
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
    render_rows(&rows, "No VRPs", json)
}

fn show_table_v4(rpki: &Rpki, _args: Args, json: bool) -> Result<String, Error> {
    let rows = table_rows(&rpki.db.read(), true, false);
    render_rows(&rows, "No IPv4 VRPs", json)
}

fn show_table_v6(rpki: &Rpki, _args: Args, json: bool) -> Result<String, Error> {
    let rows = table_rows(&rpki.db.read(), false, true);
    render_rows(&rows, "No IPv6 VRPs", json)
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
            vrps: rows_json(&rows),
        })?);
    }
    let mut buf = String::new();
    if rows.is_empty() {
        writeln!(buf, "No VRP covers {prefix}")?;
    } else {
        writeln!(buf, "VRPs covering {prefix}:")?;
        write_rows(&mut buf, &rows)?;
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
            vrps: rows_json(&rows),
        })?);
    }
    let mut buf = String::new();
    writeln!(buf, "Route {prefix} from AS {asn}: {state}")?;
    if rows.is_empty() {
        writeln!(buf, "No VRP covers {prefix}")?;
    } else {
        write_rows(&mut buf, &rows)?;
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
    render_rows(&rows, &format!("No VRP names AS {asn}"), json)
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
        let mut rpki = Rpki::new();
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

    #[test]
    fn every_show_path_has_a_handler() {
        let rpki = Rpki::new();
        let mut paths: Vec<&str> = rpki.show_cb.keys().map(String::as_str).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "/show/rpki",
                "/show/rpki/as-number",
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
        let rpki = Rpki::new();
        assert_eq!(
            summary(&rpki, Instant::now(), false).unwrap(),
            "RPKI validation database\n\
             \x20 VRPs: 0 (IPv4 0, IPv6 0)\n\
             \x20 Sources:\n\
             \x20   static: 0\n\
             \x20 Last change: never\n"
        );
        assert_eq!(
            json(&rpki, "/show/rpki", &[]),
            serde_json::json!({
                "vrps": { "total": 0, "ipv4": 0, "ipv6": 0 },
                "sources": [ { "source": "static", "vrps": 0 } ],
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
                "sources": [ { "source": "static", "vrps": 5 } ],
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
        let rpki = Rpki::new();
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
        let narrow = Rpki::new();
        narrow.db.write().insert(vrp("::/0", 0, 1), SOURCE_STATIC);
        assert_eq!(
            run(&narrow, "/show/rpki/table", &[], false),
            "Prefix  Max  Origin AS   Source\n\
             ::/0      0  1           static\n"
        );
    }

    #[test]
    fn sources_are_named_caches_first() {
        assert_eq!(source_names(SOURCE_STATIC), ["static"]);
        assert_eq!(source_names(1), ["cache-0"]);
        assert_eq!(
            source_names(SOURCE_STATIC | (1 << 30) | (1 << 2)),
            ["cache-2", "cache-30", "static"]
        );
        assert!(source_names(0).is_empty());

        let rpki = Rpki::new();
        rpki.db
            .write()
            .insert(vrp("192.0.2.0/24", 24, 65001), SOURCE_STATIC | 1);
        assert_eq!(
            run(&rpki, "/show/rpki/table", &[], false),
            "Prefix        Max  Origin AS   Source\n\
             192.0.2.0/24   24  65001       cache-0,static\n"
        );
        // The column is as wide as its longest entry where a result
        // follows it.
        rpki.db
            .write()
            .insert(vrp("192.0.2.0/24", 24, 65002), SOURCE_STATIC);
        assert_eq!(
            run(
                &rpki,
                "/show/rpki/prefix/origin-as",
                &["192.0.2.0/24", "65001"],
                false
            ),
            "Route 192.0.2.0/24 from AS 65001: valid\n\
             Prefix        Max  Origin AS   Source          Result\n\
             192.0.2.0/24   24  65001       cache-0,static  match\n\
             192.0.2.0/24   24  65002       static          origin AS differs\n"
        );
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
