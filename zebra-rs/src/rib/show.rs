use ipnet::{Ipv4Net, Ipv6Net};
use prefix_trie::PrefixMap;
use serde::Serialize;
use serde_json::Value;

use crate::{
    config::{Args, Builder},
    rib::{
        Label, Nexthop, RibEntries,
        nexthop::{NexthopList, NexthopMember, NexthopProtect, NexthopUni},
        util::IpAddrExt,
    },
};

use super::{
    Group, Rib, entry::RibEntry, inst::ShowCallback, link::link_show, nexthop_show,
    types::RibSubType, types::RibType, vrf::Vrf, vrf::VrfRibTables,
};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

// Two-char tag column used in `show ip route` lines. When the route has
// a meaningful sub-type (OSPF inter-area, IS-IS L1/L2, …) we show that
// two-letter tag; otherwise we show the protocol letter padded with one
// space so the `*>` FIB-mark column lines up across both forms:
//   `D  *> 0.0.0.0/0 …`
//   `O IA *> 10.0.0.0/24 …`
fn route_tag(rtype: &RibType, rsubtype: &RibSubType) -> String {
    let sub = rsubtype.abbrev();
    if sub.is_empty() {
        format!("{} ", rtype.abbrev())
    } else {
        sub
    }
}

/// Format a route's age the way `show ip route` lines render it:
/// `HH:MM:SS` for sub-day, `Nd Nh Nm` for ≥ 24 hours. Matches the
/// quagga / FRR convention operators are used to.
fn format_uptime(d: Duration) -> String {
    let secs = d.as_secs();
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let minutes = (secs % 3_600) / 60;
    let seconds = secs % 60;
    if days > 0 {
        format!("{days}d{hours}h{minutes}m")
    } else {
        format!("{hours:02}:{minutes:02}:{seconds:02}")
    }
}

// Column widths for `show segment-routing srv6 sid`. Sized to fit the
// example output in the design doc (longest realistic SID, "End.X",
// "Interface 'enp0s7'", "isis(0)", a typical locator name, "explicit").
// IPv6 addresses can in principle stretch up to 39 chars; the format
// strings use `width$` so a wider value just shifts the next column
// rather than truncating.
const SID_COL: usize = 18;
const BEHAVIOR_COL: usize = 11;
const CONTEXT_COL: usize = 21;
const OWNER_COL: usize = 18;
const LOCATOR_COL: usize = 10;
const ALLOC_COL: usize = 16;

// "via" word prefix in show output. SRv6-encapsulated nexthops surface as
// "via seg6 <segments>" to match the iproute2 / FRR convention; plain
// nexthops keep the bare "via".
fn via_word(uni: &NexthopUni) -> &'static str {
    if uni.segs.is_empty() {
        "via"
    } else {
        "via seg6"
    }
}

// Render the address that follows the "via" word. SRv6 nexthops always
// surface their segment list inside square brackets (matching iproute2's
// `encap seg6 ... segs N [ ... ]` shape), even for a single segment, so the
// operator can tell at a glance which routes are policy-encapsulated.
// Non-SRv6 nexthops render the bare address.
fn via_addr(uni: &NexthopUni) -> String {
    if uni.segs.is_empty() {
        uni.display_addr().to_string()
    } else {
        let parts: Vec<String> = uni.segs.iter().map(|s| s.to_string()).collect();
        format!("[{}]", parts.join(", "))
    }
}

// A recursively-resolved nexthop: the RIB rewrote the gateway the
// source named (`addr_origin`: a static route's `via 10.0.0.8`, or the
// next hop of a BGP path that is not on a link) to an on-link egress
// that differs from it. A non-empty `segs` on such a nexthop is SRv6
// transport *inherited* from the covering route, which only a static
// route does (explicit `segments` routes never set `addr_origin`, so
// they keep the single-line seg6 rendering).
fn uni_is_recursive(uni: &NexthopUni) -> bool {
    uni.addr_origin.is_some_and(|origin| origin != uni.addr)
}

// Render a recursive nexthop as two lines, FRR-style: the configured
// gateway tagged `(recursive)`, then the resolved egress with its
// inherited transport (MPLS label stack or SRv6 segment list)
// underneath:
//
//   S  *> 172.168.1.0/24 [1/0] via 10.0.0.8 (recursive), 00:00:12
//                        via 192.168.10.2, s-n1, label 16800
//   B  *> 10.99.3.0/24 [200/0] via 192.168.3.3 (recursive), 00:00:12
//                      via 10.0.12.2, a1
//   S  *> 3001:db8::1/128 [1/0] via 2001:db8:200::1 (recursive), 00:00:12
//                         via seg6 [fcbb:bbbb:3:40::], z1-z2
fn write_uni_recursive(
    buf: &mut String,
    uni: &NexthopUni,
    ifname: &str,
    offset: usize,
    uptime: &str,
) {
    writeln!(buf, " via {} (recursive), {}", uni.display_addr(), uptime).unwrap();
    buf.push_str(&" ".repeat(offset));
    if uni.segs.is_empty() {
        write!(buf, " via {}, {}", uni.addr, ifname).unwrap();
        write_mpls_labels(buf, uni);
    } else {
        let parts: Vec<String> = uni.segs.iter().map(|s| s.to_string()).collect();
        write!(buf, " via seg6 [{}], {}", parts.join(", "), ifname).unwrap();
    }
    buf.push('\n');
}

// JSON-serializable structures for route display
#[derive(Serialize)]
pub struct RouteEntry {
    pub prefix: String,
    pub protocol: String,
    pub subtype: String,
    pub selected: bool,
    pub fib: bool,
    pub valid: bool,
    pub distance: u8,
    pub metric: u32,
    pub nexthops: Vec<NexthopJson>,
    pub interface_name: Option<String>,
    /// The forwarding plane acknowledged this route (the FPM offload
    /// ack) — the text renderer's `offloaded` tail. What SONiC's
    /// `route_check` reads to tell a programmed route from a pending one.
    pub offloaded: bool,
    /// Time since the entry was last installed or changed, as the text
    /// renderer prints it.
    pub uptime: String,
    /// The VRF the route is in, in the `show ip|ipv6 route vrf` views;
    /// without it, the routes of every VRF ran together in one list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
}

#[derive(Serialize)]
pub struct NexthopJson {
    pub address: Option<String>,
    pub interface: String,
    pub weight: Option<u8>,
    pub metric: Option<u32>,
    pub mpls_labels: Vec<Value>,
    /// True when this nexthop is a repair path: the `backup` member
    /// of a `Nexthop::Protect`, or anything beyond the first member
    /// (the primary at the lowest metric) in a `Nexthop::List`.
    /// Omitted from JSON when false so non-FRR routes keep their
    /// pre-flag schema.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub backup: bool,
}

#[derive(Serialize)]
pub struct RouteTable {
    pub routes: Vec<RouteEntry>,
}

/// The interface a `Nexthop::Link` route goes out of. Connected and
/// kernel routes keep it in the entry (`RibEntry::ifindex`), with the
/// nexthop's own left 0; the JSON and detail views used to name that 0,
/// as `unknown`.
fn link_ifindex(e: &RibEntry, ifindex: u32) -> u32 {
    if ifindex != 0 { ifindex } else { e.ifindex }
}

// Helper function to convert RibEntry to JSON format
fn rib_entry_to_json(rib: &Rib, prefix: &Ipv4Net, e: &RibEntry) -> RouteEntry {
    let protocol = format!("{:?}", e.rtype).to_lowercase();
    let subtype = e.rsubtype.name();

    let nexthops = match &e.nexthop {
        Nexthop::Link(ifindex) => {
            vec![NexthopJson {
                address: None,
                interface: rib.link_name(link_ifindex(e, *ifindex)),
                weight: None,
                metric: None,
                mpls_labels: vec![],
                backup: false,
            }]
        }
        Nexthop::Blackhole(bh) => {
            vec![NexthopJson {
                address: None,
                interface: bh.kind.to_string(),
                weight: None,
                metric: Some(bh.metric),
                mpls_labels: vec![],
                backup: false,
            }]
        }
        Nexthop::Uni(uni) => {
            let grp = rib.nmap.get(uni.gid);
            // Prefer the group's view (post-resolution) but fall back
            // to the NexthopUni's own accessor when no group is around
            // — both honor origin over resolved.
            let ifindex: u32 = if let Some(Group::Uni(grp)) = grp {
                grp.ifindex().unwrap_or(0)
            } else {
                uni.ifindex().unwrap_or(0)
            };

            vec![NexthopJson {
                address: Some(uni.addr.to_string()),
                interface: rib.link_name(ifindex),
                weight: Some(uni.weight),
                metric: Some(uni.metric),
                mpls_labels: uni
                    .mpls
                    .iter()
                    .map(|label| match label {
                        Label::Implicit(l) => serde_json::json!({
                            "label": l,
                            "label_type": "implicit"
                        }),
                        Label::Explicit(l) => serde_json::json!({
                            "label": l
                        }),
                    })
                    .collect(),
                backup: false,
            }]
        }
        Nexthop::Multi(multi) => multi
            .nexthops
            .iter()
            .map(|uni| NexthopJson {
                address: Some(uni.addr.to_string()),
                interface: rib.link_name(uni.ifindex().unwrap_or(0)),
                weight: Some(uni.weight),
                metric: Some(uni.metric),
                mpls_labels: uni
                    .mpls
                    .iter()
                    .map(|label| match label {
                        Label::Implicit(l) => serde_json::json!({
                            "label": l,
                            "label_type": "implicit"
                        }),
                        Label::Explicit(l) => serde_json::json!({
                            "label": l
                        }),
                    })
                    .collect(),
                backup: false,
            })
            .collect(),
        Nexthop::List(pro) => pro
            .nexthops
            .iter()
            .enumerate()
            .flat_map(|(idx, member)| {
                let is_backup = idx > 0;
                member
                    .iter_unis()
                    .map(move |uni| nexthop_uni_to_json(rib, uni, is_backup))
            })
            .collect(),
        Nexthop::Protect(pro) => pro
            .roles()
            .into_iter()
            .flat_map(|(member, is_backup)| {
                member
                    .iter_unis()
                    .map(move |uni| nexthop_uni_to_json(rib, uni, is_backup))
            })
            .collect(),
    };

    let interface_name = if e.is_connected() {
        Some(rib.link_name(e.ifindex))
    } else {
        None
    };

    RouteEntry {
        prefix: prefix.to_string(),
        protocol,
        subtype,
        selected: e.selected,
        fib: e.fib,
        valid: e.valid,
        distance: e.distance,
        metric: e.metric,
        nexthops,
        interface_name,
        offloaded: e.offloaded,
        uptime: format_uptime(e.time.elapsed()),
        vrf: None,
    }
}

/// One `NexthopUni` leaf as JSON, with its protection role. Shared by
/// the `Nexthop::List` and `Nexthop::Protect` arms of the IPv4 / IPv6
/// JSON converters.
fn nexthop_uni_to_json(rib: &Rib, uni: &NexthopUni, is_backup: bool) -> NexthopJson {
    NexthopJson {
        address: Some(uni.addr.to_string()),
        interface: rib.link_name(uni.ifindex().unwrap_or(0)),
        weight: Some(uni.weight),
        metric: Some(uni.metric),
        mpls_labels: uni
            .mpls
            .iter()
            .map(|label| match label {
                Label::Implicit(l) => serde_json::json!({
                    "label": l,
                    "label_type": "implicit"
                }),
                Label::Explicit(l) => serde_json::json!({
                    "label": l
                }),
            })
            .collect(),
        backup: is_backup,
    }
}

// Helper function to convert IPv6 RibEntry to JSON format
fn rib_entry_to_json_v6(rib: &Rib, prefix: &Ipv6Net, e: &RibEntry) -> RouteEntry {
    let protocol = format!("{:?}", e.rtype).to_lowercase();
    let subtype = e.rsubtype.name();

    let nexthops = match &e.nexthop {
        Nexthop::Link(ifindex) => {
            vec![NexthopJson {
                address: None,
                interface: rib.link_name(link_ifindex(e, *ifindex)),
                weight: None,
                metric: None,
                mpls_labels: vec![],
                backup: false,
            }]
        }
        Nexthop::Blackhole(bh) => {
            vec![NexthopJson {
                address: None,
                interface: bh.kind.to_string(),
                weight: None,
                metric: Some(bh.metric),
                mpls_labels: vec![],
                backup: false,
            }]
        }
        Nexthop::Uni(uni) => {
            let grp = rib.nmap.get(uni.gid);
            // Prefer the group's view (post-resolution) but fall back
            // to the NexthopUni's own accessor when no group is around
            // — both honor origin over resolved.
            let ifindex: u32 = if let Some(Group::Uni(grp)) = grp {
                grp.ifindex().unwrap_or(0)
            } else {
                uni.ifindex().unwrap_or(0)
            };

            vec![NexthopJson {
                address: Some(uni.addr.to_string()),
                interface: rib.link_name(ifindex),
                weight: Some(uni.weight),
                metric: Some(uni.metric),
                mpls_labels: uni
                    .mpls
                    .iter()
                    .map(|label| match label {
                        Label::Implicit(l) => serde_json::json!({
                            "label": l,
                            "label_type": "implicit"
                        }),
                        Label::Explicit(l) => serde_json::json!({
                            "label": l
                        }),
                    })
                    .collect(),
                backup: false,
            }]
        }
        Nexthop::Multi(multi) => multi
            .nexthops
            .iter()
            .map(|uni| NexthopJson {
                address: Some(uni.addr.to_string()),
                interface: rib.link_name(uni.ifindex().unwrap_or(0)),
                weight: Some(uni.weight),
                metric: Some(uni.metric),
                mpls_labels: uni
                    .mpls
                    .iter()
                    .map(|label| match label {
                        Label::Implicit(l) => serde_json::json!({
                            "label": l,
                            "label_type": "implicit"
                        }),
                        Label::Explicit(l) => serde_json::json!({
                            "label": l
                        }),
                    })
                    .collect(),
                backup: false,
            })
            .collect(),
        Nexthop::List(pro) => pro
            .nexthops
            .iter()
            .enumerate()
            .flat_map(|(idx, member)| {
                let is_backup = idx > 0;
                member
                    .iter_unis()
                    .map(move |uni| nexthop_uni_to_json(rib, uni, is_backup))
            })
            .collect(),
        Nexthop::Protect(pro) => pro
            .roles()
            .into_iter()
            .flat_map(|(member, is_backup)| {
                member
                    .iter_unis()
                    .map(move |uni| nexthop_uni_to_json(rib, uni, is_backup))
            })
            .collect(),
    };

    let interface_name = if e.is_connected() {
        Some(rib.link_name(e.ifindex))
    } else {
        None
    };

    RouteEntry {
        prefix: prefix.to_string(),
        protocol,
        subtype,
        selected: e.selected,
        fib: e.fib,
        valid: e.valid,
        distance: e.distance,
        metric: e.metric,
        nexthops,
        interface_name,
        offloaded: e.offloaded,
        uptime: format_uptime(e.time.elapsed()),
        vrf: None,
    }
}

static SHOW_HEADER: &str = r#"Codes: K - kernel, D - DHCP route, A - RA route, C - connected, S - static
       O - OSPF, IA - OSPF inter area, N1/N2 - OSPF NSSA external type 1/2
       E1/E2 - OSPF external type 1/2
       L1/L2 - IS-IS level-1/2, B - BGP
       > - selected route, * - FIB route, ? - backup route

"#;

pub fn rib_entry_show(
    rib: &Rib,
    prefix: &Ipv4Net,
    e: &RibEntry,
    _json: bool,
) -> anyhow::Result<String> {
    let mut buf = String::new();

    // All type route. Capture the FIB-marker and `[distance/metric]`
    // bracket columns so the `Nexthop::List` arm can align each repair
    // path's own bracket (and `>>` marker) underneath the first line.
    write!(buf, "{} ", route_tag(&e.rtype, &e.rsubtype))?;
    let marker_col = buf.len();
    write!(buf, "{} {}", route_markers(e), prefix)?;
    let bracket_col = buf.len() + 1;

    // `Nexthop::List` / `Nexthop::Protect` print a per-path bracket in
    // their own arm (each repair path can carry a different metric),
    // so skip the shared route-level bracket for them.
    if !e.is_connected() && !matches!(e.nexthop, Nexthop::List(_) | Nexthop::Protect(_)) {
        write!(buf, " [{}/{}]", e.distance, e.metric).unwrap();
    }

    let offset = buf.len();
    let uptime = format_uptime(e.time.elapsed());
    // The forwarding plane's acknowledgement (the FPM offload ack that
    // sets RibEntry.offloaded) rides the line's tail — without this the
    // flag was recorded and never visible anywhere.
    let uptime = if e.offloaded {
        format!("{uptime}, offloaded")
    } else {
        uptime
    };

    if e.is_connected() {
        writeln!(
            buf,
            " is directly connected, {}, {}",
            rib.link_name(e.ifindex),
            uptime,
        )
        .unwrap();
    } else {
        match &e.nexthop {
            Nexthop::Link(ifindex) => {
                let iface = rib.link_name(link_ifindex(e, *ifindex));
                let _ = writeln!(buf, " via {}, {}", iface, uptime);
            }
            Nexthop::Blackhole(bh) => {
                let _ = writeln!(buf, " is a discard ({}), {}", bh.kind, uptime);
            }
            Nexthop::Uni(uni) => {
                let grp = rib.nmap.get(uni.gid);

                let ifindex: u32 = if let Some(Group::Uni(grp)) = grp {
                    grp.ifindex().unwrap_or(0)
                } else {
                    uni.ifindex().unwrap_or(0)
                };
                if uni_is_recursive(uni) {
                    write_uni_recursive(&mut buf, uni, &rib.link_name(ifindex), offset, &uptime);
                } else {
                    write!(
                        buf,
                        " {} {}, {}",
                        via_word(uni),
                        via_addr(uni),
                        rib.link_name(ifindex)
                    )
                    .unwrap();
                    write_mpls_labels(&mut buf, uni);
                    // Single nexthop — `weight` is an ECMP-only column,
                    // so we omit it here. Multi prints it per leg below.
                    writeln!(buf, ", {}", uptime).unwrap();
                }
            }
            Nexthop::Multi(multi) => {
                for (i, uni) in multi.nexthops.iter().enumerate() {
                    if i != 0 {
                        buf.push_str(&" ".repeat(offset));
                    }
                    write!(
                        buf,
                        " {} {}, {}",
                        via_word(uni),
                        via_addr(uni),
                        rib.link_name(uni.ifindex().unwrap_or(0)),
                    )
                    .unwrap();
                    write_mpls_labels(&mut buf, uni);
                    // ECMP — weight per leg, then the route's age.
                    writeln!(buf, ", weight {}, {}", uni.weight, uptime).unwrap();
                }
            }
            Nexthop::List(pro) => {
                write_nexthop_list(&mut buf, rib, e, pro, marker_col, bracket_col, &uptime);
            }
            Nexthop::Protect(pro) => {
                write_nexthop_protect(&mut buf, rib, e, pro, marker_col, bracket_col, &uptime);
            }
        }
    }
    Ok(buf)
}

/// The `seg6local` text of a local SID route. A SID of the registry
/// prints with the flavors its locator gave it, `End (USD)`, which is what
/// it is advertised as. The kernel refuses the flavors it does not
/// perform and is then given the SID without them, so the line also names
/// the ones it left out: `End (USD) [USD not in kernel]`. A static SID has
/// no registry row and no flavors.
fn seg6local_text(rib: &Rib, prefix: &Ipv6Net, action: super::SidBehavior) -> String {
    let Some(sid) = rib
        .sids
        .get(&prefix.addr())
        .filter(|sid| sid.behavior == action)
    else {
        return action.to_string();
    };
    let left_out = rib.fib_handle.sid_flavors_left_out(&sid.addr);
    seg6local_flavored(action, sid.flavors, left_out)
}

/// `seg6local_text` once the SID's flavors and the ones the kernel left
/// out are known.
fn seg6local_flavored(action: super::SidBehavior, flavors: u8, left_out: u8) -> String {
    let mut text = format!("{}{}", action, super::flavor_suffix(flavors));
    let missing = super::flavor_names(flavors & left_out);
    if !missing.is_empty() {
        text.push_str(&format!(
            " [{} not in kernel]",
            missing.join(", ").to_uppercase()
        ));
    }
    text
}

// IPv6 route entry display function
pub fn rib_entry_show_v6(
    rib: &Rib,
    prefix: &Ipv6Net,
    e: &RibEntry,
    _json: bool,
) -> anyhow::Result<String> {
    let mut buf = String::new();

    // All type route. Capture the FIB-marker and `[distance/metric]`
    // bracket columns so the `Nexthop::List` arm can align each repair
    // path's own bracket (and `>>` marker) underneath the first line.
    write!(buf, "{} ", route_tag(&e.rtype, &e.rsubtype))?;
    let marker_col = buf.len();
    write!(buf, "{} {}", route_markers(e), prefix)?;
    let bracket_col = buf.len() + 1;

    // `Nexthop::List` / `Nexthop::Protect` print a per-path bracket in
    // their own arm (each repair path can carry a different metric),
    // so skip the shared route-level bracket for them.
    if !e.is_connected() && !matches!(e.nexthop, Nexthop::List(_) | Nexthop::Protect(_)) {
        write!(buf, " [{}/{}]", e.distance, e.metric).unwrap();
    }

    let offset = buf.len();
    let uptime = format_uptime(e.time.elapsed());
    // The forwarding plane's acknowledgement (the FPM offload ack that
    // sets RibEntry.offloaded) rides the line's tail — without this the
    // flag was recorded and never visible anywhere.
    let uptime = if e.offloaded {
        format!("{uptime}, offloaded")
    } else {
        uptime
    };

    if e.is_connected() {
        writeln!(
            buf,
            " is directly connected, {}, {}",
            rib.link_name(e.ifindex),
            uptime,
        )
        .unwrap();
    } else {
        match &e.nexthop {
            Nexthop::Link(ifindex) => {
                let iface = rib.link_name(link_ifindex(e, *ifindex));
                let _ = writeln!(buf, " via {}, {}", iface, uptime);
            }
            Nexthop::Blackhole(bh) => {
                let _ = writeln!(buf, " is a discard ({}), {}", bh.kind, uptime);
            }
            Nexthop::Uni(uni) => {
                let grp = rib.nmap.get(uni.gid);

                let ifindex: u32 = if let Some(Group::Uni(grp)) = grp {
                    grp.ifindex().unwrap_or(0)
                } else {
                    uni.ifindex().unwrap_or(0)
                };

                if let Some(action) = uni.seg6local_action {
                    // SRv6 SID install. End / uN have no via address —
                    // they're "directly connected" to the dummy device
                    // that hosts the seg6local action. End.X / uA also
                    // print as "directly connected" but trail with the
                    // adjacency's link-local address as `nh6 ...` and
                    // repeat the egress link, matching FRR.
                    let iface = rib.link_name(ifindex);
                    write!(
                        buf,
                        " is directly connected, {}, seg6local {}",
                        iface,
                        seg6local_text(rib, prefix, action)
                    )
                    .unwrap();
                    if let IpAddr::V6(nh6) = uni.addr
                        && !nh6.is_unspecified()
                    {
                        write!(buf, " nh6 {}, {}", nh6, iface).unwrap();
                    }
                    writeln!(buf, ", {}", uptime).unwrap();
                } else if uni_is_recursive(uni) {
                    write_uni_recursive(&mut buf, uni, &rib.link_name(ifindex), offset, &uptime);
                } else {
                    write!(
                        buf,
                        " {} {}, {}",
                        via_word(uni),
                        via_addr(uni),
                        rib.link_name(ifindex)
                    )
                    .unwrap();
                    write_mpls_labels(&mut buf, uni);
                    // Single nexthop — no `weight` column. ECMP prints it
                    // per leg below.
                    writeln!(buf, ", {}", uptime).unwrap();
                }
            }
            Nexthop::Multi(multi) => {
                for (i, uni) in multi.nexthops.iter().enumerate() {
                    if i != 0 {
                        buf.push_str(&" ".repeat(offset));
                    }
                    write!(
                        buf,
                        " {} {}, {}",
                        via_word(uni),
                        via_addr(uni),
                        rib.link_name(uni.ifindex().unwrap_or(0)),
                    )
                    .unwrap();
                    write_mpls_labels(&mut buf, uni);
                    writeln!(buf, ", weight {}, {}", uni.weight, uptime).unwrap();
                }
            }
            Nexthop::List(pro) => {
                write_nexthop_list(&mut buf, rib, e, pro, marker_col, bracket_col, &uptime);
            }
            Nexthop::Protect(pro) => {
                write_nexthop_protect(&mut buf, rib, e, pro, marker_col, bracket_col, &uptime);
            }
        }
    }
    Ok(buf)
}

/// The FIB and selection markers a route's first line opens with. A
/// floating route (`Nexthop::List`) is in the kernel member by member,
/// only the members that resolve, and the first line names the first
/// member: its `*` says that member is installed, not the entry.
fn route_markers(e: &RibEntry) -> String {
    match &e.nexthop {
        Nexthop::List(list) => {
            let fib = list.nexthops.first().is_some_and(|m| member_in_fib(e, m));
            let fib = if fib { '*' } else { ' ' };
            let selected = if e.selected { '>' } else { ' ' };
            format!("{fib}{selected}")
        }
        _ => e.selected(),
    }
}

/// Whether a floating route's member has its route in the kernel.
fn member_in_fib(e: &RibEntry, member: &NexthopMember) -> bool {
    e.fib && member.is_valid()
}

/// Render the `Nexthop::List` arm shared by the IPv4 and IPv6 one-line
/// route views: every member past the first is a backup.
fn write_nexthop_list(
    buf: &mut String,
    rib: &Rib,
    e: &RibEntry,
    pro: &NexthopList,
    marker_col: usize,
    bracket_col: usize,
    uptime: &str,
) {
    let members: Vec<ProtectedPath> = pro
        .nexthops
        .iter()
        .enumerate()
        .map(|(idx, m)| (m, idx > 0, member_in_fib(e, m)))
        .collect();
    write_protected_paths(buf, rib, e, &members, marker_col, bracket_col, uptime);
}

/// One member of a primary-plus-repair path set, for
/// [`write_protected_paths`]: the member, whether it is a backup, and
/// whether its route is in the FIB.
type ProtectedPath<'a> = (&'a NexthopMember, bool, bool);

/// `Nexthop::Protect` sibling: the roles come off the struct's fields
/// instead of the sort position.
fn write_nexthop_protect(
    buf: &mut String,
    rib: &Rib,
    e: &RibEntry,
    pro: &NexthopProtect,
    marker_col: usize,
    bracket_col: usize,
    uptime: &str,
) {
    // Primary and repair go into the kernel together, or not at all.
    let members = pro.roles().map(|(m, is_backup)| (m, is_backup, e.fib));
    write_protected_paths(buf, rib, e, &members, marker_col, bracket_col, uptime);
}

/// Render a primary-plus-repair path set in the one-line route views.
/// Each path prints on its own line carrying its own
/// `[distance/metric]` bracket — the metric is per-nexthop, so a TI-LFA
/// repair path can advertise a higher cost than the primary. Backup
/// paths drop the FIB `*>` marker for a `?` repair marker in the same
/// column, e.g.:
///   L2 *> 10.0.0.0/24 [0/100] via 10.211.55.1, enp0s5, 00:04:15
///      *?             [0/1002] via 10.211.55.1, enp0s5, 00:04:15
fn write_protected_paths(
    buf: &mut String,
    rib: &Rib,
    e: &RibEntry,
    members: &[ProtectedPath],
    marker_col: usize,
    bracket_col: usize,
    uptime: &str,
) {
    let mut row = 0;
    for (member, is_backup, in_fib) in members {
        // Backups keep their FIB state in the marker column and add a
        // `?` to flag the repair path: `*? ` (FIB) or ` ? ` (not).
        let backup_marker = if *in_fib { "*? " } else { " ? " };
        for uni in member.iter_unis() {
            if row == 0 {
                // First path shares the line already carrying the tag,
                // FIB marker and prefix; just append its bracket.
                write!(buf, " [{}/{}]", e.distance, uni.metric).unwrap();
            } else {
                // Continuation path: rebuild the marker and bracket
                // columns so each line shows its own [distance/metric]
                // aligned under the first, with backups marked by `?`.
                let marker = if *is_backup { backup_marker } else { "" };
                buf.push_str(&list_continuation_prefix(
                    marker_col,
                    bracket_col,
                    marker,
                    e.distance,
                    uni.metric,
                ));
            }
            row += 1;
            write!(
                buf,
                " {} {}, {}",
                via_word(uni),
                via_addr(uni),
                rib.link_name(uni.ifindex().unwrap_or(0)),
            )
            .unwrap();
            write_mpls_labels(buf, uni);
            writeln!(buf, ", {}", uptime).unwrap();
        }
    }
}

/// Leading whitespace + repair marker + `[distance/metric]` bracket for a
/// `Nexthop::List` continuation line. `marker` is placed in the FIB-marker
/// column (`*? ` for backups, empty for extra primary ECMP legs) and the
/// bracket is padded to align under the first line's. Kept `Rib`-free so the
/// column math stays unit-testable.
fn list_continuation_prefix(
    marker_col: usize,
    bracket_col: usize,
    marker: &str,
    distance: u8,
    metric: u32,
) -> String {
    let mut s = " ".repeat(marker_col);
    s.push_str(marker);
    s.push_str(&" ".repeat(bracket_col.saturating_sub(marker_col + marker.len())));
    write!(s, "[{}/{}]", distance, metric).unwrap();
    s
}

/// Append the `, label …` suffix describing a nexthop's MPLS label
/// stack to a one-line text route entry. Implicit (implicit-null)
/// labels render parenthesized, explicit labels bare; no-op when the
/// stack is empty. Shared by the IPv4 and IPv6 one-line renderers
/// across their Uni / Multi / List nexthop arms.
fn write_mpls_labels(buf: &mut String, uni: &NexthopUni) {
    if uni.mpls.is_empty() {
        return;
    }
    write!(buf, ", label").unwrap();
    for mpls in uni.mpls.iter() {
        match mpls {
            Label::Implicit(label) => write!(buf, " ({})", label).unwrap(),
            Label::Explicit(label) => write!(buf, " {}", label).unwrap(),
        }
    }
}

/// Render an MPLS label stack in IOS-XR's `{ L1 L2 L3 }` notation.
/// The stack is written in push order (top of stack first), matching
/// the order our `Vec<Label>` already carries (see
/// `repair_segments_to_mpls_labels`). Implicit-null renders as the
/// label number in parentheses; otherwise it's a bare number.
fn fmt_label_stack(labels: &[Label]) -> String {
    let parts: Vec<String> = labels
        .iter()
        .map(|l| match l {
            Label::Implicit(n) => format!("({n})"),
            Label::Explicit(n) => n.to_string(),
        })
        .collect();
    format!("{{ {} }}", parts.join(" "))
}

/// Render an SRv6 segment list in `{ addr, addr }` notation. Always
/// braced for parity with the MPLS form even when there's only one
/// segment.
fn fmt_srv6_segs(segs: &[std::net::Ipv6Addr]) -> String {
    let parts: Vec<String> = segs.iter().map(|a| a.to_string()).collect();
    format!("{{ {} }}", parts.join(", "))
}

/// Protection role for a `Nexthop::List` member at position `idx`.
/// Index 0 is the primary (lowest metric); anything beyond is a
/// TI-LFA-style repair stamped by `make_rib_entry` via the metric-
/// offset convention. Plain `Nexthop::Uni` / `Multi` callers always
/// pass index 0.
fn fmt_protection_role(idx: usize) -> &'static str {
    protection_role(idx > 0)
}

/// Protection role from an explicit backup flag — the `Nexthop::
/// Protect` form, where the role is a field rather than a position.
fn protection_role(is_backup: bool) -> &'static str {
    if is_backup {
        "Backup (TI-LFA)"
    } else {
        "Protected"
    }
}

/// Long-form protocol name for the `Known via "..."` line. IOS-XR
/// uses lowercase tokens here (`"isis 111"` etc.); we drop the
/// instance suffix since zebra-rs doesn't model multiple instances
/// per protocol today.
fn protocol_long_name(t: super::types::RibType) -> &'static str {
    use super::types::RibType;
    match t {
        RibType::Kernel => "kernel",
        RibType::Connected => "connected",
        RibType::Static => "static",
        RibType::Ospf => "ospf",
        RibType::Isis => "isis",
        RibType::Bgp => "bgp",
        RibType::Dhcp => "dhcp",
        RibType::DhcpClient => "dhcp client",
        RibType::Ra => "ra",
        RibType::Other(_) => "unknown",
    }
}

/// Long-form subtype tag for the `type ...` suffix on the
/// `Known via` line. Returns `None` for the default subtype (no
/// suffix); otherwise an IOS-XR-style descriptor.
fn subtype_long_name(s: &super::types::RibSubType) -> Option<&'static str> {
    use super::types::RibSubType;
    match s {
        RibSubType::Default => None,
        RibSubType::OspfIa => Some("inter-area"),
        RibSubType::OspfNssa1 => Some("NSSA external type 1"),
        RibSubType::OspfNssa2 => Some("NSSA external type 2"),
        RibSubType::OspfExternal1 => Some("external type 1"),
        RibSubType::OspfExternal2 => Some("external type 2"),
        RibSubType::IsisLevel1 => Some("level-1"),
        RibSubType::IsisLevel2 => Some("level-2"),
        RibSubType::IsisIntraArea => Some("intra-area"),
        RibSubType::KernelBgp | RibSubType::Other(_) => None,
    }
}

/// True when any nexthop in `e` carries an MPLS label stack — used
/// to add the `labeled SR` tag to the `Known via` line.
fn entry_has_mpls(e: &RibEntry) -> bool {
    fn uni_has(u: &NexthopUni) -> bool {
        !u.mpls.is_empty()
    }
    match &e.nexthop {
        Nexthop::Uni(u) => uni_has(u),
        Nexthop::Multi(m) => m.nexthops.iter().any(uni_has),
        Nexthop::List(l) => l.nexthops.iter().any(|m| match m {
            NexthopMember::Uni(u) => uni_has(u),
            NexthopMember::Multi(mm) => mm.nexthops.iter().any(uni_has),
        }),
        Nexthop::Protect(p) => p.iter_unis().any(uni_has),
        Nexthop::Link(_) | Nexthop::Blackhole(_) => false,
    }
}

/// True when any nexthop in `e` carries an SRv6 segment list — used
/// to add the `SRv6` tag to the `Known via` line in the v6 view.
fn entry_has_srv6(e: &RibEntry) -> bool {
    fn uni_has(u: &NexthopUni) -> bool {
        !u.segs.is_empty()
    }
    match &e.nexthop {
        Nexthop::Uni(u) => uni_has(u),
        Nexthop::Multi(m) => m.nexthops.iter().any(uni_has),
        Nexthop::List(l) => l.nexthops.iter().any(|m| match m {
            NexthopMember::Uni(u) => uni_has(u),
            NexthopMember::Multi(mm) => mm.nexthops.iter().any(uni_has),
        }),
        Nexthop::Protect(p) => p.iter_unis().any(uni_has),
        Nexthop::Link(_) | Nexthop::Blackhole(_) => false,
    }
}

/// Emit one `Routing Descriptor Block` for an IPv4 nexthop. The
/// `role` field gates the `Repair Node(s)` line — backups print the
/// first MPLS label (the NodeSID of the post-conv P-node); symbolic
/// resolution to hostname/sys-id is the IS-IS-view's job (PR C).
fn write_descriptor_block_v4(buf: &mut String, rib: &Rib, uni: &NexthopUni, role: &str) {
    let iface = rib.link_name(uni.ifindex().unwrap_or(0));
    // Plain paths have no protection role; only a protected primary and
    // its backup are tagged.
    if role.is_empty() {
        let _ = writeln!(buf, "    {}, via {}", uni.addr, iface);
    } else {
        let _ = writeln!(buf, "    {}, via {}, {}", uni.addr, iface, role);
    }
    let _ = writeln!(
        buf,
        "      Route metric is {}, weight {}",
        uni.metric, uni.weight
    );
    if !uni.mpls.is_empty() {
        let _ = writeln!(buf, "      Labels imposed {}", fmt_label_stack(&uni.mpls));
        if role.starts_with("Backup")
            && let Some(first) = uni.mpls.first()
        {
            let label_n = match first {
                Label::Implicit(n) | Label::Explicit(n) => n,
            };
            let _ = writeln!(buf, "      Repair Node(s): label {label_n}");
        }
    }
}

/// IPv6 sibling: same shape, but with SRv6 segment list + encap mode
/// when present. MPLS labels can still appear on a v6 nexthop (e.g.
/// 6PE) so we render them too.
fn write_descriptor_block_v6(buf: &mut String, rib: &Rib, uni: &NexthopUni, role: &str) {
    let iface = rib.link_name(uni.ifindex().unwrap_or(0));
    // Plain paths have no protection role; only a protected primary and
    // its backup are tagged.
    if role.is_empty() {
        let _ = writeln!(buf, "    {}, via {}", uni.addr, iface);
    } else {
        let _ = writeln!(buf, "    {}, via {}, {}", uni.addr, iface, role);
    }
    let _ = writeln!(
        buf,
        "      Route metric is {}, weight {}",
        uni.metric, uni.weight
    );
    if !uni.segs.is_empty() {
        let _ = writeln!(buf, "      SID list {}", fmt_srv6_segs(&uni.segs));
        if let Some(encap) = uni.encap_type {
            let _ = writeln!(buf, "      Encap: {:?}", encap);
        }
        if role.starts_with("Backup")
            && let Some(first) = uni.segs.first()
        {
            let _ = writeln!(buf, "      Repair Node(s): SID {first}");
        }
    }
    if !uni.mpls.is_empty() {
        let _ = writeln!(buf, "      Labels imposed {}", fmt_label_stack(&uni.mpls));
        if role.starts_with("Backup")
            && uni.segs.is_empty()
            && let Some(first) = uni.mpls.first()
        {
            let label_n = match first {
                Label::Implicit(n) | Label::Explicit(n) => n,
            };
            let _ = writeln!(buf, "      Repair Node(s): label {label_n}");
        }
    }
}

/// Walk a `Nexthop` and emit one descriptor block per leg. Handles
/// the `List` case so backups get the right role tag.
fn write_nexthop_blocks_v4(buf: &mut String, rib: &Rib, e: &RibEntry) {
    match &e.nexthop {
        Nexthop::Link(ifindex) => {
            let iface = rib.link_name(link_ifindex(e, *ifindex));
            let _ = writeln!(buf, "    directly attached via {}", iface);
        }
        Nexthop::Blackhole(bh) => {
            let _ = writeln!(buf, "    discard ({})", bh.kind);
        }
        Nexthop::Uni(uni) => write_descriptor_block_v4(buf, rib, uni, ""),
        Nexthop::Multi(multi) => {
            for uni in multi.nexthops.iter() {
                write_descriptor_block_v4(buf, rib, uni, "");
            }
        }
        Nexthop::List(list) => {
            for (idx, member) in list.nexthops.iter().enumerate() {
                let role = fmt_protection_role(idx);
                for u in member.iter_unis() {
                    write_descriptor_block_v4(buf, rib, u, role);
                }
            }
        }
        Nexthop::Protect(pro) => {
            for (member, is_backup) in pro.roles() {
                let role = protection_role(is_backup);
                for u in member.iter_unis() {
                    write_descriptor_block_v4(buf, rib, u, role);
                }
            }
        }
    }
}

fn write_nexthop_blocks_v6(buf: &mut String, rib: &Rib, e: &RibEntry) {
    match &e.nexthop {
        Nexthop::Link(ifindex) => {
            let iface = rib.link_name(link_ifindex(e, *ifindex));
            let _ = writeln!(buf, "    directly attached via {}", iface);
        }
        Nexthop::Blackhole(bh) => {
            let _ = writeln!(buf, "    discard ({})", bh.kind);
        }
        Nexthop::Uni(uni) => write_descriptor_block_v6(buf, rib, uni, ""),
        Nexthop::Multi(multi) => {
            for uni in multi.nexthops.iter() {
                write_descriptor_block_v6(buf, rib, uni, "");
            }
        }
        Nexthop::List(list) => {
            for (idx, member) in list.nexthops.iter().enumerate() {
                let role = fmt_protection_role(idx);
                for u in member.iter_unis() {
                    write_descriptor_block_v6(buf, rib, u, role);
                }
            }
        }
        Nexthop::Protect(pro) => {
            for (member, is_backup) in pro.roles() {
                let role = protection_role(is_backup);
                for u in member.iter_unis() {
                    write_descriptor_block_v6(buf, rib, u, role);
                }
            }
        }
    }
}

/// IOS-XR-style detail block for one IPv4 RIB entry.
///
/// ```text
/// Routing entry for 10.1.1.3/32
///   Known via "isis", distance 115, metric 30, labeled SR, type level-2
///   Last update 00:42:11 ago
///   Routing Descriptor Blocks
///     10.0.0.2, via enp0s7, Protected
///       Route metric is 30, weight 0
///       Labels imposed { 17003 }
///     10.0.0.21, via enp0s8, Backup (TI-LFA)
///       Route metric is 50, weight 0
///       Labels imposed { 17010 24001 17003 }
///       Repair Node(s): label 17010
/// ```
pub fn rib_entry_show_detail(rib: &Rib, prefix: &Ipv4Net, e: &RibEntry) -> String {
    let mut buf = String::new();
    let _ = writeln!(buf, "Routing entry for {prefix}");

    let labeled_tag = if entry_has_mpls(e) {
        ", labeled SR"
    } else {
        ""
    };
    let subtype_tag = subtype_long_name(&e.rsubtype)
        .map(|s| format!(", type {s}"))
        .unwrap_or_default();
    let _ = writeln!(
        buf,
        "  Known via \"{}\", distance {}, metric {}{}{}",
        protocol_long_name(e.rtype),
        e.distance,
        e.metric,
        labeled_tag,
        subtype_tag
    );
    let _ = writeln!(buf, "  Last update {} ago", format_uptime(e.time.elapsed()));
    if e.offloaded {
        let _ = writeln!(
            buf,
            "  Offloaded to the forwarding plane (FPM ack received)"
        );
    }

    if e.is_connected() {
        let _ = writeln!(buf, "  Directly connected via {}", rib.link_name(e.ifindex));
        return buf;
    }

    let _ = writeln!(buf, "  Routing Descriptor Blocks");
    write_nexthop_blocks_v4(&mut buf, rib, e);
    buf
}

/// IPv6 sibling of `rib_entry_show_detail`. Adds the `SRv6` tag on
/// the `Known via` line when any nexthop carries a segment list.
pub fn rib_entry_show_v6_detail(rib: &Rib, prefix: &Ipv6Net, e: &RibEntry) -> String {
    let mut buf = String::new();
    let _ = writeln!(buf, "Routing entry for {prefix}");

    let mut tags = String::new();
    if entry_has_srv6(e) {
        tags.push_str(", SRv6");
    }
    if entry_has_mpls(e) {
        tags.push_str(", labeled SR");
    }
    let subtype_tag = subtype_long_name(&e.rsubtype)
        .map(|s| format!(", type {s}"))
        .unwrap_or_default();
    let _ = writeln!(
        buf,
        "  Known via \"{}\", distance {}, metric {}{}{}",
        protocol_long_name(e.rtype),
        e.distance,
        e.metric,
        tags,
        subtype_tag
    );
    let _ = writeln!(buf, "  Last update {} ago", format_uptime(e.time.elapsed()));
    if e.offloaded {
        let _ = writeln!(
            buf,
            "  Offloaded to the forwarding plane (FPM ack received)"
        );
    }

    if e.is_connected() {
        let _ = writeln!(buf, "  Directly connected via {}", rib.link_name(e.ifindex));
        return buf;
    }

    let _ = writeln!(buf, "  Routing Descriptor Blocks");
    write_nexthop_blocks_v6(&mut buf, rib, e);
    buf
}

pub fn rib_show(rib: &Rib, _args: Args, json: bool) -> String {
    if json {
        let mut routes = Vec::new();

        for (prefix, entries) in rib.table.iter() {
            for entry in entries.iter() {
                routes.push(rib_entry_to_json(rib, &prefix, entry));
            }
        }

        let route_table = RouteTable { routes };
        serde_json::to_string_pretty(&route_table)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e))
    } else {
        let mut buf = String::new();
        buf.push_str(SHOW_HEADER);

        for (prefix, entries) in rib.table.iter() {
            for entry in entries.iter() {
                write!(
                    buf,
                    "{}",
                    rib_entry_show(rib, &prefix, entry, json).unwrap()
                )
                .unwrap();
            }
        }
        buf
    }
}

/// `show ip route detail` — IOS-XR-style routing-descriptor-block
/// view across the whole IPv4 RIB. JSON path is unchanged from the
/// one-line view (`backup` flag on `NexthopJson` already conveys
/// primary/backup); text path emits one block per entry.
pub fn rib_show_detail(rib: &Rib, args: Args, json: bool) -> String {
    if json {
        return rib_show(rib, args, json);
    }
    let mut buf = String::new();
    for (prefix, entries) in rib.table.iter() {
        for entry in entries.iter() {
            buf.push_str(&rib_entry_show_detail(rib, &prefix, entry));
        }
    }
    buf
}

/// `show ip route {A.B.C.D | A.B.C.D/M}` — an address shows the
/// longest match (the route that contains it); a prefix shows that
/// exact entry. One-line layout.
pub fn rib_show_prefix(rib: &Rib, mut args: Args, json: bool) -> String {
    rib_show_one(rib, args.string(), json)
}

/// Resolve the positional `show ip route` selector — a bare address
/// does a longest-match lookup, a prefix matches exactly — to the
/// entry it names in `table`. `Err` carries the already-formatted
/// response for malformed input or a lookup miss.
fn rib_lookup_one<'a>(
    table: &'a PrefixMap<Ipv4Net, RibEntries>,
    tok: &Option<String>,
    json: bool,
) -> Result<(Ipv4Net, &'a RibEntries), String> {
    let miss = |what: &dyn std::fmt::Display| {
        if json {
            "{\"routes\": []}\n".to_string()
        } else {
            format!("% No route for {what}\n")
        }
    };
    let Some(tok) = tok else {
        return Err("% Specify an IPv4 address or prefix\n".to_string());
    };
    if tok.contains('/') {
        let Ok(prefix) = tok.parse::<Ipv4Net>() else {
            return Err(format!("% Malformed IPv4 prefix: {tok}\n"));
        };
        match table.get(&prefix) {
            Some(entries) => Ok((prefix, entries)),
            None => Err(miss(&prefix)),
        }
    } else {
        let Ok(addr) = tok.parse::<Ipv4Addr>() else {
            return Err(format!("% Malformed IPv4 address: {tok}\n"));
        };
        match table.get_lpm(&addr.to_host_prefix()) {
            Some((prefix, entries)) => Ok((prefix, entries)),
            None => Err(miss(&addr)),
        }
    }
}

/// Render one resolved route: the JSON routes array, or the one-line
/// layout under the codes header.
fn rib_render_one(
    rib: &Rib,
    prefix: &Ipv4Net,
    entries: &RibEntries,
    json: bool,
    vrf: Option<&Vrf>,
) -> String {
    if json {
        let routes: Vec<RouteEntry> = entries
            .iter()
            .map(|e| RouteEntry {
                vrf: vrf.map(|v| v.name.clone()),
                ..rib_entry_to_json(rib, prefix, e)
            })
            .collect();
        return serde_json::to_string_pretty(&RouteTable { routes })
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e));
    }

    let mut buf = String::from(SHOW_HEADER);
    for entry in entries.iter() {
        let _ = write!(buf, "{}", rib_entry_show(rib, prefix, entry, json).unwrap());
    }
    buf
}

fn rib_show_one(rib: &Rib, tok: Option<String>, json: bool) -> String {
    match rib_lookup_one(&rib.table, &tok, json) {
        Ok((prefix, entries)) => rib_render_one(rib, &prefix, entries, json, None),
        Err(out) => out,
    }
}

/// Resolve the VRFs a `... route vrf [NAME]` command targets: a single
/// named VRF, or all configured VRFs when no name is given. Returns
/// `Err` with the already-formatted (json/text) response to emit
/// verbatim when the named VRF doesn't exist.
fn vrf_targets<'a>(
    rib: &'a Rib,
    name: &Option<String>,
    json: bool,
) -> Result<Vec<&'a Vrf>, String> {
    if let Some(n) = name
        && !rib.vrfs.contains_key(n)
    {
        return Err(if json {
            "{\"routes\": []}\n".to_string()
        } else {
            format!("% No such VRF: {n}\n")
        });
    }
    Ok(rib
        .vrfs
        .values()
        .filter(|v| match name {
            Some(n) => &v.name == n,
            None => true,
        })
        .collect())
}

/// IPv4 `show ip route vrf [NAME] [detail]` core. The entry formatters
/// resolve nexthops/interfaces against the global `rib`, so per-VRF
/// output matches the default table; only the source table differs
/// (`rib.vrf_tables[table_id].table` instead of `rib.table`).
fn rib_vrf_render(rib: &Rib, name: Option<String>, json: bool, detail: bool) -> String {
    let selected = match vrf_targets(rib, &name, json) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if json {
        let mut routes = Vec::new();
        for vrf in &selected {
            if let Some(tables) = rib.vrf_tables.get(&vrf.table_id) {
                for (prefix, entries) in tables.table.iter() {
                    for entry in entries.iter() {
                        routes.push(RouteEntry {
                            vrf: Some(vrf.name.clone()),
                            ..rib_entry_to_json(rib, &prefix, entry)
                        });
                    }
                }
            }
        }
        return serde_json::to_string_pretty(&RouteTable { routes })
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e));
    }
    if selected.is_empty() {
        return "% No VRFs configured\n".to_string();
    }
    let mut buf = String::new();
    for vrf in &selected {
        writeln!(buf, "VRF {} (table {}):", vrf.name, vrf.table_id).unwrap();
        let Some(tables) = rib.vrf_tables.get(&vrf.table_id) else {
            continue;
        };
        if detail {
            for (prefix, entries) in tables.table.iter() {
                for entry in entries.iter() {
                    buf.push_str(&rib_entry_show_detail(rib, &prefix, entry));
                }
            }
        } else {
            buf.push_str(SHOW_HEADER);
            for (prefix, entries) in tables.table.iter() {
                for entry in entries.iter() {
                    write!(
                        buf,
                        "{}",
                        rib_entry_show(rib, &prefix, entry, json).unwrap()
                    )
                    .unwrap();
                }
            }
        }
    }
    buf
}

/// IPv6 counterpart of [`rib_vrf_render`].
fn rib6_vrf_render(rib: &Rib, name: Option<String>, json: bool, detail: bool) -> String {
    let selected = match vrf_targets(rib, &name, json) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if json {
        let mut routes = Vec::new();
        for vrf in &selected {
            if let Some(tables) = rib.vrf_tables.get(&vrf.table_id) {
                for (prefix, entries) in tables.table_v6.iter() {
                    for entry in entries.iter() {
                        routes.push(RouteEntry {
                            vrf: Some(vrf.name.clone()),
                            ..rib_entry_to_json_v6(rib, &prefix, entry)
                        });
                    }
                }
            }
        }
        return serde_json::to_string_pretty(&RouteTable { routes })
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e));
    }
    if selected.is_empty() {
        return "% No VRFs configured\n".to_string();
    }
    let mut buf = String::new();
    for vrf in &selected {
        writeln!(buf, "VRF {} (table {}):", vrf.name, vrf.table_id).unwrap();
        let Some(tables) = rib.vrf_tables.get(&vrf.table_id) else {
            continue;
        };
        if detail {
            for (prefix, entries) in tables.table_v6.iter() {
                for entry in entries.iter() {
                    buf.push_str(&rib_entry_show_v6_detail(rib, &prefix, entry));
                }
            }
        } else {
            buf.push_str(SHOW_HEADER);
            for (prefix, entries) in tables.table_v6.iter() {
                for entry in entries.iter() {
                    write!(
                        buf,
                        "{}",
                        rib_entry_show_v6(rib, &prefix, entry, json).unwrap()
                    )
                    .unwrap();
                }
            }
        }
    }
    buf
}

/// Resolve the `vrf <name>` selector of a positional single-route
/// show to the VRF and its RIB tables. `Err` carries the formatted
/// response (`% No such VRF: …`); a VRF with no tables yet resolves to
/// an empty default so the route lookup renders its own miss.
fn vrf_route_target<'a>(
    rib: &'a Rib,
    name: &Option<String>,
    json: bool,
    empty: &'a VrfRibTables,
) -> Result<(&'a Vrf, &'a VrfRibTables), String> {
    if name.is_none() {
        return Err("% Specify a VRF name\n".to_string());
    }
    let selected = vrf_targets(rib, name, json)?;
    let Some(vrf) = selected.first() else {
        return Err("% No VRFs configured\n".to_string());
    };
    let tables = rib.vrf_tables.get(&vrf.table_id).unwrap_or(empty);
    Ok((vrf, tables))
}

/// `show ip route vrf NAME {A.B.C.D | A.B.C.D/M}` — the positional
/// single-route filter scoped to one VRF: address = longest match,
/// prefix = exact. One-line layout under the VRF banner.
pub fn rib_show_vrf_prefix(rib: &Rib, mut args: Args, json: bool) -> String {
    let name = args.string();
    let tok = args.string();
    let empty = VrfRibTables::new();
    let (vrf, tables) = match vrf_route_target(rib, &name, json, &empty) {
        Ok(found) => found,
        Err(out) => return out,
    };
    match rib_lookup_one(&tables.table, &tok, json) {
        Ok((prefix, entries)) => {
            let mut buf = String::new();
            if !json {
                let _ = writeln!(buf, "VRF {} (table {}):", vrf.name, vrf.table_id);
            }
            buf.push_str(&rib_render_one(rib, &prefix, entries, json, Some(vrf)));
            buf
        }
        Err(out) => out,
    }
}

/// V6 twin of [`rib_show_vrf_prefix`].
pub fn rib6_show_vrf_prefix(rib: &Rib, mut args: Args, json: bool) -> String {
    let name = args.string();
    let tok = args.string();
    let empty = VrfRibTables::new();
    let (vrf, tables) = match vrf_route_target(rib, &name, json, &empty) {
        Ok(found) => found,
        Err(out) => return out,
    };
    match rib6_lookup_one(&tables.table_v6, &tok, json) {
        Ok((prefix, entries)) => {
            let mut buf = String::new();
            if !json {
                let _ = writeln!(buf, "VRF {} (table {}):", vrf.name, vrf.table_id);
            }
            buf.push_str(&rib6_render_one(rib, &prefix, entries, json, Some(vrf)));
            buf
        }
        Err(out) => out,
    }
}

/// `show ip route vrf [NAME]` — one-line layout.
pub fn rib_show_vrf(rib: &Rib, mut args: Args, json: bool) -> String {
    rib_vrf_render(rib, args.string(), json, false)
}

/// `show ip route vrf [NAME] detail` — IOS-XR-style block layout.
pub fn rib_show_vrf_detail(rib: &Rib, mut args: Args, json: bool) -> String {
    rib_vrf_render(rib, args.string(), json, true)
}

/// `show ipv6 route vrf [NAME]` — one-line layout.
pub fn rib6_show_vrf(rib: &Rib, mut args: Args, json: bool) -> String {
    rib6_vrf_render(rib, args.string(), json, false)
}

/// `show ipv6 route vrf [NAME] detail` — IOS-XR-style block layout.
pub fn rib6_show_vrf_detail(rib: &Rib, mut args: Args, json: bool) -> String {
    rib6_vrf_render(rib, args.string(), json, true)
}

pub fn rib6_show(rib: &Rib, _args: Args, json: bool) -> String {
    if json {
        let mut routes = Vec::new();

        for (prefix, entries) in rib.table_v6.iter() {
            for entry in entries.iter() {
                routes.push(rib_entry_to_json_v6(rib, &prefix, entry));
            }
        }

        let route_table = RouteTable { routes };
        serde_json::to_string_pretty(&route_table)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e))
    } else {
        let mut buf = String::new();
        buf.push_str(SHOW_HEADER);

        for (prefix, entries) in rib.table_v6.iter() {
            for entry in entries.iter() {
                write!(
                    buf,
                    "{}",
                    rib_entry_show_v6(rib, &prefix, entry, json).unwrap()
                )
                .unwrap();
            }
        }
        buf
    }
}

/// `show ipv6 route detail` — IOS-XR-style block view across the
/// whole IPv6 RIB.
pub fn rib6_show_detail(rib: &Rib, args: Args, json: bool) -> String {
    if json {
        return rib6_show(rib, args, json);
    }
    let mut buf = String::new();
    for (prefix, entries) in rib.table_v6.iter() {
        for entry in entries.iter() {
            buf.push_str(&rib_entry_show_v6_detail(rib, &prefix, entry));
        }
    }
    buf
}

/// `show ipv6 route {X:X::X:X | X:X::X:X/M}` — the v6 twin of
/// [`rib_show_prefix`]: address does a longest-match lookup, prefix
/// matches exactly. One-line layout.
pub fn rib6_show_prefix(rib: &Rib, mut args: Args, json: bool) -> String {
    rib6_show_one(rib, args.string(), json)
}

/// V6 twin of [`rib_lookup_one`].
fn rib6_lookup_one<'a>(
    table: &'a PrefixMap<Ipv6Net, RibEntries>,
    tok: &Option<String>,
    json: bool,
) -> Result<(Ipv6Net, &'a RibEntries), String> {
    let miss = |what: &dyn std::fmt::Display| {
        if json {
            "{\"routes\": []}\n".to_string()
        } else {
            format!("% No route for {what}\n")
        }
    };
    let Some(tok) = tok else {
        return Err("% Specify an IPv6 address or prefix\n".to_string());
    };
    if tok.contains('/') {
        let Ok(prefix) = tok.parse::<Ipv6Net>() else {
            return Err(format!("% Malformed IPv6 prefix: {tok}\n"));
        };
        match table.get(&prefix) {
            Some(entries) => Ok((prefix, entries)),
            None => Err(miss(&prefix)),
        }
    } else {
        let Ok(addr) = tok.parse::<Ipv6Addr>() else {
            return Err(format!("% Malformed IPv6 address: {tok}\n"));
        };
        match table.get_lpm(&addr.to_host_prefix()) {
            Some((prefix, entries)) => Ok((prefix, entries)),
            None => Err(miss(&addr)),
        }
    }
}

/// V6 twin of [`rib_render_one`].
fn rib6_render_one(
    rib: &Rib,
    prefix: &Ipv6Net,
    entries: &RibEntries,
    json: bool,
    vrf: Option<&Vrf>,
) -> String {
    if json {
        let routes: Vec<RouteEntry> = entries
            .iter()
            .map(|e| RouteEntry {
                vrf: vrf.map(|v| v.name.clone()),
                ..rib_entry_to_json_v6(rib, prefix, e)
            })
            .collect();
        return serde_json::to_string_pretty(&RouteTable { routes })
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e));
    }

    let mut buf = String::from(SHOW_HEADER);
    for entry in entries.iter() {
        let _ = write!(
            buf,
            "{}",
            rib_entry_show_v6(rib, prefix, entry, json).unwrap()
        );
    }
    buf
}

fn rib6_show_one(rib: &Rib, tok: Option<String>, json: bool) -> String {
    match rib6_lookup_one(&rib.table_v6, &tok, json) {
        Ok((prefix, entries)) => rib6_render_one(rib, &prefix, entries, json, None),
        Err(out) => out,
    }
}

// JSON structures for MPLS ILM display
#[derive(Serialize)]
pub struct IlmJson {
    pub protocol: String,
    pub distance: u8,
    pub selected: bool,
    pub local_label: u32,
    pub outgoing_label: String,
    pub prefix_or_id: String,
    pub outgoing_interface: String,
    pub next_hop: String,
    /// An earlier run's leftover (`IlmEntry::stale`); absent otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stale: bool,
}

#[derive(Serialize)]
pub struct IlmTable {
    pub entries: Vec<IlmJson>,
}

pub fn ilm_show(rib: &Rib, _args: Args, json: bool) -> String {
    if json {
        let mut entries = Vec::new();

        for (label, ilms) in rib.ilm.iter() {
            for ilm in ilms.iter() {
                match &ilm.nexthop {
                    Nexthop::Uni(uni) => {
                        entries.push(ilm_to_json(rib, *label, ilm, uni));
                    }
                    Nexthop::Multi(multi) => {
                        for uni in multi.nexthops.iter() {
                            entries.push(ilm_to_json(rib, *label, ilm, uni));
                        }
                    }
                    // Pop-and-decap entries carry no forwarding nexthop, as
                    // in the text below. They used to be left out, so the
                    // JSON hid every VPN, Mirror Context and EVPN decap
                    // label.
                    _ => entries.extend(ilm_decap_to_json(rib, *label, ilm)),
                }
            }
        }

        let ilm_table = IlmTable { entries };
        serde_json::to_string_pretty(&ilm_table)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize ILM: {}\"}}", e))
    } else {
        let mut buf = String::new();

        // Add header
        writeln!(
            buf,
            "   P Dist Local  Outgoing    Prefix             Outgoing     Next Hop"
        )
        .unwrap();
        writeln!(
            buf,
            "          Label  Label       or ID              Interface"
        )
        .unwrap();
        writeln!(
            buf,
            "-- - ---- ------ ----------- ------------------ ------------ ---------------"
        )
        .unwrap();

        for (label, ilms) in rib.ilm.iter() {
            for ilm in ilms.iter() {
                match &ilm.nexthop {
                    Nexthop::Uni(uni) => {
                        write_ilm_entry(&mut buf, rib, *label, ilm, uni);
                    }
                    Nexthop::Multi(multi) => {
                        for uni in multi.nexthops.iter() {
                            write_ilm_entry(&mut buf, rib, *label, ilm, uni);
                        }
                    }
                    // Pop-and-decap entries (BGP VPN label, Mirror Context
                    // label) carry no forwarding nexthop — render from the
                    // ilm_type alone.
                    _ => write_ilm_decap_entry(&mut buf, rib, *label, ilm),
                }
            }
        }

        buf
    }
}

/// Render a pop-and-decap ILM entry — `DecapVrf` (BGP/MPLS-VPN) or
/// `ContextLabel` (Mirror Context) — which has no forwarding nexthop,
/// just a VRF the popped packet is routed into. Other no-nexthop types
/// are skipped.
fn write_ilm_decap_entry(buf: &mut String, rib: &Rib, label: u32, ilm: &super::inst::IlmEntry) {
    let (prefix_or_id, interface) = match &ilm.ilm_type {
        super::inst::IlmType::DecapVrf {
            table_id,
            vrf_ifindex,
        } => (
            format!("VPN Decap (tbl {:<3})", table_id),
            rib.link_name(*vrf_ifindex),
        ),
        super::inst::IlmType::ContextLabel {
            table_id,
            vrf_ifindex,
        } => (
            format!("Mirror Ctx (tbl {:<3})", table_id),
            rib.link_name(*vrf_ifindex),
        ),
        // EVPN-over-MPLS: the pop delivers into a bridge domain, not a VRF
        // device, so there is no egress interface to name.
        super::inst::IlmType::DecapBd { bd } => {
            (format!("EVPN Decap (bd {:<4})", bd), "-".to_string())
        }
        // An earlier run's leftover with no gateway (a pop to a device).
        _ if ilm.stale => ("Earlier run".to_string(), "-".to_string()),
        _ => return,
    };
    let marker = ilm_marker(ilm);
    // No forwarding next-hop column — the popped packet is routed in the VRF.
    writeln!(
        buf,
        "{:<2} {} {:<4} {:<6} {:<11} {:<18} {}",
        marker,
        ilm.rtype.abbrev(),
        ilm.distance,
        label,
        "Pop",
        prefix_or_id,
        interface,
    )
    .unwrap();
}

// Helper function to format an ILM entry
/// The status column of an ILM row: `*>` for the installed candidate, `S`
/// for an earlier run's leftover (installed, but by that run).
fn ilm_marker(ilm: &super::inst::IlmEntry) -> &'static str {
    if ilm.stale {
        "S"
    } else if ilm.selected {
        "*>"
    } else {
        ""
    }
}

fn write_ilm_entry(
    buf: &mut String,
    rib: &Rib,
    label: u32,
    ilm: &super::inst::IlmEntry,
    uni: &super::NexthopUni,
) {
    let marker = ilm_marker(ilm);
    let protocol = ilm.rtype.abbrev();
    let distance = format!("{:<4}", ilm.distance);
    let local_label = format!("{:<6}", label);

    // Determine outgoing label
    let outgoing_label = if uni.addr.is_unspecified() && uni.ifindex().is_none() {
        format!("{:<11}", "Aggregate")
    } else if uni.mpls_label.is_empty() {
        format!("{:<11}", "Pop")
    } else if uni.mpls_label.len() == 1 && uni.mpls_label[0] == label {
        format!("{:<11}", label)
    } else {
        format!("{:<11}", uni.mpls_label[0])
    };

    // Determine prefix or ID based on IlmType
    let prefix_or_id = match &ilm.ilm_type {
        super::inst::IlmType::Node(idx) => format!("SR Pfx (idx {:<3})", idx),
        super::inst::IlmType::Adjacency(idx) => format!("SR Adj (idx {:<3})", idx),
        super::inst::IlmType::DecapVrf {
            table_id,
            vrf_ifindex: _,
        } => format!("VPN Decap (tbl {:<3})", table_id),
        super::inst::IlmType::ContextLabel {
            table_id,
            vrf_ifindex: _,
        } => format!("Mirror Ctx (tbl {:<3})", table_id),
        super::inst::IlmType::Swap => "LU Swap".to_string(),
        super::inst::IlmType::DecapBd { bd } => format!("EVPN Decap (bd {:<4})", bd),
        // An earlier run's leftover: only its label and gateway are known.
        super::inst::IlmType::None if ilm.stale => "Earlier run".to_string(),
        // A static ILM (`router static mpls label ...`) is keyed by its
        // incoming label and has no prefix or SID identity to show.
        // (Guessing one from the RIB — any route sharing the gateway —
        // rendered arbitrary unrelated prefixes here.)
        super::inst::IlmType::None => "-".to_string(),
    };

    let interface = if uni.addr.is_unspecified() && uni.ifindex().is_none() {
        "default".to_string()
    } else {
        ilm_interface(rib, uni)
    };

    let next_hop = if uni.addr.is_unspecified() {
        String::new()
    } else {
        uni.addr.to_string()
    };

    writeln!(
        buf,
        "{:<2} {} {} {} {} {:<18} {:<12} {}",
        marker, protocol, distance, local_label, outgoing_label, prefix_or_id, interface, next_hop
    )
    .unwrap();
}

// Helper function to convert ILM entry to JSON
fn ilm_to_json(
    rib: &Rib,
    label: u32,
    ilm: &super::inst::IlmEntry,
    uni: &super::NexthopUni,
) -> IlmJson {
    let outgoing_label = if uni.addr.is_unspecified() && uni.ifindex().is_none() {
        "Aggregate".to_string()
    } else if uni.mpls_label.is_empty() {
        "Pop".to_string()
    } else if uni.mpls_label.len() == 1 && uni.mpls_label[0] == label {
        label.to_string()
    } else {
        uni.mpls_label[0].to_string()
    };

    let prefix_or_id = match &ilm.ilm_type {
        super::inst::IlmType::Node(idx) => format!("SR Pfx (idx {})", idx),
        super::inst::IlmType::Adjacency(idx) => format!("SR Adj (idx {})", idx),
        super::inst::IlmType::DecapVrf {
            table_id,
            vrf_ifindex: _,
        } => format!("VPN Decap (tbl {})", table_id),
        super::inst::IlmType::ContextLabel {
            table_id,
            vrf_ifindex: _,
        } => format!("Mirror Ctx (tbl {})", table_id),
        super::inst::IlmType::Swap => "LU Swap".to_string(),
        super::inst::IlmType::DecapBd { bd } => format!("EVPN Decap (bd {:<4})", bd),
        super::inst::IlmType::None if ilm.stale => "Earlier run".to_string(),
        // See `write_ilm_entry`: no prefix/SID identity to show.
        super::inst::IlmType::None => "-".to_string(),
    };

    let outgoing_interface = if uni.addr.is_unspecified() && uni.ifindex().is_none() {
        "default".to_string()
    } else {
        ilm_interface(rib, uni)
    };

    let next_hop = if uni.addr.is_unspecified() {
        String::new()
    } else {
        uni.addr.to_string()
    };

    IlmJson {
        protocol: protocol_long_name(ilm.rtype).to_string(),
        distance: ilm.distance,
        selected: ilm.selected,
        local_label: label,
        outgoing_label,
        prefix_or_id,
        outgoing_interface,
        next_hop,
        stale: ilm.stale,
    }
}

/// The JSON row of a pop-and-decap ILM entry, the twin of
/// [`write_ilm_decap_entry`]: `DecapVrf` (BGP/MPLS-VPN) and `ContextLabel`
/// (Mirror Context) pop into a VRF, `DecapBd` (EVPN over MPLS) into a
/// bridge domain, and an earlier run's leftover with no gateway pops to a
/// device. No next hop. `None` for any other entry without one.
fn ilm_decap_to_json(rib: &Rib, label: u32, ilm: &super::inst::IlmEntry) -> Option<IlmJson> {
    let (prefix_or_id, outgoing_interface) = match &ilm.ilm_type {
        super::inst::IlmType::DecapVrf {
            table_id,
            vrf_ifindex,
        } => (
            format!("VPN Decap (tbl {table_id})"),
            rib.link_name(*vrf_ifindex),
        ),
        super::inst::IlmType::ContextLabel {
            table_id,
            vrf_ifindex,
        } => (
            format!("Mirror Ctx (tbl {table_id})"),
            rib.link_name(*vrf_ifindex),
        ),
        super::inst::IlmType::DecapBd { bd } => (format!("EVPN Decap (bd {bd})"), "-".to_string()),
        _ if ilm.stale => ("Earlier run".to_string(), "-".to_string()),
        _ => return None,
    };
    Some(IlmJson {
        protocol: protocol_long_name(ilm.rtype).to_string(),
        distance: ilm.distance,
        selected: ilm.selected,
        local_label: label,
        outgoing_label: "Pop".to_string(),
        prefix_or_id,
        outgoing_interface,
        next_hop: String::new(),
        stale: ilm.stale,
    })
}

// Outgoing-interface name for an ILM nexthop. Most producers stamp an
// ifindex; a static ILM (`router static mpls label ... nexthop <addr>`)
// carries only the gateway address — the kernel resolves the `via` on
// install — so resolve it against the RIB the same way for display
// instead of rendering "unknown".
fn ilm_interface(rib: &Rib, uni: &super::NexthopUni) -> String {
    if let Some(ifindex) = uni.ifindex() {
        return rib.link_name(ifindex);
    }
    if let std::net::IpAddr::V4(addr) = uni.addr {
        let resolved =
            super::resolve::rib_resolve(&rib.table, addr, &super::resolve::ResolveOpt::default())
                .is_valid();
        if resolved != 0 {
            return rib.link_name(resolved);
        }
    }
    rib.link_name(0)
}

#[derive(Serialize)]
pub struct MacJson {
    pub vni: u32,
    pub mac: String,
    /// The overlay destination this MAC sits behind: the remote VTEP for
    /// an EVPN-over-VXLAN MAC, the remote `End.DT2U` service SID for an
    /// EVPN-over-SRv6 one. `encap` says which.
    pub tunnel_endpoint: Option<String>,
    /// `"vxlan"`, `"srv6"`, or `None` for a locally-learned MAC with no
    /// overlay destination. A bare IPv6 in `tunnel_endpoint` is ambiguous
    /// on its own — VXLAN runs over an IPv6 underlay too — so the
    /// encapsulation is stated rather than inferred.
    pub encap: Option<&'static str>,
    pub flags: String,
    pub seq: u32,
    pub installed: bool,
}

/// The overlay destination of a MAC table entry, as `(encap, destination)`.
/// `(None, "-")` for a local entry that has neither.
fn mac_destination(entry: &crate::rib::inst::MacEntry) -> (Option<&'static str>, String) {
    use crate::rib::inst::MacDest;
    // The installed destination is the first — `dests` is ordered and the
    // RIB installs `dests.first()`. A multihomed MAC (RFC 7432 §8.4) has
    // more; they are counted rather than listed so the column keeps its
    // width, and `show l2 mac table detail` can spell them out later.
    let Some(dest) = entry.dests.first() else {
        return (None, "-".to_string());
    };
    let extra = entry.dests.len() - 1;
    let suffix = if extra > 0 {
        format!(" (+{extra})")
    } else {
        String::new()
    };
    match dest {
        MacDest::Srv6 { sid } => (Some("srv6"), format!("{sid}{suffix}")),
        MacDest::Vxlan { vtep } => (Some("vxlan"), format!("{vtep}{suffix}")),
        MacDest::Mpls { pe, label } => (Some("mpls"), format!("{pe}:{label}{suffix}")),
    }
}

#[derive(Serialize)]
pub struct MacTable {
    pub entries: Vec<MacJson>,
}

/// Render the MAC table as text. Pure over the table so the column
/// layout is testable without a live `Rib`.
fn mac_show_text(
    mac_table: &std::collections::BTreeMap<(u32, crate::rib::MacAddr), crate::rib::inst::MacEntry>,
) -> String {
    let mut buf = String::new();

    if mac_table.is_empty() {
        writeln!(buf, "No MAC entries").unwrap();
        return buf;
    }

    // Add header. "Tunnel Endpoint" holds the VXLAN VTEP or the SRv6
    // End.DT2U service SID; "Encap" says which, since an IPv6 value
    // alone does not (VXLAN runs over an IPv6 underlay too).
    writeln!(
        buf,
        "VNI    MAC Address         Encap Tunnel Endpoint       Flags Seq    Installed"
    )
    .unwrap();
    writeln!(
        buf,
        "------ ------------------- ----- --------------------- ----- ------ ---------",
    )
    .unwrap();

    for ((vni, mac), entry) in mac_table.iter() {
        let (encap, tunnel_endpoint) = mac_destination(entry);
        let flags = format_mac_flags(entry.flags);
        let installed = if entry.installed { "Yes" } else { "No" };

        writeln!(
            buf,
            "{:<6} {:<19} {:<5} {:<21} {:<5} {:<6} {}",
            vni,
            // `.to_string()` is load-bearing: `MacAddr`'s Display writes
            // straight to the formatter without honoring its width, so a
            // bare `mac` renders 17 chars wide and shifts every column
            // after it out from under its header.
            mac.to_string(),
            encap.unwrap_or("-"),
            tunnel_endpoint,
            flags,
            entry.seq,
            installed
        )
        .unwrap();
    }

    buf
}

pub fn mac_show(rib: &Rib, _args: Args, json: bool) -> String {
    if json {
        let mut entries = Vec::new();

        for ((vni, mac), entry) in rib.mac_table.iter() {
            let (encap, dest) = mac_destination(entry);
            entries.push(MacJson {
                vni: *vni,
                mac: mac.to_string(),
                tunnel_endpoint: encap.is_some().then_some(dest),
                encap,
                flags: format_mac_flags(entry.flags),
                seq: entry.seq,
                installed: entry.installed,
            });
        }

        let mac_table = MacTable { entries };
        serde_json::to_string_pretty(&mac_table)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize MAC table: {}\"}}", e))
    } else {
        mac_show_text(&rib.mac_table)
    }
}

fn format_mac_flags(flags: u8) -> String {
    let mut flag_str = String::new();
    if (flags & 0x01) != 0 {
        flag_str.push('S'); // Sticky
    }
    if (flags & 0x02) != 0 {
        flag_str.push('G'); // Gateway
    }
    if (flags & 0x04) != 0 {
        flag_str.push('R'); // Router
    }
    if (flags & 0x08) != 0 {
        flag_str.push('Y'); // sYnc
    }
    if (flags & crate::rib::evpn::MAC_FLAG_ETREE_LEAF) != 0 {
        flag_str.push('L'); // E-Tree Leaf (RFC 8317)
    }
    if flag_str.is_empty() {
        flag_str.push('-');
    }
    flag_str
}

impl Rib {
    pub fn show_build(&mut self) {
        self.show_cb = Builder::<ShowCallback>::default()
            .path("/show/interface")
            .set(link_show)
            .path("/show/ip/route")
            .set(rib_show)
            .path("/show/ip/route/detail")
            .set(rib_show_detail)
            .path("/show/ip/route/prefix")
            .set(rib_show_prefix)
            .path("/show/ip/route/vrf")
            .set(rib_show_vrf)
            .path("/show/ip/route/vrf/detail")
            .set(rib_show_vrf_detail)
            .path("/show/ip/route/vrf/prefix")
            .set(rib_show_vrf_prefix)
            .path("/show/ipv6/route")
            .set(rib6_show)
            .path("/show/ipv6/route/detail")
            .set(rib6_show_detail)
            .path("/show/ipv6/route/prefix")
            .set(rib6_show_prefix)
            .path("/show/ipv6/route/vrf")
            .set(rib6_show_vrf)
            .path("/show/ipv6/route/vrf/detail")
            .set(rib6_show_vrf_detail)
            .path("/show/ipv6/route/vrf/prefix")
            .set(rib6_show_vrf_prefix)
            .path("/show/nexthop")
            .set(nexthop_show)
            .path("/show/mpls/ilm")
            .set(ilm_show)
            .path("/show/mpls/label/range")
            .set(super::label_show::label_range_show)
            .path("/show/mpls/label/table")
            .set(super::label_show::label_table_show)
            .path("/show/mpls/label/table/label")
            .set(super::label_show::label_table_label_show)
            .path("/show/l2/mac/table")
            .set(mac_show)
            .path("/show/l2/neighbor")
            .set(l2_neighbor_show)
            .path("/show/segment-routing/srv6")
            .set(sid_show)
            .path("/show/segment-routing/srv6/sid")
            .set(sid_show)
            .path("/show/vrf")
            .set(vrf_show)
            .path("/show/hostname")
            .set(hostname_show)
            .path("/show/router-id")
            .set(router_id_show)
            .map();
    }
}

pub fn router_id_show(rib: &Rib, _args: Args, json: bool) -> String {
    let selected = !rib.router_id.is_unspecified();
    let source = if rib.router_id_config.is_some() {
        "configured"
    } else {
        "automatic"
    };
    if json {
        let value = if selected {
            serde_json::json!({
                "routerId": rib.router_id.to_string(),
                "source": source,
            })
        } else {
            serde_json::json!({ "routerId": Value::Null })
        };
        return value.to_string();
    }
    if !selected {
        return "Router ID is not yet selected\n".to_string();
    }
    format!("Router ID: {} ({})\n", rib.router_id, source)
}

pub fn hostname_show(rib: &Rib, _args: Args, json: bool) -> String {
    let system = rib.system_hostname.as_ref();
    // The system's name: as the applier reads it (`--feature insomnia`),
    // otherwise the OS hostname.
    let os = system.and_then(|system| system.os_name()).or_else(|| {
        hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.is_empty())
    });
    // Configured `system hostname` wins; the OS hostname is the
    // fallback — the same precedence the vty prompt applies.
    let name = rib.hostname_config.clone().or_else(|| os.clone());
    // With the feature the two are meant to be one name. When they are
    // not, say why: the namespace rule, a failed write, or somebody
    // renaming the system since.
    let reason = system.and_then(|system| system.reason(rib.hostname_config.as_deref()));
    if json {
        // `name` is `Option<String>`: a resolved hostname or JSON `null`.
        return serde_json::to_string_pretty(&serde_json::json!({
            "hostname": name,
            "managed": system.is_some_and(|system| system.managed()),
            "os": os,
            "reason": reason,
        }))
        .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize hostname: {}\"}}", e));
    }
    let mut out = name
        .map(|s| format!("{s}\n"))
        .unwrap_or_else(|| "unknown\n".to_string());
    if let Some(reason) = reason {
        let what = if rib.hostname_config.is_some() {
            "applied to"
        } else {
            "restored on"
        };
        out.push_str(&format!("% not {what} the system: {reason}\n"));
    }
    out
}

#[derive(Serialize)]
pub struct VrfJson {
    pub name: String,
    pub table_id: u32,
    /// `None` (JSON `null`) when this VRF has no Router ID selected yet.
    pub router_id: Option<String>,
    pub members: Vec<String>,
}

#[derive(Serialize)]
pub struct VrfTable {
    pub vrfs: Vec<VrfJson>,
}

pub fn vrf_show(rib: &Rib, _args: Args, json: bool) -> String {
    if json {
        let mut vrfs = Vec::new();
        for vrf in rib.vrfs.values() {
            let members: Vec<String> = rib
                .links
                .values()
                .filter(|l| l.master == Some(vrf.ifindex))
                .map(|l| l.name.clone())
                .collect();
            vrfs.push(VrfJson {
                name: vrf.name.clone(),
                table_id: vrf.table_id,
                router_id: (!vrf.router_id.is_unspecified()).then(|| vrf.router_id.to_string()),
                members,
            });
        }
        let vrf_table = VrfTable { vrfs };
        return serde_json::to_string_pretty(&vrf_table)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize VRFs: {}\"}}", e));
    }
    let mut buf = String::new();
    writeln!(
        buf,
        " {:<24}{:>10}  {:<17}Members",
        "Name", "Table-ID", "Router-ID"
    )
    .unwrap();
    // Each underline stops 2 short of its column, so the next starts under
    // its header.
    writeln!(buf, " {:-<22}  {:->10}  {:-<15}  {:-<32}", "", "", "", "").unwrap();
    for vrf in rib.vrfs.values() {
        let members: Vec<&str> = rib
            .links
            .values()
            .filter(|l| l.master == Some(vrf.ifindex))
            .map(|l| l.name.as_str())
            .collect();
        let router_id = if vrf.router_id.is_unspecified() {
            "-".to_string()
        } else {
            vrf.router_id.to_string()
        };
        writeln!(
            buf,
            " {:<24}{:>10}  {:<17}{}",
            vrf.name,
            vrf.table_id,
            router_id,
            members.join(", ")
        )
        .unwrap();
    }
    buf
}

/// Render the bridge FDB slice of `rib.neighbors` (the AF_BRIDGE entries).
/// Modelled on `bridge fdb show`, one row per row of the kernel's two kinds
/// of FDB: a bridge's, one row per (bridge, mac, vlan) whatever the port,
/// and a device's own, one row per (device, mac, vlan, source VNI) whatever
/// the remote VTEP, except that an all-zero or multicast MAC has a row per
/// remote VTEP it lists. A vxlan row carries no VLAN. Generic rows (a NIC's
/// address lists) are not cached, so not shown. ARP/NDP (AF_INET /
/// AF_INET6) lives in the same map but isn't shown here —
/// `show ip arp` / `show ipv6 neighbor` will surface those separately.
#[derive(Serialize)]
pub struct L2NeighborJson {
    pub mac: String,
    /// The port of a bridge row, or the device of a device row.
    pub interface: String,
    /// `"bridge"` or `"device"`: which FDB the row is in.
    pub table: &'static str,
    /// The bridge of a bridge row; null for a device row.
    pub bridge: Option<String>,
    pub vlan: Option<u16>,
    /// `NDA_SRC_VNI` of a device row, which the kernel reports only for a
    /// VXLAN device in metadata mode and a nonzero VNI; null otherwise.
    pub src_vni: Option<u32>,
    /// `NDA_VNI`, the destination VNI. The kernel leaves it out when it
    /// equals the device's default, so null too.
    pub vni: Option<u32>,
    pub dst: Option<String>,
    /// `NDA_PORT`, the remote VTEP's UDP port; null when it is the
    /// device's own.
    pub port: Option<u16>,
    /// `NDA_IFINDEX`, the interface the remote VTEP is reached through;
    /// null when the row names none.
    pub via: Option<String>,
    pub state: String,
    /// `NTF_*` flags as a raw bitmask (mirrors the `0x..` text column).
    pub flags: u8,
}

#[derive(Serialize)]
pub struct L2NeighborTable {
    pub entries: Vec<L2NeighborJson>,
}

pub fn l2_neighbor_show(rib: &Rib, _args: Args, json: bool) -> String {
    use super::inst::NeighborKey;
    let ifname = |ifindex: u32| {
        rib.links
            .get(&ifindex)
            .map(|l| l.name.clone())
            .unwrap_or_else(|| format!("if#{ifindex}"))
    };
    // The FDB rows in key order: the bridges' rows, then the devices' own.
    // The port of a bridge row is its value, not its key.
    let rows = rib.neighbors.iter().filter_map(|(key, nbr)| match key {
        NeighborKey::Bridge { mac, .. } | NeighborKey::Device { mac, .. } => Some((key, mac, nbr)),
        NeighborKey::Inet { .. } => None,
    });
    if json {
        let mut entries = Vec::new();
        for (key, mac, nbr) in rows {
            let (table, bridge, src_vni) = match key {
                NeighborKey::Bridge { bridge, .. } => ("bridge", Some(ifname(*bridge)), None),
                _ => ("device", None, nbr.src_vni),
            };
            entries.push(L2NeighborJson {
                mac: mac.to_string(),
                interface: ifname(nbr.ifindex),
                table,
                bridge,
                vlan: nbr.vlan,
                src_vni,
                vni: nbr.vni,
                dst: nbr.dst.map(|d| d.to_string()),
                port: nbr.port,
                via: nbr.via.map(ifname),
                state: format!("{:?}", nbr.state),
                flags: nbr.flags.bits(),
            });
        }
        let table = L2NeighborTable { entries };
        return serde_json::to_string_pretty(&table).unwrap_or_else(|e| {
            format!("{{\"error\": \"Failed to serialize L2 neighbors: {}\"}}", e)
        });
    }
    let mut buf = String::new();
    writeln!(
        buf,
        " {mac:<18} {ifname:<16} {vlan:>5}  {vni:>10}  {dst:<40} {state:<14} {flags:<10}",
        mac = "MAC",
        ifname = "Interface",
        vlan = "VLAN",
        vni = "VNI",
        dst = "Dst",
        state = "State",
        flags = "Flags",
    )
    .unwrap();
    writeln!(
        buf,
        " {:-<18} {:-<16} {:->5}  {:->10}  {:-<40} {:-<14} {:-<10}",
        "", "", "", "", "", "", "",
    )
    .unwrap();
    for (_, mac, nbr) in rows {
        let vlan_s = nbr
            .vlan
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".into());
        let vni_s = nbr.vni.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
        let dst_s = nbr.dst.map(|d| d.to_string()).unwrap_or_else(|| "-".into());
        // Format `flags` via `.bits()` rather than Debug so the field
        // counts as a real read for dead-code analysis (CI runs with
        // `-D warnings`); the hex form is also more compact than the
        // bitflags Debug rendering and keeps the column width stable.
        // `format!` first: the state's derived Debug ignores the width,
        // which left the Flags column straight after it.
        writeln!(
            buf,
            " {:<18} {:<16} {:>5}  {:>10}  {:<40} {:<14} 0x{:02x}",
            mac.to_string(),
            ifname(nbr.ifindex),
            vlan_s,
            vni_s,
            dst_s,
            format!("{:?}", nbr.state),
            nbr.flags.bits(),
        )
        .unwrap();
    }
    buf
}

/// Render `show segment-routing srv6 [sid]` — the bare `srv6` prefix is
/// registered as an alias so it can't complete into an unhandled path
/// and silently print nothing. Always emits the header row (matches
/// FRR-style output where an empty body still tells the operator the
/// command is wired and they're just not allocating any SIDs yet).
pub fn sid_show(rib: &Rib, _args: Args, json: bool) -> String {
    // `redirected_sids` maps each SID currently in its egress-protection
    // redirect form to the protector's Mirror SID it H.Encaps to — a live,
    // latched state that `show segment-routing srv6 sid` surfaces (the
    // canonical behavior column otherwise hides it; only the kernel route
    // reflects the redirect).
    let redirects = &rib.redirected_sids;
    if json {
        let entries: Vec<SidJson> = rib
            .sids
            .values()
            .map(|s| {
                let mut j = SidJson::from(s);
                j.redirected_to = redirects.get(&s.addr).map(|m| m.to_string());
                j
            })
            .collect();
        return serde_json::to_string_pretty(&SidTable { entries })
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize SIDs: {}\"}}", e));
    }
    sid_show_text(&rib.sids, redirects)
}

fn sid_show_text(
    sids: &std::collections::BTreeMap<std::net::Ipv6Addr, super::Sid>,
    redirects: &std::collections::BTreeMap<std::net::Ipv6Addr, std::net::Ipv6Addr>,
) -> String {
    let mut buf = String::new();
    // The SID column fits the longest SID with two spaces to spare. A
    // 18-character uA SID used to run straight into its behavior.
    let sid_w = sids
        .keys()
        .map(|addr| addr.to_string().len() + 2)
        .max()
        .unwrap_or(0)
        .max(SID_COL);
    // So does the behavior column: `End (PSP, USD)` is wider than `End.X`.
    let beh_w = sids
        .values()
        .map(|sid| sid.behavior_text().len() + 2)
        .max()
        .unwrap_or(0)
        .max(BEHAVIOR_COL);
    writeln!(
        buf,
        " {sid:<sid_w$}{behavior:<beh_w$}{context:<ctx_w$}{owner:<own_w$}{loc:<loc_w$}{alloc:<alloc_w$}",
        sid = "SID",
        behavior = "Behavior",
        context = "Context",
        owner = "Protocol",
        loc = "Locator",
        alloc = "AllocationType",
        ctx_w = CONTEXT_COL,
        own_w = OWNER_COL,
        loc_w = LOCATOR_COL,
        alloc_w = ALLOC_COL,
    )
    .unwrap();
    writeln!(
        buf,
        " {sid:-<sid_w$}  {ctx:-<ctx_w$}  {own:-<own_w$}  {loc:-<loc_w$}  {alloc:-<alloc_w$}",
        sid = "",
        ctx = "",
        own = "",
        loc = "",
        alloc = "",
        // Header underlines run SID+Behavior together, then a 2-space
        // gap before each remaining column, matching the design doc
        // sample. Each stops 2 short of its column, so the next starts
        // under its header.
        sid_w = sid_w + beh_w - 2,
        ctx_w = CONTEXT_COL - 2,
        own_w = OWNER_COL - 2,
        loc_w = LOCATOR_COL - 2,
        alloc_w = ALLOC_COL,
    )
    .unwrap();
    for sid in sids.values() {
        writeln!(
            buf,
            " {addr:<sid_w$}{behavior:<beh_w$}{context:<ctx_w$}{owner:<own_w$}{loc:<loc_w$}{alloc:<alloc_w$}",
            addr = sid.addr.to_string(),
            behavior = sid.behavior_text(),
            context = sid.context.to_string(),
            owner = sid.owner.to_string(),
            loc = sid.locator,
            alloc = sid.allocation_type.to_string(),
                ctx_w = CONTEXT_COL,
            own_w = OWNER_COL,
            loc_w = LOCATOR_COL,
            alloc_w = ALLOC_COL,
        )
        .unwrap();
        // Mirror SID egress-protection: while the protected link is down,
        // this SID forwards as seg6 H.Encaps to the protector's Mirror SID
        // instead of its canonical behavior. Surface the live redirect that
        // the kernel route reflects.
        if let Some(mirror) = redirects.get(&sid.addr) {
            writeln!(
                buf,
                " {:<sid_w$}  -> egress-protection redirect: H.Encaps to {mirror}",
                "",
            )
            .unwrap();
        }
    }
    buf
}

#[derive(Serialize)]
struct SidTable {
    entries: Vec<SidJson>,
}

#[derive(Serialize)]
struct SidJson {
    sid: String,
    behavior: String,
    /// The SID's RFC 8986 §4.16 flavors (`psp`, `usp`, `usd`); left out
    /// when it has none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    flavors: Vec<&'static str>,
    context: String,
    owner: String,
    locator: String,
    allocation_type: String,
    /// Present only while this SID is in its egress-protection redirect
    /// form: the protector's Mirror SID it currently H.Encaps to.
    #[serde(skip_serializing_if = "Option::is_none")]
    redirected_to: Option<String>,
}

impl From<&super::Sid> for SidJson {
    fn from(s: &super::Sid) -> Self {
        Self {
            sid: s.addr.to_string(),
            behavior: s.behavior.to_string(),
            flavors: super::flavor_names(s.flavors),
            context: s.context.to_string(),
            owner: s.owner.to_string(),
            locator: s.locator.clone(),
            allocation_type: s.allocation_type.to_string(),
            redirected_to: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv6Addr};

    /// `show mpls ilm` JSON lists the pop-and-decap entries the text does —
    /// VPN decap, Mirror Context, EVPN decap, and an earlier run's
    /// leftover with no gateway — with no next hop. It used to leave out
    /// every entry without one, so a VRF's decap label was invisible to
    /// anything reading it (the BDD `mpls ilm` steps among them). Only a
    /// leftover carries `stale`.
    #[tokio::test]
    async fn ilm_json_lists_the_decap_entries() {
        use crate::rib::RibType;
        use crate::rib::inst::{IlmEntry, IlmType};
        let mut rib = Rib::new(false).expect("rib");
        let entry = |ilm_type| IlmEntry {
            ilm_type,
            selected: true,
            ..IlmEntry::new(RibType::Bgp)
        };
        rib.ilm.insert(
            24000,
            vec![entry(IlmType::DecapVrf {
                table_id: 1,
                vrf_ifindex: 0,
            })],
        );
        rib.ilm.insert(
            24001,
            vec![entry(IlmType::ContextLabel {
                table_id: 2,
                vrf_ifindex: 0,
            })],
        );
        rib.ilm
            .insert(24002, vec![entry(IlmType::DecapBd { bd: 100 })]);
        rib.ilm_leftover(24003, RibType::Bgp, None);
        rib.ilm.insert(
            16001,
            vec![IlmEntry {
                ilm_type: IlmType::Node(1),
                nexthop: Nexthop::Uni(NexthopUni {
                    addr: "10.0.0.2".parse().unwrap(),
                    mpls_label: vec![16001],
                    ..Default::default()
                }),
                selected: true,
                ..IlmEntry::new(RibType::Isis)
            }],
        );
        let json: serde_json::Value =
            serde_json::from_str(&ilm_show(&rib, Args(Default::default()), true)).unwrap();
        let rows: Vec<(u64, String, String, bool)> = json["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["local_label"].as_u64().unwrap(),
                    e["prefix_or_id"].as_str().unwrap().to_string(),
                    e["next_hop"].as_str().unwrap().to_string(),
                    e.get("stale").is_some_and(|v| v.as_bool() == Some(true)),
                )
            })
            .collect();
        let row = |label: u64, prefix: &str, next_hop: &str, stale| {
            (label, prefix.to_string(), next_hop.to_string(), stale)
        };
        assert_eq!(
            rows,
            vec![
                row(16001, "SR Pfx (idx 1)", "10.0.0.2", false),
                row(24000, "VPN Decap (tbl 1)", "", false),
                row(24001, "Mirror Ctx (tbl 2)", "", false),
                row(24002, "EVPN Decap (bd 100)", "", false),
                row(24003, "Earlier run", "", true),
            ]
        );
        // The text lists the same labels.
        let text = ilm_show(&rib, Args(Default::default()), false);
        for label in ["16001", "24000", "24001", "24002", "24003"] {
            assert!(text.contains(label), "{label} in\n{text}");
        }
    }

    fn uni_with_segs(segs: Vec<Ipv6Addr>) -> NexthopUni {
        let addr = segs.first().copied().unwrap_or(Ipv6Addr::UNSPECIFIED);
        NexthopUni {
            addr: IpAddr::V6(addr),
            segs,
            ..Default::default()
        }
    }

    fn mac_entry(
        tunnel_endpoint: Option<IpAddr>,
        srv6_sid: Option<Ipv6Addr>,
    ) -> crate::rib::inst::MacEntry {
        mac_entry_dests(
            crate::rib::inst::MacDest::from_parts(tunnel_endpoint, srv6_sid, None)
                .into_iter()
                .collect(),
        )
    }

    fn mac_entry_dests(
        dests: std::collections::BTreeSet<crate::rib::inst::MacDest>,
    ) -> crate::rib::inst::MacEntry {
        crate::rib::inst::MacEntry {
            dests,
            esi: None,
            flags: 0,
            seq: 0,
            installed: false,
            local_port: None,
            kernel_row_lost: false,
        }
    }

    /// An EVPN-over-SRv6 MAC shows the remote End.DT2U service SID as its
    /// destination; an EVPN-over-VXLAN one shows the VTEP. Both used to
    /// render from `tunnel_endpoint` alone, so an SRv6 MAC — which never
    /// sets it — displayed a bare "-" with the SID nowhere in the output.
    #[test]
    fn mac_destination_distinguishes_srv6_sid_from_vxlan_vtep() {
        let sid: Ipv6Addr = "fcbb:bbbb:2:e000::".parse().unwrap();
        assert_eq!(
            mac_destination(&mac_entry(None, Some(sid))),
            (Some("srv6"), "fcbb:bbbb:2:e000::".to_string())
        );

        let vtep: IpAddr = "10.1.1.1".parse().unwrap();
        assert_eq!(
            mac_destination(&mac_entry(Some(vtep), None)),
            (Some("vxlan"), "10.1.1.1".to_string())
        );
    }

    /// A VXLAN VTEP over an IPv6 underlay is an IPv6 address too, so the
    /// encapsulation cannot be inferred from the destination's family —
    /// this is why the encap is carried explicitly rather than guessed.
    #[test]
    fn mac_destination_v6_vtep_is_not_mistaken_for_a_sid() {
        let vtep: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            mac_destination(&mac_entry(Some(vtep), None)),
            (Some("vxlan"), "2001:db8::1".to_string())
        );
    }

    /// A locally-learned MAC has no overlay destination at all: no encap,
    /// and the placeholder the table has always shown.
    #[test]
    fn mac_destination_local_entry_has_no_encap() {
        assert_eq!(mac_destination(&mac_entry(None, None)), (None, "-".into()));
    }

    /// The rendered table puts every column under its own header — the
    /// header row and the separator row must agree with the row format,
    /// which they did not before the Encap column was added.
    #[test]
    fn mac_show_text_columns_line_up_under_their_headers() {
        use crate::rib::MacAddr;
        let mut table = std::collections::BTreeMap::new();
        table.insert(
            (10u32, "02:00:00:00:00:02".parse::<MacAddr>().unwrap()),
            mac_entry(None, Some("fcbb:bbbb:2:e000::".parse().unwrap())),
        );
        table.insert(
            (5000u32, "00:11:22:33:44:55".parse::<MacAddr>().unwrap()),
            mac_entry(Some("10.1.1.1".parse().unwrap()), None),
        );

        let out = mac_show_text(&table);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 4, "header + separator + 2 rows:\n{out}");

        // The separator row is the column ruler: each dash run marks one
        // column, so every header label and every cell must start at the
        // offset of its own run.
        let starts: Vec<usize> = lines[1]
            .match_indices("-")
            .filter(|(i, _)| *i == 0 || lines[1].as_bytes()[i - 1] == b' ')
            .map(|(i, _)| i)
            .collect();
        assert_eq!(starts.len(), 7, "seven columns: {:?}", starts);

        for (col, &at) in starts.iter().enumerate() {
            for line in [lines[0], lines[2], lines[3]] {
                assert!(
                    at == 0 || line.as_bytes()[at - 1] == b' ',
                    "column {col} at offset {at} is not delimited in {line:?}"
                );
                assert_ne!(
                    line.as_bytes()[at],
                    b' ',
                    "column {col} at offset {at} is empty in {line:?}"
                );
            }
        }

        // And the SRv6 row carries the SID, under Encap "srv6".
        assert!(
            lines[2].contains("srv6") && lines[2].contains("fcbb:bbbb:2:e000::"),
            "SRv6 row:\n{out}"
        );
    }

    #[test]
    fn format_uptime_sub_day_renders_hh_mm_ss() {
        // Sub-day routes use HH:MM:SS so operators can read elapsed
        // time the same way ip / FRR show it.
        assert_eq!(format_uptime(Duration::from_secs(0)), "00:00:00");
        assert_eq!(format_uptime(Duration::from_secs(59)), "00:00:59");
        assert_eq!(format_uptime(Duration::from_secs(60)), "00:01:00");
        assert_eq!(
            format_uptime(Duration::from_secs(2 * 3600 + 41 * 60 + 3)),
            "02:41:03"
        );
        assert_eq!(format_uptime(Duration::from_secs(86_399)), "23:59:59");
    }

    #[test]
    fn format_uptime_multi_day_renders_dd_hh_mm() {
        // ≥ 24 hours flips to NdNhNm; matches the FRR convention. We
        // drop seconds at this scale because operators don't care.
        assert_eq!(format_uptime(Duration::from_secs(86_400)), "1d0h0m");
        assert_eq!(
            format_uptime(Duration::from_secs(2 * 86_400 + 18 * 3600 + 29 * 60 + 7)),
            "2d18h29m"
        );
    }

    #[test]
    fn via_word_picks_seg6_only_when_segments_present() {
        let plain = NexthopUni::default();
        assert_eq!(via_word(&plain), "via");

        let one = uni_with_segs(vec!["fcbb:bbbb:2:3:2::".parse().unwrap()]);
        assert_eq!(via_word(&one), "via seg6");

        let two = uni_with_segs(vec![
            "fcbb:bbbb:2:3:2::".parse().unwrap(),
            "fcbb:bbbb:2:3:3::".parse().unwrap(),
        ]);
        assert_eq!(via_word(&two), "via seg6");
    }

    #[test]
    fn via_addr_single_segment_renders_bracketed_list() {
        // Even a single-segment policy is rendered as "[seg]" to match the
        // iproute2 "segs 1 [ ... ]" convention and stay consistent with the
        // multi-segment case.
        let one = uni_with_segs(vec!["fcbb:bbbb:2:3:2::".parse().unwrap()]);
        assert_eq!(via_addr(&one), "[fcbb:bbbb:2:3:2::]");
    }

    #[test]
    fn via_addr_multi_segment_renders_bracketed_list() {
        let two = uni_with_segs(vec![
            "fcbb:bbbb:2:3:2::".parse().unwrap(),
            "fcbb:bbbb:2:3:3::".parse().unwrap(),
        ]);
        assert_eq!(via_addr(&two), "[fcbb:bbbb:2:3:2::, fcbb:bbbb:2:3:3::]");

        let three = uni_with_segs(vec![
            "fcbb:bbbb:2:3:2::".parse().unwrap(),
            "fcbb:bbbb:2:3:3::".parse().unwrap(),
            "fcbb:bbbb:2:3:4::".parse().unwrap(),
        ]);
        assert_eq!(
            via_addr(&three),
            "[fcbb:bbbb:2:3:2::, fcbb:bbbb:2:3:3::, fcbb:bbbb:2:3:4::]"
        );
    }

    #[test]
    fn via_addr_no_segments_renders_underlying_addr() {
        let plain = NexthopUni {
            addr: IpAddr::V6("2001:db8::1".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(via_addr(&plain), "2001:db8::1");
    }

    use super::super::{Sid, SidAllocationType, SidBehavior, SidContext, SidOwner};
    use std::collections::BTreeMap;

    fn sid(addr: &str, behavior: SidBehavior, ctx: SidContext) -> Sid {
        Sid {
            addr: addr.parse().unwrap(),
            behavior,
            context: ctx,
            owner: SidOwner::new("isis", 0),
            locator: "LOC_N1".to_string(),
            allocation_type: SidAllocationType::Dynamic,
            ifindex: 0,
            nh6: None,
            structure: None,
            table_id: 0,
            segs: Vec::new(),
            flavors: 0,
        }
    }

    #[test]
    fn sid_show_empty_emits_header_only() {
        // An empty registry must still produce a header so operators
        // can tell the command is wired and they just aren't allocating
        // anything yet — silence would look like a broken handler.
        let out = sid_show_text(&BTreeMap::new(), &BTreeMap::new());
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("SID"));
        assert!(lines[0].contains("Behavior"));
        assert!(lines[0].contains("AllocationType"));
        assert!(lines[1].starts_with(" -"));
    }

    #[test]
    fn sid_show_renders_end_and_endx_rows() {
        let mut sids: BTreeMap<Ipv6Addr, Sid> = BTreeMap::new();
        let end = sid("2001:db8:a:2::", SidBehavior::End, SidContext::None);
        let endx = sid(
            "2001:db8:a:2:1::",
            SidBehavior::EndX,
            SidContext::Interface("enp0s7".into()),
        );
        sids.insert(end.addr, end);
        sids.insert(endx.addr, endx);

        let out = sid_show_text(&sids, &BTreeMap::new());
        // BTreeMap iterates by key — End sorts before End.X, matching
        // the design-doc example ordering.
        let body: Vec<&str> = out.lines().skip(2).collect();
        assert_eq!(body.len(), 2);
        assert!(
            body[0].contains("2001:db8:a:2::") && body[0].contains("End ") && body[0].contains("-"),
            "End row: {}",
            body[0]
        );
        assert!(
            body[1].contains("2001:db8:a:2:1::")
                && body[1].contains("End.X")
                && body[1].contains("Interface 'enp0s7'"),
            "End.X row: {}",
            body[1]
        );
        for line in &body {
            // Protocol name only — no `isis(0)` instance suffix.
            assert!(line.contains("isis"));
            assert!(!line.contains("isis(0)"));
            assert!(line.contains("LOC_N1"));
            assert!(line.contains("dynamic"));
        }
    }

    /// Every character under each column header of `out`'s first line is
    /// a dash in its second: the underline sits under its header.
    fn assert_underlined(out: &str, headers: &[&str]) {
        let mut lines = out.lines();
        let (head, dash) = (lines.next().unwrap(), lines.next().unwrap());
        for header in headers {
            let at = head
                .find(header)
                .unwrap_or_else(|| panic!("{header} in {head}"));
            let under = dash.get(at..at + header.len()).unwrap_or("");
            assert!(
                under.len() == header.len() && under.chars().all(|c| c == '-'),
                "{header} not underlined:\n{head}\n{dash}"
            );
        }
    }

    /// The SID column fits the longest SID. An 18-character uA SID used
    /// to run straight into its behavior, and the underlines sat one
    /// column right of their headers.
    #[test]
    fn sid_show_fits_the_longest_sid() {
        let mut sids: BTreeMap<Ipv6Addr, Sid> = BTreeMap::new();
        let ua = sid(
            "fcbb:bbbb:1:e000::",
            SidBehavior::EndX,
            SidContext::Interface("z1-z2".into()),
        );
        sids.insert(ua.addr, ua);
        let out = sid_show_text(&sids, &BTreeMap::new());
        assert!(out.contains(" fcbb:bbbb:1:e000::  End.X"), "{out}");
        assert_underlined(&out, &["Context", "Protocol", "Locator", "AllocationType"]);
        // Short SIDs keep the default column.
        let out = sid_show_text(&BTreeMap::new(), &BTreeMap::new());
        assert_underlined(&out, &["Context", "Protocol", "Locator", "AllocationType"]);
    }

    /// A flavored SID prints its flavors, and the Behavior column widens
    /// for them the way the SID column does for a long SID.
    #[test]
    fn sid_show_prints_the_flavors() {
        use crate::rib::{FLAVOR_PSP, FLAVOR_USD};
        let mut sids: BTreeMap<Ipv6Addr, Sid> = BTreeMap::new();
        let mut end = sid("fcbb:bbbb:2::", SidBehavior::End, SidContext::None);
        end.flavors = FLAVOR_PSP | FLAVOR_USD;
        let mut endx = sid(
            "fcbb:bbbb:2:e000::",
            SidBehavior::EndX,
            SidContext::Interface("z2-z1".into()),
        );
        endx.flavors = FLAVOR_PSP;
        let json = serde_json::to_string(&SidJson::from(&end)).unwrap();
        sids.insert(end.addr, end);
        sids.insert(endx.addr, endx);

        let out = sid_show_text(&sids, &BTreeMap::new());
        assert!(
            out.contains(" fcbb:bbbb:2::       End (PSP, USD)  -"),
            "{out}"
        );
        assert!(
            out.contains(" fcbb:bbbb:2:e000::  End.X (PSP)     Interface 'z2-z1'"),
            "{out}"
        );
        assert_underlined(&out, &["Context", "Protocol", "Locator", "AllocationType"]);

        // JSON keeps the bare behavior and lists the flavors beside it; a
        // SID without flavors has no such key.
        assert!(
            json.contains(r#""behavior":"End","flavors":["psp","usd"]"#),
            "{json}"
        );
        let plain = sid("fcbb:bbbb:3::", SidBehavior::End, SidContext::None);
        let json = serde_json::to_string(&SidJson::from(&plain)).unwrap();
        assert!(!json.contains("flavors"), "{json}");
    }

    /// The `seg6local` text of a route line: the SID's flavors, and the
    /// ones the kernel left out.
    #[test]
    fn seg6local_text_says_what_the_kernel_left_out() {
        use crate::rib::{FLAVOR_PSP, FLAVOR_USD};
        let end = SidBehavior::End;
        // No flavors: the line is what it always was.
        assert_eq!(seg6local_flavored(end, 0, 0), "End");
        // The kernel took the flavor: nothing to add.
        assert_eq!(seg6local_flavored(end, FLAVOR_PSP, 0), "End (PSP)");
        // It refused USD and holds plain End.
        assert_eq!(
            seg6local_flavored(end, FLAVOR_USD, FLAVOR_USD),
            "End (USD) [USD not in kernel]"
        );
        // It kept PSP.
        assert_eq!(
            seg6local_flavored(end, FLAVOR_PSP | FLAVOR_USD, FLAVOR_USD),
            "End (PSP, USD) [USD not in kernel]"
        );
        // It refused both.
        assert_eq!(
            seg6local_flavored(end, FLAVOR_PSP | FLAVOR_USD, FLAVOR_PSP | FLAVOR_USD),
            "End (PSP, USD) [PSP, USD not in kernel]"
        );
        assert_eq!(
            seg6local_flavored(SidBehavior::EndX, FLAVOR_PSP, FLAVOR_PSP),
            "End.X (PSP) [PSP not in kernel]"
        );
        // A record left from an earlier flavor of this SID is not a
        // flavor it has now.
        assert_eq!(seg6local_flavored(end, FLAVOR_PSP, FLAVOR_USD), "End (PSP)");
    }

    /// A route line finds the flavors in the SID registry by the route's
    /// prefix; a static SID, which has no registry row, prints bare.
    #[tokio::test]
    async fn seg6local_text_reads_the_sid_registry() {
        use crate::rib::FLAVOR_USD;
        let mut rib = Rib::new(false).expect("rib");
        let mut end = sid("fcbb:bbbb:2::", SidBehavior::End, SidContext::None);
        end.flavors = FLAVOR_USD;
        rib.sids.insert(end.addr, end);

        let prefix: Ipv6Net = "fcbb:bbbb:2::/128".parse().unwrap();
        assert_eq!(seg6local_text(&rib, &prefix, SidBehavior::End), "End (USD)");
        // Same address, another behavior: not that registry SID.
        assert_eq!(
            seg6local_text(&rib, &prefix, SidBehavior::EndDT6),
            "End.DT6"
        );
        let other: Ipv6Net = "fcbb:bbbb:9::/128".parse().unwrap();
        assert_eq!(seg6local_text(&rib, &other, SidBehavior::End), "End");
    }

    /// The `show vrf` underlines sit under their headers; Router-ID's and
    /// Members' used to start two columns right.
    #[tokio::test]
    async fn vrf_show_underlines_each_column() {
        let rib = Rib::new(false).expect("rib");
        let out = vrf_show(&rib, Args(Default::default()), false);
        assert_underlined(&out, &["Name", "Table-ID", "Router-ID", "Members"]);
    }

    /// `show l2 neighbor` pads the State column, so Flags lines up.
    /// The state's derived Debug ignored the width: `Noarp 0x00`.
    #[tokio::test]
    async fn l2_neighbor_pads_the_state_column() {
        use crate::fib::message::FibNeighbor;
        use crate::rib::inst::NeighborKey;
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::neighbour::NeighbourState;
        let mut rib = Rib::new(false).expect("rib");
        let mac: crate::rib::MacAddr = "aa:bb:cc:dd:ee:01".parse().unwrap();
        rib.neighbors.insert(
            NeighborKey::Device {
                ifindex: 7,
                mac,
                vlan: None,
                src_vni: None,
                remote: None,
            },
            FibNeighbor {
                family: AddressFamily::Bridge,
                ifindex: 7,
                state: NeighbourState::Noarp,
                lladdr: Some(mac),
                ..Default::default()
            },
        );
        let out = l2_neighbor_show(&rib, Args(Default::default()), false);
        assert!(out.contains(" Noarp          0x00"), "{out}");
        assert_underlined(
            &out,
            &["MAC", "Interface", "VLAN", "VNI", "Dst", "State", "Flags"],
        );
    }

    /// The JSON names the FDB each row is in, and the fields its key has
    /// beyond the MAC and VLAN: a bridge row's bridge (its interface is
    /// the port), a device row's source VNI.
    #[tokio::test]
    async fn l2_neighbor_json_names_each_row_table() {
        use crate::fib::message::FibNeighbor;
        use crate::rib::inst::NeighborKey;
        use netlink_packet_route::AddressFamily;
        let mut rib = Rib::new(false).expect("rib");
        let mac: crate::rib::MacAddr = "aa:bb:cc:dd:ee:01".parse().unwrap();
        let row = |ifindex, src_vni| FibNeighbor {
            family: AddressFamily::Bridge,
            ifindex,
            lladdr: Some(mac),
            src_vni,
            ..Default::default()
        };
        rib.neighbors.insert(
            NeighborKey::Bridge {
                bridge: 3,
                mac,
                vlan: None,
            },
            FibNeighbor {
                master: Some(3),
                ..row(4, None)
            },
        );
        for src_vni in [None, Some(20)] {
            rib.neighbors.insert(
                NeighborKey::Device {
                    ifindex: 4,
                    mac,
                    vlan: None,
                    src_vni,
                    remote: None,
                },
                row(4, src_vni),
            );
        }
        let out = l2_neighbor_show(&rib, Args(Default::default()), true);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        let fields: Vec<_> = json["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["table"].as_str().unwrap().to_string(),
                    e["interface"].as_str().unwrap().to_string(),
                    e["bridge"].clone(),
                    e["src_vni"].clone(),
                )
            })
            .collect();
        assert_eq!(
            fields,
            [
                (
                    "bridge".into(),
                    "if#4".into(),
                    "if#3".into(),
                    serde_json::Value::Null
                ),
                (
                    "device".into(),
                    "if#4".into(),
                    serde_json::Value::Null,
                    serde_json::Value::Null
                ),
                (
                    "device".into(),
                    "if#4".into(),
                    serde_json::Value::Null,
                    20.into()
                ),
            ]
        );
    }

    /// A remote VTEP of an all-zero row is told apart by its port and
    /// interface as well as its address; the JSON names both, and leaves
    /// them null when the kernel reports the device's own.
    #[tokio::test]
    async fn l2_neighbor_json_names_a_remote_port_and_interface() {
        use crate::fib::message::FibNeighbor;
        use crate::rib::inst::FdbRemote;
        use crate::rib::inst::NeighborKey;
        use netlink_packet_route::AddressFamily;
        let mut rib = Rib::new(false).expect("rib");
        let mac: crate::rib::MacAddr = "00:00:00:00:00:00".parse().unwrap();
        let dst: Option<std::net::IpAddr> = Some("192.0.2.2".parse().unwrap());
        for (port, via) in [(None, None), (Some(4790), Some(5))] {
            rib.neighbors.insert(
                NeighborKey::Device {
                    ifindex: 4,
                    mac,
                    vlan: None,
                    src_vni: None,
                    remote: Some(FdbRemote {
                        dst,
                        port,
                        vni: None,
                        via,
                    }),
                },
                FibNeighbor {
                    family: AddressFamily::Bridge,
                    ifindex: 4,
                    lladdr: Some(mac),
                    dst,
                    port,
                    via,
                    ..Default::default()
                },
            );
        }
        let out = l2_neighbor_show(&rib, Args(Default::default()), true);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        let fields: Vec<_> = json["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["dst"].clone(), e["port"].clone(), e["via"].clone()))
            .collect();
        assert_eq!(
            fields,
            [
                (
                    "192.0.2.2".into(),
                    serde_json::Value::Null,
                    serde_json::Value::Null
                ),
                ("192.0.2.2".into(), 4790.into(), "if#5".into()),
            ]
        );
    }

    #[test]
    fn sid_show_surfaces_egress_protection_redirect() {
        let mut sids: BTreeMap<Ipv6Addr, Sid> = BTreeMap::new();
        let dt = sid(
            "2001:db8:a:2:fe00::",
            SidBehavior::EndDT46,
            SidContext::None,
        );
        sids.insert(dt.addr, dt);

        // No redirect → just the canonical row.
        let plain = sid_show_text(&sids, &BTreeMap::new());
        assert!(!plain.contains("redirect"), "plain: {plain}");

        // Redirected → an extra annotation line names the Mirror SID.
        let mut redirects: BTreeMap<Ipv6Addr, Ipv6Addr> = BTreeMap::new();
        let mirror: Ipv6Addr = "2001:db8:b:1::".parse().unwrap();
        redirects.insert("2001:db8:a:2:fe00::".parse().unwrap(), mirror);
        let out = sid_show_text(&sids, &redirects);
        assert!(out.contains("2001:db8:a:2:fe00::"), "SID row: {out}");
        assert!(
            out.contains("egress-protection redirect") && out.contains("2001:db8:b:1::"),
            "redirect annotation: {out}"
        );
    }

    #[test]
    fn nexthop_json_omits_backup_when_false() {
        // Default (primary) entries shouldn't carry a `backup` key —
        // keeps the schema unchanged for non-FRR routes.
        let nh = NexthopJson {
            address: Some("10.0.0.1".to_string()),
            interface: "eth0".to_string(),
            weight: Some(1),
            metric: Some(20),
            mpls_labels: vec![],
            backup: false,
        };
        let json = serde_json::to_string(&nh).unwrap();
        assert!(
            !json.contains("backup"),
            "primary nhop should not emit backup field: {json}"
        );
    }

    #[test]
    fn nexthop_json_emits_backup_when_true() {
        // TI-LFA repair entries inside Nexthop::List carry backup=true.
        let nh = NexthopJson {
            address: Some("10.0.0.5".to_string()),
            interface: "eth1".to_string(),
            weight: Some(1),
            metric: Some(21),
            mpls_labels: vec![],
            backup: true,
        };
        let json = serde_json::to_string(&nh).unwrap();
        assert!(
            json.contains("\"backup\":true"),
            "expected backup flag: {json}"
        );
    }

    #[test]
    fn fmt_label_stack_renders_braced_push_order() {
        // Single label: still braced for parity with multi-label.
        assert_eq!(fmt_label_stack(&[Label::Explicit(17003)]), "{ 17003 }");
        // Multi-label: order preserved (push order, top of stack
        // first — matches IOS-XR `labels imposed {L1 L2 L3}`).
        assert_eq!(
            fmt_label_stack(&[
                Label::Explicit(17010),
                Label::Explicit(24001),
                Label::Explicit(17003),
            ]),
            "{ 17010 24001 17003 }"
        );
        // Implicit-null renders as the label number in parentheses.
        assert_eq!(fmt_label_stack(&[Label::Implicit(3)]), "{ (3) }");
    }

    #[test]
    fn fmt_srv6_segs_renders_braced_comma_separated() {
        let one: Ipv6Addr = "fcbb:bb00:1::".parse().unwrap();
        assert_eq!(fmt_srv6_segs(&[one]), "{ fcbb:bb00:1:: }");
        let two: Ipv6Addr = "fcbb:bb00:2::".parse().unwrap();
        assert_eq!(
            fmt_srv6_segs(&[one, two]),
            "{ fcbb:bb00:1::, fcbb:bb00:2:: }"
        );
    }

    #[test]
    fn fmt_protection_role_distinguishes_primary_and_backup() {
        assert_eq!(fmt_protection_role(0), "Protected");
        assert_eq!(fmt_protection_role(1), "Backup (TI-LFA)");
        assert_eq!(fmt_protection_role(7), "Backup (TI-LFA)");
    }

    /// A path with no backup carries no protection role. Every plain
    /// Uni and Multi path used to read `, Protected`; only a primary
    /// with a backup and the backup itself are tagged.
    #[tokio::test]
    async fn detail_tags_only_protected_paths() {
        let rib = Rib::new(false).expect("rib");
        let uni = |addr: &str| NexthopUni {
            addr: addr.parse().unwrap(),
            ..Default::default()
        };
        let entry = |nexthop| RibEntry {
            nexthop,
            ..RibEntry::new(crate::rib::RibType::Ospf)
        };
        let mut buf = String::new();
        write_nexthop_blocks_v4(&mut buf, &rib, &entry(Nexthop::Uni(uni("10.0.0.2"))));
        assert!(buf.starts_with("    10.0.0.2, via unknown\n"), "{buf}");
        let multi = Nexthop::Multi(crate::rib::nexthop::NexthopMulti {
            nexthops: vec![uni("10.0.0.2"), uni("10.0.0.3")],
            ..Default::default()
        });
        let mut buf = String::new();
        write_nexthop_blocks_v6(&mut buf, &rib, &entry(multi));
        assert!(!buf.contains("Protected"), "{buf}");
        assert!(buf.contains("    10.0.0.3, via unknown\n"), "{buf}");
        // A primary and its backup still say which is which.
        let list = Nexthop::List(NexthopList {
            nexthops: vec![
                NexthopMember::Uni(uni("10.0.0.2")),
                NexthopMember::Uni(uni("10.0.0.3")),
            ],
        });
        let mut buf = String::new();
        write_nexthop_blocks_v4(&mut buf, &rib, &entry(list));
        assert!(buf.contains("10.0.0.2, via unknown, Protected\n"), "{buf}");
        assert!(
            buf.contains("10.0.0.3, via unknown, Backup (TI-LFA)\n"),
            "{buf}"
        );
    }

    /// A connected or kernel route names its interface in every view.
    /// Its `Nexthop::Link` holds 0 and the entry holds the interface;
    /// the JSON and detail views read the 0, as `"interface": "unknown"`
    /// and `directly attached via unknown`.
    #[tokio::test]
    async fn link_routes_name_their_interface() {
        use crate::rib::RibType;
        let mut rib = Rib::new(false).expect("rib");
        rib.links.insert(
            7,
            crate::rib::Link::from(crate::fib::message::FibLink {
                index: 7,
                name: "eth7".to_string(),
                mtu: 1500,
                ..Default::default()
            }),
        );
        let kernel = RibEntry {
            ifindex: 7,
            ..RibEntry::new(RibType::Kernel)
        };
        let connected = RibEntry {
            ifindex: 7,
            ..RibEntry::new(RibType::Connected)
        };
        let v4: Ipv4Net = "10.9.9.0/24".parse().unwrap();
        let v6: Ipv6Net = "2001:db8:9::/64".parse().unwrap();
        for e in [&kernel, &connected] {
            assert_eq!(
                rib_entry_to_json(&rib, &v4, e).nexthops[0].interface,
                "eth7"
            );
            assert_eq!(
                rib_entry_to_json_v6(&rib, &v6, e).nexthops[0].interface,
                "eth7"
            );
        }
        let detail = rib_entry_show_detail(&rib, &v4, &kernel);
        assert!(
            detail.contains("    directly attached via eth7\n"),
            "{detail}"
        );
        let detail = rib_entry_show_v6_detail(&rib, &v6, &kernel);
        assert!(
            detail.contains("    directly attached via eth7\n"),
            "{detail}"
        );
    }

    /// The legend lists only codes a route can carry: `S` is static.
    /// It also read `S - Stale route`, which no route line prints, and
    /// `ia - IS-IS inter area`, which IS-IS never sets: it keeps its
    /// levels apart and never leaks a route from one to the other.
    #[test]
    fn legend_has_no_stale_code() {
        assert!(!SHOW_HEADER.contains("Stale"), "{SHOW_HEADER}");
        assert!(SHOW_HEADER.contains("S - static"), "{SHOW_HEADER}");
        assert!(!SHOW_HEADER.contains("ia - "), "{SHOW_HEADER}");
        assert!(
            SHOW_HEADER.contains("L1/L2 - IS-IS level-1/2, B - BGP"),
            "{SHOW_HEADER}"
        );
    }

    /// A discard route reads as the kind it is in every view: the route
    /// list, the detail block and JSON, IPv4 and IPv6.
    #[tokio::test]
    async fn discard_routes_show_their_kind() {
        use crate::rib::RibType;
        let rib = Rib::new(false).expect("rib");
        let v4: Ipv4Net = "10.9.0.0/16".parse().unwrap();
        let v6: Ipv6Net = "2001:db8:100::/56".parse().unwrap();
        for (nexthop, word) in [
            (Nexthop::blackhole(0), "blackhole"),
            (Nexthop::unreachable(0), "unreachable"),
        ] {
            let mut e = RibEntry::new(RibType::DhcpClient);
            e.distance = 210;
            e.nexthop = nexthop;

            let line = rib_entry_show(&rib, &v4, &e, false).unwrap();
            let want = format!("10.9.0.0/16 [210/0] is a discard ({word}), ");
            assert!(line.contains(&want), "{line}");
            let line = rib_entry_show_v6(&rib, &v6, &e, false).unwrap();
            let want = format!("2001:db8:100::/56 [210/0] is a discard ({word}), ");
            assert!(line.contains(&want), "{line}");

            let block = format!("  Routing Descriptor Blocks\n    discard ({word})\n");
            let detail = rib_entry_show_detail(&rib, &v4, &e);
            assert!(detail.ends_with(&block), "{detail}");
            let detail = rib_entry_show_v6_detail(&rib, &v6, &e);
            assert!(detail.ends_with(&block), "{detail}");

            assert_eq!(rib_entry_to_json(&rib, &v4, &e).nexthops[0].interface, word);
            assert_eq!(
                rib_entry_to_json_v6(&rib, &v6, &e).nexthops[0].interface,
                word
            );
        }
    }

    /// Every `vrf` view names each route's VRF in JSON. With no name,
    /// the routes of every VRF used to run together in one list.
    #[tokio::test]
    async fn vrf_route_json_names_the_vrf() {
        use crate::rib::RibType;
        use std::collections::VecDeque;
        let mut rib = Rib::new(false).expect("rib");
        for (name, table_id, v4, v6) in [
            ("blue", 10, "10.1.0.0/24", "2001:db8:1::/64"),
            ("red", 20, "10.2.0.0/24", "2001:db8:2::/64"),
        ] {
            rib.vrfs.insert(
                name.to_string(),
                Vrf {
                    name: name.to_string(),
                    table_id,
                    ifindex: 0,
                    router_id: Ipv4Addr::UNSPECIFIED,
                    router_id_config: None,
                    mpls_ttl_propagate: None,
                    ipv4_import_rts: Default::default(),
                    ipv4_export_rts: Default::default(),
                    ipv6_import_rts: Default::default(),
                    ipv6_export_rts: Default::default(),
                    mup_import_rts: Default::default(),
                    mup_export_rts: Default::default(),
                    evpn_import_rts: Default::default(),
                    evpn_export_rts: Default::default(),
                },
            );
            let mut tables = VrfRibTables::new();
            let entry = || vec![RibEntry::new(RibType::Connected)];
            tables.table.insert(v4.parse().unwrap(), entry());
            tables.table_v6.insert(v6.parse().unwrap(), entry());
            rib.vrf_tables.insert(table_id, tables);
        }
        let args =
            |words: &[&str]| Args(words.iter().map(|w| w.to_string()).collect::<VecDeque<_>>());
        let vrfs = |out: String| -> Vec<(String, String)> {
            let v: serde_json::Value = serde_json::from_str(&out).expect(&out);
            v["routes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| {
                    (
                        r["prefix"].as_str().unwrap().to_string(),
                        r["vrf"].as_str().unwrap_or("-").to_string(),
                    )
                })
                .collect()
        };
        let pair = |p: &str, v: &str| (p.to_string(), v.to_string());
        assert_eq!(
            vrfs(rib_show_vrf(&rib, args(&[]), true)),
            [pair("10.1.0.0/24", "blue"), pair("10.2.0.0/24", "red")]
        );
        assert_eq!(
            vrfs(rib6_show_vrf_detail(&rib, args(&[]), true)),
            [
                pair("2001:db8:1::/64", "blue"),
                pair("2001:db8:2::/64", "red")
            ]
        );
        assert_eq!(
            vrfs(rib_show_vrf_prefix(&rib, args(&["red", "10.2.0.1"]), true)),
            [pair("10.2.0.0/24", "red")]
        );
        // The default table's JSON is unchanged.
        rib.table.insert(
            "10.9.0.0/24".parse().unwrap(),
            vec![RibEntry::new(RibType::Connected)],
        );
        assert_eq!(
            vrfs(rib_show(&rib, args(&[]), true)),
            [pair("10.9.0.0/24", "-")]
        );
    }

    #[test]
    fn list_continuation_prefix_aligns_bracket_and_backup_marker() {
        // Columns taken from the `L2 *> 10.0.0.0/24 [0/100] …` first line:
        // tag+space = 3 (`L2 `), `[` opens at column 18.
        let marker_col = "L2 ".len(); // 3
        let bracket_col = "L2 *> 10.0.0.0/24 ".len(); // 18

        // A backup path: `*? ` sits in the FIB-marker column, the bracket
        // re-aligns under the first line, and the metric is the path's own.
        let backup = list_continuation_prefix(marker_col, bracket_col, "*? ", 0, 1002);
        assert_eq!(backup, "   *?             [0/1002]");
        assert_eq!(backup.find('[').unwrap(), bracket_col);

        // An extra primary ECMP leg carries no marker, just an aligned
        // bracket.
        let primary = list_continuation_prefix(marker_col, bracket_col, "", 0, 100);
        assert_eq!(primary, "                  [0/100]");
        assert_eq!(primary.find('[').unwrap(), bracket_col);
    }

    /// A floating route is in the kernel member by member: the first
    /// line's `*` is the first member's, not the entry's, so a route
    /// running on its backup does not show its dead primary as installed.
    #[test]
    fn a_floating_route_marks_each_member_installed_on_its_own() {
        use super::super::nexthop::NexthopUni;
        use super::super::{NexthopList, NexthopMember};

        let member = |valid| {
            NexthopMember::Uni(NexthopUni {
                valid,
                ..Default::default()
            })
        };
        let floating = |primary, backup, fib| {
            let mut e = RibEntry::new(RibType::Static);
            e.nexthop = Nexthop::List(NexthopList {
                nexthops: vec![member(primary), member(backup)],
            });
            e.selected = true;
            e.fib = fib;
            e
        };
        let markers = |e: &RibEntry| {
            let Nexthop::List(list) = &e.nexthop else {
                unreachable!();
            };
            (route_markers(e), member_in_fib(e, &list.nexthops[1]))
        };
        assert_eq!(markers(&floating(true, true, true)), ("*>".into(), true));
        assert_eq!(markers(&floating(false, true, true)), (" >".into(), true));
        assert_eq!(markers(&floating(true, false, true)), ("*>".into(), false));
        // Not pushed yet: nothing is installed, whatever resolves.
        assert_eq!(markers(&floating(true, true, false)), (" >".into(), false));

        // Any other route keeps the entry's own marker.
        let mut e = RibEntry::new(RibType::Static);
        e.selected = true;
        e.fib = true;
        assert_eq!(route_markers(&e), "*>");
    }

    #[test]
    fn protocol_long_name_covers_routing_daemons() {
        use super::super::types::RibType;
        assert_eq!(protocol_long_name(RibType::Isis), "isis");
        assert_eq!(protocol_long_name(RibType::Bgp), "bgp");
        assert_eq!(protocol_long_name(RibType::Ospf), "ospf");
        assert_eq!(protocol_long_name(RibType::Connected), "connected");
        assert_eq!(protocol_long_name(RibType::Static), "static");
        assert_eq!(protocol_long_name(RibType::Other(42)), "unknown");
    }

    #[test]
    fn subtype_long_name_renders_ios_xr_descriptors() {
        use super::super::types::RibSubType;
        assert_eq!(subtype_long_name(&RibSubType::IsisLevel1), Some("level-1"));
        assert_eq!(subtype_long_name(&RibSubType::IsisLevel2), Some("level-2"));
        assert_eq!(subtype_long_name(&RibSubType::OspfIa), Some("inter-area"));
        assert_eq!(
            subtype_long_name(&RibSubType::OspfNssa1),
            Some("NSSA external type 1")
        );
        // Default + unrecognized: no suffix, so the `Known via` line
        // omits the `type ...` trailer.
        assert_eq!(subtype_long_name(&RibSubType::Default), None);
        assert_eq!(subtype_long_name(&RibSubType::Other(99)), None);
    }

    #[test]
    fn json_subtype_name_drops_isis_prefix() {
        use super::super::types::RibSubType;
        // IS-IS levels render bare in the JSON `subtype` field.
        assert_eq!(RibSubType::IsisLevel1.name(), "level1");
        assert_eq!(RibSubType::IsisLevel2.name(), "level2");
        // Other variants keep their lowercased debug name.
        assert_eq!(RibSubType::Default.name(), "default");
    }
}
