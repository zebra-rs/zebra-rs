//! Commit-time checks on leaf values the schema cannot constrain.
//!
//! A protocol's config callback cannot reject a value. By the time it
//! runs the commit has been dispatched, and its return is ignored. A
//! value the schema lets through therefore lands in the running config
//! while the protocol quietly keeps its previous setting. Any constraint
//! YANG cannot carry here is checked below, before anything is
//! dispatched: a step (YANG has none), or a decimal64 range or
//! `fraction-digits` (libyang extracts neither).

use std::collections::BTreeMap;
use std::net::IpAddr;

use bgp_packet::RouteDistinguisher;

use crate::bgp::ethernet_segment::check_es_esi;
use crate::bgp::max_prefix::SUPPORTED_FAMILY_NAMES;
use crate::bgp::vpws::check_service_id;
use crate::flex_algo::check_max_link_loss;
use crate::stamp::session::{check_loss_interval, check_loss_percent};

/// The E-Tree leaf-AC list (`router bgp afi-safi evpn etree
/// leaf-interface <name>`), as a callback path.
pub const ETREE_LEAF_PATH: &str = "/router/bgp/afi-safi/etree/leaf-interface";

/// The leaves that turn the cradle data plane on: the managed engine, or
/// the tee to an external one.
const CRADLE_ENABLED_PATHS: [&str; 2] = ["/system/ebpf/enabled", "/system/cradle/enabled"];

/// Whether a config line can carry a leaf [`etree_backend`] reads, so the
/// caller parses only those.
pub fn etree_backend_line(line: &str) -> bool {
    line.contains(" etree leaf-interface ")
        || line.starts_with("system ebpf enabled ")
        || line.starts_with("system cradle enabled ")
}

/// An E-Tree leaf AC needs the cradle data plane: only cradle keeps a leaf
/// from another leaf. The kernel bridge cannot drop by a remote MAC's
/// colour, and a leaf left unisolated is a leak of what E-Tree exists to
/// keep apart (RFC 8317 §7). `leaves` are a whole config's
/// [`etree_backend_line`]s as (callback path, arguments); the result is
/// one error per leaf AC when neither switch is on.
pub fn etree_backend(leaves: &[(String, Vec<String>)]) -> Vec<String> {
    let cradle = leaves.iter().any(|(path, args)| {
        CRADLE_ENABLED_PATHS.contains(&path.as_str())
            && args.last().map(String::as_str) == Some("true")
    });
    if cradle {
        return Vec::new();
    }
    leaves
        .iter()
        .filter(|(path, _)| path == ETREE_LEAF_PATH)
        .filter_map(|(_, args)| args.last())
        .map(|name| {
            format!(
                "etree leaf-interface {name}: E-Tree needs the cradle data plane \
                 (`system ebpf enabled` or `system cradle enabled`); the kernel \
                 bridge cannot keep leaves apart"
            )
        })
        .collect()
}

/// The IPv4 address list of an interface (`interface <name> ipv4
/// address <A.B.C.D/M>|dhcp`), as a callback path.
pub const IPV4_ADDRESS_PATH: &str = "/interface/ipv4/address";

/// Whether a config line can carry an entry [`address_dhcp_exclusive`]
/// reads, so the caller parses only those.
pub fn ipv4_address_line(line: &str) -> bool {
    line.starts_with("interface ") && line.contains(" ipv4 address ")
}

/// `interface <name> ipv4 address dhcp` leases the interface's address,
/// so it excludes a configured one on the same interface: an interface
/// is addressed by DHCP or statically, not both. This is the `must` on
/// the list in config.yang, which the schema library parses but does
/// not evaluate — a property of an interface's whole address list, not
/// of one line. `entries` are a whole config's [`ipv4_address_line`]s as
/// (callback path, arguments); the result is one error per interface
/// that has both, in the order the interfaces first appear.
pub fn address_dhcp_exclusive(entries: &[(String, Vec<String>)]) -> Vec<String> {
    // Interface name, whether it has `dhcp`, and its static addresses.
    let mut interfaces: Vec<(&str, bool, Vec<&str>)> = Vec::new();
    for (path, args) in entries {
        let [name, address] = args.as_slice() else {
            continue;
        };
        if path != IPV4_ADDRESS_PATH {
            continue;
        }
        let index = match interfaces.iter().position(|(n, ..)| n == name) {
            Some(index) => index,
            None => {
                interfaces.push((name, false, Vec::new()));
                interfaces.len() - 1
            }
        };
        let (_, dhcp, statics) = &mut interfaces[index];
        if address == "dhcp" {
            *dhcp = true;
        } else {
            statics.push(address);
        }
    }
    interfaces
        .into_iter()
        .filter(|(_, dhcp, statics)| *dhcp && !statics.is_empty())
        .map(|(name, _, statics)| {
            format!(
                "interface {name} ipv4 address: dhcp cannot be combined with a static \
                 address ({}); delete one or the other",
                statics.join(", ")
            )
        })
        .collect()
}

/// The callback paths [`dhcpv6_parameters_only_exclusive`] reads.
pub const IPV6_ADDRESS_PATH: &str = "/interface/ipv6/address";
pub const DHCPV6_PARAMETERS_ONLY_PATH: &str = "/interface/ipv6/dhcpv6-options/parameters-only";
pub const DHCPV6_PD_PATH: &str = "/interface/ipv6/dhcpv6-options/pd";

/// Whether a config line can carry an entry
/// [`dhcpv6_parameters_only_exclusive`] reads.
pub fn dhcpv6_mode_line(line: &str) -> bool {
    line.starts_with("interface ")
        && (line.contains(" ipv6 address dhcpv6")
            || line.contains(" ipv6 dhcpv6-options parameters-only")
            || line.contains(" ipv6 dhcpv6-options pd "))
}

/// `interface <name> ipv6 dhcpv6-options parameters-only` asks a DHCPv6
/// server for configuration and nothing to lease (an Information-request
/// carries no identity association), so it excludes `ipv6 address
/// dhcpv6` and `ipv6 dhcpv6-options pd` on the same interface: they are
/// different exchanges, and one client speaks one of them. `entries` are
/// a whole config's [`dhcpv6_mode_line`]s as (callback path, arguments);
/// the result is one error for each of the two an interface has beside
/// `parameters-only`, in the order the interfaces first appear.
pub fn dhcpv6_parameters_only_exclusive(entries: &[(String, Vec<String>)]) -> Vec<String> {
    #[derive(Default)]
    struct Modes {
        address: bool,
        pd: bool,
        parameters_only: bool,
    }
    let mut interfaces: Vec<(&str, Modes)> = Vec::new();
    for (path, args) in entries {
        let name = match (path.as_str(), args.as_slice()) {
            (IPV6_ADDRESS_PATH, [name, address]) if address == "dhcpv6" => name,
            (DHCPV6_PARAMETERS_ONLY_PATH, [name]) => name,
            // The list entry, or a leaf of it.
            (path, [name, ..]) if path.starts_with(DHCPV6_PD_PATH) => name,
            _ => continue,
        };
        let index = match interfaces.iter().position(|(n, _)| n == name) {
            Some(index) => index,
            None => {
                interfaces.push((name, Modes::default()));
                interfaces.len() - 1
            }
        };
        let modes = &mut interfaces[index].1;
        match path.as_str() {
            IPV6_ADDRESS_PATH => modes.address = true,
            DHCPV6_PARAMETERS_ONLY_PATH => modes.parameters_only = true,
            _ => modes.pd = true,
        }
    }
    let mut errors = Vec::new();
    for (name, modes) in interfaces {
        if !modes.parameters_only {
            continue;
        }
        if modes.address {
            errors.push(format!(
                "interface {name} ipv6: dhcpv6-options parameters-only asks for no address \
                 and cannot be combined with address dhcpv6; delete one or the other"
            ));
        }
        if modes.pd {
            errors.push(format!(
                "interface {name} ipv6: dhcpv6-options parameters-only asks for no prefix \
                 and cannot be combined with dhcpv6-options pd; delete one or the other"
            ));
        }
    }
    errors
}

/// The callback paths [`dhcpv6_pd_interfaces`] reads.
pub const DHCPV6_PD_LENGTH_PATH: &str = "/interface/ipv6/dhcpv6-options/pd/length";
pub const DHCPV6_PD_INTERFACE_PATH: &str = "/interface/ipv6/dhcpv6-options/pd/interface";
pub const DHCPV6_PD_SLA_ID_PATH: &str = "/interface/ipv6/dhcpv6-options/pd/interface/sla-id";

/// Whether a config line can carry an entry [`dhcpv6_pd_interfaces`]
/// reads.
pub fn dhcpv6_pd_line(line: &str) -> bool {
    line.starts_with("interface ") && line.contains(" ipv6 dhcpv6-options pd ")
}

/// What [`dhcpv6_pd_interfaces`] finds: what a commit is refused for,
/// and what it is only told.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PdFindings {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// `interface <name> ipv6 dhcpv6-options pd <id> interface <lan>` gives
/// `<lan>` one /64 of the prefix delegated to `<name>`: the one its
/// `sla-id` numbers, the first when it has none. `entries` are a whole
/// config's [`dhcpv6_pd_line`]s as (callback path, arguments). Refused,
/// in the order the delegations first appear:
///
/// - `<lan>` that is `<name>` itself: a delegated prefix must not number
///   the link it is delegated on (RFC 8415 §6.3);
/// - two interfaces of one delegation with the same `sla-id`: they would
///   share a /64, and each link needs its own.
///
/// And told, since only the server decides what it delegates: an
/// `sla-id` that a prefix of the `length` asked for has no room for. It
/// is looked at again against the prefix that is delegated (RFC 7084
/// WPD-3), and without a `length` there is nothing to compare it with.
pub fn dhcpv6_pd_interfaces(entries: &[(String, Vec<String>)]) -> PdFindings {
    #[derive(Default)]
    struct Delegation<'a> {
        length: Option<u8>,
        /// Each interface, and its `sla-id` when it has one.
        interfaces: Vec<(&'a str, Option<u32>)>,
    }
    let mut delegations: Vec<((&str, &str), Delegation)> = Vec::new();
    for (path, args) in entries {
        let [name, id, rest @ ..] = args.as_slice() else {
            continue;
        };
        if !path.starts_with(DHCPV6_PD_PATH) {
            continue;
        }
        let key = (name.as_str(), id.as_str());
        let index = match delegations.iter().position(|(k, _)| *k == key) {
            Some(index) => index,
            None => {
                delegations.push((key, Delegation::default()));
                delegations.len() - 1
            }
        };
        let delegation = &mut delegations[index].1;
        match (path.as_str(), rest) {
            (DHCPV6_PD_LENGTH_PATH, [length]) => delegation.length = length.parse().ok(),
            (DHCPV6_PD_INTERFACE_PATH, [lan]) => {
                if !delegation.interfaces.iter().any(|(n, _)| n == lan) {
                    delegation.interfaces.push((lan, None));
                }
            }
            (DHCPV6_PD_SLA_ID_PATH, [lan, sla_id]) => {
                let sla_id = sla_id.parse().ok();
                match delegation.interfaces.iter_mut().find(|(n, _)| n == lan) {
                    Some(interface) => interface.1 = sla_id,
                    None => delegation.interfaces.push((lan, sla_id)),
                }
            }
            _ => {}
        }
    }
    let mut findings = PdFindings::default();
    for ((name, id), delegation) in delegations {
        let at = format!("interface {name} ipv6 dhcpv6-options pd {id}");
        for (lan, _) in &delegation.interfaces {
            if *lan == name {
                findings.errors.push(format!(
                    "{at} interface {lan}: a delegated prefix cannot number the interface it \
                     is delegated on; name an interface behind this router"
                ));
            }
        }
        // Each sla-id once, with every interface that has it.
        let mut numbered: Vec<(u32, Vec<&str>)> = Vec::new();
        for (lan, sla_id) in &delegation.interfaces {
            let sla_id = sla_id.unwrap_or(0);
            match numbered.iter_mut().find(|(n, _)| *n == sla_id) {
                Some((_, interfaces)) => interfaces.push(lan),
                None => numbered.push((sla_id, vec![lan])),
            }
        }
        for (sla_id, interfaces) in numbered {
            if interfaces.len() > 1 {
                findings.errors.push(format!(
                    "{at}: interfaces {} have the same sla-id {sla_id}, which is one /64; \
                     give each its own",
                    interfaces.join(", ")
                ));
            }
        }
        let Some(length) = delegation.length else {
            continue;
        };
        let bits = 64u32.saturating_sub(length.into());
        for (lan, sla_id) in &delegation.interfaces {
            let sla_id = sla_id.unwrap_or(0);
            if u64::from(sla_id) >> bits != 0 {
                findings.warnings.push(format!(
                    "{at} interface {lan}: sla-id {sla_id} is beyond the {} /64s of a /{length}; \
                     the interface is numbered only if the server delegates a shorter prefix",
                    1u64 << bits
                ));
            }
        }
    }
    findings
}

/// Whether a config line can carry a leaf [`maximum_prefix`] reads.
pub fn maximum_prefix_line(line: &str) -> bool {
    line.contains(" maximum-prefix ")
}

/// A BGP `maximum-prefix` block must carry a `limit` and name a family it can
/// count. Either way the commit would otherwise leave the peer without the
/// limit the block asks for, or under a group's limit in place of a member's
/// `warning-only`. `leaves` are a whole config's [`maximum_prefix_line`]s as
/// (callback path, arguments); the result is one error per bad block.
pub fn maximum_prefix(leaves: &[(String, Vec<String>)]) -> Vec<String> {
    let mut blocks: BTreeMap<(&str, &str, &str), bool> = BTreeMap::new();
    for (path, args) in leaves {
        let Some((subtree, leaf)) = path
            .strip_prefix("/router/bgp/")
            .and_then(|rest| rest.split_once("/afi-safi/maximum-prefix/"))
        else {
            continue;
        };
        let [owner, family, ..] = args.as_slice() else {
            continue;
        };
        *blocks.entry((subtree, owner, family)).or_default() |= leaf == "limit";
    }
    let mut errors = Vec::new();
    for ((subtree, owner, family), has_limit) in blocks {
        let block = format!("{subtree} {owner} afi-safi {family} maximum-prefix");
        if !SUPPORTED_FAMILY_NAMES.contains(&family) {
            errors.push(format!(
                "{block}: not supported for this family; use one of {}",
                SUPPORTED_FAMILY_NAMES.join(", ")
            ));
        } else if !has_limit {
            errors.push(format!("{block}: needs `limit`"));
        }
    }
    errors
}

/// Whether a config line can carry a leaf [`vrf_srv6_function`] reads.
pub fn vrf_srv6_function_line(line: &str) -> bool {
    line.starts_with("router bgp vrf ") && line.contains(" segment-routing srv6 function ")
}

/// `router bgp vrf <name> segment-routing srv6 function <n>`: the End.DT46
/// SIDs of the VRFs are under one locator, so two VRFs with one function
/// would have one SID, and it decapsulates into one table. `leaves` are a
/// whole config's [`vrf_srv6_function_line`]s as (callback path,
/// arguments); the result is one error per function that several VRFs have.
pub fn vrf_srv6_function(leaves: &[(String, Vec<String>)]) -> Vec<String> {
    let mut functions: BTreeMap<u32, Vec<&str>> = BTreeMap::new();
    for (path, args) in leaves {
        if path != "/router/bgp/vrf/segment-routing/srv6/function" {
            continue;
        }
        let [vrf, function] = args.as_slice() else {
            continue;
        };
        if let Ok(function) = function.parse() {
            functions.entry(function).or_default().push(vrf);
        }
    }
    functions
        .into_iter()
        .filter(|(_, vrfs)| vrfs.len() > 1)
        .map(|(function, vrfs)| {
            format!(
                "router bgp: segment-routing srv6 function {function} is set for the VRFs {}; \
                 each VRF needs its own",
                vrfs.join(", ")
            )
        })
        .collect()
}

/// Whether a config line can carry a leaf [`vrf_rd`] reads.
pub fn vrf_rd_line(line: &str) -> bool {
    line.starts_with("router bgp vrf ") && line.contains(" rd ")
}

/// `router bgp vrf <name> rd <rd>`: the VPN and EVPN tables hold what a VRF
/// exports by its RD and the prefix, so two VRFs with one RD would replace
/// and withdraw each other's routes. `leaves` are a whole config's
/// [`vrf_rd_line`]s as (callback path, arguments); the result is one error
/// per RD that several VRFs have.
pub fn vrf_rd(leaves: &[(String, Vec<String>)]) -> Vec<String> {
    let mut rds: BTreeMap<RouteDistinguisher, Vec<&str>> = BTreeMap::new();
    for (path, args) in leaves {
        if path != "/router/bgp/vrf/rd" {
            continue;
        }
        let [vrf, rd] = args.as_slice() else {
            continue;
        };
        if let Ok(rd) = rd.parse() {
            rds.entry(rd).or_default().push(vrf);
        }
    }
    rds.into_iter()
        .filter(|(_, vrfs)| vrfs.len() > 1)
        .map(|(rd, vrfs)| {
            format!(
                "router bgp: rd {rd} is set for the VRFs {}; each VRF needs its own",
                vrfs.join(", ")
            )
        })
        .collect()
}

/// A leaf value check: `Err` holds the reason, shown after the line.
pub type ValueCheck = fn(&str) -> Result<(), String>;

/// Whether a config line can carry an entry [`static_discard_exclusive`]
/// reads.
pub fn static_discard_line(line: &str) -> bool {
    line.starts_with("router static ")
        && (line.contains(" nexthop blackhole") || line.contains(" nexthop unreachable"))
}

/// `router static [vrf <name>] ipv4|ipv6 route <prefix> nexthop
/// blackhole` and `nexthop unreachable` each make the route a discard
/// route, of one kind: silent, or answered with an ICMP Destination
/// Unreachable. A route is one or the other, so the two on one route
/// are refused. They are two entries of one list, which the schema
/// cannot hold apart. `entries` are a whole config's
/// [`static_discard_line`]s as (callback path, arguments); the result is
/// one error per route that has both, in the order the routes first
/// appear.
pub fn static_discard_exclusive(entries: &[(String, Vec<String>)]) -> Vec<String> {
    /// A route's prefix as the static config keys it: parsed, so that
    /// two spellings of one prefix are one route.
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    enum Prefix<'a> {
        Net(ipnet::IpNet),
        Text(&'a str),
    }
    struct Found<'a> {
        /// Where the route first appears, and as it was written there.
        order: usize,
        keys: &'a [String],
        blackhole: bool,
        unreachable: bool,
    }
    // Keyed by family, VRF and prefix. A config may hold thousands of
    // discard routes, and this runs with every commit: no list to scan.
    let mut routes: BTreeMap<(&str, Option<&str>, Prefix), Found> = BTreeMap::new();
    for (path, args) in entries {
        let Some(family) = path
            .strip_prefix("/router/static/")
            .and_then(|rest| rest.strip_suffix("/route/nexthop"))
        else {
            continue;
        };
        let Some((nexthop, keys)) = args.split_last() else {
            continue;
        };
        let (vrf, prefix) = match (family, keys) {
            ("ipv4" | "ipv6", [prefix]) => (None, prefix),
            ("vrf/ipv4" | "vrf/ipv6", [vrf, prefix]) => (Some(vrf.as_str()), prefix),
            _ => continue,
        };
        let (blackhole, unreachable) = match nexthop.as_str() {
            "blackhole" => (true, false),
            "unreachable" => (false, true),
            _ => continue,
        };
        let prefix = match prefix.parse() {
            Ok(net) => Prefix::Net(net),
            Err(_) => Prefix::Text(prefix),
        };
        let order = routes.len();
        let found = routes.entry((family, vrf, prefix)).or_insert(Found {
            order,
            keys,
            blackhole: false,
            unreachable: false,
        });
        found.blackhole |= blackhole;
        found.unreachable |= unreachable;
    }
    let mut both: Vec<_> = routes
        .into_iter()
        .filter(|(_, found)| found.blackhole && found.unreachable)
        .collect();
    both.sort_by_key(|(_, found)| found.order);
    both.into_iter()
        .map(|((family, ..), found)| {
            // `vrf/ipv4` with keys [vrf, prefix]; `ipv4` with [prefix].
            let route = match (family.strip_prefix("vrf/"), found.keys) {
                (Some(family), [vrf, prefix]) => format!("vrf {vrf} {family} route {prefix}"),
                (_, keys) => format!("{family} route {}", keys.join(" ")),
            };
            format!(
                "router static {route}: nexthop blackhole cannot be combined with nexthop \
                 unreachable; delete one or the other"
            )
        })
        .collect()
}

/// `interface <name> ipv6 dhcpv6-options duid`: 3 to 130 octets (RFC 8415
/// §11.1). The schema's pattern says what an octet looks like and that
/// there are three; it cannot count to 130.
fn check_duid(value: &str) -> Result<(), String> {
    match crate::dhcpc::ident::parse_duid(value) {
        Some(_) => Ok(()),
        None => Err("a DUID is 3 to 130 colon-separated hex octets".to_string()),
    }
}

/// The check for the leaf at `path`, the callback path with keys
/// removed (`/router/isis/interface/te-metric/…`), if it has one.
pub fn value_check(path: &str) -> Option<ValueCheck> {
    if path == "/router/isis/flex-algo/exclude-max-link-loss" {
        return Some(|v| check_max_link_loss(v).map(drop));
    }
    if path == "/interface/ipv6/dhcpv6-options/duid" {
        return Some(check_duid);
    }
    if let Some(leaf) = path.strip_prefix(KEY_LIFETIME) {
        return matches!(leaf, "/start-date-time" | "/end-date-time").then_some(|value| {
            crate::policy::keychain::config::parse_date_time(value)
                .map(drop)
                .map_err(|e| e.to_string())
        });
    }
    // `te-metric measurement loss`, in IS-IS, OSPFv2 and OSPFv3 alike.
    let (_, leaf) = path
        .strip_prefix("/router/")?
        .split_once("/te-metric/measurement/loss/")?;
    match leaf {
        "interval" => Some(|v| check_loss_interval(v).map(drop)),
        "minimum-change" | "accelerated-threshold" | "anomaly-threshold" | "reuse-threshold" => {
            Some(|v| check_loss_percent(v).map(drop))
        }
        _ => None,
    }
}

/// The check for a leaf at `path`, as for [`value_check`], whose values
/// an earlier release took unchecked. A commit setting a bad one is
/// refused like any other, but the startup config is only warned about,
/// as for the MPLS label checks (`config::label_check`): a file an earlier
/// release loaded must not leave the router unconfigured. The protocol's
/// setter ignores or bounds the legacy value instead.
pub fn startup_tolerant_check(path: &str) -> Option<ValueCheck> {
    match path {
        // Keep the uint32 schema so startup loads the old value. The
        // interface getters clamp it to the reserved 24-bit metric.
        "/router/isis/interface/metric"
        | "/router/isis/interface/multi-topology/metric"
        | "/router/isis/vrf/interface/metric" => Some(|value| {
            let max = crate::isis::graph::MAX_LINK_METRIC;
            if value.parse::<u32>().is_ok_and(|metric| metric <= max) {
                Ok(())
            } else {
                Err(format!(
                    "IS-IS link metric must be in 0..{max} (larger startup values are capped at {max})"
                ))
            }
        }),
        "/router/bgp/afi-safi/ethernet-segment/esi" => Some(|v| check_es_esi(v).map(drop)),
        "/router/bgp/afi-safi/vpws/local-service-id"
        | "/router/bgp/afi-safi/vpws/remote-service-id" => {
            Some(|v| check_service_id(v.parse().map_err(|_| "not a number")?))
        }
        // With `--feature insomnia` the name becomes the system's, and the
        // kernel takes 64 characters at most; the schema's pattern cannot
        // count, nor tell `r1..x` and `r1-` from a name. Without the feature
        // it is the same name, so the rule is the same. A startup name that
        // fails stays a label and is not applied (`rib::hostname`).
        "/system/hostname" => Some(crate::rib::hostname::valid),
        // An earlier release took `::/0`, and IS-IS sent it as Loc-Size
        // 0. A startup `/0` is not applied (`LocatorBuilder`).
        "/segment-routing/locator/prefix" => {
            Some(crate::rib::segment_routing::locator::check_prefix)
        }
        _ => None,
    }
}

/// The key of a `vrf` list, if `path` (a callback path, keys removed)
/// opens with one whose VRF names must not be `default`: the top-level
/// `vrf` list, and the per-VRF lists of the insomnia-enforced trees
/// (`service dhcp-server vrf <name>`, `vrrp vrf <name>`, …). Their first
/// key is that VRF's name.
fn names_a_vrf(path: &str) -> bool {
    path == "/vrf"
        || path.starts_with("/vrf/")
        || path
            .strip_prefix("/service/")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(_, rest)| rest == "vrf" || rest.starts_with("vrf/"))
        || path == "/vrrp/vrf"
        || path.starts_with("/vrrp/vrf/")
}

/// `default` names the global routing table wherever a VRF is named:
/// the `<feature> vrf <name>` lists keep it for their top level, and
/// insomnia names its per-VRF daemon instances and their VRF bindings
/// after it (`kea-dhcp4@default`). A VRF called `default` would collide
/// with all of these, so the VRF lists refuse the name. Startup-tolerant
/// like [`startup_tolerant_check`]: an earlier release took the name.
pub fn reserved_vrf(path: &str, keys: &[&str]) -> Result<(), String> {
    match keys.first() {
        Some(&"default") if names_a_vrf(path) => {
            Err("VRF name \"default\" is reserved for the global routing table".to_string())
        }
        _ => Ok(()),
    }
}

/// `rpki static <prefix> origin-as <as> max-length <n>`: what the
/// schema cannot say about a VRP. `path` is the callback path of a
/// line and `args` its keys and value, in order.
///
/// * The prefix has no host bits. `192.0.2.1/24` is not the prefix of
///   anything, and where it is a slip for `192.0.2.1/32` the VRP of the
///   whole /24 is not what was meant.
/// * The max-length is no shorter than the prefix and no longer than an
///   address of its family, as RFC 8210 §5.1 has it for a VRP from a
///   cache ("MUST NOT be less than the Prefix Length"). An entry outside
///   that range stands for no VRP, and the RPKI task would leave it out.
pub fn rpki_static(path: &str, args: &[&str]) -> Result<(), String> {
    if path != "/rpki/static" && !path.starts_with("/rpki/static/") {
        return Ok(());
    }
    // Words the schema's types let through and these do not parse are
    // not this check's to explain.
    let Some(net) = args.first().and_then(|w| w.parse::<ipnet::IpNet>().ok()) else {
        return Ok(());
    };
    if path == "/rpki/static" && net.addr() != net.network() {
        return Err(format!(
            "{net} has host bits set; the prefix is {}",
            net.trunc()
        ));
    }
    if path == "/rpki/static/origin-as/max-length"
        && let Some(len) = args.get(2).and_then(|w| w.parse::<u8>().ok())
        && !(net.prefix_len()..=net.max_prefix_len()).contains(&len)
    {
        return Err(format!(
            "max-length {len} must be between {} and {} for {net}",
            net.prefix_len(),
            net.max_prefix_len()
        ));
    }
    Ok(())
}

/// Whether a config line can carry a node [`rpki_aspa`] reads.
pub fn rpki_aspa_line(line: &str) -> bool {
    line.starts_with("rpki aspa ")
}

/// `rpki aspa customer <as> provider <as>`: what the schema cannot say
/// about an ASPA record. `leaves` are a whole config's
/// [`rpki_aspa_line`]s as (callback path, arguments); the result is one
/// error per customer AS whose entries are no record
/// (`rpki::check_aspa_record` has the rules: a customer AS that is not
/// AS 0, with a provider, not its own provider, and with provider 0
/// only alone).
///
/// The entries are taken by value, as the RPKI task takes them: `64496`
/// and `064496` are two entries of the list and one customer AS.
pub fn rpki_aspa(leaves: &[(String, Vec<String>)]) -> Vec<String> {
    let mut records: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (path, args) in leaves {
        let asn = |at: usize| args.get(at).and_then(|word| word.parse::<u32>().ok());
        match path.as_str() {
            "/rpki/aspa/customer" => {
                if let Some(customer) = asn(0) {
                    records.entry(customer).or_default();
                }
            }
            "/rpki/aspa/customer/provider" => {
                if let (Some(customer), Some(provider)) = (asn(0), asn(1)) {
                    records.entry(customer).or_default().push(provider);
                }
            }
            _ => {}
        }
    }
    records
        .into_iter()
        .filter_map(|(customer, mut providers)| {
            providers.sort_unstable();
            crate::rpki::check_aspa_record(customer, &providers)
                .err()
                .map(|why| format!("rpki aspa customer {customer}: {why}"))
        })
        .collect()
}

/// The callback path of a key's lifetime.
const KEY_LIFETIME: &str = "/key-chains/key-chain/key/lifetime/send-accept-lifetime";

/// Whether a config line can carry a node [`key_lifetime`] reads.
pub fn key_lifetime_line(line: &str) -> bool {
    line.starts_with("key-chains ") && line.contains(" send-accept-lifetime ")
}

/// The lifetime of a key of a key chain: what the schema cannot say. An
/// end, or a duration, needs a start, and the end is after it. `leaves`
/// are a whole config's [`key_lifetime_line`]s as (callback path,
/// arguments); the result is one error per key.
pub fn key_lifetime(leaves: &[(String, Vec<String>)]) -> Vec<String> {
    use crate::policy::keychain::config::parse_date_time;
    #[derive(Default)]
    struct Found<'a> {
        start: Option<&'a str>,
        duration: bool,
        end: Option<&'a str>,
    }
    let mut keys: BTreeMap<(&str, &str), Found> = BTreeMap::new();
    for (path, args) in leaves {
        let (Some(leaf), [chain, key, value]) = (path.strip_prefix(KEY_LIFETIME), &args[..]) else {
            continue;
        };
        let found = keys.entry((chain, key)).or_default();
        match leaf {
            "/start-date-time" => found.start = Some(value),
            "/duration" => found.duration = true,
            "/end-date-time" => found.end = Some(value),
            _ => {}
        }
    }
    keys.into_iter()
        .filter_map(|((chain, key), found)| {
            let why = match (found.start, found.end) {
                (None, Some(_)) => "end-date-time needs a start-date-time",
                (None, None) if found.duration => "duration needs a start-date-time",
                // Words that are no date are refused by themselves.
                (Some(start), Some(end))
                    if let (Ok(start), Ok(end)) =
                        (parse_date_time(start), parse_date_time(end))
                        && end <= start =>
                {
                    "end-date-time is not after start-date-time"
                }
                _ => return None,
            };
            Some(format!("key-chains key-chain {chain} key {key}: {why}"))
        })
        .collect()
}

/// Whether a config line can carry a node [`rpki_cache`] reads.
pub fn rpki_cache_line(line: &str) -> bool {
    line.starts_with("rpki cache ")
}

/// How many caches there can be: each has one bit of a VRP's sources
/// (`rpki::table::MAX_CACHES`).
const RPKI_MAX_CACHES: usize = 31;

/// `rpki cache <name> …`: what the schema cannot say about the list.
/// `leaves` are a whole config's [`rpki_cache_line`]s as (callback path,
/// arguments); the result is one error per finding.
///
/// * A cache is not named `static`: that is what the local
///   configuration is called where the sources of a VRP are listed.
/// * There are no more caches than a VRP has source bits for.
/// * The Expire interval is greater than the Refresh and the Retry
///   interval, as RFC 8210 §6 requires of a cache. An interval that is
///   not configured counts with its default, which is what the session
///   runs with until the cache has sent its own.
/// * `source-address` is of the family of `address`: a connection has
///   one family.
/// * `vrf` does not name `default`. No VRF has that name
///   ([`reserved_vrf`]); the global routing table is what a cache is
///   reached through when it has no `vrf`.
/// * `tcp-ao` names a key chain. Without one the cache would wait for
///   a key for ever: a cache with `tcp-ao` is not spoken to without it.
pub fn rpki_cache(leaves: &[(String, Vec<String>)]) -> Vec<String> {
    #[derive(Default)]
    struct Cache {
        // refresh, retry, expire, as configured.
        intervals: [Option<u32>; 3],
        address: Option<IpAddr>,
        source: Option<IpAddr>,
        vrf_default: bool,
        ao: bool,
        ao_key_chain: bool,
    }
    let mut caches: BTreeMap<&str, Cache> = BTreeMap::new();
    for (path, args) in leaves {
        let Some(leaf) = path.strip_prefix("/rpki/cache") else {
            continue;
        };
        let Some(name) = args.first() else {
            continue;
        };
        let cache = caches.entry(name).or_default();
        let word = args.get(1).map(String::as_str);
        let at = match leaf {
            "/refresh-interval" => 0,
            "/retry-interval" => 1,
            "/expire-interval" => 2,
            "/address" => {
                cache.address = word.and_then(|word| word.parse().ok());
                continue;
            }
            "/source-address" => {
                cache.source = word.and_then(|word| word.parse().ok());
                continue;
            }
            "/vrf" => {
                cache.vrf_default = word == Some("default");
                continue;
            }
            "/tcp-ao/key-chain" => {
                cache.ao_key_chain = true;
                continue;
            }
            _ => {
                cache.ao |= leaf == "/tcp-ao" || leaf.starts_with("/tcp-ao/");
                continue;
            }
        };
        cache.intervals[at] = word.and_then(|word| word.parse().ok());
    }
    let mut errors = Vec::new();
    if caches.contains_key("static") {
        errors.push(
            "rpki cache static: `static` names the local configuration (rpki static); \
             use another name"
                .to_string(),
        );
    }
    if caches.len() > RPKI_MAX_CACHES {
        errors.push(format!(
            "rpki cache: {} caches, {RPKI_MAX_CACHES} at most",
            caches.len()
        ));
    }
    for (name, cache) in caches {
        if let (Some(address), Some(source)) = (cache.address, cache.source)
            && address.is_ipv4() != source.is_ipv4()
        {
            errors.push(format!(
                "rpki cache {name}: source-address {source} is not of the address family \
                 of address {address}"
            ));
        }
        if cache.vrf_default {
            errors.push(format!(
                "rpki cache {name}: vrf default: no VRF has that name; \
                 without `vrf` the cache is reached through the global routing table"
            ));
        }
        if cache.ao && !cache.ao_key_chain {
            errors.push(format!("rpki cache {name}: tcp-ao needs a key-chain"));
        }
        let [refresh, retry, expire] = cache.intervals;
        let said = |value: Option<u32>, default: u32| match value {
            Some(value) => value.to_string(),
            None => format!("{default} (the default)"),
        };
        let expire_secs = expire.unwrap_or(7200);
        for (what, value, default) in [
            ("refresh-interval", refresh, 3600),
            ("retry-interval", retry, 600),
        ] {
            if expire_secs <= value.unwrap_or(default) {
                errors.push(format!(
                    "rpki cache {name}: expire-interval {} must be greater than {what} {}",
                    said(expire, 7200),
                    said(value, default)
                ));
            }
        }
    }
    errors
}

#[cfg(test)]
mod vrf_srv6_function_tests {
    use super::{vrf_srv6_function, vrf_srv6_function_line};

    #[test]
    fn a_function_is_one_vrfs() {
        let leaf = |vrf: &str, function: &str| {
            (
                "/router/bgp/vrf/segment-routing/srv6/function".to_string(),
                vec![vrf.to_string(), function.to_string()],
            )
        };
        let own = [leaf("blue", "4011"), leaf("red", "4012")];
        assert!(vrf_srv6_function(&own).is_empty());

        // As numbers: 04011 is 4011.
        let shared = [
            leaf("blue", "4011"),
            leaf("green", "1"),
            leaf("red", "04011"),
        ];
        assert_eq!(
            vrf_srv6_function(&shared),
            [
                "router bgp: segment-routing srv6 function 4011 is set for the VRFs blue, red; \
                 each VRF needs its own"
            ]
        );
        assert!(vrf_srv6_function_line(
            "router bgp vrf red segment-routing srv6 function 4011"
        ));
        assert!(!vrf_srv6_function_line(
            "router bgp segment-routing srv6 locator LOC1"
        ));
    }
}

#[cfg(test)]
mod rpki_aspa_tests {
    use super::{rpki_aspa, rpki_aspa_line};

    const NONE: [&str; 0] = [];

    /// `lines` (the words after `rpki aspa customer`) as the leaves the
    /// check is given.
    fn leaves(lines: &[&str]) -> Vec<(String, Vec<String>)> {
        lines
            .iter()
            .map(|line| {
                let mut words: Vec<String> = line.split_whitespace().map(String::from).collect();
                let path = match words.len() {
                    1 => "/rpki/aspa/customer".to_string(),
                    _ => format!("/rpki/aspa/customer/{}", words.remove(1)),
                };
                (path, words)
            })
            .collect()
    }

    #[test]
    fn only_rpki_aspa_lines_are_read() {
        assert!(rpki_aspa_line("rpki aspa customer 64496"));
        assert!(rpki_aspa_line("rpki aspa customer 64496 provider 0"));
        assert!(!rpki_aspa_line("rpki static 192.0.2.0/24"));
        assert!(!rpki_aspa_line("rpki cache aspa"));
        assert!(!rpki_aspa_line("router bgp rpki aspa customer 1"));
        let other = vec![("/rpki/cache/address".to_string(), vec!["0".to_string()])];
        assert_eq!(rpki_aspa(&other), NONE);
        assert_eq!(rpki_aspa(&[]), NONE);
    }

    #[test]
    fn a_record_is_checked_as_a_whole() {
        assert_eq!(
            rpki_aspa(&leaves(&[
                "64496",
                "64496 provider 64497",
                "64496 provider 64498",
                "64499",
                "64499 provider 0",
            ])),
            NONE
        );
        assert_eq!(
            rpki_aspa(&leaves(&[
                "64496",
                "64499 provider 0",
                "64499 provider 64497",
                "64500 provider 64497",
                "64500 provider 64500",
                "0 provider 64497",
            ])),
            [
                "rpki aspa customer 0: AS 0 is no customer AS",
                "rpki aspa customer 64496: no provider; \
                 `provider 0` is how a customer AS says that it has none",
                "rpki aspa customer 64499: provider 0 says that the AS has no provider; \
                 it does not go with provider 64497",
                "rpki aspa customer 64500: AS 64500 is not its own provider",
            ]
        );
        // By value: two spellings of a customer AS are one record.
        assert_eq!(
            rpki_aspa(&leaves(&["64496 provider 0", "064496 provider 64497"])),
            [
                "rpki aspa customer 64496: provider 0 says that the AS has no provider; \
              it does not go with provider 64497"
            ]
        );
        assert_eq!(
            rpki_aspa(&leaves(&["64496", "064496 provider 64497"])),
            NONE
        );
    }
}

#[cfg(test)]
mod rpki_cache_tests {
    use super::{rpki_cache, rpki_cache_line};

    fn leaves(lines: &[&str]) -> Vec<(String, Vec<String>)> {
        lines
            .iter()
            .map(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                match words.as_slice() {
                    [name] => ("/rpki/cache".to_string(), vec![name.to_string()]),
                    // A container under the cache, which has no value.
                    [name, node] => (format!("/rpki/cache/{node}"), vec![name.to_string()]),
                    [name, leaf, value] => (
                        format!("/rpki/cache/{leaf}"),
                        vec![name.to_string(), value.to_string()],
                    ),
                    _ => panic!("{line}"),
                }
            })
            .collect()
    }

    const NONE: [&str; 0] = [];

    #[test]
    fn only_cache_lines_are_read() {
        assert!(rpki_cache_line("rpki cache rtr1"));
        assert!(rpki_cache_line("rpki cache rtr1 expire-interval 600"));
        assert!(!rpki_cache_line("rpki static 192.0.2.0/24"));
        assert!(!rpki_cache_line("rpki tracing session"));
        assert!(!rpki_cache_line(
            "router bgp neighbor 192.0.2.1 description rpki cache "
        ));
        // A line of another subtree that got in is passed over.
        let other = vec![("/rpki/static".to_string(), vec!["192.0.2.0/24".to_string()])];
        assert_eq!(rpki_cache(&other), NONE);
        assert_eq!(rpki_cache(&[]), NONE);
    }

    #[test]
    fn expire_is_above_refresh_and_retry() {
        // Nothing configured: the defaults are a legal set.
        assert_eq!(
            rpki_cache(&leaves(&["rtr1", "rtr1 address 192.0.2.1"])),
            NONE
        );
        // One above passes, equal does not.
        assert_eq!(
            rpki_cache(&leaves(&[
                "rtr1 refresh-interval 900",
                "rtr1 retry-interval 900",
                "rtr1 expire-interval 901",
            ])),
            NONE
        );
        assert_eq!(
            rpki_cache(&leaves(&[
                "rtr1 refresh-interval 900",
                "rtr1 retry-interval 900",
                "rtr1 expire-interval 900",
            ])),
            [
                "rpki cache rtr1: expire-interval 900 must be greater than refresh-interval 900",
                "rpki cache rtr1: expire-interval 900 must be greater than retry-interval 900",
            ]
        );
        // Against the default of what is not configured.
        assert_eq!(
            rpki_cache(&leaves(&["rtr1 expire-interval 3600"])),
            [
                "rpki cache rtr1: expire-interval 3600 must be greater than \
              refresh-interval 3600 (the default)"
            ]
        );
        assert_eq!(rpki_cache(&leaves(&["rtr1 expire-interval 3601"])), NONE);
        // Each cache by itself, in the order of the names.
        assert_eq!(
            rpki_cache(&leaves(&[
                "rtr2 refresh-interval 7200",
                "rtr1 expire-interval 600",
                "rtr1 refresh-interval 60",
                "rtr3 retry-interval 600",
            ])),
            [
                "rpki cache rtr1: expire-interval 600 must be greater than \
                 retry-interval 600 (the default)",
                "rpki cache rtr2: expire-interval 7200 (the default) must be greater than \
                 refresh-interval 7200",
            ]
        );
    }

    #[test]
    fn the_name_and_the_number_of_caches() {
        assert_eq!(rpki_cache(&leaves(&["static"])).len(), 1);
        assert_eq!(rpki_cache(&leaves(&["static1", "Static"])), NONE);

        let names: Vec<String> = (0..32).map(|i| format!("c{i:02}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(rpki_cache(&leaves(&names[..31])), NONE);
        assert_eq!(
            rpki_cache(&leaves(&names)),
            ["rpki cache: 32 caches, 31 at most"]
        );
        // A cache counts once, however many lines it has.
        let mut lines = names[..31].to_vec();
        lines.extend(["c00 port 3323", "c00 retry-interval 5"]);
        assert_eq!(rpki_cache(&leaves(&lines)), NONE);
    }

    #[test]
    fn how_a_cache_is_reached() {
        // Each of them, as it can be.
        assert_eq!(
            rpki_cache(&leaves(&[
                "rtr1 address 192.0.2.1",
                "rtr1 source-address 192.0.2.9",
                "rtr1 vrf mgmt",
                "rtr1 tcp-ao",
                "rtr1 tcp-ao/key-chain RTR",
                "rtr1 tcp-ao/include-tcp-options false",
                "rtr2 address 2001:db8::1",
                "rtr2 source-address 2001:db8::9",
                // A leaf of `tcp-ao` without the line of `tcp-ao` itself.
                "rtr2 tcp-ao/key-chain RTR",
                // Nothing to be of the family of.
                "rtr3 source-address 192.0.2.9",
            ])),
            NONE
        );
        // The source address, in each direction.
        assert_eq!(
            rpki_cache(&leaves(&[
                "rtr1 source-address 2001:db8::9",
                "rtr1 address 192.0.2.1",
                "rtr2 address 2001:db8::1",
                "rtr2 source-address 192.0.2.9",
            ])),
            [
                "rpki cache rtr1: source-address 2001:db8::9 is not of the address family \
                 of address 192.0.2.1",
                "rpki cache rtr2: source-address 192.0.2.9 is not of the address family \
                 of address 2001:db8::1",
            ]
        );
        assert_eq!(
            rpki_cache(&leaves(&["rtr1 vrf default", "rtr2 vrf defaults"])),
            ["rpki cache rtr1: vrf default: no VRF has that name; \
              without `vrf` the cache is reached through the global routing table"]
        );
        // `tcp-ao` with no key chain, with or without its other leaf.
        assert_eq!(
            rpki_cache(&leaves(&[
                "rtr1 tcp-ao",
                "rtr2 tcp-ao/include-tcp-options false",
                "rtr3 tcp-ao",
                "rtr3 tcp-ao/key-chain RTR",
            ])),
            [
                "rpki cache rtr1: tcp-ao needs a key-chain",
                "rpki cache rtr2: tcp-ao needs a key-chain",
            ]
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{maximum_prefix, maximum_prefix_line};

    fn max_prefix_leaf(subtree: &str, name: &str, args: &[&str]) -> (String, Vec<String>) {
        (
            format!("/router/bgp/{subtree}/afi-safi/maximum-prefix/{name}"),
            args.iter().map(|a| a.to_string()).collect(),
        )
    }

    #[test]
    fn maximum_prefix_needs_a_limit_and_a_family_it_counts() {
        let ok = [
            max_prefix_leaf("neighbor", "limit", &["10.0.0.1", "ipv4", "10"]),
            max_prefix_leaf("neighbor", "warning-only", &["10.0.0.1", "ipv4"]),
            max_prefix_leaf("neighbor-group", "limit", &["G", "ipv6", "10"]),
        ];
        assert_eq!(maximum_prefix(&ok), Vec::<String>::new());

        let no_limit = [max_prefix_leaf(
            "neighbor",
            "warning-only",
            &["10.0.0.1", "ipv4"],
        )];
        let errors = maximum_prefix(&no_limit);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("needs `limit`"), "{errors:?}");

        for family in ["vpnv4", "label-v6", "evpn"] {
            let block = [max_prefix_leaf(
                "neighbor-group",
                "limit",
                &["G", family, "10"],
            )];
            let errors = maximum_prefix(&block);
            assert_eq!(errors.len(), 1);
            assert!(errors[0].contains("not supported"), "{errors:?}");
        }
    }

    #[test]
    fn maximum_prefix_reads_the_lines_that_can_carry_a_block() {
        assert!(maximum_prefix_line(
            "router bgp neighbor 10.0.0.1 afi-safi ipv4 maximum-prefix warning-only"
        ));
        assert!(!maximum_prefix_line("router bgp global as 65000"));
    }

    use super::*;

    #[test]
    fn default_is_not_a_vrf_name() {
        for (path, keys) in [
            ("/vrf", vec!["default"]),
            ("/vrf/table-id", vec!["default", "10"]),
            (
                "/service/dhcp-server/vrf/pool/subnet-id",
                vec!["default", "LAN", "1"],
            ),
            (
                "/service/dhcpv6-relay/vrf/listen-interface",
                vec!["default", "eth1"],
            ),
            ("/vrrp/vrf/group/vrid", vec!["default", "WAN", "10"]),
        ] {
            assert!(reserved_vrf(path, &keys).is_err(), "{path} {keys:?}");
        }
        for (path, keys) in [
            ("/vrf", vec!["red"]),
            (
                "/service/dhcp-server/vrf/pool/subnet-id",
                vec!["red", "default", "1"],
            ),
            // Not a VRF list: a pool may be called anything.
            ("/service/dhcp-server/pool/subnet-id", vec!["default", "1"]),
            ("/interface/description", vec!["default", "x"]),
        ] {
            assert!(reserved_vrf(path, &keys).is_ok(), "{path} {keys:?}");
        }
    }

    #[test]
    fn loss_leaves_are_checked_in_every_igp() {
        for prefix in [
            "/router/isis/interface",
            "/router/ospf/area/interface",
            "/router/ospfv3/area/interface",
        ] {
            let path = format!("{prefix}/te-metric/measurement/loss/interval");
            let check = value_check(&path).expect(&path);
            assert!(check("60").is_ok());
            assert!(check("45").is_err(), "{path}");
            for leaf in [
                "minimum-change",
                "accelerated-threshold",
                "anomaly-threshold",
                "reuse-threshold",
            ] {
                let path = format!("{prefix}/te-metric/measurement/loss/{leaf}");
                let check = value_check(&path).expect(&path);
                assert!(check("0.5").is_ok());
                assert!(check("100.5").is_err(), "{path}");
            }
        }
        // Leaves YANG already bounds need nothing more.
        assert!(
            value_check("/router/isis/interface/te-metric/measurement/loss/threshold").is_none()
        );
        assert!(value_check("/router/isis/interface/te-metric/measurement/interval").is_none());
    }

    /// The link-loss constraint is bounded by what the wire can carry,
    /// 50.331642 %, not 100 %.
    #[test]
    fn flex_algo_max_link_loss_is_checked() {
        let check = value_check("/router/isis/flex-algo/exclude-max-link-loss").expect("checked");
        assert!(check("5").is_ok());
        assert!(check("50.331642").is_ok());
        assert!(check("50.331643").is_err());
        assert!(check("5.1234567").is_err());
    }

    fn leaf(path: &str, args: &[&str]) -> (String, Vec<String>) {
        (
            path.to_string(),
            args.iter().map(|a| a.to_string()).collect(),
        )
    }

    /// A leaf AC is refused unless the cradle data plane is on, through
    /// either switch, and set to true rather than merely present.
    #[test]
    fn etree_leaf_needs_cradle() {
        let leaf_ac = leaf(ETREE_LEAF_PATH, &["evpn", "ce1"]);
        let errors = etree_backend(std::slice::from_ref(&leaf_ac));
        assert_eq!(errors.len(), 1);
        assert!(
            errors[0].starts_with("etree leaf-interface ce1:"),
            "{errors:?}"
        );
        for path in CRADLE_ENABLED_PATHS {
            assert!(etree_backend(&[leaf_ac.clone(), leaf(path, &["true"])]).is_empty());
            assert_eq!(
                etree_backend(&[leaf_ac.clone(), leaf(path, &["false"])]).len(),
                1,
                "{path} false"
            );
        }
        // No leaf AC, nothing to refuse.
        assert!(etree_backend(&[leaf("/system/ebpf/enabled", &["false"])]).is_empty());
        assert!(etree_backend_line(
            "router bgp afi-safi evpn etree leaf-interface ce1"
        ));
        assert!(etree_backend_line("system ebpf enabled true"));
        assert!(etree_backend_line("system cradle enabled true"));
        assert!(!etree_backend_line("system cradle grpc-endpoint unix:x"));
    }

    /// A DUID is checked at commit for what the schema's pattern cannot
    /// say: how many octets it may have.
    #[test]
    fn a_duid_is_three_to_130_octets() {
        let check = value_check("/interface/ipv6/dhcpv6-options/duid").expect("a check");
        assert!(check("00:03:01").is_ok());
        assert!(check(&vec!["ab"; 130].join(":")).is_ok());
        for bad in ["00:03", &vec!["ab"; 131].join(":"), "00:03:0g", "000301"] {
            assert_eq!(
                check(bad),
                Err("a DUID is 3 to 130 colon-separated hex octets".to_string()),
                "{bad}"
            );
        }
        assert!(value_check("/interface/ipv6/dhcpv6-options/rapid-commit").is_none());
    }

    /// `parameters-only` and `address dhcpv6` exclude each other on one
    /// interface, and only there; other addresses and other options are
    /// not counted.
    #[test]
    fn dhcpv6_parameters_only_excludes_an_address() {
        let address = |name: &str, value: &str| leaf(IPV6_ADDRESS_PATH, &[name, value]);
        let only = |name: &str| leaf(DHCPV6_PARAMETERS_ONLY_PATH, &[name]);
        let check = dhcpv6_parameters_only_exclusive;

        // Either alone, and beside what is not the other.
        assert!(check(&[address("eth0", "dhcpv6")]).is_empty());
        assert!(check(&[only("eth0")]).is_empty());
        assert!(check(&[only("eth0"), address("eth0", "autoconf")]).is_empty());
        assert!(check(&[only("eth0"), address("eth0", "2001:db8::1/64")]).is_empty());
        assert!(check(&[only("eth0"), address("eth1", "dhcpv6")]).is_empty());
        assert!(
            check(&[
                address("eth0", "dhcpv6"),
                leaf("/interface/ipv6/dhcpv6-options/rapid-commit", &["eth0"]),
            ])
            .is_empty()
        );

        // Both on one interface, in either order; one error per
        // interface, the clean one left out.
        let refused = |name: &str| {
            format!(
                "interface {name} ipv6: dhcpv6-options parameters-only asks for no address \
                 and cannot be combined with address dhcpv6; delete one or the other"
            )
        };
        assert_eq!(
            check(&[address("eth0", "dhcpv6"), only("eth0")]),
            [refused("eth0")]
        );
        assert_eq!(
            check(&[
                only("eth2"),
                address("eth1", "dhcpv6"),
                only("eth0"),
                address("eth2", "dhcpv6"),
                address("eth0", "dhcpv6"),
            ]),
            [refused("eth2"), refused("eth0")]
        );
        // A delegation is something leased too: its list entry, or a
        // leaf of it, beside `parameters-only`.
        let pd = |name: &str| leaf(DHCPV6_PD_PATH, &[name, "0"]);
        let length = |name: &str| {
            leaf(
                "/interface/ipv6/dhcpv6-options/pd/length",
                &[name, "0", "56"],
            )
        };
        let no_prefix = |name: &str| {
            format!(
                "interface {name} ipv6: dhcpv6-options parameters-only asks for no prefix \
                 and cannot be combined with dhcpv6-options pd; delete one or the other"
            )
        };
        assert!(check(&[pd("eth0"), length("eth0")]).is_empty());
        assert!(check(&[pd("eth0"), address("eth0", "dhcpv6")]).is_empty());
        assert!(check(&[pd("eth0"), only("eth1")]).is_empty());
        assert_eq!(check(&[pd("eth0"), only("eth0")]), [no_prefix("eth0")]);
        assert_eq!(check(&[only("eth0"), length("eth0")]), [no_prefix("eth0")]);
        assert_eq!(
            check(&[pd("eth0"), only("eth0"), address("eth0", "dhcpv6")]),
            [refused("eth0"), no_prefix("eth0")]
        );
        // The lines it reads, and no others.
        assert!(dhcpv6_mode_line("interface eth0 ipv6 address dhcpv6"));
        assert!(dhcpv6_mode_line("interface eth0 ipv6 dhcpv6-options pd 0"));
        assert!(dhcpv6_mode_line(
            "interface eth0 ipv6 dhcpv6-options pd 0 length 56"
        ));
        assert!(dhcpv6_mode_line(
            "interface eth0 ipv6 dhcpv6-options parameters-only"
        ));
        assert!(!dhcpv6_mode_line("interface eth0 ipv6 address autoconf"));
        assert!(!dhcpv6_mode_line(
            "interface eth0 ipv6 dhcpv6-options rapid-commit"
        ));
        assert!(!dhcpv6_mode_line(
            "service dhcpv6-server interface eth0 ipv6 address dhcpv6"
        ));
    }

    /// The interfaces of a delegation: none is the one the prefix is
    /// delegated on, each has a /64 of its own, and an `sla-id` beyond
    /// the `length` asked for is only told.
    #[test]
    fn the_interfaces_of_a_delegation_are_checked() {
        const PD: &str = "/interface/ipv6/dhcpv6-options/pd";
        let pd = |name: &str, id: &str| leaf(PD, &[name, id]);
        let length = |name: &str, id: &str, n: &str| leaf(DHCPV6_PD_LENGTH_PATH, &[name, id, n]);
        let lan =
            |name: &str, id: &str, lan: &str| leaf(DHCPV6_PD_INTERFACE_PATH, &[name, id, lan]);
        let sla = |name: &str, id: &str, lan: &str, n: &str| {
            leaf(DHCPV6_PD_SLA_ID_PATH, &[name, id, lan, n])
        };
        let host = |name: &str, id: &str, lan: &str| {
            let path = "/interface/ipv6/dhcpv6-options/pd/interface/address";
            leaf(path, &[name, id, lan, "1"])
        };
        let check = dhcpv6_pd_interfaces;
        let clean = PdFindings::default();

        // A delegation alone, with one interface, and with several that
        // each have their own /64: the first for the one that names none.
        assert_eq!(check(&[pd("wan0", "1"), length("wan0", "1", "56")]), clean);
        assert_eq!(check(&[pd("wan0", "1"), lan("wan0", "1", "lan0")]), clean);
        assert_eq!(
            check(&[
                pd("wan0", "1"),
                lan("wan0", "1", "lan0"),
                host("wan0", "1", "lan0"),
                lan("wan0", "1", "lan1"),
                sla("wan0", "1", "lan1", "1"),
                sla("wan0", "1", "lan2", "2"),
            ]),
            clean
        );
        // The same sla-id under another delegation, or on another
        // upstream interface, is another prefix's /64; and one interface
        // may be numbered from two delegations.
        assert_eq!(
            check(&[
                lan("wan0", "1", "lan0"),
                lan("wan0", "2", "lan0"),
                lan("wan1", "1", "lan0"),
                lan("wan1", "1", "wan0"),
                sla("wan1", "1", "wan0", "1"),
            ]),
            clean
        );

        // The interface the prefix is delegated on.
        let found = check(&[lan("wan0", "1", "lan0"), sla("wan0", "1", "wan0", "1")]);
        assert_eq!(
            found.errors,
            [
                "interface wan0 ipv6 dhcpv6-options pd 1 interface wan0: a delegated prefix \
              cannot number the interface it is delegated on; name an interface behind this \
              router"
            ]
        );
        // One /64 for two interfaces: said or by default, in whichever
        // order the lines come, every interface named, once.
        let same = |id: &str, interfaces: &str, n: u32| {
            format!(
                "interface wan0 ipv6 dhcpv6-options pd {id}: interfaces {interfaces} have the \
                 same sla-id {n}, which is one /64; give each its own"
            )
        };
        let found = check(&[lan("wan0", "1", "lan0"), lan("wan0", "1", "lan1")]);
        assert_eq!(found.errors, [same("1", "lan0, lan1", 0)]);
        let found = check(&[
            sla("wan0", "1", "lan0", "5"),
            lan("wan0", "1", "lan1"),
            lan("wan0", "7", "lan3"),
            sla("wan0", "7", "lan4", "0"),
            lan("wan0", "1", "lan0"),
            sla("wan0", "1", "lan1", "5"),
            lan("wan0", "1", "lan2"),
            sla("wan0", "1", "lan2", "5"),
        ]);
        assert_eq!(
            found.errors,
            [same("1", "lan0, lan1, lan2", 5), same("7", "lan3, lan4", 0)]
        );
        assert!(found.warnings.is_empty());

        // Beyond the length asked for: told, not refused, and only when
        // a length is asked for.
        let beyond = |lan: &str, n: u32, count: u64, length: u8| {
            format!(
                "interface wan0 ipv6 dhcpv6-options pd 1 interface {lan}: sla-id {n} is beyond \
                 the {count} /64s of a /{length}; the interface is numbered only if the server \
                 delegates a shorter prefix"
            )
        };
        let interfaces = [
            lan("wan0", "1", "lan0"),
            sla("wan0", "1", "lan1", "255"),
            sla("wan0", "1", "lan2", "256"),
        ];
        assert_eq!(check(&interfaces), clean);
        let mut hinted = interfaces.to_vec();
        hinted.push(length("wan0", "1", "56"));
        let found = check(&hinted);
        assert!(found.errors.is_empty(), "{found:?}");
        assert_eq!(found.warnings, [beyond("lan2", 256, 256, 56)]);
        *hinted.last_mut().unwrap() = length("wan0", "1", "64");
        assert_eq!(
            check(&hinted).warnings,
            [beyond("lan1", 255, 1, 64), beyond("lan2", 256, 1, 64)]
        );
        *hinted.last_mut().unwrap() = length("wan0", "1", "32");
        assert_eq!(check(&hinted), clean);

        // The lines it reads, and no others.
        assert!(dhcpv6_pd_line("interface wan0 ipv6 dhcpv6-options pd 1"));
        assert!(dhcpv6_pd_line(
            "interface wan0 ipv6 dhcpv6-options pd 1 interface lan0 sla-id 1"
        ));
        assert!(!dhcpv6_pd_line("interface wan0 ipv6 address dhcpv6"));
        assert!(!dhcpv6_pd_line(
            "service dhcpv6-server interface wan0 ipv6 dhcpv6-options pd 1"
        ));
    }

    /// `address dhcp` and a static address exclude each other on one
    /// interface, and only there: other interfaces, and the IPv6 list,
    /// are not counted.
    #[test]
    fn address_dhcp_excludes_a_static_address() {
        let v4 = |name: &str, address: &str| leaf(IPV4_ADDRESS_PATH, &[name, address]);

        // Either alone, on any number of interfaces.
        assert!(address_dhcp_exclusive(&[v4("eth0", "dhcp")]).is_empty());
        assert!(
            address_dhcp_exclusive(&[v4("eth0", "10.0.0.1/24"), v4("eth0", "10.0.0.2/24")])
                .is_empty()
        );
        assert!(
            address_dhcp_exclusive(&[v4("eth0", "dhcp"), v4("eth1", "10.0.0.1/24")]).is_empty()
        );
        // An IPv6 address is no IPv4 static address.
        assert!(
            address_dhcp_exclusive(&[
                v4("eth0", "dhcp"),
                leaf("/interface/ipv6/address", &["eth0", "2001:db8::1/64"]),
            ])
            .is_empty()
        );

        // Both on one interface, in either order, every static named.
        for entries in [
            vec![
                v4("eth0", "10.0.0.1/24"),
                v4("eth0", "10.0.0.2/24"),
                v4("eth0", "dhcp"),
            ],
            vec![
                v4("eth0", "dhcp"),
                v4("eth0", "10.0.0.1/24"),
                v4("eth0", "10.0.0.2/24"),
            ],
        ] {
            assert_eq!(
                address_dhcp_exclusive(&entries),
                [
                    "interface eth0 ipv4 address: dhcp cannot be combined with a static \
                     address (10.0.0.1/24, 10.0.0.2/24); delete one or the other"
                ]
            );
        }

        // One error per interface, the clean one left out.
        let errors = address_dhcp_exclusive(&[
            v4("eth0", "dhcp"),
            v4("eth0", "10.0.0.1/24"),
            v4("eth1", "dhcp"),
            v4("eth2", "dhcp"),
            v4("eth2", "10.2.0.1/24"),
        ]);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].starts_with("interface eth0 "), "{errors:?}");
        assert!(errors[1].starts_with("interface eth2 "), "{errors:?}");

        assert!(ipv4_address_line("interface eth0 ipv4 address dhcp"));
        assert!(ipv4_address_line("interface eth0 ipv4 address 10.0.0.1/24"));
        assert!(!ipv4_address_line(
            "interface eth0 ipv6 address 2001:db8::1/64"
        ));
        assert!(!ipv4_address_line(
            "interface eth0 ipv4 dhcp-options host-name edge1"
        ));
    }

    /// A static route is a blackhole or an unreachable route, not both:
    /// per route, per family and per VRF. A discard keyword beside an
    /// address is not this check's business.
    #[test]
    fn a_static_route_takes_one_discard_keyword() {
        let v4 = |prefix: &str, nexthop: &str| {
            leaf("/router/static/ipv4/route/nexthop", &[prefix, nexthop])
        };
        let v6 = |prefix: &str, nexthop: &str| {
            leaf("/router/static/ipv6/route/nexthop", &[prefix, nexthop])
        };
        let vrf = |name: &str, prefix: &str, nexthop: &str| {
            leaf(
                "/router/static/vrf/ipv4/route/nexthop",
                &[name, prefix, nexthop],
            )
        };

        // Either alone, each on its own route, and beside an address.
        assert!(static_discard_exclusive(&[v4("10.0.0.0/8", "blackhole")]).is_empty());
        assert!(static_discard_exclusive(&[v4("10.0.0.0/8", "unreachable")]).is_empty());
        assert!(
            static_discard_exclusive(&[
                v4("10.0.0.0/8", "blackhole"),
                v4("10.1.0.0/16", "unreachable"),
                v4("10.1.0.0/16", "192.0.2.1"),
            ])
            .is_empty()
        );
        // The same prefix in another family, another VRF or the default
        // one is another route. So is a label's nexthop.
        assert!(
            static_discard_exclusive(&[
                vrf("blue", "10.0.0.0/8", "blackhole"),
                vrf("red", "10.0.0.0/8", "unreachable"),
                v4("10.0.0.0/8", "unreachable"),
                leaf(
                    "/router/static/vrf/ipv6/route/nexthop",
                    &["blue", "10.0.0.0/8", "unreachable"]
                ),
                leaf("/router/static/mpls/label/nexthop", &["100", "blackhole"]),
                leaf("/router/static/mpls/label/nexthop", &["100", "unreachable"]),
            ])
            .is_empty()
        );
        // Nor a leaf below the entry.
        assert!(
            static_discard_exclusive(&[
                v4("10.0.0.0/8", "blackhole"),
                leaf(
                    "/router/static/ipv4/route/nexthop/metric",
                    &["10.0.0.0/8", "unreachable"]
                ),
            ])
            .is_empty()
        );

        // Both on one route, in either order.
        for entries in [
            vec![
                v4("10.0.0.0/8", "blackhole"),
                v4("10.0.0.0/8", "unreachable"),
            ],
            vec![
                v4("10.0.0.0/8", "unreachable"),
                v4("10.0.0.0/8", "blackhole"),
            ],
        ] {
            assert_eq!(
                static_discard_exclusive(&entries),
                [
                    "router static ipv4 route 10.0.0.0/8: nexthop blackhole cannot be \
                  combined with nexthop unreachable; delete one or the other"
                ]
            );
        }
        // Two spellings of one prefix are one route, as the static
        // config has it; the error names it as it was first written.
        assert_eq!(
            static_discard_exclusive(&[
                v6("2001:0db8::/32", "blackhole"),
                v6("2001:db8::/32", "unreachable"),
            ]),
            [
                "router static ipv6 route 2001:0db8::/32: nexthop blackhole cannot be \
              combined with nexthop unreachable; delete one or the other"
            ]
        );
        // A prefix with host bits is another key there, and here.
        assert!(
            static_discard_exclusive(&[
                v4("10.0.0.0/8", "blackhole"),
                v4("10.0.0.1/8", "unreachable"),
            ])
            .is_empty()
        );
        // One error per route, in the order the routes first appear (not
        // the order of their keys), the VRF named.
        assert_eq!(
            static_discard_exclusive(&[
                vrf("blue", "10.0.0.0/8", "blackhole"),
                v6("2001:db8::/32", "unreachable"),
                v4("10.9.0.0/16", "blackhole"),
                v4("10.1.0.0/16", "unreachable"),
                v6("2001:db8::/32", "blackhole"),
                v4("10.1.0.0/16", "blackhole"),
                vrf("blue", "10.0.0.0/8", "unreachable"),
            ]),
            [
                "router static vrf blue ipv4 route 10.0.0.0/8: nexthop blackhole cannot be \
                 combined with nexthop unreachable; delete one or the other",
                "router static ipv6 route 2001:db8::/32: nexthop blackhole cannot be \
                 combined with nexthop unreachable; delete one or the other",
                "router static ipv4 route 10.1.0.0/16: nexthop blackhole cannot be \
                 combined with nexthop unreachable; delete one or the other",
            ]
        );

        assert!(static_discard_line(
            "router static ipv4 route 10.0.0.0/8 nexthop blackhole"
        ));
        assert!(static_discard_line(
            "router static vrf blue ipv6 route 2001:db8::/32 nexthop unreachable"
        ));
        assert!(!static_discard_line(
            "router static ipv4 route 10.0.0.0/8 nexthop 192.0.2.1"
        ));
        assert!(!static_discard_line("router bgp 65000 neighbor 192.0.2.1"));
    }

    /// `system hostname` is a name the kernel would take. Only the startup
    /// config tolerates another: an earlier release took any.
    #[test]
    fn system_hostname_is_checked() {
        let path = "/system/hostname";
        assert!(value_check(path).is_none());
        let check = startup_tolerant_check(path).expect("checked");
        for good in ["r1", "pe1-core", "r1.example.com", &"a".repeat(63)] {
            assert!(check(good).is_ok(), "{good}");
        }
        for bad in ["r1..x", "r1.", "r1-", &"a".repeat(64), &"a.".repeat(40)] {
            assert!(check(bad).is_err(), "{bad}");
        }
        // The other hostname leaves are not system names.
        assert!(startup_tolerant_check("/router/isis/hostname").is_none());
    }

    /// An SRv6 locator is 1 to 128 bits long (RFC 9352 §7.1). Only the
    /// startup config tolerates a `/0`: an earlier release took one.
    #[test]
    fn srv6_locator_prefix_is_checked() {
        let path = "/segment-routing/locator/prefix";
        assert!(value_check(path).is_none());
        let check = startup_tolerant_check(path).expect("checked");
        for good in ["2001:db8:1::/48", "fc00::/1", "2001:db8::1/128"] {
            assert!(check(good).is_ok(), "{good}");
        }
        // Host bits do not make a `/0` longer.
        for bad in ["::/0", "2001:db8::/0"] {
            assert!(check(bad).is_err(), "{bad}");
        }
    }

    /// An Ethernet Segment's ESI: well-formed and not reserved (RFC 7432
    /// §5). Only the startup config tolerates a bad one.
    #[test]
    fn es_esi_is_checked() {
        let path = "/router/bgp/afi-safi/ethernet-segment/esi";
        assert!(value_check(path).is_none());
        let check = startup_tolerant_check(path).expect("checked");
        assert!(check("00:11:22:33:44:55:66:77:88:99").is_ok());
        assert!(check("00000000000000000001").is_ok());
        assert!(check("fe:ff:ff:ff:ff:ff:ff:ff:ff:ff").is_ok());
        for bad in [
            "00:00:00:00:00:00:00:00:00:00",
            "00000000000000000000",
            "ff:ff:ff:ff:ff:ff:ff:ff:ff:ff",
            "FFFFFFFFFFFFFFFFFFFF",
            "00:11:22",
            "zz:11:22:33:44:55:66:77:88:99",
        ] {
            assert!(check(bad).is_err(), "{bad}");
        }
    }

    /// A VPWS service id is not the Ethernet Tag of another Type-1 (RFC 8214
    /// §1, RFC 7432 §8.2.1). Only the startup config tolerates one: an
    /// earlier release took any.
    #[test]
    fn vpws_service_id_is_checked() {
        for leaf in ["local-service-id", "remote-service-id"] {
            let path = format!("/router/bgp/afi-safi/vpws/{leaf}");
            assert!(value_check(&path).is_none());
            let check = startup_tolerant_check(&path).expect("checked");
            for (id, ok) in [
                ("0", false),
                ("1", true),
                ("4294967294", true),
                ("4294967295", false),
            ] {
                assert_eq!(check(id).is_ok(), ok, "{leaf} {id}");
            }
        }
    }

    #[test]
    fn rpki_static_prefix_has_no_host_bits() {
        use super::rpki_static;

        let path = "/rpki/static";
        for ok in ["192.0.2.0/24", "0.0.0.0/0", "192.0.2.1/32", "2001:db8::/32"] {
            assert_eq!(rpki_static(path, &[ok]), Ok(()), "{ok}");
        }
        // Another spelling of a network is not host bits.
        assert_eq!(rpki_static(path, &["2001:0DB8::/32"]), Ok(()));
        assert_eq!(
            rpki_static(path, &["192.0.2.1/24"]),
            Err("192.0.2.1/24 has host bits set; the prefix is 192.0.2.0/24".to_string())
        );
        assert_eq!(
            rpki_static(path, &["2001:db8::1/32"]),
            Err("2001:db8::1/32 has host bits set; the prefix is 2001:db8::/32".to_string())
        );
        assert!(rpki_static(path, &["10.0.0.0/7"]).is_ok());
        assert!(rpki_static(path, &["11.0.0.0/7"]).is_err());
        // Said once, on the line of the prefix: not again on each line
        // under it.
        assert_eq!(
            rpki_static("/rpki/static/origin-as", &["192.0.2.1/24", "65001"]),
            Ok(())
        );
        assert_eq!(
            rpki_static(
                "/rpki/static/origin-as/max-length",
                &["192.0.2.1/24", "65001", "24"]
            ),
            Ok(())
        );
    }

    #[test]
    fn rpki_static_max_length_is_within_the_prefix_and_the_family() {
        use super::rpki_static;

        let path = "/rpki/static/origin-as/max-length";
        let check = |prefix: &str, len: &str| rpki_static(path, &[prefix, "65001", len]);
        for (prefix, len) in [
            ("192.0.2.0/24", "24"),
            ("192.0.2.0/24", "25"),
            ("192.0.2.0/24", "32"),
            ("0.0.0.0/0", "0"),
            ("192.0.2.1/32", "32"),
            ("2001:db8::/32", "32"),
            ("2001:db8::/32", "48"),
            ("2001:db8::/32", "128"),
            ("::/0", "0"),
        ] {
            assert_eq!(check(prefix, len), Ok(()), "{prefix} {len}");
        }
        assert_eq!(
            check("192.0.2.0/24", "23"),
            Err("max-length 23 must be between 24 and 32 for 192.0.2.0/24".to_string())
        );
        assert_eq!(
            check("192.0.2.0/24", "33"),
            Err("max-length 33 must be between 24 and 32 for 192.0.2.0/24".to_string())
        );
        // What the schema's 0..128 lets through for an IPv4 prefix.
        assert!(check("192.0.2.0/24", "128").is_err());
        assert!(check("192.0.2.0/24", "0").is_err());
        assert_eq!(
            check("2001:db8::/32", "31"),
            Err("max-length 31 must be between 32 and 128 for 2001:db8::/32".to_string())
        );
        // Lines of other nodes are not looked at, whatever they hold.
        assert_eq!(
            rpki_static("/rpki/static/origin-as", &["192.0.2.0/24", "23"]),
            Ok(())
        );
        assert_eq!(
            rpki_static(
                "/rpki/statics/origin-as/max-length",
                &["192.0.2.0/24", "1", "23"]
            ),
            Ok(())
        );
        assert_eq!(
            rpki_static("/router/static/ipv4/route", &["192.0.2.1/24"]),
            Ok(())
        );
        assert_eq!(
            rpki_static(
                "/policy/entry/match/max-length",
                &["192.0.2.0/24", "1", "23"]
            ),
            Ok(())
        );
        // Not this check's to explain: the schema's types refuse these.
        assert_eq!(rpki_static(path, &[]), Ok(()));
        assert_eq!(rpki_static(path, &["nonsense", "1", "23"]), Ok(()));
        assert_eq!(rpki_static(path, &["192.0.2.0/24", "1"]), Ok(()));
        assert_eq!(rpki_static(path, &["192.0.2.0/24", "1", "x"]), Ok(()));
    }
}
