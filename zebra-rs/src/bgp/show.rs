use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bgp_packet::*;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prefix_trie::{Prefix, PrefixMap};
use serde::Serialize;

use super::cap::CapAfiMap;
use super::inst::{Bgp, ShowCallback};
use super::neighbor_group::InheritableKnobs;
use super::peer::{
    AfiSafiEncapType, AllowAsIn, EvpnDefaultEncap, LocalAs, Peer, PeerCounter, PeerParam,
    RemovePrivateAs, State,
};
use super::peer_map::PeerMap;
use super::route::{EnheNextHop, LocalRib};
use super::vrf::inst::BgpVrf;
use crate::bgp::{AdjRibEvpnTable, AdjRibTable, BgpRib, BgpRibType, RibDirection};
use crate::config::{Args, Builder};
use crate::config::{DisplayRequest, path_from_command};

/// Read-only view of the per-instance BGP state the `show bgp …`
/// renderers need, letting the same handlers serve both the global
/// `Bgp` and a per-VRF `BgpVrf`.
pub trait BgpShowView {
    fn local_rib(&self) -> &LocalRib;
    fn shard(&self) -> &super::shard::BgpShard;
    fn peers(&self) -> &PeerMap;
    fn router_id(&self) -> Ipv4Addr;
    fn asn(&self) -> u32;

    /// The domains the instance uses D-PATH with (RFC 10039): a gateway PE's
    /// VRF does.
    fn domains(&self) -> Option<super::vrf::Domains> {
        None
    }

    /// Whether routes are shown with their origin validation state:
    /// while the instance has VRPs (`rpki` in use), or while one of its
    /// neighbors has `rpki accept-state-community`, whose routes can
    /// carry the state their neighbor said (RFC 8097).
    fn rpki_shown(&self) -> bool {
        self.shard().rpki.active()
            || self
                .peers()
                .iter_all()
                .any(|(_, peer)| peer.config.rpki_accept_state_community)
    }
}

impl BgpShowView for Bgp {
    fn local_rib(&self) -> &LocalRib {
        &self.local_rib
    }
    fn shard(&self) -> &super::shard::BgpShard {
        &self.shard
    }
    fn peers(&self) -> &PeerMap {
        &self.peers
    }
    fn router_id(&self) -> Ipv4Addr {
        self.router_id
    }
    fn asn(&self) -> u32 {
        self.asn
    }
}

impl BgpShowView for BgpVrf {
    fn local_rib(&self) -> &LocalRib {
        &self.local_rib
    }
    fn shard(&self) -> &super::shard::BgpShard {
        &self.shard
    }
    fn peers(&self) -> &PeerMap {
        &self.peers
    }
    fn router_id(&self) -> Ipv4Addr {
        self.router_id
    }
    fn asn(&self) -> u32 {
        self.asn
    }
    fn domains(&self) -> Option<super::vrf::Domains> {
        self.domains
    }
}

/// Dispatch a `show bgp …` request (already stripped of its `vrf
/// <name>` selector by the manager) inside a per-VRF task, rendering
/// against that VRF's RIB/peers via [`BgpShowView`].
pub async fn process_vrf_show(vrf: &BgpVrf, msg: DisplayRequest) {
    let (path, args) = path_from_command(&msg.paths);
    let out = match path.as_str() {
        "/show/bgp/summary" => show_bgp_summary(vrf, args, msg.json),
        "/show/bgp/neighbor" => show_bgp_neighbor(vrf, args, msg.json),
        // `show bgp vrf <name> [ipv4|ipv6] [<addr>|<prefix> [longer-prefix]]`
        // — the manager strips the `vrf <name>` selector, so a per-VRF
        // task sees the same `/show/bgp/…` paths as the default VRF and
        // renders against its own Loc-RIB via [`BgpShowView`]. The
        // `summary` key-union arm rides along (`show bgp vrf X ipv4
        // summary` → `/show/bgp/ipv4` with a "summary" arg).
        "/show/bgp" | "/show/bgp/ipv4" => show_bgp_ipv4(vrf, args, msg.json),
        "/show/bgp/ipv4/longer-prefix" => show_bgp_ipv4_longer(vrf, args, msg.json),
        "/show/bgp/ipv6" => show_bgp_ipv6(vrf, args, msg.json),
        "/show/bgp/ipv6/longer-prefix" => show_bgp_ipv6_longer(vrf, args, msg.json),
        // `show bgp vrf <name> rpki <state> [ipv4|ipv6]`: this VRF's
        // routes in one RPKI origin validation state.
        "/show/bgp/rpki" | "/show/bgp/rpki/ipv4" => show_bgp_rpki_ipv4(vrf, args, msg.json),
        "/show/bgp/rpki/ipv6" => show_bgp_rpki_ipv6(vrf, args, msg.json),
        // `show bgp vrf <name> aspa <state> [ipv4|ipv6]`: this VRF's
        // routes by the outcome of the ASPA verification.
        "/show/bgp/aspa" | "/show/bgp/aspa/ipv4" => show_bgp_aspa_ipv4(vrf, args, msg.json),
        "/show/bgp/aspa/ipv6" => show_bgp_aspa_ipv6(vrf, args, msg.json),
        // `show bgp vrf <name> mup` — the manager strips `vrf <name>`, so
        // the per-VRF task sees `/show/bgp/mup` and renders the MUP routes
        // the global instance mirrored to it (by matching RD).
        "/show/bgp/mup" => show_bgp_vrf_mup(vrf, args, msg.json),
        other => Ok(format!("% Unsupported per-VRF show command: {other}\n")),
    };
    let out = out.unwrap_or_else(|e| format!("Error formatting output: {e}"));
    let _ = msg.resp.send(out).await;
}

/// Display order and labels for the multiprotocol capability lines of
/// `show bgp neighbor`, one entry per family tracked in
/// [`super::cap::CapAfiMap::new`] — the renderer loops over this table, so
/// a family present in the capability map but absent here would silently
/// vanish from the text view (a test asserts the two stay in sync).
const MP_CAP_LABELS: &[(Afi, Safi, &str)] = &[
    (Afi::Ip, Safi::Unicast, "IPv4 Unicast"),
    (Afi::Ip6, Safi::Unicast, "IPv6 Unicast"),
    (Afi::Ip, Safi::MplsLabel, "IPv4 Labeled Unicast"),
    (Afi::Ip6, Safi::MplsLabel, "IPv6 Labeled Unicast"),
    (Afi::Ip, Safi::MplsVpn, "IPv4 MPLS VPN"),
    (Afi::Ip6, Safi::MplsVpn, "IPv6 MPLS VPN"),
    (Afi::L2vpn, Safi::Evpn, "L2VPN EVPN"),
    (Afi::Ip, Safi::Mup, "IPv4 MUP"),
    (Afi::Ip6, Safi::Mup, "IPv6 MUP"),
    (Afi::Ip, Safi::Rtc, "IPv4 RTC"),
    (Afi::Ip6, Safi::Rtc, "IPv6 RTC"),
    (Afi::Ip, Safi::Flowspec, "IPv4 Flowspec"),
    (Afi::Ip6, Safi::Flowspec, "IPv6 Flowspec"),
    (Afi::Ip, Safi::SrTePolicy, "IPv4 SR Policy"),
    (Afi::Ip6, Safi::SrTePolicy, "IPv6 SR Policy"),
    (Afi::LinkState, Safi::LinkState, "Link-State"),
];

/// Human-readable label for an (AFI, SAFI) pair, used as the "<label>
/// Summary:" header in `show bgp summary`.
fn afi_safi_summary_label(afi: Afi, safi: Safi) -> &'static str {
    match (afi, safi) {
        (Afi::Ip, Safi::Unicast) => "IPv4 Unicast",
        (Afi::Ip, Safi::MplsLabel) => "IPv4 Labeled Unicast",
        (Afi::Ip, Safi::MplsVpn) => "VPNv4 Unicast",
        (Afi::Ip, Safi::Rtc) => "IPv4 Route Target Constrain",
        (Afi::Ip6, Safi::Rtc) => "IPv6 Route Target Constrain",
        (Afi::Ip6, Safi::Unicast) => "IPv6 Unicast",
        (Afi::Ip6, Safi::MplsLabel) => "IPv6 Labeled Unicast",
        (Afi::Ip6, Safi::MplsVpn) => "VPNv6 Unicast",
        (Afi::L2vpn, Safi::Evpn) => "L2VPN EVPN",
        (Afi::Ip, Safi::Mup) => "IPv4 MUP",
        (Afi::Ip6, Safi::Mup) => "IPv6 MUP",
        (Afi::Ip, Safi::Flowspec) => "IPv4 Flowspec",
        (Afi::Ip6, Safi::Flowspec) => "IPv6 Flowspec",
        (Afi::LinkState, Safi::LinkState) => "Link-State",
        _ => "Unknown AFI/SAFI",
    }
}

/// Collect the set of AFI/SAFIs that are configured on at least one peer,
/// sorted deterministically by `(afi, safi)` ascending. Falls back to
/// `[IPv4 Unicast]` when no peer has explicitly configured an AFI/SAFI.
/// `iter_all` so interface-keyed (IPv6 unnumbered) peers contribute
/// their families too — every peer is born with IPv4 unicast enabled.
fn configured_afi_safis<V: BgpShowView>(bgp: &V) -> Vec<AfiSafi> {
    let mut set: std::collections::BTreeSet<AfiSafi> = std::collections::BTreeSet::new();
    for (_, peer) in bgp.peers().iter_all() {
        for afi_safi in peer.config.mp.0.keys() {
            set.insert(*afi_safi);
        }
    }
    if set.is_empty() {
        set.insert(AfiSafi::new(Afi::Ip, Safi::Unicast));
    }
    set.into_iter().collect()
}

/// Count Loc-RIB entries for a given AFI/SAFI.
fn rib_entries_count<V: BgpShowView>(bgp: &V, afi_safi: &AfiSafi) -> usize {
    match (afi_safi.afi, afi_safi.safi) {
        (Afi::Ip, Safi::Unicast) => bgp.shard().v4.0.len(),
        (Afi::Ip6, Safi::Unicast) => bgp.shard().v6.0.len(),
        (Afi::Ip, Safi::MplsLabel) => bgp.shard().v4lu.0.len(),
        (Afi::Ip6, Safi::MplsLabel) => bgp.shard().v6lu.0.len(),
        (Afi::Ip, Safi::MplsVpn) => bgp.shard().v4vpn.values().map(|t| t.0.len()).sum(),
        (Afi::L2vpn, Safi::Evpn) => bgp.local_rib().evpn.values().map(|t| t.cands.len()).sum(),
        (Afi::Ip, Safi::Mup) => mup_rib_count(&bgp.local_rib().mup, Afi::Ip),
        (Afi::Ip6, Safi::Mup) => mup_rib_count(&bgp.local_rib().mup, Afi::Ip6),
        (Afi::LinkState, Safi::LinkState) => bgp.local_rib().bgp_ls.selected.len(),
        _ => 0,
    }
}

/// Address family a MUP Loc-RIB entry belongs to. The MUP table is a
/// single flat map (draft-ietf-bess-mup-safi routes for both AFIs share it), so attribute
/// each route to v4/v6 by the family of its principal address — the DSD
/// address, the ISD / ST1 session prefix, or the ST2 endpoint. `Unknown`
/// routes carry no decoded address and belong to neither family.
fn mup_prefix_afi(prefix: &MupPrefix) -> Option<Afi> {
    let addr = match prefix {
        MupPrefix::Dsd { address, .. } => *address,
        MupPrefix::Isd { prefix, .. } | MupPrefix::T1st { prefix, .. } => prefix.addr(),
        MupPrefix::T2st { endpoint, .. } => *endpoint,
        MupPrefix::Unknown { .. } => return None,
    };
    Some(if addr.is_ipv4() { Afi::Ip } else { Afi::Ip6 })
}

/// Count selected MUP Loc-RIB entries for one address family across every RD.
fn mup_rib_count(
    tables: &std::collections::BTreeMap<RouteDistinguisher, super::route::LocalRibMupTable>,
    afi: Afi,
) -> usize {
    tables
        .values()
        .flat_map(|table| table.selected.keys())
        .filter(|p| mup_prefix_afi(p) == Some(afi))
        .count()
}

/// Has this peer negotiated a given AFI/SAFI? True iff we advertised the
/// capability AND the peer advertised it back, or sent no Multiprotocol
/// capability and this is classic IPv4 unicast.
fn peer_has_negotiated(peer: &Peer, afi: Afi, safi: Safi) -> bool {
    let mp = CapMultiProtocol::new(&afi, &safi);
    peer.cap_map
        .get(&mp)
        .map(|sr| sr.negotiated())
        .unwrap_or(false)
}

/// Externally-gathered per-peer v4-unicast summary prefix counts (peer ident
/// → (PfxRcd, PfxSnt)). At gate-on / N>1 the v4 Adj-RIB-In lives in the pool
/// shards and the v4 Adj-RIB-Out in the PET, so the main-side reads below come
/// back empty; the async show path gathers the real counts first
/// ([`super::inst`]) and passes them here. Only the v4-unicast section ever
/// receives a `Some` — every other family is main-owned and reads correctly.
type SummaryCounts = std::collections::BTreeMap<usize, (u64, u64)>;

/// The (PfxRcd, PfxSnt) for one peer's summary row: the gathered counts when
/// present (gate-on / N>1), else the main-side Adj-RIB read. Sharded and
/// main-owned family counts are disjoint, so the sum is the received count for
/// any AFI/SAFI.
fn summary_pfx_counts(
    shard: &super::shard::BgpShard,
    peer: &Peer,
    afi: Afi,
    safi: Safi,
    counts: Option<&SummaryCounts>,
) -> (u64, u64) {
    match counts.and_then(|m| m.get(&peer.ident)) {
        Some(&(pr, ps)) => (pr, ps),
        None => {
            super::prefix_counts::Counts::local(shard, peer, bgp_packet::AfiSafi::new(afi, safi))
                .summary()
        }
    }
}

/// The text summary's state word. FRR's `Idle (PfxCt)` tells an operator that
/// this peer stays down until it is cleared. It is 12 characters, the width of
/// the State column. The JSON keeps `state` to the FSM state and reports the
/// hold in `maximum_prefix_overflow`.
fn summary_state(peer: &Peer) -> &'static str {
    if peer.max_prefix.overflow.is_some() {
        "Idle (PfxCt)"
    } else if peer.config.shutdown {
        // FRR's word for `neighbor X shutdown`; also 12 characters.
        "Idle (Admin)"
    } else if peer.no_vrf {
        // The VRF of the neighbor's instance is not there: deleted, or
        // not created yet. 12 characters as well.
        "Idle (NoVrf)"
    } else {
        peer.state.to_str()
    }
}

fn write_summary_header_row(buf: &mut String) -> std::fmt::Result {
    writeln!(
        buf,
        "{:16}{:>1}{:>11}{:>10}{:>10}{:>9}{:>5}{:>5}{:>9} {:<12} {:>10} Hostname",
        "Neighbor",
        "V",
        "AS",
        "MsgRcvd",
        "MsgSent",
        "TblVer",
        "InQ",
        "OutQ",
        "Up/Down",
        "State",
        "PfxRcd/Snt",
    )
}

fn write_summary_peer_row(
    buf: &mut String,
    shard: &super::shard::BgpShard,
    peer: &Peer,
    afi: Afi,
    safi: Safi,
    counts: Option<&SummaryCounts>,
) -> std::fmt::Result {
    let mut msg_sent: u64 = 0;
    let mut msg_rcvd: u64 = 0;
    for counter in peer.message_counts().iter() {
        msg_sent += counter.sent;
        msg_rcvd += counter.rcvd;
    }

    let up_down = uptime(&peer.instant);
    let negotiated = peer_has_negotiated(peer, afi, safi);

    let state_str = summary_state(peer).to_string();
    let pfx_str = if peer.state != State::Established {
        "N/A".to_string()
    } else if !negotiated {
        "NoNeg".to_string()
    } else {
        let (pr, ps) = summary_pfx_counts(shard, peer, afi, safi, counts);
        format!("{}/{}", pr, ps)
    };

    let hostname = peer
        .cap_recv
        .fqdn
        .as_ref()
        .map(|f| f.hostname().to_string())
        .unwrap_or_else(|| "N/A".to_string());

    writeln!(
        buf,
        "{:16}{:>1}{:>11}{:>10}{:>10}{:>9}{:>5}{:>5}{:>9} {:<12} {:>10} {}",
        // Interface name for unnumbered peers (FRR-style), remote
        // address otherwise.
        peer.display_name(),
        "4",
        peer.remote_as,
        msg_rcvd,
        msg_sent,
        "0", // TblVer — not tracked today
        "0", // InQ — not tracked today
        "0", // OutQ — not tracked today
        up_down,
        state_str,
        pfx_str,
        hostname,
    )
}

fn write_summary_section<V: BgpShowView>(
    buf: &mut String,
    bgp: &V,
    afi_safi: AfiSafi,
    counts: Option<&SummaryCounts>,
) -> std::fmt::Result {
    // The gathered counts are v4-unicast only; every other section reads its
    // main-owned Adj-RIBs directly.
    let section_counts = counts.filter(|_| afi_safi == AfiSafi::new(Afi::Ip, Safi::Unicast));
    let label = afi_safi_summary_label(afi_safi.afi, afi_safi.safi);
    let router_id = summary_router_id(bgp);
    let asn = if bgp.asn() == 0 {
        "Not Configured".to_string()
    } else {
        bgp.asn().to_string()
    };
    let rib_entries = rib_entries_count(bgp, &afi_safi);
    // Only the neighbors with this AFI/SAFI enabled appear in the
    // section, so `show bgp summary` reads as the concatenation of
    // the per-AFI commands (`show bgp ipv4 summary`, …). `iter_all`
    // so interface-keyed (IPv6 unnumbered) peers are listed too —
    // the address-keyed `iter` would hide them entirely.
    let peers: Vec<&Peer> = bgp
        .peers()
        .iter_all()
        .filter(|(_, peer)| peer.config.mp.has(&afi_safi))
        .map(|(_, peer)| peer)
        .collect();

    writeln!(buf, "{} Summary:", label)?;
    writeln!(
        buf,
        "BGP router identifier {}, local AS number {} VRF default vrf-id 0",
        router_id, asn
    )?;
    writeln!(buf, "RIB entries {}", rib_entries)?;
    writeln!(buf, "Peers {}", peers.len())?;
    // Instance-wide, but rendered per section like FRR renders its
    // instance header lines. The timeout counter is the operator's
    // signal that the forwarding plane is not acknowledging installs
    // in time — a number climbing here means every affected prefix
    // was advertised a full hold interval late.
    if bgp.local_rib().suppress_fib_pending {
        writeln!(
            buf,
            "FIB-pending suppression: enabled, {} held, {} released by timeout",
            bgp.local_rib().fib_pending.len(),
            bgp.local_rib().fib_pending_timeouts
        )?;
    }
    writeln!(buf)?;

    if peers.is_empty() {
        writeln!(buf, "No {} neighbor is configured", label)?;
        return Ok(());
    }

    write_summary_header_row(buf)?;
    for peer in peers.iter() {
        write_summary_peer_row(
            buf,
            bgp.shard(),
            peer,
            afi_safi.afi,
            afi_safi.safi,
            section_counts,
        )?;
    }

    writeln!(buf)?;
    writeln!(buf, "Total number of neighbors {}", peers.len())?;
    Ok(())
}

static SHOW_BGP_HEADER: &str = r#"Status codes:  s suppressed, d damped, h history, u unsorted,
               * valid, > best, = multipath,
               i internal, r RIB-failure, S Stale, R Removed
Nexthop codes: @NNN nexthop's vrf id, < announce-nh-self
Origin codes:  i - IGP, e - EGP, ? - incomplete
RPKI validation codes: V valid, I invalid, N Not found

    Network            Next Hop            Metric LocPrf Weight Path
"#;

/// The title line of the tables above, without and with the column of
/// RPKI validation codes in front of the status codes.
const SHOW_BGP_TITLE: &str = "\n    Network";
const SHOW_BGP_TITLE_RPKI: &str = "\n     Network";

/// [`SHOW_BGP_HEADER`], its title line moved over by the column of
/// RPKI validation codes when `rpki` is in use.
fn push_bgp_header(buf: &mut String, rpki: bool) {
    if rpki {
        buf.push_str(&SHOW_BGP_HEADER.replace(SHOW_BGP_TITLE, SHOW_BGP_TITLE_RPKI));
    } else {
        buf.push_str(SHOW_BGP_HEADER);
    }
}

fn show_med(attr: &BgpAttr) -> String {
    if let Some(med) = &attr.med {
        med.to_string()
    } else {
        "".to_string()
    }
}

fn show_local_pref(attr: &BgpAttr) -> String {
    if let Some(local_pref) = &attr.local_pref {
        local_pref.to_string()
    } else {
        "".to_string()
    }
}

fn show_med2(attr: &BgpAttr) -> Option<u32> {
    attr.med.as_ref().map(|a| a.med)
}

fn show_local_pref2(attr: &BgpAttr) -> Option<u32> {
    attr.local_pref.as_ref().map(|a| a.local_pref)
}

fn show_aspath(attr: &BgpAttr) -> String {
    if let Some(aspath) = &attr.aspath {
        aspath.to_string()
    } else {
        "".to_string()
    }
}

fn show_origin(attr: &BgpAttr) -> String {
    if let Some(origin) = &attr.origin {
        origin.to_string()
    } else {
        "".to_string()
    }
}

fn show_nexthop(attr: &BgpAttr) -> String {
    if let Some(nexthop) = &attr.nexthop {
        match nexthop {
            BgpNexthop::Ipv4(v) => v.to_string(),
            BgpNexthop::Ipv6(v) => v.to_string(),
            BgpNexthop::Vpnv4(v) => v.to_string(),
            BgpNexthop::Vpnv6(v) => v.to_string(),
            BgpNexthop::Evpn(v) => v.to_string(),
        }
    } else {
        "0.0.0.0".to_string()
    }
}

/// The next hop of a unicast route a neighbor sent, in the Loc-RIB or in an
/// Adj-RIB-In. An IPv4 route with an IPv6 next hop (RFC 8950) has none in
/// its attributes, or one that is ignored: it goes to `enhe_egress`.
pub(super) fn show_nexthop_learned(rib: &BgpRib) -> String {
    match (rib.enhe_egress, &rib.attr.nexthop) {
        (_, Some(BgpNexthop::Ipv6(_))) | (None, _) => show_nexthop(&rib.attr),
        (Some((nexthop, _)), _) => nexthop.to_string(),
    }
}

/// The next hop of the IPv4 unicast route `rib` in the Adj-RIB-Out of a
/// neighbor that is sent IPv4 routes with `enhe`. The row's `enhe_egress` is
/// not it: that one is of the neighbor the route is from.
pub(super) fn show_nexthop_sent_v4(rib: &BgpRib, enhe: EnheNextHop) -> String {
    match enhe {
        EnheNextHop::Ready(Ipv4MpReachNextHop::LinkLocal(nexthop))
        | EnheNextHop::Ready(Ipv4MpReachNextHop::Dual {
            global: nexthop, ..
        }) => nexthop.to_string(),
        EnheNextHop::Off | EnheNextHop::Missing => show_nexthop(&rib.attr),
    }
}

fn show_nexthop_vpn(nexthop: &Option<super::route::VpnNexthop>) -> String {
    use super::route::VpnNexthop;
    match nexthop {
        Some(VpnNexthop::V4(nh)) => nh.nhop.to_string(),
        Some(VpnNexthop::V6(nh)) => nh.nhop.to_string(),
        None => "0.0.0.0".to_string(),
    }
}

fn show_com(attr: &BgpAttr) -> String {
    if let Some(com) = &attr.com {
        com.to_string()
    } else {
        "".to_string()
    }
}

fn show_ecom(attr: &BgpAttr) -> String {
    if let Some(ecom) = &attr.ecom {
        ecom.to_string()
    } else {
        "".to_string()
    }
}

fn show_lcom(attr: &BgpAttr) -> String {
    if let Some(lcom) = &attr.lcom {
        lcom.to_string()
    } else {
        "".to_string()
    }
}

/// Human-readable name for an SRv6 endpoint-behavior codepoint (IANA
/// "SRv6 Endpoint Behaviors", RFC 8986). Only the service decap
/// behaviors that ride a BGP Prefix-SID SRv6 Service TLV are named — the
/// L3 ones (RFC 9252 L3VPN / EVPN Type-5) and the L2 ones (RFC 9252
/// EVPN-over-SRv6 bridging and VPWS); any other codepoint renders as its
/// hex value. A NEXT-CSID (micro-SID) behavior has its IANA name, `uDT2U`
/// for the flavor of `End.DT2U`.
fn srv6_behavior_name(behavior: u16) -> String {
    let base = srv6_behavior_base(behavior);
    if base != behavior {
        return srv6_behavior_name(base).replacen("End.", "u", 1);
    }
    match behavior {
        SRV6_BEHAVIOR_END_DX6 => "End.DX6".to_string(),
        SRV6_BEHAVIOR_END_DX4 => "End.DX4".to_string(),
        SRV6_BEHAVIOR_END_DT6 => "End.DT6".to_string(),
        SRV6_BEHAVIOR_END_DT4 => "End.DT4".to_string(),
        SRV6_BEHAVIOR_END_DT46 => "End.DT46".to_string(),
        SRV6_BEHAVIOR_END_DX2 => "End.DX2".to_string(),
        SRV6_BEHAVIOR_END_DX2V => "End.DX2V".to_string(),
        SRV6_BEHAVIOR_END_DT2U => "End.DT2U".to_string(),
        SRV6_BEHAVIOR_END_DT2M => "End.DT2M".to_string(),
        other => format!("0x{:04x}", other),
    }
}

#[derive(Serialize)]
struct BgpSummaryJson {
    router_id: String,
    local_as: u32,
    /// Present only while `suppress-fib-pending` is enabled: how many
    /// prefixes are currently held awaiting a forwarding-plane ack,
    /// and how many were ever released by the timeout instead of an
    /// ack — the counter that makes a lagging ASIC visible.
    #[serde(skip_serializing_if = "Option::is_none")]
    suppress_fib_pending: Option<BgpFibPendingJson>,
    afi_safis: Vec<BgpAfiSafiSummaryJson>,
}

#[derive(Serialize)]
struct BgpFibPendingJson {
    held: usize,
    timeout_releases: u64,
}

/// The instance's `suppress-fib-pending` state for the summary JSON,
/// `None` while the feature is off.
fn summary_fib_pending<V: BgpShowView>(bgp: &V) -> Option<BgpFibPendingJson> {
    bgp.local_rib()
        .suppress_fib_pending
        .then(|| BgpFibPendingJson {
            held: bgp.local_rib().fib_pending.len(),
            timeout_releases: bgp.local_rib().fib_pending_timeouts,
        })
}

/// One AFI/SAFI section of `show bgp summary --json`, mirroring the
/// text output: only the neighbors with the AFI/SAFI enabled, with
/// the prefix counters taken from that family's Adj-RIBs.
#[derive(Serialize)]
struct BgpAfiSafiSummaryJson {
    afi_safi: String,
    /// The text section's `RIB entries` line.
    rib_entries: usize,
    peers: Vec<BgpPeerSummaryJson>,
}

#[derive(Serialize)]
struct BgpPeerSummaryJson {
    /// Operator-facing identity: the remote address, or the interface
    /// name for an unnumbered peer (matching the text renderer).
    neighbor: String,
    /// Set (to the interface name) only for interface-keyed (IPv6
    /// unnumbered) peers — its presence marks the row as unnumbered.
    #[serde(skip_serializing_if = "Option::is_none")]
    interface: Option<String>,
    remote_as: u32,
    msg_rcvd: u64,
    msg_sent: u64,
    up_down: String,
    state: String,
    /// The session state as a word, always: `state` follows the text
    /// column and turns into the received-prefix count once the session
    /// is Established, so a consumer that wants the state cannot use it.
    /// `Idle (Admin)` for a neighbor that is shut down.
    session_state: String,
    /// Milliseconds the session has been Established; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    established_msec: Option<u64>,
    /// The AS this router presents to the neighbor (`local-as` if set).
    local_as: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    /// Hostname from the neighbor's FQDN capability, when it sent one.
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<String>,
    pfx_rcvd: u64,
    pfx_sent: u64,
    /// Present while the peer is held past `maximum-prefix`, as in the
    /// neighbor JSON; `state` stays the FSM state.
    #[serde(skip_serializing_if = "Option::is_none")]
    maximum_prefix_overflow: Option<super::max_prefix::MaxPrefixOverflowShow>,
}

#[derive(Serialize)]
struct LocalImportJson {
    source_vrf: String,
    source_table: u32,
    generation: u64,
    revision: u64,
    forwarding_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppression_reason: Option<&'static str>,
}

fn local_import_json(rib: &BgpRib) -> Option<LocalImportJson> {
    let candidate = rib.local_import.as_ref()?;
    let path = &candidate.path;
    Some(LocalImportJson {
        source_vrf: path.source.clone(),
        source_table: path.table_id,
        generation: path.generation,
        revision: path.revision,
        forwarding_ready: !rib.local_import_pending(),
        suppression_reason: rib
            .local_import_pending()
            .then_some("source forwarding pending"),
    })
}

#[derive(Serialize)]
struct BgpRouteJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    local_import: Option<LocalImportJson>,
    prefix: String,
    valid: bool,
    best: bool,
    internal: bool,
    route_type: String,
    next_hop: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    metric: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_pref: Option<u32>,
    weight: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    /// COMMUNITIES attribute rendered as a space-separated list
    /// (e.g. "65001:100 no-export"); absent when the route carries none.
    #[serde(skip_serializing_if = "Option::is_none")]
    community: Option<String>,
    /// EXT_COMMUNITIES attribute (e.g. "rt:65001:100"); absent when none.
    #[serde(skip_serializing_if = "Option::is_none")]
    ext_community: Option<String>,
    /// LARGE_COMMUNITIES attribute (e.g. "65001:100:200"); absent when none.
    #[serde(skip_serializing_if = "Option::is_none")]
    large_community: Option<String>,
    /// Unrecognized optional transitive path attributes (RFC 4271 §9)
    /// carried verbatim on this route. Empty for routes without any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unknown_attributes: Vec<UnknownAttrJson>,
    /// RFC 9234 Only-to-Customer attribute: the AS that marked the route
    /// as not to be propagated beyond customers. Absent when unmarked.
    #[serde(skip_serializing_if = "Option::is_none")]
    otc_as: Option<u32>,
    /// Domain Path (RFC 10039), as `6500:2:IPVPN 6500:1:EVPN`; absent when
    /// the route carries none.
    #[serde(skip_serializing_if = "Option::is_none")]
    d_path: Option<String>,
    /// The route has crossed a domain of this gateway PE's VRF already, which
    /// does not export it (RFC 10039). Absent when it has not.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    looped: bool,
    /// The route's RPKI origin validation state (RFC 6811): `valid`,
    /// `invalid` or `not-found`. Absent while `rpki` is not in use, and
    /// on an advertised route.
    #[serde(skip_serializing_if = "Option::is_none")]
    rpki_validation_state: Option<&'static str>,
    /// What the verification of the route's AS_PATH against the ASPA
    /// records came to (draft-ietf-sidrops-aspa-verification): `valid`,
    /// `unknown` or `invalid`. Absent on a route that was not verified.
    #[serde(skip_serializing_if = "Option::is_none")]
    aspa_verification_state: Option<&'static str>,
}

/// Has the route crossed one of `domains` already (RFC 10039 §4, point 4)?
fn d_path_looped(domains: Option<super::vrf::Domains>, attr: &BgpAttr) -> bool {
    domains.is_some_and(|domains| domains.looped(attr))
}

/// The Domain Path of a route (RFC 10039), when it has one.
pub(super) fn show_d_path(attr: &BgpAttr) -> Option<String> {
    attr.d_path.as_ref().map(ToString::to_string)
}

/// The value of [`BgpRouteJson::aspa_verification_state`] for `rib`.
fn aspa_json(rib: &BgpRib) -> Option<&'static str> {
    (rib.rpki.aspa != crate::rpki::AspaState::Unverified).then(|| rib.rpki.aspa.as_str())
}

/// Render the standard / extended / large COMMUNITIES attributes of a
/// route into the three optional `show bgp -j` fields (None when the
/// attribute is absent), shared by every `BgpRouteJson` construction.
fn show_communities(attr: &BgpAttr) -> (Option<String>, Option<String>, Option<String>) {
    let com = show_com(attr);
    let ecom = show_ecom(attr);
    let lcom = show_lcom(attr);
    (
        (!com.is_empty()).then_some(com),
        (!ecom.is_empty()).then_some(ecom),
        (!lcom.is_empty()).then_some(lcom),
    )
}

/// One unrecognized path attribute (RFC 4271 §9) as rendered for
/// `show bgp -j`. The boolean flags decode the Attribute Flags octet so
/// tests/operators can see the Optional / Transitive / Partial state
/// directly; `value` is the attribute Value bytes in lowercase hex.
#[derive(Serialize)]
struct UnknownAttrJson {
    type_code: u8,
    flags: u8,
    optional: bool,
    transitive: bool,
    partial: bool,
    value: String,
}

/// Render the unrecognized optional transitive attributes retained on a
/// route into their JSON rows.
fn show_unknown_attrs(attr: &BgpAttr) -> Vec<UnknownAttrJson> {
    attr.unknown
        .iter()
        .map(|u| UnknownAttrJson {
            type_code: u.type_code,
            flags: u.flags,
            optional: u.is_optional(),
            transitive: u.is_transitive(),
            partial: u.is_partial(),
            value: u.value.iter().map(|b| format!("{b:02x}")).collect(),
        })
        .collect()
}

/// Convert one Loc-RIB entry to its `BgpRouteJson` row. Shared by the
/// `longer-prefix` filters; mirrors the inline construction in
/// The per-path status marker in `show bgp` output: `>` for the best
/// path, `=` for the other members of its ECMP set, blank otherwise.
///
/// The legend has always advertised `= multipath`; until BGP multipath
/// existed nothing set the flag, so the code was documented but never
/// emitted.
fn path_marker(rib: &BgpRib) -> &'static str {
    if rib.best_path {
        ">"
    } else if rib.multipath {
        "="
    } else {
        " "
    }
}

/// `render_unicast_table` but reports the entry's real `best_path`.
/// `rpki`: whether `rpki` is in use, and the route's validation state
/// is therefore shown.
/// `looped`: whether D-PATH says so of the route ([`d_path_looped`]).
fn bgp_route_json(prefix: String, rib: &BgpRib, rpki: bool, looped: bool) -> BgpRouteJson {
    let aspath_str = show_aspath(&rib.attr);
    let origin_str = show_origin(&rib.attr);
    let (community, ext_community, large_community) = show_communities(&rib.attr);
    BgpRouteJson {
        prefix,
        local_import: local_import_json(rib),
        valid: !rib.local_import_pending(),
        best: rib.best_path,
        internal: rib.typ == BgpRibType::IBGP,
        route_type: if rib.local_import.is_some() {
            "local import".to_string()
        } else if rib.typ == BgpRibType::IBGP {
            "iBGP".to_string()
        } else {
            "eBGP".to_string()
        },
        next_hop: show_nexthop_learned(rib),
        metric: show_med2(&rib.attr),
        local_pref: show_local_pref2(&rib.attr),
        weight: rib.weight,
        as_path: (!aspath_str.is_empty()).then_some(aspath_str),
        origin: (!origin_str.is_empty()).then_some(origin_str),
        community,
        ext_community,
        large_community,
        unknown_attributes: show_unknown_attrs(&rib.attr),
        otc_as: rib.attr.otc.map(|o| o.asn),
        d_path: show_d_path(&rib.attr),
        looped,
        rpki_validation_state: rpki.then(|| rib.rpki.origin.as_str()),
        aspa_verification_state: aspa_json(rib),
    }
}

/// BGP path attributes shared by every per-AFI route JSON row. Embedded
/// via `#[serde(flatten)]` so each family struct adds only its
/// NLRI-specific fields on top.
#[derive(Serialize)]
struct CommonRouteAttrs {
    best: bool,
    internal: bool,
    next_hop: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    metric: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_pref: Option<u32>,
    weight: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    /// Domain Path (RFC 10039), as `6500:2:IPVPN 6500:1:EVPN`; absent when
    /// the route carries none.
    #[serde(skip_serializing_if = "Option::is_none")]
    d_path: Option<String>,
}

fn common_route_attrs(rib: &BgpRib) -> CommonRouteAttrs {
    let aspath = show_aspath(&rib.attr);
    let origin = show_origin(&rib.attr);
    CommonRouteAttrs {
        best: rib.best_path,
        internal: rib.typ == BgpRibType::IBGP,
        next_hop: show_nexthop(&rib.attr),
        metric: show_med2(&rib.attr),
        local_pref: show_local_pref2(&rib.attr),
        weight: rib.weight,
        as_path: (!aspath.is_empty()).then_some(aspath),
        origin: (!origin.is_empty()).then_some(origin),
        d_path: show_d_path(&rib.attr),
    }
}

#[derive(Serialize)]
struct EvpnRouteJson {
    route_distinguisher: String,
    route_type: u8,
    prefix: String,
    #[serde(flatten)]
    attrs: CommonRouteAttrs,
    #[serde(skip_serializing_if = "Option::is_none")]
    extended_communities: Option<String>,
    /// SRv6 service SIDs (RFC 9252) carried in the Prefix-SID attribute,
    /// L2 Service TLV before L3. Omitted entirely on an MPLS-encapsulated
    /// route, which carries none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    srv6_sids: Vec<Srv6ServiceSidJson>,
    /// The Ethernet Segment a Type-2 or Type-5 path sits behind; omitted
    /// when zero, as in the text view.
    #[serde(skip_serializing_if = "Option::is_none")]
    esi: Option<String>,
    /// A Type-5 path's Gateway IP (RFC 9136 §3.1); omitted when zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    gateway_ip: Option<String>,
}

/// One SRv6 service SID on an EVPN route: the SID itself, its decoded
/// endpoint behavior, and which service TLV carried it.
#[derive(Serialize)]
struct Srv6ServiceSidJson {
    sid: String,
    behavior: String,
    /// `"l2"` (End.DT2U / End.DT2M / End.DX2 / End.DX2V) or `"l3"`
    /// (End.DT4 / End.DT6 / End.DT46).
    service: &'static str,
    /// True when we originated the route, i.e. the SID is ours to decap
    /// rather than a remote PE's to encap toward.
    local: bool,
}

/// An EVPN row's attribute the way the show commands print it: a route
/// whose originator transposed its SRv6 Service SID (RFC 9252 §4, §6)
/// shows the whole SID, put back together from the route's 24-bit label
/// field (Label1, the PMSI Tunnel label of a Type-3, or the ESI Label EC of
/// a per-ES Type-1). Every other row shows its attribute as it is.
pub(super) fn evpn_attr_shown<'a>(
    prefix: &EvpnPrefix,
    rib: &'a BgpRib,
) -> std::borrow::Cow<'a, BgpAttr> {
    match super::route::evpn_route_srv6_prefix_sid(prefix, rib) {
        Some(std::borrow::Cow::Owned(ps)) => {
            let mut attr = (*rib.attr).clone();
            attr.prefix_sid = Some(ps);
            std::borrow::Cow::Owned(attr)
        }
        _ => std::borrow::Cow::Borrowed(&rib.attr),
    }
}

/// Whether an EVPN row's originator transposed an SRv6 Service SID.
fn evpn_transposed(rib: &BgpRib) -> bool {
    rib.attr
        .prefix_sid
        .as_ref()
        .is_some_and(|ps| ps.has_transposed_sid())
}

fn evpn_route_json(rd: &RouteDistinguisher, prefix: &EvpnPrefix, rib: &BgpRib) -> EvpnRouteJson {
    let ecom = show_evpn_ecom(&rib.attr);
    let local = rib.is_originated();
    let sid_json = |service| {
        move |(sid, behavior): (std::net::Ipv6Addr, u16)| Srv6ServiceSidJson {
            sid: sid.to_string(),
            behavior: srv6_behavior_name(behavior),
            service,
            local,
        }
    };
    EvpnRouteJson {
        route_distinguisher: rd.to_string(),
        route_type: prefix.route_type(),
        prefix: prefix.to_string(),
        attrs: common_route_attrs(rib),
        extended_communities: (!ecom.is_empty()).then_some(ecom),
        srv6_sids: {
            let shown = evpn_attr_shown(prefix, rib);
            shown
                .srv6_l2_sids()
                .map(sid_json("l2"))
                .chain(shown.srv6_l3_sids().map(sid_json("l3")))
                .collect()
        },
        esi: path_level_esi(prefix, rib.esi)
            .filter(|esi| esi != &[0u8; 10])
            .map(|esi| bgp_packet::esi_display(&esi)),
        gateway_ip: rib.evpn_gw_ip.map(|gw| gw.to_string()),
    }
}

#[derive(Serialize)]
struct LabeledRouteJson {
    family: String,
    prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<u32>,
    #[serde(flatten)]
    attrs: CommonRouteAttrs,
    /// As [`BgpRouteJson::rpki_validation_state`].
    #[serde(skip_serializing_if = "Option::is_none")]
    rpki_validation_state: Option<&'static str>,
}

#[derive(Serialize)]
struct MupRouteJson {
    prefix: String,
    #[serde(flatten)]
    attrs: CommonRouteAttrs,
    #[serde(skip_serializing_if = "Option::is_none")]
    extended_communities: Option<String>,
}

#[derive(Serialize)]
struct FlowspecRouteJson {
    family: String,
    #[serde(rename = "match")]
    match_: String,
    action: String,
    from: String,
    valid: bool,
    validity: String,
}

#[derive(Serialize)]
struct SrPolicySegmentListJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    weight: Option<u32>,
    segments: Vec<String>,
}

#[derive(Serialize)]
struct SrPolicyCandidateJson {
    protocol_origin: String,
    discriminator: u32,
    preference: u32,
    priority: u8,
    valid: bool,
    /// Valid, but invalid here: Specified-BSID-only, and its Binding-SID
    /// is not available.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    binding_sid_unavailable: bool,
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    binding_sid: Option<String>,
    segment_lists: Vec<SrPolicySegmentListJson>,
}

#[derive(Serialize)]
struct SrPolicyBsidJson {
    label: u32,
    /// `held`, `waiting`, or `unavailable`.
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Serialize)]
struct SrPolicyJson {
    color: u32,
    endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    binding_sid_label: Option<SrPolicyBsidJson>,
    candidate_paths: Vec<SrPolicyCandidateJson>,
}

#[derive(Serialize)]
struct BgpLsJson {
    nlri_type: u16,
    nlri: String,
    neighbor: String,
    best: bool,
}

#[derive(Serialize)]
struct MupCControllerJson {
    admin_state: String,
    pfcp_listen: Option<String>,
    associations: usize,
    sessions: usize,
}

#[derive(Serialize)]
struct MupCSessionJson {
    /// Local SEID (our F-SEID, the session-table key).
    seid: u64,
    /// The CP/SMF F-SEID learned from the Session Establishment Request.
    cp_seid: u64,
    /// PFCP peer (SMF) transport address that owns the session.
    peer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ue_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_instance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    qfi: Option<u8>,
    /// Access-side (N3, gNB-facing) GTP-U TEID — feeds the Type-1 ST route.
    teid: String,
    /// Access-side (N3) GTP-U endpoint — feeds the Type-1 ST route.
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
    /// Core-side (N6, core-facing) GTP-U TEID — feeds the Type-2 ST route.
    core_teid: String,
    /// Core-side (N6) GTP-U endpoint — feeds the Type-2 ST route.
    #[serde(skip_serializing_if = "Option::is_none")]
    core_endpoint: Option<String>,
}

#[derive(Serialize)]
struct MupCAssociationJson {
    peer: String,
    node_id: String,
}

/// JSON rendering of a MUP Loc-RIB table — shared by the global
/// `show bgp mup` and the per-VRF `show bgp vrf <name> mup`.
fn mup_routes_json(
    tables: &std::collections::BTreeMap<RouteDistinguisher, super::route::LocalRibMupTable>,
) -> String {
    let routes: Vec<MupRouteJson> = tables
        .iter()
        .flat_map(|(rd, table)| {
            table.selected.iter().map(move |(prefix, rib)| {
                let ecom = show_mup_ecom(&rib.attr);
                MupRouteJson {
                    prefix: mup_prefix_display(rd, prefix, rib.mup_st1.as_ref()),
                    attrs: common_route_attrs(rib),
                    extended_communities: (!ecom.is_empty()).then_some(ecom),
                }
            })
        })
        .collect();
    serde_json::to_string_pretty(&routes).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
}

#[derive(Serialize)]
struct BgpVpnv4RouteJson {
    route_distinguisher: String,
    prefix: String,
    valid: bool,
    best: bool,
    internal: bool,
    route_type: String,
    next_hop: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    metric: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_pref: Option<u32>,
    weight: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    extended_community: Option<String>,
    /// Domain Path (RFC 10039), as `6500:2:IPVPN 6500:1:EVPN`; absent when
    /// the route carries none.
    #[serde(skip_serializing_if = "Option::is_none")]
    d_path: Option<String>,
    path_id: u32,
    local_path_id: u32,
    label: u32,
}

/// One Loc-RIB row in `show bgp` table format. Shared by the full
/// table dump and the `longer-prefix` filter so both render identically.
/// With `rpki` (`rpki` is in use) the row starts with the route's
/// validation code, V / I / N.
fn write_bgp_route_line(
    buf: &mut String,
    prefix: &str,
    rib: &BgpRib,
    rpki: bool,
) -> std::result::Result<(), std::fmt::Error> {
    if rpki {
        buf.push(rib.rpki.origin.code());
    }
    let stale = if rib.stale { "S" } else { " " };
    let valid = if rib.local_import_pending() { " " } else { "*" };
    let best = path_marker(rib);
    let internal = if rib.typ == BgpRibType::IBGP {
        "i"
    } else {
        " "
    };
    let nexthop = show_nexthop_learned(rib);
    let med = show_med(&rib.attr);
    let local_pref = show_local_pref(&rib.attr);
    let weight = rib.weight;
    let mut aspath = show_aspath(&rib.attr);
    if !aspath.is_empty() {
        aspath.push(' ');
    }
    let origin = show_origin(&rib.attr);
    writeln!(
        buf,
        "{stale}{valid}{best}{internal} {:18} {:18} {:>7} {:>6} {:>6} {}{}",
        prefix, nexthop, med, local_pref, weight, aspath, origin,
    )?;
    write_local_import(buf, rib)
}

fn write_local_import(buf: &mut String, rib: &BgpRib) -> std::fmt::Result {
    if let Some(candidate) = &rib.local_import {
        let path = &candidate.path;
        writeln!(
            buf,
            "     Local import from {} (table {}, {}), forwarding {}",
            path.source,
            path.table_id,
            if rib.best_path {
                "best candidate"
            } else {
                "alternate"
            },
            if !rib.local_import_pending() {
                "installed"
            } else {
                "pending"
            }
        )?;
    }
    Ok(())
}

/// Render a unicast Loc-RIB (IPv4 or IPv6) in `show bgp` table format,
/// or as a JSON array when `json` is set. Family-agnostic: keyed only
/// on the prefix's `Display` and the family-neutral `BgpRib`/`BgpAttr`.
fn render_unicast_table<P>(
    table: &PrefixMap<P, Vec<BgpRib>>,
    json: bool,
    rpki: bool,
    domains: Option<super::vrf::Domains>,
) -> std::result::Result<String, std::fmt::Error>
where
    P: Prefix + std::fmt::Display,
{
    if json {
        let mut routes: Vec<BgpRouteJson> = Vec::new();
        for (key, value) in table.iter() {
            for rib in value.iter() {
                routes.push(bgp_route_json(
                    key.to_string(),
                    rib,
                    rpki,
                    d_path_looped(domains, &rib.attr),
                ));
            }
        }

        return Ok(serde_json::to_string_pretty(&routes)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e)));
    }

    let mut buf = String::new();
    push_bgp_header(&mut buf, rpki);
    for (key, value) in table.iter() {
        for rib in value.iter() {
            write_bgp_route_line(&mut buf, &key.to_string(), rib, rpki)?;
        }
    }
    Ok(buf)
}

/// `show bgp labeled-unicast` — render the IPv4 and IPv6
/// Labeled-Unicast (SAFI 4) Loc-RIBs. Same columns as `show bgp`
/// plus a Label column carrying the per-prefix MPLS label, and the
/// origin validation code in front while `rpki` is in use
/// ([`BgpShowView::rpki_shown`]).
fn show_bgp_labeled(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let rpki = bgp.rpki_shown();
    if json {
        let mut routes: Vec<LabeledRouteJson> = Vec::new();
        for (key, value) in bgp.shard.v4lu.0.iter() {
            for rib in value.iter() {
                routes.push(LabeledRouteJson {
                    family: "ipv4".to_string(),
                    prefix: key.to_string(),
                    label: rib.label.as_ref().map(|l| l.label),
                    attrs: common_route_attrs(rib),
                    rpki_validation_state: rpki.then(|| rib.rpki.origin.as_str()),
                });
            }
        }
        for (key, value) in bgp.shard.v6lu.0.iter() {
            for rib in value.iter() {
                routes.push(LabeledRouteJson {
                    family: "ipv6".to_string(),
                    prefix: key.to_string(),
                    label: rib.label.as_ref().map(|l| l.label),
                    attrs: common_route_attrs(rib),
                    rpki_validation_state: rpki.then(|| rib.rpki.origin.as_str()),
                });
            }
        }
        return Ok(serde_json::to_string_pretty(&routes)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }

    let mut buf = String::new();
    push_bgp_header(&mut buf, rpki);

    writeln!(buf, "IPv4 Labeled Unicast:")?;
    for (key, value) in bgp.shard.v4lu.0.iter() {
        for rib in value.iter() {
            show_labeled_row(&mut buf, &key.to_string(), rib, rpki)?;
        }
    }
    writeln!(buf, "IPv6 Labeled Unicast:")?;
    for (key, value) in bgp.shard.v6lu.0.iter() {
        for rib in value.iter() {
            show_labeled_row(&mut buf, &key.to_string(), rib, rpki)?;
        }
    }
    Ok(buf)
}

/// One labeled-unicast row: the unicast columns from `show bgp` plus
/// the per-prefix label (or `-` when absent), after the validation code
/// with `rpki`, as [`write_bgp_route_line`].
fn show_labeled_row(
    buf: &mut String,
    prefix: &str,
    rib: &BgpRib,
    rpki: bool,
) -> std::result::Result<(), std::fmt::Error> {
    if rpki {
        buf.push(rib.rpki.origin.code());
    }
    let stale = if rib.stale { "S" } else { " " };
    let valid = "*";
    let best = path_marker(rib);
    let internal = if rib.typ == BgpRibType::IBGP {
        "i"
    } else {
        " "
    };
    let nexthop = show_nexthop(&rib.attr);
    let label = rib
        .label
        .map(|l| l.label.to_string())
        .unwrap_or_else(|| "-".to_string());
    let med = show_med(&rib.attr);
    let local_pref = show_local_pref(&rib.attr);
    let weight = rib.weight;
    let mut aspath = show_aspath(&rib.attr);
    if !aspath.is_empty() {
        aspath.push(' ');
    }
    let origin = show_origin(&rib.attr);
    writeln!(
        buf,
        "{stale}{valid}{best}{internal} {:18} {:18} {:>8} {:>7} {:>6} {:>6} {}{}",
        prefix, nexthop, label, med, local_pref, weight, aspath, origin,
    )
}

/// `show bgp vpnv4 [A.B.C.D | A.B.C.D/M | summary]` — VPNv4 (SAFI
/// 128) Loc-RIB. No value dumps every RD's table; an address shows the
/// longest match inside each RD (the routes that contain it); a prefix
/// shows that exact entry; `summary` shows the VPNv4-enabled
/// neighbors. Mirrors [`show_bgp_ipv4`] on the unicast tree.
fn show_bgp_vpnv4(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    match args.string() {
        None => show_bgp_vpnv4_table(bgp, json),
        Some(tok) if tok == "summary" => {
            show_bgp_summary_one(bgp, AfiSafi::new(Afi::Ip, Safi::MplsVpn), json)
        }
        Some(tok) => show_bgp_vpnv4_entry(bgp, &tok),
    }
}

/// The all-RD VPNv4 table — `show bgp vpnv4` with no value.
fn show_bgp_vpnv4_table(bgp: &Bgp, json: bool) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let mut routes: Vec<BgpVpnv4RouteJson> = Vec::new();

        for (rd, value) in bgp.shard.v4vpn.iter() {
            for (prefix, ribs) in value.0.iter() {
                for rib in ribs.iter() {
                    let aspath_str = show_aspath(&rib.attr);
                    let origin_str = show_origin(&rib.attr);
                    let ecom_str = show_ecom(&rib.attr);

                    routes.push(BgpVpnv4RouteJson {
                        route_distinguisher: rd.to_string(),
                        prefix: prefix.to_string(),
                        valid: true,
                        best: rib.best_path,
                        internal: rib.typ == BgpRibType::IBGP,
                        route_type: if rib.typ == BgpRibType::IBGP {
                            "iBGP".to_string()
                        } else {
                            "eBGP".to_string()
                        },
                        next_hop: show_nexthop_vpn(&rib.nexthop),
                        metric: show_med2(&rib.attr),
                        local_pref: show_local_pref2(&rib.attr),
                        weight: rib.weight,
                        as_path: if aspath_str.is_empty() {
                            None
                        } else {
                            Some(aspath_str)
                        },
                        origin: if origin_str.is_empty() {
                            None
                        } else {
                            Some(origin_str)
                        },
                        extended_community: if ecom_str.is_empty() {
                            None
                        } else {
                            Some(ecom_str)
                        },
                        d_path: show_d_path(&rib.attr),
                        path_id: rib.remote_id,
                        local_path_id: rib.local_id,
                        label: rib.label.map(|l| l.label).unwrap_or(0),
                    });
                }
            }
        }

        return Ok(serde_json::to_string_pretty(&routes)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e)));
    }

    let mut buf = String::new();

    let _ = writeln!(
        buf,
        "     Network          Next Hop            Metric LocPrf Weight Path"
    );
    for (key, value) in bgp.shard.v4vpn.iter() {
        if !value.0.is_empty() {
            writeln!(buf, "Route Distinguisher: {}", key)?;
        }
        for (k, v) in value.0.iter() {
            for rib in v.iter() {
                let stale = if rib.stale { "S" } else { " " };
                let valid = "*";
                let best = path_marker(rib);
                let internal = if rib.typ == BgpRibType::IBGP {
                    "i"
                } else {
                    " "
                };
                let nexthop = show_nexthop_vpn(&rib.nexthop);
                let med = show_med(&rib.attr);
                let local_pref = show_local_pref(&rib.attr);
                let weight = rib.weight;
                let mut aspath = show_aspath(&rib.attr);
                if !aspath.is_empty() {
                    aspath.push(' ');
                }
                let add_path = format!("[{}] ", rib.local_id);
                let origin = show_origin(&rib.attr);
                let com = show_com(&rib.attr);
                writeln!(
                    buf,
                    "{stale}{valid}{best}{internal} {}{:18} {:18} {:>7} {:>6} {:>6} {}{}",
                    add_path,
                    k.to_string(),
                    nexthop,
                    med,
                    local_pref,
                    weight,
                    aspath,
                    origin,
                )?;
                let ecom = show_ecom(&rib.attr);
                let label = rib.label.map(|l| l.label).unwrap_or(0);
                writeln!(buf, "     {} label={}, {}", ecom, label, com)?;
            }
        }
    }
    Ok(buf)
}

/// `show bgp vpnv6 [X:X::X | X:X::X/M | summary]` — VPNv6 (SAFI 128)
/// Loc-RIB. The v6 twin of [`show_bgp_vpnv4`].
fn show_bgp_vpnv6(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    match args.string() {
        None => show_bgp_vpnv6_table(bgp, json),
        Some(tok) if tok == "summary" => {
            show_bgp_summary_one(bgp, AfiSafi::new(Afi::Ip6, Safi::MplsVpn), json)
        }
        Some(tok) => show_bgp_vpnv6_entry(bgp, &tok),
    }
}

/// The all-RD VPNv6 table — `show bgp vpnv6` with no value. Reuses
/// `BgpVpnv4RouteJson` (its `prefix` is a `String`, so family-agnostic).
fn show_bgp_vpnv6_table(bgp: &Bgp, json: bool) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let mut routes: Vec<BgpVpnv4RouteJson> = Vec::new();
        for (rd, value) in bgp.shard.v6vpn.iter() {
            for (prefix, ribs) in value.0.iter() {
                for rib in ribs.iter() {
                    let aspath_str = show_aspath(&rib.attr);
                    let origin_str = show_origin(&rib.attr);
                    let ecom_str = show_ecom(&rib.attr);
                    routes.push(BgpVpnv4RouteJson {
                        route_distinguisher: rd.to_string(),
                        prefix: prefix.to_string(),
                        valid: true,
                        best: rib.best_path,
                        internal: rib.typ == BgpRibType::IBGP,
                        route_type: if rib.typ == BgpRibType::IBGP {
                            "iBGP".to_string()
                        } else {
                            "eBGP".to_string()
                        },
                        next_hop: show_nexthop_vpn(&rib.nexthop),
                        metric: show_med2(&rib.attr),
                        local_pref: show_local_pref2(&rib.attr),
                        weight: rib.weight,
                        as_path: if aspath_str.is_empty() {
                            None
                        } else {
                            Some(aspath_str)
                        },
                        origin: if origin_str.is_empty() {
                            None
                        } else {
                            Some(origin_str)
                        },
                        extended_community: if ecom_str.is_empty() {
                            None
                        } else {
                            Some(ecom_str)
                        },
                        d_path: show_d_path(&rib.attr),
                        path_id: rib.remote_id,
                        local_path_id: rib.local_id,
                        label: rib.label.map(|l| l.label).unwrap_or(0),
                    });
                }
            }
        }
        return Ok(serde_json::to_string_pretty(&routes)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e)));
    }

    let mut buf = String::new();
    let _ = writeln!(
        buf,
        "     Network          Next Hop            Metric LocPrf Weight Path"
    );
    for (key, value) in bgp.shard.v6vpn.iter() {
        if !value.0.is_empty() {
            writeln!(buf, "Route Distinguisher: {}", key)?;
        }
        for (k, v) in value.0.iter() {
            for rib in v.iter() {
                let stale = if rib.stale { "S" } else { " " };
                let valid = "*";
                let best = path_marker(rib);
                let internal = if rib.typ == BgpRibType::IBGP {
                    "i"
                } else {
                    " "
                };
                let nexthop = show_nexthop_vpn(&rib.nexthop);
                let med = show_med(&rib.attr);
                let local_pref = show_local_pref(&rib.attr);
                let weight = rib.weight;
                let mut aspath = show_aspath(&rib.attr);
                if !aspath.is_empty() {
                    aspath.push(' ');
                }
                let add_path = format!("[{}] ", rib.local_id);
                let origin = show_origin(&rib.attr);
                let com = show_com(&rib.attr);
                writeln!(
                    buf,
                    "{stale}{valid}{best}{internal} {}{:18} {:18} {:>7} {:>6} {:>6} {}{}",
                    add_path,
                    k.to_string(),
                    nexthop,
                    med,
                    local_pref,
                    weight,
                    aspath,
                    origin,
                )?;
                let ecom = show_ecom(&rib.attr);
                let label = rib.label.map(|l| l.label).unwrap_or(0);
                writeln!(buf, "     {} label={}, {}", ecom, label, com)?;
            }
        }
    }
    Ok(buf)
}

/// Keyed form of [`show_bgp_vpnv6`] — per-RD detail for one prefix
/// (exact match) or host address (/128 lookup). Reuses the vpnv4 detail
/// writer (prefix passed as a string).
fn show_bgp_vpnv6_entry(bgp: &Bgp, tok: &str) -> std::result::Result<String, std::fmt::Error> {
    let mut out = String::new();
    if let Ok(net) = tok.parse::<Ipv6Net>() {
        for (rd, table) in bgp.shard.v6vpn.iter() {
            if let Some(ribs) = table.0.get(&net) {
                write_vpnv4_entry_detail(&mut out, bgp, rd, &net.to_string(), ribs)?;
            }
        }
    } else if let Ok(addr) = tok.parse::<std::net::Ipv6Addr>() {
        if let Ok(host) = Ipv6Net::new(addr, 128) {
            for (rd, table) in bgp.shard.v6vpn.iter() {
                if let Some(ribs) = table.0.get(&host) {
                    write_vpnv4_entry_detail(&mut out, bgp, rd, &host.to_string(), ribs)?;
                }
            }
        }
    } else {
        writeln!(out, "% Malformed IPv6 prefix/address: {tok}")?;
    }
    Ok(out)
}

fn show_adj_rib_routes_vpnv4<D: RibDirection>(
    routes: &BTreeMap<RouteDistinguisher, AdjRibTable<D>>,
    _router_id: Ipv4Addr,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let mut route_list: Vec<BgpVpnv4RouteJson> = Vec::new();

        for (rd, value) in routes.iter() {
            for (prefix, ribs) in value.0.iter() {
                for rib in ribs.iter() {
                    let aspath_str = show_aspath(&rib.attr);
                    let origin_str = show_origin(&rib.attr);
                    let ecom_str = show_ecom(&rib.attr);

                    route_list.push(BgpVpnv4RouteJson {
                        route_distinguisher: rd.to_string(),
                        prefix: prefix.to_string(),
                        valid: true,
                        best: rib.best_path,
                        internal: rib.typ == BgpRibType::IBGP,
                        route_type: if rib.typ == BgpRibType::IBGP {
                            "iBGP".to_string()
                        } else {
                            "eBGP".to_string()
                        },
                        next_hop: show_nexthop_vpn(&rib.nexthop),
                        metric: show_med2(&rib.attr),
                        local_pref: show_local_pref2(&rib.attr),
                        weight: rib.weight,
                        as_path: if aspath_str.is_empty() {
                            None
                        } else {
                            Some(aspath_str)
                        },
                        origin: if origin_str.is_empty() {
                            None
                        } else {
                            Some(origin_str)
                        },
                        extended_community: if ecom_str.is_empty() {
                            None
                        } else {
                            Some(ecom_str)
                        },
                        d_path: show_d_path(&rib.attr),
                        path_id: rib.remote_id,
                        local_path_id: rib.local_id,
                        label: rib.label.map(|l| l.label).unwrap_or(0),
                    });
                }
            }
        }

        return Ok(serde_json::to_string_pretty(&route_list)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e)));
    }

    let mut buf = String::new();

    writeln!(
        buf,
        "     Network          Next Hop            Metric LocPrf Weight Path"
    )?;
    for (key, value) in routes.iter() {
        if !value.0.is_empty() {
            writeln!(buf, "Route Distinguisher: {}", key)?;
        }
        for (k, v) in value.0.iter() {
            for rib in v.iter() {
                let stale = if rib.stale { "S" } else { " " };
                let valid = "*";
                let best = path_marker(rib);
                let internal = if rib.typ == BgpRibType::IBGP {
                    "i"
                } else {
                    " "
                };
                let nexthop = show_nexthop_vpn(&rib.nexthop);
                let med = show_med(&rib.attr);
                let local_pref = show_local_pref(&rib.attr);
                let weight = rib.weight;
                let mut aspath = show_aspath(&rib.attr);
                if !aspath.is_empty() {
                    aspath.push(' ');
                }
                let add_path = format!("[{}] ", rib.local_id);
                let origin = show_origin(&rib.attr);
                let com = show_com(&rib.attr);
                writeln!(
                    buf,
                    "{stale}{valid}{best}{internal} {}{:18} {:18} {:>7} {:>6} {:>6} {}{}",
                    add_path,
                    k.to_string(),
                    nexthop,
                    med,
                    local_pref,
                    weight,
                    aspath,
                    origin,
                )?;
                let ecom = show_ecom(&rib.attr);
                let label = rib.label.map(|l| l.label).unwrap_or(0);
                writeln!(buf, "     {} label={}, {}", ecom, label, com)?;
            }
        }
    }
    Ok(buf)
}

/// Render a per-peer EVPN Adj-RIB (In or Out) using the same per-prefix
/// layout as `show_bgp_evpn`. JSON output is not yet defined for EVPN
/// (parallel to `show_bgp_evpn`), so we return an empty array.
fn show_adj_rib_routes_evpn<D: RibDirection>(
    routes: &BTreeMap<RouteDistinguisher, AdjRibEvpnTable<D>>,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let mut out: Vec<EvpnRouteJson> = Vec::new();
        for (rd, table) in routes.iter() {
            for (prefix, ribs) in table.0.iter() {
                for rib in ribs.iter() {
                    out.push(evpn_route_json(rd, prefix, rib));
                }
            }
        }
        return Ok(serde_json::to_string_pretty(&out)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }

    let mut buf = String::new();

    writeln!(buf, "EVPN type-1 prefix: [1]:[ESI]:[EthTag]")?;
    writeln!(
        buf,
        "EVPN type-2 prefix: [2]:[EthTag]:[MAClen]:[MAC]:[IPlen]:[IP]"
    )?;
    writeln!(buf, "EVPN type-3 prefix: [3]:[EthTag]:[IPlen]:[OrigIP]")?;
    writeln!(buf, "EVPN type-4 prefix: [4]:[ESI]:[IPlen]:[OrigIP]")?;
    writeln!(buf, "EVPN type-5 prefix: [5]:[EthTag]:[IPlen]:[IP]")?;
    writeln!(
        buf,
        "EVPN type-6 prefix: [6]:[EthTag]:[SrcLen]:[Src]:[GrpLen]:[Grp]:[OrigLen]:[Orig]"
    )?;
    writeln!(
        buf,
        "EVPN type-7 prefix: [7]:[ESI]:[EthTag]:[SrcLen]:[Src]:[GrpLen]:[Grp]:[OrigLen]:[Orig]"
    )?;
    writeln!(
        buf,
        "EVPN type-8 prefix: [8]:[ESI]:[EthTag]:[SrcLen]:[Src]:[GrpLen]:[Grp]:[OrigLen]:[Orig]"
    )?;
    writeln!(buf, "EVPN type-9 prefix: [9]:[EthTag]:[RegionID]")?;
    writeln!(buf, "EVPN type-10 prefix: [10]:[EthTag]:[Src]:[Grp]:[Orig]")?;
    writeln!(buf, "EVPN type-11 prefix: [11]:[RouteKey]:[Orig]")?;
    writeln!(buf)?;

    writeln!(
        buf,
        "   Network          Next Hop            Metric LocPrf Weight Path"
    )?;

    for (rd, table) in routes.iter() {
        if table.0.is_empty() {
            continue;
        }
        writeln!(buf, "Route Distinguisher: {}", rd)?;

        for (prefix, ribs) in table.0.iter() {
            for rib in ribs.iter() {
                let valid = "*";
                let best = path_marker(rib);
                writeln!(buf, " {valid}{best}  {prefix}")?;

                let nexthop = show_nexthop(&rib.attr);
                let med = show_med(&rib.attr);
                let local_pref = show_local_pref(&rib.attr);
                let weight = rib.weight;
                let mut aspath = show_aspath(&rib.attr);
                if !aspath.is_empty() {
                    aspath.push(' ');
                }
                let origin = show_origin(&rib.attr);
                writeln!(
                    buf,
                    "                    {:20} {:>7} {:>6} {:>6} {}{}",
                    nexthop, med, local_pref, weight, aspath, origin
                )?;

                write_evpn_path_attrs(
                    &mut buf,
                    &evpn_attr_shown(prefix, rib),
                    rib.is_originated(),
                    path_level_esi(prefix, rib.esi),
                    rib.evpn_gw_ip,
                    evpn_transposed(rib),
                )?;
            }
        }
    }

    Ok(buf)
}

/// The neighbor `show bgp neighbor <name> …` is about, or what to say
/// instead. `name` is its address, or its interface if it is unnumbered.
pub(super) fn neighbor_arg<'a>(bgp: &'a Bgp, args: &mut Args) -> Result<&'a Peer, String> {
    let name = args
        .string()
        .ok_or_else(|| "% No neighbor specified".to_string())?;
    bgp.peers
        .get_by_name(&name)
        .ok_or_else(|| format!("% No such neighbor: {name}"))
}

fn show_bgp_advertised_evpn(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let peer = match neighbor_arg(bgp, &mut args) {
        Ok(peer) => peer,
        Err(error) => return Ok(error),
    };

    show_adj_rib_routes_evpn(&peer.adj_out.evpn, json)
}

fn show_bgp_received_evpn(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let peer = match neighbor_arg(bgp, &mut args) {
        Ok(peer) => peer,
        Err(error) => return Ok(error),
    };

    show_adj_rib_routes_evpn(&peer.adj_in.evpn, json)
}

fn show_bgp_advertised_vpnv4(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let peer = match neighbor_arg(bgp, &mut args) {
        Ok(peer) => peer,
        Err(error) => return Ok(error),
    };

    // Display Adj-RIB-Out routes (routes to be advertised after policy application)
    show_adj_rib_routes_vpnv4(&peer.adj_out.v4vpn, bgp.router_id, json)
}

fn show_bgp_received_vpnv4(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let peer = match neighbor_arg(bgp, &mut args) {
        Ok(peer) => peer,
        Err(error) => return Ok(error),
    };

    // Display Adj-RIB-In routes (received routes before policy application)
    let empty = BTreeMap::new();
    let tables = bgp
        .shard
        .adj_in(peer.ident)
        .map(|a| &a.v4vpn)
        .unwrap_or(&empty);
    show_adj_rib_routes_vpnv4(tables, bgp.router_id, json)
}

use crate::rib::util::IpAddrExt;

/// The keyed form of [`show_bgp_vpnv4`]: per-RD "BGP routing table
/// entry" detail for one value. An address picks the longest match
/// inside each RD's table; a prefix must match exactly.
fn show_bgp_vpnv4_entry(bgp: &Bgp, tok: &str) -> std::result::Result<String, std::fmt::Error> {
    let mut out = String::new();
    if tok.contains('/') {
        match tok.parse::<Ipv4Net>() {
            Ok(net) => {
                for (rd, table) in bgp.shard.v4vpn.iter() {
                    if let Some(ribs) = table.0.get(&net) {
                        write_vpnv4_entry_detail(&mut out, bgp, rd, &net.to_string(), ribs)?;
                    }
                }
            }
            Err(_) => writeln!(out, "% Malformed IPv4 prefix: {tok}")?,
        }
    } else {
        match tok.parse::<Ipv4Addr>() {
            Ok(addr) => {
                let host = addr.to_host_prefix();
                for (rd, table) in bgp.shard.v4vpn.iter() {
                    if let Some((prefix, ribs)) = table.0.get_lpm(&host) {
                        write_vpnv4_entry_detail(&mut out, bgp, rd, &prefix.to_string(), ribs)?;
                    }
                }
            }
            Err(_) => writeln!(out, "% Malformed IPv4 address: {tok}")?,
        }
    }
    Ok(out)
}

/// One RD's detail block — header lines plus the per-path breakdown.
/// Layout carried over from the legacy `show bgp vpnv4 route`.
fn write_vpnv4_entry_detail(
    out: &mut String,
    bgp: &Bgp,
    rd: &RouteDistinguisher,
    prefix: &str,
    ribs: &[BgpRib],
) -> std::result::Result<(), std::fmt::Error> {
    writeln!(out, "BGP routing table entry for {}", prefix)?;
    writeln!(out, "Paths: ({} available)", ribs.len())?;
    writeln!(out, "Route Distinguisher: {}", rd)?;
    for rib in ribs.iter() {
        // Display path identifier and router ID
        let best_marker = if rib.best_path { " best" } else { "" };
        let internal_marker = if rib.typ == BgpRibType::IBGP {
            "internal"
        } else {
            "external"
        };

        let from_addr = bgp
            .peers
            .addr_of(rib.ident)
            .map(|a| a.to_string())
            .unwrap_or_else(|| "self".to_string());
        writeln!(
            out,
            "  {} ({}), ({}{}) from {}",
            show_nexthop(&rib.attr),
            rib.router_id,
            internal_marker,
            best_marker,
            from_addr
        )?;

        // Display origin
        let origin_str = if let Some(origin) = &rib.attr.origin {
            match origin {
                Origin::Igp => "IGP",
                Origin::Egp => "EGP",
                Origin::Incomplete => "incomplete",
            }
        } else {
            "incomplete"
        };

        // Build attribute line
        let mut attr_parts = vec![format!("Origin {}", origin_str)];

        if let Some(med) = &rib.attr.med {
            attr_parts.push(format!("metric {}", med.med));
        }

        if let Some(local_pref) = &rib.attr.local_pref {
            attr_parts.push(format!("localpref {}", local_pref.local_pref));
        }

        writeln!(out, "    {}", attr_parts.join(", "))?;

        // Display AS path if present
        if let Some(aspath) = &rib.attr.aspath
            && !aspath.segs.is_empty()
        {
            writeln!(out, "    AS path: {}", aspath)?;
        }

        // Display route reflection attributes if present (RFC 4456)
        if let Some(originator_id) = &rib.attr.originator_id {
            write!(out, "    Originator: {}", originator_id.id)?;

            if let Some(cluster_list) = &rib.attr.cluster_list {
                write!(out, ", Cluster list: ")?;
                let cluster_ids: Vec<String> =
                    cluster_list.list.iter().map(|id| id.to_string()).collect();
                write!(out, "{}", cluster_ids.join(" "))?;
            }
            writeln!(out)?;
        } else if let Some(cluster_list) = &rib.attr.cluster_list {
            // Cluster list without originator (shouldn't normally happen, but handle it)
            write!(out, "    Cluster list: ")?;
            let cluster_ids: Vec<String> =
                cluster_list.list.iter().map(|id| id.to_string()).collect();
            writeln!(out, "{}", cluster_ids.join(" "))?;
        }

        if let Some(d_path) = &rib.attr.d_path {
            writeln!(out, "    D-PATH: {d_path}")?;
        }

        // SRv6 L3VPN (RFC 9252): the service SID the route carries, whole
        // even when its originator transposed it into the label.
        if let Some(label) = rib.label {
            writeln!(out, "    Label: {}", label.label)?;
        }
        for (sid, behavior, transposed) in srv6_l3_sids_whole(rib) {
            writeln!(
                out,
                "    {}: {} ({}{})",
                if rib.is_originated() {
                    "Local SID"
                } else {
                    "Remote SID"
                },
                sid,
                srv6_behavior_name(behavior),
                if transposed { ", transposed" } else { "" }
            )?;
        }

        writeln!(out, "    Reason: {}", rib.best_reason)?;

        writeln!(out)?;
    }
    Ok(())
}

/// The SRv6 L3 Service SIDs of a VPNv4 / VPNv6 (or unicast) row, each
/// with its endpoint behavior and whether its originator transposed it
/// (RFC 9252 §4). A transposed SID is put back together from the row's
/// label, the 20-bit Label Value of the NLRI; nothing else carries one.
pub(super) fn srv6_l3_sids_whole(
    rib: &super::route::BgpRib,
) -> Vec<(std::net::Ipv6Addr, u16, bool)> {
    let Some(ps) = rib.attr.prefix_sid.as_ref() else {
        return Vec::new();
    };
    let label = rib.label.map(|l| l.label).unwrap_or(0);
    let whole = ps.untransposed(label, bgp_packet::SRV6_TRANSPOSITION_LABEL_BITS);
    let sids = |ps: &bgp_packet::PrefixSid| -> Vec<(std::net::Ipv6Addr, u16, bool)> {
        ps.tlvs
            .iter()
            .filter_map(|t| match t {
                bgp_packet::PrefixSidTlv::Srv6L3Service(svc) => Some(svc),
                _ => None,
            })
            .flat_map(|svc| svc.sids.iter())
            .map(|i| {
                let t = i.structure.is_some_and(|st| st.is_transposed());
                (i.sid, i.behavior, t)
            })
            .collect()
    };
    sids(ps)
        .into_iter()
        .zip(sids(&whole))
        .map(|((_, _, was), (sid, behavior, _))| (sid, behavior, was))
        .collect()
}

/// IOS-XR-style detail block for one prefix's path set. Shared by the
/// address (longest-match) and exact-prefix lookups across both
/// families — family-neutral, keyed only on the prefix `Display` and
/// the family-agnostic `BgpRib`/`BgpAttr`.
fn write_bgp_entry_detail<V: BgpShowView>(
    out: &mut String,
    bgp: &V,
    prefix: &str,
    ribs: &[BgpRib],
) -> std::result::Result<(), std::fmt::Error> {
    writeln!(out, "BGP routing table entry for {}", prefix)?;
    writeln!(out, "Paths: ({} available)", ribs.len())?;
    for rib in ribs.iter() {
        write_local_import(out, rib)?;
        // Display path identifier and router ID
        let best_marker = if rib.best_path { " best" } else { "" };
        let internal_marker = if rib.local_import.is_some() {
            "local import"
        } else if rib.typ == BgpRibType::IBGP {
            "internal"
        } else {
            "external"
        };

        let from_addr = rib
            .local_import
            .as_ref()
            .map(|candidate| candidate.path.source.clone())
            .or_else(|| bgp.peers().addr_of(rib.ident).map(|a| a.to_string()))
            .unwrap_or_else(|| "self".to_string());
        writeln!(
            out,
            "  {} ({}), ({}{}) from {}",
            show_nexthop_learned(rib),
            rib.router_id,
            internal_marker,
            best_marker,
            from_addr
        )?;

        // Display origin
        let origin_str = if let Some(origin) = &rib.attr.origin {
            match origin {
                Origin::Igp => "IGP",
                Origin::Egp => "EGP",
                Origin::Incomplete => "incomplete",
            }
        } else {
            "incomplete"
        };

        // Primary attribute line. Origin is always present; MED and
        // localpref appear only when carried; weight is computed locally
        // for every path, so it is always shown (matching the table view).
        let mut attr_parts = vec![format!("Origin {}", origin_str)];

        if let Some(med) = &rib.attr.med {
            attr_parts.push(format!("metric {}", med.med));
        }

        if let Some(local_pref) = &rib.attr.local_pref {
            attr_parts.push(format!("localpref {}", local_pref.local_pref));
        }

        attr_parts.push(format!("weight {}", rib.weight));

        // The IGP cost to the next hop best-path compared (RFC 4271
        // §9.1.2.2 (e)). Shown when there is one, as FRR does: 0 is also
        // what a path NHT does not track carries.
        if rib.igp_metric != 0 {
            attr_parts.push(format!("IGP metric {}", rib.igp_metric));
        }

        writeln!(out, "    {}", attr_parts.join(", "))?;

        // Display AS path if present
        if let Some(aspath) = &rib.attr.aspath
            && !aspath.segs.is_empty()
        {
            writeln!(out, "    AS path: {}", aspath)?;
        }

        // RPKI origin validation state (RFC 6811), while `rpki` is in use.
        if bgp.rpki_shown() {
            writeln!(out, "    RPKI validation state: {}", rib.rpki.origin)?;
        }
        // What the verification of the AS_PATH against the ASPA records
        // came to, while something feeds the ASPA table. A route that
        // was not verified says so: a neighbor without `otc-local-role`
        // is a gap an operator wants to see.
        if bgp.shard().rpki.aspa_active() {
            writeln!(out, "    ASPA verification state: {}", rib.rpki.aspa)?;
        }

        // Communities (RFC 1997), extended communities (RFC 4360), and
        // large communities (RFC 8092) — one line each, only when the
        // attribute is carried and decodes to a non-empty list.
        if let Some(com) = &rib.attr.com {
            let s = com.to_string();
            if !s.is_empty() {
                writeln!(out, "    Community: {}", s)?;
            }
        }
        if let Some(ecom) = &rib.attr.ecom {
            let s = ecom.to_string();
            if !s.is_empty() {
                writeln!(out, "    Extended community: {}", s)?;
            }
        }
        if let Some(lcom) = &rib.attr.lcom {
            let s = lcom.to_string();
            if !s.is_empty() {
                writeln!(out, "    Large community: {}", s)?;
            }
        }

        // Display route reflection attributes if present (RFC 4456)
        if let Some(originator_id) = &rib.attr.originator_id {
            write!(out, "    Originator: {}", originator_id.id)?;

            if let Some(cluster_list) = &rib.attr.cluster_list {
                write!(out, ", Cluster list: ")?;
                let cluster_ids: Vec<String> =
                    cluster_list.list.iter().map(|id| id.to_string()).collect();
                write!(out, "{}", cluster_ids.join(" "))?;
            }
            writeln!(out)?;
        } else if let Some(cluster_list) = &rib.attr.cluster_list {
            // Cluster list without originator (shouldn't normally happen, but handle it)
            write!(out, "    Cluster list: ")?;
            let cluster_ids: Vec<String> =
                cluster_list.list.iter().map(|id| id.to_string()).collect();
            writeln!(out, "{}", cluster_ids.join(" "))?;
        }

        // Aggregation (RFC 4271 §5.1.6/§5.1.7).
        if rib.attr.atomic_aggregate.is_some() {
            writeln!(out, "    Atomic aggregate")?;
        }
        if let Some(agg) = &rib.attr.aggregator {
            writeln!(out, "    Aggregator: AS {} {}", agg.asn, agg.ip)?;
        }

        // Accumulated IGP metric (RFC 7311).
        if let Some(aigp) = &rib.attr.aigp {
            writeln!(out, "    AIGP metric: {}", aigp.aigp)?;
        }

        // RFC 9234 Only-to-Customer (IOS XR spelling).
        if let Some(otc) = &rib.attr.otc {
            writeln!(out, "    OTC-AS: {}", otc.asn)?;
        }
        if let Some(d_path) = &rib.attr.d_path {
            let looped = if d_path_looped(bgp.domains(), &rib.attr) {
                ", looped"
            } else {
                ""
            };
            writeln!(out, "    D-PATH: {d_path}{looped}")?;
        }

        // Surface BGP Color extended communities (RFC 9012 §4.3). The
        // color-aware nexthop resolver consumes these; surfacing here
        // gives operators visibility into the CO bits.
        let colors: Vec<String> = rib
            .attr
            .colors()
            .map(|c| format!("{} (CO={})", c.color, c.co_bits()))
            .collect();
        if !colors.is_empty() {
            writeln!(out, "    Color: {}", colors.join(", "))?;
        }

        // MPLS labels: the received service/transport label and, for
        // BGP-LU rows, the label we allocated locally for this prefix.
        if let Some(label) = &rib.label {
            writeln!(out, "    Received label: {}", label.label)?;
        }
        if let Some(local_label) = rib.local_label {
            writeln!(out, "    Local label: {}", local_label)?;
        }

        // BGP Prefix-SID (RFC 8669 §3.1 Label-Index for SR-MPLS; RFC 9252
        // SRv6 L3 Service SID + endpoint behavior). The SID is labelled
        // "Local SID" when we originated the route (the SID is ours) and
        // "Remote SID" when it was learned from a peer.
        if let Some(li) = rib.attr.prefix_sid_label_index() {
            writeln!(out, "    Prefix-SID Label-Index: {}", li)?;
        }
        // Every SRv6 L3 service SID, not just the first: an originator
        // may advertise a split End.DT4 + End.DT6 pair, and the FIB
        // picks per destination family — show what is actually carried.
        // A SID the originator transposed (RFC 9252 §4) is shown whole,
        // put back together from the route's label, and says so.
        for (sid, behavior, transposed) in srv6_l3_sids_whole(rib) {
            let kind = if rib.is_originated() {
                "Local SID"
            } else {
                "Remote SID"
            };
            writeln!(
                out,
                "    {}: {} ({}{})",
                kind,
                sid,
                srv6_behavior_name(behavior),
                if transposed { ", transposed" } else { "" }
            )?;
        }

        // Why the best path won: the comparison that decided it against
        // the runner-up (the `Reason:` of the VPN detail, on the best
        // path only).
        if rib.best_path {
            writeln!(out, "    Reason: {}", rib.best_reason)?;
        }

        writeln!(out)?;
    }
    Ok(())
}

/// `show bgp` / `show bgp ipv4 [A.B.C.D | A.B.C.D/M]` — IPv4 unicast.
/// No value dumps the whole Loc-RIB; an address shows the longest
/// match (the routes that contain it); a prefix shows that exact entry.
fn show_bgp_ipv4<V: BgpShowView>(
    bgp: &V,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let Some(tok) = args.string() else {
        return render_unicast_table(&bgp.shard().v4.0, json, bgp.rpki_shown(), bgp.domains());
    };
    // `summary` arrives as the list-key value (an enum arm of the key
    // union — see exec.yang), not as a separate path element.
    if tok == "summary" {
        return show_bgp_summary_one(bgp, AfiSafi::new(Afi::Ip, Safi::Unicast), json);
    }
    let mut out = String::new();
    if tok.contains('/') {
        match tok.parse::<Ipv4Net>() {
            Ok(net) => {
                if let Some(ribs) = bgp.shard().v4.0.get(&net) {
                    write_bgp_entry_detail(&mut out, bgp, &net.to_string(), ribs)?;
                }
            }
            Err(_) => writeln!(out, "% Malformed IPv4 prefix: {tok}")?,
        }
    } else {
        match tok.parse::<Ipv4Addr>() {
            Ok(addr) => {
                if let Some((prefix, ribs)) = bgp.shard().v4.0.get_lpm(&addr.to_host_prefix()) {
                    write_bgp_entry_detail(&mut out, bgp, &prefix.to_string(), ribs)?;
                }
            }
            Err(_) => writeln!(out, "% Malformed IPv4 address: {tok}")?,
        }
    }
    Ok(out)
}

/// `show bgp ipv4 A.B.C.D/M longer-prefix` — the prefix and every more
/// specific entry (equal-or-longer), in table format.
fn show_bgp_ipv4_longer<V: BgpShowView>(
    bgp: &V,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let mut out = String::new();
    let Some(tok) = args.string() else {
        if json {
            return Ok("[]".to_string());
        }
        return Ok(String::from("% Specify an IPv4 prefix\n"));
    };
    let net = if tok.contains('/') {
        tok.parse::<Ipv4Net>().ok()
    } else {
        tok.parse::<Ipv4Addr>().ok().map(|a| a.to_host_prefix())
    };
    let Some(net) = net else {
        if json {
            return Ok("[]".to_string());
        }
        writeln!(out, "% Malformed IPv4 prefix: {tok}")?;
        return Ok(out);
    };
    let rpki = bgp.rpki_shown();
    if json {
        let mut routes: Vec<BgpRouteJson> = Vec::new();
        for (prefix, ribs) in bgp.shard().v4.0.children(&net) {
            for rib in ribs.iter() {
                let looped = d_path_looped(bgp.domains(), &rib.attr);
                routes.push(bgp_route_json(prefix.to_string(), rib, rpki, looped));
            }
        }
        return Ok(serde_json::to_string_pretty(&routes)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e)));
    }
    push_bgp_header(&mut out, rpki);
    for (prefix, ribs) in bgp.shard().v4.0.children(&net) {
        for rib in ribs.iter() {
            write_bgp_route_line(&mut out, &prefix.to_string(), rib, rpki)?;
        }
    }
    Ok(out)
}

/// `show bgp ipv6 [X:X::X:X | X:X::X:X/M]` — IPv6 unicast sibling of
/// [`show_bgp_ipv4`].
fn show_bgp_ipv6<V: BgpShowView>(
    bgp: &V,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let Some(tok) = args.string() else {
        return render_unicast_table(&bgp.shard().v6.0, json, bgp.rpki_shown(), bgp.domains());
    };
    if tok == "summary" {
        return show_bgp_summary_one(bgp, AfiSafi::new(Afi::Ip6, Safi::Unicast), json);
    }
    let mut out = String::new();
    if tok.contains('/') {
        match tok.parse::<Ipv6Net>() {
            Ok(net) => {
                if let Some(ribs) = bgp.shard().v6.0.get(&net) {
                    write_bgp_entry_detail(&mut out, bgp, &net.to_string(), ribs)?;
                }
            }
            Err(_) => writeln!(out, "% Malformed IPv6 prefix: {tok}")?,
        }
    } else {
        match tok.parse::<Ipv6Addr>() {
            Ok(addr) => {
                if let Some((prefix, ribs)) = bgp.shard().v6.0.get_lpm(&addr.to_host_prefix()) {
                    write_bgp_entry_detail(&mut out, bgp, &prefix.to_string(), ribs)?;
                }
            }
            Err(_) => writeln!(out, "% Malformed IPv6 address: {tok}")?,
        }
    }
    Ok(out)
}

/// `show bgp ipv6 X:X::X:X/M longer-prefix` — IPv6 sibling of
/// [`show_bgp_ipv4_longer`].
fn show_bgp_ipv6_longer<V: BgpShowView>(
    bgp: &V,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let mut out = String::new();
    let Some(tok) = args.string() else {
        if json {
            return Ok("[]".to_string());
        }
        return Ok(String::from("% Specify an IPv6 prefix\n"));
    };
    let net = if tok.contains('/') {
        tok.parse::<Ipv6Net>().ok()
    } else {
        tok.parse::<Ipv6Addr>().ok().map(|a| a.to_host_prefix())
    };
    let Some(net) = net else {
        if json {
            return Ok("[]".to_string());
        }
        writeln!(out, "% Malformed IPv6 prefix: {tok}")?;
        return Ok(out);
    };
    let rpki = bgp.rpki_shown();
    if json {
        let mut routes: Vec<BgpRouteJson> = Vec::new();
        for (prefix, ribs) in bgp.shard().v6.0.children(&net) {
            for rib in ribs.iter() {
                let looped = d_path_looped(bgp.domains(), &rib.attr);
                routes.push(bgp_route_json(prefix.to_string(), rib, rpki, looped));
            }
        }
        return Ok(serde_json::to_string_pretty(&routes)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e)));
    }
    push_bgp_header(&mut out, rpki);
    for (prefix, ribs) in bgp.shard().v6.0.children(&net) {
        for rib in ribs.iter() {
            write_bgp_route_line(&mut out, &prefix.to_string(), rib, rpki)?;
        }
    }
    Ok(out)
}

/// The Loc-RIB rows of `table` whose states `keep` picks, in table
/// format or as a JSON array.
fn render_rpki_state<P>(
    table: &PrefixMap<P, Vec<BgpRib>>,
    keep: impl Fn(crate::rpki::Validity) -> bool + Copy,
    json: bool,
    rpki: bool,
    domains: Option<super::vrf::Domains>,
) -> std::result::Result<String, std::fmt::Error>
where
    P: Prefix + std::fmt::Display,
{
    let rows = table.iter().flat_map(|(prefix, ribs)| {
        let prefix = prefix.to_string();
        ribs.iter()
            .filter(move |rib| keep(rib.rpki))
            .map(move |rib| (prefix.clone(), rib))
    });
    if json {
        let routes: Vec<BgpRouteJson> = rows
            .map(|(prefix, rib)| {
                bgp_route_json(prefix, rib, rpki, d_path_looped(domains, &rib.attr))
            })
            .collect();
        return Ok(serde_json::to_string_pretty(&routes)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e)));
    }
    let mut out = String::new();
    push_bgp_header(&mut out, rpki);
    for (prefix, rib) in rows {
        write_bgp_route_line(&mut out, &prefix, rib, rpki)?;
    }
    Ok(out)
}

/// The validation state `show bgp rpki <state>` names.
fn rpki_state_arg(args: &mut Args) -> std::result::Result<crate::rpki::RpkiState, String> {
    let Some(tok) = args.string() else {
        return Err(String::from(
            "% Specify a validation state: valid, invalid or not-found\n",
        ));
    };
    crate::rpki::RpkiState::from_keyword(&tok)
        .ok_or_else(|| format!("% Unknown validation state: {tok}\n"))
}

/// `show bgp rpki <valid|invalid|not-found> [ipv4]` — the IPv4 unicast
/// routes in that RPKI origin validation state (RFC 6811). While `rpki`
/// is not in use every route is not-found.
fn show_bgp_rpki_ipv4<V: BgpShowView>(
    bgp: &V,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    match rpki_state_arg(&mut args) {
        Ok(state) => render_rpki_state(
            &bgp.shard().v4.0,
            |rpki| rpki.origin == state,
            json,
            bgp.rpki_shown(),
            bgp.domains(),
        ),
        Err(e) => Ok(e),
    }
}

/// `show bgp rpki <valid|invalid|not-found> ipv6` — the IPv6 unicast
/// twin of [`show_bgp_rpki_ipv4`].
fn show_bgp_rpki_ipv6<V: BgpShowView>(
    bgp: &V,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    match rpki_state_arg(&mut args) {
        Ok(state) => render_rpki_state(
            &bgp.shard().v6.0,
            |rpki| rpki.origin == state,
            json,
            bgp.rpki_shown(),
            bgp.domains(),
        ),
        Err(e) => Ok(e),
    }
}

/// The outcome `show bgp aspa <state>` names.
fn aspa_state_arg(args: &mut Args) -> std::result::Result<crate::rpki::AspaState, String> {
    let Some(tok) = args.string() else {
        return Err(String::from(
            "% Specify an ASPA verification state: valid, unknown or invalid\n",
        ));
    };
    crate::rpki::AspaState::from_keyword(&tok)
        .ok_or_else(|| format!("% Unknown ASPA verification state: {tok}\n"))
}

/// `show bgp aspa <valid|unknown|invalid> [ipv4]` — the IPv4 unicast
/// routes whose AS_PATH the ASPA verification found so
/// (draft-ietf-sidrops-aspa-verification). A route that was not
/// verified is in none of the three.
fn show_bgp_aspa_ipv4<V: BgpShowView>(
    bgp: &V,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    match aspa_state_arg(&mut args) {
        Ok(state) => render_rpki_state(
            &bgp.shard().v4.0,
            |rpki| rpki.aspa == state,
            json,
            bgp.rpki_shown(),
            bgp.domains(),
        ),
        Err(e) => Ok(e),
    }
}

/// `show bgp aspa <valid|unknown|invalid> ipv6` — the IPv6 unicast twin
/// of [`show_bgp_aspa_ipv4`].
fn show_bgp_aspa_ipv6<V: BgpShowView>(
    bgp: &V,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    match aspa_state_arg(&mut args) {
        Ok(state) => render_rpki_state(
            &bgp.shard().v6.0,
            |rpki| rpki.aspa == state,
            json,
            bgp.rpki_shown(),
            bgp.domains(),
        ),
        Err(e) => Ok(e),
    }
}

// Common helper function for displaying Adj-RIB routes. `rpki`: show
// each route's RPKI validation state — for an Adj-RIB-In, while `rpki`
// is in use. An advertised route has none to show.
// `nexthop`: the next hop of a route, `show_nexthop_learned` for an
// Adj-RIB-In.
pub(super) fn show_adj_rib_routes<P: std::fmt::Display>(
    routes: &std::collections::BTreeMap<P, Vec<crate::bgp::route::BgpRib>>,
    router_id: Ipv4Addr,
    json: bool,
    rpki: bool,
    nexthop: impl Fn(&BgpRib) -> String,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let mut route_list: Vec<BgpRouteJson> = Vec::new();

        for (key, value) in routes.iter() {
            for rib in value.iter() {
                let aspath_str = show_aspath(&rib.attr);
                let origin_str = show_origin(&rib.attr);
                let (community, ext_community, large_community) = show_communities(&rib.attr);

                route_list.push(BgpRouteJson {
                    prefix: key.to_string(),
                    local_import: local_import_json(rib),
                    valid: !rib.local_import_pending(),
                    best: rib.best_path,
                    internal: rib.typ == BgpRibType::IBGP,
                    route_type: if rib.typ == BgpRibType::IBGP {
                        "iBGP".to_string()
                    } else {
                        "eBGP".to_string()
                    },
                    next_hop: nexthop(rib),
                    metric: show_med2(&rib.attr),
                    local_pref: show_local_pref2(&rib.attr),
                    weight: rib.weight,
                    as_path: if aspath_str.is_empty() {
                        None
                    } else {
                        Some(aspath_str)
                    },
                    origin: if origin_str.is_empty() {
                        None
                    } else {
                        Some(origin_str)
                    },
                    community,
                    ext_community,
                    large_community,
                    unknown_attributes: show_unknown_attrs(&rib.attr),
                    otc_as: rib.attr.otc.map(|o| o.asn),
                    d_path: show_d_path(&rib.attr),
                    looped: false,
                    rpki_validation_state: rpki.then(|| rib.rpki.origin.as_str()),
                    aspa_verification_state: aspa_json(rib),
                });
            }
        }

        return Ok(serde_json::to_string_pretty(&route_list)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize routes: {}\"}}", e)));
    }

    let mut buf = String::new();
    writeln!(
        buf,
        "BGP table version is 0, local router ID is {}",
        router_id
    )?;
    writeln!(
        buf,
        "Status codes: s suppressed, d damped, h history, * valid, > best, = multipath,"
    )?;
    writeln!(
        buf,
        "              i internal, r RIB-failure, S Stale, R Removed"
    )?;
    writeln!(buf, "Origin codes: i - IGP, e - EGP, ? - incomplete")?;
    if rpki {
        writeln!(
            buf,
            "RPKI validation codes: V valid, I invalid, N Not found"
        )?;
    }
    writeln!(buf)?;
    writeln!(
        buf,
        "{}    Network            Next Hop            Metric LocPrf Weight Path",
        if rpki { " " } else { "" }
    )?;

    for (key, value) in routes.iter() {
        for rib in value.iter() {
            if rpki {
                buf.push(rib.rpki.origin.code());
            }
            let stale = if rib.stale { "S" } else { " " };
            let valid = "*";
            let best = path_marker(rib);
            let internal = if rib.typ == BgpRibType::IBGP {
                "i"
            } else {
                " "
            };
            let nexthop = nexthop(rib);
            let med = show_med(&rib.attr);
            let local_pref = show_local_pref(&rib.attr);
            let weight = rib.weight;
            let mut aspath = show_aspath(&rib.attr);
            if !aspath.is_empty() {
                aspath.push(' ');
            }
            let origin = show_origin(&rib.attr);
            writeln!(
                buf,
                "{stale}{valid}{best}{internal} {:<18} {:<18} {:>7} {:>6} {:>6} {}{}",
                key.to_string(),
                nexthop,
                med,
                local_pref,
                weight,
                aspath,
                origin,
            )?;
        }
    }

    writeln!(buf)?;
    writeln!(buf, "Total number of prefixes {}", routes.len())?;

    Ok(buf)
}

fn show_bgp_advertised(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let peer = match neighbor_arg(bgp, &mut args) {
        Ok(peer) => peer,
        Err(error) => return Ok(error),
    };

    // Display Adj-RIB-Out routes (routes to be advertised after policy application)
    show_adj_rib_routes(&peer.adj_out.v4.0, bgp.router_id, json, false, |rib| {
        show_nexthop_sent_v4(rib, peer.enhe_next_hop)
    })
}

fn show_bgp_received(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let peer = match neighbor_arg(bgp, &mut args) {
        Ok(peer) => peer,
        Err(error) => return Ok(error),
    };

    // Display Adj-RIB-In routes (received routes before policy application)
    let empty = BTreeMap::new();
    let table = bgp
        .shard
        .adj_in(peer.ident)
        .map(|a| &a.v4.0)
        .unwrap_or(&empty);
    show_adj_rib_routes(
        table,
        bgp.router_id,
        json,
        bgp.rpki_shown(),
        show_nexthop_learned,
    )
}

/// `show bgp neighbor <X> advertised-routes ipv6` — the v6-unicast twin
/// of [`show_bgp_advertised`]. The IPv6 Adj-RIB-Out always lives on the
/// peer (`adj_out.v6`); unlike the v4 path, v6 egress is never moved to
/// the per-peer egress task (PET is v4-only), so this reads the peer copy
/// directly at any shard count.
fn show_bgp_advertised_ipv6(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let peer = match neighbor_arg(bgp, &mut args) {
        Ok(peer) => peer,
        Err(error) => return Ok(error),
    };

    show_adj_rib_routes(&peer.adj_out.v6.0, bgp.router_id, json, false, |rib| {
        show_nexthop(&rib.attr)
    })
}

/// `show bgp neighbor <X> received-routes ipv6` — the v6-unicast twin of
/// [`show_bgp_received`]. The IPv6 Adj-RIB-In lives in main's `bgp.shard`
/// (`route_ipv6_update` runs on `bgp.shard`, not the pool), so it is read
/// directly with no scatter-gather — the v4 N>1 pool path has no v6 twin.
fn show_bgp_received_ipv6(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let peer = match neighbor_arg(bgp, &mut args) {
        Ok(peer) => peer,
        Err(error) => return Ok(error),
    };

    let empty = BTreeMap::new();
    let table = bgp
        .shard
        .adj_in(peer.ident)
        .map(|a| &a.v6.0)
        .unwrap_or(&empty);
    show_adj_rib_routes(
        table,
        bgp.router_id,
        json,
        bgp.rpki_shown(),
        show_nexthop_learned,
    )
}

/// The "BGP router identifier" field of the summary headers.
fn summary_router_id<V: BgpShowView>(bgp: &V) -> String {
    if bgp.router_id().is_unspecified() {
        "Not Configured".to_string()
    } else {
        bgp.router_id().to_string()
    }
}

fn summary_peer_row_json(
    shard: &super::shard::BgpShard,
    peer: &Peer,
    afi: Afi,
    safi: Safi,
    counts: Option<&SummaryCounts>,
) -> BgpPeerSummaryJson {
    let mut msg_sent: u64 = 0;
    let mut msg_rcvd: u64 = 0;
    for counter in peer.message_counts().iter() {
        msg_sent += counter.sent;
        msg_rcvd += counter.rcvd;
    }

    let (pfx_rcvd, pfx_sent) = summary_pfx_counts(shard, peer, afi, safi, counts);

    // FRR-style State/PfxRcd column: an Established session shows its
    // received-prefix count in place of the state word.
    let state = if peer.state != State::Established {
        peer.state.to_str().to_string()
    } else {
        pfx_rcvd.to_string()
    };

    BgpPeerSummaryJson {
        neighbor: peer.display_name(),
        interface: peer.ifname.clone(),
        remote_as: peer.remote_as,
        msg_rcvd,
        msg_sent,
        up_down: uptime(&peer.instant),
        state,
        session_state: summary_state(peer).to_string(),
        established_msec: (peer.state == State::Established)
            .then(|| peer.instant.map(|t| t.elapsed().as_millis() as u64))
            .flatten(),
        local_as: peer.open_local_as(),
        description: peer.config.description.clone(),
        hostname: peer
            .cap_recv
            .fqdn
            .as_ref()
            .map(|f| f.hostname().to_string()),
        pfx_rcvd,
        pfx_sent,
        maximum_prefix_overflow: super::max_prefix::overflow_show(peer),
    }
}

fn summary_section_json<V: BgpShowView>(
    bgp: &V,
    afi_safi: AfiSafi,
    counts: Option<&SummaryCounts>,
) -> BgpAfiSafiSummaryJson {
    // v4-unicast only; see `write_summary_section`.
    let section_counts = counts.filter(|_| afi_safi == AfiSafi::new(Afi::Ip, Safi::Unicast));
    BgpAfiSafiSummaryJson {
        afi_safi: afi_safi_summary_label(afi_safi.afi, afi_safi.safi).to_string(),
        rib_entries: rib_entries_count(bgp, &afi_safi),
        // `iter_all` for the same reason as the text renderer:
        // interface-keyed (unnumbered) peers must be listed.
        peers: bgp
            .peers()
            .iter_all()
            .filter(|(_, peer)| peer.config.mp.has(&afi_safi))
            .map(|(_, peer)| {
                summary_peer_row_json(
                    bgp.shard(),
                    peer,
                    afi_safi.afi,
                    afi_safi.safi,
                    section_counts,
                )
            })
            .collect(),
    }
}

fn summary_json_render(summary: &BgpSummaryJson) -> String {
    serde_json::to_string_pretty(summary)
        .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize summary: {}\"}}", e))
}

fn show_bgp_summary<V: BgpShowView>(
    bgp: &V,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    summary_all(bgp, json, None)
}

/// Body of `show bgp summary` (every configured AFI/SAFI), parameterised on the
/// optional gathered v4 counts. `None` is the synchronous path (the row reads
/// its main-side Adj-RIBs); `Some` is the async gate-on / N>1 path via
/// [`render_summary_with_counts`].
fn summary_all<V: BgpShowView>(
    bgp: &V,
    json: bool,
    counts: Option<&SummaryCounts>,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let summary = BgpSummaryJson {
            router_id: summary_router_id(bgp),
            local_as: bgp.asn(),
            suppress_fib_pending: summary_fib_pending(bgp),
            afi_safis: configured_afi_safis(bgp)
                .into_iter()
                .map(|afi_safi| summary_section_json(bgp, afi_safi, counts))
                .collect(),
        };
        return Ok(summary_json_render(&summary));
    }

    let mut buf = String::new();

    if bgp.peers().is_empty() {
        let router_id = summary_router_id(bgp);
        let asn = if bgp.asn() == 0 {
            "Not Configured".to_string()
        } else {
            bgp.asn().to_string()
        };
        writeln!(
            buf,
            "BGP router identifier {}, local AS number {} VRF default vrf-id 0",
            router_id, asn
        )?;
        writeln!(buf)?;
        writeln!(buf, "No neighbor has been configured")?;
        return Ok(buf);
    }

    // One section per locally-configured AFI/SAFI, separated by a blank
    // line. Sections are sorted by (afi, safi) ascending so that the
    // output is deterministic across runs.
    for (i, afi_safi) in configured_afi_safis(bgp).into_iter().enumerate() {
        if i > 0 {
            writeln!(buf)?;
        }
        write_summary_section(&mut buf, bgp, afi_safi, counts)?;
    }

    Ok(buf)
}

/// One-section summary for a single AFI/SAFI — `show bgp
/// {ipv4,ipv6,vpnv4,evpn} summary`. Lists only the neighbors that
/// have that AFI/SAFI enabled.
fn show_bgp_summary_one<V: BgpShowView>(
    bgp: &V,
    afi_safi: AfiSafi,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    summary_one(bgp, afi_safi, json, None)
}

/// Body of `show bgp <afi> summary`, parameterised on the optional gathered v4
/// counts (see [`summary_all`]).
fn summary_one<V: BgpShowView>(
    bgp: &V,
    afi_safi: AfiSafi,
    json: bool,
    counts: Option<&SummaryCounts>,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let summary = BgpSummaryJson {
            router_id: summary_router_id(bgp),
            local_as: bgp.asn(),
            suppress_fib_pending: summary_fib_pending(bgp),
            afi_safis: vec![summary_section_json(bgp, afi_safi, counts)],
        };
        return Ok(summary_json_render(&summary));
    }
    let mut buf = String::new();
    write_summary_section(&mut buf, bgp, afi_safi, counts)?;
    Ok(buf)
}

/// Render `show … summary` with externally-gathered v4-unicast prefix counts —
/// the async path for gate-on / N>1, where the v4 PfxRcd/PfxSnt live off-main
/// (pool shards / PET) and must be gathered before this (synchronous) render
/// (see [`super::inst::Bgp::gather_v4_summary_counts`]). `afi_safi` `None`
/// renders every configured section (`show bgp summary`); `Some` renders that
/// one (`show bgp ipv4 summary`). The counts apply only to the v4 section.
pub(super) fn render_summary_with_counts<V: BgpShowView>(
    bgp: &V,
    afi_safi: Option<AfiSafi>,
    json: bool,
    counts: &SummaryCounts,
) -> String {
    let rendered = match afi_safi {
        Some(one) => summary_one(bgp, one, json, Some(counts)),
        None => summary_all(bgp, json, Some(counts)),
    };
    rendered.unwrap_or_else(|e| format!("Error formatting output: {}", e))
}

/// `show bgp evpn summary` — the L2VPN/EVPN section only.
/// `show bgp evpn ethernet-segment` — the locally-configured EVPN Ethernet
/// Segments (RFC 7432): name, ESI, redundancy mode, access interface, and the
/// auto-derived ES-Import RT. Config + state only in this phase (DF state and
/// the per-ES PE membership set arrive with Type-4 discovery / DF election).
#[derive(Serialize)]
struct EsMemberVtepJson {
    ordinal: usize,
    vtep: String,
    local: bool,
}

/// `show bgp evpn etree json`: one leaf AC.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EtreeLeafJson {
    name: String,
    /// `None` while the interface does not exist.
    ifindex: Option<u32>,
    evis: Vec<u32>,
    /// Locally-learned MACs on it, advertised with the leaf flag.
    local_macs: usize,
}

/// `show bgp evpn etree json`: remote leaf MACs in one EVI.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EtreeRemoteJson {
    evi: u32,
    leaf_macs: usize,
}

/// `show bgp evpn etree json`: the remote PEs that are leaf-only in one
/// EVI (VXLAN: their IMET carries the Leaf flag).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EtreeLeafOnlyJson {
    evi: u32,
    pes: Vec<String>,
}

/// `show bgp evpn etree json`: an EVI whose leaf BUM is not isolated, with
/// its mixed PEs (`local` for this one).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EtreeMixedJson {
    evi: u32,
    pes: Vec<String>,
}

/// `show bgp evpn etree json`: an E-Tree role conflict on an Ethernet
/// Segment (RFC 8317 §4.2.3).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EtreeRoleConflictJson {
    esi: String,
    ac: String,
    /// `leaf` or `root`: our AC's role on the segment.
    local_role: &'static str,
    /// The PEs advertising MACs on the segment with the other role.
    pes: Vec<String>,
}

/// `show bgp evpn etree json`: an EVI whose leaf ACs sit in a bridge with
/// IRB (D4).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EtreeIrbJson {
    evi: u32,
    bridge: String,
}

/// `show bgp evpn etree json`: a remote PE's leaf argument (SRv6).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EtreePeerArgJson {
    pe: String,
    leaf_arg: u32,
    arg_bits: u8,
}

/// `show bgp evpn etree json`: the remote PEs in one EVI that advertised
/// an SRv6 leaf argument but get no leaf slot, because their IMET's
/// argument length differs: they get no leaf BUM at all (RFC 9819 §3.2),
/// so their roots miss our leaves' BUM.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EtreeArgMismatchJson {
    evi: u32,
    pes: Vec<String>,
}

/// `show bgp evpn etree json`: a remote PE's leaf label (MPLS).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EtreePeerLabelJson {
    pe: String,
    leaf_label: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EtreeJson {
    leaf_interfaces: Vec<EtreeLeafJson>,
    remote_leaf_macs: Vec<EtreeRemoteJson>,
    /// This PE's leaf label (MPLS; RFC 8317 §4.2.1), when it has one.
    leaf_label: Option<u32>,
    /// The leaf label each remote PE advertised.
    remote_leaf_labels: Vec<EtreePeerLabelJson>,
    /// SRv6: this PE's leaf argument (plan §8.6, D6), when it has one.
    leaf_arg: Option<u32>,
    /// SRv6: the leaf argument each remote PE advertised.
    remote_leaf_args: Vec<EtreePeerArgJson>,
    /// SRv6: per EVI, the PEs whose leaf argument cannot be used (its
    /// length differs from their IMET's), so they get no leaf BUM (RFC 9819
    /// §3.2).
    arg_length_mismatch: Vec<EtreeArgMismatchJson>,
    /// VXLAN: the EVIs whose ACs here are all leaves, so whose IMET
    /// carries the Leaf flag.
    leaf_only_evis: Vec<u32>,
    /// VXLAN: the remote PEs that are leaf-only, per EVI.
    remote_leaf_only: Vec<EtreeLeafOnlyJson>,
    /// VXLAN: the EVIs with two or more mixed PEs, between which a leaf's
    /// BUM is not isolated.
    mixed_pes: Vec<EtreeMixedJson>,
    /// The EVIs with IRB on a leaf AC's bridge: their leaves reach each
    /// other through L3, which E-Tree does not filter (RFC 8317 §4.2.3).
    irb: Vec<EtreeIrbJson>,
    /// The Ethernet Segments whose AC role disagrees between PEs: a leaf's
    /// BUM may loop back into the segment (RFC 8317 §4.2.3).
    role_conflicts: Vec<EtreeRoleConflictJson>,
    /// Whether a leaf's BUM is kept from leaves on other PEs, as far as
    /// this PE can tell. False over MPLS when this PE has a leaf AC but no
    /// leaf label (RFC 8317 §4.2); over SRv6 when it has a leaf AC but no
    /// leaf argument (RFC 9819); over VXLAN when two PEs in an EVI are
    /// mixed (`mixedPes`). A PE whose argument length differs
    /// (`argLengthMismatch`) gets no leaf BUM, so it leaks none. A P2MP
    /// tunnel or Assisted Replication on the EVI is not looked at.
    bum_filtered: bool,
}

/// `show bgp evpn etree` — EVPN E-Tree (RFC 8317): the leaf ACs this PE
/// colours its Type-2s for, and the remote MACs behind leaf ACs that a
/// local leaf may not reach. Whether the datapath holds each role is
/// `show ebpf`'s (the cradle supervisor programs it).
pub(super) fn show_bgp_evpn_etree(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let leaves: Vec<EtreeLeafJson> = bgp
        .etree_leaf_ifs
        .iter()
        .map(|name| {
            let ifindex = bgp.live_link_index(name);
            EtreeLeafJson {
                name: name.clone(),
                ifindex,
                evis: ifindex
                    .map(|i| bgp.port_evis(i).into_iter().collect())
                    .unwrap_or_default(),
                local_macs: ifindex
                    .map(|i| {
                        bgp.local_fdb
                            .values()
                            .filter(|e| e.ifindex == i)
                            .map(|e| (e.vni, e.mac))
                            .collect::<std::collections::BTreeSet<_>>()
                            .len()
                    })
                    .unwrap_or(0),
            }
        })
        .collect();
    let remote: Vec<EtreeRemoteJson> = bgp
        .evpn_remote_etree_leaf_macs()
        .into_iter()
        .map(|(evi, macs)| EtreeRemoteJson {
            evi,
            leaf_macs: macs.len(),
        })
        .collect();
    let role = |leaf: bool| if leaf { "leaf" } else { "root" };
    let role_conflicts: Vec<EtreeRoleConflictJson> = bgp
        .etree_role_conflicts()
        .into_iter()
        .map(|(esi, c)| EtreeRoleConflictJson {
            esi: bgp_packet::esi_display(&esi),
            ac: c.ac,
            local_role: role(c.local_leaf),
            pes: c.pes.iter().map(IpAddr::to_string).collect(),
        })
        .collect();
    let irb: Vec<EtreeIrbJson> = bgp
        .etree_irb_evis()
        .into_iter()
        .map(|(evi, bridge)| EtreeIrbJson { evi, bridge })
        .collect();
    let peer_args: Vec<EtreePeerArgJson> = bgp
        .etree_peer_leaf_args()
        .into_iter()
        .map(|(pe, (leaf_arg, arg_bits))| EtreePeerArgJson {
            pe: pe.to_string(),
            leaf_arg,
            arg_bits,
        })
        .collect();
    let peer_labels: Vec<EtreePeerLabelJson> = bgp
        .etree_peer_leaf_labels()
        .into_iter()
        .map(|(pe, leaf_label)| EtreePeerLabelJson {
            pe: pe.to_string(),
            leaf_label,
        })
        .collect();
    let leaf_only_evis: Vec<u32> = bgp.etree_leaf_only_vnis().into_iter().collect();
    let remote_leaf_only: Vec<EtreeLeafOnlyJson> = bgp
        .etree_leaf_only_remote_pes()
        .into_iter()
        .map(|(evi, pes)| EtreeLeafOnlyJson {
            evi,
            pes: pes.iter().map(IpAddr::to_string).collect(),
        })
        .collect();
    let mixed: Vec<EtreeMixedJson> = bgp
        .etree_mixed_pes()
        .into_iter()
        .map(|(evi, pes)| EtreeMixedJson {
            evi,
            pes: pes
                .iter()
                .map(|pe| pe.map_or_else(|| "local".to_string(), |pe| pe.to_string()))
                .collect(),
        })
        .collect();
    let has_leaf = !bgp.etree_leaf_evis().is_empty();
    let arg_mismatch: Vec<EtreeArgMismatchJson> = bgp
        .etree_srv6_leaf_slots()
        .mismatched
        .into_iter()
        .map(|(evi, pes)| EtreeArgMismatchJson {
            evi,
            pes: pes.keys().map(IpAddr::to_string).collect(),
        })
        .collect();
    // This PE's own mark is missing: leaf BUM from other PEs cannot be told
    // from a root's here.
    let no_local_mark = has_leaf
        && if bgp.evpn_encap.is_mpls() {
            bgp.etree_leaf_label.is_none()
        } else if bgp.evpn_encap.is_srv6() {
            bgp.etree_leaf_arg.is_none()
        } else {
            false
        };
    let bum_filtered = !no_local_mark && mixed.is_empty();
    if json {
        let out = EtreeJson {
            leaf_interfaces: leaves,
            remote_leaf_macs: remote,
            leaf_label: bgp.etree_leaf_label,
            remote_leaf_labels: peer_labels,
            leaf_arg: bgp.etree_leaf_arg,
            remote_leaf_args: peer_args,
            arg_length_mismatch: arg_mismatch,
            leaf_only_evis,
            remote_leaf_only,
            mixed_pes: mixed,
            irb,
            role_conflicts,
            bum_filtered,
        };
        return Ok(serde_json::to_string_pretty(&out)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }
    let mut out = String::new();
    writeln!(out, "EVPN E-Tree (RFC 8317)")?;
    writeln!(out, "  Leaf interfaces: {}", leaves.len())?;
    for leaf in &leaves {
        match leaf.ifindex {
            Some(ifindex) => {
                let evis: Vec<String> = leaf.evis.iter().map(u32::to_string).collect();
                let evis = if evis.is_empty() {
                    "-".to_string()
                } else {
                    evis.join(",")
                };
                writeln!(
                    out,
                    "    {:<16} ifindex {:<6} EVI {:<10} local MACs {}",
                    leaf.name, ifindex, evis, leaf.local_macs
                )?;
            }
            None => writeln!(out, "    {:<16} link absent", leaf.name)?,
        }
    }
    writeln!(out, "  Remote leaf MACs:")?;
    if remote.is_empty() {
        writeln!(out, "    none")?;
    }
    for r in &remote {
        writeln!(out, "    EVI {:<10} {}", r.evi, r.leaf_macs)?;
    }
    if bgp.evpn_encap.is_mpls() {
        match bgp.etree_leaf_label {
            Some(label) => writeln!(out, "  Leaf label:      {label}")?,
            None => writeln!(out, "  Leaf label:      none")?,
        }
        writeln!(out, "  Remote leaf labels:")?;
        if peer_labels.is_empty() {
            writeln!(out, "    none")?;
        }
        for p in &peer_labels {
            writeln!(out, "    {:<16} {}", p.pe, p.leaf_label)?;
        }
        if no_local_mark {
            writeln!(
                out,
                "  Warning: no leaf label: leaf BUM from other PEs reaches the local leaves"
            )?;
        }
    } else if bgp.evpn_encap.is_vxlan() {
        let evis: Vec<String> = leaf_only_evis.iter().map(u32::to_string).collect();
        writeln!(
            out,
            "  Leaf-only EVIs:  {}",
            if evis.is_empty() {
                "none".to_string()
            } else {
                evis.join(",")
            }
        )?;
        writeln!(out, "  Remote leaf-only PEs:")?;
        if remote_leaf_only.is_empty() {
            writeln!(out, "    none")?;
        }
        for r in &remote_leaf_only {
            writeln!(out, "    EVI {:<10} {}", r.evi, r.pes.join(", "))?;
        }
        for m in &mixed {
            writeln!(
                out,
                "  Warning: EVI {}: leaf BUM not isolated between mixed PEs: {}",
                m.evi,
                m.pes.join(", ")
            )?;
        }
    } else {
        match bgp.etree_leaf_arg {
            Some(arg) => writeln!(out, "  Leaf argument:   {arg}")?,
            None => writeln!(out, "  Leaf argument:   none")?,
        }
        writeln!(out, "  Remote leaf arguments:")?;
        if peer_args.is_empty() {
            writeln!(out, "    none")?;
        }
        for p in &peer_args {
            writeln!(out, "    {:<16} {} ({} bits)", p.pe, p.leaf_arg, p.arg_bits)?;
        }
        if no_local_mark {
            writeln!(
                out,
                "  Warning: no leaf argument: leaf BUM from other PEs reaches the local leaves"
            )?;
        }
        for m in &arg_mismatch {
            writeln!(
                out,
                "  Warning: EVI {}: leaf argument length differs from the IMET's: no leaf BUM to {}",
                m.evi,
                m.pes.join(", ")
            )?;
        }
    }
    for i in &irb {
        writeln!(
            out,
            "  Warning: EVI {}: IRB on bridge {}: leaves can reach each other through L3",
            i.evi, i.bridge
        )?;
    }
    for c in &role_conflicts {
        let other = if c.local_role == "leaf" {
            "root"
        } else {
            "leaf"
        };
        writeln!(
            out,
            "  Warning: ESI {}: role conflict: our AC {} is a {}, {} advertise its MACs as {}",
            c.esi,
            c.ac,
            c.local_role,
            c.pes.join(", "),
            other
        )?;
    }
    Ok(out)
}

#[derive(Serialize)]
struct EthernetSegmentJson {
    name: String,
    esi: Option<String>,
    redundancy_mode: String,
    interface: Option<String>,
    /// The access port is operationally down (administratively down, or
    /// no carrier — a bond whose members all failed), so this segment's
    /// ES routes are withheld and it is DF nowhere (RFC 7432 §8.2).
    port_down: bool,
    df_preference: Option<u16>,
    /// The DF Election EC this PE actually advertises: the algorithm
    /// keyword it was configured with (absent = implied by `df_preference`),
    /// the preference it bids — the RFC 9785 default of 32767 when a
    /// preference algorithm is selected with no value — and the DP bit.
    df_algorithm_configured: Option<String>,
    df_preference_bid: Option<u16>,
    dont_preempt: bool,
    ac_df: bool,
    /// RFC 8584 §4 AC-Influenced DF election is in effect: every PE on
    /// the segment advertises the capability.
    ac_df_in_effect: bool,
    es_import_rt: Option<String>,
    /// Configured `df-election startup-delay`, in seconds.
    startup_delay: Option<u16>,
    /// Seconds left in the startup hold; absent once it has elapsed. While
    /// this is set the segment's ES routes are suppressed and its VPWS
    /// services advertise P=0/B=0, so `member_vteps` will not list this PE.
    startup_hold_remaining: Option<u64>,
    member_vteps: Vec<EsMemberVtepJson>,
    df_algorithm: Option<String>,
    designated_forwarder: Option<String>,
    /// `inferred` or `l2-attr` (rfc7432bis §7.11.1 role signalling).
    role_signaling: String,
    /// The role advertised per bridge domain, when the segment signals one.
    advertised_roles: Vec<EsAdRoleJson>,
    /// What the datapath was last told for this segment (`Message::EsRole`).
    datapath_roles: Vec<EsDatapathRoleJson>,
}

/// One bridge domain's teed datapath role.
#[derive(Serialize)]
struct EsDatapathRoleJson {
    bd: u32,
    df: bool,
    single_active: bool,
}

/// One bridge domain's advertised role on the per-EVI Ethernet A-D.
#[derive(Serialize)]
struct EsAdRoleJson {
    bd: u32,
    role: String,
}

pub(super) fn show_bgp_evpn_ethernet_segment(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    use std::fmt::Write;

    if json {
        let local = bgp.evpn_local_source();
        let mut list = Vec::new();
        for (name, es) in bgp.ethernet_segments.iter() {
            let mut member_vteps = Vec::new();
            let mut df_algorithm = None;
            let mut designated_forwarder = None;
            let mut ac_df_in_effect = false;
            if let Some(esi) = es.esi {
                let cands = bgp.es_df_candidates(&esi);
                let (advertising, total) = bgp.es_ac_df_bids(&esi);
                ac_df_in_effect = super::ethernet_segment::ac_df_in_effect(advertising, total);
                for (ordinal, cand) in cands.iter().enumerate() {
                    member_vteps.push(EsMemberVtepJson {
                        ordinal,
                        vtep: cand.addr.to_string(),
                        local: cand.addr == local,
                    });
                }
                let algs: Vec<u8> = cands.iter().map(|c| c.alg).collect();
                let alg = super::ethernet_segment::negotiate_df_alg(&algs);
                df_algorithm = Some(
                    match alg {
                        bgp_packet::DfElectionEc::ALG_DEFAULT => "service-carving",
                        bgp_packet::DfElectionEc::ALG_HRW => "hrw",
                        bgp_packet::DfElectionEc::ALG_PREF => "preference-based",
                        bgp_packet::DfElectionEc::ALG_PREF_LOWEST => "preference-based (lowest)",
                        _ => "unsupported (carving fallback)",
                    }
                    .to_string(),
                );
                designated_forwarder = super::ethernet_segment::elect_forwarders(&cands, &esi, 0)
                    .0
                    .map(|df| df.to_string());
            }
            list.push(EthernetSegmentJson {
                name: name.clone(),
                esi: es.esi.map(|esi| bgp_packet::esi_display(&esi)),
                redundancy_mode: es.redundancy_mode.as_str().to_string(),
                interface: es.interface.clone(),
                port_down: bgp.es_port_down(es),
                df_preference: es.df_preference,
                role_signaling: es.role_signaling.as_str().to_string(),
                advertised_roles: bgp
                    .es_advertised_roles(es)
                    .into_iter()
                    .map(|(bd, role)| EsAdRoleJson {
                        bd,
                        role: role.as_str().to_string(),
                    })
                    .collect(),
                datapath_roles: es
                    .esi
                    .and_then(|esi| bgp.es_df_sent.get(&esi))
                    .map(|sent| {
                        sent.roles
                            .iter()
                            .map(|(bd, (df, single_active))| EsDatapathRoleJson {
                                bd: *bd,
                                df: *df,
                                single_active: *single_active,
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                df_algorithm_configured: es.df_algorithm.map(|a| a.as_str().to_string()),
                df_preference_bid: bgp_packet::DfElectionEc::is_preference_alg(
                    es.df_election_ec().df_alg,
                )
                .then(|| es.df_election_ec().pref),
                dont_preempt: es.df_election_ec().dont_preempt(),
                ac_df: es.ac_df,
                ac_df_in_effect,
                es_import_rt: es.es_import_rt().map(|rt| format_evpn_ecom_value(&rt)),
                startup_delay: es.startup_delay,
                startup_hold_remaining: es.hold_remaining_at(std::time::Instant::now()),
                member_vteps,
                df_algorithm,
                designated_forwarder,
            });
        }
        return Ok(serde_json::to_string_pretty(&list)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }

    let mut buf = String::new();
    if bgp.ethernet_segments.is_empty() {
        writeln!(buf, "No EVPN Ethernet Segments configured")?;
        write_es_nhg_groups(&mut buf, bgp)?;
        return Ok(buf);
    }
    let local = bgp.evpn_local_source();
    for (name, es) in bgp.ethernet_segments.iter() {
        writeln!(buf, "Ethernet Segment: {name}")?;
        match es.esi {
            Some(esi) => writeln!(buf, "  ESI: {}", bgp_packet::esi_display(&esi))?,
            None => writeln!(buf, "  ESI: (unset)")?,
        }
        writeln!(buf, "  Redundancy mode: {}", es.redundancy_mode.as_str())?;
        if let Some(label) = es.esi_label {
            writeln!(
                buf,
                "  ESI label: {label} (MPLS split horizon, RFC 7432 §8.3)"
            )?;
        }
        if let Some(ifname) = &es.interface {
            writeln!(buf, "  Interface: {ifname}")?;
            // Operationally down (admin down or no carrier): the ES routes
            // are withheld and this PE is DF nowhere on the segment.
            if bgp.es_port_down(es) {
                writeln!(buf, "  Port {ifname} is down: ES routes withheld")?;
            }
        }
        if let Some(rt) = es.es_import_rt() {
            writeln!(buf, "  ES-Import RT: {}", format_evpn_ecom_value(&rt))?;
        }
        // A running hold explains an otherwise puzzling pair of facts below:
        // the local VTEP missing from the member list, and every VPWS service
        // on the segment sitting at role non-designated.
        match (
            es.startup_delay,
            es.hold_remaining_at(std::time::Instant::now()),
        ) {
            (Some(delay), Some(left)) => writeln!(
                buf,
                "  Startup hold: {left}s of {delay}s remaining (ES routes suppressed)"
            )?,
            (Some(delay), None) => writeln!(buf, "  Startup delay: {delay}s (elapsed)")?,
            _ => {}
        }
        // PE membership + DF election, from the received (and our own) Type-4
        // routes. Candidates are sorted by VTEP — the index is the RFC 7432
        // §8.5 service-carving ordinal.
        if let Some(esi) = es.esi {
            let cands = bgp.es_df_candidates(&esi);
            writeln!(buf, "  Member VTEPs ({}):", cands.len())?;
            for (ordinal, cand) in cands.iter().enumerate() {
                let tag = if cand.addr == local { " (local)" } else { "" };
                // Each PE's own bid, so a disagreement is visible per-PE
                // rather than only as the segment-wide carving fallback —
                // including the RFC 9785 DP bit, which decides a tie.
                let mut bid = String::new();
                if bgp_packet::DfElectionEc::is_preference_alg(cand.alg) {
                    bid.push_str(&format!(" pref {}", cand.pref));
                }
                if cand.dont_preempt() {
                    bid.push_str(" dp");
                }
                let vtep = cand.addr;
                writeln!(buf, "    [{ordinal}] {vtep}{bid}{tag}")?;
            }
            // RFC 8584 algorithm negotiation, then the elected DF.
            let algs: Vec<u8> = cands.iter().map(|c| c.alg).collect();
            let alg = super::ethernet_segment::negotiate_df_alg(&algs);
            // What this PE puts on its own Type-4 — the bid a preference
            // algorithm defaults to 32767, and the capability bits.
            let bid = es.df_election_ec();
            let alg_name = match alg {
                bgp_packet::DfElectionEc::ALG_DEFAULT => "service-carving (default)".to_string(),
                bgp_packet::DfElectionEc::ALG_PREF | bgp_packet::DfElectionEc::ALG_PREF_LOWEST => {
                    // Under a preference algorithm the local preference is
                    // what this PE is bidding with, so show it next to the
                    // algorithm, with the DP tie-break bit when set.
                    let lowest = if alg == bgp_packet::DfElectionEc::ALG_PREF_LOWEST {
                        ", lowest wins"
                    } else {
                        ""
                    };
                    let dp = if bid.dont_preempt() {
                        ", dont-preempt"
                    } else {
                        ""
                    };
                    format!("preference-based (local pref {}{lowest}{dp})", bid.pref)
                }
                bgp_packet::DfElectionEc::ALG_HRW => "hrw (RFC 8584 §3)".to_string(),
                other => format!("alg {other} (unsupported; carving fallback)"),
            };
            writeln!(buf, "  DF algorithm: {alg_name}")?;
            // The legacy spelling: `algorithm default|hrw` *plus* a
            // preference value advertises Alg 2, because that is what it
            // advertised before the algorithm leaf had preference arms and
            // changing it would move the DF across an upgrade. Name it here
            // rather than leave an operator to wonder why `algorithm hrw`
            // shows alg2.
            if matches!(
                es.df_algorithm,
                Some(
                    super::ethernet_segment::DfAlgorithm::Default
                        | super::ethernet_segment::DfAlgorithm::Hrw
                )
            ) && es.df_preference.is_some()
            {
                writeln!(
                    buf,
                    "  DF election: `preference` overrides `algorithm {}` here (the spelling \
                     that predates the preference arms); advertising alg{}",
                    es.df_algorithm.map(|a| a.as_str()).unwrap_or("default"),
                    bid.df_alg
                )?;
            }
            // RFC 8584 §2.2 negotiation is unanimous-or-carving, so a PE
            // advertising something the segment did not settle on is a
            // degraded state the operator should see named, not infer from
            // an unexpected DF.
            if bid.df_alg != alg {
                let want = es
                    .df_algorithm
                    .map(|a| a.as_str().to_string())
                    .unwrap_or_else(|| format!("alg{}", bid.df_alg));
                writeln!(
                    buf,
                    "  DF election: segment disagrees — this PE advertises {want} (alg{}), \
                     negotiated alg{alg}",
                    bid.df_alg
                )?;
            }
            // RFC 8584 §4 AC-DF: shown whenever anyone on the segment asks
            // for it, with whether the segment as a whole has it — it takes
            // every PE.
            let (advertising, total) = bgp.es_ac_df_bids(&esi);
            if es.ac_df || advertising > 0 {
                let state = if super::ethernet_segment::ac_df_in_effect(advertising, total) {
                    "in effect"
                } else {
                    "not in effect"
                };
                writeln!(
                    buf,
                    "  AC-DF: {}, {state} ({advertising} of {total} PEs advertise it)",
                    if es.ac_df {
                        "advertised"
                    } else {
                        "not advertised"
                    }
                )?;
            }
            if let Some(df) = super::ethernet_segment::elect_forwarders(&cands, &esi, 0).0 {
                let tag = if df == local { " (this node)" } else { "" };
                writeln!(buf, "  Designated Forwarder (tag 0): {df}{tag}")?;
            }
            // RFC 9722: the capability has to be unanimous before any PE
            // may hold a role for an announced instant, so show both what
            // this PE asks for and whether the segment as a whole has it —
            // the same shape as the AC-DF line above, for the same reason.
            if es.fast_recovery
                || cands
                    .iter()
                    .any(|c| c.caps & bgp_packet::DfElectionEc::CAP_TIME_SYNC != 0)
            {
                let advertising = cands
                    .iter()
                    .filter(|c| c.caps & bgp_packet::DfElectionEc::CAP_TIME_SYNC != 0)
                    .count();
                let state = if super::ethernet_segment::t_sync_in_effect(&cands) {
                    "in effect"
                } else {
                    "not in effect"
                };
                writeln!(
                    buf,
                    "  Fast recovery: {}, {state} ({advertising} of {} PEs advertise it)",
                    if es.fast_recovery {
                        "advertised"
                    } else {
                        "not advertised"
                    },
                    cands.len()
                )?;
                if es.fast_recovery {
                    writeln!(
                        buf,
                        "    peering-time {}s, skew {}ms",
                        es.peering_time().as_secs(),
                        es.skew().as_millis()
                    )?;
                }
                // A pending carve is why roles may be sitting on their old
                // values; without this line that looks like a stuck election.
                if let Some(carve) = bgp.es_carve.get(&esi) {
                    let (secs, micros) = carve.wire.to_unix_micros();
                    let left = carve
                        .sct
                        .saturating_duration_since(std::time::Instant::now());
                    writeln!(
                        buf,
                        "    carving at {secs}.{micros:06} ({} ms away, {}), roles held until then",
                        left.as_millis(),
                        if carve.own { "ours" } else { "a peer's" }
                    )?;
                }
                // A rejected announcement is not an error to retry: that
                // segment carved immediately, and an operator has to be able
                // to see that it did.
                if let Some(why) = bgp.es_sct_reject.get(&esi) {
                    writeln!(
                        buf,
                        "    last carving time rejected: {} (carved immediately)",
                        why.as_str()
                    )?;
                }
            }
            // What the datapath was last told, which is a different
            // question from what the election currently says: these are the
            // values behind `Message::EsRole`, and a config edit that failed
            // to re-tee them would show up here as a mode or a verdict that
            // no longer matches the lines above.
            if let Some(sent) = bgp.es_df_sent.get(&esi)
                && !sent.roles.is_empty()
            {
                writeln!(buf, "  Datapath roles (as teed):")?;
                for (bd, (df, single_active)) in sent.roles.iter() {
                    writeln!(
                        buf,
                        "    bd {bd}: {}, {}",
                        if *df { "DF" } else { "non-DF" },
                        if *single_active {
                            "single-active"
                        } else {
                            "all-active"
                        }
                    )?;
                }
            }
            // rfc7432bis §7.11.1: what this PE tells remote PEs about who
            // forwards the segment's known unicast. Shown only when it
            // signals — an `inferred` segment (the default) has nothing to
            // say here, and the remote's view of it lives under the teed
            // groups below.
            if es.role_signaling.signals() {
                writeln!(
                    buf,
                    "  Role signaling: {} (per-EVI A-D P/B)",
                    es.role_signaling.as_str()
                )?;
                for (bd, role) in bgp.es_advertised_roles(es) {
                    writeln!(buf, "    bd {bd}: {}", role.as_str())?;
                }
            }
        }
    }
    write_es_nhg_groups(&mut buf, bgp)?;
    Ok(buf)
}

/// The Ethernet Segment nexthop groups this PE has teed to the datapath
/// (`Bgp::es_nhg_sent`, from the peers' per-ES / per-EVI A-D routes) — a
/// remote PE's view of every multihomed segment, configured here or not.
/// A single-active group names its primary (the DF) and the backup path
/// behind it (RFC 7432 §14.1.1); an all-active one lists the aliasing set.
/// The derived view behind one single-active group: what each PE advertised,
/// and how many copies of its per-EVI A-D we hold. Two copies of one PE's
/// route is the two-route-reflector case — the reason a member can outlive
/// one RR's withdrawal — and a stale copy is one retained across a graceful
/// restart. Rendered for blocked groups too, where it is most useful.
fn write_es_remote_detail(
    buf: &mut String,
    bgp: &Bgp,
    esi: &[u8; 10],
    bd: u32,
) -> std::fmt::Result {
    use std::fmt::Write;
    let Some(remote) = bgp.es_remote.get(&(*esi, bd)) else {
        return Ok(());
    };
    writeln!(buf, "    generation {}", remote.generation)?;
    for (pe, m) in remote.members.iter() {
        let role = match m.role {
            Some((true, true)) => "P+B (invalid)",
            Some((true, false)) => "P",
            Some((false, true)) => "B",
            Some((false, false)) => "-",
            None => "not signalled",
        };
        let paths: Vec<String> = m
            .paths
            .iter()
            .map(|p| {
                let mut s = format!("peer {} rd {}", p.peer, p.rd);
                if p.path_id != 0 {
                    s.push_str(&format!(" id {}", p.path_id));
                }
                if p.best {
                    s.push_str(" [best]");
                }
                if p.stale {
                    s.push_str(" [stale]");
                }
                s
            })
            .collect();
        writeln!(
            buf,
            "    {pe}: role {role}, {} path(s): {}",
            paths.len(),
            paths.join(", ")
        )?;
    }
    Ok(())
}

fn write_es_nhg_groups(buf: &mut String, bgp: &Bgp) -> std::fmt::Result {
    use std::fmt::Write;
    if bgp.es_nhg_sent.is_empty() {
        return Ok(());
    }
    writeln!(
        buf,
        "Ethernet Segment nexthop groups (teed to the datapath):"
    )?;
    for ((esi, bd), (single_active, members, blocked)) in &bgp.es_nhg_sent {
        let rendered: Vec<String> = members
            .iter()
            .map(|m| match m {
                crate::rib::EsNhgMember::Srv6(sid) => sid.to_string(),
                crate::rib::EsNhgMember::Vxlan(vtep) => vtep.to_string(),
                crate::rib::EsNhgMember::Mpls { pe, label } => format!("{pe}/{label}"),
            })
            .collect();
        // How the primary was chosen: a signalled role, the inference from
        // MAC origination, or a conflict this PE could only tie-break. The
        // distinction is the whole of phase 3b — without it "primary
        // 192.0.2.1" reads the same whether it was told to us or guessed.
        let why = bgp
            .es_group_selection(esi, *bd)
            .map(|r| format!(" ({})", r.as_str()))
            .unwrap_or_default();
        let esi_key = esi;
        let esi = bgp_packet::esi_display(esi);
        if *single_active {
            // A signalled segment where every member declared itself
            // non-designated is teed as an empty group — nothing to forward
            // to — and must render as that rather than panicking on a
            // missing first member.
            let Some((primary, backup)) = rendered.split_first() else {
                // Blocked: every PE on the segment advertised a
                // non-designated role, so the segment's MACs are installed
                // nowhere — distinct from the group simply being absent,
                // which would install each toward its advertiser.
                let state = if *blocked {
                    "no forwarder (MACs withheld)"
                } else {
                    "no forwarder"
                };
                writeln!(buf, "  {esi} bd {bd}: single-active, {state}{why}")?;
                // Fall through to the per-member detail below rather than
                // skipping it: a group with no forwarder is exactly where
                // "who said what, and how many copies of it do we hold" is
                // most worth reading.
                write_es_remote_detail(buf, bgp, esi_key, *bd)?;
                continue;
            };
            let backup = if backup.is_empty() {
                String::new()
            } else {
                format!(", backup {}", backup.join(" "))
            };
            writeln!(
                buf,
                "  {esi} bd {bd}: single-active primary {primary}{backup}{why}"
            )?;
            write_es_remote_detail(buf, bgp, esi_key, *bd)?;
        } else {
            writeln!(buf, "  {esi} bd {bd}: all-active {}", rendered.join(" "))?;
        }
    }
    Ok(())
}

fn show_bgp_evpn_summary(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    show_bgp_summary_one(bgp, AfiSafi::new(Afi::L2vpn, Safi::Evpn), json)
}

/// `show bgp evpn vpws` — the configured EVPN VPWS E-Line services (RFC
/// 8214): EVI, service instance ids, attachment circuit, the local service
/// binding our Type-1 advertises (the End.DX2 SID under SRv6, the VNI
/// under VXLAN), the imported remote endpoint, and the service state —
/// `partial-config` (mandatory leaves missing), `pending` (config
/// complete, Type-1 not originated: no router-id / locator yet),
/// `advertised` (Type-1 out, remote not yet matched), `up` (remote
/// endpoint bound to the AC).
#[derive(Serialize)]
struct VpwsServiceJson {
    name: String,
    evi: Option<u32>,
    local_service_id: Option<u32>,
    remote_service_id: Option<u32>,
    interface: Option<String>,
    vlan: Option<u16>,
    mtu: Option<u16>,
    /// The configured `vni` leaf (`None` = the EVI is the VNI).
    vni: Option<u32>,
    local_sid: Option<String>,
    /// The VNI the Type-1 went out with — set only under VXLAN.
    local_vni: Option<u32>,
    /// Who already claims this service's VNI as a decap identity, when
    /// someone does (the service is then parked, state `vni-conflict`).
    vni_conflict: Option<String>,
    /// The MPLS service label the Type-1 went out with — set only under
    /// `encapsulation mpls` once the dynamic block granted one.
    local_label: Option<u32>,
    remote_sid: Option<String>,
    remote_vtep: Option<String>,
    remote_vni: Option<u32>,
    /// The MPLS service label of the bound remote endpoint (its PE is the
    /// route's next hop — `remote_pe`).
    remote_label: Option<u32>,
    remote_pe: Option<String>,
    remote_is_backup: bool,
    remote_count: usize,
    remote_mtu_mismatch: Option<u16>,
    ethernet_segment: Option<String>,
    ethernet_segment_binding: Option<String>,
    ethernet_segment_candidates: Option<Vec<String>>,
    ethernet_segment_if_mismatch: Option<String>,
    esi: Option<String>,
    redundancy_mode: Option<String>,
    role: Option<String>,
    designated_forwarder: Option<String>,
    state: String,
}

fn vpws_state(svc: &super::vpws::VpwsService) -> &'static str {
    if svc.params().is_none() {
        "partial-config"
    } else if svc.vni_conflict.is_some() {
        "vni-conflict"
    } else if svc.originated.is_none() {
        "pending"
    } else if svc.remote_mtu_mismatch.is_some() {
        "mtu-mismatch"
    } else if svc.remote.is_none() {
        "advertised"
    } else {
        "up"
    }
}

fn show_bgp_evpn_vpws(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    use std::fmt::Write;

    let vpws = &bgp.local_rib.evpn_vpws;
    if json {
        let list: Vec<VpwsServiceJson> = vpws
            .services
            .iter()
            .map(|(name, svc)| VpwsServiceJson {
                name: name.clone(),
                evi: svc.evi,
                local_service_id: svc.local_service_id,
                remote_service_id: svc.remote_service_id,
                interface: svc.interface.clone(),
                vlan: svc.vlan,
                mtu: svc.mtu,
                vni: svc.vni,
                local_sid: vpws.sids.get(name).map(|(addr, _)| addr.to_string()),
                local_vni: svc.local_vni,
                vni_conflict: svc.vni_conflict.clone(),
                local_label: svc.local_label,
                remote_sid: match svc.remote {
                    Some(super::vpws::VpwsEndpoint::Srv6(sid)) => Some(sid.to_string()),
                    _ => None,
                },
                remote_vtep: match svc.remote {
                    Some(super::vpws::VpwsEndpoint::Vxlan { vtep, .. }) => Some(vtep.to_string()),
                    _ => None,
                },
                remote_vni: match svc.remote {
                    Some(super::vpws::VpwsEndpoint::Vxlan { vni, .. }) => Some(vni),
                    _ => None,
                },
                remote_label: match svc.remote {
                    Some(super::vpws::VpwsEndpoint::Mpls { label, .. }) => Some(label),
                    _ => None,
                },
                remote_pe: svc.remote_pe.map(|pe| pe.to_string()),
                remote_is_backup: svc.remote_is_backup,
                remote_count: svc.remote_count,
                remote_mtu_mismatch: svc.remote_mtu_mismatch,
                // The *effective* segment, however it was bound — a JSON
                // consumer wants what the service is on, not what was typed.
                ethernet_segment: svc.es.name().map(str::to_string),
                ethernet_segment_binding: match &svc.es {
                    super::vpws::EsBinding::None => None,
                    super::vpws::EsBinding::Explicit(_) => Some("explicit".to_string()),
                    super::vpws::EsBinding::Derived(_) => Some("derived".to_string()),
                    super::vpws::EsBinding::Ambiguous(_) => Some("ambiguous".to_string()),
                    super::vpws::EsBinding::Unresolved(_) => Some("unresolved".to_string()),
                },
                ethernet_segment_candidates: match &svc.es {
                    super::vpws::EsBinding::Ambiguous(names) => Some(names.clone()),
                    _ => None,
                },
                ethernet_segment_if_mismatch: svc.es_if_mismatch.clone(),
                esi: svc.esi.map(|esi| bgp_packet::esi_display(&esi)),
                redundancy_mode: svc.esi.map(|_| {
                    if svc.single_active {
                        "single-active".to_string()
                    } else {
                        "all-active".to_string()
                    }
                }),
                role: svc.esi.map(|_| svc.role.as_str().to_string()),
                designated_forwarder: svc.df.map(|df| df.to_string()),
                state: vpws_state(svc).to_string(),
            })
            .collect();
        return Ok(serde_json::to_string_pretty(&list)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }

    let mut buf = String::new();
    if vpws.services.is_empty() {
        writeln!(buf, "No EVPN VPWS services configured")?;
        return Ok(buf);
    }
    for (name, svc) in vpws.services.iter() {
        writeln!(buf, "VPWS service: {name}")?;
        match svc.evi {
            Some(evi) => writeln!(buf, "  EVI: {evi}")?,
            None => writeln!(buf, "  EVI: (unset)")?,
        }
        writeln!(
            buf,
            "  Service ID: local {}, remote {}",
            svc.local_service_id
                .map_or("(unset)".to_string(), |id| id.to_string()),
            svc.remote_service_id
                .map_or("(unset)".to_string(), |id| id.to_string()),
        )?;
        if let Some(ifname) = &svc.interface {
            writeln!(buf, "  Interface: {ifname}")?;
        }
        if let Some(vid) = svc.vlan {
            writeln!(buf, "  VLAN: {vid}")?;
        }
        if let Some(mtu) = svc.mtu.filter(|m| *m != 0) {
            writeln!(buf, "  MTU: {mtu}")?;
        }
        // RFC 8214 §5 multihoming. Both failure states print — a typo'd
        // segment name and an AC claimed by several segments must not look
        // like a deliberately single-homed service.
        match &svc.es {
            super::vpws::EsBinding::None => {}
            super::vpws::EsBinding::Unresolved(es_name) => {
                writeln!(buf, "  Ethernet Segment: {es_name} (no such segment)")?;
            }
            super::vpws::EsBinding::Ambiguous(names) => {
                writeln!(
                    buf,
                    "  Ethernet Segment: ambiguous — {} claim {}; name one explicitly",
                    names.join(", "),
                    svc.interface.as_deref().unwrap_or("this AC"),
                )?;
            }
            binding @ (super::vpws::EsBinding::Explicit(es_name)
            | super::vpws::EsBinding::Derived(es_name)) => {
                let how = if matches!(binding, super::vpws::EsBinding::Derived(_)) {
                    format!(" (from {})", svc.interface.as_deref().unwrap_or("AC"))
                } else {
                    String::new()
                };
                match svc.esi {
                    Some(esi) => {
                        let mode = if svc.single_active {
                            "single-active"
                        } else {
                            "all-active"
                        };
                        writeln!(
                            buf,
                            "  Ethernet Segment: {es_name}{how} (ESI {}, {mode})",
                            bgp_packet::esi_display(&esi)
                        )?;
                        let df = svc.df.map_or("(none)".to_string(), |df| df.to_string());
                        writeln!(buf, "  Role: {} (DF {df})", svc.role.as_str())?;
                    }
                    None => writeln!(buf, "  Ethernet Segment: {es_name}{how} (ESI unset)")?,
                }
                if let Some(es_if) = &svc.es_if_mismatch {
                    writeln!(
                        buf,
                        "  WARNING: segment interface {es_if} differs from AC {}",
                        svc.interface.as_deref().unwrap_or("(unset)")
                    )?;
                }
            }
        }
        if let Some((sid, _)) = vpws.sids.get(name) {
            let behavior = if svc.vlan.is_some() {
                "End.DX2V"
            } else {
                "End.DX2"
            };
            writeln!(buf, "  Local SID ({behavior}): {sid}")?;
        }
        if let Some(vni) = svc.local_vni {
            writeln!(buf, "  Local VNI: {vni}")?;
        }
        if let Some(label) = svc.local_label {
            writeln!(buf, "  Local Label: {label}")?;
        }
        if let Some(owner) = &svc.vni_conflict {
            writeln!(buf, "  VNI conflict: in use by {owner}")?;
        }
        if let Some(endpoint) = svc.remote {
            // Which PE won, and whether the service is running on the
            // segment's standby rather than its primary — on a multihomed
            // far end that is the difference between converged and failed
            // over.
            let via = match svc.remote_pe {
                Some(pe) if svc.remote_is_backup => format!(" (via {pe}, backup)"),
                Some(pe) => format!(" (via {pe})"),
                None => String::new(),
            };
            match endpoint {
                super::vpws::VpwsEndpoint::Srv6(sid) => {
                    writeln!(buf, "  Remote SID: {sid}{via}")?;
                }
                super::vpws::VpwsEndpoint::Vxlan { vtep, vni } => {
                    writeln!(buf, "  Remote VTEP: {vtep} (VNI {vni}){via}")?;
                }
                super::vpws::VpwsEndpoint::Mpls { pe, label } => {
                    writeln!(buf, "  Remote PE: {pe} (label {label}){via}")?;
                }
            }
            if svc.remote_count > 1 {
                writeln!(
                    buf,
                    "  Remote endpoints: {} (multihomed; {} standing by)",
                    svc.remote_count,
                    svc.remote_count - 1
                )?;
            }
        }
        if let Some(remote_mtu) = svc.remote_mtu_mismatch {
            writeln!(buf, "  Remote MTU (mismatch): {remote_mtu}")?;
        }
        writeln!(buf, "  State: {}", vpws_state(svc))?;
    }
    Ok(buf)
}

/// `show bgp mup summary` — the MUP (SAFI 85, draft-ietf-bess-mup-safi)
/// neighbor summary. `mup` enables both IPv4-MUP and IPv6-MUP
/// at once (draft-ietf-bess-mup-safi), so this renders both sections — the MUP slice of
/// `show bgp summary` — listing the neighbors that have each MUP family
/// enabled and whether they negotiated the capability.
fn show_bgp_mup_summary(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let families = [
        AfiSafi::new(Afi::Ip, Safi::Mup),
        AfiSafi::new(Afi::Ip6, Safi::Mup),
    ];
    if json {
        let summary = BgpSummaryJson {
            router_id: summary_router_id(bgp),
            local_as: bgp.asn(),
            suppress_fib_pending: summary_fib_pending(bgp),
            afi_safis: families
                .iter()
                .map(|af| summary_section_json(bgp, *af, None))
                .collect(),
        };
        return Ok(summary_json_render(&summary));
    }
    let mut buf = String::new();
    for (i, af) in families.iter().enumerate() {
        if i > 0 {
            writeln!(buf)?;
        }
        write_summary_section(&mut buf, bgp, *af, None)?;
    }
    Ok(buf)
}

/// The TCP-AO state of a neighbor, as `show bgp neighbor` has it.
#[derive(Serialize, Debug)]
struct TcpAoView {
    key_chain: String,
    /// The IDs the key in use has on the wire. Not there while the key
    /// chain has no key to use.
    #[serde(skip_serializing_if = "Option::is_none")]
    send_id: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recv_id: Option<u8>,
    /// The key the session is still under while it changes to that one.
    #[serde(skip_serializing_if = "Option::is_none")]
    still_under: Option<TcpAoIds>,
}

#[derive(Serialize, Debug)]
struct TcpAoIds {
    send_id: u8,
    recv_id: u8,
}

impl TcpAoView {
    fn of(peer: &Peer) -> Option<Self> {
        let transport = &peer.config.transport;
        let ao = transport.ao_config.as_ref()?;
        let key = transport.resolved_ao_key.as_ref();
        Some(Self {
            key_chain: ao.key_chain.clone(),
            send_id: key.map(|key| key.send_id),
            recv_id: key.map(|key| key.recv_id),
            still_under: (peer.state == State::Established)
                .then(|| peer.ao_still_under.get())
                .flatten()
                .map(|(send_id, recv_id)| TcpAoIds { send_id, recv_id }),
        })
    }
}

#[derive(Serialize, Debug)]
struct Neighbor<'a> {
    address: IpAddr,
    /// Interface name for an interface-keyed (IPv6 unnumbered) peer.
    /// Drives the FRR-style `BGP neighbor on <ifname>: <link-local>`
    /// header form; serialized so JSON consumers can tell an
    /// unnumbered peer from an address-configured one.
    #[serde(skip_serializing_if = "Option::is_none")]
    interface: Option<&'a str>,
    /// Free-form operator note (`neighbor <addr> description <text>`);
    /// rendered as `Description: <text>` directly under the header
    /// line, FRR-style.
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    peer_type: &'a str,
    local_as: u32,
    remote_as: u32,
    local_router_id: Ipv4Addr,
    remote_router_id: Ipv4Addr,
    state: &'a str,
    uptime: String,
    /// Why and when the last established session ended (`Last reset
    /// <elapsed>, due to <reason>`). Absent until a session has been
    /// reset at least once; survives re-establishment.
    #[serde(skip_serializing_if = "Option::is_none")]
    last_reset: Option<LastReset>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    maximum_prefix: Vec<super::max_prefix::MaxPrefixShow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maximum_prefix_overflow: Option<super::max_prefix::MaxPrefixOverflowShow>,
    timer: PeerParam,
    timer_sent: PeerParam,
    timer_recv: PeerParam,
    #[serde(skip_serializing_if = "Option::is_none")]
    keepalive_timer_rem: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hold_timer_rem: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_hold_timer_rem: Option<u64>,
    idle_hold_timer_next: u64,
    /// Remaining seconds on the ConnectRetryTimer. It runs while the
    /// peer dials (Connect — bounding the attempt) and while parked
    /// in Active between redials (after a connection failure, or held
    /// by the eBGP connected-check); `None` whenever it isn't armed.
    #[serde(skip_serializing_if = "Option::is_none")]
    connect_retry_timer_rem: Option<u64>,
    #[serde(skip_serializing)]
    cap_send: BgpCap,
    #[serde(skip_serializing)]
    cap_recv: BgpCap,
    #[serde(skip_serializing)]
    cap_map: CapAfiMap,
    count: HashMap<&'a str, PeerCounter>,
    reflector_client: bool,
    // FRR-style `neighbor X soft-reconfiguration inbound` flag
    // (zebra-bgp-soft-reconfiguration.yang). When true, the peer's
    // pre-policy Adj-RIB-In is retained so `clear ... soft in` can
    // replay it locally without sending Route Refresh.
    soft_reconfig_in: bool,
    /// FRR-style `neighbor X allowas-in` setting
    /// (zebra-bgp-allowas-in.yang), if configured. `None` keeps the
    /// strict RFC 4271 inbound AS_PATH loop check.
    #[serde(skip_serializing_if = "Option::is_none")]
    allowas_in: Option<AllowAsIn>,
    /// FRR-style `neighbor X as-override` flag
    /// (zebra-bgp-as-override.yang). When true, the peer's own AS is
    /// replaced with the local AS in the AS_PATH of outbound eBGP
    /// UPDATEs (before the local-AS prepend).
    as_override: bool,
    /// RFC 7947 `neighbor X route-server-client`
    /// (zebra-bgp-route-server.yang): routes are advertised to this
    /// neighbor with the AS_PATH and forwarded next-hop untouched.
    route_server_client: bool,
    /// RFC 8097 `neighbor X rpki accept-state-community`
    /// (zebra-bgp-rpki-state-community.yang).
    rpki_accept_state_community: bool,
    /// RFC 8097 `neighbor X rpki send-state-community`.
    rpki_send_state_community: bool,
    /// FRR-style `neighbor X remove-private-as`
    /// (zebra-bgp-remove-private-as.yang), if configured. `None` leaves
    /// the egress AS_PATH untouched; `Some` strips (or, with
    /// `replace_as`, rewrites) private ASNs on outbound eBGP UPDATEs.
    #[serde(skip_serializing_if = "Option::is_none")]
    remove_private_as: Option<RemovePrivateAs>,
    /// FRR-style `neighbor X local-as` (zebra-bgp-local-as.yang), if
    /// configured: the substitute AS presented to this neighbor plus
    /// the three modifiers.
    #[serde(skip_serializing_if = "Option::is_none")]
    local_as_config: Option<LocalAs>,
    /// `true` while the `dual-as` fallback has the session presenting
    /// the router's global AS instead of the substitute.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    local_as_dual_fallback: bool,
    /// FRR-style `neighbor X enforce-first-as` flag
    /// (zebra-bgp-enforce-first-as.yang). When true, an inbound eBGP
    /// UPDATE is dropped unless its AS_PATH begins with this neighbor's
    /// own AS.
    enforce_first_as: bool,
    /// RFC 9234 `otc-local-role` (zebra-bgp-otc.yang): local mode/role,
    /// the neighbor's role as negotiated or inferred, and the reason the
    /// last OPEN failed the role check, if it did. `None` when the knob
    /// is not configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    otc: Option<OtcRoleView>,
    /// `afi-safi ipv6 encapsulation-type` (ietf-bgp-neighbor): the SRv6
    /// encapsulation mode configured for the IPv6 unicast family on this
    /// neighbor. `None` = unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    encapsulation_type_ipv6: Option<AfiSafiEncapType>,
    /// `afi-safi evpn default-encapsulation`. `None` = unset (MPLS).
    #[serde(skip_serializing_if = "Option::is_none")]
    default_encapsulation_evpn: Option<EvpnDefaultEncap>,
    /// GTSM / `ttl-security` (RFC 5082): the session only accepts a
    /// directly-connected peer (received TTL 255). Mirrors
    /// `peer.config.transport.ttl_security`.
    ttl_security: bool,
    /// `ebgp-multihop N`: configured max hops (egress TTL) for an eBGP
    /// session. Mirrors `peer.config.transport.ebgp_multihop`.
    #[serde(skip_serializing_if = "Option::is_none")]
    ebgp_multihop: Option<u8>,
    /// `tcp-mss N`: configured TCP Maximum Segment Size for this
    /// neighbor. Mirrors `peer.config.transport.tcp_mss`; `None` when
    /// unset (the kernel default applies).
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_mss: Option<u16>,
    /// Negotiated TCP MSS read back from the live socket (the "synced"
    /// value). `Some` only while Established — `peer.tcp_mss_synced`
    /// gated on session state — and serialized as 0 by the renderer
    /// otherwise, mirroring FRR's `getsockopt`-on-a-dead-fd output.
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_mss_synced: Option<u16>,
    /// `disable-connected-check`: when true, this eBGP neighbor is exempt
    /// from the directly-connected-network check (a non-connected address,
    /// e.g. a loopback, may be dialed at TTL 1). Mirrors
    /// `peer.config.transport.disable_connected_check`.
    disable_connected_check: bool,
    /// `ip-transparent` (FRR 10.4): when true, IP_TRANSPARENT /
    /// IPV6_TRANSPARENT is set on the session socket so a non-local
    /// `update-source` address can be used. Mirrors
    /// `peer.config.transport.ip_transparent`.
    ip_transparent: bool,
    /// `update-source`: the address the session is sourced from — the
    /// one that was written, or the one the interface below gives.
    /// `None` with no statement, and while the interface gives none.
    /// Mirrors `peer.config.transport.update_source`.
    #[serde(skip_serializing_if = "Option::is_none")]
    update_source: Option<IpAddr>,
    /// `update-source <interface>`: the interface the address above is
    /// taken from. With no address beside it the neighbor is waiting
    /// for one and is not dialed (`Peer::update_source_pending`).
    #[serde(skip_serializing_if = "Option::is_none")]
    update_source_interface: Option<String>,
    /// `tcp-ao`: the key chain, and the key its connections are made
    /// under.
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_ao: Option<TcpAoView>,
    /// Name of the IOS-XR-style `neighbor-group` this peer inherits
    /// from, if any. `remote_as_inherited` says whether the peer's
    /// `remote_as` actually came off the group (vs. an explicit
    /// per-peer override). Both serialize to JSON as flat fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    neighbor_group: Option<String>,
    remote_as_inherited: bool,

    /// Seconds elapsed since the first `NdEvent::NeighborDiscovered`
    /// materialized this interface-keyed peer. `None` for
    /// address-keyed peers and dormant peers that have never seen an
    /// RA. Serialized in JSON for consumers that want the raw value.
    #[serde(skip_serializing_if = "Option::is_none")]
    nd_discovered_secs_ago: Option<u64>,
    /// Number of RA refresh events applied to this peer after the
    /// initial discovery (`nd_event_count - 1`). `None` in the same
    /// cases as `nd_discovered_secs_ago`.
    #[serde(skip_serializing_if = "Option::is_none")]
    nd_refresh_count: Option<u64>,
    /// Seconds elapsed since the most recent RA refresh. `None` in
    /// the same cases as `nd_discovered_secs_ago`.
    #[serde(skip_serializing_if = "Option::is_none")]
    nd_refreshed_secs_ago: Option<u64>,

    /// Configured route-policy / prefix-set bindings: one entry per
    /// address family that names something, plus a `(peer-wide)` entry
    /// for the legacy top-level `policy` / inherited fallback. Empty
    /// when nothing is bound.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    policy_bindings: Vec<PolicyBindingView>,
}

/// One row of a neighbor's configured policy/prefix-set, scoped either
/// to an address family (`ipv4`, `evpn`, …) or to the `(peer-wide)`
/// legacy fallback. Only the bound directions are `Some`.
#[derive(Debug, Serialize)]
struct PolicyBindingView {
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_in: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_out: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix_set_in: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix_set_out: Option<String>,
}

impl PolicyBindingView {
    fn is_empty(&self) -> bool {
        self.policy_in.is_none()
            && self.policy_out.is_none()
            && self.prefix_set_in.is_none()
            && self.prefix_set_out.is_none()
    }
}

/// Collect a neighbor's per-AFI bindings (sorted by family) followed by
/// the peer-wide fallback (now populated only by neighbor-group
/// inheritance), dropping rows that name nothing.
fn collect_policy_bindings(peer: &Peer) -> Vec<PolicyBindingView> {
    use super::policy::InOut;
    let mut families: std::collections::BTreeSet<AfiSafi> = std::collections::BTreeSet::new();
    families.extend(peer.policy_list.keys().copied());
    families.extend(peer.prefix_set.keys().copied());

    let mut out: Vec<PolicyBindingView> = Vec::new();
    for af in families {
        let pl = peer.policy_list.get(&af);
        let ps = peer.prefix_set.get(&af);
        let row = PolicyBindingView {
            scope: afi_safi_config_name(&af).to_string(),
            policy_in: pl.and_then(|io| io.get(&InOut::Input).name.clone()),
            policy_out: pl.and_then(|io| io.get(&InOut::Output).name.clone()),
            prefix_set_in: ps.and_then(|io| io.get(&InOut::Input).name.clone()),
            prefix_set_out: ps.and_then(|io| io.get(&InOut::Output).name.clone()),
        };
        if !row.is_empty() {
            out.push(row);
        }
    }

    let legacy = PolicyBindingView {
        scope: "(peer-wide)".to_string(),
        policy_in: peer.policy_list_legacy.get(&InOut::Input).name.clone(),
        policy_out: peer.policy_list_legacy.get(&InOut::Output).name.clone(),
        prefix_set_in: peer.prefix_set_legacy.get(&InOut::Input).name.clone(),
        prefix_set_out: peer.prefix_set_legacy.get(&InOut::Output).name.clone(),
    };
    if !legacy.is_empty() {
        out.push(legacy);
    }
    out
}

const ONE_DAY_SECOND: u64 = 60 * 60 * 24;
const ONE_WEEK_SECOND: u64 = ONE_DAY_SECOND * 7;
const ONE_YEAR_SECOND: u64 = ONE_DAY_SECOND * 365;

#[derive(Serialize)]
struct UptimeInfo {
    peer_uptime: String,
    peer_uptime_msec: u64,
    peer_uptime_established_epoch: u64,
}

/// Convert peer uptime to human readable format
/// This is a direct translation of the C function peer_uptime()
fn peer_uptime(instant: &Option<Instant>, use_json: bool) -> (String, Option<UptimeInfo>) {
    if let Some(instant) = instant {
        let now = Instant::now();
        let duration = now.duration_since(*instant);
        let total_seconds = duration.as_secs();

        if total_seconds == 0 {
            let uptime_str = String::from("never");
            if use_json {
                let info = UptimeInfo {
                    peer_uptime: uptime_str.clone(),
                    peer_uptime_msec: 0,
                    peer_uptime_established_epoch: 0,
                };
                return (uptime_str, Some(info));
            }
            return (uptime_str, None);
        }

        // Calculate time components
        let days = (total_seconds / ONE_DAY_SECOND) as u32;
        let hours = ((total_seconds % ONE_DAY_SECOND) / 3600) as u32;
        let minutes = ((total_seconds % 3600) / 60) as u32;
        let seconds = (total_seconds % 60) as u32;

        let uptime_str = if total_seconds < ONE_DAY_SECOND {
            // Less than a day: HH:MM:SS
            format!("{:02}:{:02}:{:02}", hours, minutes, seconds)
        } else if total_seconds < ONE_WEEK_SECOND {
            // Less than a week: XdYYhZZm
            format!("{}d{:02}h{:02}m", days, hours, minutes)
        } else if total_seconds < ONE_YEAR_SECOND {
            // Less than a year: XXwYdZZh
            let weeks = days / 7;
            let remaining_days = days % 7;
            format!("{:02}w{}d{:02}h", weeks, remaining_days, hours)
        } else {
            // More than a year: XXyYYwZd
            let years = days / 365;
            let remaining_days = days % 365;
            let weeks = remaining_days / 7;
            let final_days = remaining_days % 7;
            format!("{:02}y{:02}w{}d", years, weeks, final_days)
        };

        if use_json {
            let epoch_now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let epoch_established = epoch_now - total_seconds;

            let info = UptimeInfo {
                peer_uptime: uptime_str.clone(),
                peer_uptime_msec: total_seconds * 1000,
                peer_uptime_established_epoch: epoch_established,
            };
            return (uptime_str, Some(info));
        }

        (uptime_str, None)
    } else {
        let uptime_str = String::from("never");
        if use_json {
            let info = UptimeInfo {
                peer_uptime: uptime_str.clone(),
                peer_uptime_msec: 0,
                peer_uptime_established_epoch: 0,
            };
            return (uptime_str, Some(info));
        }
        (uptime_str, None)
    }
}

fn uptime(instant: &Option<Instant>) -> String {
    peer_uptime(instant, false).0
}

/// `show bgp neighbor` view of the RFC 9234 role state
/// ([`crate::bgp::peer::PeerConfig::otc_local_role`]). Strings use the
/// IOS XR spellings (`Loose`/`Strict`, `Provider`, `received`/`inferred`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct OtcRoleView {
    local_mode: &'static str,
    local_role: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_role: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_role_source: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mismatch: Option<String>,
    /// RFC 9234 §5 ingress rejections (IR1 / IR2) on this session.
    denied_rule1: u64,
    denied_rule2: u64,
}

/// `show bgp neighbor` view of [`Peer::last_reset`].
#[derive(Debug, Serialize)]
struct LastReset {
    /// Elapsed time since the reset, `peer_uptime` format.
    ago: String,
    /// Human-readable cause ([`super::peer::PeerDownReason::as_str`]).
    reason: &'static str,
}

fn fetch<'a>(peer: &'a Peer, shard: &super::shard::BgpShard) -> Neighbor<'a> {
    // Get remaining time for keepalive and hold timers
    let keepalive_timer_rem = peer.timer.keepalive.as_ref().map(|t| t.rem_sec());
    let hold_timer_rem = peer.timer.hold_timer.as_ref().map(|t| t.rem_sec());
    let idle_hold_timer_rem = peer.timer.idle_hold_timer.as_ref().map(|t| t.rem_sec());
    // "Next idle hold timer value" — if a timer is currently running,
    // report the value it was started with (its full duration);
    // otherwise report the configured (or default) idle-hold-time
    // that the next idle hold timer would be set to.
    let idle_hold_timer_next = peer
        .timer
        .idle_hold_timer
        .as_ref()
        .map(|t| t.duration_sec())
        .unwrap_or_else(|| peer.config.timer.idle_hold_time());
    let connect_retry_timer_rem = peer.timer.connect_retry.as_ref().map(|t| t.rem_sec());

    // Snapshot now once so all ND elapsed-time calculations are
    // consistent within a single fetch call.
    let now = Instant::now();
    let nd_discovered_secs_ago = peer
        .nd_discovered_at
        .map(|t| now.saturating_duration_since(t).as_secs());
    let nd_refresh_count = peer
        .nd_event_count
        .checked_sub(1)
        .filter(|_| peer.nd_discovered_at.is_some());
    let nd_refreshed_secs_ago = peer
        .nd_refreshed_at
        .map(|t| now.saturating_duration_since(t).as_secs());

    let mut n = Neighbor {
        address: peer.address,
        interface: peer.ifname.as_deref(),
        description: peer.config.description.as_deref(),
        remote_as: peer.remote_as,
        // The AS this session presents — the `local-as` substitute when
        // one is active (FRR prints change_local_as here too).
        local_as: peer.open_local_as(),
        peer_type: peer.peer_type.to_str(),
        local_router_id: peer.router_id,
        remote_router_id: peer.remote_id,
        state: peer.state.to_str(),
        uptime: uptime(&peer.instant),
        last_reset: peer.last_reset.map(|(reason, at)| LastReset {
            ago: uptime(&Some(at)),
            reason: reason.as_str(),
        }),
        maximum_prefix: super::max_prefix::show(peer, shard),
        maximum_prefix_overflow: super::max_prefix::overflow_show(peer),
        timer: peer.param.clone(),
        timer_sent: peer.param_tx.clone(),
        timer_recv: peer.param_rx.clone(),
        keepalive_timer_rem,
        hold_timer_rem,
        idle_hold_timer_rem,
        idle_hold_timer_next,
        connect_retry_timer_rem,
        cap_send: peer.cap_send.clone(),
        cap_recv: peer.cap_recv.clone(),
        cap_map: peer.cap_map.clone(),
        count: HashMap::default(),
        reflector_client: peer.reflector_client,
        soft_reconfig_in: peer.config.soft_reconfig_in,
        allowas_in: peer.config.allowas_in,
        as_override: peer.config.as_override,
        route_server_client: peer.config.route_server_client,
        rpki_accept_state_community: peer.config.rpki_accept_state_community,
        rpki_send_state_community: peer.config.rpki_send_state_community,
        remove_private_as: peer.config.remove_private_as,
        local_as_config: peer.config.local_as,
        local_as_dual_fallback: peer.local_as_dual_fallback,
        enforce_first_as: peer.config.enforce_first_as,
        otc: peer.config.otc_local_role.map(|local| {
            let remote = peer.otc_remote_role();
            OtcRoleView {
                local_mode: local.mode_str(),
                local_role: local.role.as_str(),
                remote_role: remote.map(|(role, _)| role.as_str()),
                remote_role_source: remote.map(|(_, source)| source),
                mismatch: peer.otc_role_mismatch.map(|m| m.to_string()),
                denied_rule1: peer.otc_denied[0],
                denied_rule2: peer.otc_denied[1],
            }
        }),
        encapsulation_type_ipv6: peer
            .config
            .sub
            .get(&AfiSafi::new(Afi::Ip6, Safi::Unicast))
            .and_then(|s| s.encapsulation_type),
        default_encapsulation_evpn: peer.config.evpn_default_encap,
        ttl_security: peer.config.transport.ttl_security,
        ebgp_multihop: peer.config.transport.ebgp_multihop,
        tcp_mss: peer.config.transport.tcp_mss,
        // The synced MSS is only meaningful on a live socket; gate it on
        // Established so a stale capture from a previous session isn't
        // shown (the renderer falls back to 0, as FRR does for a dead fd).
        tcp_mss_synced: if peer.state.to_str() == "Established" {
            peer.tcp_mss_synced
        } else {
            None
        },
        disable_connected_check: peer.config.transport.disable_connected_check,
        ip_transparent: peer.config.transport.ip_transparent,
        update_source: peer.config.transport.update_source,
        update_source_interface: peer.config.transport.update_source_if.clone(),
        tcp_ao: TcpAoView::of(peer),
        neighbor_group: peer.config.neighbor_group.clone(),
        remote_as_inherited: peer.config.remote_as_inherited,
        nd_discovered_secs_ago,
        nd_refresh_count,
        nd_refreshed_secs_ago,
        policy_bindings: collect_policy_bindings(peer),
    };

    // Timers.
    let counter = peer.message_counts();
    n.count.insert("open", counter[BgpType::Open as usize]);
    n.count
        .insert("notification", counter[BgpType::Notification as usize]);
    n.count.insert("update", counter[BgpType::Update as usize]);
    n.count
        .insert("keepalive", counter[BgpType::Keepalive as usize]);
    n.count
        .insert("routerefresh", counter[BgpType::RouteRefresh as usize]);
    n.count
        .insert("capability", counter[BgpType::Capability as usize]);
    let total = PeerCounter {
        sent: n.count.values().map(|count| count.sent).sum(),
        rcvd: n.count.values().map(|count| count.rcvd).sum(),
    };
    n.count.insert("total", total);
    n
}

/// Format a number of seconds as `NhNmNs` (or just `Ns` / `NmNs`
/// depending on magnitude).  Used for the ND discovery / refresh
/// elapsed-time lines in `show bgp neighbor`.
///
/// Examples:
/// * 27 → `"27s"`
/// * 331 → `"5m31s"`
/// * 3661 → `"1h1m1s"`
fn format_nd_elapsed(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{}h{}m{}s", h, m, s)
    } else if m > 0 {
        format!("{}m{}s", m, s)
    } else {
        format!("{}s", s)
    }
}

fn render(out: &mut String, neighbor: &Neighbor) -> std::fmt::Result {
    let mut host_info = if let Some(local_addr) = &neighbor.timer.local_addr {
        format!(
            "  Local host: {}, Local port: {}\n",
            local_addr.ip(),
            local_addr.port()
        )
    } else {
        String::new()
    };
    // FRR's "Foreign host" pair: the TCP remote endpoint of the
    // session. For a dialed session the port is the neighbor's
    // configured `port` (default 179); for an accepted one it is the
    // peer's ephemeral source port.
    if let Some(remote_addr) = &neighbor.timer.remote_addr {
        use std::fmt::Write as _;
        let _ = writeln!(
            host_info,
            "  Foreign host: {}, Foreign port: {}",
            remote_addr.ip(),
            remote_addr.port()
        );
    }

    // FRR-style identity line: an unnumbered peer is named by its
    // interface, with the RA-learned link-local alongside.
    let identity = match neighbor.interface {
        Some(ifname) => format!("on {}: {}", ifname, neighbor.address),
        None => format!("is {}", neighbor.address),
    };

    writeln!(
        out,
        "BGP neighbor {}, remote AS {}, local AS {}, {} link",
        identity, neighbor.remote_as, neighbor.local_as, neighbor.peer_type,
    )?;
    // FRR prints the operator's free-form description directly under
    // the header line.
    if let Some(description) = neighbor.description {
        writeln!(out, "  Description: {}", description)?;
    }
    writeln!(
        out,
        r#"{}  BGP version 4, remote router ID {}, local router ID {}
  BGP state = {}, up for {}
  Last read 00:00:00, Last write 00:00:00
  Hold time {} seconds, keepalive {} seconds
  Sent Hold time {} seconds, sent keepalive {} seconds
  Recv Hold time {} seconds, Recieved keepalive {} seconds"#,
        host_info,
        neighbor.remote_router_id,
        neighbor.local_router_id,
        neighbor.state,
        neighbor.uptime,
        neighbor.timer.hold_time,
        neighbor.timer.keepalive,
        neighbor.timer_sent.hold_time,
        neighbor.timer_sent.keepalive,
        neighbor.timer_recv.hold_time,
        neighbor.timer_recv.keepalive,
    )?;

    if let Some(last_reset) = &neighbor.last_reset {
        writeln!(
            out,
            "  Last reset {}, due to {}",
            last_reset.ago, last_reset.reason
        )?;
    }
    super::max_prefix::render(
        out,
        &neighbor.maximum_prefix,
        neighbor.maximum_prefix_overflow.as_ref(),
    )?;

    // ND discovery block — interface-keyed (unnumbered) peers only.
    if let Some(discovered_secs) = neighbor.nd_discovered_secs_ago {
        writeln!(
            out,
            "  Interface peer: link-local learned via IPv6 ND router advertisement"
        )?;
        let discovered_ago = format_nd_elapsed(discovered_secs);
        match neighbor.nd_refresh_count {
            Some(0) | None => {
                writeln!(out, "  Discovered {} ago", discovered_ago)?;
            }
            Some(refreshes) => {
                let refreshed_ago = neighbor
                    .nd_refreshed_secs_ago
                    .map(format_nd_elapsed)
                    .unwrap_or_default();
                writeln!(
                    out,
                    "  Discovered {} ago, refreshed {} time{} (last {} ago)",
                    discovered_ago,
                    refreshes,
                    if refreshes == 1 { "" } else { "s" },
                    refreshed_ago,
                )?;
            }
        }
    }

    // Display timer expiry information
    if let Some(keepalive_rem) = neighbor.keepalive_timer_rem {
        writeln!(out, "  Next keepalive due in {} seconds", keepalive_rem)?;
    }
    if let Some(hold_rem) = neighbor.hold_timer_rem {
        writeln!(out, "  Next hold timer expires in {} seconds", hold_rem)?;
    }
    writeln!(
        out,
        "  Next idle hold timer value {} seconds",
        neighbor.idle_hold_timer_next
    )?;
    if let Some(idle_hold_rem) = neighbor.idle_hold_timer_rem {
        writeln!(
            out,
            "  Next idle hold timer expires in {} seconds",
            idle_hold_rem
        )?;
    }
    if let Some(connect_retry_rem) = neighbor.connect_retry_timer_rem {
        writeln!(
            out,
            "  Next connect retry timer fires in {} seconds",
            connect_retry_rem
        )?;
    }

    if neighbor.soft_reconfig_in {
        writeln!(out, "  Inbound soft reconfiguration allowed")?;
    }

    match neighbor.allowas_in {
        Some(AllowAsIn::Count(n)) => {
            writeln!(out, "  Allowas-in: {n} occurrence(s)")?;
        }
        Some(AllowAsIn::Origin) => {
            writeln!(out, "  Allowas-in: origin")?;
        }
        None => {}
    }

    if neighbor.as_override {
        writeln!(out, "  AS-Override enabled (outbound AS_PATH replacement)")?;
    }

    if neighbor.route_server_client {
        writeln!(
            out,
            "  Route-server client: enabled (transparent AS_PATH and next-hop, RFC 7947)"
        )?;
    }

    if neighbor.rpki_accept_state_community {
        writeln!(
            out,
            "  RPKI state community: accepted (RFC 8097; used while this router has no VRPs)"
        )?;
    }

    if neighbor.rpki_send_state_community {
        writeln!(out, "  RPKI state community: sent (RFC 8097)")?;
    }

    if let Some(rpa) = neighbor.remove_private_as {
        // Echo the configured form, e.g. "remove-private-AS all replace-AS".
        let mut form = String::from("remove-private-AS");
        if rpa.all {
            form.push_str(" all");
        }
        if rpa.replace_as {
            form.push_str(" replace-AS");
        }
        writeln!(out, "  Private AS removal: {form} (outbound)")?;
    }

    if let Some(la) = neighbor.local_as_config {
        // Echo the configured form, e.g. "local-as 64999 no-prepend".
        let mut form = format!("local-as {}", la.as_number);
        if la.no_prepend {
            form.push_str(" no-prepend");
        }
        if la.replace_as {
            form.push_str(" replace-as");
        }
        if la.dual_as {
            form.push_str(" dual-as");
        }
        writeln!(out, "  Local AS substitution: {form}")?;
        if neighbor.local_as_dual_fallback {
            writeln!(out, "    dual-as fallback active: presenting the global AS")?;
        }
    }

    if neighbor.enforce_first_as {
        writeln!(
            out,
            "  Enforce-first-AS enabled (drop inbound updates not starting with peer AS)"
        )?;
    }

    // RFC 9234 roles — the IOS XR `show bgp neighbor detail` lines,
    // spelling included, so XR-trained eyes and scripts find them.
    if let Some(otc) = &neighbor.otc {
        writeln!(out, "  OTC Local Mode: {}", otc.local_mode)?;
        write!(out, "  OTC Local Role : {}", otc.local_role)?;
        if otc.remote_role.is_none() && neighbor.peer_type == "internal" {
            // Stored but inert: RFC 9234 defines roles for eBGP only.
            write!(out, " (ignored on iBGP)")?;
        }
        writeln!(out)?;
        if let (Some(role), Some(source)) = (otc.remote_role, otc.remote_role_source) {
            writeln!(out, "  OTC Remote Role: {role} ({source})")?;
        }
        writeln!(
            out,
            "    By OTC ingress rule 1: {}, By OTC ingress rule 2: {}",
            otc.denied_rule1, otc.denied_rule2
        )?;
        if let Some(mismatch) = &otc.mismatch {
            writeln!(
                out,
                "  OTC Role Mismatch: {mismatch} (sent Role Mismatch NOTIFICATION)"
            )?;
        }
    }

    if let Some(encap) = neighbor.encapsulation_type_ipv6 {
        writeln!(out, "  IPv6 Unicast encapsulation-type: {}", encap.as_str())?;
    }
    if let Some(encap) = neighbor.default_encapsulation_evpn {
        writeln!(
            out,
            "  L2VPN EVPN default-encapsulation: {}",
            encap.as_str()
        )?;
    }

    if neighbor.ttl_security {
        writeln!(
            out,
            "  TTL security (GTSM) enabled, minimum received TTL 255"
        )?;
    }

    if let Some(hops) = neighbor.ebgp_multihop {
        writeln!(
            out,
            "  External BGP neighbor may be up to {} hops away (ebgp-multihop)",
            hops
        )?;
    }

    // Configured `tcp-mss` plus the MSS the kernel actually negotiated on
    // the live socket. The two can differ — a config change only takes
    // effect on the next connect — and the synced value is 0 until the
    // session is up. Mirrors FRR's `show bgp neighbor` line.
    if let Some(mss) = neighbor.tcp_mss {
        writeln!(
            out,
            "  Configured tcp-mss is {}, synced tcp-mss is {}",
            mss,
            neighbor.tcp_mss_synced.unwrap_or(0),
        )?;
    }

    if neighbor.disable_connected_check {
        writeln!(
            out,
            "  Connected-network check disabled (eBGP peer may be unconnected at TTL 1)"
        )?;
    }

    if neighbor.ip_transparent {
        writeln!(
            out,
            "  IP transparent enabled (session may use a non-local update-source address)"
        )?;
    }

    // `update-source`: FRR's "Update source is ..." line. For an
    // interface, also the address it gives this neighbor — or that it
    // gives none, which is why such a neighbor stays down: it is not
    // dialed from any other address.
    match (&neighbor.update_source_interface, neighbor.update_source) {
        (Some(ifname), Some(source)) => {
            writeln!(out, "  Update source is {ifname} ({source})")?;
        }
        (Some(ifname), None) => {
            let family = if neighbor.address.is_ipv4() {
                "IPv4"
            } else {
                "IPv6"
            };
            writeln!(
                out,
                "  Update source is {ifname} (no usable {family} address; neighbor is not dialed)"
            )?;
        }
        (None, Some(source)) => writeln!(out, "  Update source is {source}")?,
        (None, None) => {}
    }

    // `tcp-ao`: the key by the IDs it has on the wire, or that there is
    // none, which is why such a neighbor stays down.
    if let Some(ao) = &neighbor.tcp_ao {
        match (ao.send_id, ao.recv_id) {
            (Some(send_id), Some(recv_id)) => writeln!(
                out,
                "  TCP-AO: key-chain {}, send-id {send_id}, recv-id {recv_id}",
                ao.key_chain
            )?,
            _ => writeln!(
                out,
                "  TCP-AO: key-chain {} (no usable key; neighbor has no session)",
                ao.key_chain
            )?,
        }
        if let Some(TcpAoIds { send_id, recv_id }) = ao.still_under {
            writeln!(
                out,
                "  TCP-AO key change: still under send-id {send_id}, recv-id {recv_id} until the neighbor changes"
            )?;
        }
    }

    if let Some(ref group) = neighbor.neighbor_group {
        let suffix = if neighbor.remote_as_inherited {
            " (remote-as inherited)"
        } else {
            ""
        };
        writeln!(out, "  Neighbor-group: {group}{suffix}")?;
    }

    // Configured route-policy / prefix-set, per address family, with the
    // legacy peer-wide fallback last. A family-scoped binding takes
    // priority over `(peer-wide)` for routes of that family.
    if !neighbor.policy_bindings.is_empty() {
        writeln!(out, "  Policy:")?;
        for b in &neighbor.policy_bindings {
            let mut parts: Vec<String> = Vec::new();
            if let Some(ref n) = b.policy_in {
                parts.push(format!("policy in {n}"));
            }
            if let Some(ref n) = b.policy_out {
                parts.push(format!("policy out {n}"));
            }
            if let Some(ref n) = b.prefix_set_in {
                parts.push(format!("prefix-set in {n}"));
            }
            if let Some(ref n) = b.prefix_set_out {
                parts.push(format!("prefix-set out {n}"));
            }
            writeln!(out, "    {}: {}", b.scope, parts.join(", "))?;
        }
    }

    writeln!(out)?;

    if neighbor.state == "Established" {
        writeln!(out, "  Neighbor Capabilities:")?;

        if neighbor.cap_send.as4.is_some() || neighbor.cap_recv.as4.is_some() {
            write!(out, "    4 Octet AS:")?;
            if neighbor.cap_send.as4.is_some() {
                write!(out, " advertised")?;
            }
            if neighbor.cap_recv.as4.is_some() {
                if neighbor.cap_send.as4.is_some() {
                    write!(out, " and")?;
                }
                write!(out, " received")?;
            }
            writeln!(out)?;
        }

        // RFC 9234 Role capability (IOS XR calls the row "OTC Role").
        if neighbor.cap_send.role.is_some() || neighbor.cap_recv.role.is_some() {
            let name =
                |cap: &bgp_packet::CapRole| cap.role().map(|r| r.as_str()).unwrap_or("unassigned");
            write!(out, "    OTC Role:")?;
            if let Some(v) = &neighbor.cap_send.role {
                write!(out, " advertised ({})", name(v))?;
            }
            if let Some(v) = &neighbor.cap_recv.role {
                if neighbor.cap_send.role.is_some() {
                    write!(out, " and")?;
                }
                write!(out, " received ({})", name(v))?;
            }
            writeln!(out)?;
        }

        // One line per negotiated MP family. Table-driven over the same
        // family list as `CapAfiMap::new` — the per-family copy-paste this
        // replaces had silently dropped IPv6 MPLS VPN (and never listed
        // RTCv6 / Flowspec / SR Policy / Link-State at all).
        for (afi, safi, label) in MP_CAP_LABELS {
            let mp = CapMultiProtocol::new(afi, safi);
            if let Some(cap) = neighbor.cap_map.entries.get(&mp)
                && (cap.send || cap.recv)
            {
                writeln!(out, "    {label}: {}", cap.desc())?;
            }
        }

        if !neighbor.cap_send.addpath.is_empty() || !neighbor.cap_recv.addpath.is_empty() {
            writeln!(out, "    Add Path:")?;

            // Collect all AFI/SAFI pairs from both send and recv
            let mut all_afi_safis = std::collections::BTreeSet::new();
            for key in neighbor.cap_send.addpath.keys() {
                all_afi_safis.insert(key);
            }
            for key in neighbor.cap_recv.addpath.keys() {
                all_afi_safis.insert(key);
            }

            // Display each AFI/SAFI pair
            for afi_safi in all_afi_safis {
                let afi_safi_str = match (afi_safi.afi, afi_safi.safi) {
                    (Afi::Ip, Safi::Unicast) => "IPv4/Unicast",
                    (Afi::Ip, Safi::MplsVpn) => "IPv4/MPLS VPN",
                    (Afi::Ip6, Safi::Unicast) => "IPv6/Unicast",
                    (Afi::Ip6, Safi::MplsVpn) => "IPv6/MPLS VPN",
                    (Afi::L2vpn, Safi::Evpn) => "L2VPN/EVPN",
                    (Afi::Ip, Safi::Rtc) => "IPv4/RTC",
                    (Afi::Ip6, Safi::Rtc) => "IPv6/RTC",
                    _ => continue, // Skip unknown combinations
                };

                let send_val = neighbor.cap_send.addpath.get(afi_safi);
                let recv_val = neighbor.cap_recv.addpath.get(afi_safi);

                write!(out, "      {}: ", afi_safi_str)?;

                match (send_val, recv_val) {
                    (Some(send), Some(recv)) => {
                        writeln!(
                            out,
                            "Local:{} and Remote:{}",
                            send.send_receive, recv.send_receive
                        )?;
                    }
                    (Some(send), None) => {
                        writeln!(out, "Local:{}", send.send_receive)?;
                    }
                    (None, Some(recv)) => {
                        writeln!(out, "Remote:{}", recv.send_receive)?;
                    }
                    (None, None) => {} // Should not happen
                }
            }
        }

        let send_restart = neighbor.cap_send.restart.as_ref();
        let recv_restart = neighbor.cap_recv.restart.as_ref();
        if send_restart.is_some() || recv_restart.is_some() {
            writeln!(out, "    Graceful Restart:")?;

            // Collect all AFI/SAFI pairs from both send and recv
            let mut all_afi_safis = std::collections::BTreeSet::new();
            for cap in send_restart.iter().chain(recv_restart.iter()) {
                for entry in cap.entries.iter() {
                    all_afi_safis.insert(AfiSafi::new(entry.afi, entry.safi));
                }
            }

            // Display each AFI/SAFI pair
            for afi_safi in all_afi_safis {
                let afi_safi_str = match (afi_safi.afi, afi_safi.safi) {
                    (Afi::Ip, Safi::Unicast) => "IPv4/Unicast",
                    (Afi::Ip, Safi::MplsVpn) => "IPv4/MPLS VPN",
                    (Afi::Ip6, Safi::Unicast) => "IPv6/Unicast",
                    (Afi::Ip6, Safi::MplsVpn) => "IPv6/MPLS VPN",
                    (Afi::L2vpn, Safi::Evpn) => "L2VPN/EVPN",
                    (Afi::Ip, Safi::Rtc) => "IPv4/RTC",
                    (Afi::Ip6, Safi::Rtc) => "IPv6/RTC",
                    _ => continue, // Skip unknown combinations
                };

                // The restart time is capability-level (RFC 4724), so each
                // side's value applies to every family it listed.
                let lists_family = |cap: &&CapRestart| {
                    cap.entries
                        .iter()
                        .any(|e| e.afi == afi_safi.afi && e.safi == afi_safi.safi)
                };
                let send_val = send_restart.filter(lists_family);
                let recv_val = recv_restart.filter(lists_family);

                write!(out, "      {}: ", afi_safi_str)?;

                match (send_val, recv_val) {
                    (Some(send), Some(recv)) => {
                        writeln!(
                            out,
                            "advertised(restart time:{}) and received(restart time:{})",
                            send.flag_time.restart_time(),
                            recv.flag_time.restart_time()
                        )?;
                    }
                    (Some(send), None) => {
                        writeln!(
                            out,
                            "advertised(restart time:{})",
                            send.flag_time.restart_time()
                        )?;
                    }
                    (None, Some(recv)) => {
                        writeln!(
                            out,
                            "received(restart time:{})",
                            recv.flag_time.restart_time()
                        )?;
                    }
                    (None, None) => {} // Should not happen
                }
            }
        }

        if !neighbor.cap_send.llgr.is_empty() || !neighbor.cap_recv.llgr.is_empty() {
            writeln!(out, "    Long-Lived Graceful Restart:")?;

            // Collect all AFI/SAFI pairs from both send and recv
            let mut all_afi_safis = std::collections::BTreeSet::new();
            for key in neighbor.cap_send.llgr.keys() {
                all_afi_safis.insert(key);
            }
            for key in neighbor.cap_recv.llgr.keys() {
                all_afi_safis.insert(key);
            }

            // Display each AFI/SAFI pair
            for afi_safi in all_afi_safis {
                let afi_safi_str = match (afi_safi.afi, afi_safi.safi) {
                    (Afi::Ip, Safi::Unicast) => "IPv4/Unicast",
                    (Afi::Ip, Safi::MplsVpn) => "IPv4/MPLS VPN",
                    (Afi::Ip6, Safi::Unicast) => "IPv6/Unicast",
                    (Afi::Ip6, Safi::MplsVpn) => "IPv6/MPLS VPN",
                    (Afi::L2vpn, Safi::Evpn) => "L2VPN/EVPN",
                    (Afi::Ip, Safi::Rtc) => "IPv4/RTC",
                    (Afi::Ip6, Safi::Rtc) => "IPv6/RTC",
                    _ => continue, // Skip unknown combinations
                };

                let send_val = neighbor.cap_send.llgr.get(afi_safi);
                let recv_val = neighbor.cap_recv.llgr.get(afi_safi);

                write!(out, "      {}: ", afi_safi_str)?;

                match (send_val, recv_val) {
                    (Some(send), Some(recv)) => {
                        writeln!(
                            out,
                            "advertised(stale time:{}) and received(stale time:{})",
                            send.stale_time(),
                            recv.stale_time()
                        )?;
                    }
                    (Some(send), None) => {
                        writeln!(out, "advertised(stale time:{})", send.stale_time())?;
                    }
                    (None, Some(recv)) => {
                        writeln!(out, "received(stale time:{})", recv.stale_time())?;
                    }
                    (None, None) => {} // Should not happen
                }
            }
        }

        if !neighbor.cap_send.path_limit.is_empty() || !neighbor.cap_recv.path_limit.is_empty() {
            writeln!(out, "    Paths Limit:")?;

            let mut all_afi_safis = std::collections::BTreeSet::new();
            for key in neighbor.cap_send.path_limit.keys() {
                all_afi_safis.insert(key);
            }
            for key in neighbor.cap_recv.path_limit.keys() {
                all_afi_safis.insert(key);
            }

            for afi_safi in all_afi_safis {
                let afi_safi_str = match (afi_safi.afi, afi_safi.safi) {
                    (Afi::Ip, Safi::Unicast) => "IPv4/Unicast",
                    (Afi::Ip, Safi::MplsVpn) => "IPv4/MPLS VPN",
                    (Afi::Ip, Safi::Flowspec) => "IPv4/FlowSpec",
                    (Afi::Ip6, Safi::Unicast) => "IPv6/Unicast",
                    (Afi::Ip6, Safi::MplsVpn) => "IPv6/MPLS VPN",
                    (Afi::Ip6, Safi::Flowspec) => "IPv6/FlowSpec",
                    (Afi::L2vpn, Safi::Evpn) => "L2VPN/EVPN",
                    _ => continue,
                };

                write!(out, "      {}: ", afi_safi_str)?;

                let send_val = neighbor.cap_send.path_limit.get(afi_safi);
                let recv_val = neighbor.cap_recv.path_limit.get(afi_safi);

                match (send_val, recv_val) {
                    (Some(send), Some(recv)) => {
                        writeln!(
                            out,
                            "advertised(path limit:{}) and received(path limit:{})",
                            send.path_limit, recv.path_limit
                        )?;
                    }
                    (Some(send), None) => {
                        writeln!(out, "advertised(path limit:{})", send.path_limit)?;
                    }
                    (None, Some(recv)) => {
                        writeln!(out, "received(path limit:{})", recv.path_limit)?;
                    }
                    (None, None) => {} // Should not happen
                }
            }
        }

        if neighbor.cap_send.extended.is_some() || neighbor.cap_recv.extended.is_some() {
            write!(out, "    Extended Message:")?;
            if neighbor.cap_send.extended.is_some() {
                write!(out, " advertised")?;
            }
            if neighbor.cap_recv.extended.is_some() {
                if neighbor.cap_send.extended.is_some() {
                    write!(out, " and")?;
                }
                write!(out, " received")?;
            }
            writeln!(out)?;
        }

        if neighbor.cap_send.refresh.is_some() || neighbor.cap_recv.refresh.is_some() {
            write!(out, "    Route Refresh:")?;
            if neighbor.cap_send.refresh.is_some() {
                write!(out, " advertised")?;
            } else if neighbor.cap_recv.refresh.is_some() {
                if neighbor.cap_send.refresh.is_some() {
                    write!(out, " and")?;
                }
                write!(out, " received")?;
            }
            writeln!(out)?;
        }

        if neighbor.cap_send.enhanced_refresh.is_some()
            || neighbor.cap_recv.enhanced_refresh.is_some()
        {
            write!(out, "    Enhanced Route Refresh:")?;
            if neighbor.cap_send.enhanced_refresh.is_some() {
                write!(out, " advertised")?;
            } else if neighbor.cap_recv.enhanced_refresh.is_some() {
                if neighbor.cap_send.enhanced_refresh.is_some() {
                    write!(out, " and")?;
                }
                write!(out, " received")?;
            }
            writeln!(out)?;
        }

        if neighbor.cap_send.fqdn.is_some() || neighbor.cap_recv.fqdn.is_some() {
            write!(out, "    Hostname Capability:")?;
            if let Some(v) = &neighbor.cap_send.fqdn {
                write!(
                    out,
                    " advertised (name:{}, domain:{})",
                    v.hostname(),
                    v.domain()
                )?;
            } else if let Some(v) = &neighbor.cap_recv.fqdn {
                if neighbor.cap_send.fqdn.is_some() {
                    write!(out, " and")?;
                }
                write!(
                    out,
                    " received (name:{}, domain:{})",
                    v.hostname(),
                    v.domain()
                )?;
            }
            writeln!(out)?;
        }

        if neighbor.cap_send.version.is_some() || neighbor.cap_recv.version.is_some() {
            write!(out, "    Version Capability:")?;
            if let Some(v) = &neighbor.cap_send.version {
                write!(out, " advertised ({})", v.version())?;
            } else if let Some(v) = &neighbor.cap_recv.version {
                if neighbor.cap_send.version.is_some() {
                    write!(out, " and")?;
                }
                write!(out, " received ({})", v.version(),)?;
            }
            writeln!(out)?;
        }

        writeln!(out)?;
    }
    writeln!(
        out,
        r#"  Message statistics:
                              Sent          Rcvd
    Opens:              {:>10}    {:>10}
    Notifications:      {:>10}    {:>10}
    Updates:            {:>10}    {:>10}
    Keepalives:         {:>10}    {:>10}
    Route Refresh:      {:>10}    {:>10}
    Capability:         {:>10}    {:>10}
    Total:              {:>10}    {:>10}
"#,
        neighbor.count.get("open").map(|c| c.sent).unwrap_or(0),
        neighbor.count.get("open").map(|c| c.rcvd).unwrap_or(0),
        neighbor
            .count
            .get("notification")
            .map(|c| c.sent)
            .unwrap_or(0),
        neighbor
            .count
            .get("notification")
            .map(|c| c.rcvd)
            .unwrap_or(0),
        neighbor.count.get("update").map(|c| c.sent).unwrap_or(0),
        neighbor.count.get("update").map(|c| c.rcvd).unwrap_or(0),
        neighbor.count.get("keepalive").map(|c| c.sent).unwrap_or(0),
        neighbor.count.get("keepalive").map(|c| c.rcvd).unwrap_or(0),
        neighbor
            .count
            .get("routerefresh")
            .map(|c| c.sent)
            .unwrap_or(0),
        neighbor
            .count
            .get("routerefresh")
            .map(|c| c.rcvd)
            .unwrap_or(0),
        neighbor
            .count
            .get("capability")
            .map(|c| c.sent)
            .unwrap_or(0),
        neighbor
            .count
            .get("capability")
            .map(|c| c.rcvd)
            .unwrap_or(0),
        neighbor.count.get("total").map(|c| c.sent).unwrap_or(0),
        neighbor.count.get("total").map(|c| c.rcvd).unwrap_or(0),
    )?;
    if neighbor.reflector_client {
        let _ = writeln!(out, "  Route-Reflector Client");
    }

    Ok(())
}

fn show_bgp_neighbor<V: BgpShowView>(
    bgp: &V,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let mut out = String::new();

    if args.is_empty() {
        let mut neighbors = Vec::<Neighbor>::new();
        // `iter_all` (not `iter`) so IPv6-unnumbered, interface-keyed
        // peers are listed too — they're invisible to the address-keyed
        // `iter`, and an operator has no remote address to query them by.
        for (_, peer) in bgp.peers().iter_all() {
            neighbors.push(fetch(peer, bgp.shard()));
        }
        if json {
            return Ok(serde_json::to_string_pretty(&neighbors)
                .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize: {}\"}}", e)));
        }
        for neighbor in neighbors.iter() {
            render(&mut out, neighbor)?;
        }
    } else {
        let Some(target) = args.string() else {
            if json {
                return Ok(String::from("{\"error\": \"Invalid address specified\"}"));
            }
            writeln!(out, "% Invalid address specified")?;
            return Ok(out);
        };
        if let Some(peer) = bgp.peers().get_by_name(&target) {
            let neighbor = fetch(peer, bgp.shard());
            if json {
                return Ok(serde_json::to_string_pretty(&neighbor)
                    .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize: {}\"}}", e)));
            }
            render(&mut out, &neighbor)?;
        } else {
            if json {
                return Ok(format!("{{\"error\": \"No such neighbor: {}\"}}", target));
            }
            writeln!(out, "% No such neighbor: {}", target)?;
        }
    }
    Ok(out)
}

/// Format one extended community value the way `show bgp evpn` expects.
///
/// Decodes the well-known EVPN-relevant subtypes:
/// - Two-octet AS Route Target (high=0x00, low=0x02) -> `RT:<asn>:<u32>`
/// - Encapsulation extended community (high=0x03, low=0x0c) ->
///   `ET:<tunnel-type>` (tunnel-type 8 == VXLAN per RFC 8365)
///
/// Falls back to a hex dump for unrecognized subtypes.
fn format_evpn_ecom_value(v: &ExtCommunityValue) -> String {
    match (v.high_type, v.low_type) {
        // Two-octet AS Route Target — RFC 4360 §4
        (0x00, 0x02) => {
            let asn = u16::from_be_bytes([v.val[0], v.val[1]]);
            let val = u32::from_be_bytes([v.val[2], v.val[3], v.val[4], v.val[5]]);
            format!("RT:{asn}:{val}")
        }
        // Encapsulation extended community — RFC 5512 §4.5
        (0x03, 0x0c) => {
            let tunnel_type = u16::from_be_bytes([v.val[4], v.val[5]]);
            format!("ET:{tunnel_type}")
        }
        // EVPN Multicast Flags EC — RFC 9251 §6 / RFC 9572 §8 (IGMP/MLD
        // proxy + segmentation-support bits). Reuse the codec's Display,
        // which renders `mcast-flags:` + I / M / S.
        (0x06, 0x09) => v.to_string(),
        // DF Election EC — RFC 8584 §2.2 (RFC 9572 §5.3.1 inter-AS DF
        // election). Reuse the codec's Display: `df-election:alg<N>[+ac-df]`.
        (0x06, 0x06) => v.to_string(),
        // EVPN ES-Import RT — RFC 7432 §7.6, carried on Type-4 ES routes and
        // Type-7/8 IGMP/MLD Synch routes (RFC 9251). Reuse the codec's
        // Display: `es-import:<6-octet colon-hex>`.
        (0x06, 0x02) => v.to_string(),
        // EVPN ESI Label EC — RFC 7432 §7.5, carried on the per-ES Type-1
        // A-D route. Reuse the codec's Display: `esi-label:<mode>:<label>`.
        (0x06, 0x01) => v.to_string(),
        // EVPN Layer-2 Attributes EC — RFC 8214 §3.1, carried on the
        // per-EVI Type-1 of a VPWS service. Reuse the codec's Display:
        // `l2-attr:<PBC flags>:mtu<N>`.
        (0x06, 0x04) => v.to_string(),
        // EVPN EVI-RT EC — RFC 9251 §9.5 (Type 0..3 sub-types 0x0a-0x0d),
        // carried on the Type-7/8 Synch routes. Reuse the codec's Display:
        // `evi-rt:<route-target>`.
        (0x06, 0x0a) | (0x06, 0x0b) | (0x06, 0x0c) | (0x06, 0x0d) => v.to_string(),
        // EVPN E-Tree EC — RFC 8317 §6.1, the Leaf-Indication flag on a
        // Type-2 or the leaf label on an ESI-0 A-D. Reuse the codec's
        // Display: `etree:leaf`, `etree:leaf-label:<n>`, `etree:<flags>…`.
        (0x06, 0x05) => v.to_string(),
        _ => format!(
            "0x{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            v.high_type, v.low_type, v.val[0], v.val[1], v.val[2], v.val[3], v.val[4], v.val[5]
        ),
    }
}

fn show_evpn_ecom(attr: &BgpAttr) -> String {
    let Some(ecom) = &attr.ecom else {
        return String::new();
    };
    ecom.0
        .iter()
        .map(|v| {
            // The SRv6 leaf-label route's E-Tree EC carries no field: its
            // leaf argument rides the End.DT2M SID (plan §8.6, D6.5). The
            // EC alone renders as `etree:-`, so name the argument instead.
            if let Some(etree) = v.as_etree()
                && etree.flags & (EtreeEc::ROOT | EtreeEc::LEAF) == 0
                && etree.field == 0
                && let Some(Ok((arg, _))) = super::route::etree_route_leaf_arg(attr)
            {
                return format!("etree:leaf-arg:{arg}");
            }
            format_evpn_ecom_value(v)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Render the PMSI Tunnel attribute for the EVPN detail view (RFC 6514,
/// EVPN-extended by RFC 9574). The tunnel type names the BUM delivery
/// method; Assisted Replication additionally shows the AR role carried in
/// the T field, and the RFC 9574 Pruned-Flood-List (BM/U) and Leaf
/// Information Required (L) flags are appended when set. SR P2MP trees per
/// RFC 9524 carry a Root and Tree-ID instead of a plain endpoint and VNI.
/// `mpls` names the 24-bit service field a label rather than a VNI: the PMSI
/// carries one field whose meaning follows the encapsulation, and calling an
/// MPLS service label "vni" reads as a bug to an operator.
fn format_pmsi_tunnel(p: &PmsiTunnel, mpls: bool) -> String {
    let mut s = String::new();
    let type_name = match p.tunnel_type {
        PmsiTunnel::TUNNEL_INGRESS_REPLICATION => "ingress-replication".to_string(),
        PmsiTunnel::TUNNEL_ASSISTED_REPLICATION => "assisted-replication".to_string(),
        PmsiTunnel::TUNNEL_SR_MPLS_P2MP => "sr-mpls-p2mp".to_string(),
        PmsiTunnel::TUNNEL_SRV6_P2MP => "srv6-p2mp".to_string(),
        other => format!("type-0x{other:02x}"),
    };
    let _ = write!(s, "{type_name}");
    // Assisted Replication: name the role carried in the T field.
    if p.is_assisted_replication() {
        let role = match p.ar_type() {
            AssistedReplicationType::Rnve => "rnve",
            AssistedReplicationType::Replicator => "replicator",
            AssistedReplicationType::Leaf => "leaf",
            AssistedReplicationType::Reserved => "reserved",
        };
        let _ = write!(s, "({role})");
    }
    // SR P2MP trees identify a <Root, Tree-ID>; every other tunnel type a
    // plain endpoint IP (the PE / replicator) plus the VNI.
    if p.is_sr_p2mp() {
        let _ = write!(s, " root:{}", p.endpoint);
        if let Some(tree_id) = p.tree_id {
            let _ = write!(s, " tree-id:{tree_id}");
        }
    } else {
        let field = if mpls { "label" } else { "vni" };
        let _ = write!(s, " endpoint:{} {field}:{}", p.endpoint, p.vni);
    }
    // RFC 9574 flags: BM/U prune requests and the L (Leaf Information
    // Required) selective-AR solicitation.
    let mut flags = Vec::new();
    if p.prune_bm() {
        flags.push("prune-bm");
    }
    if p.prune_unknown() {
        flags.push("prune-u");
    }
    if p.leaf_info_required() {
        flags.push("leaf-info-required");
    }
    if !flags.is_empty() {
        let _ = write!(s, " flags:{}", flags.join(","));
    }
    s
}

/// The path-level ESI to render for a route on `prefix`: only a Type-2
/// (MAC/IP) or Type-5 (IP Prefix) carries its ESI on the path — every other
/// route type keys on the ESI, which the prefix column already shows. Without
/// this gate a locally-originated Type-1/Type-4 (whose `rib.esi` is set)
/// would grow an `ESI:` line that the same route received from a peer never
/// has, and "the ESI is gone from `show bgp evpn`" would be unobservable on
/// any node that has a segment of its own configured.
fn path_level_esi(prefix: &EvpnPrefix, esi: Option<[u8; 10]>) -> Option<[u8; 10]> {
    match prefix {
        EvpnPrefix::MacIp { .. } | EvpnPrefix::IpPrefix { .. } => esi,
        _ => None,
    }
}

/// Append the per-route attribute lines shared by the EVPN table renderers
/// (`show_bgp_evpn` and `show_adj_rib_routes_evpn`). Each attribute prints on
/// its own 20-space-indented line (aligned under the "Next Hop" column),
/// labelled and emitted only when carried and non-empty — a route with none
/// of these attributes adds no extra lines.
///
/// - Extended communities (RFC 4360 / EVPN ECs) decode via the EVPN-aware
///   `show_evpn_ecom` (RT, ET, mcast-flags, df-election).
/// - PMSI Tunnel (RFC 6514 / RFC 9574): BUM delivery method, AR role, prune
///   flags, or SR P2MP tree binding, via `format_pmsi_tunnel`.
/// - Standard communities (RFC 1997) and large communities (RFC 8092) reuse
///   the codec `Display`, matching the unicast detail view at
///   `write_bgp_entry_detail`.
/// - Route-reflection attributes (RFC 4456): Originator-ID and Cluster-List,
///   rendered together on one line as in the unicast detail view.
/// - Aggregation (RFC 4271): Atomic-Aggregate flag and Aggregator AS/IP.
/// - Accumulated IGP metric (RFC 7311).
fn write_evpn_path_attrs(
    buf: &mut String,
    attr: &BgpAttr,
    originated: bool,
    esi: Option<[u8; 10]>,
    gateway: Option<std::net::IpAddr>,
    transposed: bool,
) -> std::fmt::Result {
    const PAD: &str = "                    ";

    // SRv6 service SIDs (RFC 9252), printed first so they sit directly
    // under the next-hop line — they *are* the forwarding instruction for
    // an EVPN-over-SRv6 route, the way the label is for EVPN-over-MPLS.
    // L2 Service TLV first (End.DT2U on a Type-2, End.DT2M on a Type-3,
    // End.DX2/End.DX2V on a VPWS Type-1), then the L3 Service TLV
    // (End.DT46 on a Type-5, or the routing half of a symmetric-IRB
    // Type-2). "Local" when we originated the route — the SID is ours to
    // decap; "Remote" when a peer did.
    let kind = if originated {
        "Local SID"
    } else {
        "Remote SID"
    };
    // A SID its originator transposed (RFC 9252 §4) is shown whole, put
    // back together by the caller, and says so.
    let how = if transposed { ", transposed" } else { "" };
    for (sid, behavior) in attr.srv6_l2_sids().chain(attr.srv6_l3_sids()) {
        writeln!(
            buf,
            "{PAD}{kind}: {sid} ({}{how})",
            srv6_behavior_name(behavior)
        )?;
    }

    // The Ethernet Segment this route's MAC (Type-2) or prefix (Type-5) sits
    // behind. An NLRI field rather than a path attribute, but it belongs with
    // the forwarding story: it is what lets a remote PE alias traffic across
    // every PE attached to the same segment (RFC 7432 §8.4). Suppressed when
    // zero — that is the single-homed case, which is most routes. Callers
    // gate on the route type via `path_level_esi`, so a Type-1/4 (ESI in the
    // prefix column) never doubles it here.
    if let Some(esi) = esi.filter(|esi| esi != &[0u8; 10]) {
        writeln!(buf, "{PAD}ESI: {}", bgp_packet::esi_display(&esi))?;
    }
    // A Type-5's Gateway IP (RFC 9136 §3.1), the other overlay index: shown
    // as received. zebra-rs forwards on the BGP next hop either way and
    // originates neither field.
    if let Some(gateway) = gateway {
        writeln!(buf, "{PAD}Gateway IP: {gateway}")?;
    }

    let ecom = show_evpn_ecom(attr);
    if !ecom.is_empty() {
        writeln!(buf, "{PAD}Extended community: {ecom}")?;
    }
    // PMSI Tunnel (RFC 6514 / RFC 9574): the BUM delivery method for a Type-3
    // IMET route — ingress vs assisted replication, the AR role, prune flags,
    // or an SR P2MP tree binding.
    if let Some(pmsi) = &attr.pmsi_tunnel {
        writeln!(
            buf,
            "{PAD}PMSI: {}",
            // A transposed End.DT2M's Function rides in the field (RFC
            // 9252 §6.3): a label, as under MPLS.
            format_pmsi_tunnel(
                pmsi,
                transposed
                    || attr.evpn_field_is_mpls_label()
                    || !super::route::attr_has_encap_ec(attr)
            )
        )?;
    }
    if let Some(com) = &attr.com {
        let s = com.to_string();
        if !s.is_empty() {
            writeln!(buf, "{PAD}Community: {s}")?;
        }
    }
    if let Some(lcom) = &attr.lcom {
        let s = lcom.to_string();
        if !s.is_empty() {
            writeln!(buf, "{PAD}Large community: {s}")?;
        }
    }

    // Route reflection (RFC 4456): Originator-ID and Cluster-List. When both
    // are present they share one line (Originator first, then the cluster
    // path); a Cluster-List without an Originator still prints on its own.
    let cluster = attr.cluster_list.as_ref().map(|cl| {
        cl.list
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    });
    if let Some(originator_id) = &attr.originator_id {
        write!(buf, "{PAD}Originator: {}", originator_id.id)?;
        if let Some(cluster) = &cluster {
            write!(buf, ", Cluster list: {cluster}")?;
        }
        writeln!(buf)?;
    } else if let Some(cluster) = &cluster {
        writeln!(buf, "{PAD}Cluster list: {cluster}")?;
    }

    // Aggregation (RFC 4271 §5.1.6/§5.1.7).
    if attr.atomic_aggregate.is_some() {
        writeln!(buf, "{PAD}Atomic aggregate")?;
    }
    if let Some(agg) = &attr.aggregator {
        writeln!(buf, "{PAD}Aggregator: AS {} {}", agg.asn, agg.ip)?;
    }

    // Accumulated IGP metric (RFC 7311).
    if let Some(aigp) = &attr.aigp {
        writeln!(buf, "{PAD}AIGP metric: {}", aigp.aigp)?;
    }
    if let Some(otc) = &attr.otc {
        writeln!(buf, "{PAD}OTC-AS: {}", otc.asn)?;
    }
    if let Some(d_path) = &attr.d_path {
        writeln!(buf, "{PAD}D-PATH: {d_path}")?;
    }

    Ok(())
}

/// Map a `show bgp evpn route-type <keyword>` filter keyword to its EVPN
/// route-type number (the value `EvpnPrefix::route_type()` returns). An
/// unrecognised token yields `None`, which the caller treats as "no filter".
/// Keywords mirror the `route-type` enum in exec.yang.
fn evpn_route_type_filter(token: String) -> Option<u8> {
    match token.as_str() {
        "ethernet-ad" => Some(1),
        "macip" => Some(2),
        "multicast" => Some(3),
        "ethernet-segment" => Some(4),
        "prefix" => Some(5),
        "smet" => Some(6),
        "igmp-join-sync" => Some(7),
        "igmp-leave-sync" => Some(8),
        "per-region-imet" => Some(9),
        "s-pmsi" => Some(10),
        "leaf" => Some(11),
        _ => None,
    }
}

fn show_bgp_evpn(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    // Optional `route-type <keyword>` filter. Plain `show bgp evpn` carries
    // no argument (filter = None); `show bgp evpn route-type <kw>` passes the
    // keyword through, which we map to a route-type number to filter on.
    let filter = args.string().and_then(evpn_route_type_filter);

    if json {
        let mut routes: Vec<EvpnRouteJson> = Vec::new();
        for (rd, table) in bgp.local_rib.evpn.iter() {
            for (prefix, rib) in table.selected.iter() {
                if let Some(rt) = filter
                    && prefix.route_type() != rt
                {
                    continue;
                }
                routes.push(evpn_route_json(rd, prefix, rib));
            }
        }
        return Ok(serde_json::to_string_pretty(&routes)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }

    let mut buf = String::new();

    // Legend — describes the wire-format layout of each EVPN route type.
    writeln!(buf, "EVPN type-1 prefix: [1]:[ESI]:[EthTag]")?;
    writeln!(
        buf,
        "EVPN type-2 prefix: [2]:[EthTag]:[MAClen]:[MAC]:[IPlen]:[IP]"
    )?;
    writeln!(buf, "EVPN type-3 prefix: [3]:[EthTag]:[IPlen]:[OrigIP]")?;
    writeln!(buf, "EVPN type-4 prefix: [4]:[ESI]:[IPlen]:[OrigIP]")?;
    writeln!(buf, "EVPN type-5 prefix: [5]:[EthTag]:[IPlen]:[IP]")?;
    writeln!(
        buf,
        "EVPN type-6 prefix: [6]:[EthTag]:[SrcLen]:[Src]:[GrpLen]:[Grp]:[OrigLen]:[Orig]"
    )?;
    writeln!(
        buf,
        "EVPN type-7 prefix: [7]:[ESI]:[EthTag]:[SrcLen]:[Src]:[GrpLen]:[Grp]:[OrigLen]:[Orig]"
    )?;
    writeln!(
        buf,
        "EVPN type-8 prefix: [8]:[ESI]:[EthTag]:[SrcLen]:[Src]:[GrpLen]:[Grp]:[OrigLen]:[Orig]"
    )?;
    writeln!(buf, "EVPN type-9 prefix: [9]:[EthTag]:[RegionID]")?;
    writeln!(buf, "EVPN type-10 prefix: [10]:[EthTag]:[Src]:[Grp]:[Orig]")?;
    writeln!(buf, "EVPN type-11 prefix: [11]:[RouteKey]:[Orig]")?;
    writeln!(buf)?;

    // Column header.
    writeln!(
        buf,
        "   Network          Next Hop            Metric LocPrf Weight Path"
    )?;

    // Walk per-RD EVPN Loc-RIB tables in BTree (sorted) order.
    for (rd, table) in bgp.local_rib.evpn.iter() {
        // Print the RD header lazily so a route-type filter that excludes
        // every prefix under this RD doesn't leave a dangling header.
        let mut rd_header = false;

        for (prefix, rib) in table.selected.iter() {
            if let Some(rt) = filter
                && prefix.route_type() != rt
            {
                continue;
            }
            if !rd_header {
                writeln!(buf, "Route Distinguisher: {}", rd)?;
                rd_header = true;
            }
            let valid = "*";
            let best = path_marker(rib);
            // Line 1: status flags + prefix on its own line (the EVPN
            // prefix string is variable-length and rarely fits a fixed
            // column).
            writeln!(buf, " {valid}{best}  {prefix}")?;

            // Line 2: next hop, metric, local-pref, weight, AS-path, origin.
            // The 20-space indent aligns under the "Next Hop" column header.
            let nexthop = show_nexthop(&rib.attr);
            let med = show_med(&rib.attr);
            let local_pref = show_local_pref(&rib.attr);
            let weight = rib.weight;
            let mut aspath = show_aspath(&rib.attr);
            if !aspath.is_empty() {
                aspath.push(' ');
            }
            let origin = show_origin(&rib.attr);
            writeln!(
                buf,
                "                    {:20} {:>7} {:>6} {:>6} {}{}",
                nexthop, med, local_pref, weight, aspath, origin
            )?;

            // Line 3+: every carried path attribute, one labelled line each —
            // extended communities (ET, RT, mcast-flags, df-election),
            // standard communities (RFC 1997), large communities (RFC 8092),
            // route-reflection attrs (RFC 4456: Originator / Cluster list),
            // aggregation (RFC 4271), and AIGP (RFC 7311). Lines are emitted
            // only when the attribute is present.
            write_evpn_path_attrs(
                &mut buf,
                &evpn_attr_shown(prefix, rib),
                rib.is_originated(),
                path_level_esi(prefix, rib.esi),
                rib.evpn_gw_ip,
                evpn_transposed(rib),
            )?;

            // Line 4 (Type-9 only): RFC 9572 §5.3.1 inter-AS DF election among
            // the ASBRs advertising this region's Per-Region I-PMSI.
            if let EvpnPrefix::PerRegionImet { eth_tag, region_id } = prefix
                && let Some(df) = super::route::evpn_df_election_show(
                    &bgp.local_rib,
                    *region_id,
                    *eth_tag,
                    &rib.attr,
                    bgp.router_id,
                )
            {
                writeln!(buf, "                    {}", df)?;
            }
        }
    }

    Ok(buf)
}

/// Decode a MUP path's extended communities for display: two-octet AS
/// Route Targets render as `RT:<asn>:<u32>`; the MUP Extended Community
/// (draft-ietf-bess-mup-safi §5, type 0x0c) and anything else fall through to a raw
/// 8-octet hex dump (e.g. `0x0c0000010000003d`).
fn format_mup_ecom_value(v: &ExtCommunityValue) -> String {
    match (v.high_type, v.low_type) {
        (0x00, 0x02) => {
            let asn = u16::from_be_bytes([v.val[0], v.val[1]]);
            let val = u32::from_be_bytes([v.val[2], v.val[3], v.val[4], v.val[5]]);
            format!("rt:{asn}:{val}")
        }
        // BGP MUP Extended Community, sub-type 0x00 = Direct-Type Segment
        // Identifier (draft-mpmz-bess-mup-safi §3.2). The 6-octet value
        // reuses the RD/RT 2:4 layout, shown as `mup:<asn>:<val>`.
        (0x0c, 0x00) => {
            let asn = u16::from_be_bytes([v.val[0], v.val[1]]);
            let val = u32::from_be_bytes([v.val[2], v.val[3], v.val[4], v.val[5]]);
            format!("mup:{asn}:{val}")
        }
        _ => format!(
            "0x{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            v.high_type, v.low_type, v.val[0], v.val[1], v.val[2], v.val[3], v.val[4], v.val[5]
        ),
    }
}

fn show_mup_ecom(attr: &BgpAttr) -> String {
    let Some(ecom) = &attr.ecom else {
        return String::new();
    };
    ecom.0
        .iter()
        .map(format_mup_ecom_value)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Render a `MupPrefix` (plus its outer-map RD) as the bracketed
/// `[TYPE][rd][fields]` form used by `show bgp mup`, following the MUP NLRI
/// layout (draft-ietf-bess-mup-safi).
pub(crate) fn mup_prefix_display(
    rd: &RouteDistinguisher,
    prefix: &MupPrefix,
    st1: Option<&MupSt1Fields>,
) -> String {
    match prefix {
        MupPrefix::Dsd { address } => format!("[DSD][{rd}][{address}]"),
        MupPrefix::Isd { prefix } => format!("[ISD][{rd}][{prefix}]"),
        // An ST1's TEID/QFI/endpoint/source are off the route key (§3.2.1) and
        // ride on the path, so render them from `st1` (the selected `BgpRib`'s
        // `mup_st1`). A key-only render (no path) shows just the UE prefix.
        MupPrefix::T1st { prefix } => match st1 {
            Some(MupSt1Fields {
                teid,
                qfi,
                endpoint,
                source: Some(src),
            }) => {
                format!("[ST1][{rd}][ue={prefix}][teid={teid}][qfi={qfi}][ep={endpoint}:src={src}]")
            }
            Some(MupSt1Fields {
                teid,
                qfi,
                endpoint,
                source: None,
            }) => format!("[ST1][{rd}][ue={prefix}][teid={teid}][qfi={qfi}][ep={endpoint}]"),
            None => format!("[ST1][{rd}][ue={prefix}]"),
        },
        MupPrefix::T2st { endpoint, teid } => format!("[ST2][{rd}][ep={endpoint}][teid={teid}]"),
        MupPrefix::Unknown { route_type, .. } => format!("[UNKNOWN type {route_type}]"),
    }
}

/// `show bgp mup-c` — MUP controller (MUP-C) status: admin
/// state, the PFCP listener, and association / session counts. Rendered
/// from the read-only [`crate::mup_c::inst::MupCView`] the controller
/// feeds over `Message::MupC`.
fn show_bgp_mup_c(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let view = &bgp.mup_c_view;
        let v = MupCControllerJson {
            admin_state: if bgp.mup_c.is_some() {
                "enabled"
            } else {
                "disabled"
            }
            .to_string(),
            pfcp_listen: view.listen.map(|a| a.to_string()),
            associations: view.associations.len(),
            sessions: view.sessions.len(),
        };
        return Ok(
            serde_json::to_string_pretty(&v).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
        );
    }
    let view = &bgp.mup_c_view;
    let mut buf = String::new();
    writeln!(buf, "MUP controller (MUP-C)")?;
    writeln!(
        buf,
        "  Admin state : {}",
        if bgp.mup_c.is_some() {
            "enabled"
        } else {
            "disabled"
        }
    )?;
    match view.listen {
        Some(addr) => writeln!(buf, "  PFCP listen : {addr}")?,
        None => writeln!(buf, "  PFCP listen : down")?,
    }
    writeln!(buf, "  Associations: {}", view.associations.len())?;
    writeln!(buf, "  Sessions    : {}", view.sessions.len())?;
    Ok(buf)
}

/// `show bgp mup-c session` — the PFCP sessions the
/// controller has learned (one row each).
fn show_bgp_mup_c_session(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let out: Vec<MupCSessionJson> = bgp
            .mup_c_view
            .sessions
            .values()
            .map(|s| MupCSessionJson {
                seid: s.seid,
                cp_seid: s.cp_seid,
                peer: s.peer.to_string(),
                ue_address: s
                    .ue_ipv4
                    .map(|v| v.to_string())
                    .or_else(|| s.ue_ipv6.map(|v| v.to_string())),
                network_instance: s.network_instance.clone(),
                qfi: s.qfi,
                teid: format!("0x{:08x}", s.teid),
                endpoint: s.endpoint.map(|e| e.to_string()),
                core_teid: format!("0x{:08x}", s.core_teid),
                core_endpoint: s.core_endpoint.map(|e| e.to_string()),
            })
            .collect();
        return Ok(serde_json::to_string_pretty(&out)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }
    render_mup_c_sessions(&bgp.mup_c_view.sessions)
}

/// Render the MUP-C PFCP session table as text — one detail block per
/// session showing every captured PFCP field. A flat table could not hold
/// them all (CP-SEID, PFCP peer, and the whole core/N6 side), so this groups
/// the access (N3 → Type-1 ST) and core (N6 → Type-2 ST) sides, mirroring the
/// per-route detail layout of `show bgp mup`. Split out from
/// [`show_bgp_mup_c_session`] so it is unit-testable without a full `Bgp`.
fn render_mup_c_sessions(
    sessions: &std::collections::BTreeMap<u64, crate::mup_c::session::MupSession>,
) -> std::result::Result<String, std::fmt::Error> {
    let mut buf = String::new();
    writeln!(buf, "PFCP sessions ({})", sessions.len())?;
    let ep = |e: Option<IpAddr>| e.map(|e| e.to_string()).unwrap_or_else(|| "-".to_string());
    for s in sessions.values() {
        let ue = match (s.ue_ipv4, s.ue_ipv6) {
            (Some(v4), _) => v4.to_string(),
            (None, Some(v6)) => v6.to_string(),
            (None, None) => "-".to_string(),
        };
        writeln!(buf)?;
        writeln!(
            buf,
            " SEID {}  CP-SEID 0x{:016x}  peer {}",
            s.seid, s.cp_seid, s.peer
        )?;
        writeln!(buf, "     UE address        {ue}")?;
        writeln!(
            buf,
            "     Network-Instance  {}",
            s.network_instance.as_deref().unwrap_or("-")
        )?;
        writeln!(
            buf,
            "     QFI               {}",
            s.qfi
                .map(|q| q.to_string())
                .unwrap_or_else(|| "-".to_string())
        )?;
        writeln!(
            buf,
            "     Access (N3/ST1)   TEID 0x{:08x}  endpoint {}",
            s.teid,
            ep(s.endpoint)
        )?;
        writeln!(
            buf,
            "     Core   (N6/ST2)   TEID 0x{:08x}  endpoint {}",
            s.core_teid,
            ep(s.core_endpoint)
        )?;
    }
    Ok(buf)
}

/// `show bgp mup-c association` — the PFCP associations
/// (control-plane peers) the controller currently holds.
fn show_bgp_mup_c_association(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let out: Vec<MupCAssociationJson> = bgp
            .mup_c_view
            .associations
            .iter()
            .map(|(peer, info)| MupCAssociationJson {
                peer: peer.to_string(),
                node_id: info.node_id.clone(),
            })
            .collect();
        return Ok(serde_json::to_string_pretty(&out)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }
    let mut buf = String::new();
    writeln!(buf, "{:<36} Node-ID", "Peer")?;
    for (peer, info) in bgp.mup_c_view.associations.iter() {
        writeln!(buf, "{:<36} {}", peer.to_string(), info.node_id)?;
    }
    Ok(buf)
}

/// `show bgp mup` — the MUP (SAFI 85, draft-ietf-bess-mup-safi) view: the
/// config-driven `MUP VRFs:` block (per-VRF `mup` services)
/// followed by the Loc-RIB route table. The full `MUP controller:`
/// wrapper (zenoh source + ingested sessions) lands with the controller
/// phase.
fn show_bgp_mup(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        return Ok(mup_routes_json(&bgp.local_rib.mup));
    }
    let mut out = render_mup_vrfs(&bgp.vrfs, &bgp.rib_known_vrfs)?;
    if !out.is_empty() {
        out.push('\n');
    }
    // An interwork (SRGW) node — any VRF with `afi-safi mup segment
    // interwork` — resolves received ST2 routes against received DSD
    // (Direct segment) routes by their MUP Extended Community.
    let is_interwork = bgp
        .vrfs
        .values()
        .any(|c| c.mobile_uplane.segment == Some(super::vrf_config::MupSegmentMode::Interwork));
    out.push_str(&render_mup_table(&bgp.local_rib.mup, is_interwork)?);
    Ok(out)
}

/// `show bgp vrf <name> mup` — the per-VRF MUP view. The manager
/// redirects this into the VRF's task, which imports (RT-matched) and
/// best-paths its own slice of the global MUP RIB; renders just the route
/// table. Generic over [`BgpShowView`] so it runs against either the
/// per-VRF task or (in tests) any view.
fn show_bgp_vrf_mup<V: BgpShowView>(
    bgp: &V,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        return Ok(mup_routes_json(&bgp.local_rib().mup));
    }
    // Resolve ST2 -> Direct-segment over the VRF's *own* imported set: a
    // resolution line is emitted only when this VRF imported both a DSD
    // (with its End.DT46 SID + Direct-segment id) and an ST2 sharing that
    // id — so an interwork (SRGW) VRF shows the bind and a plain VRF, which
    // imports no DSDs, renders exactly as before.
    render_mup_table(&bgp.local_rib().mup, true)
}

/// Render the MUP Loc-RIB table body. Split out from `show_bgp_mup` so it
/// can be unit-tested against a hand-built table without standing up a
/// full `Bgp`.
/// The 6-octet Direct-segment id carried by a MUP Extended Community
/// (transitive type 0x0c, sub-type 0x00 = Direct-Type Segment Identifier),
/// if the attributes carry one.
fn mup_direct_segment_id(attr: &BgpAttr) -> Option<[u8; 6]> {
    attr.ecom
        .as_ref()?
        .0
        .iter()
        .find(|v| v.high_type == 0x0c && v.low_type == 0x00)
        .map(|v| v.val)
}

/// Render a 6-octet Direct-segment id as the MUP Extended Community
/// `mup:<asn>:<val>` (the RD/RT 2:4 layout with the `mup:` prefix).
fn fmt_direct_segment_id(val: &[u8; 6]) -> String {
    let asn = u16::from_be_bytes([val[0], val[1]]);
    let v = u32::from_be_bytes([val[2], val[3], val[4], val[5]]);
    format!("mup:{asn}:{v}")
}

fn render_mup_table(
    tables: &std::collections::BTreeMap<RouteDistinguisher, super::route::LocalRibMupTable>,
    resolve_segments: bool,
) -> std::result::Result<String, std::fmt::Error> {
    // On an interwork (SRGW) node, index the selected DSD routes by their
    // Direct-segment id (the MUP Extended Community) so each received ST2
    // can be resolved to the End.DT46 Direct segment its uplink GTP tunnel
    // forwards into (draft-mpmz-bess-mup-safi §3.3.12). The forwarding FIB
    // (H.M.GTP4.D GTP decap) is VPP/eBPF — this is the control-plane bind.
    // All service SIDs are kept (a DSD may split End.DT4 + End.DT6 instead
    // of one End.DT46); the per-ST2 resolution picks by endpoint family.
    let dsd_index: std::collections::BTreeMap<
        [u8; 6],
        (
            RouteDistinguisher,
            MupPrefix,
            Vec<(std::net::Ipv6Addr, u16)>,
        ),
    > = if resolve_segments {
        tables
            .iter()
            .flat_map(|(rd, table)| {
                table
                    .selected
                    .iter()
                    .map(move |(prefix, rib)| (rd, prefix, rib))
            })
            .filter_map(|(rd, prefix, rib)| {
                if !matches!(prefix, MupPrefix::Dsd { .. }) {
                    return None;
                }
                let seg = mup_direct_segment_id(&rib.attr)?;
                let sids: Vec<_> = rib.attr.srv6_l3_sids().collect();
                if sids.is_empty() {
                    return None;
                }
                Some((seg, (*rd, prefix.clone(), sids)))
            })
            .collect()
    } else {
        std::collections::BTreeMap::new()
    };

    // On an interwork node, a selected ST1 route whose UE prefix is covered
    // by an ISD (Interwork Segment Discovery) route's advertised prefix is
    // "resolved" by that ISD: UE-bound traffic in the VRF is encapsulated
    // toward the ISD's End.DT46 segment. Index the ISD routes (with an SRv6
    // L3 Service SID) so each ST1 can pick the most-specific covering ISD
    // (longest-prefix match). Like the DSD index, this resolves against
    // *received* (remote) ISDs — the interwork node imports the ISD from the
    // access-side PE and steers the UE prefix through the underlay toward it.
    let isd_index: Vec<(
        RouteDistinguisher,
        MupPrefix,
        IpNet,
        Vec<(std::net::Ipv6Addr, u16)>,
    )> = if resolve_segments {
        tables
            .iter()
            .flat_map(|(rd, table)| {
                table
                    .selected
                    .iter()
                    .map(move |(prefix, rib)| (rd, prefix, rib))
            })
            .filter_map(|(rd, prefix, rib)| {
                let MupPrefix::Isd { prefix: isd_prefix } = prefix else {
                    return None;
                };
                let sids: Vec<_> = rib.attr.srv6_l3_sids().collect();
                if sids.is_empty() {
                    return None;
                }
                Some((*rd, prefix.clone(), *isd_prefix, sids))
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut buf = String::new();
    writeln!(
        buf,
        "   Network (MUP NLRI)                                   Next Hop"
    )?;

    // Walk per-RD tables (BTree order), each in `MupPrefix` Ord order:
    // DSD, ISD, ST1, ST2.
    for (rd, table) in tables.iter() {
        for (prefix, rib) in table.selected.iter() {
            let best = path_marker(rib);
            writeln!(
                buf,
                " *{best} {}",
                mup_prefix_display(rd, prefix, rib.mup_st1.as_ref())
            )?;

            let nexthop = show_nexthop(&rib.attr);
            writeln!(buf, "       next-hop {nexthop}  weight {}", rib.weight)?;

            // SRv6 L3 Service SIDs (the segment a DSD/ISD route advertises,
            // or an explicitly-pushed ST-route SID) — one line per SID, so a
            // split End.DT4 + End.DT6 pair shows both. "Local" when we
            // originated it.
            let kind = if rib.is_originated() {
                "Local SID"
            } else {
                "Remote SID"
            };
            for (sid, behavior) in rib.attr.srv6_l3_sids() {
                writeln!(
                    buf,
                    "       {kind} {sid} ({})",
                    srv6_behavior_name(behavior)
                )?;
            }

            let ecom = show_mup_ecom(&rib.attr);
            if !ecom.is_empty() {
                writeln!(buf, "       {ecom}")?;
            }

            // ST2 -> Direct-segment resolution on an interwork (SRGW) node:
            // the received ST2's Direct-segment id (MUP Extended Community) is
            // matched against a received DSD to find the End.DT46 segment the
            // uplink (endpoint, TEID) tunnel forwards into. The SID is picked
            // by the ST2 endpoint's family (the installed FIB destination).
            if resolve_segments
                && let MupPrefix::T2st { endpoint, .. } = prefix
                && let Some(seg) = mup_direct_segment_id(&rib.attr)
                && let Some((dsd_rd, dsd, sids)) = dsd_index.get(&seg)
                && let Some((sid, behavior)) = srv6_l3_sid_for_dest(sids, endpoint.is_ipv4())
            {
                writeln!(
                    buf,
                    "       resolved {} -> {} {} (via {})",
                    fmt_direct_segment_id(&seg),
                    srv6_behavior_name(behavior),
                    sid,
                    mup_prefix_display(dsd_rd, dsd, None)
                )?;
            }

            // ST1 -> ISD resolution: a selected ST1 whose GTP endpoint (gNB)
            // address falls within an ISD's advertised prefix (the gNB N3
            // network) has its UE prefix encapsulated toward that ISD's
            // End.DT46 segment (longest-match when several ISDs cover the
            // endpoint). The lookup *key* is the ST1 endpoint (draft §3.3.9),
            // but the forwarding destination is the UE prefix (the Prefix
            // field, §3.1.3) — downlink traffic to the UE is steered toward
            // the gNB's segment. Matching by the endpoint also handles the
            // mixed-AFI case (an IPv6 UE route may carry an IPv4 gNB endpoint).
            // The SID is picked by the UE prefix's family (the installed FIB
            // destination); an ISD whose SIDs cannot service that family
            // (e.g. End.DT4-only for an IPv6 UE) is skipped, letting a
            // less-specific covering ISD with a compatible SID win.
            if resolve_segments
                && let MupPrefix::T1st { prefix: ue } = prefix
                && let Some(st1) = &rib.mup_st1
                && let Some((isd_rd, isd, sid, behavior)) = isd_index
                    .iter()
                    .filter(|(_, _, isd_prefix, _)| isd_prefix.contains(&st1.endpoint))
                    .filter_map(|(isd_rd, isd, isd_prefix, sids)| {
                        srv6_l3_sid_for_dest(sids, matches!(ue, IpNet::V4(_)))
                            .map(|(sid, behavior)| (isd_rd, isd, isd_prefix, sid, behavior))
                    })
                    .max_by_key(|(_, _, isd_prefix, _, _)| isd_prefix.prefix_len())
                    .map(|(isd_rd, isd, _, sid, behavior)| (isd_rd, isd, sid, behavior))
            {
                writeln!(
                    buf,
                    "       resolved {} (endpoint {}) -> {} {} (via {})",
                    ue,
                    st1.endpoint,
                    srv6_behavior_name(behavior),
                    sid,
                    mup_prefix_display(isd_rd, isd, None)
                )?;
            }
        }
    }

    Ok(buf)
}

/// Render the configured per-VRF MUP services (the `mup`
/// blocks) as the `MUP VRFs:` section of `show bgp mup`.
/// Config-driven only; returns an empty string when no VRF carries a
/// `mup` config. The full `MUP controller:` wrapper lands with
/// the controller phase.
fn render_mup_vrfs(
    vrfs: &std::collections::BTreeMap<String, super::vrf_config::BgpVrfConfig>,
    rib_known_vrfs: &std::collections::BTreeMap<String, super::inst::RibKnownVrf>,
) -> std::result::Result<String, std::fmt::Error> {
    use super::vrf_config::{MupDataplane, MupSrv6Direction};
    let mut buf = String::new();
    let mut any = false;
    for (name, cfg) in vrfs {
        let mup = &cfg.mobile_uplane;
        // The export RTs live on the top-level `vrf <name> mup
        // route-target export`, surfaced to BGP via `rib_known_vrfs`.
        let rts = rib_known_vrfs
            .get(name)
            .map(|k| k.mup_export_rts.len())
            .unwrap_or(0);
        if mup.routes.is_empty() && rts == 0 {
            continue;
        }
        if !any {
            writeln!(buf, "MUP VRFs:")?;
            any = true;
        }
        let rd = cfg
            .rd
            .as_ref()
            .map(|r| r.to_string())
            .unwrap_or_else(|| "-".into());
        let dp = match mup.dataplane {
            MupDataplane::EndDt46 => "end-dt46",
            MupDataplane::Gtp => "gtp",
        };
        // One `{dir}/{st} ni={ni}` chunk per bound direction, st1 before
        // st2 — a dual-direction VRF (single-N6 UPF, issue #1947) renders
        // both on its line; a single-direction VRF keeps the classic form.
        let mut svc = String::new();
        for direction in [
            MupSrv6Direction::Encapsulation,
            MupSrv6Direction::Decapsulation,
        ] {
            let Some(binding) = mup.routes.get(&direction) else {
                continue;
            };
            let (dir, st) = match direction {
                MupSrv6Direction::Decapsulation => ("decap", "ST2"),
                MupSrv6Direction::Encapsulation => ("encap", "ST1"),
            };
            let ni = binding.network_instance.as_deref().unwrap_or("-");
            write!(svc, " {dir}/{st} ni={ni}")?;
        }
        writeln!(
            buf,
            "  {name}: rd={rd}{svc} dataplane={dp} route-targets={rts}"
        )?;
    }
    Ok(buf)
}

/// Render the Flow Specification traffic-filtering actions carried in a
/// path's extended communities into a compact, comma-joined string.
/// Non-action extended communities are ignored; `-` is returned when
/// the path carries no flow-spec action.
fn show_flowspec_actions(attr: &BgpAttr) -> String {
    let Some(ecom) = &attr.ecom else {
        return String::from("-");
    };
    let mut parts = Vec::new();
    for v in ecom.0.iter() {
        let Some(action) = v.as_flowspec_action() else {
            continue;
        };
        parts.push(match action {
            FlowspecAction::TrafficRateBytes { rate, .. } => {
                if rate == 0.0 {
                    "discard".to_string()
                } else {
                    format!("rate-bytes:{rate}")
                }
            }
            FlowspecAction::TrafficRatePackets { rate, .. } => format!("rate-pkts:{rate}"),
            FlowspecAction::TrafficAction { terminal, sample } => {
                format!("traffic-action(terminal={terminal},sample={sample})")
            }
            FlowspecAction::RedirectAs2 { asn, value } => format!("redirect:{asn}:{value}"),
            FlowspecAction::RedirectIpv4 { addr, value } => format!("redirect:{addr}:{value}"),
            FlowspecAction::RedirectAs4 { asn, value } => format!("redirect:{asn}:{value}"),
            FlowspecAction::TrafficMarking { dscp } => format!("mark-dscp:{dscp}"),
        });
    }
    if parts.is_empty() {
        String::from("-")
    } else {
        parts.join(",")
    }
}

/// `show bgp flowspec [ipv6]` — list the Flow Specification Loc-RIB for
/// the given AFI: the selected path of each rule, in RFC 8955 §5.1
/// order, with its decoded traffic-filtering actions, the neighbor it
/// came from, and its RFC 9117 validity (`*` when valid).
fn show_bgp_flowspec(
    bgp: &Bgp,
    afi: Afi,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let table = if afi == Afi::Ip6 {
        &bgp.local_rib.flowspec_v6
    } else {
        &bgp.local_rib.flowspec_v4
    };

    if json {
        let fam = if afi == Afi::Ip6 { "ipv6" } else { "ipv4" };
        let mut rules: Vec<FlowspecRouteJson> = Vec::new();
        for (nlri, rib) in table.selected.iter() {
            let source = bgp.peers.get_by_idx(rib.ident);
            let validation_enabled = source.map(|p| p.config.flowspec_validation).unwrap_or(true);
            let validation = super::flowspec::flowspec_validate_with_mode(
                &bgp.shard,
                nlri,
                rib,
                validation_enabled,
            );
            let from = source
                .map(|p| p.address.to_string())
                .unwrap_or_else(|| rib.router_id.to_string());
            rules.push(FlowspecRouteJson {
                family: fam.to_string(),
                match_: nlri.to_string(),
                action: show_flowspec_actions(&rib.attr),
                from,
                valid: validation.is_valid(),
                validity: validation.to_string(),
            });
        }
        return Ok(serde_json::to_string_pretty(&rules)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }

    let family = if afi == Afi::Ip6 { "IPv6" } else { "IPv4" };
    let mut buf = String::new();
    writeln!(buf, "{family} Flow Specification (Loc-RIB):")?;
    if table.selected.is_empty() {
        writeln!(buf, "  (no flow specifications)")?;
        return Ok(buf);
    }

    // BTreeMap iteration yields the flow specs in RFC 8955 §5.1
    // precedence order (most-specific first) — the order rules are
    // applied in the dataplane.
    for (nlri, rib) in table.selected.iter() {
        // RFC 9117 validity, computed live against the current unicast
        // Loc-RIB and honouring the source neighbor's validation toggle.
        // `*` marks a valid flow spec.
        let source = bgp.peers.get_by_idx(rib.ident);
        let validation_enabled = source.map(|p| p.config.flowspec_validation).unwrap_or(true);
        let validation =
            super::flowspec::flowspec_validate_with_mode(&bgp.shard, nlri, rib, validation_enabled);
        let mark = if validation.is_valid() { "*" } else { " " };
        let from = source
            .map(|p| p.address.to_string())
            .unwrap_or_else(|| rib.router_id.to_string());
        writeln!(buf, " {mark} match:  {nlri}")?;
        writeln!(
            buf,
            "   action: {}   from {}   [{}]",
            show_flowspec_actions(&rib.attr),
            from,
            validation
        )?;
    }
    Ok(buf)
}

fn show_bgp_flowspec_v4(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    show_bgp_flowspec(bgp, Afi::Ip, json)
}

fn show_bgp_flowspec_v6(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    show_bgp_flowspec(bgp, Afi::Ip6, json)
}

/// `show bgp ipv4|ipv6 sr-policy` — the headend SR Policy database
/// (SAFI 73). One block per `<color, endpoint>`; each candidate path
/// shows its origin/discriminator/preference, an `*` on the RFC 9256 §2.9
/// active path, its binding SID, and its segment list(s).
fn show_bgp_sr_policy(
    bgp: &Bgp,
    afi: Afi,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let want_v6 = afi == Afi::Ip6;

    if json {
        let mut out: Vec<SrPolicyJson> = Vec::new();
        for (key, policy) in bgp.local_rib.sr_policy.policies.iter() {
            if key.endpoint.is_ipv6() != want_v6 {
                continue;
            }
            let candidate_paths = policy
                .candidates
                .iter()
                .map(|(cpkey, cp)| SrPolicyCandidateJson {
                    protocol_origin: show_sr_protocol_origin(cpkey.protocol_origin),
                    discriminator: cpkey.discriminator,
                    preference: cp.preference,
                    priority: cp.priority,
                    valid: cp.valid,
                    binding_sid_unavailable: policy.bsid_excluded.contains(cpkey),
                    active: policy.active.as_ref() == Some(cpkey),
                    name: cp.cp_name.clone(),
                    binding_sid: show_sr_binding_sid(cp),
                    segment_lists: cp
                        .segment_lists
                        .iter()
                        .map(|sl| SrPolicySegmentListJson {
                            weight: sl.weight,
                            segments: sl.segments.iter().map(show_sr_segment).collect(),
                        })
                        .collect(),
                })
                .collect();
            let srlb = bgp.local_rib.sr_policy.bsid_srlb;
            out.push(SrPolicyJson {
                color: key.color,
                endpoint: key.endpoint.to_string(),
                binding_sid_label: policy.bsid.map(|(label, state)| {
                    let (state, reason) = show_sr_bsid_state(state, srlb);
                    SrPolicyBsidJson {
                        label,
                        state,
                        reason,
                    }
                }),
                candidate_paths,
            });
        }
        return Ok(serde_json::to_string_pretty(&out)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }

    let family = if afi == Afi::Ip6 { "IPv6" } else { "IPv4" };
    let mut buf = String::new();
    writeln!(buf, "{family} SR Policy (SAFI 73):")?;
    let mode = match bgp.local_rib.sr_policy.steer_mode {
        super::sr_policy::SteerMode::BindingSid => "binding-sid",
        super::sr_policy::SteerMode::SegmentList => "segment-list",
    };
    writeln!(buf, " Steering mode: {mode}")?;

    let mut shown = 0usize;
    for (key, policy) in bgp.local_rib.sr_policy.policies.iter() {
        if key.endpoint.is_ipv6() != want_v6 {
            continue;
        }
        shown += 1;
        writeln!(
            buf,
            " SR Policy color {} endpoint {}",
            key.color, key.endpoint
        )?;
        if let Some((label, state)) = policy.bsid {
            let (state, reason) = show_sr_bsid_state(state, bgp.local_rib.sr_policy.bsid_srlb);
            match reason {
                Some(reason) => writeln!(buf, "  Binding-SID label {label}: {state} ({reason})")?,
                None => writeln!(buf, "  Binding-SID label {label}: {state}")?,
            }
        }
        for (cpkey, cp) in policy.candidates.iter() {
            let mark = if policy.active.as_ref() == Some(cpkey) {
                "*"
            } else {
                " "
            };
            let validity = if !cp.valid {
                "invalid"
            } else if policy.bsid_excluded.contains(cpkey) {
                "invalid: Binding-SID unavailable"
            } else {
                "valid"
            };
            writeln!(
                buf,
                "  {mark} candidate-path origin {} disc {} pref {} prio {} [{validity}]",
                show_sr_protocol_origin(cpkey.protocol_origin),
                cpkey.discriminator,
                cp.preference,
                cp.priority,
            )?;
            if let Some(name) = &cp.cp_name {
                writeln!(buf, "      name: {name}")?;
            }
            if let Some(bsid) = show_sr_binding_sid(cp) {
                writeln!(buf, "      binding-sid: {bsid}")?;
            }
            for sl in &cp.segment_lists {
                match sl.weight {
                    Some(w) => writeln!(buf, "      segment-list weight {w}:")?,
                    None => writeln!(buf, "      segment-list:")?,
                }
                for seg in &sl.segments {
                    writeln!(buf, "        {}", show_sr_segment(seg))?;
                }
            }
        }
    }
    if shown == 0 {
        writeln!(buf, "  (no SR policies)")?;
    }
    Ok(buf)
}

/// A policy's SR-MPLS Binding-SID state for `show`: `held`, `waiting`,
/// or `unavailable`, with why.
fn show_sr_bsid_state(
    state: super::sr_policy::BsidState,
    srlb: Option<(u32, u32)>,
) -> (&'static str, Option<String>) {
    use super::sr_policy::{BsidState, BsidUnavailable};
    match state {
        BsidState::Granted => ("held", None),
        BsidState::Pending => (
            "waiting",
            Some("for a dynamic Adjacency-SID to move off it".to_string()),
        ),
        BsidState::Unavailable(why) => (
            "unavailable",
            Some(match (why, srlb) {
                (BsidUnavailable::NoSrlb, _) => "no SRLB".to_string(),
                (BsidUnavailable::OutsideSrlb, Some((first, last))) => {
                    format!("outside the SRLB {first}-{last}")
                }
                (BsidUnavailable::OutsideSrlb, None) => "outside the SRLB".to_string(),
                (BsidUnavailable::InUse, _) => "another configured SID holds it".to_string(),
                (BsidUnavailable::OtherPolicy, _) => "another SR Policy's Binding-SID".to_string(),
            }),
        ),
    }
}

fn show_sr_protocol_origin(proto: u8) -> String {
    // RFC 9256 §2.3 Table 1 recommended values.
    match proto {
        10 => "PCEP(10)".to_string(),
        20 => "BGP(20)".to_string(),
        30 => "Config(30)".to_string(),
        other => format!("origin({other})"),
    }
}

fn show_sr_binding_sid(cp: &super::sr_policy::CandidatePath) -> Option<String> {
    if let Some(s) = &cp.srv6_binding_sid {
        return Some(format!("SRv6 {}", s.sid));
    }
    match cp.binding_sid.as_ref().map(|b| &b.value) {
        Some(BindingSidValue::MplsLabel(l)) => Some(format!("MPLS {l}")),
        Some(BindingSidValue::Srv6(s)) => Some(format!("SRv6 {s}")),
        Some(BindingSidValue::None) | None => None,
    }
}

fn show_sr_segment(seg: &Segment) -> String {
    match seg {
        Segment::TypeA { label, .. } => format!("MPLS label {label}"),
        Segment::TypeB { sid, structure, .. } => match structure {
            Some(st) => format!("SRv6 {sid} (behavior {})", st.endpoint_behavior),
            None => format!("SRv6 {sid}"),
        },
        Segment::Unknown { code, value } => {
            format!("segment type {code} ({} bytes)", value.len())
        }
    }
}

fn show_bgp_sr_policy_v4(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    show_bgp_sr_policy(bgp, Afi::Ip, json)
}

fn show_bgp_sr_policy_v6(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    show_bgp_sr_policy(bgp, Afi::Ip6, json)
}

/// `show bgp link-state` — the BGP-LS Loc-RIB (RFC 9552, AFI 16388 /
/// SAFI 71). One line per selected Node/Link/Prefix object with the
/// advertising neighbor. BGP-LS is a single exact-match family (the v4/v6
/// distinction is inside the NLRI), so there is no per-AFI split. The
/// BTreeMap yields objects grouped by NLRI type then descriptors.
fn show_bgp_link_state(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let mut out: Vec<BgpLsJson> = Vec::new();
        for (nlri, rib) in bgp.local_rib.bgp_ls.selected.iter() {
            let neighbor = bgp
                .peers
                .get_by_idx(rib.ident)
                .map(|p| p.address.to_string())
                .unwrap_or_else(|| rib.router_id.to_string());
            out.push(BgpLsJson {
                nlri_type: nlri.nlri_type(),
                nlri: nlri.to_string(),
                neighbor,
                best: rib.best_path,
            });
        }
        return Ok(serde_json::to_string_pretty(&out)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }

    let mut buf = String::new();
    writeln!(buf, "BGP Link-State (Loc-RIB):")?;

    let table = &bgp.local_rib.bgp_ls;
    if table.selected.is_empty() {
        writeln!(buf, "  (no link-state objects)")?;
        return Ok(buf);
    }

    for (nlri, rib) in table.selected.iter() {
        let from = bgp
            .peers
            .get_by_idx(rib.ident)
            .map(|p| p.address.to_string())
            .unwrap_or_else(|| rib.router_id.to_string());
        writeln!(buf, " {nlri}   from {from}")?;
        if let Some(attr) = &rib.attr.bgp_ls {
            let summary = show_bgp_ls_attr(attr);
            if !summary.is_empty() {
                writeln!(buf, "     attr: {summary}")?;
            }
        }
        let path = show_bgp_ls_path_attr(&rib.attr);
        if !path.is_empty() {
            writeln!(buf, "     path: {path}")?;
        }
    }
    Ok(buf)
}

/// The BGP path attributes a Link-State object carries, as distinct
/// from the BGP-LS Attribute TLVs above.
///
/// Worth showing separately: the TLVs describe the *link*, these
/// describe the *advertisement*, and an operator debugging a feed —
/// why an object was preferred, what an outbound policy did to it, why
/// a strict peer rejected it — is asking about these. They were
/// invisible here until the egress path made them something this
/// router chooses rather than merely stores.
fn show_bgp_ls_path_attr(attr: &BgpAttr) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(v) = &attr.origin {
        parts.push(format!("origin {v}"));
    }
    if let Some(v) = &attr.aspath {
        let path = v.to_string();
        // An originated object's AS_PATH is empty toward an internal
        // peer; saying so beats an empty field.
        parts.push(if path.is_empty() {
            "as-path empty".to_string()
        } else {
            format!("as-path {path}")
        });
    }
    if let Some(v) = &attr.med {
        parts.push(format!("med {}", v.med));
    }
    if let Some(v) = &attr.local_pref {
        parts.push(format!("local-pref {}", v.local_pref));
    }
    if let Some(v) = &attr.com {
        parts.push(format!("community {v}"));
    }
    // The MP_REACH next hop of a received object (RFC 9552 §5.5). A
    // locally originated row has none until an outbound policy sets
    // one, so this line is the receiving side of `set next-hop`.
    match &attr.nexthop {
        Some(BgpNexthop::Ipv4(addr)) => parts.push(format!("next-hop {addr}")),
        Some(BgpNexthop::Ipv6(addr)) => parts.push(format!("next-hop {addr}")),
        _ => {}
    }
    parts.join(", ")
}

/// Compact one-line summary of the high-value BGP-LS Attribute TLVs (RFC
/// 9552 §5.3, RFC 8571) the IS-IS producer emits: IGP metric (1095,
/// 3-octet), prefix metric (1155, 4-octet), admin-group (1088, 4-octet
/// hex), TE default metric (1092, 4-octet), and the measured delay set
/// (1114/1115/1117) with its Anomalous flag. Unknown/other TLVs are
/// summarized by count so the line stays readable.
///
/// Lengths are checked before slicing: these values arrive from a peer,
/// and a short TLV must render as "+1 more", not panic.
fn show_bgp_ls_attr(attr: &BgpLsAttr) -> String {
    fn be(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64)
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(v) = attr.get(BGPLS_ATTR_IGP_METRIC) {
        parts.push(format!("igp-metric {}", be(v)));
    }
    if let Some(v) = attr.get(BGPLS_ATTR_PREFIX_METRIC) {
        parts.push(format!("prefix-metric {}", be(v)));
    }
    if let Some(v) = attr.get(BGPLS_ATTR_TE_DEFAULT_METRIC) {
        parts.push(format!("te-metric {}", be(v)));
    }
    if let Some(v) = attr.get(BGPLS_ATTR_ADMIN_GROUP) {
        parts.push(format!("admin-group 0x{:08x}", be(v) as u32));
    }
    // RFC 8571: A bit in the top bit of octet 0, value in the low 24.
    let anomalous = |v: &[u8]| if v[0] & 0x80 != 0 { " [A]" } else { "" };
    if let Some(v) = attr.get(BGPLS_ATTR_UNI_LINK_DELAY)
        && v.len() == 4
    {
        parts.push(format!("delay {}us{}", be(&v[1..4]), anomalous(v)));
    }
    if let Some(v) = attr.get(BGPLS_ATTR_MIN_MAX_LINK_DELAY)
        && v.len() == 8
    {
        parts.push(format!(
            "min/max-delay {}/{}us{}",
            be(&v[1..4]),
            be(&v[5..8]),
            anomalous(v)
        ));
    }
    if let Some(v) = attr.get(BGPLS_ATTR_LINK_LOSS)
        && v.len() == 4
    {
        // RFC 8571 §2.4 units are 0.000003 % per LSB.
        let pct = be(&v[1..4]) as f64 * 0.000003;
        parts.push(format!("loss {pct:.6}%{}", anomalous(v)));
    }
    let known = parts.len();
    let extra = attr.tlvs.len().saturating_sub(known);
    if extra > 0 {
        parts.push(format!("+{extra} more"));
    }
    parts.join(", ")
}

#[cfg(test)]
mod bgp_ls_show_tests {
    use super::*;

    #[test]
    fn summary_renders_measured_delay_with_the_anomalous_flag() {
        let mut attr = BgpLsAttr::new();
        attr.push(BGPLS_ATTR_IGP_METRIC, vec![0, 0, 10]);
        attr.push(BGPLS_ATTR_UNI_LINK_DELAY, vec![0x80, 0x00, 0x03, 0xe8]);
        attr.push(
            BGPLS_ATTR_MIN_MAX_LINK_DELAY,
            vec![0x00, 0x00, 0x03, 0x84, 0x00, 0x00, 0x04, 0xb0],
        );
        let line = show_bgp_ls_attr(&attr);
        assert!(line.contains("delay 1000us [A]"), "{line}");
        assert!(line.contains("min/max-delay 900/1200us"), "{line}");
        assert!(!line.contains("more"), "all TLVs accounted for: {line}");
    }

    /// These bytes come off the wire. A peer sending a truncated delay
    /// TLV must fall through to the "+N more" count, not panic on the
    /// slice.
    #[test]
    fn summary_survives_a_short_delay_tlv() {
        let mut attr = BgpLsAttr::new();
        attr.push(BGPLS_ATTR_UNI_LINK_DELAY, vec![0x80, 0x00]);
        attr.push(BGPLS_ATTR_MIN_MAX_LINK_DELAY, vec![]);
        let line = show_bgp_ls_attr(&attr);
        assert_eq!(line, "+2 more", "{line}");
    }
}

#[cfg(test)]
mod flowspec_show_tests {
    use super::*;

    #[test]
    fn actions_render_discard_and_marking() {
        let attr = BgpAttr {
            ecom: Some(ExtCommunity::from([
                FlowspecAction::TrafficRateBytes { asn: 0, rate: 0.0 }.into(),
                FlowspecAction::TrafficMarking { dscp: 46 }.into(),
            ])),
            ..Default::default()
        };
        assert_eq!(show_flowspec_actions(&attr), "discard,mark-dscp:46");
    }

    #[test]
    fn actions_empty_renders_dash() {
        let attr = BgpAttr::default();
        assert_eq!(show_flowspec_actions(&attr), "-");
    }

    #[test]
    fn actions_ignore_non_flowspec_ecom() {
        // A Route-Target (0x00/0x02) is not a flow-spec action and must
        // not appear in the rendered action list.
        let attr = BgpAttr {
            ecom: Some(ExtCommunity::from([ExtCommunityValue {
                high_type: 0x00,
                low_type: 0x02,
                val: [0, 100, 0, 0, 0, 200],
            }])),
            ..Default::default()
        };
        assert_eq!(show_flowspec_actions(&attr), "-");
    }
}

#[cfg(test)]
mod evpn_show_tests {
    use super::*;

    #[test]
    fn ecom_route_target_two_octet_as() {
        let v = ExtCommunityValue {
            high_type: 0x00,
            low_type: 0x02,
            val: [0xff, 0xfd, 0x00, 0x00, 0x02, 0x26], // ASN=65533, val=550
        };
        assert_eq!(format_evpn_ecom_value(&v), "RT:65533:550");
    }

    #[test]
    fn ecom_encapsulation_vxlan() {
        let v = ExtCommunityValue {
            high_type: 0x03,
            low_type: 0x0c,
            val: [0, 0, 0, 0, 0, 8], // tunnel type 8 = VXLAN
        };
        assert_eq!(format_evpn_ecom_value(&v), "ET:8");
    }

    /// RFC 8317 §6.1: the E-Tree community renders through the codec, as
    /// a leaf flag on a Type-2 and a leaf label on an ESI-0 A-D.
    #[test]
    fn ecom_etree() {
        assert_eq!(
            format_evpn_ecom_value(&ExtCommunityValue::etree_leaf()),
            "etree:leaf"
        );
        assert_eq!(
            format_evpn_ecom_value(&ExtCommunityValue::etree_leaf_label(1000)),
            "etree:leaf-label:1000"
        );
    }

    /// The SRv6 leaf-label route's E-Tree EC has no field, so the EC alone
    /// would read `etree:-`; the route names its leaf argument from the
    /// End.DT2M SID instead. A Type-2 with the same EC (invalid, a root)
    /// still reads `etree:-`.
    #[test]
    fn ecom_srv6_leaf_route_names_its_argument() {
        let mut attr = BgpAttr {
            ecom: Some(ExtCommunity::from([ExtCommunityValue::etree_leaf_label(0)])),
            ..Default::default()
        };
        assert_eq!(show_evpn_ecom(&attr), "etree:-");
        attr.prefix_sid = Some(super::super::inst::srv6_l2_service_prefix_sid(
            super::super::route::sid_place_arg(std::net::Ipv6Addr::UNSPECIFIED, 64, 16, 1).unwrap(),
            Some(crate::rib::SidStructure {
                lb_bits: 32,
                ln_bits: 16,
                fun_bits: 16,
                arg_bits: 16,
            }),
            bgp_packet::SRV6_BEHAVIOR_END_DT2M,
        ));
        assert_eq!(show_evpn_ecom(&attr), "etree:leaf-arg:1");
    }

    #[test]
    fn ecom_unknown_falls_back_to_hex() {
        let v = ExtCommunityValue {
            high_type: 0x40,
            low_type: 0x02,
            val: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        };
        assert_eq!(format_evpn_ecom_value(&v), "0x4002deadbeef0001");
    }

    /// A path carrying all three community flavours must emit one labelled,
    /// 20-space-indented line each (extended, standard RFC 1997, large
    /// RFC 8092) in that order — the EVPN table renderers used to drop the
    /// standard and large communities entirely.
    #[test]
    fn write_communities_renders_all_three_labelled() {
        let mut lcom = LargeCommunity::new();
        lcom.insert(LargeCommunityValue {
            global: 65001,
            local1: 100,
            local2: 200,
        });
        let attr = BgpAttr {
            ecom: Some(ExtCommunity::from([ExtCommunityValue {
                high_type: 0x00,
                low_type: 0x02,
                val: [0xfd, 0xe9, 0x00, 0x00, 0x00, 0x0a], // RT:65001:10
            }])),
            com: Some("65001:100 no-export".parse().unwrap()),
            lcom: Some(lcom),
            ..Default::default()
        };

        let mut buf = String::new();
        write_evpn_path_attrs(&mut buf, &attr, false, None, None, false).unwrap();

        let pad = " ".repeat(20);
        let expected = format!(
            "{pad}Extended community: RT:65001:10\n\
             {pad}Community: 65001:100 no-export\n\
             {pad}Large community: 65001:100:200\n"
        );
        assert_eq!(buf, expected);
    }

    /// Route-reflection attributes (RFC 4456): with both present, Originator
    /// and Cluster-List share one 20-space-indented line, Originator first.
    #[test]
    fn write_path_attrs_renders_originator_and_cluster_list() {
        use std::net::Ipv4Addr;
        let attr = BgpAttr {
            originator_id: Some(OriginatorId::new(Ipv4Addr::new(10, 0, 0, 1))),
            cluster_list: Some(ClusterList {
                list: vec![Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3)],
            }),
            ..Default::default()
        };

        let mut buf = String::new();
        write_evpn_path_attrs(&mut buf, &attr, false, None, None, false).unwrap();

        let pad = " ".repeat(20);
        assert_eq!(
            buf,
            format!("{pad}Originator: 10.0.0.1, Cluster list: 10.0.0.2 10.0.0.3\n")
        );
    }

    /// A Cluster-List carried without an Originator-ID still prints on its
    /// own line (mirrors the unicast detail view's fallback branch).
    #[test]
    fn write_path_attrs_cluster_list_without_originator() {
        use std::net::Ipv4Addr;
        let attr = BgpAttr {
            cluster_list: Some(ClusterList {
                list: vec![Ipv4Addr::new(10, 0, 0, 2)],
            }),
            ..Default::default()
        };

        let mut buf = String::new();
        write_evpn_path_attrs(&mut buf, &attr, false, None, None, false).unwrap();

        let pad = " ".repeat(20);
        assert_eq!(buf, format!("{pad}Cluster list: 10.0.0.2\n"));
    }

    /// Aggregation (RFC 4271) and AIGP (RFC 7311): Atomic-Aggregate flag,
    /// Aggregator AS/IP, and the accumulated IGP metric each on their own
    /// 20-space-indented line, in that order.
    #[test]
    fn write_path_attrs_renders_aggregation_and_aigp() {
        use std::net::Ipv4Addr;
        let attr = BgpAttr {
            atomic_aggregate: Some(AtomicAggregate::new()),
            aggregator: Some(Aggregator::new(65001, Ipv4Addr::new(10, 0, 0, 1))),
            aigp: Some(Aigp { aigp: 42 }),
            ..Default::default()
        };

        let mut buf = String::new();
        write_evpn_path_attrs(&mut buf, &attr, false, None, None, false).unwrap();

        let pad = " ".repeat(20);
        let expected = format!(
            "{pad}Atomic aggregate\n\
             {pad}Aggregator: AS 65001 10.0.0.1\n\
             {pad}AIGP metric: 42\n"
        );
        assert_eq!(buf, expected);
    }

    /// A path with none of the surfaced attributes adds no lines — callers
    /// print the route's status/prefix line regardless, keeping the table
    /// tight. In particular an EVPN-over-MPLS route carries no Prefix-SID,
    /// so the SRv6 lines must stay absent rather than render a placeholder.
    #[test]
    fn write_path_attrs_empty_attr_writes_nothing() {
        let mut buf = String::new();
        write_evpn_path_attrs(&mut buf, &BgpAttr::default(), false, None, None, false).unwrap();
        assert!(buf.is_empty());
    }

    /// A received Type-5's overlay index (RFC 9136 §3.1): the ESI line and
    /// then the Gateway IP line. A zero ESI is suppressed, as for Type-2.
    #[test]
    fn write_path_attrs_renders_type5_esi_and_gateway() {
        let esi = [0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99];
        let gateway = Some("2001:db8:20::1".parse().unwrap());
        let pad = " ".repeat(20);

        let mut buf = String::new();
        write_evpn_path_attrs(
            &mut buf,
            &BgpAttr::default(),
            false,
            Some(esi),
            gateway,
            false,
        )
        .unwrap();
        assert_eq!(
            buf,
            format!(
                "{pad}ESI: 00:11:22:33:44:55:66:77:88:99\n\
                 {pad}Gateway IP: 2001:db8:20::1\n"
            )
        );

        let mut buf = String::new();
        write_evpn_path_attrs(
            &mut buf,
            &BgpAttr::default(),
            false,
            Some([0; 10]),
            gateway,
            false,
        )
        .unwrap();
        assert_eq!(buf, format!("{pad}Gateway IP: 2001:db8:20::1\n"));
    }

    /// A received Type-3 IMET carrying an SRv6 L2 Service TLV (RFC 9252)
    /// shows the End.DT2M SID as a "Remote SID" line, before the extended
    /// communities and directly under the caller's next-hop line.
    #[test]
    fn write_path_attrs_renders_remote_l2_service_sid() {
        let attr = BgpAttr {
            prefix_sid: Some(super::super::inst::srv6_l2_service_prefix_sid(
                "fcbb:bbbb:2:e000::".parse().unwrap(),
                None,
                SRV6_BEHAVIOR_END_DT2M,
            )),
            ecom: Some(ExtCommunity::from([ExtCommunityValue {
                high_type: 0x00,
                low_type: 0x02,
                val: [0xfd, 0xe9, 0x00, 0x00, 0x00, 0x0a], // RT:65001:10
            }])),
            ..Default::default()
        };

        let mut buf = String::new();
        write_evpn_path_attrs(&mut buf, &attr, false, None, None, false).unwrap();

        let pad = " ".repeat(20);
        assert_eq!(
            buf,
            format!(
                "{pad}Remote SID: fcbb:bbbb:2:e000:: (End.DT2M)\n\
                 {pad}Extended community: RT:65001:10\n"
            )
        );
    }

    /// The same TLV on a route we originated is labelled "Local SID" — it
    /// is our own decap SID, not a remote PE's to encapsulate toward. Every
    /// L2 behavior decodes by name (End.DT2U bridging, End.DX2/DX2V VPWS).
    #[test]
    fn write_path_attrs_labels_originated_l2_sid_local() {
        for (behavior, name) in [
            (SRV6_BEHAVIOR_END_DT2U, "End.DT2U"),
            (SRV6_BEHAVIOR_END_DT2M, "End.DT2M"),
            (SRV6_BEHAVIOR_END_DX2, "End.DX2"),
            (SRV6_BEHAVIOR_END_DX2V, "End.DX2V"),
        ] {
            let attr = BgpAttr {
                prefix_sid: Some(super::super::inst::srv6_l2_service_prefix_sid(
                    "fcbb:bbbb:1:e001::".parse().unwrap(),
                    None,
                    behavior,
                )),
                ..Default::default()
            };

            let mut buf = String::new();
            write_evpn_path_attrs(&mut buf, &attr, true, None, None, false).unwrap();

            let pad = " ".repeat(20);
            assert_eq!(
                buf,
                format!("{pad}Local SID: fcbb:bbbb:1:e001:: ({name})\n")
            );
        }
    }

    /// A symmetric-IRB Type-2 carries both service TLVs: the L2 SID that
    /// bridges within the VNI and the L3 SID that routes between them.
    /// Both render, L2 first — the order the wire and the encap stack use.
    #[test]
    fn write_path_attrs_renders_both_l2_and_l3_service_sids() {
        let attr = BgpAttr {
            prefix_sid: Some(PrefixSid {
                tlvs: vec![
                    PrefixSidTlv::Srv6L2Service(Srv6ServiceTlv {
                        sids: vec![Srv6SidInfo::new(
                            "fcbb:bbbb:2:e000::".parse().unwrap(),
                            0,
                            SRV6_BEHAVIOR_END_DT2U,
                            None,
                        )],
                        ..Default::default()
                    }),
                    PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
                        sids: vec![Srv6SidInfo::new(
                            "fcbb:bbbb:2:40::".parse().unwrap(),
                            0,
                            SRV6_BEHAVIOR_END_DT46,
                            None,
                        )],
                        ..Default::default()
                    }),
                ],
            }),
            ..Default::default()
        };

        let mut buf = String::new();
        write_evpn_path_attrs(&mut buf, &attr, false, None, None, false).unwrap();

        let pad = " ".repeat(20);
        assert_eq!(
            buf,
            format!(
                "{pad}Remote SID: fcbb:bbbb:2:e000:: (End.DT2U)\n\
                 {pad}Remote SID: fcbb:bbbb:2:40:: (End.DT46)\n"
            )
        );
    }
}

#[cfg(test)]
mod summary_tests {
    use super::*;

    /// The header row must match this exact string so the downstream
    /// column positions (picked to match the examples in the docs) stay
    /// locked. If this test breaks, the data-row format likely drifted
    /// too — both use the same column widths.
    #[test]
    fn header_row_matches_expected_layout() {
        let mut buf = String::new();
        write_summary_header_row(&mut buf).unwrap();
        let expected = "\
Neighbor        V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State        PfxRcd/Snt Hostname\n";
        assert_eq!(buf, expected);
    }

    #[test]
    fn afi_safi_labels() {
        assert_eq!(
            afi_safi_summary_label(Afi::Ip, Safi::Unicast),
            "IPv4 Unicast"
        );
        assert_eq!(afi_safi_summary_label(Afi::L2vpn, Safi::Evpn), "L2VPN EVPN");
        assert_eq!(
            afi_safi_summary_label(Afi::Ip6, Safi::Unicast),
            "IPv6 Unicast"
        );
        assert_eq!(
            afi_safi_summary_label(Afi::Ip, Safi::MplsVpn),
            "VPNv4 Unicast"
        );
    }

    /// Every family the capability map tracks must have a display row in
    /// `show bgp neighbor` (and vice versa) — a family missing from
    /// `MP_CAP_LABELS` silently vanishes from the text view even when the
    /// capability was exchanged, which is exactly how the IPv6 MPLS VPN
    /// line went missing from the hand-rolled per-family blocks.
    #[test]
    fn mp_cap_labels_cover_cap_afi_map() {
        let map = super::super::cap::CapAfiMap::new();
        assert_eq!(map.entries.len(), MP_CAP_LABELS.len());
        for (afi, safi, _) in MP_CAP_LABELS {
            assert!(
                map.entries.contains_key(&CapMultiProtocol::new(afi, safi)),
                "MP_CAP_LABELS lists {afi:?}/{safi:?} but CapAfiMap does not track it"
            );
        }
    }

    use std::collections::VecDeque;

    use super::super::peer_key::{PeerKey, PeerOrigin};

    struct TestView {
        rib: LocalRib,
        shard: super::super::shard::BgpShard,
        peers: PeerMap,
    }
    impl BgpShowView for TestView {
        fn local_rib(&self) -> &LocalRib {
            &self.rib
        }
        fn shard(&self) -> &super::super::shard::BgpShard {
            &self.shard
        }
        fn peers(&self) -> &PeerMap {
            &self.peers
        }
        fn router_id(&self) -> Ipv4Addr {
            Ipv4Addr::new(1, 1, 1, 1)
        }
        fn asn(&self) -> u32 {
            65001
        }
    }

    fn make_peer(addr: IpAddr) -> Peer {
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        // The renderers never touch sockets; a parked ProtoContext over
        // a leaked inbound channel is enough (same as the PeerMap tests).
        let (inbound_tx, inbound_rx) = tokio::sync::mpsc::unbounded_channel();
        Box::leak(Box::new(inbound_rx));
        let rib = crate::rib::client::RibClient::new(
            inbound_tx,
            crate::rib::client::ProtoId::from_raw(0),
        );
        let ctx = crate::context::ProtoContext::default_table(rib);
        Peer::new(
            0,
            65001,
            Ipv4Addr::new(1, 1, 1, 1),
            65002,
            addr,
            None,
            tx,
            ctx,
        )
    }

    /// One address-keyed peer (10.0.0.9) and one interface-keyed
    /// (unnumbered, `i1`) peer whose remote address is an RA-learned
    /// link-local.
    fn view_with_unnumbered_peer() -> TestView {
        let mut peers = PeerMap::new();
        let addr: IpAddr = Ipv4Addr::new(10, 0, 0, 9).into();
        peers.insert(addr, make_peer(addr));

        let link_local: IpAddr = "fe80::2".parse().unwrap();
        let mut iface_peer = make_peer(link_local);
        iface_peer.origin = PeerOrigin::Interface { ifindex: 7 };
        iface_peer.ifname = Some("i1".to_string());
        peers.insert_with_key(PeerKey::Interface(7), iface_peer);

        TestView {
            rib: LocalRib::default(),
            shard: super::super::shard::BgpShard::default(),
            peers,
        }
    }

    /// Interface-keyed (IPv6 unnumbered) peers were invisible to every
    /// summary: the renderers iterated the address-keyed `iter()`. They
    /// must be listed — identified by interface name, FRR-style — and
    /// counted.
    #[test]
    fn summary_lists_interface_keyed_peer() {
        let view = view_with_unnumbered_peer();
        let out = show_bgp_summary(&view, Args(VecDeque::new()), false).unwrap();

        assert!(
            out.lines().any(|l| l.starts_with("i1 ")),
            "unnumbered peer must appear under its interface name:\n{out}"
        );
        assert!(
            out.lines().any(|l| l.starts_with("10.0.0.9 ")),
            "address-keyed peer row must be unaffected:\n{out}"
        );
        assert!(out.contains("Peers 2"), "both peers counted:\n{out}");
        assert!(
            out.contains("Total number of neighbors 2"),
            "trailer counts both peers:\n{out}"
        );
    }

    /// A dormant unnumbered peer — configured `interface-neighbor`
    /// whose remote has never sent an RA, so its address is still
    /// unspecified and the FSM was never kicked — must still be
    /// listed (as Idle), exactly like FRR. Before dormant
    /// materialization existed no Peer was created at all and the
    /// configured neighbor was invisible to every summary.
    #[test]
    fn summary_lists_dormant_unnumbered_peer() {
        let mut peers = PeerMap::new();
        let unspecified: IpAddr = std::net::Ipv6Addr::UNSPECIFIED.into();
        let mut iface_peer = make_peer(unspecified);
        iface_peer.origin = PeerOrigin::Interface { ifindex: 7 };
        iface_peer.ifname = Some("i1".to_string());
        peers.insert_with_key(PeerKey::Interface(7), iface_peer);
        let view = TestView {
            rib: LocalRib::default(),
            shard: super::super::shard::BgpShard::default(),
            peers,
        };

        let out = show_bgp_summary(&view, Args(VecDeque::new()), false).unwrap();
        let row = out
            .lines()
            .find(|l| l.starts_with("i1 "))
            .unwrap_or_else(|| panic!("dormant unnumbered peer must be listed:\n{out}"));
        assert!(row.contains("Idle"), "no session yet — Idle row:\n{row}");
        assert!(
            out.contains("Peers 1"),
            "dormant peer must be counted:\n{out}"
        );
    }

    /// A peer held past `maximum-prefix` reads `Idle (PfxCt)` in the text
    /// summary without moving the columns after it. The JSON keeps `state` to
    /// `Idle` and carries the hold in its own field.
    #[test]
    fn summary_shows_a_held_peer_in_the_state_column() {
        let mut peers = PeerMap::new();
        let mut held = make_peer("10.0.0.1".parse().unwrap());
        held.max_prefix.overflow = Some(super::super::max_prefix::MaxPrefixExceeded {
            afi_safi: AfiSafi::new(Afi::Ip, Safi::Unicast),
            count: 11,
            limit: 10,
        });
        peers.insert("10.0.0.1".parse().unwrap(), held);
        let idle: IpAddr = "10.0.0.2".parse().unwrap();
        peers.insert(idle, make_peer(idle));
        let view = TestView {
            rib: LocalRib::default(),
            shard: super::super::shard::BgpShard::default(),
            peers,
        };

        let out = show_bgp_summary(&view, Args(VecDeque::new()), false).unwrap();
        let row = |addr: &str| {
            out.lines()
                .find(|l| l.starts_with(addr))
                .unwrap_or_else(|| panic!("{addr} listed:\n{out}"))
                .to_string()
        };
        assert!(row("10.0.0.1 ").contains("Idle (PfxCt)"), "{out}");
        assert_eq!(row("10.0.0.1 ").len(), row("10.0.0.2 ").len(), "{out}");

        let out = show_bgp_summary(&view, Args(VecDeque::new()), true).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let peers = v["afi_safis"][0]["peers"].as_array().unwrap();
        let held = peers.iter().find(|p| p["neighbor"] == "10.0.0.1").unwrap();
        assert_eq!(held["state"], "Idle");
        assert_eq!(held["maximum_prefix_overflow"]["limit"], 10);
        let idle = peers.iter().find(|p| p["neighbor"] == "10.0.0.2").unwrap();
        assert!(idle.get("maximum_prefix_overflow").is_none());
    }

    /// A peer whose VRF is not there reads `Idle (NoVrf)` in the text
    /// summary, without moving the columns after it, and in the JSON's
    /// `session_state`.
    #[test]
    fn summary_shows_a_peer_whose_vrf_is_gone() {
        let mut peers = PeerMap::new();
        let mut gone = make_peer("10.0.0.1".parse().unwrap());
        gone.no_vrf = true;
        peers.insert("10.0.0.1".parse().unwrap(), gone);
        let idle: IpAddr = "10.0.0.2".parse().unwrap();
        peers.insert(idle, make_peer(idle));
        let view = TestView {
            rib: LocalRib::default(),
            shard: super::super::shard::BgpShard::default(),
            peers,
        };

        let out = show_bgp_summary(&view, Args(VecDeque::new()), false).unwrap();
        let row = |addr: &str| {
            out.lines()
                .find(|l| l.starts_with(addr))
                .unwrap_or_else(|| panic!("{addr} listed:\n{out}"))
                .to_string()
        };
        assert!(row("10.0.0.1 ").contains("Idle (NoVrf)"), "{out}");
        assert!(!row("10.0.0.2 ").contains("NoVrf"), "{out}");
        assert_eq!(row("10.0.0.1 ").len(), row("10.0.0.2 ").len(), "{out}");

        let out = show_bgp_summary(&view, Args(VecDeque::new()), true).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let peers = v["afi_safis"][0]["peers"].as_array().unwrap();
        let gone = peers.iter().find(|p| p["neighbor"] == "10.0.0.1").unwrap();
        assert_eq!(gone["session_state"], "Idle (NoVrf)", "{out}");
        let idle = peers.iter().find(|p| p["neighbor"] == "10.0.0.2").unwrap();
        assert_eq!(idle["session_state"], "Idle", "{out}");
    }

    /// JSON summary: the unnumbered row is identified by the interface
    /// name and carries an `interface` field marking its provenance;
    /// address-keyed rows must not grow one.
    #[test]
    fn summary_json_marks_unnumbered_peer() {
        let view = view_with_unnumbered_peer();
        let out = show_bgp_summary(&view, Args(VecDeque::new()), true).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();

        let peers = v["afi_safis"][0]["peers"]
            .as_array()
            .expect("ipv4-unicast section with peers");
        assert_eq!(peers.len(), 2, "both peers listed: {out}");

        let iface = peers
            .iter()
            .find(|p| p["neighbor"] == "i1")
            .expect("unnumbered peer keyed by interface name");
        assert_eq!(iface["interface"], "i1");

        let addr = peers
            .iter()
            .find(|p| p["neighbor"] == "10.0.0.9")
            .expect("address-keyed peer");
        assert!(addr.get("interface").is_none());
    }

    /// `show bgp neighbor` says when a neighbor's RPKI state community
    /// is accepted, and only then; with it, routes are shown with their
    /// state although the instance has no VRPs.
    #[test]
    fn neighbor_show_says_the_state_community_is_accepted() {
        let mut view = view_with_unnumbered_peer();
        let ask = |view: &TestView| {
            show_bgp_neighbor(view, Args(VecDeque::from(["10.0.0.9".to_string()])), false).unwrap()
        };
        let line = "RPKI state community: accepted";
        assert!(!ask(&view).contains(line));
        assert!(!view.rpki_shown());
        view.peers
            .get_mut(&Ipv4Addr::new(10, 0, 0, 9).into())
            .unwrap()
            .config
            .rpki_accept_state_community = true;
        let out = ask(&view);
        assert!(out.contains(line), "{out}");
        assert!(view.rpki_shown());
        assert!(!out.contains("RPKI state community: sent"), "{out}");
        view.peers
            .get_mut(&Ipv4Addr::new(10, 0, 0, 9).into())
            .unwrap()
            .config
            .rpki_send_state_community = true;
        assert!(ask(&view).contains("RPKI state community: sent"));
    }

    /// `show bgp neighbor <name>` resolves an `interface-neighbor`
    /// name (the completion offers them) and renders the FRR-style
    /// `BGP neighbor on <ifname>: <link-local>` identity; address
    /// lookups and the no-match error keep their existing forms.
    #[test]
    fn neighbor_show_accepts_interface_name() {
        let view = view_with_unnumbered_peer();

        let out =
            show_bgp_neighbor(&view, Args(VecDeque::from(["i1".to_string()])), false).unwrap();
        assert!(
            out.contains("BGP neighbor on i1: fe80::2"),
            "interface identity line:\n{out}"
        );

        let out = show_bgp_neighbor(&view, Args(VecDeque::from(["10.0.0.9".to_string()])), false)
            .unwrap();
        assert!(
            out.contains("BGP neighbor is 10.0.0.9"),
            "address identity line unchanged:\n{out}"
        );

        let out =
            show_bgp_neighbor(&view, Args(VecDeque::from(["nope".to_string()])), false).unwrap();
        assert!(
            out.contains("% No such neighbor: nope"),
            "unknown name reports cleanly:\n{out}"
        );
    }

    /// A peer that has never been reset renders no `Last reset` line;
    /// one that has renders elapsed time and the cause.
    #[test]
    fn last_reset_line_rendered_only_when_present() {
        let mut out = String::new();
        let n = minimal_neighbor(None);
        render(&mut out, &n).unwrap();
        assert!(
            !out.contains("Last reset"),
            "no Last reset line before any reset:\n{out}"
        );

        let mut out = String::new();
        let mut n = minimal_neighbor(None);
        n.last_reset = Some(LastReset {
            ago: "00:01:02".to_string(),
            reason: "Interface down",
        });
        render(&mut out, &n).unwrap();
        assert!(
            out.contains("Last reset 00:01:02, due to Interface down"),
            "Last reset line missing or malformed:\n{out}"
        );
    }

    /// `neighbor X description <text>` renders FRR-style directly
    /// under the header line; a peer without one gets no line.
    #[test]
    fn description_line_rendered_only_when_present() {
        let mut out = String::new();
        let n = minimal_neighbor(None);
        render(&mut out, &n).unwrap();
        assert!(
            !out.contains("Description:"),
            "no Description line without config:\n{out}"
        );

        let mut out = String::new();
        let mut n = minimal_neighbor(None);
        n.description = Some("core uplink");
        render(&mut out, &n).unwrap();
        assert!(
            out.contains("internal link\n  Description: core uplink\n"),
            "Description line missing or misplaced:\n{out}"
        );
    }

    /// Build a `Neighbor` DTO directly (all-`None` ND fields) and
    /// verify that `render` does NOT emit any ND block — address-keyed
    /// peers must be unaffected.
    #[test]
    fn nd_block_absent_for_address_keyed_peer() {
        let mut out = String::new();
        let n = minimal_neighbor(None);
        render(&mut out, &n).unwrap();
        assert!(
            !out.contains("Interface peer:"),
            "address-keyed peer must not get ND block:\n{out}"
        );
    }

    /// An interface-keyed peer with ND discovery data (no refreshes
    /// yet) renders the "Discovered N ago" line but not the refresh
    /// clause.
    #[test]
    fn nd_block_discovery_only_no_refresh() {
        let mut out = String::new();
        let mut n = minimal_neighbor(Some("enp0s5"));
        // 331 seconds = 5m31s
        n.nd_discovered_secs_ago = Some(331);
        n.nd_refresh_count = Some(0);
        n.nd_refreshed_secs_ago = Some(331);
        render(&mut out, &n).unwrap();
        assert!(
            out.contains("Interface peer: link-local learned via IPv6 ND router advertisement"),
            "ND header line missing:\n{out}"
        );
        assert!(
            out.contains("Discovered 5m31s ago"),
            "discovery line missing:\n{out}"
        );
        assert!(
            !out.contains("refreshed"),
            "no refresh clause when count is 0:\n{out}"
        );
    }

    /// An interface-keyed peer with multiple refresh events renders
    /// the full "Discovered … ago, refreshed N times (last … ago)" form.
    #[test]
    fn nd_block_with_refreshes() {
        let mut out = String::new();
        let mut n = minimal_neighbor(Some("enp0s5"));
        n.nd_discovered_secs_ago = Some(331); // 5m31s
        n.nd_refresh_count = Some(12);
        n.nd_refreshed_secs_ago = Some(27); // 27s
        render(&mut out, &n).unwrap();
        assert!(
            out.contains("Discovered 5m31s ago, refreshed 12 times (last 27s ago)"),
            "full refresh line missing:\n{out}"
        );
    }

    /// `show bgp neighbor` lists per-AFI policy/prefix-set bindings and
    /// the peer-wide fallback (group-inherited), family-scoped rows first.
    #[test]
    fn policy_block_lists_per_afi_and_peer_wide() {
        let mut out = String::new();
        let mut n = minimal_neighbor(None);
        n.policy_bindings = vec![
            PolicyBindingView {
                scope: "ipv4".to_string(),
                policy_in: Some("IN4".to_string()),
                policy_out: None,
                prefix_set_in: Some("PFX4".to_string()),
                prefix_set_out: None,
            },
            PolicyBindingView {
                scope: "(peer-wide)".to_string(),
                policy_in: Some("LEGACY".to_string()),
                policy_out: None,
                prefix_set_in: None,
                prefix_set_out: None,
            },
        ];
        render(&mut out, &n).unwrap();
        assert!(out.contains("  Policy:"), "missing Policy header:\n{out}");
        assert!(
            out.contains("    ipv4: policy in IN4, prefix-set in PFX4"),
            "missing per-AFI row:\n{out}"
        );
        assert!(
            out.contains("    (peer-wide): policy in LEGACY"),
            "missing legacy row:\n{out}"
        );
    }

    /// `show bgp neighbor` says where the session is sourced from: the
    /// address that was written, the interface with the address it
    /// gives — or with the reason the neighbor is not dialed, which is
    /// otherwise a neighbor that is down for no visible cause.
    #[test]
    fn update_source_line_names_the_interface_and_what_it_gives() {
        let line = |n: &Neighbor| {
            let mut out = String::new();
            render(&mut out, n).unwrap();
            out.lines()
                .find(|l| l.contains("Update source"))
                .map(str::to_string)
        };
        let mut n = minimal_neighbor(None);
        assert_eq!(line(&n), None, "no statement, no line");

        n.update_source = Some("192.0.2.1".parse().unwrap());
        assert_eq!(line(&n).as_deref(), Some("  Update source is 192.0.2.1"));

        n.update_source_interface = Some("Loopback4096".to_string());
        assert_eq!(
            line(&n).as_deref(),
            Some("  Update source is Loopback4096 (192.0.2.1)")
        );
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&n).unwrap()).unwrap();
        assert_eq!(v["update_source"], "192.0.2.1");
        assert_eq!(v["update_source_interface"], "Loopback4096");

        n.update_source = None;
        assert_eq!(
            line(&n).as_deref(),
            Some(
                "  Update source is Loopback4096 (no usable IPv4 address; neighbor is not dialed)"
            )
        );
        n.address = "2001:db8::1".parse().unwrap();
        assert_eq!(
            line(&n).as_deref(),
            Some(
                "  Update source is Loopback4096 (no usable IPv6 address; neighbor is not dialed)"
            )
        );
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&n).unwrap()).unwrap();
        assert!(v.get("update_source").is_none());
        assert_eq!(v["update_source_interface"], "Loopback4096");
    }

    /// `show bgp neighbor` names the key chain of a neighbor with
    /// `tcp-ao` and the key in use, or says that there is none. Never
    /// the key itself.
    #[test]
    fn tcp_ao_line_names_the_key_or_says_there_is_none() {
        let line = |n: &Neighbor| {
            let mut out = String::new();
            render(&mut out, n).unwrap();
            out.lines()
                .find(|l| l.contains("TCP-AO"))
                .map(str::to_string)
        };
        let mut n = minimal_neighbor(None);
        assert_eq!(line(&n), None, "no statement, no line");

        n.tcp_ao = Some(TcpAoView {
            key_chain: "K".to_string(),
            send_id: Some(1),
            recv_id: Some(2),
            still_under: None,
        });
        assert_eq!(
            line(&n).as_deref(),
            Some("  TCP-AO: key-chain K, send-id 1, recv-id 2")
        );
        n.tcp_ao = Some(TcpAoView {
            key_chain: "K".to_string(),
            send_id: None,
            recv_id: None,
            still_under: None,
        });
        assert_eq!(
            line(&n).as_deref(),
            Some("  TCP-AO: key-chain K (no usable key; neighbor has no session)")
        );
        let v: serde_json::Value = serde_json::to_value(&n).unwrap();
        assert_eq!(v["tcp_ao"], serde_json::json!({ "key_chain": "K" }));
    }

    /// JSON output for an interface-keyed peer carries the three ND
    /// fields; an address-keyed peer must not carry them.
    #[test]
    fn nd_fields_in_json_interface_peer_only() {
        // Interface-keyed peer with ND data.
        let mut n = minimal_neighbor(Some("enp0s5"));
        n.nd_discovered_secs_ago = Some(331);
        n.nd_refresh_count = Some(12);
        n.nd_refreshed_secs_ago = Some(27);
        let json_str = serde_json::to_string(&n).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["nd_discovered_secs_ago"], 331);
        assert_eq!(v["nd_refresh_count"], 12);
        assert_eq!(v["nd_refreshed_secs_ago"], 27);

        // Address-keyed peer: ND fields must be absent.
        let n2 = minimal_neighbor(None);
        let json_str2 = serde_json::to_string(&n2).unwrap();
        let v2: serde_json::Value = serde_json::from_str(&json_str2).unwrap();
        assert!(
            v2.get("nd_discovered_secs_ago").is_none(),
            "address-keyed peer must not carry nd_discovered_secs_ago"
        );
        assert!(
            v2.get("nd_refresh_count").is_none(),
            "address-keyed peer must not carry nd_refresh_count"
        );
        assert!(
            v2.get("nd_refreshed_secs_ago").is_none(),
            "address-keyed peer must not carry nd_refreshed_secs_ago"
        );
    }

    /// Helper: build a minimal `Neighbor<'static>` with placeholder
    /// values — only the fields under test need to be non-default.
    fn minimal_neighbor(interface: Option<&'static str>) -> Neighbor<'static> {
        use std::collections::HashMap as HM;
        Neighbor {
            maximum_prefix: Vec::new(),
            maximum_prefix_overflow: None,
            address: "10.0.0.1".parse().unwrap(),
            interface,
            description: None,
            peer_type: "internal",
            local_as: 65001,
            remote_as: 65002,
            local_router_id: Ipv4Addr::UNSPECIFIED,
            remote_router_id: Ipv4Addr::UNSPECIFIED,
            state: "Idle",
            uptime: String::from("never"),
            last_reset: None,
            timer: PeerParam::default(),
            timer_sent: PeerParam::default(),
            timer_recv: PeerParam::default(),
            keepalive_timer_rem: None,
            hold_timer_rem: None,
            idle_hold_timer_rem: None,
            idle_hold_timer_next: 0,
            connect_retry_timer_rem: None,
            cap_send: BgpCap::default(),
            cap_recv: BgpCap::default(),
            cap_map: CapAfiMap::new(),
            count: HM::default(),
            reflector_client: false,
            soft_reconfig_in: false,
            allowas_in: None,
            as_override: false,
            route_server_client: false,
            rpki_accept_state_community: false,
            rpki_send_state_community: false,
            remove_private_as: None,
            local_as_config: None,
            local_as_dual_fallback: false,
            enforce_first_as: false,
            otc: None,
            encapsulation_type_ipv6: None,
            default_encapsulation_evpn: None,
            ttl_security: false,
            ebgp_multihop: None,
            tcp_mss: None,
            tcp_mss_synced: None,
            disable_connected_check: false,
            ip_transparent: false,
            update_source: None,
            update_source_interface: None,
            tcp_ao: None,
            neighbor_group: None,
            remote_as_inherited: false,
            nd_discovered_secs_ago: None,
            nd_refresh_count: None,
            nd_refreshed_secs_ago: None,
            policy_bindings: Vec::new(),
        }
    }
}

/// The RPKI origin validation state in `show bgp`: a column of codes in
/// the tables, a line in the detail view, a key in the JSON, and the
/// `show bgp rpki <state>` filter — all of it only while `rpki` is in
/// use, so that a router without it shows what it always did.
#[cfg(test)]
mod rpki_show_tests {
    use super::*;
    use crate::rpki::RpkiState;
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    struct TestView {
        rib: LocalRib,
        shard: super::super::shard::BgpShard,
        peers: PeerMap,
    }
    impl BgpShowView for TestView {
        fn local_rib(&self) -> &LocalRib {
            &self.rib
        }
        fn shard(&self) -> &super::super::shard::BgpShard {
            &self.shard
        }
        fn peers(&self) -> &PeerMap {
            &self.peers
        }
        fn router_id(&self) -> Ipv4Addr {
            Ipv4Addr::new(10, 0, 0, 1)
        }
        fn asn(&self) -> u32 {
            65000
        }
    }

    fn row(state: RpkiState, path: &str, nexthop: &str) -> BgpRib {
        let attr = BgpAttr {
            origin: Some(bgp_packet::Origin::Igp),
            aspath: Some(path.parse().unwrap()),
            nexthop: nexthop
                .parse::<Ipv4Addr>()
                .ok()
                .map(bgp_packet::BgpNexthop::Ipv4),
            ..Default::default()
        };
        let mut rib = BgpRib::new(
            1,
            Ipv4Addr::new(10, 0, 0, 2),
            BgpRibType::EBGP,
            0,
            0,
            &attr,
            None,
            None,
            false,
        );
        rib.rpki.origin = state;
        rib.best_path = true;
        rib
    }

    /// Three IPv4 routes and two IPv6 ones, one in each state; `in_use`
    /// says whether `rpki` is configured.
    fn view(in_use: bool) -> TestView {
        let mut shard = super::super::shard::BgpShard::default();
        for (prefix, state) in [
            ("192.0.2.0/24", RpkiState::Valid),
            ("198.51.100.0/24", RpkiState::Invalid),
            ("203.0.113.0/24", RpkiState::NotFound),
        ] {
            shard.v4.0.insert(
                prefix.parse().unwrap(),
                vec![row(state, "65002 65001", "10.0.0.2")],
            );
        }
        for (prefix, state) in [
            ("2001:db8:1::/48", RpkiState::Valid),
            ("2001:db8:2::/48", RpkiState::Invalid),
        ] {
            shard
                .v6
                .0
                .insert(prefix.parse().unwrap(), vec![row(state, "65002 65001", "")]);
        }
        if in_use {
            let db = Arc::new(crate::rpki::RpkiDb::default());
            db.set_source(crate::rpki::SOURCE_STATIC, true);
            shard.rpki = super::super::rpki::RpkiView::new(db, 65000);
        }
        TestView {
            rib: LocalRib::default(),
            shard,
            peers: PeerMap::new(),
        }
    }

    fn args(items: &[&str]) -> Args {
        Args(items.iter().map(|s| s.to_string()).collect::<VecDeque<_>>())
    }

    /// The lines of `out` below the title line.
    fn rows(out: &str) -> Vec<&str> {
        let at = out.find("Network").expect("a title line");
        out[at..].lines().skip(1).collect()
    }

    fn title(out: &str) -> &str {
        out.lines().find(|l| l.contains("Network")).unwrap()
    }

    /// The table without `rpki`: the title line and the rows are what
    /// they were before there was anything to show.
    #[test]
    fn the_table_is_unchanged_while_rpki_is_not_in_use() {
        let out = show_bgp_ipv4(&view(false), args(&[]), false).unwrap();
        assert!(out.starts_with(SHOW_BGP_HEADER), "{out}");
        assert_eq!(
            title(&out),
            "    Network            Next Hop            Metric LocPrf Weight Path"
        );
        assert_eq!(
            rows(&out),
            [
                " *>  192.0.2.0/24       10.0.0.2                               0 65002 65001 i",
                " *>  198.51.100.0/24    10.0.0.2                               0 65002 65001 i",
                " *>  203.0.113.0/24     10.0.0.2                               0 65002 65001 i",
            ]
        );
    }

    /// With `rpki`, each row is the same row behind its code, and the
    /// title line moves over with it.
    #[test]
    fn the_table_gains_a_column_of_codes() {
        let plain = show_bgp_ipv4(&view(false), args(&[]), false).unwrap();
        let out = show_bgp_ipv4(&view(true), args(&[]), false).unwrap();
        assert_eq!(title(&out), format!(" {}", title(&plain)));
        let coded: Vec<String> = rows(&plain)
            .iter()
            .zip(['V', 'I', 'N'])
            .map(|(row, code)| format!("{code}{row}"))
            .collect();
        assert_eq!(rows(&out), coded);
        assert!(out.contains("RPKI validation codes: V valid, I invalid, N Not found"));

        let out = show_bgp_ipv6(&view(true), args(&[]), false).unwrap();
        let codes: Vec<&str> = rows(&out).iter().map(|row| &row[..4]).collect();
        assert_eq!(codes, ["V *>", "I *>"]);
        // `longer-prefix` renders the same rows.
        let out = show_bgp_ipv4_longer(&view(true), args(&["198.51.0.0/16"]), false).unwrap();
        assert_eq!(rows(&out).len(), 1, "{out}");
        assert!(rows(&out)[0].starts_with("I *>  198.51.100.0/24"), "{out}");
        let out = show_bgp_ipv4_longer(&view(false), args(&["198.51.0.0/16"]), false).unwrap();
        assert!(rows(&out)[0].starts_with(" *>  198.51.100.0/24"), "{out}");
    }

    /// The JSON names the state under `rpki_validation_state`, and has
    /// no such key without `rpki`.
    #[test]
    fn the_json_names_the_state() {
        for (show, want) in [
            (
                show_bgp_ipv4(&view(true), args(&[]), true).unwrap(),
                vec!["valid", "invalid", "not-found"],
            ),
            (
                show_bgp_ipv6(&view(true), args(&[]), true).unwrap(),
                vec!["valid", "invalid"],
            ),
            (
                show_bgp_ipv4_longer(&view(true), args(&["192.0.2.0/24"]), true).unwrap(),
                vec!["valid"],
            ),
        ] {
            let json: serde_json::Value = serde_json::from_str(&show).unwrap();
            let states: Vec<&str> = json
                .as_array()
                .unwrap()
                .iter()
                .map(|route| route["rpki_validation_state"].as_str().unwrap())
                .collect();
            assert_eq!(states, want);
        }
        for show in [
            show_bgp_ipv4(&view(false), args(&[]), true).unwrap(),
            show_bgp_ipv6(&view(false), args(&[]), true).unwrap(),
            show_bgp_ipv4_longer(&view(false), args(&["192.0.2.0/24"]), true).unwrap(),
            show_bgp_rpki_ipv4(&view(false), args(&["not-found"]), true).unwrap(),
        ] {
            assert!(!show.contains("rpki"), "{show}");
        }
    }

    /// The detail view of a prefix has a line for the state, after the
    /// AS path it was computed from.
    #[test]
    fn the_detail_view_has_a_line_for_the_state() {
        for (prefix, state) in [
            ("192.0.2.0/24", "valid"),
            ("198.51.100.0/24", "invalid"),
            ("203.0.113.0/24", "not-found"),
        ] {
            let out = show_bgp_ipv4(&view(true), args(&[prefix]), false).unwrap();
            let lines: Vec<&str> = out.lines().collect();
            let at = lines
                .iter()
                .position(|l| *l == format!("    RPKI validation state: {state}"))
                .unwrap_or_else(|| panic!("no state line for {prefix}:\n{out}"));
            assert_eq!(lines[at - 1], "    AS path: 65002 65001", "{out}");

            let out = show_bgp_ipv4(&view(false), args(&[prefix]), false).unwrap();
            assert!(out.contains("AS path: 65002 65001"), "{out}");
            assert!(!out.contains("RPKI"), "{out}");
        }
        let out = show_bgp_ipv6(&view(true), args(&["2001:db8:2::/48"]), false).unwrap();
        assert!(
            out.contains("    RPKI validation state: invalid\n"),
            "{out}"
        );
    }

    /// `show bgp rpki <state> [ipv4|ipv6]`: the routes in that state.
    #[test]
    fn the_filter_lists_the_routes_in_one_state() {
        let v = view(true);
        for (state, prefix, code) in [
            ("valid", "192.0.2.0/24", 'V'),
            ("invalid", "198.51.100.0/24", 'I'),
            ("not-found", "203.0.113.0/24", 'N'),
        ] {
            let out = show_bgp_rpki_ipv4(&v, args(&[state]), false).unwrap();
            assert_eq!(rows(&out).len(), 1, "{state}:\n{out}");
            assert!(
                rows(&out)[0].starts_with(&format!("{code} *>  {prefix}")),
                "{state}:\n{out}"
            );
            assert_eq!(
                title(&out),
                title(&show_bgp_ipv4(&v, args(&[]), false).unwrap())
            );

            let json = show_bgp_rpki_ipv4(&v, args(&[state]), true).unwrap();
            let json: serde_json::Value = serde_json::from_str(&json).unwrap();
            let routes = json.as_array().unwrap();
            assert_eq!(routes.len(), 1);
            assert_eq!(routes[0]["prefix"], prefix);
            assert_eq!(routes[0]["rpki_validation_state"], state);
            assert_eq!(routes[0]["best"], true);
        }
        let out = show_bgp_rpki_ipv6(&v, args(&["invalid"]), false).unwrap();
        assert_eq!(rows(&out).len(), 1);
        assert!(rows(&out)[0].starts_with("I *>  2001:db8:2::/48"), "{out}");
        let out = show_bgp_rpki_ipv6(&v, args(&["not-found"]), false).unwrap();
        assert!(rows(&out).is_empty(), "{out}");
        assert_eq!(
            show_bgp_rpki_ipv6(&v, args(&["not-found"]), true).unwrap(),
            "[]"
        );
    }

    /// Without `rpki` every route is not-found, and the table has no
    /// column of codes.
    #[test]
    fn the_filter_without_rpki_finds_every_route_not_found() {
        // The rows of `view` carry states a router without `rpki` never
        // computes: there, a row is not-found.
        let mut v = view(false);
        for rows in v.shard.v4.0.values_mut() {
            rows[0].rpki.origin = RpkiState::NotFound;
        }
        for state in ["valid", "invalid"] {
            let out = show_bgp_rpki_ipv4(&v, args(&[state]), false).unwrap();
            assert!(rows(&out).is_empty(), "{out}");
        }
        let out = show_bgp_rpki_ipv4(&v, args(&["not-found"]), false).unwrap();
        assert_eq!(out, show_bgp_ipv4(&v, args(&[]), false).unwrap());
        assert_eq!(rows(&out).len(), 3);
    }

    /// A state has to be named, and has to be one of the three.
    #[test]
    fn the_filter_refuses_what_is_not_a_state() {
        let v = view(true);
        assert_eq!(
            show_bgp_rpki_ipv4(&v, args(&[]), false).unwrap(),
            "% Specify a validation state: valid, invalid or not-found\n"
        );
        assert_eq!(
            show_bgp_rpki_ipv6(&v, args(&["notfound"]), false).unwrap(),
            "% Unknown validation state: notfound\n"
        );
    }

    /// `show bgp neighbor X received-routes`: the Adj-RIB-In rows carry
    /// the state too, and the listing shows it the same way; an
    /// advertised route has none, and its listing never does.
    #[test]
    fn an_adj_rib_listing_shows_the_state_when_asked() {
        let routes: std::collections::BTreeMap<Ipv4Net, Vec<BgpRib>> = [
            ("192.0.2.0/24", RpkiState::Valid),
            ("198.51.100.0/24", RpkiState::Invalid),
        ]
        .into_iter()
        .map(|(prefix, state)| {
            (
                prefix.parse().unwrap(),
                vec![row(state, "65002 65001", "10.0.0.2")],
            )
        })
        .collect();
        let router_id = Ipv4Addr::new(10, 0, 0, 1);
        let plain =
            show_adj_rib_routes(&routes, router_id, false, false, show_nexthop_learned).unwrap();
        let coded =
            show_adj_rib_routes(&routes, router_id, false, true, show_nexthop_learned).unwrap();
        assert!(!plain.contains("RPKI"), "{plain}");
        assert_eq!(
            title(&plain),
            "    Network            Next Hop            Metric LocPrf Weight Path"
        );
        assert!(coded.contains("\nRPKI validation codes: V valid, I invalid, N Not found\n\n"));
        assert_eq!(title(&coded), format!(" {}", title(&plain)));
        assert_eq!(
            rows(&coded)[..2],
            [
                format!("V{}", rows(&plain)[0]),
                format!("I{}", rows(&plain)[1])
            ]
        );
        assert!(rows(&plain)[0].starts_with(" *>  192.0.2.0/24"), "{plain}");
        // Nothing else of the listing differs.
        assert_eq!(rows(&coded)[2..], rows(&plain)[2..]);

        let json =
            show_adj_rib_routes(&routes, router_id, true, true, show_nexthop_learned).unwrap();
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(json[0]["rpki_validation_state"], "valid");
        assert_eq!(json[1]["rpki_validation_state"], "invalid");
        let json =
            show_adj_rib_routes(&routes, router_id, true, false, show_nexthop_learned).unwrap();
        assert!(!json.contains("rpki"), "{json}");
    }
}

#[cfg(test)]
mod detail_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Minimal `BgpShowView` for exercising [`write_bgp_entry_detail`] —
    /// the renderer only consults `peers().addr_of(...)`, so an empty
    /// `PeerMap` is enough (unknown idents resolve to "self").
    struct TestView {
        rib: LocalRib,
        shard: super::super::shard::BgpShard,
        peers: PeerMap,
    }
    impl BgpShowView for TestView {
        fn local_rib(&self) -> &LocalRib {
            &self.rib
        }
        fn shard(&self) -> &super::super::shard::BgpShard {
            &self.shard
        }
        fn peers(&self) -> &PeerMap {
            &self.peers
        }
        fn router_id(&self) -> Ipv4Addr {
            Ipv4Addr::new(10, 0, 0, 1)
        }
        fn asn(&self) -> u32 {
            65001
        }
    }

    fn test_view() -> TestView {
        TestView {
            rib: LocalRib::default(),
            shard: super::super::shard::BgpShard::default(),
            peers: PeerMap::new(),
        }
    }

    /// Build a `BgpRib` carrying an SRv6 End.DT46 Prefix-SID, of the
    /// given route type and weight.
    fn srv6_rib(typ: BgpRibType, weight: u32) -> BgpRib {
        let mut attr = BgpAttr::new();
        attr.prefix_sid = Some(PrefixSid {
            tlvs: vec![PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
                sids: vec![Srv6SidInfo::new(
                    "2001:dead:8:0:2::".parse::<Ipv6Addr>().unwrap(),
                    0,
                    SRV6_BEHAVIOR_END_DT46,
                    None,
                )],
                ..Default::default()
            })],
        });
        attr.aigp = Some(Aigp::new(50));
        BgpRib::new(
            0,
            Ipv4Addr::new(10, 0, 0, 1),
            typ,
            0,
            weight,
            &attr,
            None,
            None,
            false,
        )
    }

    #[test]
    fn srv6_behavior_names() {
        assert_eq!(srv6_behavior_name(SRV6_BEHAVIOR_END_DT46), "End.DT46");
        assert_eq!(srv6_behavior_name(SRV6_BEHAVIOR_END_DT6), "End.DT6");
        assert_eq!(srv6_behavior_name(SRV6_BEHAVIOR_END_DT4), "End.DT4");
        assert_eq!(srv6_behavior_name(0x1234), "0x1234");
        let usid: Vec<_> = (60..=68).map(srv6_behavior_name).collect();
        assert_eq!(
            usid,
            [
                "uDX6", "uDX4", "uDT6", "uDT4", "uDT46", "uDX2", "uDX2V", "uDT2U", "uDT2M"
            ]
        );
    }

    /// A self-originated route shows its weight, the AIGP metric, and the
    /// SRv6 SID labelled "Local SID" with the decoded endpoint behavior.
    #[test]
    fn detail_originated_shows_local_sid_weight_and_aigp() {
        let view = test_view();
        let mut out = String::new();
        write_bgp_entry_detail(
            &mut out,
            &view,
            "2001:db8:ff00:2::/64",
            &[srv6_rib(BgpRibType::Originated, 32768)],
        )
        .unwrap();

        assert!(
            out.contains("BGP routing table entry for 2001:db8:ff00:2::/64"),
            "header missing:\n{out}"
        );
        assert!(out.contains("weight 32768"), "weight missing:\n{out}");
        assert!(out.contains("AIGP metric: 50"), "AIGP missing:\n{out}");
        assert!(
            out.contains("Local SID: 2001:dead:8:0:2:: (End.DT46)"),
            "Local SID missing:\n{out}"
        );
    }

    /// A learned route labels the same SID "Remote SID" (it belongs to
    /// the originating PE, not us).
    #[test]
    fn detail_received_shows_remote_sid() {
        let view = test_view();
        let mut out = String::new();
        write_bgp_entry_detail(
            &mut out,
            &view,
            "2001:db8:ff00:2::/64",
            &[srv6_rib(BgpRibType::IBGP, 0)],
        )
        .unwrap();

        assert!(
            out.contains("Remote SID: 2001:dead:8:0:2:: (End.DT46)"),
            "Remote SID missing:\n{out}"
        );
    }

    /// A path with an IGP cost to its next hop shows it; one without
    /// shows nothing.
    #[test]
    fn detail_shows_the_igp_metric_when_there_is_one() {
        let view = test_view();
        let mut far = srv6_rib(BgpRibType::IBGP, 0);
        far.igp_metric = 30;
        let mut out = String::new();
        write_bgp_entry_detail(&mut out, &view, "2001:db8:ff00:2::/64", &[far]).unwrap();
        assert!(
            out.contains(", IGP metric 30"),
            "IGP metric missing:\n{out}"
        );

        let near = srv6_rib(BgpRibType::IBGP, 0);
        let mut out = String::new();
        write_bgp_entry_detail(&mut out, &view, "2001:db8:ff00:2::/64", &[near]).unwrap();
        // (The fixture's "AIGP metric" line is another attribute.)
        assert!(
            !out.contains(", IGP metric"),
            "no IGP metric expected:\n{out}"
        );
    }

    /// The best path says why it won; the other paths say nothing.
    #[test]
    fn detail_names_the_reason_on_the_best_path_only() {
        let view = test_view();
        let mut best = srv6_rib(BgpRibType::IBGP, 0);
        best.best_path = true;
        best.best_reason = crate::bgp::route::Reason::PeerAddress;
        let mut other = srv6_rib(BgpRibType::IBGP, 0);
        other.best_reason = crate::bgp::route::Reason::NotSelected;
        let mut out = String::new();
        write_bgp_entry_detail(&mut out, &view, "2001:db8:ff00:2::/64", &[other, best]).unwrap();

        assert_eq!(
            out.matches("Reason:").count(),
            1,
            "one Reason: line, the best path's:\n{out}"
        );
        assert!(
            out.contains("    Reason: lowest peer address"),
            "the best path's reason:\n{out}"
        );
    }

    // --- MUP (SAFI 85) show rendering ------------------------------------

    fn ecv(high: u8, low: u8, val: [u8; 6]) -> ExtCommunityValue {
        ExtCommunityValue {
            high_type: high,
            low_type: low,
            val,
        }
    }

    fn mup_rib(nexthop: std::net::IpAddr, weight: u32, ecoms: &[ExtCommunityValue]) -> BgpRib {
        let mut attr = BgpAttr::new();
        attr.nexthop = Some(match nexthop {
            std::net::IpAddr::V4(a) => BgpNexthop::Ipv4(a),
            std::net::IpAddr::V6(a) => BgpNexthop::Ipv6(a),
        });
        if !ecoms.is_empty() {
            attr.ecom = Some(ExtCommunity(ecoms.iter().cloned().collect()));
        }
        BgpRib::new(
            0,
            Ipv4Addr::new(10, 0, 0, 1),
            BgpRibType::IBGP,
            0,
            weight,
            &attr,
            None,
            None,
            false,
        )
    }

    #[test]
    fn render_mup_vrfs_lists_configured_services() {
        use super::super::inst::RibKnownVrf;
        use super::super::vrf_config::{
            BgpVrfConfig, BgpVrfMobileUplane, MupRouteBinding, MupSrv6Direction,
        };
        use std::collections::BTreeMap;
        let mup_binding = |ni: &str| MupRouteBinding {
            network_instance: Some(ni.to_string()),
            mup_ext_comm: None,
        };
        let n3 = BgpVrfConfig {
            rd: Some("65000:1".parse().unwrap()),
            mobile_uplane: BgpVrfMobileUplane {
                routes: [(MupSrv6Direction::Decapsulation, mup_binding("core-ni"))]
                    .into_iter()
                    .collect(),
                segment: None,
                mup_ext_comm: None,
                interwork_prefix: None,
                interwork_lookup_ni: None,
                dataplane: Default::default(),
            },
            ..Default::default()
        };
        let n6 = BgpVrfConfig {
            rd: Some("65000:2".parse().unwrap()),
            mobile_uplane: BgpVrfMobileUplane {
                routes: [(MupSrv6Direction::Encapsulation, mup_binding("access-ni"))]
                    .into_iter()
                    .collect(),
                segment: None,
                mup_ext_comm: None,
                interwork_prefix: None,
                interwork_lookup_ni: None,
                dataplane: Default::default(),
            },
            ..Default::default()
        };
        // A dual-direction VRF (single-N6 UPF, issue #1947) renders both
        // bindings on one line, st1 before st2.
        let mobile = BgpVrfConfig {
            rd: Some("65000:3".parse().unwrap()),
            mobile_uplane: BgpVrfMobileUplane {
                routes: [
                    (MupSrv6Direction::Encapsulation, mup_binding("internet")),
                    (MupSrv6Direction::Decapsulation, mup_binding("internet")),
                ]
                .into_iter()
                .collect(),
                segment: None,
                mup_ext_comm: None,
                interwork_prefix: None,
                interwork_lookup_ni: None,
                dataplane: Default::default(),
            },
            ..Default::default()
        };
        let mut vrfs: BTreeMap<String, BgpVrfConfig> = BTreeMap::new();
        vrfs.insert("N3".to_string(), n3);
        vrfs.insert("N6".to_string(), n6);
        vrfs.insert("mobile".to_string(), mobile);

        // The export RTs now come from `rib_known_vrfs` (the top-level
        // `vrf <name> mup route-target export`).
        let mut rib_known_vrfs: BTreeMap<String, RibKnownVrf> = BTreeMap::new();
        rib_known_vrfs.insert(
            "N3".to_string(),
            RibKnownVrf {
                mup_export_rts: ["65000:100".parse().unwrap()].into_iter().collect(),
                ..Default::default()
            },
        );
        rib_known_vrfs.insert(
            "N6".to_string(),
            RibKnownVrf {
                mup_export_rts: ["65000:200".parse().unwrap()].into_iter().collect(),
                ..Default::default()
            },
        );

        let out = render_mup_vrfs(&vrfs, &rib_known_vrfs).unwrap();
        assert!(out.contains("MUP VRFs:"));
        assert!(
            out.contains("N3: rd=65000:1 decap/ST2 ni=core-ni dataplane=end-dt46 route-targets=1")
        );
        assert!(
            out.contains(
                "N6: rd=65000:2 encap/ST1 ni=access-ni dataplane=end-dt46 route-targets=1"
            )
        );
        assert!(
            out.contains(
                "mobile: rd=65000:3 encap/ST1 ni=internet decap/ST2 ni=internet \
                 dataplane=end-dt46 route-targets=0"
            ),
            "dual-direction VRF renders both bindings: {out}"
        );

        // No mup config anywhere → empty section.
        let empty: BTreeMap<String, BgpVrfConfig> = BTreeMap::new();
        let empty_rib: BTreeMap<String, RibKnownVrf> = BTreeMap::new();
        assert!(render_mup_vrfs(&empty, &empty_rib).unwrap().is_empty());
    }

    /// End-to-end render of the MUP Loc-RIB table: exercises
    /// `LocalRibMupTable::update`/best-path and the `show bgp mup`
    /// route-table body against the documented mockup shape.
    #[test]
    fn render_mup_table_matches_mockup_shape() {
        use std::net::IpAddr;
        let mut tables: std::collections::BTreeMap<
            RouteDistinguisher,
            super::super::route::LocalRibMupTable,
        > = std::collections::BTreeMap::new();
        let nh6: IpAddr = "fc00::30".parse().unwrap();
        let nh4: IpAddr = "10.10.10.1".parse().unwrap();
        let rt_2_3 = ecv(0x00, 0x02, [0x00, 0x02, 0x00, 0x00, 0x00, 0x03]);
        let rt_9_9 = ecv(0x00, 0x02, [0x00, 0x09, 0x00, 0x00, 0x00, 0x09]);
        let mup_ec = ecv(0x0c, 0x00, [0x00, 0x01, 0x00, 0x00, 0x00, 0x3d]);

        // All four route types share one RD, so they land in a single per-RD
        // inner table and the display order is driven purely by `MupPrefix`
        // Ord (DSD -> ISD -> ST1 -> ST2). (Across *different* RDs the table is
        // RD-major, like `show bgp evpn`; that is covered by the resolve test.)
        let rd = "65000:1";
        {
            let mut insert = |route: &MupRoute, mut rib: BgpRib| {
                let (rd, prefix) = MupPrefix::from_route(route);
                // Carry an ST1's off-key fields on the path, as the live
                // receive path (`route_mup_update`) does, so the render shows
                // the TEID/QFI/endpoint.
                rib.mup_st1 = route.st1_fields();
                let _ = tables.entry(rd).or_default().update(prefix, rib);
            };
            insert(
                &MupRoute::Isd {
                    id: 0,
                    arch: MupArchitectureType::Gpp5g,
                    rd: rd.parse().unwrap(),
                    prefix: "20.0.3.0/24".parse().unwrap(),
                },
                mup_rib(nh6, 0, &[rt_2_3]),
            );
            insert(
                &MupRoute::Dsd {
                    id: 0,
                    arch: MupArchitectureType::Gpp5g,
                    rd: rd.parse().unwrap(),
                    address: "1.1.1.99".parse().unwrap(),
                },
                mup_rib(nh6, 0, &[mup_ec]),
            );
            insert(
                &MupRoute::T1st {
                    id: 0,
                    arch: MupArchitectureType::Gpp5g,
                    rd: rd.parse().unwrap(),
                    prefix: "2001:db8:cafe::5/128".parse().unwrap(),
                    teid: 601,
                    qfi: 9,
                    endpoint: "20.0.3.99".parse().unwrap(),
                    source: Some("20.0.1.1".parse().unwrap()),
                },
                mup_rib(nh6, 32768, &[rt_9_9]),
            );
            insert(
                &MupRoute::T2st {
                    id: 0,
                    arch: MupArchitectureType::Gpp5g,
                    rd: rd.parse().unwrap(),
                    endpoint: "20.0.1.1".parse().unwrap(),
                    endpoint_len: 64,
                    teid: 600,
                },
                mup_rib(nh4, 32768, &[]),
            );
        }

        let out = render_mup_table(&tables, false).unwrap();

        // Grouped DSD -> ISD -> ST1 -> ST2 by MupPrefix Ord.
        let dsd = out.find("[DSD]").expect("DSD line");
        let isd = out.find("[ISD]").expect("ISD line");
        let st1 = out.find("[ST1]").expect("ST1 line");
        let st2 = out.find("[ST2]").expect("ST2 line");
        assert!(
            dsd < isd && isd < st1 && st1 < st2,
            "route-type ordering:\n{out}"
        );

        assert!(out.contains("[ISD][65000:1][20.0.3.0/24]"), "{out}");
        assert!(out.contains("[DSD][65000:1][1.1.1.99]"), "{out}");
        assert!(
            out.contains(
                "[ST1][65000:1][ue=2001:db8:cafe::5/128][teid=601][qfi=9][ep=20.0.3.99:src=20.0.1.1]"
            ),
            "{out}"
        );
        assert!(
            out.contains("[ST2][65000:1][ep=20.0.1.1][teid=600]"),
            "{out}"
        );

        // Next-hop, weight, route-target and MUP ext-comm hex.
        assert!(out.contains("next-hop fc00::30  weight 0"), "{out}");
        assert!(out.contains("next-hop 10.10.10.1  weight 32768"), "{out}");
        assert!(out.contains("rt:2:3"), "{out}");
        assert!(out.contains("rt:9:9"), "{out}");
        // MUP Extended Community sub-type 0x00 (Direct segment ID) renders
        // as `mup:<2:4>`: 0x0001:0x0000003d = mup:1:61.
        assert!(out.contains("mup:1:61"), "{out}");
    }

    /// On an interwork (SRGW) node, a received ST2 resolves to a received
    /// DSD (Direct segment) sharing the same MUP Extended Community
    /// (Direct-segment id), and `show bgp mup` prints the End.DT46 segment
    /// the uplink tunnel forwards into. Without the interwork gate, no
    /// resolution line is shown.
    #[test]
    fn render_mup_table_resolves_st2_to_direct_segment() {
        use std::net::{IpAddr, Ipv4Addr};
        let mut tables: std::collections::BTreeMap<
            RouteDistinguisher,
            super::super::route::LocalRibMupTable,
        > = std::collections::BTreeMap::new();
        // Direct-segment id 1:2 (MUP Ext-Comm 0x0c/0x00), shared DSD<->ST2.
        let seg = ecv(0x0c, 0x00, [0x00, 0x01, 0x00, 0x00, 0x00, 0x02]);

        // A received DSD carrying segment id 1:2 + an End.DT46 SID.
        let mut dsd_attr = BgpAttr::new();
        dsd_attr.nexthop = Some(BgpNexthop::Ipv6("fc00::1".parse().unwrap()));
        dsd_attr.ecom = Some(ExtCommunity([seg.clone()].into_iter().collect()));
        dsd_attr.prefix_sid = Some(super::super::inst::srv6_l3_service_prefix_sid(
            "fcbb:bbbb:1:40::".parse().unwrap(),
            None,
            bgp_packet::SRV6_BEHAVIOR_END_DT46,
        ));
        let dsd_rib = BgpRib::new(
            0,
            Ipv4Addr::new(10, 0, 0, 1),
            BgpRibType::IBGP,
            0,
            0,
            &dsd_attr,
            None,
            None,
            false,
        );
        let (dsd_rd, dsd_prefix) = MupPrefix::from_route(&MupRoute::Dsd {
            id: 0,
            arch: MupArchitectureType::Gpp5g,
            rd: "65001:1".parse().unwrap(),
            address: "10.0.0.1".parse().unwrap(),
        });
        let _ = tables
            .entry(dsd_rd)
            .or_default()
            .update(dsd_prefix, dsd_rib);

        // A received ST2 carrying the same segment id 1:2 (no SID of its own).
        let st2_rib = mup_rib("fc00::2".parse::<IpAddr>().unwrap(), 0, &[seg]);
        let (st2_rd, st2_prefix) = MupPrefix::from_route(&MupRoute::T2st {
            id: 0,
            arch: MupArchitectureType::Gpp5g,
            rd: "65001:2".parse().unwrap(),
            endpoint: "127.0.0.8".parse().unwrap(),
            endpoint_len: 64,
            teid: 2,
        });
        let _ = tables
            .entry(st2_rd)
            .or_default()
            .update(st2_prefix, st2_rib);

        // Not an interwork node: no resolution shown.
        let plain = render_mup_table(&tables, false).unwrap();
        assert!(!plain.contains("resolved"), "{plain}");

        // Interwork node: the ST2 resolves to the DSD's End.DT46 segment.
        let out = render_mup_table(&tables, true).unwrap();
        assert!(
            out.contains(
                "resolved mup:1:2 -> End.DT46 fcbb:bbbb:1:40:: (via [DSD][65001:1][10.0.0.1])"
            ),
            "{out}"
        );
    }

    /// On an interwork node, a selected ST1 whose UE prefix is covered by a
    /// received ISD's advertised prefix resolves to that ISD's End.DT46
    /// segment (the encap the UE-bound traffic takes). A UE outside the ISD
    /// prefix does not resolve, and resolution is only shown when the caller
    /// opts in (`resolve_segments`).
    #[test]
    fn render_mup_table_resolves_st1_to_isd_segment() {
        use std::net::{IpAddr, Ipv4Addr};
        let mut tables: std::collections::BTreeMap<
            RouteDistinguisher,
            super::super::route::LocalRibMupTable,
        > = std::collections::BTreeMap::new();

        // A received ISD advertising the gNB N3 network 10.0.0.0/24 + an
        // End.DT46 SID.
        let mut isd_attr = BgpAttr::new();
        isd_attr.nexthop = Some(BgpNexthop::Ipv6("fcbb:bbbb:1::".parse().unwrap()));
        isd_attr.prefix_sid = Some(super::super::inst::srv6_l3_service_prefix_sid(
            "fcbb:bbbb:1:40::".parse().unwrap(),
            None,
            bgp_packet::SRV6_BEHAVIOR_END_DT46,
        ));
        let isd_rib = BgpRib::new(
            0,
            Ipv4Addr::new(10, 0, 0, 1),
            BgpRibType::IBGP,
            0,
            32768,
            &isd_attr,
            None,
            None,
            false,
        );
        let (isd_rd, isd_prefix) = MupPrefix::from_route(&MupRoute::Isd {
            id: 0,
            arch: MupArchitectureType::Gpp5g,
            rd: "65501:10".parse().unwrap(),
            prefix: "10.0.0.0/24".parse().unwrap(),
        });
        let _ = tables
            .entry(isd_rd)
            .or_default()
            .update(isd_prefix, isd_rib);

        // An ST1 whose gNB endpoint (10.0.0.9) falls inside the ISD prefix —
        // the UE (10.60.1.5/32) is a different network and is not the key.
        let mut st1_in = mup_rib("fc00::9".parse::<IpAddr>().unwrap(), 32768, &[]);
        let route_in = MupRoute::T1st {
            id: 0,
            arch: MupArchitectureType::Gpp5g,
            rd: "65501:10".parse().unwrap(),
            prefix: "10.60.1.5/32".parse().unwrap(),
            teid: 1,
            qfi: 9,
            endpoint: "10.0.0.9".parse().unwrap(),
            source: None,
        };
        // The gNB endpoint is off the ST1 key (§3.2.1); it rides on the path.
        st1_in.mup_st1 = route_in.st1_fields();
        let (rd_in, p_in) = MupPrefix::from_route(&route_in);
        let _ = tables.entry(rd_in).or_default().update(p_in, st1_in);

        // An ST1 whose gNB endpoint (10.70.0.9) is outside the ISD prefix,
        // even though its UE happens to sit in a nearby network.
        let mut st1_out = mup_rib("fc00::a".parse::<IpAddr>().unwrap(), 32768, &[]);
        let route_out = MupRoute::T1st {
            id: 0,
            arch: MupArchitectureType::Gpp5g,
            rd: "65501:10".parse().unwrap(),
            prefix: "10.60.2.5/32".parse().unwrap(),
            teid: 2,
            qfi: 9,
            endpoint: "10.70.0.9".parse().unwrap(),
            source: None,
        };
        st1_out.mup_st1 = route_out.st1_fields();
        let (rd_out, p_out) = MupPrefix::from_route(&route_out);
        let _ = tables.entry(rd_out).or_default().update(p_out, st1_out);

        // Not opted in: no resolution shown.
        let plain = render_mup_table(&tables, false).unwrap();
        assert!(!plain.contains("resolved"), "{plain}");

        // Opted in: the ST1 whose endpoint is in-range resolves to the ISD's
        // End.DT46 segment (keyed on the endpoint); the installed / shown
        // destination is the UE prefix, not the endpoint. The out-of-range
        // endpoint does not resolve.
        let out = render_mup_table(&tables, true).unwrap();
        assert!(
            out.contains(
                "resolved 10.60.1.5/32 (endpoint 10.0.0.9) -> End.DT46 fcbb:bbbb:1:40:: (via [ISD][65501:10][10.0.0.0/24])"
            ),
            "{out}"
        );
        // The out-of-range ST1 (endpoint 10.70.0.9, UE 10.60.2.5) resolves
        // to nothing (10.70.0.9 still appears in its own [ST1] NLRI line, so
        // assert on the absence of a *resolved* line for its UE).
        assert!(!out.contains("resolved 10.60.2.5"), "{out}");
    }

    /// An ISD may carry a split End.DT4 + End.DT6 SID pair instead of one
    /// End.DT46. Every SID gets its own display line, and the ST1→ISD
    /// resolution picks the SID that can decap the UE prefix's family — an
    /// ISD without a family-compatible SID is skipped even when it is the
    /// most-specific covering one, letting a wider compatible ISD win.
    #[test]
    fn render_mup_table_multi_sid_isd_resolves_by_ue_family() {
        use std::net::{IpAddr, Ipv4Addr};
        let mut tables: std::collections::BTreeMap<
            RouteDistinguisher,
            super::super::route::LocalRibMupTable,
        > = std::collections::BTreeMap::new();

        let isd_rib_with = |sids: Vec<Srv6SidInfo>| {
            let mut attr = BgpAttr::new();
            attr.nexthop = Some(BgpNexthop::Ipv6("fcbb:bbbb:1::".parse().unwrap()));
            attr.prefix_sid = Some(PrefixSid {
                tlvs: vec![PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
                    sids,
                    ..Default::default()
                })],
            });
            BgpRib::new(
                0,
                Ipv4Addr::new(10, 0, 0, 1),
                BgpRibType::IBGP,
                0,
                0,
                &attr,
                None,
                None,
                false,
            )
        };

        // The wide ISD (10.0.0.0/24) carries the split DT4 + DT6 pair.
        let wide = isd_rib_with(vec![
            Srv6SidInfo::new(
                "fcbb:aaaa::4".parse().unwrap(),
                0,
                SRV6_BEHAVIOR_END_DT4,
                None,
            ),
            Srv6SidInfo::new(
                "fcbb:aaaa::6".parse().unwrap(),
                0,
                SRV6_BEHAVIOR_END_DT6,
                None,
            ),
        ]);
        let (rd, p) = MupPrefix::from_route(&MupRoute::Isd {
            id: 0,
            arch: MupArchitectureType::Gpp5g,
            rd: "65501:10".parse().unwrap(),
            prefix: "10.0.0.0/24".parse().unwrap(),
        });
        let _ = tables.entry(rd).or_default().update(p, wide);

        // The narrow ISD (10.0.0.8/29, more specific, covers the endpoint
        // too) is DT4-only: it must win the v4 UE and lose the v6 UE.
        let narrow = isd_rib_with(vec![Srv6SidInfo::new(
            "fcbb:cccc::4".parse().unwrap(),
            0,
            SRV6_BEHAVIOR_END_DT4,
            None,
        )]);
        let (rd, p) = MupPrefix::from_route(&MupRoute::Isd {
            id: 0,
            arch: MupArchitectureType::Gpp5g,
            rd: "65501:11".parse().unwrap(),
            prefix: "10.0.0.8/29".parse().unwrap(),
        });
        let _ = tables.entry(rd).or_default().update(p, narrow);

        // A v4 UE and a v6 UE behind the same gNB endpoint (10.0.0.9 — in
        // both ISD prefixes; the v6 UE with a v4 endpoint is the mixed-AFI
        // shape).
        for (ue, teid) in [("10.60.1.5/32", 1u32), ("2001:db8:cafe::5/128", 2)] {
            let route = MupRoute::T1st {
                id: 0,
                arch: MupArchitectureType::Gpp5g,
                rd: "65501:12".parse().unwrap(),
                prefix: ue.parse().unwrap(),
                teid,
                qfi: 9,
                endpoint: "10.0.0.9".parse().unwrap(),
                source: None,
            };
            let mut rib = mup_rib("fc00::9".parse::<IpAddr>().unwrap(), 32768, &[]);
            rib.mup_st1 = route.st1_fields();
            let (rd, p) = MupPrefix::from_route(&route);
            let _ = tables.entry(rd).or_default().update(p, rib);
        }

        let out = render_mup_table(&tables, true).unwrap();
        // Both SIDs of the split pair are displayed, not just the first.
        assert!(out.contains("Remote SID fcbb:aaaa::4 (End.DT4)"), "{out}");
        assert!(out.contains("Remote SID fcbb:aaaa::6 (End.DT6)"), "{out}");
        // v4 UE → the most-specific covering ISD's DT4.
        assert!(
            out.contains(
                "resolved 10.60.1.5/32 (endpoint 10.0.0.9) -> End.DT4 fcbb:cccc::4 (via [ISD][65501:11][10.0.0.8/29])"
            ),
            "{out}"
        );
        // v6 UE → the DT4-only narrow ISD is skipped; the wide ISD's DT6
        // wins instead of a family-mismatched install.
        assert!(
            out.contains(
                "resolved 2001:db8:cafe::5/128 (endpoint 10.0.0.9) -> End.DT6 fcbb:aaaa::6 (via [ISD][65501:10][10.0.0.0/24])"
            ),
            "{out}"
        );
    }

    #[test]
    fn mup_c_session_render_shows_all_pfcp_fields() {
        use crate::mup_c::session::MupSession;
        let mut sessions = std::collections::BTreeMap::new();
        sessions.insert(
            1u64,
            MupSession {
                seid: 1,
                cp_seid: 0xdead_beef,
                peer: "10.0.0.1:8805".parse().unwrap(),
                ue_ipv4: Some("192.0.2.5".parse().unwrap()),
                ue_ipv6: None,
                teid: 0x1234_5678,
                endpoint: Some("10.0.0.9".parse().unwrap()),
                core_teid: 0x8765_4321,
                core_endpoint: Some("10.9.0.1".parse().unwrap()),
                network_instance: Some("internet.apn".to_string()),
                qfi: Some(9),
            },
        );
        let out = render_mup_c_sessions(&sessions).unwrap();
        // Every captured PFCP field is rendered — including the fields the old
        // 6-column table dropped (CP-SEID, peer, and the whole core/N6 side).
        for needle in [
            "PFCP sessions (1)",
            "SEID 1",
            "CP-SEID 0x00000000deadbeef",
            "peer 10.0.0.1:8805",
            "UE address        192.0.2.5",
            "Network-Instance  internet.apn",
            "QFI               9",
            "Access (N3/ST1)   TEID 0x12345678  endpoint 10.0.0.9",
            "Core   (N6/ST2)   TEID 0x87654321  endpoint 10.9.0.1",
        ] {
            assert!(out.contains(needle), "missing {needle:?} in:\n{out}");
        }
    }

    #[test]
    fn mup_c_session_render_v6_ue_and_placeholders() {
        use crate::mup_c::session::MupSession;
        // An IPv6 UE, no QFI, no Network Instance, and no core-side F-TEID:
        // the absent fields render as "-", the empty core TEID as 0x00000000.
        let mut sessions = std::collections::BTreeMap::new();
        sessions.insert(
            7u64,
            MupSession {
                seid: 7,
                cp_seid: 0,
                peer: "[2001:db8::1]:8805".parse().unwrap(),
                ue_ipv4: None,
                ue_ipv6: Some("2001:db8::5".parse().unwrap()),
                teid: 0x0000_0001,
                endpoint: Some("10.0.0.9".parse().unwrap()),
                core_teid: 0,
                core_endpoint: None,
                network_instance: None,
                qfi: None,
            },
        );
        let out = render_mup_c_sessions(&sessions).unwrap();
        for needle in [
            "UE address        2001:db8::5",
            "Network-Instance  -",
            "QFI               -",
            "Core   (N6/ST2)   TEID 0x00000000  endpoint -",
        ] {
            assert!(out.contains(needle), "missing {needle:?} in:\n{out}");
        }
    }

    #[test]
    fn format_mup_ecom_value_rt_and_direct_segment() {
        assert_eq!(
            format_mup_ecom_value(&ecv(0x00, 0x02, [0x00, 0x09, 0x00, 0x00, 0x00, 0x09])),
            "rt:9:9"
        );
        // MUP Extended Community sub-type 0x00 = Direct segment ID, shown
        // as `mup:<2:4>` (0x0001:0x0000003d = mup:1:61).
        assert_eq!(
            format_mup_ecom_value(&ecv(0x0c, 0x00, [0x00, 0x01, 0x00, 0x00, 0x00, 0x3d])),
            "mup:1:61"
        );
        // An unrecognized MUP sub-type still falls back to raw hex.
        assert_eq!(
            format_mup_ecom_value(&ecv(0x0c, 0x01, [0x00, 0x01, 0x00, 0x00, 0x00, 0x3d])),
            "0x0c0100010000003d"
        );
    }
}

/// One row of `show evpn vni all`: a VNI this node participates in, drawn
/// from any of its sources — a kernel VXLAN device (`local_vxlans`), a
/// configured MPLS EVI (`evpn_evis`), a VRF's symmetric-IRB L3VNI, or
/// remote Type-3 IMET state (`evpn_flood`). Shared by the text and JSON
/// renderers so both views come from one collection pass.
#[derive(Serialize)]
struct EvpnVniJson {
    vni: u32,
    /// `"L2"`, or `"L3"` when some VRF uses this VNI as its EVPN
    /// symmetric-IRB L3VNI.
    #[serde(rename = "type")]
    vni_type: &'static str,
    /// True when a kernel VXLAN device has this VNI registered.
    kernel: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_vtep: Option<String>,
    /// The auto-derived Type-1 RD (`router-id:vni`, RFC 8365 §5.1.2).
    /// Absent when the router-id is unset or the VNI exceeds 16 bits.
    #[serde(skip_serializing_if = "Option::is_none")]
    rd: Option<String>,
    /// The auto-derived route target (`as:vni`) — import and export are
    /// the same value.
    route_target: String,
    local_macs: usize,
    remote_macs: usize,
    remote_vteps: Vec<String>,
    tenant_vrf: String,
}

#[derive(Serialize)]
struct EvpnVniAllJson {
    advertise_all_vni: bool,
    bum_flooding: &'static str,
    num_l2_vnis: usize,
    num_l3_vnis: usize,
    vnis: Vec<EvpnVniJson>,
}

/// The human name of the configured BUM flooding mechanism.
fn evpn_bum_flooding_label(bgp: &Bgp) -> &'static str {
    use super::inst::{AssistedReplicationRole, EvpnBumTunnel};
    match bgp.local_rib.evpn_flood.bum_tunnel {
        EvpnBumTunnel::IngressReplication => match bgp.local_rib.evpn_flood.role {
            AssistedReplicationRole::Replicator => "Assisted replication (replicator)",
            AssistedReplicationRole::Leaf => "Assisted replication (leaf)",
            AssistedReplicationRole::None => "Head-end replication",
        },
        EvpnBumTunnel::SrMplsP2mp => "SR-MPLS P2MP replication tree",
        EvpnBumTunnel::SrV6P2mp => "SRv6 P2MP replication tree",
    }
}

/// Remote MACs per VNI: selected Type-2 paths we did not originate,
/// deduplicated by MAC (one MAC may appear under several RDs during a
/// move or with multihoming) and bucketed by the VNI the import path
/// installs them in.
pub(super) fn evpn_remote_macs(bgp: &Bgp) -> std::collections::BTreeSet<(u32, [u8; 6])> {
    let mut remote_macs = std::collections::BTreeSet::new();
    for table in bgp.local_rib.evpn.values() {
        for (prefix, rib) in table.selected.iter() {
            let EvpnPrefix::MacIp { mac, .. } = prefix else {
                continue;
            };
            if rib.is_originated() {
                continue;
            }
            if let Some(vni) = super::route::macip_kernel_vni(rib) {
                remote_macs.insert((vni, *mac));
            }
        }
    }
    remote_macs
}

fn evpn_vni_all_view(bgp: &Bgp) -> EvpnVniAllJson {
    use std::collections::BTreeSet;

    // vni → tenant VRF name for VNIs serving as a VRF's symmetric-IRB
    // L3VNI (same predicate the Type-5 origination path uses).
    let l3vnis: BTreeMap<u32, &str> = bgp
        .vrfs
        .iter()
        .filter(|(_, c)| c.type5_vxlan())
        .filter_map(|(name, c)| c.l3vni.map(|vni| (vni, name.as_str())))
        .collect();

    // Union of every VNI this node knows about.
    let mut vnis: BTreeSet<u32> = bgp.local_vxlans.keys().copied().collect();
    vnis.extend(bgp.evpn_evis.keys().copied());
    vnis.extend(bgp.local_rib.evpn_flood.vnis());
    vnis.extend(l3vnis.keys().copied());

    let remote_macs = evpn_remote_macs(bgp);

    let rows: Vec<EvpnVniJson> = vnis
        .into_iter()
        .map(|vni| {
            let (vni_type, tenant_vrf) = match l3vnis.get(&vni) {
                Some(name) => ("L3", (*name).to_string()),
                None => ("L2", "default".to_string()),
            };
            let rd = (!bgp.router_id.is_unspecified())
                .then(|| super::route::rd_from_router_id_vni(bgp.router_id, vni))
                .flatten()
                .map(|rd| rd.to_string());
            EvpnVniJson {
                vni,
                vni_type,
                kernel: bgp.local_vxlans.contains_key(&vni),
                local_vtep: bgp.local_vxlans.get(&vni).map(|ip| ip.to_string()),
                rd,
                // Wire encoding truncates the ASN to 16 bits (Type-0 RT
                // with the low half of a 4-byte ASN) — display the value
                // actually advertised.
                route_target: format!("{}:{}", bgp.asn as u16, vni),
                local_macs: bgp
                    .local_fdb
                    .vni(vni)
                    .filter(|entry| entry.ip.is_none())
                    .count(),
                remote_macs: remote_macs.iter().filter(|(v, _)| *v == vni).count(),
                remote_vteps: bgp
                    .local_rib
                    .evpn_flood
                    .remote_vteps(vni)
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect(),
                tenant_vrf,
            }
        })
        .collect();

    EvpnVniAllJson {
        advertise_all_vni: bgp.advertise_all_vni,
        bum_flooding: evpn_bum_flooding_label(bgp),
        num_l2_vnis: rows.iter().filter(|r| r.vni_type == "L2").count(),
        num_l3_vnis: rows.iter().filter(|r| r.vni_type == "L3").count(),
        vnis: rows,
    }
}

fn format_evpn_vni_table(view: &EvpnVniAllJson) -> std::result::Result<String, std::fmt::Error> {
    let mut buf = String::new();
    writeln!(
        buf,
        "Advertise All VNI flag: {}",
        if view.advertise_all_vni {
            "Enabled"
        } else {
            "Disabled"
        }
    )?;
    writeln!(buf, "BUM flooding: {}", view.bum_flooding)?;
    writeln!(buf, "Number of L2 VNIs: {}", view.num_l2_vnis)?;
    writeln!(buf, "Number of L3 VNIs: {}", view.num_l3_vnis)?;
    if view.vnis.is_empty() {
        return Ok(buf);
    }
    writeln!(buf, "Flags: * - Kernel VXLAN device")?;
    writeln!(
        buf,
        "  {:<10} {:<4} {:<25} {:<22} {:<17} {:>10} {:>11} {:>13}  Tenant VRF",
        "VNI",
        "Type",
        "Local VTEP",
        "RD",
        "Import/Export RT",
        "#MACs(loc)",
        "#MACs(rem)",
        "#Remote VTEPs"
    )?;
    for row in view.vnis.iter() {
        let flag = if row.kernel { '*' } else { ' ' };
        writeln!(
            buf,
            "{flag} {:<10} {:<4} {:<25} {:<22} {:<17} {:>10} {:>11} {:>13}  {}",
            row.vni,
            row.vni_type,
            row.local_vtep.as_deref().unwrap_or("-"),
            row.rd.as_deref().unwrap_or("-"),
            row.route_target,
            row.local_macs,
            row.remote_macs,
            row.remote_vteps.len(),
            row.tenant_vrf
        )?;
    }
    Ok(buf)
}

fn show_evpn_vni_all(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let view = evpn_vni_all_view(bgp);
    if json {
        return Ok(serde_json::to_string_pretty(&view)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }
    format_evpn_vni_table(&view)
}

#[cfg(test)]
mod evpn_vni_show_tests {
    use super::*;

    fn sample_view() -> EvpnVniAllJson {
        EvpnVniAllJson {
            advertise_all_vni: true,
            bum_flooding: "Head-end replication",
            num_l2_vnis: 2,
            num_l3_vnis: 1,
            vnis: vec![
                EvpnVniJson {
                    vni: 10,
                    vni_type: "L2",
                    kernel: true,
                    local_vtep: Some("192.168.0.1".to_string()),
                    rd: Some("192.168.0.1:10".to_string()),
                    route_target: "65001:10".to_string(),
                    local_macs: 2,
                    remote_macs: 2,
                    remote_vteps: vec!["192.168.0.2".to_string()],
                    tenant_vrf: "default".to_string(),
                },
                // A remote-only VNI: IMET state arrived but no kernel
                // VXLAN device registers the VNI locally.
                EvpnVniJson {
                    vni: 20,
                    vni_type: "L2",
                    kernel: false,
                    local_vtep: None,
                    rd: Some("192.168.0.1:20".to_string()),
                    route_target: "65001:20".to_string(),
                    local_macs: 0,
                    remote_macs: 1,
                    remote_vteps: vec!["192.168.1.2".to_string()],
                    tenant_vrf: "default".to_string(),
                },
                EvpnVniJson {
                    vni: 4001,
                    vni_type: "L3",
                    kernel: true,
                    local_vtep: Some("2001:db8:ff::1".to_string()),
                    rd: Some("192.168.0.1:4001".to_string()),
                    route_target: "65001:4001".to_string(),
                    local_macs: 0,
                    remote_macs: 0,
                    remote_vteps: vec![],
                    tenant_vrf: "cust1".to_string(),
                },
            ],
        }
    }

    #[test]
    fn evpn_vni_table_renders_rows_and_flags() {
        let out = format_evpn_vni_table(&sample_view()).unwrap();
        for needle in [
            "Advertise All VNI flag: Enabled",
            "BUM flooding: Head-end replication",
            "Number of L2 VNIs: 2",
            "Number of L3 VNIs: 1",
            "Flags: * - Kernel VXLAN device",
        ] {
            assert!(out.contains(needle), "missing {needle:?} in:\n{out}");
        }
        // Kernel VNIs get the `*` flag; the remote-only one does not.
        assert!(out.contains("* 10         L2   192.168.0.1"), "{out}");
        assert!(out.contains("  20         L2   -"), "{out}");
        // The L3 row carries its tenant VRF and IPv6 VTEP.
        assert!(out.contains("* 4001       L3   2001:db8:ff::1"), "{out}");
        assert!(out.contains("cust1"), "{out}");
        // RD / RT columns.
        assert!(out.contains("192.168.0.1:10"), "{out}");
        assert!(out.contains("65001:10"), "{out}");
    }

    #[test]
    fn evpn_vni_table_empty_omits_table() {
        let view = EvpnVniAllJson {
            advertise_all_vni: false,
            bum_flooding: "Head-end replication",
            num_l2_vnis: 0,
            num_l3_vnis: 0,
            vnis: vec![],
        };
        let out = format_evpn_vni_table(&view).unwrap();
        assert!(out.contains("Advertise All VNI flag: Disabled"), "{out}");
        assert!(!out.contains("VNI        Type"), "{out}");
    }

    #[test]
    fn evpn_vni_json_shape() {
        let js = serde_json::to_value(sample_view()).unwrap();
        assert_eq!(js["advertise_all_vni"], true);
        assert_eq!(js["num_l2_vnis"], 2);
        let row = &js["vnis"][0];
        assert_eq!(row["vni"], 10);
        assert_eq!(row["type"], "L2");
        assert_eq!(row["kernel"], true);
        assert_eq!(row["local_vtep"], "192.168.0.1");
        assert_eq!(row["rd"], "192.168.0.1:10");
        assert_eq!(row["route_target"], "65001:10");
        assert_eq!(row["remote_vteps"][0], "192.168.0.2");
        // Absent optionals are omitted, not null.
        assert!(js["vnis"][1].get("local_vtep").is_none());
    }
}

fn show_bgp_rtcv4(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let mut buf = String::new();

    let peer = match neighbor_arg(bgp, &mut args) {
        Ok(peer) => peer,
        Err(error) if json => {
            let error = error.trim_start_matches("% ");
            return Ok(serde_json::json!({ "error": error }).to_string());
        }
        Err(error) => return Ok(error),
    };
    let name = peer.display_name();

    if json {
        let view = RtcJson {
            neighbor: name,
            ipv4: peer.rtcv4.iter().map(|rt| rt.to_string()).collect(),
            ipv6: peer.rtcv6.iter().map(|rt| rt.to_string()).collect(),
        };
        return Ok(serde_json::to_string_pretty(&view)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }

    if !peer.rtcv4.is_empty() {
        writeln!(buf, "IPv4 Route Target Constraints for {}", name)?;
        for rt in peer.rtcv4.iter() {
            writeln!(buf, " {}", rt)?;
        }
    }
    if !peer.rtcv6.is_empty() {
        writeln!(buf, "IPv6 Route Target Constraints for {}", name)?;
        for rt in peer.rtcv6.iter() {
            writeln!(buf, " {}", rt)?;
        }
    }

    Ok(buf)
}

#[derive(Serialize)]
struct RtcJson {
    neighbor: String,
    ipv4: Vec<String>,
    ipv6: Vec<String>,
}

#[derive(Serialize)]
struct BgpAttrEntryJson {
    refcnt: usize,
    store: String,
    /// The attribute set's text rendering (multi-line `Display`).
    attr: String,
}

#[derive(Serialize)]
struct BgpAttributesJson {
    total_entries: usize,
    active_entries: usize,
    main_entries: usize,
    shard_entries: usize,
    attributes: Vec<BgpAttrEntryJson>,
}

fn show_bgp_attributes(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    if json {
        let mut attributes = Vec::new();
        for (label, store) in [("main", &bgp.attr_store), ("shard", &bgp.shard.attr_store)] {
            for (attr, weak) in store.iter() {
                let refcnt = weak.strong_count();
                if refcnt > 0 {
                    attributes.push(BgpAttrEntryJson {
                        refcnt,
                        store: label.to_string(),
                        attr: format!("{}", attr),
                    });
                }
            }
        }
        let view = BgpAttributesJson {
            total_entries: bgp.attr_store.len() + bgp.shard.attr_store.len(),
            active_entries: bgp.attr_store.refcnt_all() + bgp.shard.attr_store.refcnt_all(),
            main_entries: bgp.attr_store.len(),
            shard_entries: bgp.shard.attr_store.len(),
            attributes,
        };
        return Ok(serde_json::to_string_pretty(&view)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }

    let mut buf = String::new();
    // Two stores since RIB sharding B.1: the main store (egress
    // encode + EVPN/flowspec/BGP-LS/VRF re-tag) and the shard store
    // (sharded-family RIB attributes). Report combined totals, then
    // dump each store's live entries under its own heading.
    writeln!(
        buf,
        "BGP Attribute Store: {} entries ({} active) [main {} / shard {}]",
        bgp.attr_store.len() + bgp.shard.attr_store.len(),
        bgp.attr_store.refcnt_all() + bgp.shard.attr_store.refcnt_all(),
        bgp.attr_store.len(),
        bgp.shard.attr_store.len(),
    )?;
    writeln!(buf)?;
    for (label, store) in [("main", &bgp.attr_store), ("shard", &bgp.shard.attr_store)] {
        for (attr, weak) in store.iter() {
            let refcnt = weak.strong_count();
            if refcnt > 0 {
                writeln!(buf, "Refcnt: {} ({})", refcnt, label)?;
                write!(buf, "{}", attr)?;
            }
        }
    }
    Ok(buf)
}

/// `show bgp vrf` — without args lists every committed
/// per-VRF block as a single table; with one arg (`show bgp
/// vrf NAME`) renders the same row plus the kernel-known
/// `table_id`, `ifindex`, RT sets, and the materialized peer
/// addresses.
///
/// Reads from global-side state only — `Bgp::vrfs` (the
/// committed `BgpVrfConfig` map), `Bgp::rib_known_vrfs` (the
/// kernel mirror), and `Bgp::vrf_registry` (the running task
/// handle with its allocated label and ILM ifindex). Per-peer
/// detail (FSM state, AdjRib stats) lives on the per-VRF tokio
/// task and isn't reachable from here; a future
/// `BgpGlobalMsg::VrfStatus` snapshot could mirror it.
fn show_bgp_vrf(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    if let Some(name) = args.string() {
        show_bgp_vrf_detail(bgp, &name, json)
    } else if json {
        show_bgp_vrf_list_json(bgp)
    } else {
        show_bgp_vrf_list_text(bgp)
    }
}

/// Handler for `show bgp vrf <name> {summary,neighbors}` reached
/// only when the manager did *not* redirect — i.e. no per-VRF BGP task
/// is registered for `<name>`. Running VRFs are intercepted by the
/// manager and dispatched into their own task; this just reports the
/// miss instead of leaving the request unanswered.
fn show_bgp_vrf_not_running(
    _bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let name = args.string().unwrap_or_default();
    if json {
        Ok(format!(
            "{{\"error\": \"BGP VRF {} is not running\"}}",
            name
        ))
    } else {
        Ok(format!("% BGP VRF {} is not running\n", name))
    }
}

#[derive(serde::Serialize)]
struct BgpVrfListRow {
    name: String,
    rd: Option<String>,
    label: Option<u32>,
    table_id: Option<u32>,
    peers: usize,
    running: bool,
}

fn show_bgp_vrf_list_text(bgp: &Bgp) -> std::result::Result<String, std::fmt::Error> {
    let mut buf = String::new();
    writeln!(
        buf,
        "{:<20} {:<14} {:>8} {:>8} {:>6} State",
        "VRF", "RD", "Label", "TableID", "Peers"
    )?;
    for (name, cfg) in &bgp.vrfs {
        let rd_str = cfg
            .rd
            .as_ref()
            .map(|r| r.to_string())
            .unwrap_or_else(|| "-".into());
        let kernel = bgp.rib_known_vrfs.get(name);
        let table_id = kernel
            .map(|k| k.table_id.to_string())
            .unwrap_or_else(|| "-".into());
        let handle = bgp.vrf_registry.get(name);
        let label = handle
            .map(|h| h.label.to_string())
            .unwrap_or_else(|| "-".into());
        let running = if handle.is_some() { "running" } else { "down" };
        writeln!(
            buf,
            "{:<20} {:<14} {:>8} {:>8} {:>6} {}",
            name,
            rd_str,
            label,
            table_id,
            cfg.neighbors.len(),
            running,
        )?;
    }
    if bgp.vrfs.is_empty() {
        writeln!(buf, "  (no VRFs configured)")?;
    }
    Ok(buf)
}

fn show_bgp_vrf_list_json(bgp: &Bgp) -> std::result::Result<String, std::fmt::Error> {
    let rows: Vec<BgpVrfListRow> = bgp
        .vrfs
        .iter()
        .map(|(name, cfg)| {
            let kernel = bgp.rib_known_vrfs.get(name);
            let handle = bgp.vrf_registry.get(name);
            BgpVrfListRow {
                name: name.clone(),
                rd: cfg.rd.as_ref().map(|r| r.to_string()),
                label: handle.map(|h| h.label),
                table_id: kernel.map(|k| k.table_id),
                peers: cfg.neighbors.len(),
                running: handle.is_some(),
            }
        })
        .collect();
    Ok(serde_json::to_string_pretty(&rows).unwrap_or_default())
}

#[derive(serde::Serialize)]
struct BgpVrfDetailJson {
    name: String,
    rd: Option<String>,
    label: Option<u32>,
    table_id: Option<u32>,
    ifindex: Option<u32>,
    router_id: Option<String>,
    ipv4_import_rts: Vec<String>,
    ipv4_export_rts: Vec<String>,
    evpn_import_rts: Vec<String>,
    evpn_export_rts: Vec<String>,
    neighbors: Vec<String>,
    running: bool,
}

fn show_bgp_vrf_detail(
    bgp: &Bgp,
    name: &str,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let Some(cfg) = bgp.vrfs.get(name) else {
        return Ok(format!("% VRF {name} not configured under router bgp\n"));
    };
    let kernel = bgp.rib_known_vrfs.get(name);
    let handle = bgp.vrf_registry.get(name);

    if json {
        let detail = BgpVrfDetailJson {
            name: name.to_string(),
            rd: cfg.rd.as_ref().map(|r| r.to_string()),
            label: handle.map(|h| h.label),
            table_id: kernel.map(|k| k.table_id),
            ifindex: kernel.map(|k| k.ifindex),
            router_id: cfg.router_id.map(|r| r.to_string()),
            ipv4_import_rts: kernel
                .map(|k| k.import_rts_v4.iter().map(|r| r.to_string()).collect())
                .unwrap_or_default(),
            ipv4_export_rts: kernel
                .map(|k| k.export_rts_v4.iter().map(|r| r.to_string()).collect())
                .unwrap_or_default(),
            evpn_import_rts: kernel
                .map(|k| k.evpn_import_rts.iter().map(|r| r.to_string()).collect())
                .unwrap_or_default(),
            evpn_export_rts: kernel
                .map(|k| k.evpn_export_rts.iter().map(|r| r.to_string()).collect())
                .unwrap_or_default(),
            neighbors: cfg.neighbors.keys().map(|a| a.to_string()).collect(),
            running: handle.is_some(),
        };
        return Ok(serde_json::to_string_pretty(&detail).unwrap_or_default());
    }

    let mut buf = String::new();
    writeln!(buf, "BGP VRF: {name}")?;
    writeln!(
        buf,
        "  Running:    {}",
        if handle.is_some() { "yes" } else { "no" }
    )?;
    writeln!(
        buf,
        "  Route Distinguisher: {}",
        cfg.rd
            .as_ref()
            .map(|r| r.to_string())
            .unwrap_or_else(|| "not configured".into())
    )?;
    writeln!(
        buf,
        "  Router ID:  {}",
        cfg.router_id
            .map(|r| r.to_string())
            .unwrap_or_else(|| "(global)".into())
    )?;
    writeln!(
        buf,
        "  MPLS Label: {}",
        handle
            .map(|h| h.label.to_string())
            .unwrap_or_else(|| "(unallocated)".into())
    )?;
    writeln!(
        buf,
        "  Kernel:     table-id={} ifindex={}",
        kernel
            .map(|k| k.table_id.to_string())
            .unwrap_or_else(|| "(unknown)".into()),
        kernel
            .map(|k| k.ifindex.to_string())
            .unwrap_or_else(|| "(unknown)".into()),
    )?;

    if let Some(k) = kernel {
        if !k.import_rts_v4.is_empty() {
            writeln!(buf, "  Import RTs (IPv4):")?;
            for rt in &k.import_rts_v4 {
                writeln!(buf, "    {rt}")?;
            }
        }
        if !k.export_rts_v4.is_empty() {
            writeln!(buf, "  Export RTs (IPv4):")?;
            for rt in &k.export_rts_v4 {
                writeln!(buf, "    {rt}")?;
            }
        }
        for (direction, rts) in [
            ("Import", &k.evpn_import_rts),
            ("Export", &k.evpn_export_rts),
        ] {
            if !rts.is_empty() {
                writeln!(buf, "  {direction} RTs (EVPN):")?;
                for rt in rts {
                    writeln!(buf, "    {rt}")?;
                }
            }
        }
    }

    if cfg.neighbors.is_empty() {
        writeln!(buf, "  Neighbors:  (none)")?;
    } else {
        writeln!(buf, "  Neighbors ({}):", cfg.neighbors.len())?;
        for (addr, nbr) in &cfg.neighbors {
            let remote_as = nbr
                .remote_as
                .map(|a| a.to_string())
                .unwrap_or_else(|| "?".into());
            writeln!(buf, "    {addr}  remote-as {remote_as}")?;
        }
    }
    Ok(buf)
}

// ---------------------------------------------------------------------
// `show bgp neighbor-group [NAME]`
// ---------------------------------------------------------------------

/// Map an [`AfiSafi`] to the zebra-rs config-layer token name used in
/// `zebra-afi-safi.yang` and `Args::afi_safi`.
pub(super) fn afi_safi_config_name(afi_safi: &AfiSafi) -> &'static str {
    match (afi_safi.afi, afi_safi.safi) {
        (Afi::Ip, Safi::Unicast) => "ipv4",
        (Afi::Ip6, Safi::Unicast) => "ipv6",
        (Afi::Ip, Safi::MplsVpn) => "vpnv4",
        (Afi::Ip6, Safi::MplsVpn) => "vpnv6",
        (Afi::Ip, Safi::Rtc) => "rtcv4",
        (Afi::Ip6, Safi::Rtc) => "rtcv6",
        (Afi::L2vpn, Safi::Evpn) => "evpn",
        (Afi::Ip, Safi::MplsLabel) => "label-v4",
        (Afi::Ip6, Safi::MplsLabel) => "label-v6",
        (Afi::Ip, Safi::Flowspec) => "flowspec-ipv4",
        (Afi::Ip6, Safi::Flowspec) => "flowspec-ipv6",
        (Afi::Ip, Safi::SrTePolicy) => "sr-policy-v4",
        (Afi::Ip6, Safi::SrTePolicy) => "sr-policy-v6",
        (Afi::LinkState, Safi::LinkState) => "link-state",
        _ => "unknown",
    }
}

/// One row of `show bgp neighbor-group` (list form). Captures the
/// configured fields plus a member-peer count to make the list useful
/// at a glance.
///
/// Note: keeps `afi_safi` as `BTreeMap<String, bool>` (enabled-only) —
/// the list view is a summary and the extra per-family detail (e.g.
/// `next_hop_self`) belongs to the detail view only.
#[derive(Serialize)]
struct BgpNeighborGroupListRow {
    name: String,
    remote_as: Option<u32>,
    members: usize,
    afi_safi: BTreeMap<String, bool>,
}

/// Detail view: configured fields plus the peer addresses that
/// reference this group. The `inherited_remote_as` flag echoes
/// `PeerConfig::remote_as_inherited` so consumers can see at a glance
/// whether the group actually supplied the asn or a per-peer override
/// won.
#[derive(Serialize)]
struct BgpNeighborGroupMember {
    address: String,
    remote_as: u32,
    inherited_remote_as: bool,
    state: String,
}

/// Per-family entry in the detail JSON `afi_safi` map — richer than
/// the list row's enabled-only bool because the detail view should
/// expose per-family knobs such as `next_hop_self`.
#[derive(Serialize)]
struct GroupAfiSafiDetail {
    enabled: bool,
    /// `null` when not configured, `true`/`false` when explicitly set.
    next_hop_self: Option<bool>,
}

/// JSON representation of the group's configured whole-session knobs.
/// Only `Some(...)` knobs are emitted (the struct itself is always
/// serialized — fields with `skip_serializing_if` are absent from the
/// output when `None`). `password` is represented as a boolean presence
/// flag so the secret is never echoed.
#[derive(Serialize)]
struct NeighborGroupKnobsJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    passive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    update_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_security: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ebgp_multihop: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_mss: Option<u16>,
    /// `true` = a password is configured; never serializes the secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disable_connected_check: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip_transparent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_in: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_out: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix_set_in: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix_set_out: Option<String>,
    /// Serializes as `{"mode":"count","count":N}` or `{"mode":"origin"}`
    /// (AllowAsIn's own Serialize derive).
    #[serde(skip_serializing_if = "Option::is_none")]
    allowas_in: Option<AllowAsIn>,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_override: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    route_server_client: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rpki_accept_state_community: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rpki_send_state_community: Option<bool>,
    /// Serializes as `{"all":bool,"replace_as":bool}`
    /// (RemovePrivateAs's own Serialize derive).
    #[serde(skip_serializing_if = "Option::is_none")]
    remove_private_as: Option<RemovePrivateAs>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enforce_first_as: Option<bool>,
    /// Serializes as `{"role":"customer","strict":bool}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    otc_local_role: Option<OtcLocalRoleJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    route_reflector_client: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct OtcLocalRoleJson {
    role: &'static str,
    strict: bool,
}

impl NeighborGroupKnobsJson {
    fn from_knobs(k: &InheritableKnobs) -> Self {
        Self {
            passive: k.passive,
            update_source: k.update_source.as_ref().map(|s| s.to_string()),
            port: k.port,
            ttl_security: k.ttl_security,
            ebgp_multihop: k.ebgp_multihop,
            tcp_mss: k.tcp_mss,
            password: k.password.as_ref().map(|_| true),
            disable_connected_check: k.disable_connected_check,
            ip_transparent: k.ip_transparent,
            policy_in: k.policy_in.clone(),
            policy_out: k.policy_out.clone(),
            prefix_set_in: k.prefix_set_in.clone(),
            prefix_set_out: k.prefix_set_out.clone(),
            allowas_in: k.allowas_in,
            as_override: k.as_override,
            route_server_client: k.route_server_client,
            rpki_accept_state_community: k.rpki_accept_state_community,
            rpki_send_state_community: k.rpki_send_state_community,
            remove_private_as: k.remove_private_as,
            enforce_first_as: k.enforce_first_as,
            otc_local_role: k.otc_local_role.map(|r| OtcLocalRoleJson {
                role: r.role.cli_name(),
                strict: r.strict,
            }),
            route_reflector_client: k.route_reflector_client,
        }
    }
}

#[derive(Serialize)]
struct BgpNeighborGroupDetail {
    name: String,
    remote_as: Option<u32>,
    /// Per-family detail: `{"enabled": bool, "next_hop_self": bool|null}`.
    /// The list-row view keeps a simpler `BTreeMap<String, bool>` for
    /// backwards compatibility; here we use the richer type.
    afi_safi: BTreeMap<String, GroupAfiSafiDetail>,
    knobs: NeighborGroupKnobsJson,
    members: Vec<BgpNeighborGroupMember>,
}

fn neighbor_group_members(bgp: &Bgp, name: &str) -> Vec<BgpNeighborGroupMember> {
    // `iter_all` so interface-keyed (IPv6 unnumbered) members appear;
    // their operator-facing identity is the interface name.
    let mut members: Vec<BgpNeighborGroupMember> = bgp
        .peers
        .iter_all()
        .filter_map(|(_, peer)| {
            if peer.config.neighbor_group.as_deref() == Some(name) {
                Some(BgpNeighborGroupMember {
                    address: peer.display_name(),
                    remote_as: peer.remote_as,
                    inherited_remote_as: peer.config.remote_as_inherited,
                    state: peer.state.to_str().to_string(),
                })
            } else {
                None
            }
        })
        .collect();
    // Stable order for golden-style diffs.
    members.sort_by(|a, b| a.address.cmp(&b.address));
    members
}

fn show_bgp_neighbor_group(
    bgp: &Bgp,
    mut args: Args,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    if let Some(name) = args.string() {
        show_bgp_neighbor_group_detail(bgp, &name, json)
    } else if json {
        show_bgp_neighbor_group_list_json(bgp)
    } else {
        show_bgp_neighbor_group_list_text(bgp)
    }
}

fn show_bgp_neighbor_group_list_text(bgp: &Bgp) -> std::result::Result<String, std::fmt::Error> {
    let mut buf = String::new();
    writeln!(buf, "{:<24} {:>10} {:>8}", "Name", "Remote-AS", "Members")?;
    if bgp.neighbor_groups.is_empty() {
        writeln!(buf, "  (no neighbor-groups configured)")?;
        return Ok(buf);
    }
    for (name, group) in &bgp.neighbor_groups {
        let asn = group
            .remote_as
            .map(|a| a.to_string())
            .unwrap_or_else(|| "-".into());
        let members = neighbor_group_members(bgp, name).len();
        writeln!(buf, "{:<24} {:>10} {:>8}", name, asn, members)?;
    }
    Ok(buf)
}

fn show_bgp_neighbor_group_list_json(bgp: &Bgp) -> std::result::Result<String, std::fmt::Error> {
    let rows: Vec<BgpNeighborGroupListRow> = bgp
        .neighbor_groups
        .iter()
        .map(|(name, group)| BgpNeighborGroupListRow {
            name: name.clone(),
            remote_as: group.remote_as,
            members: neighbor_group_members(bgp, name).len(),
            afi_safi: group
                .afi_safi
                .iter()
                .map(|(k, v)| (afi_safi_config_name(k).to_string(), v.enabled))
                .collect(),
        })
        .collect();
    Ok(serde_json::to_string_pretty(&rows).unwrap_or_default())
}

fn show_bgp_neighbor_group_detail(
    bgp: &Bgp,
    name: &str,
    json: bool,
) -> std::result::Result<String, std::fmt::Error> {
    let Some(group) = bgp.neighbor_groups.get(name) else {
        if json {
            return Ok(format!("{{\"error\": \"No such neighbor-group: {name}\"}}"));
        }
        return Ok(format!("% No such neighbor-group: {name}\n"));
    };
    let members = neighbor_group_members(bgp, name);

    if json {
        let detail = BgpNeighborGroupDetail {
            name: name.to_string(),
            remote_as: group.remote_as,
            afi_safi: group
                .afi_safi
                .iter()
                .map(|(k, v)| {
                    (
                        afi_safi_config_name(k).to_string(),
                        GroupAfiSafiDetail {
                            enabled: v.enabled,
                            next_hop_self: v.next_hop_self,
                        },
                    )
                })
                .collect(),
            knobs: NeighborGroupKnobsJson::from_knobs(&group.knobs),
            members,
        };
        return Ok(serde_json::to_string_pretty(&detail).unwrap_or_default());
    }

    let mut buf = String::new();
    writeln!(buf, "BGP neighbor-group: {name}")?;
    writeln!(
        buf,
        "  Remote-AS: {}",
        group
            .remote_as
            .map(|a| a.to_string())
            .unwrap_or_else(|| "(unset)".into())
    )?;
    if !group.afi_safi.is_empty() {
        let families: Vec<String> = group
            .afi_safi
            .iter()
            .map(|(k, v)| {
                let mut s = format!(
                    "{} {}",
                    afi_safi_config_name(k),
                    if v.enabled { "enabled" } else { "disabled" }
                );
                if v.next_hop_self == Some(true) {
                    s.push_str(" nhs");
                }
                // For a listen-range group this is the only place a
                // dynamic member's ADD-PATH mode can come from, so an
                // operator checking why a peer did (not) negotiate it
                // has nowhere else to look.
                if let Some(mode) = v.add_path {
                    s.push_str(&format!(" add-path {mode}"));
                }
                s
            })
            .collect();
        writeln!(buf, "  Afi-Safi:  {}", families.join(", "))?;
    }

    // --- Configured knobs (one line per Some(...) field) ---
    let k = &group.knobs;
    if let Some(v) = k.passive {
        writeln!(buf, "  Passive:   {v}")?;
    }
    if let Some(source) = &k.update_source {
        writeln!(buf, "  Update-source: {source}")?;
    }
    if let Some(p) = k.port {
        writeln!(buf, "  Port:      {p}")?;
    }
    if k.ttl_security == Some(true) {
        writeln!(buf, "  TTL-security: enabled")?;
    }
    if let Some(hops) = k.ebgp_multihop {
        writeln!(buf, "  Ebgp-multihop: {hops}")?;
    }
    if let Some(mss) = k.tcp_mss {
        writeln!(buf, "  TCP-MSS:   {mss}")?;
    }
    if k.password.is_some() {
        writeln!(buf, "  Password:  (configured)")?;
    }
    if k.disable_connected_check == Some(true) {
        writeln!(buf, "  Disable-connected-check: enabled")?;
    }
    if k.ip_transparent == Some(true) {
        writeln!(buf, "  IP-transparent: enabled")?;
    }
    // Policy: emit one combined line listing configured directions.
    {
        let mut parts: Vec<String> = Vec::new();
        if let Some(ref n) = k.policy_in {
            parts.push(format!("in {n}"));
        }
        if let Some(ref n) = k.policy_out {
            parts.push(format!("out {n}"));
        }
        if !parts.is_empty() {
            writeln!(buf, "  Policy:    {}", parts.join(", "))?;
        }
    }
    // Prefix-set: same pattern.
    {
        let mut parts: Vec<String> = Vec::new();
        if let Some(ref n) = k.prefix_set_in {
            parts.push(format!("in {n}"));
        }
        if let Some(ref n) = k.prefix_set_out {
            parts.push(format!("out {n}"));
        }
        if !parts.is_empty() {
            writeln!(buf, "  Prefix-set: {}", parts.join(", "))?;
        }
    }
    if let Some(aai) = k.allowas_in {
        let desc = match aai {
            AllowAsIn::Count(n) => format!("{n} occurrence(s)"),
            AllowAsIn::Origin => "origin".to_string(),
        };
        writeln!(buf, "  Allowas-in: {desc}")?;
    }
    if k.as_override == Some(true) {
        writeln!(buf, "  As-override: enabled")?;
    }
    if k.route_server_client == Some(true) {
        writeln!(buf, "  Route-server-client: enabled")?;
    }
    if k.rpki_accept_state_community == Some(true) {
        writeln!(buf, "  RPKI accept-state-community: enabled")?;
    }
    if k.rpki_send_state_community == Some(true) {
        writeln!(buf, "  RPKI send-state-community: enabled")?;
    }
    if let Some(rpa) = k.remove_private_as {
        let mut desc = "enabled".to_string();
        if rpa.all {
            desc.push_str(", all");
        }
        if rpa.replace_as {
            desc.push_str(", replace-as");
        }
        writeln!(buf, "  Remove-private-as: {desc}")?;
    }
    if k.enforce_first_as == Some(true) {
        writeln!(buf, "  Enforce-first-as: enabled")?;
    }
    if let Some(r) = k.otc_local_role {
        let mode = if r.strict { ", strict" } else { "" };
        writeln!(buf, "  OTC local role: {}{mode}", r.role.as_str())?;
    }
    if let Some(v) = k.route_reflector_client {
        writeln!(buf, "  Route-reflector-client: {v}")?;
    }

    if members.is_empty() {
        writeln!(buf, "  Members:   (no peers reference this group)")?;
    } else {
        writeln!(buf, "  Members ({}):", members.len())?;
        for m in &members {
            let inherited = if m.inherited_remote_as {
                " (inherited)"
            } else {
                ""
            };
            writeln!(
                buf,
                "    {:<24} remote-as {}{} state {}",
                m.address, m.remote_as, inherited, m.state,
            )?;
        }
    }
    Ok(buf)
}

impl Bgp {
    pub fn show_build(&mut self) {
        self.show_cb = Builder::<ShowCallback>::default()
            .path("/show/bgp/labeled-unicast")
            .set(show_bgp_labeled)
            .path("/show/bgp/neighbor")
            .set(show_bgp_neighbor::<Bgp>)
            .path("/show/bgp/neighbor/advertised-routes")
            .set(show_bgp_advertised)
            .path("/show/bgp/neighbor/advertised-routes/ipv6")
            .set(show_bgp_advertised_ipv6)
            .path("/show/bgp/neighbor/advertised-routes/vpnv4")
            .set(show_bgp_advertised_vpnv4)
            .path("/show/bgp/neighbor/advertised-routes/evpn")
            .set(show_bgp_advertised_evpn)
            .path("/show/bgp/neighbor/received-routes")
            .set(show_bgp_received)
            .path("/show/bgp/neighbor/received-routes/ipv6")
            .set(show_bgp_received_ipv6)
            .path("/show/bgp/neighbor/received-routes/vpnv4")
            .set(show_bgp_received_vpnv4)
            .path("/show/bgp/neighbor/received-routes/evpn")
            .set(show_bgp_received_evpn)
            .path("/show/bgp/neighbor/rtcv4")
            .set(show_bgp_rtcv4)
            .path("/show/bgp/flowspec")
            .set(show_bgp_flowspec_v4)
            .path("/show/bgp/flowspec/ipv6")
            .set(show_bgp_flowspec_v6)
            .path("/show/bgp/sr-policy")
            .set(show_bgp_sr_policy_v4)
            .path("/show/bgp/sr-policy/ipv6")
            .set(show_bgp_sr_policy_v6)
            .path("/show/bgp/link-state")
            .set(show_bgp_link_state)
            .path("/show/bgp/attributes")
            .set(show_bgp_attributes)
            .path("/show/bgp/neighbor-group")
            .set(show_bgp_neighbor_group)
            .path("/show/evpn/vni/all")
            .set(show_evpn_vni_all)
            .path("/show/evpn/dup-addr")
            .set(super::evpn_dad::show_evpn_dup_addr)
            .path("/show/bgp/update-group")
            .set(super::show_update_group::show_bgp_update_group)
            .path("/show/bgp")
            .set(show_bgp_ipv4::<Bgp>)
            .path("/show/bgp/ipv4")
            .set(show_bgp_ipv4::<Bgp>)
            .path("/show/bgp/ipv4/longer-prefix")
            .set(show_bgp_ipv4_longer::<Bgp>)
            .path("/show/bgp/ipv6")
            .set(show_bgp_ipv6::<Bgp>)
            .path("/show/bgp/ipv6/longer-prefix")
            .set(show_bgp_ipv6_longer::<Bgp>)
            .path("/show/bgp/rpki")
            .set(show_bgp_rpki_ipv4::<Bgp>)
            .path("/show/bgp/rpki/ipv4")
            .set(show_bgp_rpki_ipv4::<Bgp>)
            .path("/show/bgp/rpki/ipv6")
            .set(show_bgp_rpki_ipv6::<Bgp>)
            .path("/show/bgp/aspa")
            .set(show_bgp_aspa_ipv4::<Bgp>)
            .path("/show/bgp/aspa/ipv4")
            .set(show_bgp_aspa_ipv4::<Bgp>)
            .path("/show/bgp/aspa/ipv6")
            .set(show_bgp_aspa_ipv6::<Bgp>)
            .path("/show/bgp/vpnv4")
            .set(show_bgp_vpnv4)
            .path("/show/bgp/vpnv6")
            .set(show_bgp_vpnv6)
            .path("/show/bgp/evpn")
            .set(show_bgp_evpn)
            .path("/show/bgp/evpn/route-type")
            .set(show_bgp_evpn)
            .path("/show/bgp/evpn/ethernet-segment")
            .set(show_bgp_evpn_ethernet_segment)
            .path("/show/bgp/evpn/vpws")
            .set(show_bgp_evpn_vpws)
            .path("/show/bgp/evpn/etree")
            .set(show_bgp_evpn_etree)
            .path("/show/bgp/mup")
            .set(show_bgp_mup)
            .path("/show/bgp/mup/summary")
            .set(show_bgp_mup_summary)
            .path("/show/bgp/snmp")
            .set(super::snmp::show)
            .path("/show/bgp/network")
            .set(super::network_wait::show_bgp_network)
            .path("/show/bgp/bmp")
            .set(super::bmp::show::show_bgp_bmp)
            .path("/show/bgp/mup-c")
            .set(show_bgp_mup_c)
            .path("/show/bgp/mup-c/session")
            .set(show_bgp_mup_c_session)
            .path("/show/bgp/mup-c/association")
            .set(show_bgp_mup_c_association)
            .path("/show/bgp/summary")
            .set(show_bgp_summary::<Bgp>)
            .path("/show/bgp/evpn/summary")
            .set(show_bgp_evpn_summary)
            .path("/show/bgp/vrf")
            .set(show_bgp_vrf)
            .path("/show/bgp/vrf/summary")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/neighbor")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/ipv4")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/ipv4/longer-prefix")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/ipv6")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/ipv6/longer-prefix")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/rpki")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/rpki/ipv4")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/rpki/ipv6")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/aspa")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/aspa/ipv4")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/aspa/ipv6")
            .set(show_bgp_vrf_not_running)
            .path("/show/bgp/vrf/mup")
            .set(show_bgp_vrf_not_running)
            .map();
    }
}

#[cfg(test)]
mod nd_elapsed_tests {
    use super::format_nd_elapsed;

    #[test]
    fn seconds_only() {
        assert_eq!(format_nd_elapsed(0), "0s");
        assert_eq!(format_nd_elapsed(27), "27s");
        assert_eq!(format_nd_elapsed(59), "59s");
    }

    #[test]
    fn minutes_and_seconds() {
        assert_eq!(format_nd_elapsed(60), "1m0s");
        assert_eq!(format_nd_elapsed(331), "5m31s");
        assert_eq!(format_nd_elapsed(3599), "59m59s");
    }

    #[test]
    fn hours_minutes_seconds() {
        assert_eq!(format_nd_elapsed(3600), "1h0m0s");
        assert_eq!(format_nd_elapsed(3661), "1h1m1s");
    }
}

#[cfg(test)]
mod evpn_route_type_filter_tests {
    use super::evpn_route_type_filter;

    #[test]
    fn known_keywords_map_to_route_type_numbers() {
        assert_eq!(evpn_route_type_filter("macip".into()), Some(2));
        assert_eq!(evpn_route_type_filter("multicast".into()), Some(3));
        assert_eq!(evpn_route_type_filter("prefix".into()), Some(5));
        assert_eq!(evpn_route_type_filter("smet".into()), Some(6));
        assert_eq!(evpn_route_type_filter("per-region-imet".into()), Some(9));
        assert_eq!(evpn_route_type_filter("s-pmsi".into()), Some(10));
        assert_eq!(evpn_route_type_filter("leaf".into()), Some(11));
    }

    #[test]
    fn unknown_keyword_is_no_filter() {
        assert_eq!(evpn_route_type_filter("bogus".into()), None);
        assert_eq!(evpn_route_type_filter(String::new()), None);
    }

    /// The filter numbers must agree with `EvpnPrefix::route_type()`, or a
    /// `route-type <kw>` filter would silently match nothing. Cross-check the
    /// RFC 9572 keywords against the actual key discriminators.
    #[test]
    fn keywords_match_evpnprefix_route_type_numbers() {
        use bgp_packet::EvpnPrefix;
        use std::net::{IpAddr, Ipv4Addr};
        let t9 = EvpnPrefix::PerRegionImet {
            eth_tag: 0,
            region_id: [0; 8],
        };
        let t10 = EvpnPrefix::SPmsi {
            eth_tag: 0,
            src: None,
            grp: None,
            orig: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        let t11 = EvpnPrefix::LeafAd {
            route_key: vec![9, 20],
            orig: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        assert_eq!(
            evpn_route_type_filter("per-region-imet".into()),
            Some(t9.route_type())
        );
        assert_eq!(
            evpn_route_type_filter("s-pmsi".into()),
            Some(t10.route_type())
        );
        assert_eq!(
            evpn_route_type_filter("leaf".into()),
            Some(t11.route_type())
        );
    }
}

#[cfg(test)]
mod evpn_ecom_render_tests {
    use super::format_evpn_ecom_value;
    use bgp_packet::EvpnMcastFlags;

    /// The EVPN Multicast Flags EC (high 0x06, sub 0x09) renders via the
    /// codec's Display rather than the raw-hex fallback, so the IGMP/MLD/seg
    /// bits are legible in `show bgp evpn` — including the RFC 9572 §8
    /// segmentation-support bit (`S`).
    #[test]
    fn mcast_flags_ec_renders_segmentation() {
        let seg = EvpnMcastFlags {
            igmp_proxy: false,
            mld_proxy: false,
            segmentation_support: true,
        }
        .into();
        assert_eq!(format_evpn_ecom_value(&seg), "mcast-flags:S");

        let combo = EvpnMcastFlags {
            igmp_proxy: true,
            mld_proxy: true,
            segmentation_support: true,
        }
        .into();
        assert_eq!(format_evpn_ecom_value(&combo), "mcast-flags:IMS");
    }
}

#[cfg(test)]
mod pmsi_render_tests {
    use super::format_pmsi_tunnel;
    use bgp_packet::{AssistedReplicationType, PmsiTunnel};
    use std::net::{IpAddr, Ipv4Addr};

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    /// A plain Ingress Replication tunnel renders its endpoint (the
    /// originating PE) and VNI, with no role or flags.
    #[test]
    fn ingress_replication() {
        let p = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnel::TUNNEL_INGRESS_REPLICATION,
            vni: 550,
            endpoint: ip(10, 0, 0, 1),
            tree_id: None,
        };
        assert_eq!(
            format_pmsi_tunnel(&p, false),
            "ingress-replication endpoint:10.0.0.1 vni:550"
        );
    }

    /// A Replicator-AR tunnel names the `replicator` role (the T field) and
    /// shows the AR-IP as the endpoint.
    #[test]
    fn assisted_replication_replicator() {
        let p = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnel::TUNNEL_ASSISTED_REPLICATION,
            vni: 550,
            endpoint: ip(10, 0, 0, 254),
            tree_id: None,
        }
        .with_ar_type(AssistedReplicationType::Replicator);
        assert_eq!(
            format_pmsi_tunnel(&p, false),
            "assisted-replication(replicator) endpoint:10.0.0.254 vni:550"
        );
    }

    /// A selective Replicator-AR carrying the L flag appends
    /// `flags:leaf-info-required`.
    #[test]
    fn assisted_replication_selective_leaf_info() {
        let mut p = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnel::TUNNEL_ASSISTED_REPLICATION,
            vni: 10,
            endpoint: ip(10, 0, 0, 254),
            tree_id: None,
        }
        .with_ar_type(AssistedReplicationType::Replicator);
        p.set_leaf_info_required(true);
        assert_eq!(
            format_pmsi_tunnel(&p, false),
            "assisted-replication(replicator) endpoint:10.0.0.254 vni:10 flags:leaf-info-required"
        );
    }

    /// An AR-LEAF that requests pruning from both flood categories renders
    /// both prune flags in wire order (BM before U).
    #[test]
    fn leaf_with_prune_flags() {
        let mut p = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnel::TUNNEL_INGRESS_REPLICATION,
            vni: 10,
            endpoint: ip(10, 0, 0, 2),
            tree_id: None,
        }
        .with_ar_type(AssistedReplicationType::Leaf);
        p.set_prune_bm(true);
        p.set_prune_unknown(true);
        assert_eq!(
            format_pmsi_tunnel(&p, false),
            "ingress-replication endpoint:10.0.0.2 vni:10 flags:prune-bm,prune-u"
        );
    }

    /// An SR P2MP tree (RFC 9524) renders its Root + Tree-ID, not an
    /// endpoint/VNI pair.
    #[test]
    fn sr_p2mp_tree() {
        let p = PmsiTunnel::sr_p2mp(PmsiTunnel::TUNNEL_SRV6_P2MP, 0, 10, ip(10, 0, 0, 1));
        assert_eq!(
            format_pmsi_tunnel(&p, false),
            "srv6-p2mp root:10.0.0.1 tree-id:10"
        );
    }

    /// The PMSI's one 24-bit field means different things per
    /// encapsulation; calling an MPLS service label "vni" reads as a bug.
    #[test]
    fn mpls_names_the_service_field_a_label() {
        let p = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnel::TUNNEL_INGRESS_REPLICATION,
            vni: 16,
            endpoint: "10.255.0.1".parse().unwrap(),
            tree_id: None,
        };
        assert_eq!(
            format_pmsi_tunnel(&p, true),
            "ingress-replication endpoint:10.255.0.1 label:16"
        );
        assert_eq!(
            format_pmsi_tunnel(&p, false),
            "ingress-replication endpoint:10.255.0.1 vni:16"
        );
    }
}
